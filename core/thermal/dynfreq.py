#!/usr/bin/env python3
"""Profile-driven shadow-by-default CPU/GPU cap governor.

All tier tables, experiment profiles, thermal limits, telemetry paths and
status/lease locations come from ``DeviceProfile.thermal.dynfreq``.  Default
mode is read-only-style shadow control: the daemon samples protection
telemetry and records a proposed tier while the applied envelope stays on
the profile's safe tier.  Higher frequencies are only available through an
explicit bounded experiment lease with an immediate watchdog rollback.

Guarded sysfs writes only (governor + max-frequency caps and GPU max levels);
never writes minimum levels, thermal trips, PMIC registers, modules or reboot
state.  ``--dry-run`` performs zero filesystem writes.
"""
import argparse
import json
import math
import os
import re
import signal
import sys
try:
    from core.diagnostics import log_diagnostic, record_diagnostic
except ImportError:  # pragma: no cover - standalone layout
    def record_diagnostic(sink, stage, op, exc=None, detail=None):
        item = {'stage': stage, 'op': op,
                'exc_type': type(exc).__name__ if exc is not None else 'None',
                'detail': '' if detail is None else str(detail)[:160]}
        if isinstance(sink, list):
            sink.append(item)
        return item

    def log_diagnostic(stage, op, exc=None, detail=None, stream=None):
        return record_diagnostic(None, stage, op, exc, detail)
import threading
import time

TIER_SAFE = 'SAFE_DYNAMIC'
TIER_BOOST = 'BOOST_DYNAMIC'
TIER_IDLE = 'IDLE_DYNAMIC'
TIER_THERMAL = 'THERMAL_COOL'
ALLOWED_TIERS = ()
SAFE_CONFIG = {}
THERMAL_CONFIG = {}
TIER_CONFIG = {}
EXPERIMENT_PROFILES = {}
MAX_LEASE_SECONDS = 300.0
CPU_TEMP_LIMIT_C = 65.0
GPU_TEMP_LIMIT_C = 60.0
SHADOW_TEMP_LIMIT_C = 68.0
THERMAL_STEP_DOWN_CPU_C = 75.0
THERMAL_STEP_DOWN_GPU_C = 65.0
THERMAL_RECOVER_CPU_C = 68.0
THERMAL_RECOVER_GPU_C = 58.0
TELEMETRY_STALE_S = 3.0
BCL_IRQ_KEYS = ('bcl-lvl0', 'bcl-lvl1', 'bcl-lvl2')
ALLOWED_GPU_LEVELS = ()
ALLOWED_GPU_FREQS = ()
ALLOWED_CPU_CAPS = ()
MIN_GPU_LEVEL = 0
MAX_CPU_CAP = 0
BCL_DELAY_S = 35.0
GPU_TEMP_LIMIT_SHADOW_C = SHADOW_TEMP_LIMIT_C
LOW_CPU_PCT = 12.0
LOW_GPU_PCT = 10.0
LOW_LOAD_HOLD_S = 15.0
BOOST_CPU_DEMAND = 50.0
BOOST_GPU_DEMAND = 50.0
DEFAULT_INTERVAL_S = 1.0
MAX_STATE_GAP_S = 300.0
CPU_POLICIES = ()

STATUS_REL = 'run/baremetal-linux/dynfreq-status.json'
LEASE_REL = 'run/baremetal-linux/dynfreq-lease.json'
BCL_READY_JSON_REL = 'run/baremetal-linux/bcl-ready.json'
BCL_READY_TEXT_REL = 'run/baremetal-linux/bcl-ready-up'
PERF_THIRD_SHOT_REL = 'run/baremetal-linux/perf-third-shot.json'
MODULE_READY_REL = 'sys/module/bcl_pmic5/ready_up'
GPU_DIR_REL = 'sys/class/kgsl/kgsl-3d0'
CPU_POLICY_REL = 'sys/devices/system/cpu/cpufreq'
THERMAL_REL = 'sys/class/thermal'
POWER_SUPPLY_REL = 'sys/class/power_supply'
BACKLIGHT_REL = 'sys/class/backlight'
WRITE_TARGETS_REL = ()
SCMI_READBACK_PATHS = frozenset()
SCMI_READBACK_POLL_ATTEMPTS = 5
SCMI_READBACK_POLL_DELAY_S = 0.05


def _recompute_derived():
    global ALLOWED_TIERS, ALLOWED_GPU_LEVELS, ALLOWED_GPU_FREQS
    global ALLOWED_CPU_CAPS, MIN_GPU_LEVEL, MAX_CPU_CAP, CPU_POLICIES
    global GPU_TEMP_LIMIT_SHADOW_C, WRITE_TARGETS_REL, SCMI_READBACK_PATHS
    all_cfgs = list(TIER_CONFIG.values()) + list(EXPERIMENT_PROFILES.values())
    ALLOWED_TIERS = tuple(TIER_CONFIG.keys())
    ALLOWED_GPU_LEVELS = tuple(sorted(
        cfg['gpu']['level'] for cfg in all_cfgs))
    ALLOWED_GPU_FREQS = tuple(sorted(
        cfg['gpu']['freq_hz'] for cfg in all_cfgs))
    ALLOWED_CPU_CAPS = tuple(sorted({
        cap for cfg in all_cfgs for cap in cfg['cpu'].values()}))
    MIN_GPU_LEVEL = min(ALLOWED_GPU_LEVELS) if ALLOWED_GPU_LEVELS else 0
    MAX_CPU_CAP = max(ALLOWED_CPU_CAPS) if ALLOWED_CPU_CAPS else 0
    CPU_POLICIES = tuple(sorted({
        policy for cfg in all_cfgs for policy in cfg['cpu'].keys()}))
    GPU_TEMP_LIMIT_SHADOW_C = SHADOW_TEMP_LIMIT_C
    WRITE_TARGETS_REL = tuple(
        [CPU_POLICY_REL + '/%s/%s' % (policy, leaf)
         for policy in CPU_POLICIES
         for leaf in ('scaling_governor', 'scaling_max_freq')] +
        [GPU_DIR_REL + '/%s' % leaf
         for leaf in ('max_pwrlevel', 'thermal_pwrlevel', 'max_gpuclk')])
    SCMI_READBACK_PATHS = frozenset(
        CPU_POLICY_REL + '/%s/scaling_max_freq' % policy
        for policy in CPU_POLICIES)


def configure_from_profile(profile):
    """Load all governor tiers, limits and paths from a DeviceProfile."""
    global SAFE_CONFIG, THERMAL_CONFIG, TIER_CONFIG, EXPERIMENT_PROFILES
    global MAX_LEASE_SECONDS, TELEMETRY_STALE_S, CPU_TEMP_LIMIT_C
    global GPU_TEMP_LIMIT_C, SHADOW_TEMP_LIMIT_C, THERMAL_STEP_DOWN_CPU_C
    global THERMAL_STEP_DOWN_GPU_C, THERMAL_RECOVER_CPU_C
    global THERMAL_RECOVER_GPU_C, BCL_DELAY_S, LOW_CPU_PCT, LOW_GPU_PCT
    global LOW_LOAD_HOLD_S, BOOST_CPU_DEMAND, BOOST_GPU_DEMAND
    global DEFAULT_INTERVAL_S, MAX_STATE_GAP_S, STATUS_REL, LEASE_REL
    global BCL_READY_JSON_REL, BCL_READY_TEXT_REL, PERF_THIRD_SHOT_REL
    global GPU_DIR_REL, SCMI_READBACK_POLL_ATTEMPTS
    global SCMI_READBACK_POLL_DELAY_S, TIER_SAFE, TIER_THERMAL
    section = profile.section("thermal").get("dynfreq")
    if not isinstance(section, dict):
        raise ValueError("missing thermal.dynfreq")
    tiers = section["tiers"]
    TIER_CONFIG = {name: {
        'governor': cfg['governor'],
        'cpu': dict(cfg['cpu']),
        'gpu': dict(cfg['gpu']),
    } for name, cfg in tiers.items()}
    TIER_SAFE = section['safe_tier']
    SAFE_CONFIG = TIER_CONFIG[TIER_SAFE]
    TIER_THERMAL = ('THERMAL_COOL' if 'THERMAL_COOL' in TIER_CONFIG
                    else TIER_SAFE)
    THERMAL_CONFIG = TIER_CONFIG[TIER_THERMAL]
    experiments = {name: {
        'governor': cfg['governor'],
        'cpu': dict(cfg['cpu']),
        'gpu': dict(cfg['gpu']),
    } for name, cfg in section.get('experiments', {}).items()}
    experiments.setdefault('safe', SAFE_CONFIG)
    EXPERIMENT_PROFILES = experiments
    limits = section['limits']
    MAX_LEASE_SECONDS = float(section['max_lease_seconds'])
    TELEMETRY_STALE_S = float(section['telemetry_stale_s'])
    CPU_TEMP_LIMIT_C = float(limits['cpu_temp_limit_c'])
    GPU_TEMP_LIMIT_C = float(limits['gpu_temp_limit_c'])
    SHADOW_TEMP_LIMIT_C = float(limits['shadow_temp_limit_c'])
    THERMAL_STEP_DOWN_CPU_C = float(limits['thermal_step_down_cpu_c'])
    THERMAL_STEP_DOWN_GPU_C = float(limits['thermal_step_down_gpu_c'])
    THERMAL_RECOVER_CPU_C = float(limits['thermal_recover_cpu_c'])
    THERMAL_RECOVER_GPU_C = float(limits['thermal_recover_gpu_c'])
    BCL_DELAY_S = float(limits.get('bcl_delay_s', BCL_DELAY_S))
    LOW_CPU_PCT = float(limits.get('low_cpu_pct', LOW_CPU_PCT))
    LOW_GPU_PCT = float(limits.get('low_gpu_pct', LOW_GPU_PCT))
    LOW_LOAD_HOLD_S = float(limits.get('low_load_hold_s', LOW_LOAD_HOLD_S))
    BOOST_CPU_DEMAND = float(limits.get('boost_cpu_demand', BOOST_CPU_DEMAND))
    BOOST_GPU_DEMAND = float(limits.get('boost_gpu_demand', BOOST_GPU_DEMAND))
    DEFAULT_INTERVAL_S = float(limits.get('default_interval_s',
                                          DEFAULT_INTERVAL_S))
    MAX_STATE_GAP_S = float(limits.get('max_state_gap_s', MAX_STATE_GAP_S))
    STATUS_REL = section.get('status_rel', STATUS_REL)
    LEASE_REL = section.get('lease_rel', LEASE_REL)
    BCL_READY_JSON_REL = section.get('bcl_ready_json_rel',
                                     BCL_READY_JSON_REL)
    BCL_READY_TEXT_REL = section.get('bcl_ready_text_rel',
                                     BCL_READY_TEXT_REL)
    PERF_THIRD_SHOT_REL = section.get('perf_third_shot_rel',
                                      PERF_THIRD_SHOT_REL)
    SCMI_READBACK_POLL_ATTEMPTS = int(section['readback_poll_attempts'])
    SCMI_READBACK_POLL_DELAY_S = float(section['readback_poll_delay_s'])
    kgsl_base = profile.get('desktop.health_check.kgsl_base')
    if isinstance(kgsl_base, str) and kgsl_base:
        GPU_DIR_REL = kgsl_base
    _recompute_derived()


def configure_from_env(env=None):
    import os as _os
    env = _os.environ if env is None else env
    path = env.get('BML_PROFILE') or env.get('BML_DEVICE_PROFILE')
    if not path:
        return False
    try:
        from ..profile import load_profile
    except ImportError:
        from core.profile import load_profile
    configure_from_profile(load_profile(path))
    return True



def _root_join(root, rel):
    root = str(root or '/')
    return os.path.join(root, rel.replace('/', os.sep))


def _read_text(path, limit=131072):
    try:
        with open(path, 'r', encoding='utf-8', errors='replace') as handle:
            return handle.read(limit).strip()
    except OSError:
        return ''


def _read_text_strict(path, limit=131072):
    """Return (text, error) distinguishing missing/unreadable from empty."""
    try:
        with open(path, 'r', encoding='utf-8', errors='replace') as handle:
            return handle.read(limit).strip(), None
    except FileNotFoundError:
        return None, 'missing'
    except OSError as exc:
        return None, type(exc).__name__


def _parse_int(text):
    try:
        return int(str(text).strip(), 10)
    except (TypeError, ValueError):
        return None


def _parse_float(text):
    try:
        return float(str(text).strip())
    except (TypeError, ValueError):
        return None


def _first_number(text):
    match = re.search(r'[-+]?(?:\d+(?:\.\d*)?|\.\d+)', str(text))
    if not match:
        return None
    try:
        return float(match.group(0))
    except (TypeError, ValueError):
        return None


def _clamp(value, low, high):
    return low if value < low else high if value > high else value


def parse_gpufaults(raw):
    """Parse the kgsl 8-counter gpufaults vector.

    Returns (tuple_of_8_ints_or_None, total_or_None, error_or_None).
    Malformed data returns an explicit error instead of being swallowed.
    """
    if raw is None:
        return None, None, 'gpufaults_missing'
    text = str(raw).strip()
    if not text:
        return None, None, 'gpufaults_empty'
    fields = text.split()
    if len(fields) != 8:
        return None, None, 'gpufaults_count_%d' % len(fields)
    values = []
    for item in fields:
        if not item.isascii() or not item.isdecimal():
            return None, None, 'gpufaults_format'
        try:
            value = int(item, 10)
        except ValueError:
            return None, None, 'gpufaults_format'
        if value < 0 or value > 0xffffffff:
            return None, None, 'gpufaults_range'
        values.append(value)
    return tuple(values), sum(values), None


def read_gpufaults(root):
    path = _root_join(root, GPU_DIR_REL + '/gpufaults')
    raw, err = _read_text_strict(path)
    if err is not None:
        return {'present': err != 'missing', 'raw': raw, 'vec': None,
                'total': None,
                'error': 'gpufaults_missing' if err == 'missing'
                else 'gpufaults_unreadable:' + err}
    vec, total, perr = parse_gpufaults(raw)
    return {'present': True, 'raw': raw,
            'vec': list(vec) if vec is not None else None,
            'total': total, 'error': perr}


def parse_bcl_interrupts(text):
    """Return ({bcl-lvl0/1/2: count_or_None}, matched_names, error)."""
    counts = {key: None for key in BCL_IRQ_KEYS}
    names = []
    if not text or not str(text).strip():
        return counts, names, 'interrupts_empty'
    matched = False
    for line in str(text).splitlines():
        if ':' not in line:
            continue
        head, rest = line.split(':', 1)
        if not head.strip().isdigit():
            continue
        parts = rest.split()
        numbers = []
        index = 0
        while index < len(parts) and parts[index].isdigit():
            numbers.append(int(parts[index]))
            index += 1
        if not numbers:
            continue
        name = ' '.join(parts[index:])
        lowered = name.casefold()
        for key in BCL_IRQ_KEYS:
            if key in lowered:
                matched = True
                total = (0 if counts[key] is None else counts[key]) + sum(numbers)
                counts[key] = total
                if name not in names:
                    names.append(name)
    return counts, names, None if matched else 'bcl_irq_lines_missing'


def read_bcl_irq(root):
    path = _root_join(root, 'proc/interrupts')
    raw, err = _read_text_strict(path, limit=524288)
    if err is not None:
        return {'status': 'missing' if err == 'missing' else 'unreadable',
                'counts': {key: None for key in BCL_IRQ_KEYS},
                'names': [], 'error': 'interrupts_' + err}
    counts, names, perr = parse_bcl_interrupts(raw)
    return {'status': 'ok' if perr is None else 'missing_lines',
            'counts': counts, 'names': names, 'error': perr}


def bcl_irq_delta(previous_counts, current_counts):
    """Return (total_delta_int_or_None, per_key_dict, any_positive)."""
    if not isinstance(previous_counts, dict) or not isinstance(current_counts, dict):
        return None, {key: None for key in BCL_IRQ_KEYS}, False
    per_key = {}
    known = False
    for key in BCL_IRQ_KEYS:
        prev = previous_counts.get(key)
        cur = current_counts.get(key)
        if isinstance(prev, int) and not isinstance(prev, bool) and \
                isinstance(cur, int) and not isinstance(cur, bool):
            per_key[key] = cur - prev
            known = True
        else:
            per_key[key] = None
    if not known:
        return None, per_key, False
    total = sum(value for value in per_key.values()
                if isinstance(value, int) and not isinstance(value, bool))
    positive = any(isinstance(value, int) and not isinstance(value, bool)
                   and value > 0 for value in per_key.values())
    return total, per_key, positive


def read_cms_psy(root):
    path = _root_join(root, POWER_SUPPLY_REL + '/cms')
    present = os.path.isdir(path)
    return {'present': bool(present), 'path': POWER_SUPPLY_REL + '/cms'}


def _parse_lmh_value(raw):
    if raw is None:
        return None, 'missing'
    text = str(raw).strip()
    if not text:
        return None, 'empty'
    try:
        if text.lower().startswith('0x'):
            return int(text, 16), None
        return int(text, 10), None
    except ValueError:
        value = _first_number(text)
        if value is None:
            return None, 'unparseable'
        return int(value), None


def _lmh_directories(root):
    """Locate lmh-stats directories without following symlinks into /sys writes."""
    candidates = []
    bases = []
    soc = _root_join(root, 'sys/devices/platform/soc')
    dev = _root_join(root, 'sys/bus/platform/devices')
    kern = _root_join(root, 'sys/kernel')
    for base, pattern in ((soc, '*lmh-stats*'),
                          (dev, '*lmh*'),
                          (kern, 'lmh_stats_*')):
        try:
            names = sorted(os.listdir(base))
        except OSError:
            continue
        for name in names:
            lowered = name.casefold()
            if pattern == '*lmh*' and 'lmh' not in lowered:
                continue
            if pattern == '*lmh-stats*' and 'lmh-stats' not in lowered and \
                    'lmh_stats' not in lowered:
                continue
            if pattern == 'lmh_stats_*' and not lowered.startswith('lmh_stats_'):
                continue
            path = os.path.join(base, name)
            if os.path.isdir(path) and path not in candidates:
                candidates.append(path)
    return candidates


def read_lmh_stats(root):
    """Read-only lmh-stats dcvsh limit/residency telemetry.

    Missing or unverified nodes are reported as status missing/unverified
    rather than fabricated values.
    """
    domains = {}
    missing_fields = []
    found_any_value = False
    for path in _lmh_directories(root):
        name = os.path.basename(path)
        rel = os.path.relpath(path, str(root)).replace(os.sep, '/')
        domain = {'path': rel, 'status': 'ok',
                  'dcvsh_freq_limit': None,
                  'dcvsh_freq_limit_residency': None,
                  'errors': []}
        for field in ('dcvsh_freq_limit', 'dcvsh_freq_limit_residency'):
            raw, err = _read_text_strict(os.path.join(path, field))
            if err is not None:
                domain[field] = None
                domain['errors'].append(field + ':' + err)
                missing_fields.append(rel + '/' + field)
                continue
            value, perr = _parse_lmh_value(raw)
            domain[field] = value
            if perr is not None:
                domain['errors'].append(field + ':' + perr)
                missing_fields.append(rel + '/' + field)
            else:
                found_any_value = True
        if domain['dcvsh_freq_limit'] is None and \
                domain['dcvsh_freq_limit_residency'] is None:
            domain['status'] = 'missing'
        elif domain['errors']:
            domain['status'] = 'partial'
        domains[name] = domain
    if not domains:
        status = 'missing'
        verification = 'unverified'
    elif not found_any_value:
        status = 'missing'
        verification = 'unverified'
    elif missing_fields:
        status = 'partial'
        verification = 'unverified'
    else:
        status = 'ok'
        verification = 'verified'
    limits = {name: item.get('dcvsh_freq_limit')
              for name, item in domains.items()}
    residencies = {name: item.get('dcvsh_freq_limit_residency')
                   for name, item in domains.items()}
    return {
        'status': status,
        'verification': verification,
        'state': status + '/' + verification,
        'domains': domains,
        'dcvsh_freq_limit': limits,
        'dcvsh_freq_limit_residency': residencies,
        'missing': missing_fields,
    }


def read_thermal_bindings(root):
    """Read-only cooling_device summary and thermal cdev trip bindings.

    Never reads thermal_zone*/temp: only zone type and cdev*_trip_point names.
    """
    thermal = _root_join(root, THERMAL_REL)
    zones = []
    bindings = []
    try:
        names = sorted(os.listdir(thermal))
    except OSError:
        names = []
    for name in names:
        if not name.startswith('thermal_zone'):
            continue
        zpath = os.path.join(thermal, name)
        if not os.path.isdir(zpath):
            continue
        ztype = _read_text(os.path.join(zpath, 'type')) or None
        zone_bindings = []
        try:
            leaves = sorted(os.listdir(zpath))
        except OSError:
            leaves = []
        for leaf in leaves:
            if not leaf.startswith('cdev') or not leaf.endswith('_trip_point'):
                continue
            raw = _read_text(os.path.join(zpath, leaf))
            value = _parse_int(raw)
            row = {'zone': name, 'type': ztype, 'file': leaf,
                   'trip_point': value if value is not None else raw}
            zone_bindings.append(row)
            bindings.append(row)
        zones.append({'zone': name, 'type': ztype,
                      'bindings': zone_bindings,
                      'binding_count': len(zone_bindings)})
    cooling = read_cooling(root)
    return {
        'zones': zones,
        'zone_count': len(zones),
        'bindings': bindings,
        'binding_count': len(bindings),
        'cooling_devices': cooling.get('devices', []),
        'cooling_device_count': cooling.get('device_types_count', 0),
        'cooling_active': cooling.get('active', []),
        'cooling_unknown': cooling.get('unknown', []),
        'cooling_cpu_ready': cooling.get('cpu_cooling_ready', False),
        'cooling_all_readable': cooling.get('all_readable', False),
    }


def _read_uptime(root):
    text = _read_text(_root_join(root, 'proc/uptime'))
    if text:
        token = text.split()[0] if text.split() else ''
        value = _parse_float(token)
        if value is not None and value >= 0:
            return value
    try:
        return time.monotonic()
    except (OSError, ValueError, AttributeError):
        return None


def _read_status_json(path):
    if not path:
        return None
    try:
        with open(path, 'r', encoding='utf-8') as handle:
            payload = json.loads(handle.read(131072))
    except (OSError, ValueError, TypeError):
        return None
    return payload if isinstance(payload, dict) else None


def _dangerous_status_path(path):
    raw = str(path).replace('\\', '/').strip()
    normalized = os.path.abspath(str(path)).replace('\\', '/').lower()
    lowered = raw.lower()
    for prefix in ('/sys', '/proc', '/dev'):
        if (lowered == prefix or lowered.startswith(prefix + '/') or
                normalized == prefix or normalized.startswith(prefix + '/')):
            return True
        if len(normalized) >= 3 and normalized[1] == ':' and \
                (normalized[2:] == prefix or
                 normalized[2:].startswith(prefix + '/')):
            return True
    return False


def _atomic_write_json(path, payload):
    if not path or _dangerous_status_path(path) or os.path.islink(path):
        return False
    absolute = os.path.abspath(str(path))
    parent = os.path.dirname(absolute)
    temp_path = absolute + '.tmp.%d' % os.getpid()
    try:
        if parent and not os.path.isdir(parent):
            os.makedirs(parent, mode=0o700, exist_ok=True)
        if os.path.islink(temp_path):
            return False
        with open(temp_path, 'w', encoding='utf-8') as handle:
            handle.write(json.dumps(payload, sort_keys=True,
                                    ensure_ascii=False) + '\n')
        try:
            os.chmod(temp_path, 0o600)
        except OSError:
            pass
        os.replace(temp_path, absolute)
        try:
            os.chmod(absolute, 0o600)
        except OSError:
            pass
        return True
    except (OSError, ValueError, TypeError):
        try:
            if os.path.isfile(temp_path) and not os.path.islink(temp_path):
                os.unlink(temp_path)
        except OSError:
            pass
        return False


# ---- shared experiment lease (daemon yields write right) -----------------
def _lease_path(root):
    return _root_join(root, LEASE_REL)


def _pid_alive(root, pid):
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False
    proc_dir = _root_join(root, 'proc/%d' % pid)
    if os.path.islink(proc_dir) or not os.path.isdir(proc_dir):
        return False
    stat_path = os.path.join(proc_dir, 'stat')
    try:
        with open(stat_path, 'r', encoding='utf-8', errors='replace') as handle:
            raw = handle.read(4096)
    except OSError:
        return True
    try:
        state = raw[raw.rindex(')') + 2:].split()[0]
    except (ValueError, IndexError):
        return True
    return state not in ('Z', 'X', 'x')


def _lease_record(profile, lease_seconds, started_mono, expires_mono):
    return {
        'schema': 1,
        'tool': 'baremetal-dynfreq',
        'pid': os.getpid(),
        'profile': profile,
        'started_mono': round(float(started_mono), 6),
        'expires_mono': round(float(expires_mono), 6),
        'lease_seconds': float(lease_seconds),
    }


def _write_lease(root, record):
    path = _lease_path(root)
    if not _atomic_write_json(path, record):
        return False
    return _read_status_json(path) == record


def _remove_lease(path):
    if not path or _dangerous_status_path(path):
        return False
    try:
        if os.path.islink(path) or os.path.isfile(path):
            os.unlink(path)
            return True
    except OSError:
        return False
    return False


def _lease_validity(root, lease, now):
    if not isinstance(lease, dict):
        return False, 'malformed'
    pid = lease.get('pid')
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False, 'invalid_pid'
    profile = lease.get('profile')
    if profile not in EXPERIMENT_PROFILES or profile == 'safe':
        return False, 'invalid_profile'
    expires = lease.get('expires_mono')
    if not isinstance(expires, (int, float)) or isinstance(expires, bool):
        return False, 'invalid_expires'
    if float(now) >= float(expires):
        return False, 'expired'
    if not _pid_alive(root, pid):
        return False, 'dead_pid'
    return True, None


def _active_lease(root, now=None, cleanup=True):
    path = _lease_path(root)
    if not os.path.exists(path) and not os.path.islink(path):
        return None
    if _dangerous_status_path(path):
        return None
    if os.path.islink(path):
        if cleanup:
            _remove_lease(path)
        return None
    lease = _read_status_json(path)
    current = time.monotonic() if now is None else float(now)
    valid, _why = _lease_validity(root, lease, current)
    if valid:
        return lease
    if cleanup:
        _remove_lease(path)
    return None


def _lease_summary(lease):
    if not isinstance(lease, dict):
        return None
    return {
        'pid': lease.get('pid'),
        'profile': lease.get('profile'),
        'started_mono': lease.get('started_mono'),
        'expires_mono': lease.get('expires_mono'),
        'lease_seconds': lease.get('lease_seconds'),
    }


# ---- cap application (whitelisted sysfs writes only) ----------------------
def _caps_for(tier, cfg=None):
    cfg = TIER_CONFIG.get(tier) if cfg is None else cfg
    if not isinstance(cfg, dict):
        return {}
    return {
        'governor': cfg.get('governor'),
        'cpu': dict(cfg.get('cpu', {})),
        'gpu': dict(cfg.get('gpu', {})),
    }


def _validate_config(cfg, tier_or_profile):
    errors = []
    if not isinstance(cfg, dict):
        return ['invalid_tier']
    if cfg.get('governor') != 'schedutil':
        errors.append('governor_not_schedutil')
    gpu = cfg.get('gpu') or {}
    if gpu.get('level') not in ALLOWED_GPU_LEVELS or \
            gpu.get('level', -1) < MIN_GPU_LEVEL:
        errors.append('gpu_level_forbidden')
    if gpu.get('freq_hz') not in ALLOWED_GPU_FREQS:
        errors.append('gpu_freq_forbidden')
    if not isinstance(gpu.get('mhz'), int) or \
            gpu.get('mhz', 0) * 1000000 != gpu.get('freq_hz'):
        errors.append('gpu_freq_mismatch')
    cpu = cfg.get('cpu') or {}
    if set(cpu) != set(CPU_POLICIES):
        errors.append('cpu_policy_set_forbidden')
    for cap in cpu.values():
        if not isinstance(cap, int) or isinstance(cap, bool):
            errors.append('cpu_cap_invalid')
        elif cap <= 0 or cap > MAX_CPU_CAP:
            errors.append('cpu_cap_forbidden')
    return errors


def _validate_tier(tier):
    if tier not in TIER_CONFIG:
        return ['invalid_tier']
    return _validate_config(TIER_CONFIG[tier], tier)


def thermal_step_decision(previous_active, sample):
    """rev: active thermal down-step latch with hysteresis.

    Enter THERMAL_COOL when cpu >= 75 C or gpu >= 65 C; recover to
    SAFE_DYNAMIC once cpu <= 68 C and gpu <= 58 C.  Invalid/missing
    thermal telemetry holds the previous latch (never boosts above SAFE).
    """
    active = bool(previous_active)
    if not isinstance(sample, dict):
        return active, 'THERMAL_TELEMETRY_INVALID'
    if not sample.get('thermal_ok'):
        return active, 'THERMAL_TELEMETRY_INVALID'
    cpu = sample.get('cpu_temp_c')
    gpu = sample.get('gpu_temp_c')
    if cpu is None or gpu is None:
        return active, 'THERMAL_TELEMETRY_INVALID'
    try:
        cpu = float(cpu)
        gpu = float(gpu)
    except (TypeError, ValueError):
        return active, 'THERMAL_TELEMETRY_INVALID'
    if not active:
        if cpu >= THERMAL_STEP_DOWN_CPU_C or gpu >= THERMAL_STEP_DOWN_GPU_C:
            return True, 'THERMAL_STEP_DOWN'
        return False, 'THERMAL_NORMAL'
    if cpu <= THERMAL_RECOVER_CPU_C and gpu <= THERMAL_RECOVER_GPU_C:
        return False, 'THERMAL_RECOVER_SAFE'
    return True, 'THERMAL_COOL_HOLD'


def _scmi_readback_poll_config(attempts=None, delay_s=None):
    if attempts is None:
        raw = (os.environ.get('BML_DYNFREQ_SCMI_POLL_ATTEMPTS') or
               os.environ.get('BML_DYNFREQ_READBACK_ATTEMPTS'))
        if raw is not None:
            try:
                attempts = int(raw)
            except ValueError:
                attempts = None
    if delay_s is None:
        raw = (os.environ.get('BML_DYNFREQ_SCMI_POLL_DELAY_S') or
               os.environ.get('BML_DYNFREQ_READBACK_DELAY_S'))
        if raw is not None:
            try:
                delay_s = float(raw)
            except ValueError:
                delay_s = None
    if attempts is None:
        attempts = SCMI_READBACK_POLL_ATTEMPTS
    if delay_s is None:
        delay_s = SCMI_READBACK_POLL_DELAY_S
    try:
        attempts = int(attempts)
    except (TypeError, ValueError):
        attempts = SCMI_READBACK_POLL_ATTEMPTS
    try:
        delay_s = float(delay_s)
    except (TypeError, ValueError):
        delay_s = SCMI_READBACK_POLL_DELAY_S
    return max(0, attempts), max(0.0, delay_s)


def apply_caps(root, label, cfg, dry_run=False, *, readback_attempts=None,
               readback_delay_s=None):
    """Apply one cap config and verify every readback."""
    result = {
        'tier': label,
        'ok': False,
        'applied': False,
        'dry_run': bool(dry_run),
        'writes': [],
        'readback': {},
        'readback_polls': {},
        'errors': [],
    }
    guard_errors = _validate_config(cfg, label)
    if guard_errors:
        result['errors'] = [{'error': item} for item in guard_errors]
        return result
    if dry_run:
        result['ok'] = True
        result['applied'] = False
        return result
    attempts, delay_s = _scmi_readback_poll_config(
        readback_attempts, readback_delay_s)
    targets = []
    for policy in CPU_POLICIES:
        targets.append((CPU_POLICY_REL + '/%s/scaling_governor' % policy,
                        cfg['governor']))
        targets.append((CPU_POLICY_REL + '/%s/scaling_max_freq' % policy,
                        str(cfg['cpu'][policy])))
    targets.extend([
        (GPU_DIR_REL + '/max_pwrlevel', str(cfg['gpu']['level'])),
        (GPU_DIR_REL + '/thermal_pwrlevel', str(cfg['gpu']['level'])),
        (GPU_DIR_REL + '/max_gpuclk', str(cfg['gpu']['freq_hz'])),
    ])
    for rel, expected in targets:
        path = _root_join(root, rel)
        if not os.path.isfile(path):
            result['errors'].append({'path': rel, 'error': 'missing_path'})
            continue
        try:
            with open(path, 'w', encoding='ascii', newline='\n') as handle:
                handle.write(expected + '\n')
            result['writes'].append({'path': rel, 'value': expected})
        except (OSError, ValueError) as exc:
            result['errors'].append({'path': rel,
                                     'error': type(exc).__name__})
            continue
        actual = _read_text(path)
        if actual != expected and rel in SCMI_READBACK_PATHS:
            polls = 0
            for _ in range(attempts):
                if delay_s > 0:
                    time.sleep(delay_s)
                polls += 1
                actual = _read_text(path)
                if actual == expected:
                    break
            result['readback_polls'][rel] = polls
        result['readback'][rel] = actual
        if actual != expected:
            error = {'path': rel, 'error': 'readback_mismatch',
                     'expected': expected, 'actual': actual}
            if rel in result['readback_polls']:
                error['polls'] = result['readback_polls'][rel]
            result['errors'].append(error)
    clk_path = _root_join(root, GPU_DIR_REL + '/max_clock_mhz')
    if os.path.isfile(clk_path):
        clk_text = _read_text(clk_path)
        result['readback'][GPU_DIR_REL + '/max_clock_mhz'] = clk_text
        clk_int = _parse_int(clk_text)
        result['max_clock_mhz_match'] = (clk_int == cfg['gpu']['mhz'])
    result['ok'] = not result['errors'] and \
        len(result['writes']) == len(targets)
    result['applied'] = bool(result['ok'])
    return result


def apply_tier(root, tier, dry_run=False):
    cfg = TIER_CONFIG.get(tier)
    if cfg is None:
        return {
            'tier': tier, 'ok': False, 'applied': False,
            'dry_run': bool(dry_run), 'writes': [], 'readback': {},
            'errors': [{'error': 'invalid_tier'}],
        }
    return apply_caps(root, tier, cfg, dry_run=dry_run)


def read_opp_tables(root):
    cpu = {}
    for policy in CPU_POLICIES:
        path = _root_join(root, CPU_POLICY_REL + '/%s/scaling_available_frequencies' % policy)
        raw, err = _read_text_strict(path)
        values = []
        if err is None and raw:
            for token in raw.split():
                try:
                    values.append(int(token, 10))
                except ValueError:
                    pass
        cpu[policy] = sorted(set(values)) if values else None
    path = _root_join(root, GPU_DIR_REL + '/gpu_available_frequencies')
    raw, err = _read_text_strict(path)
    gpu_values = []
    if err is None and raw:
        for token in raw.split():
            try:
                gpu_values.append(int(token, 10))
            except ValueError:
                pass
    return {'cpu': cpu, 'gpu': sorted(set(gpu_values)) if gpu_values else None}


def validate_profile_opp(root, profile):
    cfg = EXPERIMENT_PROFILES.get(profile)
    if cfg is None:
        return ['invalid_profile'], {'cpu': {}, 'gpu': None}
    tables = read_opp_tables(root)
    errors = []
    for policy, cap in sorted(cfg['cpu'].items()):
        available = tables['cpu'].get(policy)
        if not available:
            errors.append('cpu_opp_table_missing:' + policy)
        elif cap not in available:
            errors.append('cpu_opp_unavailable:%s:%s' % (policy, cap))
    if not tables['gpu']:
        errors.append('gpu_opp_table_missing')
    elif cfg['gpu']['freq_hz'] not in tables['gpu']:
        errors.append('gpu_opp_unavailable:%s' % cfg['gpu']['freq_hz'])
    return errors, tables


# ---- read-only sampling helpers -------------------------------------------
def parse_proc_stat(text):
    for line in text.splitlines():
        if line.startswith('cpu '):
            fields = line.split()[1:9]
            if len(fields) < 4:
                return None
            try:
                values = [int(item) for item in fields]
            except ValueError:
                return None
            while len(values) < 8:
                values.append(0)
            total = sum(values[:8])
            idle_all = values[3] + values[4]
            busy = total - idle_all
            return total, busy, idle_all
    return None


def read_cpu_util(root, prev_counters):
    counters = parse_proc_stat(_read_text(_root_join(root, 'proc/stat')))
    if counters is None:
        return None, prev_counters, 'proc_stat_unreadable'
    total, busy, _idle = counters
    if prev_counters is not None:
        prev_total, prev_busy, _prev_idle = prev_counters
        delta_total = total - prev_total
        delta_busy = busy - prev_busy
        if delta_total > 0 and delta_busy >= 0:
            util = 100.0 * delta_busy / float(delta_total)
            return round(_clamp(util, 0.0, 100.0), 2), counters, None
    if total > 0:
        util = 100.0 * max(0, busy) / float(total)
        return round(_clamp(util, 0.0, 100.0), 2), counters, None
    return None, counters, 'proc_stat_empty'


def read_gpu_busy(root):
    text = _read_text(_root_join(root, GPU_DIR_REL + '/gpu_busy_percentage'))
    if not text:
        return None
    value = _first_number(text)
    if value is None:
        return None
    return round(_clamp(value, 0.0, 100.0), 2)


def read_gpu_extra(root):
    throttling = None
    throttle_path = _root_join(root, GPU_DIR_REL + '/throttling')
    if os.path.isfile(throttle_path):
        throttling = _parse_int(_read_text(throttle_path))
    return throttling, read_gpufaults(root)


def read_thermal(root):
    directory = _root_join(root, THERMAL_REL)
    gpu_temps = []
    cpu_temps = []
    errors = []
    try:
        names = sorted(os.listdir(directory))
    except OSError:
        names = []
    for name in names:
        if not name.startswith('thermal_zone'):
            continue
        zone = os.path.join(directory, name)
        if not os.path.isdir(zone):
            continue
        ztype = _read_text(os.path.join(zone, 'type')).strip()
        lowered = ztype.casefold()
        # Never read PMIC-backed BCL/VBAT/IBAT or hardware-trip descriptors.
        if 'cpu-hw-trip' in lowered or 'hw-trip' in lowered or \
                'bcl' in lowered or 'vbat' in lowered or 'ibat' in lowered:
            continue
        if lowered.startswith('gpuss'):
            klass = 'gpu'
        elif lowered == 'cpu' or lowered.startswith('cpu-') or \
                lowered.startswith('cpullc'):
            klass = 'cpu'
        else:
            continue
        raw = _read_text(os.path.join(zone, 'temp'))
        value = _parse_int(raw)
        if value is None or value < -40000 or value > 150000:
            errors.append({'zone': ztype, 'error': 'invalid_temp'})
            continue
        temp_c = value / 1000.0
        if klass == 'gpu':
            gpu_temps.append(temp_c)
        else:
            cpu_temps.append(temp_c)
    if not gpu_temps:
        errors.append({'zone': 'gpuss', 'error': 'missing_gpu_zone'})
    if not cpu_temps:
        errors.append({'zone': 'cpu', 'error': 'missing_cpu_zone'})
    gpu_temp_c = max(gpu_temps) if gpu_temps else None
    cpu_temp_c = max(cpu_temps) if cpu_temps else None
    ok = not errors and gpu_temp_c is not None and cpu_temp_c is not None
    temp_max_c = max(gpu_temp_c, cpu_temp_c) if ok else None
    return {
        'ok': bool(ok),
        'gpu_temp_c': round(gpu_temp_c, 2) if gpu_temp_c is not None else None,
        'cpu_temp_c': round(cpu_temp_c, 2) if cpu_temp_c is not None else None,
        'temp_max_c': round(temp_max_c, 2) if temp_max_c is not None else None,
        'errors': errors,
    }


def read_cooling(root):
    directory = _root_join(root, THERMAL_REL)
    types = []
    active = []
    unknown = []
    missing_cur = []
    devices = []
    try:
        names = sorted(os.listdir(directory))
    except OSError:
        names = []
    for name in names:
        if not name.startswith('cooling_device'):
            continue
        path = os.path.join(directory, name)
        if not os.path.isdir(path):
            continue
        ctype = _read_text(os.path.join(path, 'type')).strip()
        raw = _read_text(os.path.join(path, 'cur_state'))
        cur = _parse_int(raw)
        max_raw = _read_text(os.path.join(path, 'max_state'))
        max_state = _parse_int(max_raw)
        devices.append({'device': name, 'type': ctype or None,
                        'cur_state': cur, 'max_state': max_state})
        if not ctype:
            unknown.append({'device': name, 'error': 'type_unreadable'})
            continue
        types.append(ctype)
        if cur is None or cur < 0:
            missing_cur.append({'device': name, 'type': ctype})
            unknown.append({'device': name, 'type': ctype,
                            'error': 'cur_state_unreadable'})
            continue
        if cur > 0:
            active.append({'device': name, 'type': ctype, 'cur_state': cur})
    type_set = set(types)
    required_missing = []
    if 'cpu-cluster0' not in type_set:
        required_missing.append('cpu-cluster0')
    if 'cpu-cluster1' not in type_set:
        required_missing.append('cpu-cluster1')
    if not any(item.startswith('cpu-hotplug') for item in types):
        required_missing.append('cpu-hotplug*')
    if not any(item.startswith('pause-cpu') for item in types):
        required_missing.append('pause-cpu*')
    return {
        'types': sorted(type_set),
        'device_types_count': len(types),
        'devices': devices,
        'active': active,
        'unknown': unknown,
        'required_missing': required_missing,
        'cpu_cooling_ready': not required_missing,
        'all_readable': not unknown,
    }


def read_bcl(root):
    proc_bcl = _root_join(root, 'proc/bcl')
    exists = os.path.isfile(proc_bcl)
    value = None
    if exists:
        text = _read_text(proc_bcl)
        if text:
            match = re.search(r'[-+]?\d+', text)
            if match:
                candidate = _parse_int(match.group(0))
                if candidate is not None and candidate >= 0:
                    value = candidate
    modules_text = _read_text(_root_join(root, 'proc/modules'))
    module_evidence = False
    for line in modules_text.splitlines():
        fields = line.split()
        if fields and fields[0].replace('-', '_') == 'bcl_pmic5':
            module_evidence = True
            break
    if not module_evidence:
        module_evidence = 'bcl_pmic5' in modules_text
    if not module_evidence:
        module_evidence = os.path.isdir(
            _root_join(root, 'sys/module/bcl_pmic5'))
    irq = read_bcl_irq(root)
    present = bool(module_evidence or exists)
    return {
        'value': value,
        'reset_err_code': value,
        'present': present,
        'module_evidence': bool(module_evidence),
        'proc_bcl_exists': bool(exists),
        'irq_counts': irq['counts'],
        'irq_names': irq['names'],
        'irq_status': irq['status'],
        'irq_error': irq['error'],
    }


def _explicit_bcl_ready_up(root):
    env_value = os.environ.get('BML_DYNFREQ_BCL_READY_UP')
    if env_value is None:
        env_value = os.environ.get('BML_DYNFREQ_BCL_READY_UP_S')
    if env_value is not None and env_value != '':
        value = _parse_float(env_value)
        if value is not None and value >= 0:
            return value, 'env'
    marker = _root_join(root, BCL_READY_JSON_REL)
    payload = _read_status_json(marker)
    if isinstance(payload, dict):
        for key in ('bcl_ready_up', 'ready_up', 'loaded_up'):
            value = payload.get(key)
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                if value == value and value >= 0:
                    return float(value), 'marker_json'
    text_value = _parse_float(_read_text(_root_join(root, BCL_READY_TEXT_REL)))
    if text_value is not None and text_value >= 0:
        return text_value, 'marker_text'
    module_value = _parse_float(_read_text(_root_join(root, MODULE_READY_REL)))
    if module_value is not None and module_value >= 0:
        return module_value, 'module_ready_file'
    perf = _read_status_json(_root_join(root, PERF_THIRD_SHOT_REL))
    if isinstance(perf, dict):
        for key in ('bcl_ready_up', 'bcl_lmh_up', 'up'):
            value = perf.get(key)
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                if value == value and value >= 0:
                    return float(value), 'perf_third_shot'
    return None, None


def _module_dir_ready_up(root, uptime):
    path = _root_join(root, 'sys/module/bcl_pmic5')
    if uptime is None or not os.path.isdir(path):
        return None
    try:
        mtime = os.path.getmtime(path)
    except OSError:
        return None
    if mtime <= 946684800:
        return None
    wall_age = time.time() - mtime
    if wall_age < 0:
        wall_age = 0.0
    return max(0.0, float(uptime) - wall_age)


def resolve_bcl_ready(root, uptime, bcl_info, hint_ready_up=None):
    delay = BCL_DELAY_S
    explicit_up, explicit_source = _explicit_bcl_ready_up(root)
    ready_up = None
    source = None
    if explicit_up is not None:
        ready_up, source = explicit_up, explicit_source
    elif isinstance(hint_ready_up, (int, float)) and \
            not isinstance(hint_ready_up, bool) and hint_ready_up >= 0 and \
            (uptime is None or float(hint_ready_up) <= float(uptime) + 1.0):
        ready_up, source = float(hint_ready_up), 'previous_status'
    else:
        mtime_up = _module_dir_ready_up(root, uptime)
        if mtime_up is not None:
            ready_up, source = mtime_up, 'module_mtime'
        elif uptime is not None and bcl_info.get('present'):
            ready_up, source = float(uptime), 'first_observation'
    age = None
    if uptime is not None and ready_up is not None:
        age = float(uptime) - float(ready_up)
    ready = False
    if age is not None and age >= delay:
        ready = True
    return {
        'ready': bool(ready),
        'ready_up': round(ready_up, 3) if ready_up is not None else None,
        'age_s': round(age, 3) if age is not None else None,
        'delay_s': delay,
        'source': source,
    }


def read_battery_present(root):
    path = _root_join(root, POWER_SUPPLY_REL + '/battery')
    if not os.path.isdir(path):
        return False
    present_text = _read_text(os.path.join(path, 'present'))
    return present_text == '1'


def read_backlight(root):
    directory = _root_join(root, BACKLIGHT_REL)
    values = []
    try:
        names = sorted(os.listdir(directory))
    except OSError:
        names = []
    for name in names:
        path = os.path.join(directory, name)
        if not os.path.isdir(path):
            continue
        for leaf in ('brightness', 'actual_brightness'):
            candidate = os.path.join(path, leaf)
            if os.path.isfile(candidate):
                value = _parse_int(_read_text(candidate))
                if value is not None and value >= 0:
                    values.append(value)
                break
    if not values:
        return None, False
    brightness = max(values)
    return brightness, brightness == 0


# ---- controller ------------------------------------------------------------
class DynfreqController:
    def __init__(self, root, low_load_threshold=LOW_LOAD_HOLD_S,
                 previous_status=None):
        self.root = root
        self.low_load_threshold = float(low_load_threshold)
        self.prev_counters = None
        self.low_load_seconds = 0.0
        self.prev_low_load_condition = False
        self.prev_low_load_seconds = 0.0
        self.bcl_ready_up_hint = None
        self.prev_gpufaults_vec = None
        self.prev_bcl_irq_counts = None
        self.gpufaults_baseline_vec = None
        self.bcl_irq_baseline_counts = None
        if isinstance(previous_status, dict):
            inputs = previous_status.get('inputs')
            if isinstance(inputs, dict):
                if inputs.get('low_load_condition') is True:
                    self.prev_low_load_condition = True
                    seconds = inputs.get('low_load_seconds')
                    if isinstance(seconds, (int, float)) and \
                            not isinstance(seconds, bool) and seconds >= 0:
                        self.prev_low_load_seconds = float(seconds)
                bcl_up = inputs.get('bcl_ready_up')
                if isinstance(bcl_up, (int, float)) and \
                        not isinstance(bcl_up, bool) and bcl_up >= 0:
                    self.bcl_ready_up_hint = float(bcl_up)
            if self.bcl_ready_up_hint is None:
                top_bcl_up = previous_status.get('bcl_ready_up')
                if isinstance(top_bcl_up, (int, float)) and \
                        not isinstance(top_bcl_up, bool) and top_bcl_up >= 0:
                    self.bcl_ready_up_hint = float(top_bcl_up)

    def sample(self, dt_s=0.0, carry_from_previous=False):
        root = self.root
        uptime = _read_uptime(root)
        cpu_util, self.prev_counters, cpu_err = read_cpu_util(
            root, self.prev_counters)
        gpu_busy = read_gpu_busy(root)
        throttling, gpufaults_info = read_gpu_extra(root)
        gpufaults_vec = gpufaults_info.get('vec')
        gpufaults_total = gpufaults_info.get('total')
        gpufaults_error = gpufaults_info.get('error')
        thermal = read_thermal(root)
        cooling = read_cooling(root)
        bindings = read_thermal_bindings(root)
        bcl_info = read_bcl(root)
        bcl_ready = resolve_bcl_ready(root, uptime, bcl_info,
                                      self.bcl_ready_up_hint)
        if bcl_ready.get('ready_up') is not None:
            self.bcl_ready_up_hint = float(bcl_ready['ready_up'])
        battery_present = read_battery_present(root)
        backlight, screen_off = read_backlight(root)
        cms = read_cms_psy(root)
        lmh_stats = read_lmh_stats(root)
        bcl_irq_counts = dict(bcl_info.get('irq_counts') or {})
        if self.prev_bcl_irq_counts is None:
            if any(isinstance(v, int) for v in bcl_irq_counts.values()):
                delta_total, delta_keys, delta_positive = (
                    0, {key: (0 if isinstance(bcl_irq_counts.get(key), int)
                              else None) for key in BCL_IRQ_KEYS}, False)
            else:
                delta_total, delta_keys, delta_positive = (
                    None, {key: None for key in BCL_IRQ_KEYS}, False)
        else:
            delta_total, delta_keys, delta_positive = bcl_irq_delta(
                self.prev_bcl_irq_counts, bcl_irq_counts)
        if self.prev_gpufaults_vec is not None and gpufaults_vec is not None:
            gpufaults_delta = [cur - prev for cur, prev in
                               zip(gpufaults_vec, self.prev_gpufaults_vec)]
        elif self.prev_gpufaults_vec is None and gpufaults_vec is not None:
            gpufaults_delta = [0 for _ in gpufaults_vec]
        else:
            gpufaults_delta = None
        # Remember previous raw readings for next delta; update after computing.
        if gpufaults_vec is not None:
            self.prev_gpufaults_vec = list(gpufaults_vec)
        if any(isinstance(v, int) for v in bcl_irq_counts.values()):
            self.prev_bcl_irq_counts = dict(bcl_irq_counts)
        if self.gpufaults_baseline_vec is None and gpufaults_vec is not None:
            self.gpufaults_baseline_vec = list(gpufaults_vec)
        if self.bcl_irq_baseline_counts is None and \
                any(isinstance(v, int) for v in bcl_irq_counts.values()):
            self.bcl_irq_baseline_counts = dict(bcl_irq_counts)
        low_load_condition = bool(
            cpu_util is not None and cpu_util < LOW_CPU_PCT and
            gpu_busy is not None and gpu_busy < LOW_GPU_PCT)
        dt = max(0.0, float(dt_s or 0.0))
        if carry_from_previous:
            if low_load_condition and self.prev_low_load_condition:
                self.low_load_seconds = self.prev_low_load_seconds + dt
            else:
                self.low_load_seconds = 0.0
        else:
            if low_load_condition:
                self.low_load_seconds += dt
            else:
                self.low_load_seconds = 0.0
        self.prev_low_load_condition = low_load_condition
        sample = {
            'uptime': uptime,
            'cpu_util_pct': cpu_util,
            'cpu_error': cpu_err,
            'gpu_busy_pct': gpu_busy,
            'throttling': throttling,
            'gpufaults': gpufaults_total,
            'gpufaults_vec': list(gpufaults_vec)
            if gpufaults_vec is not None else None,
            'gpufaults_total': gpufaults_total,
            'gpufaults_error': gpufaults_error,
            'gpufaults_raw': gpufaults_info.get('raw'),
            'gpufaults_present': gpufaults_info.get('present'),
            'gpufaults_delta': gpufaults_delta,
            'gpu_temp_c': thermal['gpu_temp_c'],
            'cpu_temp_c': thermal['cpu_temp_c'],
            'temp_max_c': thermal['temp_max_c'],
            'thermal_ok': thermal['ok'],
            'thermal_errors': thermal['errors'],
            'cooling_active': cooling['active'],
            'cooling_unknown': cooling['unknown'],
            'cooling_types': cooling['types'],
            'cooling_devices': cooling['devices'],
            'cooling_device_types_count': cooling['device_types_count'],
            'cooling_summary': {
                'count': cooling['device_types_count'],
                'types': cooling['types'],
                'active': cooling['active'],
                'unknown': cooling['unknown'],
                'required_missing': cooling['required_missing'],
            },
            'cpu_cooling_ready': cooling['cpu_cooling_ready'],
            'cpu_cooling_missing': cooling['required_missing'],
            'cooling_all_readable': cooling['all_readable'],
            'thermal_bindings': bindings,
            'bcl_value': bcl_info['value'],
            'bcl_reset_err_code': bcl_info['reset_err_code'],
            'bcl_present': bcl_info['present'],
            'bcl_module_evidence': bcl_info['module_evidence'],
            'bcl_proc_exists': bcl_info['proc_bcl_exists'],
            'bcl_irq_counts': bcl_irq_counts,
            'bcl_irq_names': bcl_info['irq_names'],
            'bcl_irq_status': bcl_info['irq_status'],
            'bcl_irq_error': bcl_info['irq_error'],
            'bcl_irq_delta': delta_total,
            'bcl_irq_deltas': delta_keys,
            'bcl_irq_increased': bool(delta_positive),
            'bcl_ready': bcl_ready['ready'],
            'bcl_ready_up': bcl_ready['ready_up'],
            'bcl_ready_age_s': bcl_ready['age_s'],
            'bcl_ready_source': bcl_ready['source'],
            'bcl_delay_s': bcl_ready['delay_s'],
            'battery_present': battery_present,
            'cms_psy_present': bool(cms['present']),
            'lmh_stats': lmh_stats,
            'backlight': backlight,
            'screen_off': bool(screen_off),
            'low_load_condition': low_load_condition,
            'low_load_seconds': round(self.low_load_seconds, 3),
        }
        return sample

    def evaluate(self, sample):
        hard = []
        if not sample['battery_present']:
            hard.append('NO_BAT')
        if not sample['thermal_ok'] or sample['temp_max_c'] is None:
            hard.append('TEMP_SENSOR_INVALID')
        elif sample['temp_max_c'] >= SHADOW_TEMP_LIMIT_C:
            hard.append('TEMP_HIGH')
        if sample['cooling_active']:
            hard.append('COOLING_ACTIVE')
        if sample['cooling_unknown']:
            hard.append('COOLING_UNKNOWN')
        if sample['bcl_value'] is None:
            hard.append('BCL_UNREADABLE')
        elif sample['bcl_value'] > 0:
            hard.append('BCL_RESET_ERROR')
        if sample.get('bcl_irq_delta') is not None and \
                sample.get('bcl_irq_delta', 0) > 0:
            hard.append('BCL_IRQ_ASSERTED')
        if sample.get('gpufaults_vec') is None:
            hard.append('GPUFAULTS_UNAVAILABLE')
        else:
            vec = sample['gpufaults_vec']
            delta = sample.get('gpufaults_delta')
            if delta is not None and any(v > 0 for v in delta):
                hard.append('GPU_FAULT_INCREMENT')
            elif delta is not None and any(v < 0 for v in delta):
                hard.append('GPU_FAULT_REGRESSION')
            elif sample.get('gpufaults_total') not in (None, 0):
                hard.append('GPU_FAULT')
        if sample['throttling'] not in (None, 0):
            hard.append('GPU_THROTTLING')
        demand_high = bool(
            (sample['cpu_util_pct'] is not None and
             sample['cpu_util_pct'] >= BOOST_CPU_DEMAND) or
            (sample['gpu_busy_pct'] is not None and
             sample['gpu_busy_pct'] >= BOOST_GPU_DEMAND))
        thermal_below = bool(
            sample['thermal_ok'] and sample['temp_max_c'] is not None and
            sample['temp_max_c'] < GPU_TEMP_LIMIT_SHADOW_C)
        boost_gates = {
            'battery_online': bool(sample['battery_present']),
            'bcl_ready_35s': bool(sample['bcl_ready']),
            'bcl_zero': bool(sample['bcl_value'] == 0),
            'bcl_irq_zero': not bool(sample.get('bcl_irq_delta') and
                                     sample.get('bcl_irq_delta', 0) > 0),
            'cms_psy_present': bool(sample.get('cms_psy_present')),
            'lmh_stats_verified': bool(
                (sample.get('lmh_stats') or {}).get('verification') == 'verified'),
            'cpu_cooling_ready': bool(sample['cpu_cooling_ready']),
            'thermal_below_limit': thermal_below,
            'no_cooling_active': not bool(sample['cooling_active']),
            'cooling_state_readable': bool(sample['cooling_all_readable']),
            'telemetry_ok': bool(sample['cpu_util_pct'] is not None and
                                 sample['gpu_busy_pct'] is not None),
            'demand_high': demand_high,
        }
        low_idle_ready = bool(
            sample['low_load_seconds'] >= self.low_load_threshold and
            sample['cpu_util_pct'] is not None and
            sample['cpu_util_pct'] < LOW_CPU_PCT and
            sample['gpu_busy_pct'] is not None and
            sample['gpu_busy_pct'] < LOW_GPU_PCT)
        if hard:
            proposed = TIER_SAFE
            reason = hard[0]
        elif sample['screen_off']:
            proposed = TIER_IDLE
            reason = 'SCREEN_OFF'
        elif low_idle_ready:
            proposed = TIER_IDLE
            reason = 'LOW_LOAD_IDLE'
        elif all(boost_gates.values()):
            proposed = TIER_BOOST
            reason = 'SHADOW_BOOST_PROPOSED'
        else:
            proposed = TIER_SAFE
            reason = 'SAFE_DEFAULT'
            if not boost_gates['bcl_ready_35s']:
                reason = 'BCL_NOT_READY'
            elif not boost_gates['cpu_cooling_ready']:
                reason = 'CPU_COOLING_NOT_READY'
            elif not boost_gates['telemetry_ok']:
                reason = 'TELEMETRY_INCOMPLETE'
            elif not boost_gates['demand_high']:
                reason = 'SAFE_DEFAULT'
            else:
                reason = 'BOOST_GATE_BLOCKED'
        # rev: shadow mode never applies a higher tier; production default
        # remains SAFE_DYNAMIC regardless of the proposal.
        return {
            'tier': TIER_SAFE,
            'proposed_tier': proposed,
            'reason': reason,
            'hard_faults': hard,
            'boost_gates': boost_gates,
            'low_load_idle_ready': low_idle_ready,
            'demand_high': demand_high,
        }


def _status_inputs(sample):
    return dict(sample)


def _build_status(sample, evaluation, actual_tier, desired_tier, reason,
                  applied, mode, dry_run, transitions, args, *,
                  caps_cfg=None, experiment=None, extra=None):
    status = {
        'schema': 1,
        'tool': 'baremetal-dynfreq',
        'mode': mode,
        'shadow': mode == 'shadow',
        'dry_run': bool(dry_run),
        'tier': actual_tier,
        'desired_tier': desired_tier,
        'shadow_proposed_tier': (evaluation.get('proposed_tier')
                                 if isinstance(evaluation, dict) else None),
        'reason': reason,
        'pid': os.getpid(),
        'interval_s': args.interval,
        'sample_uptime': sample.get('uptime') if sample else None,
        'bcl_ready_up': sample.get('bcl_ready_up') if sample else None,
        'low_load_seconds': sample.get('low_load_seconds') if sample else 0.0,
        'caps': _caps_for(actual_tier, cfg=caps_cfg),
        'inputs': _status_inputs(sample) if sample else {},
        'conditions': {
            'hard_faults': evaluation.get('hard_faults', []) if evaluation else [],
            'boost_gates': evaluation.get('boost_gates', {}) if evaluation else {},
            'low_load_idle_ready': bool(evaluation.get('low_load_idle_ready')) if evaluation else False,
            'demand_high': bool(evaluation.get('demand_high')) if evaluation else False,
        },
        'applied': applied,
        'transitions': list(transitions)[-100:],
    }
    if experiment is not None:
        status['experiment'] = experiment
        status['experiment_profile'] = experiment.get('profile')
        status['lease_seconds'] = experiment.get('lease_seconds')
        status['lease_remaining_s'] = experiment.get('remaining_s')
        status['lease_expired'] = bool(experiment.get('expired'))
        status['rollback_reason'] = experiment.get('rollback_reason')
    if extra:
        status.update(extra)
    if sample:
        for key in (
                'cpu_util_pct', 'gpu_busy_pct', 'gpu_temp_c',
                'cpu_temp_c', 'temp_max_c', 'thermal_ok',
                'battery_present', 'bcl_value', 'bcl_reset_err_code',
                'bcl_ready', 'bcl_irq_counts', 'bcl_irq_delta',
                'gpufaults', 'gpufaults_vec', 'gpufaults_total',
                'gpufaults_error', 'cms_psy_present', 'lmh_stats',
                'cooling_summary', 'thermal_bindings',
                'cpu_cooling_ready', 'screen_off', 'low_load_condition',
                'uptime'):
            status[key] = sample.get(key)
    return status


def _load_previous_for_once(status_path):
    previous = _read_status_json(status_path)
    if not isinstance(previous, dict):
        return None
    return previous


def _previous_dt(previous, uptime_now):
    if not previous or uptime_now is None:
        return 0.0, False
    prev_uptime = previous.get('sample_uptime')
    if isinstance(prev_uptime, (int, float)) and \
            not isinstance(prev_uptime, bool):
        raw = float(uptime_now) - float(prev_uptime)
        if 0.0 <= raw <= MAX_STATE_GAP_S:
            return raw, True
    return 0.0, False


def _print_status(status):
    try:
        sys.stdout.reconfigure(encoding='utf-8')
    except (AttributeError, ValueError, OSError):
        pass
    print(json.dumps(status, sort_keys=True, ensure_ascii=False),
          flush=True)


def run_once(root, status_path, args):
    dry_run = bool(args.dry_run)
    previous = _load_previous_for_once(status_path)
    uptime_now = _read_uptime(root)
    dt_s, dt_valid = _previous_dt(previous, uptime_now)
    controller = DynfreqController(
        root, low_load_threshold=args.low_load_seconds,
        previous_status=previous)
    sample = controller.sample(dt_s=dt_s, carry_from_previous=True)
    if not (previous and dt_valid and
            isinstance(previous.get('inputs'), dict) and
            previous['inputs'].get('low_load_condition') is True):
        if sample['low_load_condition']:
            sample['low_load_seconds'] = 0.0
            controller.low_load_seconds = 0.0
        else:
            sample['low_load_seconds'] = 0.0
    evaluation = controller.evaluate(sample)
    proposed = evaluation.get('proposed_tier', TIER_SAFE)
    # rev shadow default: actual applied envelope is always SAFE_DYNAMIC.
    actual_tier = TIER_SAFE
    desired_tier = TIER_SAFE
    final_reason = evaluation['reason']
    if evaluation.get('hard_faults'):
        final_reason = evaluation['hard_faults'][0]
    elif proposed == TIER_SAFE:
        final_reason = 'SHADOW_SAFE_DEFAULT'
    transitions = []
    applied = apply_tier(root, actual_tier, dry_run=dry_run)
    transitions.append({'tier': actual_tier, 'reason': final_reason})
    if not dry_run and not applied.get('ok'):
        final_reason = 'APPLY_SAFE_FAILED'
    status = _build_status(sample, evaluation, actual_tier, desired_tier,
                           final_reason, applied, 'shadow', dry_run,
                           transitions, args, caps_cfg=SAFE_CONFIG)
    if dry_run:
        _print_status(status)
        return 0
    _atomic_write_json(status_path, status)
    _print_status(status)
    return 0


def _experiment_refusal_reason(sample):
    if not sample.get('battery_present'):
        return 'NO_BATTERY'
    if not sample.get('thermal_ok'):
        return 'THERMAL_TELEMETRY_INVALID'
    if sample.get('cpu_temp_c') is None or sample.get('gpu_temp_c') is None:
        return 'TEMPERATURE_INVALID'
    if sample.get('cpu_temp_c') >= CPU_TEMP_LIMIT_C:
        return 'CPU_TEMP_LIMIT'
    if sample.get('gpu_temp_c') >= GPU_TEMP_LIMIT_C:
        return 'GPU_TEMP_LIMIT'
    if sample.get('cooling_active'):
        return 'COOLING_ACTIVE'
    if sample.get('cooling_unknown'):
        return 'COOLING_UNKNOWN'
    if sample.get('bcl_value') is None:
        return 'BCL_UNREADABLE'
    if sample.get('bcl_value', 0) > 0:
        return 'BCL_RESET_ERROR'
    if sample.get('gpufaults_vec') is None:
        return 'GPUFAULTS_MALFORMED'
    if sample.get('throttling') not in (None, 0):
        return 'GPU_THROTTLING'
    if sample.get('bcl_irq_delta') is not None and \
            sample.get('bcl_irq_delta', 0) > 0:
        return 'BCL_IRQ_ASSERTED'
    return None


def _experiment_watchdog(sample, baseline_vec, baseline_irq, cfg):
    if not sample.get('battery_present'):
        return 'NO_BATTERY'
    if sample.get('bcl_value') is None:
        return 'BCL_UNREADABLE'
    if sample.get('bcl_value', 0) > 0:
        return 'BCL_RESET_ERROR'
    increased = bool(sample.get('bcl_irq_increased'))
    delta = sample.get('bcl_irq_delta')
    if isinstance(delta, int) and not isinstance(delta, bool) and delta > 0:
        increased = True
    if isinstance(baseline_irq, dict):
        cur = sample.get('bcl_irq_counts') or {}
        total, _per, positive = bcl_irq_delta(baseline_irq, cur)
        if positive or (isinstance(total, int) and total > 0):
            increased = True
    if increased:
        return 'BCL_IRQ_ASSERTED'
    vec = sample.get('gpufaults_vec')
    if vec is None:
        return 'GPUFAULTS_MALFORMED'
    base = baseline_vec if baseline_vec is not None else vec
    for cur, prev in zip(vec, base):
        if cur > prev:
            return 'GPU_FAULT_INCREMENT'
        if cur < prev:
            return 'GPUFAULTS_REGRESSION'
    delta_vec = sample.get('gpufaults_delta')
    if delta_vec is not None:
        if any(value > 0 for value in delta_vec):
            return 'GPU_FAULT_INCREMENT'
        if any(value < 0 for value in delta_vec):
            return 'GPUFAULTS_REGRESSION'
    if not sample.get('thermal_ok'):
        return 'TEMPERATURE_TELEMETRY_INVALID'
    cpu_temp = sample.get('cpu_temp_c')
    gpu_temp = sample.get('gpu_temp_c')
    if cpu_temp is None or gpu_temp is None:
        return 'TEMPERATURE_TELEMETRY_INVALID'
    if cpu_temp >= CPU_TEMP_LIMIT_C:
        return 'CPU_TEMP_LIMIT'
    if gpu_temp >= GPU_TEMP_LIMIT_C:
        return 'GPU_TEMP_LIMIT'
    if sample.get('cooling_active'):
        return 'COOLING_ACTIVE'
    if sample.get('cooling_unknown'):
        return 'COOLING_UNKNOWN'
    if sample.get('throttling') not in (None, 0):
        return 'GPU_THROTTLING'
    lmh = sample.get('lmh_stats') or {}
    if isinstance(lmh, dict) and lmh.get('status') == 'ok':
        limits = lmh.get('dcvsh_freq_limit') or {}
        if isinstance(limits, dict):
            for value in limits.values():
                if isinstance(value, int) and value > 0:
                    if all(isinstance(cap, int) and value < cap
                           for cap in cfg['cpu'].values()):
                        return 'LMH_LIMIT_RESTRICTED'
    return None


def _experiment_args_valid(args):
    profile = getattr(args, 'experiment', None)
    lease = getattr(args, 'lease_seconds', None)
    if profile not in EXPERIMENT_PROFILES:
        return False, 'invalid_experiment_profile'
    if profile == 'safe':
        if lease is None:
            return True, None
        if lease < 0 or lease > MAX_LEASE_SECONDS:
            return False, 'lease_seconds_out_of_range'
        return True, None
    if lease is None or lease <= 0 or lease > MAX_LEASE_SECONDS:
        return False, 'lease_seconds_out_of_range'
    return True, None


def _experiment_arg_error_status(profile, lease, dry_run, arg_error):
    return {
        'schema': 1, 'tool': 'baremetal-dynfreq', 'mode': 'experiment',
        'shadow': False, 'dry_run': dry_run, 'tier': TIER_SAFE,
        'desired_tier': TIER_SAFE, 'reason': arg_error,
        'rollback_reason': arg_error, 'profile': profile,
        'experiment_profile': profile, 'lease_seconds': lease,
        'lease_remaining_s': 0.0, 'lease_expired': False,
        'caps': _caps_for(TIER_SAFE, cfg=SAFE_CONFIG),
        'experiment': {'active': False, 'profile': profile,
                       'lease_seconds': lease, 'remaining_s': 0.0,
                       'expired': False, 'rollback_reason': arg_error},
        'applied': None, 'transitions': [],
    }


def _experiment_safe_branch(root, status_path, args, lease, dry_run):
    if not dry_run:
        _remove_lease(_lease_path(root))
    controller = DynfreqController(
        root, low_load_threshold=args.low_load_seconds)
    sample = controller.sample(dt_s=0.0, carry_from_previous=False)
    evaluation = controller.evaluate(sample)
    applied = apply_caps(root, TIER_SAFE, SAFE_CONFIG, dry_run=dry_run)
    reason = 'EXPERIMENT_SAFE_REQUESTED'
    experiment = {'active': False, 'profile': 'safe',
                  'lease_seconds': lease, 'remaining_s': 0.0,
                  'expired': False, 'rollback_reason': reason}
    status = _build_status(
        sample, evaluation, TIER_SAFE, TIER_SAFE, reason, applied,
        'experiment', dry_run,
        [{'tier': TIER_SAFE, 'reason': reason}], args,
        caps_cfg=SAFE_CONFIG, experiment=experiment)
    if not dry_run:
        _atomic_write_json(status_path, status)
    _print_status(status)
    return 0


def _experiment_refusal_branch(root, status_path, args, profile, lease,
                               dry_run, controller, baseline_sample,
                               reason, experiment_extra=None, extra=None):
    applied = apply_caps(root, TIER_SAFE, SAFE_CONFIG, dry_run=dry_run)
    evaluation = controller.evaluate(baseline_sample)
    experiment = {'active': False, 'profile': profile,
                  'lease_seconds': lease, 'remaining_s': 0.0,
                  'expired': False, 'rollback_reason': reason,
                  'refused': True}
    if experiment_extra:
        experiment.update(experiment_extra)
    kwargs = {}
    if extra is not None:
        kwargs['extra'] = extra
    status = _build_status(
        baseline_sample, evaluation, TIER_SAFE, TIER_SAFE, reason,
        applied, 'experiment', dry_run,
        [{'tier': TIER_SAFE, 'reason': reason}], args,
        caps_cfg=SAFE_CONFIG, experiment=experiment, **kwargs)
    if not dry_run:
        _atomic_write_json(status_path, status)
    _print_status(status)
    return 1


def _experiment_dry_branch(root, status_path, args, profile, lease,
                           controller, baseline_sample, active_tier, cfg):
    applied = apply_caps(root, active_tier, cfg, dry_run=True)
    evaluation = controller.evaluate(baseline_sample)
    experiment = {'active': True, 'profile': profile,
                  'lease_seconds': lease, 'remaining_s': lease,
                  'expired': False, 'rollback_reason': None,
                  'dry_run': True}
    status = _build_status(
        baseline_sample, evaluation, active_tier, active_tier,
        'EXPERIMENT_DRY_RUN', applied, 'experiment', True,
        [{'tier': active_tier, 'reason': 'EXPERIMENT_DRY_RUN'}],
        args, caps_cfg=cfg, experiment=experiment)
    _print_status(status)
    return 0


def _experiment_apply_or_fallback(root, status_path, args, profile, lease,
                                  controller, baseline_sample, active_tier,
                                  cfg):
    applied = apply_caps(root, active_tier, cfg)
    if applied.get('ok'):
        return applied
    fallback = apply_caps(root, TIER_SAFE, SAFE_CONFIG)
    evaluation = controller.evaluate(baseline_sample)
    reason = 'APPLY_FAILED_FALLBACK_SAFE'
    experiment = {'active': False, 'profile': profile,
                  'lease_seconds': lease, 'remaining_s': 0.0,
                  'expired': False, 'rollback_reason': reason,
                  'attempt_errors': applied.get('errors', [])}
    status = _build_status(
        baseline_sample, evaluation, TIER_SAFE, TIER_SAFE, reason,
        fallback, 'experiment', False,
        [{'tier': TIER_SAFE, 'reason': reason}], args,
        caps_cfg=SAFE_CONFIG, experiment=experiment,
        extra={'attempt_errors': applied.get('errors', [])})
    _atomic_write_json(status_path, status)
    _print_status(status)
    return None


def _install_signal_handlers(handler):
    old_handlers = {}
    for name in ('SIGTERM', 'SIGINT'):
        sig = getattr(signal, name, None)
        if sig is None:
            continue
        try:
            old_handlers[sig] = signal.getsignal(sig)
            signal.signal(sig, handler)
        except (ValueError, OSError):
            pass
    return old_handlers


def _restore_signal_handlers(old_handlers):
    for sig, old in old_handlers.items():
        try:
            signal.signal(sig, old)
        except (ValueError, OSError):
            pass


def _experiment_start_lease_state(status_path, args, profile, lease,
                                  active_tier, cfg, started, deadline,
                                  controller, baseline_sample, applied,
                                  transitions):
    transitions.append({'tier': active_tier,
                        'reason': 'EXPERIMENT_LEASE_ACTIVE'})
    evaluation = controller.evaluate(baseline_sample)
    experiment = {
        'active': True, 'profile': profile,
        'lease_seconds': lease,
        'started_at_monotonic': round(started, 6),
        'expires_at_monotonic': round(deadline, 6),
        'remaining_s': round(max(0.0, deadline - started), 3),
        'expired': False, 'rollback_reason': None,
    }
    active_status = _build_status(
        baseline_sample, evaluation, active_tier, active_tier,
        'EXPERIMENT_LEASE_ACTIVE', applied, 'experiment', False,
        transitions, args, caps_cfg=cfg, experiment=experiment)
    _atomic_write_json(status_path, active_status)
    _print_status(active_status)
    return {
        'last_sample': baseline_sample, 'last_eval': evaluation,
        'experiment': experiment, 'transitions': transitions,
        'last_valid': started,
        'stale_limit': max(TELEMETRY_STALE_S, args.interval * 3.0),
        'diagnostics': [],
    }


def _experiment_take_sample(controller, sample_fn, now, started):
    if sample_fn is not None:
        return sample_fn()
    return controller.sample(
        dt_s=max(0.0, min(now - started, 60.0)),
        carry_from_previous=False)


def _experiment_core_valid(sample):
    return bool(
        sample.get('battery_present')
        and sample.get('thermal_ok')
        and sample.get('cpu_temp_c') is not None
        and sample.get('gpu_temp_c') is not None
        and sample.get('gpufaults_vec') is not None
        and sample.get('bcl_value') is not None)


def _experiment_stop_reason(stop):
    sig = stop['signal']
    return ('SIGNAL_SIGTERM'
            if sig == getattr(signal, 'SIGTERM', None)
            else 'SIGNAL_SIGINT'
            if sig == getattr(signal, 'SIGINT', None)
            else 'SIGNAL_%s' % sig)


def _experiment_monitor(controller, sample_fn, stop, clock, sleep,
                        started, deadline, baseline_vec, baseline_irq,
                        cfg, args, active_tier, status_path, state):
    state_transitions = state['transitions']
    experiment = state['experiment']
    last_valid = state['last_valid']
    stale_limit = state['stale_limit']
    reason = None
    while True:
        now = clock()
        if stop['signal'] is not None:
            reason = _experiment_stop_reason(stop)
            break
        if now >= deadline:
            reason = 'LEASE_EXPIRED'
            break
        try:
            sample = _experiment_take_sample(
                controller, sample_fn, now, started)
        except Exception as exc:  # noqa: BLE001 - watchdog rollback
            record_diagnostic(state['diagnostics'], 'dynfreq_experiment',
                              'sample', exc)
            reason = 'EXCEPTION_' + type(exc).__name__
            break
        state['last_sample'] = sample
        state['last_eval'] = controller.evaluate(sample)
        verdict = _experiment_watchdog(
            sample, baseline_vec, baseline_irq, cfg)
        if verdict is not None:
            reason = verdict
            break
        if _experiment_core_valid(sample):
            last_valid = now
        elif clock() - last_valid >= stale_limit:
            reason = 'TELEMETRY_STALE'
            break
        experiment['remaining_s'] = round(
            max(0.0, deadline - clock()), 3)
        active_status = _build_status(
            sample, state['last_eval'], active_tier, active_tier,
            'EXPERIMENT_LEASE_ACTIVE',
            {'tier': active_tier, 'ok': True, 'applied': True,
             'dry_run': False}, 'experiment', False,
            state_transitions, args, caps_cfg=cfg, experiment=experiment)
        _atomic_write_json(status_path, active_status)
        poll_s = min(max(0.05, args.interval), 0.2)
        delay = min(poll_s, max(0.0, deadline - clock()))
        if delay > 0:
            sleep(delay)
    state['last_valid'] = last_valid
    return reason


def _experiment_finish(root, status_path, args, reason, state):
    experiment = state['experiment']
    transitions = state['transitions']
    if reason is None:
        reason = 'LEASE_EXPIRED'
    try:
        rollback = apply_caps(root, TIER_SAFE, SAFE_CONFIG)
    except Exception as exc:  # noqa: BLE001
        record_diagnostic(state['diagnostics'], 'dynfreq_experiment',
                          'rollback', exc)
        rollback = {'tier': TIER_SAFE, 'ok': False, 'applied': False,
                    'dry_run': False, 'writes': [], 'readback': {},
                    'errors': [{'error': type(exc).__name__}]}
    transitions.append({'tier': TIER_SAFE, 'reason': reason})
    experiment.update(
        active=False, expired=(reason == 'LEASE_EXPIRED'),
        rollback_reason=reason, remaining_s=0.0)
    final_status = _build_status(
        state['last_sample'], state['last_eval'], TIER_SAFE, TIER_SAFE,
        reason, rollback, 'experiment', False, transitions, args,
        caps_cfg=SAFE_CONFIG, experiment=experiment)
    if state['diagnostics']:
        final_status['diagnostics'] = list(state['diagnostics'])
    _atomic_write_json(status_path, final_status)
    _print_status(final_status)


def run_experiment(root, status_path, args, *, clock=time.monotonic,
                   sleep=time.sleep, sample_fn=None):
    profile = args.experiment
    lease = float(getattr(args, 'lease_seconds', 0.0) or 0.0)
    dry_run = bool(args.dry_run)
    valid, arg_error = _experiment_args_valid(args)
    if not valid:
        status = _experiment_arg_error_status(
            profile, lease, dry_run, arg_error)
        _print_status(status)
        return 2
    if profile == 'safe':
        return _experiment_safe_branch(root, status_path, args, lease,
                                       dry_run)
    controller = DynfreqController(root,
                                   low_load_threshold=args.low_load_seconds)
    if sample_fn is not None:
        baseline_sample = sample_fn()
    else:
        baseline_sample = controller.sample(
            dt_s=0.0, carry_from_previous=False)
    refusal = _experiment_refusal_reason(baseline_sample)
    if refusal is not None:
        return _experiment_refusal_branch(
            root, status_path, args, profile, lease, dry_run,
            controller, baseline_sample, refusal)
    opp_errors, opp_tables = validate_profile_opp(root, profile)
    if opp_errors:
        return _experiment_refusal_branch(
            root, status_path, args, profile, lease, dry_run,
            controller, baseline_sample, 'OPP_VALIDATION_FAILED',
            experiment_extra={'opp_errors': opp_errors},
            extra={'opp_errors': opp_errors})
    cfg = EXPERIMENT_PROFILES[profile]
    active_tier = profile
    if dry_run:
        return _experiment_dry_branch(
            root, status_path, args, profile, lease, controller,
            baseline_sample, active_tier, cfg)
    baseline_vec = baseline_sample.get('gpufaults_vec')
    baseline_irq = baseline_sample.get('bcl_irq_counts')
    started = clock()
    deadline = started + lease
    lease_path = _lease_path(root)
    lease_record = _lease_record(profile, lease, started, deadline)
    if not _write_lease(root, lease_record):
        return _experiment_refusal_branch(
            root, status_path, args, profile, lease, dry_run,
            controller, baseline_sample, 'LEASE_WRITE_FAILED')
    stop = {'signal': None}
    old_handlers = {}

    def _handler(signum, frame):
        stop['signal'] = signum

    try:
        applied = _experiment_apply_or_fallback(
            root, status_path, args, profile, lease, controller,
            baseline_sample, active_tier, cfg)
        if applied is None:
            return 1
        old_handlers = _install_signal_handlers(_handler)
        transitions = []
        state = _experiment_start_lease_state(
            status_path, args, profile, lease, active_tier, cfg,
            started, deadline, controller, baseline_sample, applied,
            transitions)
        reason = None
        try:
            reason = _experiment_monitor(
                controller, sample_fn, stop, clock, sleep, started,
                deadline, baseline_vec, baseline_irq, cfg, args,
                active_tier, status_path, state)
        except BaseException as exc:  # noqa: BLE001 - always roll back SAFE
            record_diagnostic(state['diagnostics'], 'dynfreq_experiment',
                              'monitor', exc)
            if isinstance(exc, KeyboardInterrupt):
                reason = 'SIGNAL_SIGINT'
            else:
                reason = 'EXCEPTION_' + type(exc).__name__
        finally:
            _experiment_finish(root, status_path, args, reason, state)
            _restore_signal_handlers(old_handlers)
        return 0
    finally:
        _remove_lease(lease_path)
        _restore_signal_handlers(old_handlers)


def _daemon_current_lease(root, clock, dry_run):
    return _active_lease(root, clock(), cleanup=not dry_run)


def _daemon_yield_applied(dry_run):
    return {
        'tier': TIER_SAFE, 'ok': True, 'applied': False,
        'dry_run': bool(dry_run), 'writes': [], 'readback': {},
        'errors': [], 'yielded_to_lease': True,
    }


def _daemon_extra(lease):
    extra = {'daemon_yielded_to_lease': lease is not None}
    if lease is not None:
        extra['lease_owner'] = _lease_summary(lease)
    return extra


def _evaluation_reason(evaluation):
    proposed = evaluation.get('proposed_tier', TIER_SAFE)
    reason = evaluation['reason']
    if evaluation.get('hard_faults'):
        reason = evaluation['hard_faults'][0]
    elif proposed == TIER_SAFE:
        reason = 'SHADOW_SAFE_DEFAULT'
    return reason


def _daemon_thermal_extra(thermal_active, extra, transition):
    extra['thermal_active'] = bool(thermal_active)
    extra['thermal_tier'] = (TIER_THERMAL if thermal_active
                             else TIER_SAFE)
    extra['thermal_transition'] = transition
    extra['thermal_thresholds'] = {
        'step_down_cpu_c': THERMAL_STEP_DOWN_CPU_C,
        'step_down_gpu_c': THERMAL_STEP_DOWN_GPU_C,
        'recover_cpu_c': THERMAL_RECOVER_CPU_C,
        'recover_gpu_c': THERMAL_RECOVER_GPU_C,
    }
    return extra


def _daemon_startup(root, status_path, args, dry_run, controller, clock,
                    transitions):
    thermal_active = False
    if dry_run:
        return None, thermal_active
    startup_lease = _daemon_current_lease(root, clock, dry_run)
    sample = controller.sample(dt_s=0.0, carry_from_previous=False)
    evaluation = controller.evaluate(sample)
    if startup_lease is not None:
        reason = _evaluation_reason(evaluation)
        startup_applied = _daemon_yield_applied(dry_run)
        startup_tier = TIER_SAFE
        startup_cfg = SAFE_CONFIG
        startup_transition = 'LEASE_YIELD'
    else:
        thermal_active, startup_transition = thermal_step_decision(
            False, sample)
        startup_tier = TIER_THERMAL if thermal_active else TIER_SAFE
        startup_cfg = TIER_CONFIG[startup_tier]
        reason = ('THERMAL_STEP_DOWN' if thermal_active
                  else 'STARTUP_SAFE')
        startup_applied = apply_tier(root, startup_tier)
        if not startup_applied.get('ok'):
            reason = ('APPLY_THERMAL_FAILED' if thermal_active
                      else 'APPLY_SAFE_FAILED')
    startup_status = _build_status(
        sample, evaluation, startup_tier, startup_tier, reason,
        startup_applied, 'shadow', False,
        [{'tier': startup_tier, 'reason': reason}], args,
        caps_cfg=startup_cfg,
        extra=_daemon_thermal_extra(
            thermal_active, _daemon_extra(startup_lease),
            startup_transition))
    _atomic_write_json(status_path, startup_status)
    transitions.append({'tier': startup_tier, 'reason': reason})
    return startup_status, thermal_active


def _daemon_cycle_status(root, status_path, args, dry_run, controller,
                        clock, transitions, thermal_active, lease, sample,
                        evaluation):
    thermal_active, thermal_transition = thermal_step_decision(
        thermal_active, sample)
    base_tier = TIER_THERMAL if thermal_active else TIER_SAFE
    actual_tier = base_tier
    desired_tier = base_tier
    reason = _evaluation_reason(evaluation)
    if thermal_active:
        reason = 'THERMAL_COOL_ACTIVE'
    elif thermal_transition == 'THERMAL_RECOVER_SAFE':
        reason = 'THERMAL_RECOVER_SAFE'
    if lease is not None:
        actual_tier = TIER_SAFE
        desired_tier = TIER_SAFE
        applied = _daemon_yield_applied(dry_run)
        if not transitions or transitions[-1].get('reason') != reason:
            transitions.append({'tier': actual_tier, 'reason': reason})
        status = _build_status(
            sample, evaluation, actual_tier, desired_tier, reason,
            applied, 'shadow', bool(dry_run), transitions, args,
            caps_cfg=SAFE_CONFIG,
            extra=_daemon_thermal_extra(
                thermal_active, _daemon_extra(lease),
                thermal_transition))
        if dry_run:
            _print_status(status)
        else:
            _atomic_write_json(status_path, status)
        return thermal_active, status
    if dry_run:
        applied = apply_tier(root, actual_tier, dry_run=True)
        if (not transitions
                or transitions[-1].get('tier') != actual_tier
                or transitions[-1].get('reason') != reason):
            transitions.append({'tier': actual_tier, 'reason': reason})
        status = _build_status(
            sample, evaluation, actual_tier, desired_tier, reason,
            applied, 'shadow', True, transitions, args,
            caps_cfg=TIER_CONFIG[actual_tier],
            extra=_daemon_thermal_extra(
                thermal_active, _daemon_extra(None), thermal_transition))
        _print_status(status)
        return thermal_active, status
    applied = apply_tier(root, actual_tier)
    actual_reason = reason
    if not applied.get('ok'):
        actual_reason = ('APPLY_THERMAL_FAILED'
                         if actual_tier == TIER_THERMAL
                         else 'APPLY_SAFE_FAILED')
    if (not transitions
            or transitions[-1].get('tier') != actual_tier
            or transitions[-1].get('reason') != actual_reason):
        transitions.append({'tier': actual_tier,
                            'reason': actual_reason})
    status = _build_status(
        sample, evaluation, actual_tier, desired_tier,
        actual_reason, applied, 'shadow', False, transitions,
        args, caps_cfg=TIER_CONFIG[actual_tier],
        extra=_daemon_thermal_extra(
            thermal_active, _daemon_extra(None), thermal_transition))
    _atomic_write_json(status_path, status)
    return thermal_active, status


def _daemon_loop(root, status_path, args, dry_run, controller, clock,
                 stop_event, transitions, thermal_active, last_status):
    previous_time = None
    cycles = 0
    while not stop_event.is_set():
        now_mono = clock()
        if previous_time is None:
            dt_s = 0.0
        else:
            dt_s = max(0.0, min(now_mono - previous_time, 60.0))
        previous_time = now_mono
        lease = _daemon_current_lease(root, clock, dry_run)
        sample = controller.sample(dt_s=dt_s, carry_from_previous=False)
        evaluation = controller.evaluate(sample)
        thermal_active, status = _daemon_cycle_status(
            root, status_path, args, dry_run, controller, clock,
            transitions, thermal_active, lease, sample, evaluation)
        last_status = status
        cycles += 1
        if args.cycles and cycles >= args.cycles:
            break
        if stop_event.wait(args.interval):
            break
    return last_status, thermal_active


def _daemon_write_final(root, status_path, args, dry_run, clock,
                        transitions, last_status, exit_reason):
    final_lease = _daemon_current_lease(root, clock, dry_run)
    if final_lease is not None:
        rollback = _daemon_yield_applied(dry_run)
        yielded_final = True
    else:
        try:
            rollback = apply_tier(root, TIER_SAFE)
        except Exception as exc:  # noqa: BLE001
            log_diagnostic('dynfreq_daemon', 'rollback', exc)
            rollback = {
                'tier': TIER_SAFE, 'ok': False, 'applied': False,
                'dry_run': False, 'writes': [], 'readback': {},
                'errors': [{'error': type(exc).__name__}],
            }
        yielded_final = False
    final_transitions = list(transitions)
    final_transitions.append({'tier': TIER_SAFE, 'reason': exit_reason})
    base = dict(last_status) if isinstance(last_status, dict) else {}
    final_status = dict(base)
    final_status.update({
        'schema': 1, 'tool': 'baremetal-dynfreq', 'mode': 'shadow',
        'shadow': True, 'dry_run': False, 'tier': TIER_SAFE,
        'desired_tier': TIER_SAFE, 'reason': exit_reason,
        'exit_reason': exit_reason, 'pid': os.getpid(),
        'interval_s': args.interval,
        'caps': _caps_for(TIER_SAFE, cfg=SAFE_CONFIG),
        'applied': rollback,
        'final_rollback': rollback,
        'daemon_yielded_to_lease': yielded_final,
        'thermal_active': False,
        'thermal_tier': TIER_SAFE,
        'transitions': final_transitions[-100:],
    })
    if final_lease is not None:
        final_status['lease_owner'] = _lease_summary(final_lease)
    _atomic_write_json(status_path, final_status)


def run_daemon(root, status_path, args, *, clock=time.monotonic):
    stop_event = threading.Event()
    signal_state = {'signum': None}
    old_handlers = {}

    def _handler(signum, frame):
        signal_state['signum'] = signum
        stop_event.set()

    old_handlers = _install_signal_handlers(_handler)
    dry_run = bool(args.dry_run)
    controller = DynfreqController(root,
                                   low_load_threshold=args.low_load_seconds)
    transitions = []
    last_status = None
    exit_reason = 'CYCLES_COMPLETE'
    exit_code = 0
    try:
        last_status, thermal_active = _daemon_startup(
            root, status_path, args, dry_run, controller, clock,
            transitions)
        last_status, thermal_active = _daemon_loop(
            root, status_path, args, dry_run, controller, clock,
            stop_event, transitions, thermal_active, last_status)
    except BaseException as exc:  # noqa: BLE001
        log_diagnostic('dynfreq_daemon', 'run', exc)
        exit_reason = 'EXCEPTION_' + type(exc).__name__
        exit_code = 1
    finally:
        signum = signal_state.get('signum')
        if signum is not None:
            if signum == getattr(signal, 'SIGTERM', None):
                exit_reason = 'SIGNAL_SIGTERM'
            elif signum == getattr(signal, 'SIGINT', None):
                exit_reason = 'SIGNAL_SIGINT'
            else:
                exit_reason = 'SIGNAL_%s' % signum
        if not dry_run:
            _daemon_write_final(
                root, status_path, args, dry_run, clock,
                transitions, last_status, exit_reason)
        _restore_signal_handlers(old_handlers)
    return exit_code



def parse_args(argv):
    parser = argparse.ArgumentParser(
        prog='baremetal-dynfreq',
        description='dynamic CPU/GPU cap governor '
                    '(shadow safe-tier default + bounded experiment lease)')
    parser.add_argument('--profile', default=os.environ.get('BML_PROFILE'),
                        help='path to device.yaml (or BML_PROFILE)')
    parser.add_argument('--once', action='store_true',
                        help='sample once and write shadow SAFE status')
    parser.add_argument('--daemon', action='store_true',
                        help='run the shadow sampling loop until SIGTERM/SIGINT')
    parser.add_argument('--dry-run', action='store_true',
                        help='evaluate only; write zero files and zero sysfs')
    parser.add_argument('--root', '--sysfs-root', '--fixture-root',
                        dest='root', default=os.environ.get('BML_DYNFREQ_ROOT', '/'),
                        help='fixture root prefix (default: /)')
    parser.add_argument('--status', dest='status_path', default=None,
                        help='status JSON path override')
    parser.add_argument('--interval', type=float, default=DEFAULT_INTERVAL_S,
                        help='sampling interval seconds (default 1.0)')
    parser.add_argument('--cycles', type=int, default=0,
                        help='optional daemon cycle limit for offline tests')
    parser.add_argument('--low-load-seconds', type=float, default=LOW_LOAD_HOLD_S,
                        help='sustained low-load window before IDLE proposal (default 15)')
    parser.add_argument('--experiment', choices=sorted(EXPERIMENT_PROFILES),
                        default=None,
                        help='bounded experiment profile (default: shadow SAFE)')
    parser.add_argument('--lease-seconds', type=float, default=None,
                        help='experiment lease seconds (0 < N <= 300)')
    args = parser.parse_args(argv)
    if args.interval <= 0:
        parser.error('--interval must be > 0')
    if args.low_load_seconds < 0:
        parser.error('--low-load-seconds must be >= 0')
    if args.cycles < 0:
        parser.error('--cycles must be >= 0')
    if args.experiment is not None:
        ok, err = _experiment_args_valid(args)
        if not ok:
            parser.error('--experiment/--lease-seconds invalid: ' + err)
    elif args.lease_seconds is not None:
        parser.error('--lease-seconds requires --experiment')
    return args


def _prescan_profile(argv):
    for index, token in enumerate(argv):
        if token == '--profile' and index + 1 < len(argv):
            return argv[index + 1]
        if token.startswith('--profile='):
            return token.split('=', 1)[1]
    return os.environ.get('BML_PROFILE')


def main(argv=None):
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    profile_path = _prescan_profile(raw_argv)
    if not TIER_CONFIG and profile_path:
        try:
            from ..profile import load_profile
        except ImportError:
            from core.profile import load_profile
        configure_from_profile(load_profile(profile_path))
    if not TIER_CONFIG:
        sys.stderr.write('dynfreq: --profile or BML_PROFILE is required\n')
        return 2
    args = parse_args(raw_argv)
    root = args.root
    if args.status_path:
        status_path = args.status_path
    else:
        status_path = _root_join(root, STATUS_REL)
    try:
        if args.experiment is not None:
            return run_experiment(root, status_path, args)
        if args.daemon:
            return run_daemon(root, status_path, args)
        return run_once(root, status_path, args)
    except Exception as exc:  # noqa: BLE001 - never leave un-failed-closed
        log_diagnostic('dynfreq_main', 'main', exc)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
