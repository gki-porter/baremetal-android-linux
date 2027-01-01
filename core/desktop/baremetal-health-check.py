#!/usr/bin/env python3
"""Read-only system health snapshot (profile-aware, bounded full reads).

Strictly read-only: only opens existing status JSON files, ordinary
proc/sysfs telemetry listed below, and reads EVIOCGABS for the configured
stylus device.  It never reads raw charger registers, never polls
thermal_zone*/temp sensor files, and never writes sysfs, device nodes or
files.  Every section is fail-soft; output is either a human-readable table
or one JSON line (--json).

Bounded read hardening: each JSON status file is read with an explicit cap
(``json_limit_bytes`` for ordinary files, ``dynfreq_limit_bytes`` for the
larger dynfreq status).  A file that exceeds the cap is classified as
``too_large`` instead of being truncated and parsed as valid JSON.
"""
import argparse
import json
import os
import re
import struct
import sys
import time
from pathlib import Path

try:
    from core.diagnostics import exception_diagnostic
except ImportError:
    def exception_diagnostic(stage, op, exc=None, detail=None):
        return {'stage': stage, 'op': op,
                'exc_type': type(exc).__name__ if exc is not None else 'None',
                'detail': '' if detail is None else str(detail)[:160]}

try:
    import fcntl
except ImportError:  # host unit tests inject a fake fcntl module
    fcntl = None

PROC_UPTIME = 'proc/uptime'
PROC_OSRELEASE = 'proc/sys/kernel/osrelease'
PROC_MEMINFO = 'proc/meminfo'
VHP_ONLINE = 'run/baremetal-linux/vhp-online.json'
ZRAM_MM_STAT = 'sys/block/zram0/mm_stat'
DYNFREQ_STATUS = 'run/baremetal-linux/dynfreq-status.json'
CPUFREQ_POLICIES = ('policy0', 'policy6')
CPUFREQ_KEYS = ('scaling_max_freq', 'scaling_cur_freq')
KGSL_FILES = ('gpuclk', 'max_gpuclk')
KGSL_BASE = 'sys/class/kgsl/kgsl-3d0'
BCL_IRQ_KEYS = ('bcl-lvl0', 'bcl-lvl1', 'bcl-lvl2')
RETURN_REASON = 'run/baremetal-linux/return-reason.json'
BOOT_AUTOSTART_PATHS = (
    'run/baremetal-linux/sensors-boot-autostart.json',
    'run/baremetal-linux/sensors-boot-autostart-alt.json',
)
PROCESS_NAMES = ('kwin_wayland', 'plasmashell', 'maliit-keyboard',
                 'fcitx5')
PEN_NAME = 'touch_pen'
ABS_X = 0x00
ABS_Y = 0x01
ABSINFO_FMT = '=6i'
ABSINFO_SIZE = struct.calcsize(ABSINFO_FMT)
ABSINFO_FIELDS = ('value', 'minimum', 'maximum', 'fuzz', 'flat',
                  'resolution')

JSON_LIMIT_BYTES = 65536
DYNFREQ_LIMIT_BYTES = 1024 * 1024


def configure_from_profile(profile):
    """Apply desktop health-check settings from a validated DeviceProfile."""
    global PEN_NAME, PROCESS_NAMES, CPUFREQ_POLICIES, KGSL_BASE
    global DYNFREQ_STATUS, KGSL_FILES, JSON_LIMIT_BYTES, DYNFREQ_LIMIT_BYTES
    section = profile.section("desktop").get("health_check")
    if not isinstance(section, dict):
        raise ValueError("missing desktop.health_check")
    PEN_NAME = section["pen_name"]
    PROCESS_NAMES = tuple(section["processes"])
    CPUFREQ_POLICIES = tuple(section["cpufreq_policies"])
    KGSL_BASE = section["kgsl_base"]
    DYNFREQ_STATUS = section["dynfreq_status_rel"]
    JSON_LIMIT_BYTES = int(section["json_limit_bytes"])
    DYNFREQ_LIMIT_BYTES = int(section["dynfreq_limit_bytes"])
    runtime_dir = profile.get("power.runtime_dir")
    if isinstance(runtime_dir, str) and runtime_dir.startswith("/run/"):
        rel = runtime_dir.lstrip("/")
        # Keep the generic status files anchored beside the configured runtime.
        if not DYNFREQ_STATUS.startswith(rel + "/"):
            DYNFREQ_STATUS = rel + "/dynfreq-status.json"
    return {"pen_name": PEN_NAME, "json_limit_bytes": JSON_LIMIT_BYTES,
            "dynfreq_limit_bytes": DYNFREQ_LIMIT_BYTES}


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


def _read_text(path, limit=65536):
    """Best-effort bounded UTF-8 read; never writes or follows a final symlink."""
    path = Path(path)
    for attempt in range(5):
        try:
            if path.is_symlink() or not path.is_file():
                return None
            with path.open('r', encoding='utf-8', errors='replace') as stream:
                return stream.read(limit)
        except PermissionError:
            if attempt >= 4:
                return None
            time.sleep(0.002)
        except OSError:
            return None
    return None


def _rp(root, rel):
    return Path(root) / rel


def _parse_int(text):
    if text is None:
        return None
    raw = text.strip()
    if not raw:
        return None
    try:
        return int(raw, 10)
    except ValueError:
        try:
            return int(raw, 16)
        except ValueError:
            return None


def _json_section(root, rel):
    limit = (DYNFREQ_LIMIT_BYTES if rel == DYNFREQ_STATUS
             else JSON_LIMIT_BYTES)
    text = _read_text(_rp(root, rel), limit=limit + 1)
    if text is None:
        return {'status': 'missing', 'path': rel, 'data': None}
    if len(text) > limit:
        return {'status': 'too_large', 'path': rel, 'data': None}
    try:
        data = json.loads(text)
    except ValueError:
        return {'status': 'invalid_json', 'path': rel, 'data': None}
    return {'status': 'ok', 'path': rel, 'data': data}


def _kernel(root):
    uptime_text = _read_text(_rp(root, PROC_UPTIME))
    uptime = None
    if uptime_text is not None:
        fields = uptime_text.split()
        try:
            value = float(fields[0])
            uptime = value if value == value else None
        except (IndexError, ValueError):
            uptime = None
    release = _read_text(_rp(root, PROC_OSRELEASE))
    if release is not None:
        release = release.strip()[:200] or None
    return {'uptime_seconds': uptime, 'release': release}


def _memory(root):
    text = _read_text(_rp(root, PROC_MEMINFO))
    keys = ('MemTotal', 'MemAvailable', 'SwapFree', 'Shmem')
    result = {key + '_kB': None for key in keys}
    result['available_fields'] = []
    if text is None:
        result['status'] = 'missing'
        return result
    pattern = re.compile(r'^([A-Za-z0-9_()]+):\s+([0-9]+)\s*kB\s*$')
    for line in text.splitlines():
        match = pattern.match(line.strip())
        if not match:
            continue
        name, value = match.group(1), int(match.group(2))
        if name in keys:
            result[name + '_kB'] = value
            if name not in result['available_fields']:
                result['available_fields'].append(name)
    result['status'] = 'ok'
    return result


def _zram_mm_stat(root):
    text = _read_text(_rp(root, ZRAM_MM_STAT))
    if text is None:
        return {'status': 'missing', 'path': ZRAM_MM_STAT, 'values': None}
    values = []
    for item in text.split():
        try:
            values.append(int(item, 10))
        except ValueError:
            values.append(item)
    return {'status': 'ok', 'path': ZRAM_MM_STAT, 'values': values}


def _cpufreq(root):
    result = {}
    for policy in CPUFREQ_POLICIES:
        entry = {}
        for key in CPUFREQ_KEYS:
            rel = 'sys/devices/system/cpu/cpufreq/%s/%s' % (policy, key)
            entry[key] = _parse_int(_read_text(_rp(root, rel)))
        result[policy] = entry
    return result


def parse_gpufaults(raw):
    """Parse the kgsl 8-counter gpufaults vector (never silently swallow bad data)."""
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
    return values, sum(values), None


def _kgsl(root):
    result = {}
    for name in KGSL_FILES:
        rel = KGSL_BASE + '/' + name
        result[name] = _parse_int(_read_text(_rp(root, rel)))
    rel = KGSL_BASE + '/gpufaults'
    raw = _read_text(_rp(root, rel), limit=4096)
    vec, total, err = parse_gpufaults(raw)
    result['gpufaults_vec'] = vec
    result['gpufaults_total'] = total
    result['gpufaults_error'] = err
    result['gpufaults_raw'] = raw
    result['gpufaults'] = total
    return result


def _bcl_interrupts(root):
    counts = {key: None for key in BCL_IRQ_KEYS}
    names = []
    text = _read_text(_rp(root, 'proc/interrupts'), limit=524288)
    if text is None:
        return {'status': 'missing', 'counts': counts, 'names': names,
                'error': 'interrupts_missing'}
    matched = False
    for line in text.splitlines():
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
                counts[key] = (0 if counts[key] is None else counts[key]) + sum(numbers)
                if name not in names:
                    names.append(name)
    return {'status': 'ok' if matched else 'missing_lines',
            'counts': counts, 'names': names,
            'error': None if matched else 'bcl_irq_lines_missing'}


def _bcl(root):
    raw = _read_text(_rp(root, 'proc/bcl'), limit=4096)
    value = None
    if raw:
        match = re.search(r'[-+]?\d+', raw)
        if match:
            candidate = _parse_int(match.group(0))
            if candidate is not None and candidate >= 0:
                value = candidate
    irq = _bcl_interrupts(root)
    return {
        'reset_err_code': value,
        'proc_bcl_exists': raw is not None,
        'irq_counts': irq['counts'],
        'irq_names': irq['names'],
        'irq_status': irq['status'],
        'irq_error': irq['error'],
    }


def _cms_psy_present(root):
    return bool(_rp(root, 'sys/class/power_supply/cms').is_dir())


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
        match = re.search(r'[-+]?(?:\d+(?:\.\d*)?|\.\d+)', text)
        if not match:
            return None, 'unparseable'
        return int(float(match.group(0))), None


def _lmh_stats(root):
    root = Path(root)
    candidates = []
    for base_rel, mode in (('sys/devices/platform/soc', 'soc-lmh-stats'),
                           ('sys/bus/platform/devices', 'platform-lmh'),
                           ('sys/kernel', 'kernel-lmh')):
        base = root / base_rel
        try:
            names = sorted(p.name for p in base.iterdir()) if base.is_dir() else []
        except OSError:
            names = []
        for name in names:
            lowered = name.casefold()
            if mode == 'soc-lmh-stats' and 'lmh' not in lowered:
                continue
            if mode == 'platform-lmh' and 'lmh' not in lowered:
                continue
            if mode == 'kernel-lmh' and not lowered.startswith('lmh_stats_'):
                continue
            path = base / name
            if path.is_dir():
                if path not in candidates:
                    candidates.append(path)
    domains = {}
    missing = []
    found = False
    for path in candidates:
        rel = path.relative_to(root).as_posix()
        domain = {'path': rel, 'status': 'ok',
                  'dcvsh_freq_limit': None,
                  'dcvsh_freq_limit_residency': None, 'errors': []}
        for field in ('dcvsh_freq_limit', 'dcvsh_freq_limit_residency'):
            raw = _read_text(path / field, limit=256)
            value, err = _parse_lmh_value(raw)
            domain[field] = value
            if err is not None:
                domain['errors'].append(field + ':' + err)
                missing.append(rel + '/' + field)
            else:
                found = True
        if domain['dcvsh_freq_limit'] is None and \
                domain['dcvsh_freq_limit_residency'] is None:
            domain['status'] = 'missing'
        elif domain['errors']:
            domain['status'] = 'partial'
        domains[path.name] = domain
    if not domains or not found:
        status, verification = 'missing', 'unverified'
    elif missing:
        status, verification = 'partial', 'unverified'
    else:
        status, verification = 'ok', 'verified'
    return {
        'status': status,
        'verification': verification,
        'state': status + '/' + verification,
        'domains': domains,
        'dcvsh_freq_limit': {
            name: item.get('dcvsh_freq_limit')
            for name, item in domains.items()},
        'dcvsh_freq_limit_residency': {
            name: item.get('dcvsh_freq_limit_residency')
            for name, item in domains.items()},
        'missing': missing,
    }


def _cooling(root):
    directory = _rp(root, 'sys/class/thermal')
    devices = []
    active = []
    try:
        entries = sorted(directory.glob('cooling_device*'))
    except OSError:
        entries = []
    for entry in entries:
        try:
            if not entry.is_dir():
                continue
        except OSError:
            continue
        ctype_raw = _read_text(entry / 'type', limit=200)
        ctype = ctype_raw.strip() if ctype_raw else None
        cur = _parse_int(_read_text(entry / 'cur_state', limit=64))
        max_state = _parse_int(_read_text(entry / 'max_state', limit=64))
        row = {'device': entry.name, 'type': ctype,
               'cur_state': cur, 'max_state': max_state}
        devices.append(row)
        if isinstance(cur, int) and cur > 0:
            active.append(dict(row))
    return {'status': 'ok' if devices else 'missing',
            'count': len(devices), 'devices': devices, 'active': active}


def _thermal_bindings(root):
    """Read-only zone topology: type and cdev*_trip_point names only (no temp)."""
    directory = _rp(root, 'sys/class/thermal')
    zones = []
    bindings = []
    try:
        entries = sorted(directory.glob('thermal_zone*'))
    except OSError:
        entries = []
    for entry in entries:
        try:
            if not entry.is_dir():
                continue
        except OSError:
            continue
        ztype_raw = _read_text(entry / 'type', limit=200)
        ztype = ztype_raw.strip() if ztype_raw else None
        zone_bindings = []
        try:
            leaves = sorted(p.name for p in entry.glob('cdev*_trip_point'))
        except OSError:
            leaves = []
        for leaf in leaves:
            raw = _read_text(entry / leaf, limit=64)
            value = _parse_int(raw)
            row = {'zone': entry.name, 'type': ztype, 'file': leaf,
                   'trip_point': value if value is not None else raw}
            zone_bindings.append(row)
            bindings.append(row)
        zones.append({'zone': entry.name, 'type': ztype,
                      'bindings': zone_bindings,
                      'binding_count': len(zone_bindings)})
    return {'zone_count': len(zones), 'zones': zones,
            'bindings': bindings, 'binding_count': len(bindings)}


def _dynfreq_summary(section):
    if not isinstance(section, dict) or section.get('status') != 'ok':
        return {'status': section.get('status') if isinstance(section, dict) else 'missing',
                'tier': None, 'mode': None, 'lease': None}
    data = section.get('data')
    if not isinstance(data, dict):
        return {'status': 'invalid', 'tier': None, 'mode': None, 'lease': None}
    experiment = data.get('experiment')
    if not isinstance(experiment, dict):
        experiment = {}
    return {
        'status': 'ok',
        'tier': data.get('tier'),
        'mode': data.get('mode'),
        'shadow': data.get('shadow'),
        'shadow_proposed_tier': data.get('shadow_proposed_tier'),
        'reason': data.get('reason'),
        'profile': (data.get('experiment_profile') or
                    experiment.get('profile') or data.get('profile')),
        'lease_seconds': (data.get('lease_seconds')
                          if data.get('lease_seconds') is not None
                          else experiment.get('lease_seconds')),
        'lease_remaining_s': (data.get('lease_remaining_s')
                              if data.get('lease_remaining_s') is not None
                              else experiment.get('remaining_s')),
        'lease_expired': (data.get('lease_expired')
                          if data.get('lease_expired') is not None
                          else experiment.get('expired')),
        'rollback_reason': (data.get('rollback_reason') or
                            experiment.get('rollback_reason')),
        'experiment': experiment,
    }


def _match_process(entry, found, self_pid):
    """Match /proc/<pid> by comm, then by argv for loader-launched binaries.

    hexagonrpcd is launched through Debian's ld-linux-aarch64.so.1, so
    /proc/<pid>/comm is truncated to 'ld-linux-aarch6'.  argv basenames
    are matched for loader invocations while self and grep are skipped.
    """
    if int(entry.name) == self_pid:
        return None
    comm = _read_text(entry / 'comm', limit=128)
    if comm is not None:
        name = comm.strip()
        if name in found:
            return name
    raw = _read_text(entry / 'cmdline', limit=4096)
    if not raw:
        return None
    argv = [part.strip() for part in raw.split('\x00') if part.strip()]
    if not argv:
        return None
    exe = os.path.basename(argv[0])
    if exe in ('grep', 'egrep', 'fgrep', 'rg', 'pgrep'):
        return None
    if exe in found:
        return exe
    if exe.startswith('ld-linux') or exe.startswith('ld-musl'):
        for arg in argv[1:]:
            base = os.path.basename(arg)
            if base in found:
                return base
    return None


def _processes(root):
    found = {name: [] for name in PROCESS_NAMES}
    proc = _rp(root, 'proc')
    try:
        entries = sorted(proc.iterdir()) if proc.is_dir() else []
    except OSError:
        entries = []
    self_pid = os.getpid()
    for entry in entries:
        if not entry.name.isdigit():
            continue
        name = _match_process(entry, found, self_pid)
        if name is not None:
            found[name].append(int(entry.name))
    return {name: {'running': bool(pids), 'pids': pids}
            for name, pids in found.items()}


def _boot_autostart(root):
    for rel in BOOT_AUTOSTART_PATHS:
        text = _read_text(_rp(root, rel))
        if text is None:
            continue
        try:
            data = json.loads(text)
        except ValueError:
            return {'status': 'invalid_json', 'path': rel, 'data': None}
        return {'status': 'ok', 'path': rel, 'data': data}
    return {'status': 'missing', 'path': None, 'data': None}


def eviocgabs(axis):
    return ((2 << 30) | (ABSINFO_SIZE << 16) | (0x45 << 8) |
            (0x40 + axis))


def _read_absinfo(node, axis):
    if fcntl is None:
        raise OSError('fcntl_unavailable')
    flags = (os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0) |
             getattr(os, 'O_CLOEXEC', 0))
    fd = os.open(str(node), flags)
    try:
        buf = bytearray(ABSINFO_SIZE)
        fcntl.ioctl(fd, eviocgabs(axis), buf, True)
        fields = struct.unpack(ABSINFO_FMT, buf)
        return dict(zip(ABSINFO_FIELDS, fields))
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _pen(root):
    record = {'name': PEN_NAME, 'status': 'absent', 'event': None,
              'node': None, 'axes': {}}
    input_dir = _rp(root, 'sys/class/input')
    try:
        entries = sorted(input_dir.glob('event*'))
    except OSError:
        entries = []
    node = None
    event = None
    for entry in entries:
        name_text = _read_text(entry / 'device/name', limit=200)
        if name_text is not None and name_text.strip() == PEN_NAME:
            event = entry.name
            node = _rp(root, 'dev/input/' + entry.name)
            break
    if event is None or node is None:
        return record
    record.update(event=event, node=str(node))
    if not node.exists():
        record['status'] = 'node_missing'
        return record
    errors = []
    for axis in (ABS_X, ABS_Y):
        label = 'ABS_X' if axis == ABS_X else 'ABS_Y'
        try:
            record['axes'][label] = _read_absinfo(node, axis)
        except Exception as exc:  # noqa: BLE001 - telemetry is fail-soft
            record['axes'][label] = {'error': type(exc).__name__}
            record.setdefault('diagnostics', []).append(
                exception_diagnostic('health_check', 'read_absinfo:' + label,
                                     exc))
            errors.append(label + ':' + type(exc).__name__)
    record['status'] = 'ok' if not errors else 'error'
    if errors:
        record['errors'] = errors
    return record


def collect(root):
    root = Path(root)
    kgsl = _kgsl(root)
    bcl = _bcl(root)
    cms_present = _cms_psy_present(root)
    lmh_stats = _lmh_stats(root)
    cooling = _cooling(root)
    bindings = _thermal_bindings(root)
    dynfreq = _json_section(root, DYNFREQ_STATUS)
    dynfreq_summary = _dynfreq_summary(dynfreq)
    bcl_delta = None
    if isinstance(dynfreq.get('data'), dict):
        candidate = dynfreq['data'].get('bcl_irq_delta')
        if isinstance(candidate, int) and not isinstance(candidate, bool):
            bcl_delta = candidate
    snapshot = {
        'schema': 1,
        'tool': 'baremetal-health-check',
        'read_only': True,
        'root': str(root),
        'kernel': _kernel(root),
        'memory': _memory(root),
        'vhp_online': _json_section(root, VHP_ONLINE),
        'zram0_mm_stat': _zram_mm_stat(root),
        'dynfreq': dynfreq,
        'dynfreq_summary': dynfreq_summary,
        'cpufreq': _cpufreq(root),
        'kgsl': kgsl,
        'gpufaults_vec': kgsl.get('gpufaults_vec'),
        'gpufaults_total': kgsl.get('gpufaults_total'),
        'gpufaults_error': kgsl.get('gpufaults_error'),
        'bcl': bcl,
        'bcl_irq_counts': bcl.get('irq_counts'),
        'bcl_irq_delta': bcl_delta,
        'cms_psy_present': cms_present,
        'lmh_stats': lmh_stats,
        'cooling_devices': cooling,
        'thermal_bindings': bindings,
        'return_reason': _json_section(root, RETURN_REASON),
        'processes': _processes(root),
        'boot_autostart': _boot_autostart(root),
        'pen': _pen(root),
    }
    return snapshot


def _format_duration(seconds):
    if not isinstance(seconds, (int, float)) or isinstance(seconds, bool):
        return '不可用'
    total = max(0, int(seconds))
    days, rem = divmod(total, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    return '%.1f s（%dd %02dh %02dm %02ds）' % (
        float(seconds), days, hours, minutes, secs)


def _format_kb(kb):
    if not isinstance(kb, int) or isinstance(kb, bool):
        return '不可用'
    return '%.2f GiB（%d kB）' % (kb / (1024.0 * 1024.0), kb)


def _compact(data):
    if data is None:
        return '不可用'
    try:
        return json.dumps(data, sort_keys=True, ensure_ascii=False,
                          separators=(',', ':'))[:400]
    except (TypeError, ValueError):
        return str(data)[:400]


def _format_dynfreq(section):
    if not isinstance(section, dict) or section.get('status') != 'ok':
        status = section.get('status') if isinstance(section, dict) else None
        return status or '不可用'
    data = section.get('data')
    if not isinstance(data, dict):
        return _compact(data)
    def field(key, default=None):
        raw = data.get(key)
        if raw is None:
            raw = default
        if raw is None:
            return '不可用'
        if isinstance(raw, bool):
            return 'true' if raw else 'false'
        return str(raw)
    experiment = data.get('experiment')
    if not isinstance(experiment, dict):
        experiment = {}
    parts = [
        'tier=%s' % field('tier'),
        'cpu_temp_c=%s' % field('cpu_temp_c'),
        'gpu_temp_c=%s' % field('gpu_temp_c'),
        'bcl_value=%s' % field('bcl_value'),
        'battery_present=%s' % field('battery_present'),
        'mode=%s' % field('mode', 'shadow'),
        'shadow_proposed_tier=%s' % field('shadow_proposed_tier'),
    ]
    profile = data.get('experiment_profile') or experiment.get('profile')
    if profile is not None:
        parts.append('profile=%s' % profile)
    lease_seconds = data.get('lease_seconds')
    if lease_seconds is None:
        lease_seconds = experiment.get('lease_seconds')
    if lease_seconds is not None:
        parts.append('lease_seconds=%s' % lease_seconds)
    remaining = data.get('lease_remaining_s')
    if remaining is None:
        remaining = experiment.get('remaining_s')
    if remaining is not None:
        parts.append('lease_remaining_s=%s' % remaining)
    expired = data.get('lease_expired')
    if expired is None:
        expired = experiment.get('expired')
    if expired is not None:
        parts.append('lease_expired=%s' % ('true' if expired else 'false'))
    rollback = data.get('rollback_reason') or experiment.get('rollback_reason')
    if rollback:
        parts.append('rollback_reason=%s' % rollback)
    return ', '.join(parts)


def format_human(snapshot):
    rows = []
    kernel = snapshot.get('kernel', {})
    rows.append(('运行时间', _format_duration(
        kernel.get('uptime_seconds'))))
    rows.append(('内核版本', str(kernel.get('release') or '不可用')))
    memory = snapshot.get('memory', {})
    rows.append(('内存', '总 %s / 可用 %s / Swap 空闲 %s / Shmem %s' % (
        _format_kb(memory.get('MemTotal_kB')),
        _format_kb(memory.get('MemAvailable_kB')),
        _format_kb(memory.get('SwapFree_kB')),
        _format_kb(memory.get('Shmem_kB')))))
    for key, label in (('vhp_online', 'VHP 在线状态'),
                       ('dynfreq', '动态调频状态'),
                       ('return_reason', '返回原因')):
        section = snapshot.get(key, {})
        if key == 'dynfreq':
            detail = _format_dynfreq(section)
        else:
            status = section.get('status')
            detail = (_compact(section.get('data'))
                      if status == 'ok' else status)
        rows.append((label, detail or '不可用'))
    zram = snapshot.get('zram0_mm_stat', {})
    if zram.get('status') == 'ok' and isinstance(zram.get('values'), list):
        zram_text = ' '.join(str(v) for v in zram['values'])
    else:
        zram_text = str(zram.get('status') or '不可用')
    rows.append(('ZRAM mm_stat', zram_text[:400]))
    cpufreq = snapshot.get('cpufreq', {})
    for policy in CPUFREQ_POLICIES:
        entry = cpufreq.get(policy, {})
        rows.append(('CPU %s' % policy, 'max=%s cur=%s' % (
            entry.get('scaling_max_freq'), entry.get('scaling_cur_freq'))))
    kgsl = snapshot.get('kgsl', {})
    faults_vec = kgsl.get('gpufaults_vec')
    rows.append(('KGSL GPU', 'gpuclk=%s max=%s gpufaults_vec=%s gpufaults_total=%s%s' % (
        kgsl.get('gpuclk'), kgsl.get('max_gpuclk'), faults_vec,
        kgsl.get('gpufaults_total'),
        (' error=' + str(kgsl.get('gpufaults_error'))
         if kgsl.get('gpufaults_error') else ''))))
    bcl = snapshot.get('bcl', {})
    rows.append(('BCL 实时 IRQ', 'bcl_irq_counts=%s bcl_irq_status=%s reset_err_code=%s' % (
        _compact(bcl.get('irq_counts')), bcl.get('irq_status'),
        bcl.get('reset_err_code'))))
    rows.append(('CMS 电源', 'cms_psy_present=%s' % (
        'true' if snapshot.get('cms_psy_present') else 'false')))
    rows.append(('LMH 统计', 'lmh_stats=%s' % _compact(snapshot.get('lmh_stats'))))
    cooling = snapshot.get('cooling_devices', {})
    rows.append(('冷却设备', 'cooling_count=%s active=%s' % (
        cooling.get('count'), _compact(cooling.get('active')))))
    bindings = snapshot.get('thermal_bindings', {})
    rows.append(('热区绑定', 'thermal_bindings=%s zones=%s' % (
        bindings.get('binding_count'), bindings.get('zone_count'))))
    boot = snapshot.get('boot_autostart', {})
    rows.append(('D3 传感器自启', '%s %s' % (
        boot.get('path') or '路径缺失', boot.get('status') or '未知')))
    processes = snapshot.get('processes', {})
    proc_parts = []
    for name in PROCESS_NAMES:
        item = processes.get(name, {})
        if item.get('running'):
            proc_parts.append('%s=运行(%s)' % (
                name, ','.join(str(p) for p in item.get('pids', []))))
        else:
            proc_parts.append('%s=未运行' % name)
    rows.append(('进程状态', '；'.join(proc_parts)))
    pen = snapshot.get('pen', {})
    if pen.get('status') == 'ok':
        axes = pen.get('axes', {})
        pen_text = '%s %s ABS_X res=%s ABS_Y res=%s' % (
            pen.get('event'), pen.get('node'),
            (axes.get('ABS_X') or {}).get('resolution'),
            (axes.get('ABS_Y') or {}).get('resolution'))
    else:
        pen_text = '%s%s' % (
            pen.get('status') or '未知',
            (' ' + pen.get('event')) if pen.get('event') else '')
    rows.append(('主动笔分辨率', pen_text))
    lines = ['系统体检（只读）', '=' * 28]
    for label, value in rows:
        lines.append('%-14s %s' % (label, value))
    lines.append('提示：本工具仅只读采集状态，不执行任何写入或重启操作。')
    return '\n'.join(lines)


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description='Read-only system health snapshot (no device writes).')
    parser.add_argument('--root', default='/')
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--profile', default=None)
    args = parser.parse_args(argv)
    return Path(args.root), bool(args.json)


def _prescan_profile(argv):
    for index, token in enumerate(argv):
        if token == '--profile' and index + 1 < len(argv):
            return argv[index + 1]
        if token.startswith('--profile='):
            return token.split('=', 1)[1]
    return os.environ.get('BML_PROFILE')


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    profile_path = _prescan_profile(argv)
    if profile_path:
        try:
            from ..profile import load_profile
        except ImportError:
            from core.profile import load_profile
        configure_from_profile(load_profile(profile_path))
    else:
        configure_from_env()
    try:
        root, as_json = parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2
    try:
        snapshot = collect(root)
    except Exception as exc:  # noqa: BLE001 - telemetry is fail-soft
        snapshot = {'schema': 1, 'tool': 'baremetal-health-check',
                    'read_only': True, 'root': str(root),
                    'error': type(exc).__name__,
                    'diagnostics': [exception_diagnostic(
                        'health_check', 'collect', exc)]}
    if as_json:
        sys.stdout.write(json.dumps(snapshot, sort_keys=True,
                                    ensure_ascii=False) + '\n')
    else:
        sys.stdout.write(format_human(snapshot) + '\n')
    sys.stdout.flush()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())