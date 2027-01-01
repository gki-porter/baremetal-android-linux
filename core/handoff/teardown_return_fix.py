"""Verified safe-return teardown and handoff-receipt framework.

Import is inert.  Manual-return mode keeps the full relative teardown budget
even after the soft timer, and the cleanup-proof helpers record only bounded,
sanitized evidence (never raw boot ids, argv or payload text).  Paths and
timer values are configurable through ``configure_from_profile``.
"""
from contextlib import contextmanager
from pathlib import Path
import errno
import json
import os
import re
import signal
import stat
import subprocess
import time

try:
    from core.diagnostics import exception_diagnostic, record_diagnostic
except ImportError:  # pragma: no cover - packaged layout fallback
    def exception_diagnostic(stage, op, exc=None, detail=None):
        return {'stage': str(stage), 'op': str(op),
                'exc_type': type(exc).__name__ if exc is not None else 'None',
                'detail': '' if detail is None else str(detail)[:160]}

    def record_diagnostic(sink, stage, op, exc=None, detail=None):
        entry = exception_diagnostic(stage, op, exc, detail)
        if isinstance(sink, list):
            sink.append(entry)
        return entry

REASONS = {'session_complete', 'debug_cutoff', 'local_return_request',
           'power_long_press', 'telemetry_missing', 'battery_threshold',
           'thermal_telemetry_missing', 'thermal_zone_critical', 'stage2_failure'}


def receipt_uptime_limit(ops):
    """Soft timer for the timed contract; unbounded for explicit manual mode."""
    timers = getattr(ops, 'timers', None)
    if getattr(timers, 'manual_return', False):
        return float('inf')
    return float(_timer('soft', 2280))


def teardown_deadline(ops, budget, timed_cap):
    """rev: manual mode keeps the full relative budget after 2280 s."""
    now = ops.clock()
    timers = getattr(ops, 'timers', None)
    if getattr(timers, 'manual_return', False):
        return now + max(0.0, float(budget))
    return min(now + max(0.0, float(budget)), timed_cap)


RETURN_HANDOFF_NAMES = ('return-intent.json', 'return-progress.json',
                        'return-final.json')
RETURN_HANDOFF_PATHS = ('/run/' + 'bml-return' + '-{attempt}-{boot}',
                        '/proc/1/root/run/' + 'bml-return' + '-{attempt}-{boot}')
M3_MOUNT_CANDIDATES = ('/mnt/m3-persist', '/mnt/alpine/mnt/m3-persist',
                       '/proc/1/root/mnt/m3-persist')

TIMERS = {'cutoff': 1400, 'session': 1450, 'stable': 600,
          'soft': 2280, 'hard': 2400, 'manual_hard': 86400}
HANDOFF_PREFIX = 'bml-return'
ALPINE_PREFIX = 'mnt/alpine'
RETURN_RUN_REL = 'run/baremetal-linux'


def configure_from_profile(profile):
    """Apply handoff paths, timers and namespace prefixes from profile."""
    global TIMERS, RETURN_REASON_DIR, RETURN_FAILURE_DIR, RETURN_REASON_PMSG
    global ZRAM_STATE_DIR, ZRAM_TEARDOWN_BUDGET, M3_DATA_MOUNT
    global HANDOFF_PREFIX, ALPINE_PREFIX, RETURN_RUN_REL
    section = profile.section("handoff")
    TIMERS = dict(section["timers"])
    RETURN_REASON_DIR = Path(section["return_reason_dir"])
    RETURN_FAILURE_DIR = RETURN_REASON_DIR
    RETURN_REASON_PMSG = Path(section["pmsg_path"])
    ZRAM_STATE_DIR = Path(section["zram_state_dir"])
    M3_DATA_MOUNT = section["m3_data_mount"]
    HANDOFF_PREFIX = section["handoff_prefix"]
    ALPINE_PREFIX = section["alpine_prefix"]
    runtime = profile.get("power.runtime_dir")
    if isinstance(runtime, str) and runtime.startswith("/run/"):
        RETURN_RUN_REL = runtime.lstrip("/")
    return {"timers": dict(TIMERS), "runtime_rel": RETURN_RUN_REL}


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


def _timer(name, default=None):
    value = TIMERS.get(name, default)
    if value is None:
        raise ValueError("timer_missing:" + str(name))
    return value


def handoff_dir(window):
    explicit = getattr(window, 'return_handoff_dir', None)
    marker = getattr(window, 'marker', '')
    boot = getattr(window, 'boot_pin', '')
    if not isinstance(marker, str) or not re.fullmatch('[A-Za-z0-9_-]{1,40}', marker):
        raise ValueError('handoff_identity')
    if not isinstance(boot, str) or not re.fullmatch('[0-9a-f]{16}', boot):
        raise ValueError('handoff_identity')
    if explicit is not None:
        return Path(explicit)
    root = Path(getattr(window, 'pid1_root', '/proc/1/root'))
    return root/'run'/(HANDOFF_PREFIX+'-'+marker+'-'+boot)


def _handoff_scalar_ok(value):
    if value is None or type(value) in (bool, int, float):
        return True
    return type(value) is str and len(value) <= 256


def validate_handoff_record(window, name, record):
    check(name in RETURN_HANDOFF_NAMES, 'handoff_name')
    check(isinstance(record, dict), 'handoff_object')
    check(record.get('schema') == 1 and type(record.get('schema')) is int,
          'handoff_schema')
    check(record.get('attempt') == window.marker, 'handoff_attempt')
    check(record.get('boot_sha16') == window.boot_pin, 'handoff_boot')
    check(record.get('reason') == 'local_return_request', 'handoff_reason')
    for key, value in record.items():
        good = _handoff_scalar_ok(value)
        if type(value) is list:
            good = all(_handoff_scalar_ok(item) for item in value)
        check(type(key) is str and good, 'handoff_field')
    text = json.dumps(record, sort_keys=True)
    check(re.search(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}',
                    text, re.I) is None, 'handoff_raw_identifier')
    if name == 'return-final.json':
        for key in ('verified_local_request', 'same_boot', 'same_attempt',
                    'helper_exited', 'services_stopped',
                    'owned_mounts_gone', 'loop_detached',
                    'original_home_restored', 'home_unmounted',
                    'm3_unmounted', 'owned_dm_gone',
                    'cleanup_codes_verified', 'zram_clean'):
            check(type(record.get(key)) is bool, 'handoff_final_bool:' + key)
        for key in ('m3_cleanup_rc', 'dm_cleanup_rc', 'helper_rc'):
            value = record.get(key)
            check(value is None or (type(value) is int and 0 <= value <= 255),
                  'handoff_final_code:' + key)
    return record


def write_handoff_receipt(window, name, record):
    """Atomic same-directory RAM receipt; rejects symlinks and replay."""
    validate_handoff_record(window, name, record)
    directory = handoff_dir(window)
    check(not directory.is_symlink() and directory.is_dir(),
          'handoff_directory')
    target = directory/name
    check(not target.is_symlink() and not target.exists(),
          'handoff_receipt_replay')
    payload = (json.dumps(record, sort_keys=True, allow_nan=False) + '\n').encode('utf-8')
    temp = directory/('.%s.%d.tmp' % (name, os.getpid()))
    check(not temp.is_symlink(), 'handoff_temp_symlink')
    flags = (os.O_WRONLY | os.O_CREAT | os.O_EXCL |
             getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_CLOEXEC', 0))
    fd = os.open(temp, flags, 0o600)
    try:
        with os.fdopen(fd, 'wb') as out:
            out.write(payload)
            out.flush()
            os.fsync(out.fileno())
    except BaseException:
        try:
            temp.unlink()
        except OSError:
            pass
        raise
    if target.is_symlink() or target.exists():
        try:
            temp.unlink()
        except OSError:
            pass
        raise ValueError('handoff_receipt_replay')
    os.replace(temp, target)
    try:
        dfd = os.open(directory, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0))
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass
    return target


def parse_helper_cleanup_log(window=None):
    explicit = getattr(window, 'helper_log_path', None) if window is not None else None
    path = Path(explicit) if explicit is not None else Path('/proc/1/root/tmp/baremetal-return-host.log')
    result = {'m3_cleanup_rc': None, 'dm_cleanup_rc': None}
    try:
        if path.is_symlink() or not path.is_file():
            return result
        data = path.read_text(encoding='utf-8', errors='replace')[-1048576:]
    except OSError:
        return result
    for line in data.splitlines():
        m = re.search(r'BML_SAFE_RETURN\s+m3_cleanup_rc=([0-9]{1,3})\b', line)
        if m and 0 <= int(m.group(1)) <= 255:
            result['m3_cleanup_rc'] = int(m.group(1))
        m = re.search(r'BML_SAFE_RETURN\s+dm_cleanup_rc=([0-9]{1,3})\b', line)
        if m and 0 <= int(m.group(1)) <= 255:
            result['dm_cleanup_rc'] = int(m.group(1))
    return result


def handoff_mount_targets(window):
    return sorted({str(target) for target, _identity in getattr(window, 'owned', [])})
# rev: optional daily zram teardown is journaled before home_hold, but a
# failure must never trap the device: unmounts and the original helper still run.
ZRAM_STATE_DIR = Path('/run/baremetal-linux/zram')
ZRAM_TEARDOWN_BUDGET = 30.0


class SafetyReturn(ValueError):
    def __init__(self, reason):
        if reason not in REASONS:
            raise ValueError('return_reason')
        self.reason = reason
        super().__init__(reason)



def _diagnose(window, stage, op, exc, detail=None):
    entry = exception_diagnostic(stage, op, exc, detail=detail)
    try:
        sink = getattr(window, 'diagnostics', None)
        if not isinstance(sink, list):
            sink = []
            setattr(window, 'diagnostics', sink)
        sink.append(entry)
    except (AttributeError, TypeError):
        pass
    return entry


def check(ok, code):
    if not ok:
        raise ValueError(code)


def zram_state_clean(result):
    """True when this boot owns no active zram; an owned release must read back zero.

    A foreign active swap is never adopted and therefore is not our failure; the
    result still records it for evidence.
    """
    if not isinstance(result, dict) or result.get('ok') is not True:
        return False
    if result.get('owned') is False:
        return True
    if result.get('owned') is True:
        return result.get('active') is not True and result.get('reset') is True
    return False


def compact_zram_result(result):
    if not isinstance(result, dict):
        return {'ok': False, 'reason': 'missing_result'}
    keys = ('ok', 'owned', 'active', 'reset', 'status', 'reason', 'command_rc')
    return {key: result.get(key) for key in keys if key in result}


def error_summary(exc, command=None):
    # Whitelist semantics only. Never serialize argv/stderr/exception free text.
    code = exc.args[0] if isinstance(exc, ValueError) and exc.args else None
    known = {'owned_mount_changed', 'unmount_readback', 'loop_still_attached',
             'home_changed', 'home_move_readback', 'kde_processes_busy',
             'return_boot_changed', 'receipt_boot_changed', 'native_command_failed',
             'safe_return_pin', 'receipt_not_persistent', 'original_home_not_restored',
             'owned_mount_remains', 'submount_changed', 'mount_tree_cycle'}
    result = {'error': code if code in known else type(exc).__name__}
    if isinstance(exc, OSError):
        result['errno'] = exc.errno
    if isinstance(command, dict):
        rc = command.get('rc')
        if type(rc) is int:
            result['command_rc'] = rc
        result['busy_hint'] = bool(re.search(r'busy|EBUSY', str(command.get('err', '')), re.I))
    return result


def compact_safety_verdict(verdict, *, max_names=4):
    """Persist only counts and a small name sample for large thermal snapshots."""
    if not isinstance(verdict, dict) or not isinstance(verdict.get('thermal'), dict):
        return {'available': False}
    thermal = verdict['thermal']
    warning, critical = thermal.get('warning_zones', []), thermal.get('critical_zones', [])
    reasons = verdict.get('reasons', [])
    return {'safe_to_continue': bool(verdict.get('safe_to_continue')),
            'return_required': bool(verdict.get('return_required')),
            'valid_zone_count': int(thermal.get('valid_zone_count', 0)),
            'warning_zone_count': len(warning), 'critical_zone_count': len(critical),
            'warning_zone_sample': [str(x)[:48] for x in warning[:max_names]],
            'critical_zone_sample': [str(x)[:48] for x in critical[:max_names]],
            'reason_codes': sorted({str(x.get('code', 'unknown'))[:48]
                                    for x in reasons if isinstance(x, dict)})[:4]}


RETURN_REASON_DIR = Path('/run/baremetal-linux')
RETURN_REASON_PMSG = Path('/dev/pmsg0')


def _return_evidence_enabled(window):
    """Native-only by default; tests opt in with window.return_evidence."""
    explicit = getattr(window, 'return_evidence', None)
    if explicit is not None:
        return bool(explicit)
    try:
        return Path('/proc/1/root/m3-mount-existing.py').is_file()
    except OSError:
        return False


def persist_return_reason(window, reason):
    """rev: write the exact return reason BEFORE destroying anything.

    Three bounded, fail-soft carriers:
      1. /run/baremetal-linux/return-reason.json (atomic tmp+replace) for a live
         host read while the native OS is still up;
      2. one BML_RETURN_REASON line on /dev/pmsg0 when present (survives reset);
      3. append-only /root/kde-return-<marker>.jsonl on the persistent ext4.
    No raw boot id/UUID is written: only the existing sha16 boot pin.
    """
    record = {'schema': 1, 'reason': reason,
              'up': round(float(window.ops.clock()), 3),
              'boot_sha16': window.boot_pin, 'attempt': window.marker,
              'kwin': getattr(window, 'last_kwin_alive', None),
              'safety': compact_safety_verdict(
                  getattr(window, 'safety_status', {}) or {})}
    line = json.dumps(record, sort_keys=True)
    written = {'json': False, 'pmsg': False, 'jsonl': False}
    if not _return_evidence_enabled(window):
        return {'record': record, 'written': written, 'line': line}
    directory = Path(getattr(window, 'return_reason_dir', RETURN_REASON_DIR))
    home = Path(getattr(window, 'persistent_home', '/root'))
    try:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        path = directory/'return-reason.json'
        if not path.is_symlink() and not path.parent.is_symlink():
            part = path.with_name(path.name+'.tmp')
            if not part.is_symlink():
                part.write_text(line+'\n', encoding='utf-8')
                os.replace(part, path)
                written['json'] = True
    except OSError:
        pass
    try:
        pmsg = Path(getattr(window, 'pmsg_path', RETURN_REASON_PMSG))
        if pmsg.exists() and not pmsg.is_symlink():
            with pmsg.open('wb') as stream:
                stream.write(('BML_RETURN_REASON '+line+'\n').encode('utf-8'))
            written['pmsg'] = True
    except OSError:
        pass
    try:
        path = home/('kde-return-'+window.marker+'.jsonl')
        with path.open('a', encoding='utf-8') as stream:
            stream.write(line+'\n')
        written['jsonl'] = True
    except OSError:
        pass
    return {'record': record, 'written': written, 'line': line}


RETURN_FAILURE_DIR = Path('/run/baremetal-linux')
M3_DATA_MOUNT = '/mnt/m3-persist'
M3_DATA_DEVICE = '/dev/mapper/m3_data_rw'


def persist_return_failure(window, reason, exc):
    """rev (RCA-1419S): record why the original helper did not reboot.

    A failed helper leaves the initrd (and dropbear) alive with the panel dark;
    without this record the only trace is ``STAGE2_DIAG`` on a console nobody
    sees.  The write is atomic and fail-soft, and it serializes only the
    whitelisted error summary (never argv, paths or payload text).
    """
    try:
        now = round(float(window.ops.clock()), 3)
    except Exception as exc:  # noqa: BLE001 - evidence only
        _diagnose(window, 'handoff', 'persist_return_failure_clock', exc)
        now = None
    record = {'schema': 1, 'stage': 'original_helper',
              'reason': str(reason)[:64], 'up': now,
              'boot_sha16': getattr(window, 'boot_pin', None),
              'attempt': getattr(window, 'marker', None),
              'error': error_summary(
                  exc, getattr(getattr(window, 'ops', None), 'last_cmd_fail', None))}
    written = False
    try:
        directory = Path(getattr(window, 'return_reason_dir', RETURN_FAILURE_DIR))
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        path = directory/'return-failure.json'
        if not path.is_symlink() and not path.parent.is_symlink():
            part = path.with_name(path.name+'.tmp')
            if not part.is_symlink():
                part.write_text(json.dumps(record, sort_keys=True)+'\n',
                                encoding='utf-8')
                os.replace(part, path)
                written = True
    except OSError:
        pass
    record['written'] = written
    return record


def holder_summary(kde, proc=Path('/proc')):
    """Bounded path-reference hints only; never paths, PID identities or payloads.

    This is diagnostic, not authority to signal processes. Namespace aliases,
    inaccessible entries and deleted paths mean zero hints is NOT proof of idle.
    """
    result = {'root': 0, 'cwd': 0, 'fd': 0, 'map_files': 0, 'unreadable': 0,
              'scan_bounded': True}
    prefix = str(kde).rstrip('/') + '/'
    try:
        from itertools import islice
        processes = islice(proc.iterdir(), 4096)
        for item in processes:
            if not item.name.isdecimal():
                continue
            for name in ('root', 'cwd', 'fd', 'map_files'):
                try:
                    links = [item/name] if name in ('root', 'cwd') else islice((item/name).iterdir(), 256)
                    for link in links:
                        try:
                            target = os.readlink(link)
                            if target == str(kde) or target.startswith(prefix):
                                result[name] += 1
                        except OSError:
                            result['unreadable'] += 1
                except OSError:
                    result['unreadable'] += 1
    except OSError:
        result['unreadable'] += 1
    return result


class Journal:
    def __init__(self, window):
        self.w = window
        self.index = 0
        self.directory = window.receipt_path.with_name(window.receipt_path.name + '.steps')
        window.ops.persistent(window.receipt_path.parent)
        self.directory.mkdir(mode=0o700)  # Refuse replay and symlink directories.

    def emit(self, phase, state, **summary):
        self.index += 1
        data = dict(schema=1, step=self.index, phase=phase, state=state,
                    attempt=self.w.marker, boot_sha16=self.w.boot_pin,
                    uptime_monotonic=self.w.ops.clock(), **summary)
        self.w.ops.receipt(self.directory / ('%03d.json' % self.index), data)

    @contextmanager
    def step(self, phase):
        self.emit(phase, 'begin')
        self.w.ops.last_cmd_fail = None
        try:
            yield
        except BaseException as exc:
            self.emit(phase, 'failed', holders=holder_summary(self.w.kde),
                      **error_summary(exc, self.w.ops.last_cmd_fail))
            raise
        else:
            self.emit(phase, 'ok')


def stop_daily_volkey(pidfile=None, proc=Path('/proc'), *,
                     clock=time.monotonic, sleep=time.sleep, budget=2.0):
    if pidfile is None:
        pidfile = RETURN_REASON_DIR/'volkey.pid'
    """Stop only the pidfile-owned volkey listener before PipeWire teardown."""
    path = Path(pidfile)
    if path.is_symlink():
        raise ValueError('volkey_pidfile_symlink')
    try:
        row = __import__('json').loads(path.read_text())
        pid, ticks = row.get('pid'), row.get('start_ticks')
        if type(pid) is not int or type(ticks) is not int or pid <= 1 or ticks <= 0:
            raise ValueError('volkey_pidfile_invalid')
        proc_path = Path(proc)/str(pid)
        raw = (proc_path/'stat').read_text(encoding='ascii')
        actual_ticks = int(raw[raw.rindex(')')+2:].split()[19])
        argv = [x.decode(errors='replace') for x in (proc_path/'cmdline').read_bytes().split(b'\0') if x]
        if actual_ticks != ticks:
            path.unlink()
            return {'ok': True, 'reason': 'pid_reused'}
        if not (len(argv) >= 5 and Path(argv[0]).name.startswith('python') and
                any(Path(arg).name == 'volkey_fix.py' for arg in argv) and 'listen' in argv and '--execute' in argv):
            raise ValueError('volkey_process_identity')
        descriptor = os.pidfd_open(pid, 0)
        try:
            # pidfd targets the captured task; verify its start ticks again before signaling.
            raw = (proc_path/'stat').read_text(encoding='ascii')
            current_ticks = int(raw[raw.rindex(')')+2:].split()[19])
            current_argv = [x.decode(errors='replace') for x in (proc_path/'cmdline').read_bytes().split(b'\0') if x]
            if current_ticks != ticks:
                return {'ok': True, 'reason': 'pid_reused'}
            if not (len(current_argv) >= 5 and Path(current_argv[0]).name.startswith('python') and
                    any(Path(arg).name == 'volkey_fix.py' for arg in current_argv) and
                    'listen' in current_argv and '--execute' in current_argv):
                raise ValueError('volkey_process_identity')
            signal.pidfd_send_signal(descriptor, signal.SIGTERM)
            end = clock()+min(2.0, budget)
            while clock() < end:
                try:
                    current = (proc_path/'stat').read_text(encoding='ascii')
                    if int(current[current.rindex(')')+2:].split()[19]) != ticks:
                        break
                except OSError:
                    break
                sleep(min(.05, max(0, end-clock())))
            else:
                raise ValueError('volkey_stop_timeout')
        finally:
            os.close(descriptor)
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        return {'ok': True, 'reason': 'stopped'}
    except FileNotFoundError:
        return {'ok': True, 'reason': 'absent'}


def stop_wifi_gate_waiter(window, *, proc=Path('/proc'), clock=time.monotonic,
                          sleep=time.sleep, budget=2.0):
    """Stop only nm_wifi_fix.py --wait-scan recorded under the KDE runtime."""
    path = Path(window.kde)/RETURN_RUN_REL/'wifi-gate-waiter.pid'
    if path.is_symlink():
        raise ValueError('wifi_waiter_pidfile_symlink')
    try:
        row = __import__('json').loads(path.read_text())
        pid, ticks = row.get('pid'), row.get('start_ticks')
        if type(pid) is not int or type(ticks) is not int or pid <= 1 or ticks <= 0:
            raise ValueError('wifi_waiter_pidfile_invalid')
        proc_path = Path(proc)/str(pid)
        raw = (proc_path/'stat').read_text(encoding='ascii')
        current_ticks = int(raw[raw.rindex(')')+2:].split()[19])
        argv = [x.decode(errors='replace') for x in (proc_path/'cmdline').read_bytes().split(b'\0') if x]
        owned = (len(argv) >= 3 and Path(argv[0]).name.startswith('python') and
                 any(Path(arg).name == 'nm_wifi_fix.py' for arg in argv) and '--wait-scan' in argv)
        if current_ticks != ticks:
            path.unlink()
            return {'ok': True, 'reason': 'pid_reused'}
        if not owned:
            raise ValueError('wifi_waiter_process_identity')
        descriptor = os.pidfd_open(pid, 0)
        try:
            raw = (proc_path/'stat').read_text(encoding='ascii')
            current_ticks = int(raw[raw.rindex(')')+2:].split()[19])
            current_argv = [x.decode(errors='replace') for x in (proc_path/'cmdline').read_bytes().split(b'\0') if x]
            if current_ticks != ticks:
                return {'ok': True, 'reason': 'pid_reused'}
            if not (len(current_argv) >= 3 and Path(current_argv[0]).name.startswith('python') and
                    any(Path(arg).name == 'nm_wifi_fix.py' for arg in current_argv) and
                    '--wait-scan' in current_argv):
                raise ValueError('wifi_waiter_process_identity')
            signal.pidfd_send_signal(descriptor, signal.SIGTERM)
            end = clock()+min(2.0, budget)
            while clock() < end:
                try:
                    current = (proc_path/'stat').read_text(encoding='ascii')
                    if int(current[current.rindex(')')+2:].split()[19]) != ticks:
                        break
                except OSError:
                    break
                sleep(min(.05, max(0, end-clock())))
            else:
                raise ValueError('wifi_waiter_stop_timeout')
        finally:
            os.close(descriptor)
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        return {'ok': True, 'reason': 'stopped'}
    except FileNotFoundError:
        return {'ok': True, 'reason': 'absent'}


def stop_owned(window, journal, *, kill=os.kill, sleep=time.sleep):
    """No legacy PID-file script: its bare PID kills lack start-tick checks.

    Root-inode + start-ticks ownership includes manual chroot PipeWire/network
    daemons. Unknown cwd/fd/mmap holders remain a refusal, never global pkill.
    """
    ops = window.ops
    if not window.overlay_active:
        return
    # This listener can issue pactl calls, so retire it before generic process,
    # PipeWire, and audio teardown. A missing/invalid pidfile is diagnostics,
    # not authority to abort the whole return before the helper.
    try:
        wifi_waiter = stop_wifi_gate_waiter(window)
    except (OSError, ValueError) as exc:
        wifi_waiter = {'ok': False, 'reason': error_summary(exc).get('error', 'wifi_waiter_error')}
    journal.emit('wifi_waiter_stop', 'ok' if wifi_waiter['ok'] else 'failed', reason=wifi_waiter['reason'])
    try:
        volkey = stop_daily_volkey()
    except (OSError, ValueError) as exc:
        volkey = {'ok': False, 'reason': error_summary(exc).get('error', 'volkey_error')}
    journal.emit('volkey_stop', 'ok' if volkey['ok'] else 'failed', reason=volkey['reason'])
    for sig, budget in ((signal.SIGTERM, 8), (getattr(signal, "SIGKILL", 9), 2)):
        targets = ops.processes(window.kde)
        journal.emit('services_signal', 'begin', signal=int(sig), owned_count=len(targets))
        for pid, ticks in targets.items():
            if ops.processes(window.kde).get(pid) == ticks:
                try:
                    kill(pid, sig)
                except ProcessLookupError:
                    pass
        end = teardown_deadline(ops, budget, _timer('soft', 2280) - 1)
        while ops.processes(window.kde) and ops.clock() < end:
            sleep(min(.1, max(0, end-ops.clock())))
        if not ops.processes(window.kde):
            return
    check(not ops.processes(window.kde), 'kde_processes_busy')


def release_owned_touch(window):
    # Only the foreground owner registered by launch/supervise; no process search.
    keys = vars(window).get('power_keys')
    if keys is None:
        return {'ok': True, 'released': True}
    status = keys.release_touch()
    error = keys.last_screen_error
    if error in {'touch_ungrab_failed', 'touch_inhibit_failed',
                 'touch_inhibit_unavailable', 'touch_inhibit_failed_restore_failed',
                 'touch_inhibit_unavailable_restore_failed'}:
        status = dict(status, last_screen_error=error)
    return status


def stop_bt_gate(window, *, pidfile=None,
                 proc=Path('/proc'), clock=None, sleep=time.sleep, budget=17.0,
                 cap=2278.0):
    if pidfile is None:
        pidfile = RETURN_REASON_DIR/'bt-gate.pid'
    """Stop only the verified earlier observed gate before generic chroot cleanup.

    One pidfd SIGTERM, never SIGKILL; the evidence pidfile is never unlinked.
    """
    path = Path(pidfile)
    clock = clock or window.ops.clock
    # earlier observed: the gate also watches a stopfile so a lost SIGTERM delivery
    # cannot leave the 540 s holder running past KDE teardown. Derive it from
    # the pidfile so HOST tests never write into the real /run namespace.
    stop_marker = path.parent/'bt-gate.stop'
    try:
        stop_marker.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        stop_marker.write_text('stop up=%s\n' % clock(), encoding='ascii')
    except OSError:
        pass
    if path.is_symlink():
        return {'ok': False, 'reason': 'pidfile_symlink'}
    try:
        row = json.loads(path.read_text(encoding='ascii'))
    except FileNotFoundError:
        return {'ok': True, 'reason': 'absent'}
    except (OSError, ValueError):
        return {'ok': False, 'reason': 'pidfile_invalid'}
    pid, start = row.get('pid'), row.get('start_ticks')
    if type(pid) is not int or type(start) is not int or pid <= 1 or start <= 0:
        return {'ok': False, 'reason': 'pidfile_invalid'}
    proc_path = Path(proc)/str(pid)
    def current_ticks():
        raw = (proc_path/'stat').read_text(encoding='ascii')
        return int(raw[raw.rindex(')')+2:].split()[19])
    try:
        if current_ticks() != start:
            return {'ok': True, 'reason': 'pid_reused'}
        argv = [x.decode('utf-8', 'replace') for x in
                (proc_path/'cmdline').read_bytes().split(b'\0') if x]
    except (OSError, ValueError, IndexError):
        return {'ok': True, 'reason': 'already_exited'}
    if not (len(argv) >= 3 and Path(argv[0]).name.startswith('python') and
            any(Path(arg).name in ('bt_gate_service.py', 'bt_kde_fix.py') for arg in argv)):
        return {'ok': False, 'reason': 'process_identity'}
    descriptor = os.pidfd_open(pid, 0)
    try:
        try:
            if current_ticks() != start:
                return {'ok': True, 'reason': 'pid_reused'}
        except (OSError, ValueError, IndexError):
            return {'ok': True, 'reason': 'already_exited'}
        signal.pidfd_send_signal(descriptor, signal.SIGTERM)
        ops = getattr(window, 'ops', None)
        timers = getattr(ops, 'timers', None)
        if getattr(timers, 'manual_return', False):
            end = clock()+max(0.0, float(budget))
        else:
            end = min(clock()+max(0.0, float(budget)), cap)
        while clock() < end:
            try:
                if current_ticks() != start:
                    return {'ok': True, 'reason': 'stopped'}
            except (OSError, ValueError, IndexError):
                return {'ok': True, 'reason': 'stopped'}
            sleep(min(0.05, max(0.0, end-clock())))
        return {'ok': False, 'reason': 'stop_timeout'}
    finally:
        os.close(descriptor)


def _mount_unescape(raw):
    return re.sub(r'\\([0-7]{3})',
                  lambda match: chr(int(match.group(1), 8)), raw)


def _all_mountpoints(path='/proc/self/mounts'):
    """rev: every mount point from /proc/self/mounts (fail-soft)."""
    points = []
    try:
        with open(path, 'r', encoding='utf-8', errors='replace') as handle:
            for line in handle:
                fields = line.split()
                if len(fields) >= 2:
                    points.append(_mount_unescape(fields[1]))
    except OSError:
        return []
    return points


def _umount_soft(path, *, runner=None):
    """Try umount, then a lazy umount; never raise."""
    runner = runner or subprocess.run
    for argv in (['umount', path], ['umount', '-l', path]):
        try:
            done = runner(argv, stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                          text=True, timeout=10, cwd='/')
        except (OSError, subprocess.SubprocessError):
            continue
        if getattr(done, 'returncode', 1) == 0:
            return True
    return False


def _dm_remove(name='m3_data_rw', control='/dev/mapper/control'):
    """Best-effort DM_DEV_REMOVE for the optional data mapper (fail-soft)."""
    import struct
    try:
        import fcntl
    except ImportError:
        return {'ok': False, 'reason': 'fcntl_unavailable'}
    request = (3 << 30) | (312 << 16) | (0xfd << 8) | 0x04
    header = struct.pack('<III III i I I I Q 128s 129s 7s',
                         4, 0, 0, 312, 312, 0, 0, 0, 0, 0, 0,
                         name.encode('utf-8'), b'', b'')
    if len(header) != 312:
        return {'ok': False, 'reason': 'dm_ioctl_size'}
    try:
        descriptor = os.open(control, os.O_RDWR | os.O_CLOEXEC)
    except OSError as exc:
        return {'ok': False, 'errno': exc.errno}
    try:
        fcntl.ioctl(descriptor, request, bytearray(header), True)
        return {'ok': True}
    except OSError as exc:
        return {'ok': False, 'errno': exc.errno}
    finally:
        os.close(descriptor)


def release_return_mounts(window, *, mounts_reader=None, umount=None,
                          dm_remove=None, device=M3_DATA_DEVICE):
    """rev: drop Debian chroot submounts before the original helper.

    r315p1d731l returned rc=3 because tmp/xdg, dev/pts, dev/shm, dev, proc and
    sys stayed mounted below <kde>/root/debian-arm64, keeping the m3_home_rw
    bind busy.  Strictly-under-<kde>/root points are unmounted deepest path
    first, then /mnt/m3-data, then the mapper.  Every action is fail-soft.
    """
    mounts_reader = mounts_reader or _all_mountpoints
    umount = umount or _umount_soft
    dm_remove = dm_remove or _dm_remove
    result = {'ok': True, 'unmounted': [], 'failed': [], 'diagnostics': []}
    try:
        points = list(mounts_reader())
    except BaseException as exc:
        record_diagnostic(result['diagnostics'], 'handoff',
                          'release_return_mounts.read', exc)
        points = []
    prefix = (Path(window.kde)/'root').as_posix().rstrip('/') + '/'
    subtree = sorted({point for point in points
                      if point.startswith(prefix)
                      and point.rstrip(os.sep) != prefix.rstrip(os.sep)},
                     key=len, reverse=True)
    attempted = []
    for point in subtree:
        attempted.append(point)
        if umount(point):
            result['unmounted'].append(point)
        else:
            result['failed'].append(point)
    if M3_DATA_MOUNT in points:
        attempted.append(M3_DATA_MOUNT)
        if umount(M3_DATA_MOUNT):
            result['unmounted'].append(M3_DATA_MOUNT)
        else:
            result['failed'].append(M3_DATA_MOUNT)
    # rev: lazy umount (or a replaced mount) is not proof of release.
    try:
        remaining = set(mounts_reader())
    except BaseException as exc:
        record_diagnostic(result['diagnostics'], 'handoff',
                          'release_return_mounts.readback', exc)
        remaining = set(attempted)
    still_mounted = [point for point in attempted if point in remaining]
    if still_mounted:
        result['still_mounted'] = still_mounted
        for point in still_mounted:
            if point not in result['failed']:
                result['failed'].append(point)
    if os.path.lexists(device):
        removed = dm_remove()
        result['dm_remove'] = removed
        dm_present = os.path.lexists(device)
        if dm_present:
            try:
                for node in Path('/sys/block').glob('dm-*/dm/name'):
                    try:
                        if node.read_text(encoding='ascii').strip() == 'm3_data_rw':
                            dm_present = True
                            break
                    except OSError:
                        continue
            except OSError:
                pass
        result['dm_gone'] = not dm_present
        if (not isinstance(removed, dict) or not removed.get('ok')
                or dm_present):
            result['failed'].append('dm_remove')
    else:
        result['dm_gone'] = True
    if result['failed']:
        result['ok'] = False
    return result


class _TeardownRun:
    def __init__(self, window, reason, *, journal_factory=Journal,
                 stopper=stop_owned, zram=None):
        self.w = window
        self.ops = window.ops
        self.reason = reason
        self.journal_factory = journal_factory
        self.stopper = stopper
        self.zram_override = zram
        self.failures = []
        self.handoff = {'intent': None, 'progress': None, 'final': None}
        self.proof = {}
        self.j = None
        self.reason_record = None
        self.detached = None
        self.services_stopped = False
        self.services_quiesced = False
        self.nm_synced = False
        self.owned_processes_remaining = None
        self.zram_status = None
        self.zram_clean = True
        self.local_normal = False

    def _prepare(self):
        w, ops = self.w, self.ops
        w.return_switch_ready = False
        check(self.reason in REASONS, 'return_reason')
        check(not w.return_started, 'return_already_attempted')
        w.return_started = True
        w.return_finished = False
        ops.guard = None
        check(ops.boot() == w.boot_pin, 'return_boot_changed')
        self.j = self.journal_factory(w)
        self.reason_record = persist_return_reason(w, self.reason)
        self.emit('return_reason', 'persisted',
                  evidence=self.reason_record['written'])

    def emit(self, phase, state, **summary):
        summary.setdefault('reason', self.reason)
        summary.setdefault('safety',
                           self.reason_record['record']['safety'])
        try:
            self.j.emit(phase, state, **summary)
        except BaseException as exc:
            _diagnose(self.w, 'teardown', 'journal_emit:' + str(phase), exc)
            self.failures.append({
                'phase': phase, 'state': state,
                'error': error_summary(exc).get('error',
                                                type(exc).__name__)})

    def step(self, phase, action, *, critical=False):
        self.emit(phase, 'begin')
        try:
            value = action()
        except BaseException as exc:
            summary = error_summary(exc, getattr(self.ops, 'last_cmd_fail',
                                                None))
            try:
                summary['holders'] = holder_summary(self.w.kde)
            except BaseException as holder_exc:
                _diagnose(self.w, 'teardown', 'holder_summary:' + str(phase),
                          holder_exc)
            self.emit(phase, 'failed', **summary)
            self.failures.append(dict(phase=phase, **summary))
            if critical:
                raise
            return None
        self.emit(phase, 'ok')
        return value

    def _release_touch_and_bt(self):
        touch_status = self.step(
            'touch_release', lambda: release_owned_touch(self.w))
        if isinstance(touch_status, dict) and not touch_status.get(
                'ok', False):
            self.emit('touch_release', 'explicit_ungrab_failed',
                      **touch_status)
        status = vars(self.w).get('safety_status')
        if isinstance(status, dict):
            self.emit('thermal_safety', 'observed',
                      verdict=compact_safety_verdict(status))
        bt = self.step('bt_gate_stop', lambda: stop_bt_gate(self.w))
        if isinstance(bt, dict) and not bt.get('ok'):
            self.emit('bt_gate_stop', 'incomplete',
                      reason=bt.get('reason', 'unknown'))

    def _stop_services(self):
        w, ops = self.w, self.ops
        nm_synced = False
        services_stopped = False
        persist = getattr(w, 'nm_persist', None)
        if persist is not None and getattr(persist, 'prepared', False):
            from nm_persist_fix import sync_window
            nm_status = self.step(
                'nm_persist_sync', lambda: sync_window(w, self.j, self.stopper))
            if isinstance(nm_status, dict):
                self.emit('nm_persist_summary', 'observed', **nm_status)
                nm_synced = nm_status.get('status') in ('ok', 'already_synced')
                if not nm_synced:
                    self.emit('nm_persist_summary', 'failed',
                              reason=nm_status.get('status', 'unknown'))
        else:
            nm_synced = True
        try:
            remaining_now = ops.processes(w.kde)
        except BaseException as exc:
            _diagnose(w, 'teardown', 'services.processes', exc)
            remaining_now = {'unknown': True}
        self.owned_processes_remaining = (
            len(remaining_now) if isinstance(remaining_now, dict) else None)
        need_stop = ((not nm_synced) or bool(remaining_now)
                     or persist is None
                     or not getattr(persist, 'prepared', False))
        if need_stop:
            self.step('services_stop',
                      lambda: (self.stopper(w, self.j), True)[1])
        try:
            after_stop = ops.processes(w.kde)
        except BaseException as exc:
            _diagnose(w, 'teardown', 'services.processes_after', exc)
            after_stop = {'unknown': True}
        self.owned_processes_remaining = (
            len(after_stop) if isinstance(after_stop, dict) else None)
        services_stopped = (
            not after_stop
            and not any(f.get('phase') == 'services_stop'
                        for f in self.failures))
        self.services_quiesced = bool(
            nm_synced and services_stopped and not after_stop)
        self.nm_synced = nm_synced
        self.services_stopped = services_stopped
        self.emit('services_summary', 'observed',
                  nm_synced=bool(nm_synced),
                  services_stopped=bool(services_stopped),
                  owned_processes_remaining=self.owned_processes_remaining)

    def _handle_zram(self):
        w = self.w
        zram_helper = (self.zram_override if self.zram_override is not None
                       else getattr(w, 'zram', None))
        self.zram_status = {'ok': True, 'owned': False, 'active': False,
                            'reset': False, 'status': 'not_configured'}
        self.zram_clean = True
        if zram_helper is None:
            return
        self.zram_status = self.step(
            'zram_teardown',
            lambda: zram_helper.teardown_zram(budget=ZRAM_TEARDOWN_BUDGET))
        self.zram_clean = zram_state_clean(self.zram_status)
        if self.zram_clean:
            self.emit('zram_teardown', 'ok',
                      **compact_zram_result(self.zram_status))
        elif isinstance(self.zram_status, dict):
            self.emit('zram_teardown', 'not_clean',
                      **compact_zram_result(self.zram_status))
            self.failures.append(
                dict(phase='zram_teardown', state='not_clean',
                     **compact_zram_result(self.zram_status)))

    def _unmount_data_path(self, data_path):
        if data_path in self.ops.mounts():
            self.ops.command(['umount', data_path])
            self.emit('m3_data_umount', 'ok', path=data_path)
        return True

    def _unmount_data_binds(self):
        for data_path in (str(self.w.kde/'root/data'),
                          str(self.w.holding/'data'), M3_DATA_MOUNT):
            self.step('m3_data_umount',
                      lambda data_path=data_path:
                      self._unmount_data_path(data_path))

    def _unmount_child(self, target, identity, sub, sub_id):
        def unmount_child():
            check(self.ops.mounts().get(str(target)) == identity,
                  'owned_mount_changed')
            owned_ids = {str(p): mid for p, mid in self.w.owned}
            if sub in owned_ids and owned_ids.get(sub) != sub_id:
                raise ValueError('submount_changed')
            check(self.ops.mounts().get(sub) == sub_id, 'submount_changed')
            self.ops.command(['umount', sub])
            check(sub not in self.ops.mounts(), 'unmount_readback')
        self.step('submount_' + str(int(sub_id)), unmount_child,
                  critical=True)

    def _unmount_owned_target(self, target, identity):
        def unmount_target():
            check(self.ops.mounts().get(str(target)) == identity,
                  'owned_mount_changed')
            self.ops.command(['umount', str(target)])
            check(str(target) not in self.ops.mounts(), 'unmount_readback')
        self.step('mount_' + str(int(identity)), unmount_target,
                  critical=True)

    def _unmount_owned_mounts(self):
        w, ops = self.w, self.ops
        try:
            table = ops.mounts()
        except BaseException as exc:
            _diagnose(w, 'teardown', 'mounts.table', exc)
            table = {}
        for target, identity in reversed(w.owned):
            if table.get(str(target)) != identity:
                self.step(
                    'mount_' + str(int(identity)),
                    lambda: (_ for _ in ()).throw(
                        ValueError('owned_mount_changed')),
                    critical=True)
                continue
            prefix = str(target).rstrip(os.sep) + os.sep
            try:
                current = ops.mounts()
            except BaseException as exc:
                _diagnose(w, 'teardown', 'mounts.children', exc)
                current = {}
            children = sorted(((p, mid) for p, mid in current.items()
                               if p.startswith(prefix)),
                              key=lambda r: r[0].count(os.sep), reverse=True)
            self.emit('mount_children', 'observed',
                      child_count=len(children), mount_id=int(identity))
            for sub, sub_id in children:
                self._unmount_child(target, identity, sub, sub_id)
            self._unmount_owned_target(target, identity)
            try:
                if target == w.kde and str(target) not in ops.mounts():
                    w.overlay_active = False
            except BaseException as exc:
                _diagnose(w, 'teardown', 'overlay_active_update', exc)

    def _detach_loop_and_restore_home(self):
        w = self.w
        if w.loop:
            def detach_loop():
                self.ops.prove_loop(w.loop, w.erofs)
                self.ops.command(['losetup', '-d', w.loop])
                check(self.ops.loop_gone(w.loop), 'loop_still_attached')
            self.step('loop_detach', detach_loop, critical=True)
            try:
                self.detached = (w.loop
                                 if self.ops.loop_gone(w.loop) else None)
            except BaseException as exc:
                _diagnose(w, 'teardown', 'loop_gone_check', exc)
                self.detached = None
        if w.home_held:
            self.step('home_restore', lambda: w.move_home(False))

    def _release_mounts_and_guard(self):
        w = self.w
        released = self.step(
            'return_mount_release', lambda: release_return_mounts(w))
        if isinstance(released, dict):
            self.emit('return_mount_release', 'observed', **released)
        guard = getattr(w, 'udevd_guard', None)
        if callable(guard):
            udevd_state = self.step('udevd_quiesce', guard)
            if isinstance(udevd_state, dict) and not udevd_state.get('ok'):
                self.emit('udevd_quiesce', 'incomplete',
                          status=udevd_state.get('status'),
                          pids=udevd_state.get('pids', []),
                          remaining=udevd_state.get('remaining', []))

    def _prepare_handoff(self):
        w = self.w
        manual_return = bool(getattr(getattr(self.ops, 'timers', None),
                                     'manual_return', False))
        verified_local_request = bool(
            getattr(w, 'return_request_verified', False))
        self.local_normal = bool(
            manual_return and self.reason == 'local_return_request'
            and verified_local_request)
        if not self.local_normal:
            return
        try:
            write_handoff_receipt(w, 'return-intent.json', {
                'schema': 1, 'attempt': w.marker, 'boot_sha16': w.boot_pin,
                'reason': self.reason, 'phase': 'return_requested',
                'verified_local_request': True, 'same_boot': True,
                'same_attempt': True, 'manual_return': True})
            self.handoff['intent'] = 'ok'
        except (OSError, ValueError) as exc:
            self.handoff['intent'] = error_summary(exc).get(
                'error', type(exc).__name__)
        self.emit('handoff_intent',
                  'ok' if self.handoff['intent'] == 'ok' else 'failed',
                  status=self.handoff['intent'])

    def _run_final_proofs(self):
        def final_proofs():
            w, ops = self.w, self.ops
            table_now = ops.mounts()
            home_ok = table_now.get(str(w.kde/'root')) == w.home_id
            owned_gone = all(str(p) not in table_now for p, _ in w.owned)
            self.proof.update(
                services_stopped=bool(self.services_quiesced),
                owned_mounts_gone=bool(owned_gone),
                loop_detached=bool(self.detached is not None),
                original_home_restored=bool(home_ok),
                zram_clean=bool(self.zram_clean))
            check(home_ok, 'original_home_not_restored')
            check(owned_gone, 'owned_mount_remains')
            ops.persistent(w.receipt_path.parent)
            check(ops.boot() == w.boot_pin, 'receipt_boot_changed')
            check(0 <= ops.clock() < receipt_uptime_limit(ops),
                  'receipt_uptime')
        self.step('final_proofs', final_proofs, critical=True)

    def _pre_helper_receipt(self):
        w, ops = self.w, self.ops
        now = ops.clock()
        ops.receipt(w.receipt_path, dict(
            schema=1, phase='pre_original_safe_return',
            attempt=w.marker, boot_sha16=w.boot_pin,
            uptime_monotonic=now, reason=self.reason,
            detached_loop_device=self.detached,
            pre_return_verification=dict(
                services_stopped=self.services_quiesced,
                owned_mounts_gone=all(
                    str(p) not in ops.mounts() for p, _ in w.owned),
                loop_detached=self.detached is not None,
                original_home_restored=not w.home_held,
                persistent_ext4=True, same_boot=True,
                zram_clean=self.zram_clean),
            zram=compact_zram_result(self.zram_status),
            clean=bool(self.services_quiesced and self.zram_clean),
            m3_cleanup_rc=None, dm_cleanup_rc=None,
            live_test_passed=False))

    def _write_handoff_progress(self):
        if not self.local_normal:
            return
        w = self.w
        try:
            write_handoff_receipt(w, 'return-progress.json', {
                'schema': 1, 'attempt': w.marker, 'boot_sha16': w.boot_pin,
                'reason': self.reason,
                'phase': 'pre_original_safe_return',
                'verified_local_request': True,
                'services_stopped': bool(self.services_quiesced),
                'owned_mounts_gone': bool(
                    self.proof.get('owned_mounts_gone')),
                'loop_detached': bool(self.detached is not None),
                'original_home_restored': bool(
                    self.proof.get('original_home_restored')),
                'zram_clean': bool(self.zram_clean),
                'm3_cleanup_rc': None, 'dm_cleanup_rc': None})
            self.handoff['progress'] = 'ok'
        except (OSError, ValueError) as exc:
            self.handoff['progress'] = error_summary(exc).get(
                'error', type(exc).__name__)
        self.emit('handoff_progress',
                  'ok' if self.handoff['progress'] == 'ok' else 'failed',
                  status=self.handoff['progress'])

    def _final_mount_table(self):
        try:
            return self.ops.mounts()
        except BaseException as exc:
            _diagnose(self.w, 'teardown', 'final_receipt.mounts', exc)
            return {}

    def _final_cleanup_codes(self):
        try:
            return parse_helper_cleanup_log(self.w)
        except BaseException as exc:
            _diagnose(self.w, 'teardown', 'final_receipt.cleanup_codes', exc)
            return {'m3_cleanup_rc': None, 'dm_cleanup_rc': None}

    def _dm_present(self):
        dm_present = os.path.lexists(M3_DATA_DEVICE)
        try:
            for node in Path('/sys/block').glob('dm-*/dm/name'):
                try:
                    if node.read_text(encoding='ascii').strip() == 'm3_data_rw':
                        return True
                except OSError:
                    continue
        except OSError:
            pass
        return dm_present

    def _loop_detached_now(self):
        loop_detached_now = bool(self.detached is not None)
        if self.w.loop:
            try:
                loop_detached_now = bool(
                    self.ops.loop_gone(self.w.loop))
            except BaseException as exc:
                _diagnose(self.w, 'teardown',
                          'final_receipt.loop_gone', exc)
                loop_detached_now = False
        return loop_detached_now

    def _same_boot_now(self):
        try:
            return bool(self.ops.boot() == self.w.boot_pin)
        except BaseException as exc:
            _diagnose(self.w, 'teardown', 'final_receipt.boot', exc)
            return False

    def _write_final_receipt(self, exc=None, helper_rc=None,
                             helper_exited=False):
        if not self.local_normal:
            return None
        w, codes = self.w, self._final_cleanup_codes()
        table_now = self._final_mount_table()
        owned_gone = all(str(p) not in table_now for p, _ in w.owned)
        home_restored = (table_now.get(str(w.kde/'root')) == w.home_id)
        home_unmounted = str(w.kde/'root') not in table_now
        m3_unmounted = all(path not in table_now
                           for path in M3_MOUNT_CANDIDATES)
        cleanup_ok = (type(codes.get('m3_cleanup_rc')) is int
                      and codes.get('m3_cleanup_rc') == 0
                      and type(codes.get('dm_cleanup_rc')) is int
                      and codes.get('dm_cleanup_rc') == 0)
        record = {
            'schema': 1, 'attempt': w.marker, 'boot_sha16': w.boot_pin,
            'reason': self.reason,
            'phase': ('original_helper_exited' if helper_exited
                      else 'original_helper_state_uncertain'),
            'verified_local_request': True,
            'same_boot': self._same_boot_now(),
            'same_attempt': True, 'helper_exited': bool(helper_exited),
            'helper_rc': helper_rc,
            'services_stopped': bool(self.services_quiesced),
            'owned_mounts_gone': bool(owned_gone),
            'loop_detached': bool(self._loop_detached_now()),
            'original_home_restored': bool(
                self.proof.get('original_home_restored', home_restored)),
            'home_unmounted': bool(home_unmounted),
            'm3_unmounted': bool(m3_unmounted),
            'owned_dm_gone': bool(not self._dm_present()),
            'cleanup_codes_verified': bool(cleanup_ok),
            'zram_clean': bool(self.zram_clean),
            'm3_cleanup_rc': codes.get('m3_cleanup_rc'),
            'dm_cleanup_rc': codes.get('dm_cleanup_rc'),
            'detached_loop': self.detached,
            'owned_mount_targets': handoff_mount_targets(w),
            'error': (None if exc is None else
                      error_summary(exc).get('error', type(exc).__name__)),
        }
        try:
            write_handoff_receipt(w, 'return-final.json', record)
            return 'ok'
        except (OSError, ValueError) as exc2:
            return error_summary(exc2).get('error', type(exc2).__name__)

    def _invoke_helper(self):
        w, ops = self.w, self.ops
        self.emit('original_helper', 'begin')
        try:
            result = ops.helper(w)
        except BaseException as exc:
            w.return_finished = True
            try:
                persist_return_failure(w, self.reason, exc)
            except BaseException as persist_exc:
                _diagnose(w, 'teardown', 'persist_return_failure',
                          persist_exc)
            helper_rc = None
            helper_exited = False
            cmd_fail = getattr(ops, 'last_cmd_fail', None)
            if isinstance(cmd_fail, dict) and type(cmd_fail.get('rc')) is int:
                helper_rc = cmd_fail.get('rc')
                helper_exited = True
            try:
                ops.persistent(w.receipt_path.parent)
                self.emit('original_helper', 'failed',
                          **error_summary(exc, cmd_fail))
            except (OSError, ValueError, subprocess.SubprocessError) as emit_exc:
                _diagnose(w, 'teardown', 'original_helper_emit', emit_exc)
            self.handoff['final'] = self._write_final_receipt(
                exc, helper_rc, helper_exited)
            self.emit('handoff_final',
                      'ok' if self.handoff['final'] == 'ok' else 'failed',
                      status=self.handoff['final'])
            raise ValueError('original_helper_failed') from None
        w.return_finished = True
        self.handoff['final'] = self._write_final_receipt(None, 0, True)
        self.emit('original_helper', 'ok',
                  teardown_failures=len(self.failures))
        return result

    def execute(self):
        self._prepare()
        self._release_touch_and_bt()
        self._stop_services()
        self._handle_zram()
        self._unmount_data_binds()
        if self.w.overlay_active and not self.w.home_held:
            self.step('home_hold', lambda: self.w.move_home(True),
                      critical=True)
        self._unmount_owned_mounts()
        self._detach_loop_and_restore_home()
        self._release_mounts_and_guard()
        self._prepare_handoff()
        self._run_final_proofs()
        self.step('pre_helper_receipt', self._pre_helper_receipt,
                  critical=True)
        self._write_handoff_progress()
        return self._invoke_helper()


def teardown(window, reason, *, journal_factory=Journal, stopper=stop_owned, zram=None):
    """Best-effort destructive cleanup, then ALWAYS attempt the original helper.

    earlier observed: a ValueError after ``return_started`` (nm_persist sync / services)
    aborted the supervisor before unmounts and the legacy safe-return helper. Every
    non-fatal failure is now journaled, cleanup continues, and the helper is
    reached in a final guarded block. Receipt/mount identity mismatches are
    recorded and skipped rather than silently unmounting a changed mount.
    """
    return _TeardownRun(
        window, reason, journal_factory=journal_factory, stopper=stopper,
        zram=zram).execute()


def recover_teardown(window):
    """Bounded last-resort pass after teardown itself raised before the helper.

    It intentionally does not replay receipts or create a new journal. It only
    makes a best effort to unmount the known owned tree, restore the home bind
    and invoke the same pinned original helper. Used by the supervisor when
    ``return_started`` is already true but ``return_finished`` is false.
    """
    w, ops = window, window.ops
    try:
        table = ops.mounts()
    except BaseException as exc:
        _diagnose(w, 'recover_teardown', 'mounts.table', exc)
        table = {}
    for data_path in (str(w.kde/'root/data'), str(w.holding/'data'),
                      M3_DATA_MOUNT):
        try:
            if data_path in ops.mounts():
                ops.command(['umount', data_path])
        except BaseException as exc:
            _diagnose(w, 'recover_teardown', 'data_umount', exc)
            pass
    for target, identity in reversed(getattr(w, 'owned', [])):
        try:
            if table.get(str(target)) != identity:
                continue
            prefix = str(target).rstrip(os.sep) + os.sep
            current = ops.mounts()
            children = sorted(((p, mid) for p, mid in current.items()
                               if p.startswith(prefix)), key=lambda r: r[0].count(os.sep), reverse=True)
            for sub, sub_id in children:
                try:
                    if ops.mounts().get(sub) == sub_id:
                        ops.command(['umount', sub])
                except BaseException as exc:
                    _diagnose(w, 'recover_teardown', 'child_umount', exc)
                    continue
            if ops.mounts().get(str(target)) == identity:
                ops.command(['umount', str(target)])
        except BaseException as exc:
            _diagnose(w, 'recover_teardown', 'owned_umount', exc)
            continue
    try:
        if getattr(w, 'loop', None):
            ops.prove_loop(w.loop, w.erofs)
            ops.command(['losetup', '-d', w.loop])
    except BaseException as exc:
        _diagnose(w, 'recover_teardown', 'loop_detach', exc)
        pass
    try:
        if getattr(w, 'home_held', False):
            w.move_home(False)
    except BaseException as exc:
        _diagnose(w, 'recover_teardown', 'home_restore', exc)
        pass
    try:
        release_return_mounts(w)
    except BaseException as exc:
        _diagnose(w, 'recover_teardown', 'return_mount_release', exc)
        pass
    w.return_finished = True
    try:
        return ops.helper(w)
    except BaseException as exc:
        try:
            persist_return_failure(w, 'recover_teardown', exc)
        except BaseException as persist_exc:
            _diagnose(w, 'recover_teardown', 'persist_failure', persist_exc)
            pass
        raise


def request_return(directory):
    """Atomically request return through PID1-root resolution; never invoke helper here."""
    directory = Path(directory)
    check(directory.is_dir() and not directory.is_symlink(), 'request_directory')
    path = directory/'return.request'
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY |
                     getattr(os, 'O_NOFOLLOW', 0), 0o600)
    except FileExistsError:
        check(path.is_file() and not path.is_symlink() and path.stat().st_size == 0,
              'request_existing_invalid')
        return False
    with os.fdopen(fd, 'wb') as out:
        out.flush()
        os.fsync(out.fileno())
    return True


def request_return_checked(local_directory=None, *,
                           pid1_root=Path('/proc/1/root'),
                           alpine_prefix=None, stat_fn=os.stat,
                           request_fn=None):
    local_directory = (RETURN_REASON_DIR if local_directory is None
                       else Path(local_directory))
    alpine_prefix = (Path(ALPINE_PREFIX) if alpine_prefix is None
                     else Path(alpine_prefix))
    """Atomically write only through an inode-verified PID1-root view."""
    pid1_root = Path(pid1_root)
    alpine_prefix = Path(alpine_prefix)
    check(not alpine_prefix.is_absolute() and '..' not in alpine_prefix.parts,
          'request_namespace_prefix')

    def directory_identity(path):
        path = Path(path)
        check(path.is_dir() and not path.is_symlink(), 'request_directory')
        info = stat_fn(path)
        check(stat.S_ISDIR(info.st_mode), 'request_directory')
        return (info.st_dev, info.st_ino)

    local_identity = directory_identity(local_directory)
    alpine_view = pid1_root/alpine_prefix/RETURN_RUN_REL
    # If the observed Alpine path exists, it is authoritative: mismatch must
    # fail closed instead of silently falling back to a different namespace.
    if alpine_view.exists() or alpine_view.is_symlink():
        check(not alpine_view.is_symlink() and alpine_view.is_dir(),
              'request_namespace_directory')
        check(directory_identity(alpine_view) == local_identity,
              'request_namespace_inode_mismatch')
        target = alpine_view
    else:
        caller = stat_fn('/')
        pid1 = stat_fn(pid1_root)
        check((caller.st_dev, caller.st_ino) == (pid1.st_dev, pid1.st_ino),
              'request_namespace_caller_root_unknown')
        target = pid1_root/RETURN_RUN_REL
        check(directory_identity(target) == local_identity,
              'request_namespace_inode_mismatch')
    return (request_fn or request_return)(target)


if __name__ == '__main__':
    import sys
    if sys.argv[1:] != ['request']:
        raise SystemExit('request mode required')
    try:
        request_return_checked()
    except (OSError, ValueError):
        raise SystemExit('return request failed')
