"""Single-owner KEY_POWER reader and brightness-only toggle. No daemon on import.

Device paths, key node names, screen-off policy and timing parameters come
from the active DeviceProfile via ``configure_from_profile()``.  The power-key
state machine uses one CLOCK_MONOTONIC domain and collapses cross-source
duplicate cycles within the configured dedup window.
"""
import errno
import json
import math
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import time
try:
    from .touch_inhibit_fix import TouchInhibitor, discover_touch_nodes
    from .input_events import discover_key_events
except ImportError:
    from touch_inhibit_fix import TouchInhibitor, discover_touch_nodes
    from input_events import discover_key_events


# rev: a screen-off request that cannot grab the touch panel must stay dark
# (no visible blink) and must leave a durable marker for the host.  The file is
# the KDE view of /run/baremetal-linux, mirrored into helpers-status.json.
POWERKEY_LOG = Path('/run/baremetal-linux/powerkey.log')
DEFAULT_RUNTIME_DIR = Path('/run/baremetal-linux')
DEFAULT_BACKLIGHT_PATH = Path('/sys/class/backlight/panel0-backlight')
DEFAULT_DPMS_PATH = Path('/sys/class/drm/card0-DSI-1/dpms')
DEFAULT_WAKE_BRIGHTNESS = 1800
POWER_THRESHOLD = 3.0
POWER_DEBOUNCE = 0.08
POWER_DEDUP_WINDOW = 0.2
POWER_EVENT_JITTER = 0.05
POWER_KEY_CODE = 116
PRIMARY_POWER_NAMES = ('pmic_pwrkey', 'pm8941_pwrkey')
FALLBACK_POWER_NAMES = ('pmic_pwrkey', 'pmic_resin', 'pm8941_pwrkey',
                        'pm8941_resin', 'gpio-keys')
S2IDLE_PROCESS_NAMES = ('baremetal-sleep.sh', 'baremetal-sleep')

# rev: short-press blank mode.  'brightness' keeps the panel/DSI powered and
# only drops the backlight (plus the existing screen-off touch grab), so the
# real DSI off/on cycle that can reset the touch source (rev H1) never runs.
# 'dpms' is the rev behaviour, byte-compatible with the shipped helper.
# The default is the safe morning choice; dpms stays available for A/B.
SCREEN_OFF_MODES = ('brightness', 'dpms')
DEFAULT_SCREEN_OFF_MODE = 'brightness'


# rev: Linux evdev EVIOCGKEY readback.  _IOC(2, ord('E'), 0x18, 96) is
# 0x80604518 and the returned 96-byte key bitmap carries KEY_POWER (116).
EVIOCGKEY = 0x80604518  # _IOC(2, ord('E'), 0x18, 96)
EVIOCGKEY_SIZE = 96
KEY_POWER = 116


def normalize_screen_off_mode(value):
    """Return a valid screen-off mode; absent value means the safe default."""
    if value in (None, ''):
        return DEFAULT_SCREEN_OFF_MODE
    if value not in SCREEN_OFF_MODES:
        raise ValueError('screen_off_mode')
    return value


# rev: an unplugged short press enters s2idle through the L4-verified
# /usr/local/bin/baremetal-sleep.sh --sleep path.  The preflight is the same
# read-only check as that helper's charger_state() rc=0: UDC is not attached
# and usb/online is 0 (or the online node is absent, which the helper also
# treats as unplugged when the UDC is not attached).  Configured UDC, online=1
# or any unknown state keeps the existing brightness-only arm.
S2IDLE_HELPER = Path('/usr/local/bin/baremetal-sleep.sh')
S2IDLE_LOCK_DIR = Path('/tmp/baremetal-s2idle.lock')
S2IDLE_UDC_PATH = Path('/sys/class/udc/udc-controller/state')
S2IDLE_USB_ONLINE_PATH = Path('/sys/class/power_supply/usb/online')
S2IDLE_WAKE_SUPPRESS_SECONDS = 3.0
S2IDLE_LOCK_STALE_SECONDS = 30.0


def configure_from_profile(profile):
    """Apply power/input configuration from a validated DeviceProfile."""
    global POWERKEY_LOG, DEFAULT_RUNTIME_DIR, DEFAULT_BACKLIGHT_PATH
    global DEFAULT_DPMS_PATH, DEFAULT_WAKE_BRIGHTNESS
    global POWER_THRESHOLD, POWER_DEBOUNCE, POWER_DEDUP_WINDOW
    global POWER_EVENT_JITTER, POWER_KEY_CODE
    global PRIMARY_POWER_NAMES, FALLBACK_POWER_NAMES
    global S2IDLE_HELPER, S2IDLE_LOCK_DIR, S2IDLE_UDC_PATH
    global S2IDLE_USB_ONLINE_PATH, S2IDLE_PROCESS_NAMES
    global S2IDLE_WAKE_SUPPRESS_SECONDS, S2IDLE_LOCK_STALE_SECONDS
    global SCREEN_OFF_MODES, DEFAULT_SCREEN_OFF_MODE
    power = profile.section("power")
    inp = profile.section("input")
    POWERKEY_LOG = Path(power["powerkey_log"])
    DEFAULT_RUNTIME_DIR = Path(power["runtime_dir"])
    DEFAULT_BACKLIGHT_PATH = Path(power["backlight_path"])
    DEFAULT_DPMS_PATH = Path(power["dpms_path"])
    DEFAULT_WAKE_BRIGHTNESS = int(power["wake_default_brightness"])
    SCREEN_OFF_MODES = tuple(power["screen_off_modes"])
    DEFAULT_SCREEN_OFF_MODE = power["screen_off_mode"]
    S2IDLE_HELPER = Path(power["s2idle"]["helper"])
    S2IDLE_LOCK_DIR = Path(power["s2idle"]["lock_dir"])
    S2IDLE_UDC_PATH = Path(power["s2idle"]["udc_path"])
    S2IDLE_USB_ONLINE_PATH = Path(power["s2idle"]["usb_online_path"])
    S2IDLE_PROCESS_NAMES = tuple(power["s2idle"]["process_names"])
    S2IDLE_WAKE_SUPPRESS_SECONDS = float(power["wake_suppress_seconds"])
    S2IDLE_LOCK_STALE_SECONDS = float(power["lock_stale_seconds"])
    PRIMARY_POWER_NAMES = tuple(inp["power_primary_names"])
    FALLBACK_POWER_NAMES = tuple(inp["power_fallback_names"])
    POWER_KEY_CODE = int(inp["power_key_code"])
    POWER_THRESHOLD = float(inp["long_press_seconds"])
    POWER_DEBOUNCE = float(inp["debounce_seconds"])
    POWER_DEDUP_WINDOW = float(inp["dedup_window_seconds"])
    POWER_EVENT_JITTER = float(inp["event_jitter_seconds"])
    try:
        from . import touch_inhibit_fix
    except ImportError:
        import touch_inhibit_fix
    touch_inhibit_fix.configure_from_profile(profile)


def configure_from_env(env=None):
    import os
    env = os.environ if env is None else env
    path = env.get("BML_PROFILE") or env.get("BML_DEVICE_PROFILE")
    if not path:
        return False
    try:
        from ..profile import load_profile
    except ImportError:
        from core.profile import load_profile
    configure_from_profile(load_profile(path))
    return True


def _read_trim_optional(path):
    try:
        return Path(path).read_text(encoding='ascii', errors='replace').strip()
    except OSError:
        return None


def charger_clearly_unplugged(*, udc_path=None, online_path=None):
    """Read-only parity with baremetal-sleep.sh charger_state() returning 0."""
    if udc_path is None:
        udc_path = S2IDLE_UDC_PATH
    if online_path is None:
        online_path = S2IDLE_USB_ONLINE_PATH
    udc = _read_trim_optional(udc_path)
    if udc not in ('not attached', 'not-attached'):
        return False
    try:
        online_present = os.path.lexists(str(online_path))
    except OSError:
        online_present = False
    if not online_present:
        return True
    online = _read_trim_optional(online_path)
    return online == '0'


class S2IdleControl:
    """Synchronous s2idle transition for PowerKeys (paths injectable for tests)."""

    def __init__(self, *, helper=None, lock_dir=None, udc_path=None,
                 online_path=None, runner=subprocess.run,
                 popen=None, result_path=None,
                 proc_root=Path('/proc'), clock=None,
                 lock_stale_seconds=None):
        self.helper = Path(S2IDLE_HELPER if helper is None else helper)
        self.lock_dir = Path(S2IDLE_LOCK_DIR if lock_dir is None else lock_dir)
        self.udc_path = Path(S2IDLE_UDC_PATH if udc_path is None else udc_path)
        self.online_path = Path(
            S2IDLE_USB_ONLINE_PATH if online_path is None else online_path)
        self.runner = runner
        self.popen = popen
        self.result_path = (Path(result_path)
                            if result_path is not None else None)
        self.sleep_child = None
        self.proc_root = Path(proc_root)
        self.clock = clock or time.time
        self.lock_stale_seconds = (S2IDLE_LOCK_STALE_SECONDS
                                   if lock_stale_seconds is None
                                   else lock_stale_seconds)

    def available(self):
        try:
            return self.helper.is_file() and os.access(self.helper, os.X_OK)
        except OSError:
            return False

    def _helper_alive(self):
        """True when a live baremetal-sleep.sh process still owns the lock."""
        try:
            entries = list(self.proc_root.iterdir())
        except FileNotFoundError:
            return False
        except OSError:
            return True
        for entry in entries:
            if not entry.name.isdigit():
                continue
            try:
                pid = int(entry.name)
            except ValueError:
                continue
            if pid <= 1 or pid == os.getpid():
                continue
            try:
                status = (entry/'status').read_text(
                    encoding='ascii', errors='replace')
                state = ''
                for line in status.splitlines():
                    if line.startswith('State:'):
                        state = line.split(':', 1)[1].strip()[:1]
                        break
                if state in ('Z', 'X', 'x'):
                    continue
            except OSError:
                pass
            matched = False
            try:
                comm = (entry/'comm').read_text(
                    encoding='ascii', errors='replace').strip()
                if comm in S2IDLE_PROCESS_NAMES:
                    matched = True
            except OSError:
                pass
            if not matched:
                try:
                    raw = (entry/'cmdline').read_bytes()
                    for token in raw.split(b'\0'):
                        if not token:
                            continue
                        name = os.path.basename(
                            token.decode('utf-8', 'replace'))
                        if name in S2IDLE_PROCESS_NAMES:
                            matched = True
                            break
                except OSError:
                    pass
            if matched:
                return True
        return False

    def _clear_stale_lock(self):
        """Best-effort removal of an abandoned lock directory/file."""
        try:
            st = self.lock_dir.lstat()
        except OSError:
            return
        if stat.S_ISLNK(st.st_mode):
            return
        if stat.S_ISDIR(st.st_mode):
            owner = self.lock_dir / 'owner'
            try:
                if owner.is_file() or owner.is_symlink():
                    owner.unlink()
            except OSError:
                pass
            try:
                self.lock_dir.rmdir()
            except OSError:
                pass
        else:
            try:
                self.lock_dir.unlink()
            except OSError:
                pass

    def lock_busy(self):
        try:
            if not os.path.lexists(str(self.lock_dir)):
                return False
            st = self.lock_dir.lstat()
        except OSError:
            return True
        if stat.S_ISLNK(st.st_mode):
            return True
        try:
            age = float(self.clock()) - float(st.st_mtime)
        except (OSError, TypeError, ValueError):
            age = 0.0
        if age > float(self.lock_stale_seconds) and not self._helper_alive():
            self._clear_stale_lock()
            return False
        return True

    def should_sleep(self):
        if not self.available():
            return False, 'helper_missing'
        if self.lock_busy():
            return False, 'lock_busy'
        if not charger_clearly_unplugged(udc_path=self.udc_path,
                                         online_path=self.online_path):
            return False, 'plugged_or_unknown'
        return True, 'unplugged'

    def run_sleep(self):
        """Legacy synchronous helper retained for compatibility/tests."""
        argv = [str(self.helper), '--sleep']
        try:
            completed = self.runner(
                argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, check=False)
            rc = getattr(completed, 'returncode', None)
        except (OSError, subprocess.SubprocessError) as exc:
            return {'ok': False, 'rc': None, 'error': type(exc).__name__}
        if isinstance(rc, int) and rc == 0:
            return {'ok': True, 'rc': 0, 'error': None}
        return {'ok': False, 'rc': rc if isinstance(rc, int) else None,
                'error': 'sleep_rc_failed'}

    def _result_file(self):
        if self.result_path is not None:
            return self.result_path
        return DEFAULT_RUNTIME_DIR/'s2idle-result.json'

    def read_result(self):
        path = self._result_file()
        try:
            if path.is_symlink() or not path.is_file():
                return None
            if path.stat().st_size > 65536:
                return None
            data = json.loads(path.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) else None

    def begin_sleep(self):
        """rev: stage2-managed nonblocking sleep helper."""
        if self.sleep_child is not None:
            try:
                if self.sleep_child.poll() is None:
                    return {'started': False, 'ok': False, 'state': 'running',
                            'error': 'sleep_already_running',
                            'pid': getattr(self.sleep_child, 'pid', None)}
            except (OSError, ValueError):
                pass
            self.finish_sleep()
        ok, reason = self.should_sleep()
        if not ok:
            return {'started': False, 'ok': False, 'state': 'idle',
                    'error': reason, 'rc': None}
        argv = [str(self.helper), '--sleep']
        try:
            path = self._result_file()
            if path.is_file() and not path.is_symlink():
                path.unlink()
        except OSError:
            pass
        launcher = self.popen if self.popen is not None else subprocess.Popen
        try:
            child = launcher(
                argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, close_fds=True,
                start_new_session=True)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            return {'started': False, 'ok': False, 'state': 'idle',
                    'error': type(exc).__name__, 'rc': None}
        self.sleep_child = child
        return {'started': True, 'ok': True, 'state': 'preparing',
                'pid': getattr(child, 'pid', None), 'rc': None}

    def poll_sleep(self):
        child = self.sleep_child
        if child is None:
            return {'state': 'idle', 'rc': None, 'pid': None}
        try:
            rc = child.poll()
        except (OSError, ValueError, subprocess.SubprocessError):
            rc = None
        if rc is None:
            return {'state': 'running', 'rc': None,
                    'pid': getattr(child, 'pid', None)}
        return {'state': 'exited', 'rc': rc,
                'pid': getattr(child, 'pid', None)}

    def finish_sleep(self):
        child = self.sleep_child
        if child is None:
            return {'ok': False, 'state': 'idle', 'rc': None,
                    'error': 'no_sleep_child'}
        polled = self.poll_sleep()
        if polled.get('state') == 'running':
            return {'ok': False, 'state': 'running', 'rc': None,
                    'error': 'sleep_still_running',
                    'pid': polled.get('pid')}
        rc = polled.get('rc')
        try:
            child.wait(timeout=0.2)
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
        self.sleep_child = None
        result = self.read_result()
        if isinstance(result, dict):
            freeze_confirmed = result.get('freeze_confirmed') is True
            display_restored = result.get('display_restored') is True
            degraded = bool(
                freeze_confirmed and display_restored and (
                    result.get('network_restored') is False or
                    result.get('bt_restored') is False or
                    result.get('touch_restored') is False))
            ok = bool(isinstance(rc, int) and rc == 0 and
                      freeze_confirmed and display_restored and
                      not degraded)
            return {
                'ok': ok, 'state': 'exited',
                'rc': rc if isinstance(rc, int) else None,
                'result': result, 'freeze_confirmed': freeze_confirmed,
                'display_restored': display_restored,
                'degraded': degraded, 'phase': result.get('phase'),
                'error': None if ok else (result.get('reason') or
                                          'sleep_not_confirmed'),
            }
        # rev: without an explicit transaction result, never claim a
        # confirmed suspend or restored display.  The caller inspects the
        # real panel to settle an uncertain outcome conservatively.
        return {
            'ok': False, 'state': 'exited',
            'rc': rc if isinstance(rc, int) else None,
            'result': None, 'freeze_confirmed': False,
            'display_restored': False, 'degraded': False,
            'phase': 'result_missing',
            'error': 'sleep_result_missing',
        }

    def is_busy(self):
        if self.sleep_child is None:
            return False
        return self.poll_sleep().get('state') == 'running'


def _pkey_note(action, *, target=None, error=None, path=None, dpms=None,
               rearm=None, screen_off_mode=None, dpms_off_active=None):
    """Append one bounded BML_POWERKEY line; never raises."""
    record = {'schema': 1, 'action': str(action)[:48], 'target': target,
              'error': error, 'up': None}
    if isinstance(dpms, dict):
        # rev: DPMS evidence must survive in the host-mirrored log.  ``rc``
        # is None when the CLI could not be launched; it is never faked to 0.
        record['dpms_rc'] = dpms.get('rc')
        record['dpms_mode'] = dpms.get('requested')
        record['dpms_accepted'] = bool(dpms.get('accepted'))
    if isinstance(rearm, dict):
        # rev: the post-resume touch-path probe/rearm verdict is part of the
        # durable evidence; "observe" never writes device state.
        record['rearm_mode'] = rearm.get('mode')
        record['rearm_action'] = rearm.get('action')
        record['rearm_ok'] = bool(rearm.get('ok')) if 'ok' in rearm else None
    if screen_off_mode is not None:
        # rev: the effective short-press mode is persisted on every note so a
        # earlier observed log proves which arm actually ran.
        record['screen_off_mode'] = str(screen_off_mode)[:16]
    if dpms_off_active is not None:
        record['dpms_off_active'] = bool(dpms_off_active)
    try:
        record['up'] = round(float(Path('/proc/uptime').read_text().split()[0]), 2)
    except (OSError, ValueError, IndexError):
        pass
    destination = Path(POWERKEY_LOG if path is None else path)
    try:
        if destination.is_symlink():
            return False
        with destination.open('a', encoding='ascii') as stream:
            stream.write('BML_POWERKEY ' + json.dumps(record, sort_keys=True) + '\n')
        return True
    except OSError:
        return False


# The PMIC power-key node is authoritative by name. earlier observed showed gpio-keys
# matching KEY_POWER while the exact pmic_pwrkey capability line was filtered,
# leaving the supervisor "active" only on the wrong/synthetic node and unable
# to report the real event6. Always merge the exact PMIC node by name.


def _power_order(row):
    name = (row.get('name') or '').lower()
    return (0 if 'pwrkey' in name else 1, str(row.get('event') or ''))


# rev: a missing /dev/input entry is not a dead key.  earlier observed had event6/
# event7 absent because the static mknod ran before the PMIC probed.  Recover
# the one exact char node from sysfs before opening it; never invent a number.
NODE_SKIP_ERRNOS = (errno.ENOENT, errno.ENODEV, errno.ENXIO,
                    errno.EACCES, errno.EPERM)


def ensure_event_node(path, *, sys_root=Path('/sys'), dev_root=Path('/dev')):
    """Create one missing /dev/input/eventN from /sys/class/input/.../dev."""
    match = re.fullmatch(r'/dev/input/(event\d+)', str(path))
    if not match:
        return False
    name = match.group(1)
    target = Path(dev_root)/'input'/name
    try:
        if target.exists():
            return stat.S_ISCHR(os.stat(target).st_mode)
        raw = (Path(sys_root)/'class/input'/name/'dev').read_text(encoding='ascii').strip()
        if not re.fullmatch(r'\d+:\d+', raw):
            return False
        major, minor = (int(part) for part in raw.split(':'))
        target.parent.mkdir(parents=True, exist_ok=True)
        os.mknod(target, stat.S_IFCHR | 0o660, os.makedev(major, minor))
    except (OSError, ValueError):
        return False
    try:
        return stat.S_ISCHR(os.stat(target).st_mode)
    except OSError:
        return False


# rev: py/keys_dpms697 proved the CLI supports ``--dpms show|on|off`` on
# Wayland ("DPMS is only supported on Wayland.").  The shipped short-power path
# stays brightness-first; DPMS is an additional bounded attempt that never
# raises and never converts failure into "physically off".
DPMS_SESSION_ENV = {
    'PATH': '/usr/sbin:/usr/bin:/sbin:/bin',
    'HOME': '/root',
    'LC_ALL': 'C',
    'LANG': 'C',
    'XDG_RUNTIME_DIR': '/tmp/xdg',
    'WAYLAND_DISPLAY': 'wayland-0',
    'DBUS_SESSION_BUS_ADDRESS': 'unix:path=/tmp/xdg/bus',
}


class DpmsControl:
    """Bounded ``kscreen-doctor --dpms`` client, run in the KDE chroot.

    ``set()`` always returns a JSON-safe dict and never raises: the key loop is
    the power/long-press safety owner and must not die because a display CLI is
    missing, slow or unsupported.
    """
    def __init__(self, kde='/mnt/kde_root', *, runner=subprocess.run,
                 env=None, timeout=1.0, binary='/usr/bin/kscreen-doctor'):
        if not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
            raise ValueError('dpms_timeout')
        root = Path(kde) if kde is not None else None
        self.prefix = () if root in (None, Path('/')) else ('chroot', str(root))
        self.binary = str(binary)
        self.runner = runner
        self.env = dict(DPMS_SESSION_ENV if env is None else env)
        self.timeout = float(timeout)

    def set(self, mode):
        if mode not in ('on', 'off'):
            raise ValueError('dpms_mode')
        argv = [*self.prefix, self.binary, '--dpms', mode]
        try:
            result = self.runner(
                argv, env=dict(self.env), stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, timeout=self.timeout, check=False)
        except FileNotFoundError:
            return {'requested': mode, 'rc': None, 'error': 'missing',
                    'accepted': False}
        except subprocess.TimeoutExpired:
            return {'requested': mode, 'rc': None, 'error': 'timeout',
                    'accepted': False}
        except (OSError, ValueError, subprocess.SubprocessError):
            return {'requested': mode, 'rc': None, 'error': 'oserror',
                    'accepted': False}
        rc = result.returncode
        stderr = (result.stderr or '')[:400]
        unsupported = ('DPMS not supported' in stderr
                       or 'only supported on Wayland' in stderr
                       or '--dpms argument not understood' in stderr)
        error = 'unsupported' if unsupported else (None if rc == 0 else 'failed')
        return {'requested': mode, 'rc': rc, 'error': error,
                'accepted': bool(rc == 0 and not unsupported)}


def discover_power_keys(proc_devices=Path('/proc/bus/input/devices'), *, readable=os.access):
    try:
        text = Path(proc_devices).read_text(errors='replace')
    except OSError:
        return []
    rows = discover_key_events(text, (POWER_KEY_CODE,))
    # Exact primary names win even when another node already advertised
    # KEY_POWER. Other board aliases/gpio-keys remain the empty fallback.
    names = PRIMARY_POWER_NAMES if rows else FALLBACK_POWER_NAMES
    seen = {r['event'] for r in rows}
    for block in re.split(r'\n\s*\n|(?=^I: )', text, flags=re.M):
        name = re.search(r'^N: Name="([^"]*)"$', block, re.M)
        handlers = re.search(r'^H: Handlers=([^\n]*)', block, re.M)
        if not name or not handlers or name[1] not in names:
            continue
        for event in re.findall(r'\bevent\d+\b', handlers[1]):
            path = '/dev/input/'+event
            if path not in seen:
                rows.append({'event': path, 'name': name[1]})
                seen.add(path)
    rows.sort(key=_power_order)
    return [dict(row, key_code=POWER_KEY_CODE, readable=readable(row['event'], os.R_OK))
            for row in rows]


def valid_time(value):
    if not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
        raise ValueError('power_clock')


def _real_evdev_fd(fd, *, fstat=None):
    """True only for a Linux input/evdev character device (major 13)."""
    try:
        st = (fstat or os.fstat)(fd)
        if not stat.S_ISCHR(st.st_mode):
            return False
        major_fn = getattr(os, 'major', None)
        major = (major_fn(st.st_rdev) if major_fn is not None
                 else ((st.st_rdev >> 8) & 0xfff))
        return major == 13
    except (OSError, ValueError, TypeError, AttributeError):
        return False


def eviocgkey_power_held(fd, *, ioctl=None, fstat=None):
    """Return True/False for KEY_POWER from a real evdev EVIOCGKEY read.

    ``None`` means the state could not be proven: a non-evdev/mock/pipe fd,
    or an unsupported/failed ioctl.  Callers must keep the existing long-press
    safety behavior on ``None``.
    """
    if not _real_evdev_fd(fd, fstat=fstat):
        return None
    bits = bytearray(EVIOCGKEY_SIZE)
    try:
        if ioctl is None:
            import fcntl
            result = fcntl.ioctl(fd, EVIOCGKEY, bits)
        else:
            result = ioctl(fd, EVIOCGKEY, bits)
    except (OSError, ValueError, TypeError, ImportError):
        return None
    if isinstance(result, (bytes, bytearray, memoryview)):
        raw = bytes(result)
        if len(raw) < KEY_POWER // 8 + 1:
            return None
        bits = bytearray(raw[:EVIOCGKEY_SIZE])
    elif isinstance(result, int) and result < 0:
        return None
    if len(bits) <= KEY_POWER // 8:
        return None
    return bool(bits[KEY_POWER // 8] & (1 << (KEY_POWER % 8)))


class PowerState:
    """Short release toggles once; >=3s hold latches safe return, never toggles.

    Aggregate multiple event nodes into a single physical press episode. A long
    release seen in a single poll still returns long. Repeats never restart time.
    rev: cross-source duplicate cycles within 200 ms collapse to one toggle;
    SYN_DROPPED discards the interrupted cycle and resynchronizes on SYN_REPORT.
    """
    def __init__(self, threshold=None, debounce=None):
        self.threshold = (POWER_THRESHOLD if threshold is None else threshold)
        self.debounce = (POWER_DEBOUNCE if debounce is None else debounce)
        self.down = set()
        self.started = None
        self.long = False
        self.last_release = None
        self.last_time = 0
        self.synchronized = True
        self.dropped = set()
        self.cycle_sources = set()
        self.resync_hold = set()
        self.last_toggle_source = None
        self.last_toggle_at = None
        self.dedup_window = POWER_DEDUP_WINDOW
        self._key_held_probe = None

    def _probe_held(self, source):
        probe = getattr(self, '_key_held_probe', None)
        if callable(probe):
            try:
                return probe(source)
            except (OSError, ValueError, TypeError):
                return None
        return None

    def resync(self, source, now, held=None):
        """Resynchronize one FD after SYN_DROPPED without inventing a press."""
        valid_time(now)
        if held is None:
            held = self._probe_held(source)
        self.dropped.discard(source)
        self.down.discard(source)
        if held is True:
            self.down.add(source)
            self.cycle_sources.add(source)
            self.resync_hold.add(source)
            if self.started is None or now < self.started:
                self.started = now
        elif not self.down:
            self.started = None
            self.cycle_sources.clear()
        if not self.dropped:
            self.synchronized = True
        return None

    def feed(self, source, kind, code, value, now):
        valid_time(now)
        if now < self.last_time:
            raise ValueError('power_clock_backwards')
        self.last_time = now
        if kind == 0 and code == 3:  # SYN_DROPPED: discard the interrupted cycle.
            self.dropped.add(source)
            self.down.clear()
            self.cycle_sources.clear()
            self.started = None
            self.synchronized = False
            return None
        if source in self.dropped:
            if kind == 0 and code == 0 and value == 0:  # SYN_REPORT boundary
                return self.resync(source, now)
            return None
        if kind != 1 or code != POWER_KEY_CODE or value not in (0, 1, 2):
            return None
        if value == 1:
            if self.started is None:
                self.started = now
            self.down.add(source)
            self.cycle_sources.add(source)
        elif value == 0 and source in self.down:
            self.down.remove(source)
            if self.down:
                return None
            sources = set(self.cycle_sources)
            self.cycle_sources.clear()
            duration = now - self.started
            self.started = None
            if duration >= self.threshold:
                self.long = True
            if self.long:
                return 'power_long_press'
            suppressed = bool(sources & self.resync_hold)
            self.resync_hold.difference_update(sources)
            if suppressed:
                self.last_release = now
                return None
            target_source = next(iter(sources)) if len(sources) == 1 else source
            duplicate = bool(
                self.last_toggle_at is not None
                and self.last_toggle_source is not None
                and self.last_toggle_source != target_source
                and 0 <= now - self.last_toggle_at <= self.dedup_window + 1e-9)
            bounce = (self.last_release is not None and
                      now - self.last_release < self.debounce)
            self.last_release = now
            if bounce or duplicate:
                return None
            self.last_toggle_source = target_source
            self.last_toggle_at = now
            return 'toggle'
        return None

    def seconds(self, now):
        valid_time(now)
        if now < self.last_time:
            raise ValueError('power_clock_backwards')
        held = now-self.started if self.started is not None else 0
        if held >= self.threshold:
            self.long = True
        return max(self.threshold, held) if self.long else held


class BrightnessScreen:
    """Only brightness, never bl_power/DPMS/suspend; readback is mandatory.

    Construct with explicit fixture paths in HOST tests. Native integration uses
    fixed paths and ignores environment overrides. actual_brightness is not a gate.

    rev: if the DSI connector is already DPMS-off (e.g. KWin/Plasma's own idle
    blanking fired), a brightness write alone cannot light the panel.  The wake
    branch therefore asserts DPMS On once, bounded and fail-soft, before restoring
    the saved brightness.  The off branch never touches DPMS.

    rev: short-press always reads the real panel backlight
    (/sys/class/backlight/panel0-backlight/brightness) before deciding off vs on.
    If actual brightness is 0 (for example an external blank left the in-memory
    screen_enabled flag stale), it takes the wake/restore branch directly:
    saved_brightness when valid, otherwise the default 1800 (clamped to
    max_brightness), and DPMS is asserted On.
    """
    DSI_DPMS = DEFAULT_DPMS_PATH
    WAKE_DEFAULT_BRIGHTNESS = DEFAULT_WAKE_BRIGHTNESS

    def __init__(self, panel, run, dpms_path=None):
        self.panel, self.run = Path(panel), Path(run)
        self.dpms_path = (Path(dpms_path) if dpms_path is not None
                          else Path(DEFAULT_DPMS_PATH))
        self.WAKE_DEFAULT_BRIGHTNESS = DEFAULT_WAKE_BRIGHTNESS

    def ensure_dpms_on(self):
        try:
            if not self.dpms_path.is_file():
                return
            state = self.dpms_path.read_text(encoding='ascii').strip()
            if state != 'On':
                self.dpms_path.write_text('On\n', encoding='ascii')
        except OSError:
            pass

    @staticmethod
    def number(path):
        text = path.read_text(encoding='ascii').strip()
        if not text.isdecimal():
            raise ValueError('screen_number')
        return int(text)

    def actual_brightness(self):
        """rev: read the real panel backlight level for off/on routing."""
        return self.number(self.panel/'brightness')

    def blank(self):
        """Drop the real backlight to 0 after saving a positive restore level."""
        maximum = self.number(self.panel/'max_brightness')
        current = self.actual_brightness()
        if not 1 <= maximum <= 65535 or not 0 <= current <= maximum:
            raise ValueError('screen_range')
        self.run.mkdir(mode=0o700, parents=True, exist_ok=True)
        saved = self.run/'saved_brightness'
        marker = self.run/'screen_off'
        if current:
            # Persist restore value before blanking; failed write leaves screen lit.
            saved.write_text(str(current)+'\n', encoding='ascii')
        (self.panel/'brightness').write_text('0\n', encoding='ascii')
        if self.number(self.panel/'brightness') != 0:
            raise ValueError('screen_readback')
        marker.touch()
        return 0

    def wake(self):
        """rev: restore saved_brightness or default 1800, asserting DPMS On."""
        maximum = self.number(self.panel/'max_brightness')
        if not 1 <= maximum <= 65535:
            raise ValueError('screen_range')
        self.run.mkdir(mode=0o700, parents=True, exist_ok=True)
        saved = self.run/'saved_brightness'
        marker = self.run/'screen_off'
        try:
            target = self.number(saved)
            if target <= 0:
                raise ValueError('screen_saved_zero')
        except (FileNotFoundError, ValueError):
            target = min(self.WAKE_DEFAULT_BRIGHTNESS, maximum)
        target = min(target, maximum)
        # rev: panel may be DPMS-off from session idle blanking; a brightness
        # write cannot light it.  Restore DPMS first (fail-soft, bounded write).
        self.ensure_dpms_on()
        (self.panel/'brightness').write_text(str(target)+'\n', encoding='ascii')
        if self.number(self.panel/'brightness') != target:
            raise ValueError('screen_readback')
        marker.unlink(missing_ok=True)
        return target

    def toggle(self):
        """rev: route off vs wake from the real backlight, never stale state."""
        current = self.actual_brightness()
        if current == 0:
            return self.wake()
        return self.blank()


class PowerKeys:
    EVENT = struct.Struct('<qqHHi')  # pinned Linux arm64 input_event, 24 bytes

    def __init__(self, keys, *, allow_empty=False, allow_uninhibited_touch=False,
                 dpms=None, touch_rearm=None, screen_off_mode=None,
                 sleep_control=None, clock=None, eviocgkey=None):
        self.fds, self.buffers = [], {}
        self.poll_time_fds = set()
        # rev: the exact paths whose FDs are actually open.  helpers-status
        # reports these so active=true cannot mean "two sysfs rows discovered".
        self.armed_events = []
        self.state = PowerState()
        self.state._key_held_probe = self._probe_key_held
        self.screen_enabled = False
        self.screen_blanked = False
        self.sleep_state = 'ON'
        self.last_sleep_result = None
        self.screen = BrightnessScreen(DEFAULT_BACKLIGHT_PATH,
                                       DEFAULT_RUNTIME_DIR,
                                       dpms_path=DEFAULT_DPMS_PATH)
        self.dpms = dpms
        self.last_dpms = None
        # rev: post-DPMS-on touch-path probe/rearm owner (optional).  It is
        # read-only in observe mode; see rev.py.
        self.touch_rearm = touch_rearm
        self.last_rearm = None
        # rev: unplugged short-press s2idle owner and post-wake cooldown.
        self.sleep_control = (sleep_control if sleep_control is not None
                              else S2IdleControl())
        self.clock = clock or time.monotonic
        # rev: optional injectable EVIOCGKEY probe for host tests.
        self.eviocgkey = eviocgkey
        self.wake_suppress_until = 0.0
        # rev: which arm blanks the panel, and whether this helper actually
        # turned DPMS off (only then may it turn DPMS back on).
        self.screen_off_mode = normalize_screen_off_mode(screen_off_mode)
        self.dpms_off_active = False
        # rev: the BML_POWERKEY notes must land in the KDE /run view that the
        # supervisor mirrors into helpers-status.json (set in supervise()).
        self.note_path = POWERKEY_LOG
        self.last_screen_error = None
        self.arm_error = None
        self.touch_inhibitor = TouchInhibitor()
        # Explicit fixture/diagnostic opt-out only; production fails visibly lit.
        self.allow_uninhibited_touch = allow_uninhibited_touch
        try:
            self.arm(keys)
            if not allow_empty and not self.fds:
                raise ValueError('power_key_unreadable')
        except BaseException:
            self.close()
            raise

    def arm(self, keys):
        """Open every not-yet-armed key node, including late PMIC nodes.

        rev: the old ``if self.fds: return`` made a later-discovered event6/
        event7 impossible to add after the first event0 arm.  New paths are now
        appended; duplicate paths are skipped.  A missing node is recovered from
        sysfs first, and only an unrecoverable node is skipped.
        """
        skipped = False
        for key in keys or ():
            path = str(key.get('event') or '')
            if not path or path in self.armed_events:
                continue
            if not key.get('readable'):
                ensure_event_node(path)
            import fcntl
            try:
                fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
            except OSError as exc:
                if exc.errno in NODE_SKIP_ERRNOS:
                    skipped = True
                    self.arm_error = 'power_key_node_missing'
                    continue
                raise
            try:
                # Linux EVIOCSCLOCKID, CLOCK_MONOTONIC: queued release duration
                # must use event time, not the later supervisor poll time.
                fcntl.ioctl(fd, 0x400445a0, struct.pack('@i', 1))
            except OSError as exc:
                if exc.errno in (errno.EINVAL, errno.ENOTTY, errno.EOPNOTSUPP):
                    self.poll_time_fds.add(fd)
                else:
                    os.close(fd)
                    raise ValueError('power_event_clock_unavailable') from None
            except BaseException:
                os.close(fd)
                raise ValueError('power_event_clock_unavailable') from None
            self.fds.append(fd)
            self.buffers[fd] = b''
            self.armed_events.append(path)
        if self.fds and not skipped:
            self.arm_error = None

    def _probe_key_held(self, fd):
        probe = self.eviocgkey or eviocgkey_power_held
        try:
            return probe(fd)
        except (OSError, ValueError, TypeError):
            return None

    def seconds(self, now):
        valid_time(now)
        pending = []
        for fd in self.fds:
            for _ in range(16):
                try:
                    raw = os.read(fd, self.EVENT.size*32)
                except BlockingIOError:
                    break
                if not raw:
                    raise ValueError('power_key_read_failed')
                data = self.buffers[fd] + raw
                while len(data) >= self.EVENT.size:
                    sec, usec, kind, code, value = self.EVENT.unpack(data[:self.EVENT.size])
                    if fd in getattr(self, 'poll_time_fds', ()):
                        # Unsupported clock selection: never mix kernel clock
                        # values with the supervisor's monotonic poll clock.
                        at = now
                    else:
                        if not 0 <= usec < 1000000:
                            raise ValueError('power_event_time')
                        at = sec+usec/1000000
                    pending.append((at, fd, kind, code, value))
                    data = data[self.EVENT.size:]
                self.buffers[fd] = data
            else:
                raise ValueError('power_input_flood')
        # rev: evdev was explicitly configured for CLOCK_MONOTONIC and
        # self.clock() is the same MONOTONIC domain.  Never mix /proc/uptime
        # (which includes suspend time) into key duration arithmetic.
        read_now = now
        try:
            clock_now = self.clock()
            valid_time(clock_now)
            if isinstance(now, (int, float)) and math.isfinite(now):
                # Same MONOTONIC domain in production; keep artificial
                # fixture clocks isolated when they differ wildly.
                if abs(clock_now - now) <= 5.0:
                    read_now = max(now, clock_now)
        except (OSError, ValueError, TypeError):
            read_now = now
        # A real fd read can return a press and release from the same poll;
        # both timestamps belong to the fresh read window, not stale ``now``.
        future_limit = max(now, read_now) + POWER_EVENT_JITTER
        toggles = 0
        for at, fd, kind, code, value in sorted(pending, key=lambda event: event[0]):
            last_time = getattr(self.state, 'last_time', 0)
            if (isinstance(last_time, (int, float)) and
                    isinstance(at, (int, float)) and
                    0 < last_time - at <= 0.05):
                # rev: cross-FD (event0/event6) microsecond jitter must not
                # discard a release and leave the key latched as held.
                at = last_time
            if at > future_limit:
                raise ValueError('power_event_future')
            action = self.state.feed(fd, kind, code, value, at)
            toggles += action == 'toggle'
        effective_now = read_now
        held = self._state_held_seconds(effective_now)
        if (not self.state.long and
                held >= getattr(self.state, 'threshold', 3.0) and
                self._all_held_evdev_keys_released()):
            # rev: the kernel key bitmap proves the physical key is up;
            # clear only the stale in-memory down state and never latch
            # power_long_press from a lost release.
            self._clear_stale_power_down()
            return 0.0
        held = self.state.seconds(effective_now)
        # Long-press safety always takes precedence over queued short actions.
        if (not self.state.long and toggles and
                (getattr(self, 'screen_enabled', False) or
                 getattr(self, 'screen_blanked', False) or
                 getattr(self, 'sleep_state', None) in ('BLANKED', 'ON'))):
            for _ in range(toggles):
                try:
                    self.toggle_screen()
                except (OSError, ValueError, subprocess.SubprocessError):
                    # Short-toggle failure never disables the long-press owner.
                    self.last_screen_error = 'screen_toggle_failed'
        return held

    def _state_held_seconds(self, now):
        """Held duration the active state class would use for long-press."""
        if hasattr(self.state, 'primary_started'):
            started = getattr(self.state, 'primary_started', None)
        else:
            started = getattr(self.state, 'started', None)
        return now - started if started is not None else 0.0

    def _all_held_evdev_keys_released(self):
        """True only when every held evdev fd proves KEY_POWER is up."""
        fds = set()
        for attr in ('down', 'primary_down'):
            values = getattr(self.state, attr, None)
            if values:
                try:
                    fds.update(values)
                except TypeError:
                    return False
        if not fds:
            return False
        probe = self.eviocgkey or eviocgkey_power_held
        for fd in fds:
            try:
                if probe(fd) is not False:
                    return False
            except (OSError, ValueError, TypeError):
                return False
        return True

    def _clear_stale_power_down(self):
        """Clear stale press state proven released by EVIOCGKEY."""
        for attr in ('down', 'primary_down'):
            values = getattr(self.state, attr, None)
            if values is not None and hasattr(values, 'clear'):
                values.clear()
        for attr in ('started', 'primary_started'):
            if hasattr(self.state, attr):
                setattr(self.state, attr, None)
        if hasattr(self.state, 'long'):
            self.state.long = False
        _pkey_note('stale_power_down_cleared_by_eviocgkey',
                   screen_off_mode=self.screen_off_mode,
                   dpms_off_active=bool(getattr(self, 'dpms_off_active', False)),
                   path=self.note_path)

    def activate(self):
        """Install signal cleanup only for an active foreground supervisor."""
        self.touch_inhibitor.install_signal_handlers()

    def release_touch(self):
        status = self.touch_inhibitor.close()
        if not status['ok']:
            self.last_screen_error = 'touch_ungrab_failed'
        return status

    def _dpms(self, mode):
        """Best-effort DPMS transition; returns None when not wired (HOST)."""
        if self.dpms is None:
            return None
        try:
            result = self.dpms.set(mode)
        except (OSError, ValueError, subprocess.SubprocessError):
            result = {'requested': mode, 'rc': None, 'error': 'exception',
                      'accepted': False}
        if not isinstance(result, dict):
            result = {'requested': mode, 'rc': None, 'error': 'invalid',
                      'accepted': False}
        self.last_dpms = result
        return result

    def _sync_sleep_result_path(self):
        if self.sleep_control is not None and hasattr(self.sleep_control, 'result_path'):
            self.sleep_control.result_path = self.screen.run/'s2idle-result.json'

    def sleep_busy(self):
        if self.sleep_state in ('PREPARING_SLEEP', 'RESUMING'):
            return True
        sc = self.sleep_control
        if sc is not None and hasattr(sc, 'is_busy'):
            try:
                return bool(sc.is_busy())
            except (OSError, ValueError):
                return True
        return False

    def _inhibit_touch_after_blank(self):
        try:
            paths = discover_touch_nodes()
        except (OSError, ValueError):
            self.release_touch()
            self.last_screen_error = 'touch_inhibit_failed'
            _pkey_note('screen_off_grab_failed_kept_off', target=0,
                       error=self.last_screen_error,
                       screen_off_mode=self.screen_off_mode,
                       path=self.note_path)
            return
        if paths:
            try:
                self.touch_inhibitor.screen_off(paths)
                return
            except (OSError, ValueError):
                self.release_touch()
                self.last_screen_error = 'touch_inhibit_failed'
                _pkey_note('screen_off_grab_failed_kept_off', target=0,
                           error=self.last_screen_error,
                           screen_off_mode=self.screen_off_mode,
                           path=self.note_path)
                return
        self.last_screen_error = 'touch_inhibit_unavailable'
        _pkey_note('screen_off_ungrabbed_kept_off', target=0,
                   error=self.last_screen_error,
                   screen_off_mode=self.screen_off_mode,
                   path=self.note_path)

    def _wake_from_blank(self):
        target = self.screen.wake()
        self.screen_blanked = False
        self.screen_enabled = True
        self.sleep_state = 'ON'
        self.last_screen_error = None
        dpms = None
        if self.dpms_off_active:
            dpms = self._dpms('on')
            self.dpms_off_active = False
            _pkey_note('dpms_on', target=target, dpms=dpms,
                       screen_off_mode=self.screen_off_mode,
                       dpms_off_active=False, path=self.note_path)
        else:
            _pkey_note('screen_on_brightness_only', target=target,
                       screen_off_mode=self.screen_off_mode,
                       dpms_off_active=False, path=self.note_path)
        status = self.touch_inhibitor.screen_on()
        if not status['ok']:
            self.last_screen_error = 'touch_ungrab_failed'
        if self.touch_rearm is not None and (
                dpms is not None
                or getattr(self.touch_rearm, 'mode', 'observe') == 'observe'):
            try:
                evidence = self.touch_rearm.after_dpms_on(dpms)
                if not isinstance(evidence, dict):
                    evidence = {'schema': 1, 'error': 'touch_rearm_invalid'}
            except (OSError, ValueError, subprocess.SubprocessError):
                evidence = {'schema': 1, 'error': 'touch_rearm_failed'}
            self.last_rearm = evidence
            _pkey_note('dpms_on_touch_rearm', target=target, dpms=dpms,
                       rearm=evidence, screen_off_mode=self.screen_off_mode,
                       path=self.note_path)

    def poll_sleep_transaction(self):
        """rev/B4: poll the one async s2idle child and settle its result."""
        sc = self.sleep_control
        if sc is None or not hasattr(sc, 'poll_sleep'):
            return None
        polled = sc.poll_sleep()
        if not isinstance(polled, dict) or polled.get('state') != 'exited':
            return polled
        self._sync_sleep_result_path()
        result = sc.finish_sleep()
        self.last_sleep_result = result
        if not isinstance(result, dict):
            result = {'ok': False, 'display_restored': False,
                      'freeze_confirmed': False, 'error': 'invalid_result'}
        display = result.get('display_restored') is True
        confirmed = result.get('freeze_confirmed') is True
        if confirmed and display:
            self.screen_blanked = False
            self.screen_enabled = True
            self.sleep_state = 'ON'
            self.dpms_off_active = False
            self.wake_suppress_until = self.clock() + S2IDLE_WAKE_SUPPRESS_SECONDS
            if result.get('degraded'):
                self.last_screen_error = 's2idle_degraded'
                _pkey_note('s2idle_degraded', target=None,
                           error='wake_degraded',
                           screen_off_mode=self.screen_off_mode,
                           dpms_off_active=False, path=self.note_path)
            else:
                self.last_screen_error = None
            _pkey_note('s2idle_return', target=None,
                       screen_off_mode=self.screen_off_mode,
                       dpms_off_active=False, path=self.note_path)
            try:
                self.touch_inhibitor.screen_on()
            except (OSError, ValueError):
                pass
            return result
        err = result.get('error') or 'sleep_not_confirmed'
        _pkey_note('s2idle_return', target=None, error=str(err)[:48],
                   screen_off_mode=self.screen_off_mode,
                   dpms_off_active=False, path=self.note_path)
        # Conservative uncertain-result handling: inspect the real panel once.
        try:
            actual = self.screen.actual_brightness()
        except (OSError, ValueError):
            actual = None
        if isinstance(actual, int) and actual > 0:
            self.screen_blanked = False
            self.screen_enabled = True
            self.sleep_state = 'ON'
            self.last_screen_error = 's2idle_uncertain_lit'
            _pkey_note('s2idle_uncertain_lit', target=actual,
                       screen_off_mode=self.screen_off_mode,
                       dpms_off_active=bool(self.dpms_off_active),
                       path=self.note_path)
        else:
            self.screen_blanked = True
            self.screen_enabled = False
            self.sleep_state = 'BLANKED'
            self.last_screen_error = 's2idle_failed_kept_dark'
            self._inhibit_touch_after_blank()
        return result

    def toggle_screen(self):
        now = self.clock()
        if now < self.wake_suppress_until:
            # rev: the power key that resumed s2idle may still be queued in
            # evdev.  Never treat it as a second screen-off request.
            self.last_screen_error = None
            _pkey_note('wake_press_suppressed',
                       screen_off_mode=self.screen_off_mode,
                       dpms_off_active=False, path=self.note_path)
            return
        if self.sleep_busy():
            self.last_screen_error = None
            _pkey_note('s2idle_busy_suppressed',
                       screen_off_mode=self.screen_off_mode,
                       dpms_off_active=False, path=self.note_path)
            return
        if (self.sleep_control is not None
                and self.sleep_control.lock_busy()):
            # An external baremetal-sleep.sh run (including its wake chain) owns
            # the screen; ignore short toggles until it releases the lock.
            self.last_screen_error = None
            _pkey_note('s2idle_lock_suppressed',
                       screen_off_mode=self.screen_off_mode,
                       dpms_off_active=False, path=self.note_path)
            return
        # rev/738: read the actual panel backlight before deciding off vs on.
        try:
            current_brightness = self.screen.actual_brightness()
        except (OSError, ValueError):
            current_brightness = None
        if current_brightness == 0 or self.screen_blanked:
            self._wake_from_blank()
            return
        # rev: complete visual blank on the fast path before any long
        # s2idle transaction or network/BT preparation.
        want_sleep = False
        sleep_reason = None
        if self.sleep_control is not None:
            try:
                want_sleep, sleep_reason = self.sleep_control.should_sleep()
            except (OSError, ValueError):
                want_sleep, sleep_reason = False, 'sleep_precheck_error'
        try:
            target = self.screen.blank()
        except (OSError, ValueError):
            self.last_screen_error = 'screen_blank_failed'
            raise
        self.screen_blanked = True
        self.screen_enabled = False
        self.sleep_state = 'BLANKED'
        if (want_sleep and self.sleep_control is not None
                and hasattr(self.sleep_control, 'begin_sleep')):
            # rev: the sleep helper preflight requires grabbed_count=0.
            try:
                self.release_touch()
            except (OSError, ValueError):
                pass
            self._sync_sleep_result_path()
            try:
                started = self.sleep_control.begin_sleep()
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                started = {'started': False, 'error': type(exc).__name__}
            if isinstance(started, dict) and started.get('started') is True:
                self.sleep_state = 'PREPARING_SLEEP'
                self.dpms_off_active = False
                self.last_screen_error = None
                _pkey_note('s2idle_enter', target=0,
                           screen_off_mode=self.screen_off_mode,
                           dpms_off_active=False, path=self.note_path)
                return
            err = ((started.get('error') if isinstance(started, dict)
                    else None) or sleep_reason or 'sleep_begin_failed')
            _pkey_note('s2idle_fallback_brightness', target=0,
                       error=str(err)[:48],
                       screen_off_mode=self.screen_off_mode,
                       dpms_off_active=False, path=self.note_path)
        elif self.sleep_control is not None and not want_sleep:
            _pkey_note('s2idle_skip_precheck', target=0,
                       error=str(sleep_reason or 'not_unplugged')[:48],
                       screen_off_mode=self.screen_off_mode,
                       dpms_off_active=False, path=self.note_path)
        self.dpms_off_active = False
        dpms = None
        if self.screen_off_mode == 'dpms':
            dpms = self._dpms('off')
            accepted = (isinstance(dpms, dict)
                        and bool(dpms.get('accepted')))
            self.dpms_off_active = accepted
            _pkey_note('dpms_off', target=target, dpms=dpms,
                       screen_off_mode=self.screen_off_mode,
                       dpms_off_active=self.dpms_off_active,
                       path=self.note_path)
        else:
            _pkey_note('screen_off_brightness_only', target=target,
                       screen_off_mode=self.screen_off_mode,
                       dpms_off_active=False, path=self.note_path)
        self._inhibit_touch_after_blank()

    def close(self):
        try:
            self.release_touch()
        finally:
            self.touch_inhibitor.restore_signal_handlers()
        for fd in self.fds:
            os.close(fd)
        self.fds = []
        self.buffers = {}
        self.poll_time_fds.clear()
        self.armed_events = []
