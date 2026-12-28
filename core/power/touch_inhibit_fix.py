"""Linux evdev EVIOCGRAB lifecycle helpers for touch inhibition.

Touch device names are supplied by the active DeviceProfile; when no profile
is configured the allowlist is empty and no device is grabbed.
"""
import argparse
try:
    import fcntl as _fcntl
except ImportError:  # Windows HOST tests can import the pure helpers.
    _fcntl = None
import json
import os
from pathlib import Path
import re
import signal
import sys

EVIOCGRAB = 0x40044590
ALLOWLIST = frozenset()
NEVER_GRAB = frozenset({"gpio-keys"})


def configure_from_profile(profile):
    """Apply touch/never-grab device names from a validated DeviceProfile."""
    global ALLOWLIST, NEVER_GRAB
    section = profile.section("input")
    allowlist = section["touch_device_names"]
    never = section.get("never_grab", [])
    conflict = set(allowlist) & set(never)
    if conflict:
        raise ValueError("input_conflict:touch_and_never_grab")
    ALLOWLIST = frozenset(allowlist)
    NEVER_GRAB = frozenset(never)


def configure_from_env(env=None):
    """Load BML_PROFILE when set; returns True if a profile was applied."""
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


def _linux_only_ioctl(fd, request, value):
    raise OSError("EVIOCGRAB requires Linux evdev")


def parse_input_devices(text, dev_root="/dev/input", allowlist=None,
                        never_grab=None):
    """Return allowlisted event paths from /proc/bus/input/devices text."""
    active_allow = ALLOWLIST if allowlist is None else frozenset(allowlist)
    active_never = (NEVER_GRAB if never_grab is None
                    else frozenset(never_grab))
    found = []
    for block in re.split(r"\n\s*\n", text):
        name_match = re.search(r'^N:\s+Name="([^"]+)"\s*$', block, re.M)
        if not name_match:
            continue
        name = name_match.group(1)
        if name in active_never or name not in active_allow:
            continue
        handlers = re.search(r"^H:\s+Handlers=(.*)$", block, re.M)
        if not handlers:
            continue
        for event in re.findall(r"(?<!\S)event(\d+)(?!\S)", handlers.group(1)):
            path = str(dev_root).rstrip("/") + "/event" + event
            if path not in found:
                found.append(path)
    return found


def discover_touch_nodes(proc_devices="/proc/bus/input/devices",
                         dev_root="/dev/input", allowlist=None,
                         never_grab=None):
    try:
        text = Path(proc_devices).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return parse_input_devices(text, dev_root, allowlist=allowlist,
                               never_grab=never_grab)


class TouchInhibitor:
    """Owns only touch FDs grabbed while the screen is off.

    Call screen_off() after the screen-off operation succeeds and screen_on()
    immediately after restoring brightness. close() is idempotent and releases
    all grabs before closing descriptors.
    """
    def __init__(self, opener=None, ioctl=None):
        self._open = os.open if opener is None else opener
        self._ioctl = (_fcntl.ioctl if _fcntl is not None else _linux_only_ioctl) if ioctl is None else ioctl
        self._fds = []
        self.last_error = None
        self._previous_handlers = {}

    @property
    def grabbed_count(self):
        return len(self._fds)

    def inhibit(self, paths):
        if self._fds:
            return {"ok": True, "grabbed": len(self._fds), "already_active": True}
        paths = list(paths or ())
        if not paths:
            raise ValueError("no_allowlisted_touch_nodes")
        acquired = []
        try:
            for path in paths:
                fd = self._open(path, getattr(os, "O_RDONLY", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0))
                try:
                    self._ioctl(fd, EVIOCGRAB, 1)
                except BaseException:
                    os.close(fd)
                    raise
                acquired.append(fd)
            self._fds = acquired
            self.last_error = None
            return {"ok": True, "grabbed": len(acquired)}
        except BaseException:
            self._release(acquired)
            self.last_error = "grab_failed"
            raise

    def release(self):
        failed = self._release(self._fds)
        self._fds = []
        self.last_error = "ungrab_failed" if failed else None
        return {"ok": not failed, "released": not failed}

    def _release(self, fds):
        failed = False
        for fd in reversed(list(fds)):
            try:
                self._ioctl(fd, EVIOCGRAB, 0)
            except OSError:
                failed = True
            finally:
                try:
                    os.close(fd)
                except OSError:
                    failed = True
        return failed

    def install_signal_handlers(self, signals=(signal.SIGTERM, signal.SIGINT)):
        if self._previous_handlers:
            return
        for sig in signals:
            self._previous_handlers[sig] = signal.getsignal(sig)
            signal.signal(sig, self._handle_signal)

    def restore_signal_handlers(self):
        previous, self._previous_handlers = self._previous_handlers, {}
        for sig, handler in previous.items():
            signal.signal(sig, handler)

    def _handle_signal(self, sig, frame):
        self.close()
        self.restore_signal_handlers()
        raise SystemExit(128 + int(sig))

    def screen_off(self, paths):
        return self.inhibit(paths)

    def screen_on(self):
        return self.release()

    def close(self):
        return self.release()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False


def grab_once(paths, opener=None, ioctl=None):
    """Test/diagnostic transaction: grab each path and always ungrab/close."""
    owner = TouchInhibitor(opener=opener, ioctl=ioctl)
    try:
        result = owner.inhibit(paths)
        return result
    finally:
        owner.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--grab-once", action="store_true", help="briefly grab allowlisted touch nodes, then release")
    parser.add_argument("--proc-devices", default="/proc/bus/input/devices")
    parser.add_argument("--dev-root", default="/dev/input")
    parser.add_argument("--profile", default=None)
    args = parser.parse_args(argv)
    if args.profile:
        try:
            from ..profile import load_profile
        except ImportError:
            from core.profile import load_profile
        configure_from_profile(load_profile(args.profile))
    else:
        configure_from_env()
    paths = discover_touch_nodes(args.proc_devices, args.dev_root)
    if args.dry_run or not args.grab_once:
        print(json.dumps({"ok": True, "status": "plan", "device_actions": 0, "nodes": paths}, sort_keys=True))
        return 0
    if sys.platform != "linux":
        print(json.dumps({"ok": False, "reason": "linux_only", "nodes": paths}, sort_keys=True))
        return 2
    try:
        result = grab_once(paths)
        print(json.dumps({"ok": True, "status": "grabbed_then_released", "nodes": paths,
                          "grabbed": result["grabbed"]}, sort_keys=True))
        return 0
    except (OSError, ValueError) as exc:
        print(json.dumps({"ok": False, "reason": "grab_failed", "error": type(exc).__name__,
                          "nodes": paths}, sort_keys=True))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

