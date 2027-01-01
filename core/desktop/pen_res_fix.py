#!/usr/bin/env python3
"""Set a non-zero resolution on stylus ABS_X/ABS_Y via EVIOCSABS.

Fail-soft by construction: this helper always exits 0 so a missing node or
ioctl failure can never block KWin startup.  It discovers the event node from
sysfs by device name (never a hard-coded event number), touches only the
configured axes on the configured stylus device, preserves every other
input_absinfo field, and writes only when the current resolution is 0
(idempotent).  Device name and target resolution come from
``DeviceProfile.desktop.pen_res_fix``.
"""
import json
import os
import struct
import sys
from pathlib import Path

try:
    from core.diagnostics import exception_diagnostic, log_diagnostic
except ImportError:
    def exception_diagnostic(stage, op, exc=None, detail=None):
        return {'stage': stage, 'op': op,
                'exc_type': type(exc).__name__ if exc is not None else 'None',
                'detail': '' if detail is None else str(detail)[:160]}

    def log_diagnostic(stage, op, exc=None, detail=None, stream=None):
        return exception_diagnostic(stage, op, exc, detail)

try:
    import fcntl
except ImportError:  # host unit tests inject a fake fcntl module
    fcntl = None

TARGET_NAME = 'touch_pen'
ABS_X = 0x00
ABS_Y = 0x01
AXES = ((ABS_X, 'ABS_X'), (ABS_Y, 'ABS_Y'))
TARGET_RESOLUTION = 100


def configure_from_profile(profile):
    """Apply stylus device name and target resolution from DeviceProfile."""
    global TARGET_NAME, TARGET_RESOLUTION
    section = profile.section("desktop").get("pen_res_fix")
    if not isinstance(section, dict):
        raise ValueError("missing desktop.pen_res_fix")
    TARGET_NAME = section["target_name"]
    TARGET_RESOLUTION = int(section["resolution"])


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
ABSINFO_FMT = '=6i'
ABSINFO_SIZE = struct.calcsize(ABSINFO_FMT)
_IOC_READ = 2
_IOC_WRITE = 1
_EV_TYPE = 0x45
_EV_ABS_BASE = 0x40


def eviocgabs(axis):
    """EVIOCGABS (read) request: _IOR('E', 0x40 + axis, struct input_absinfo)."""
    return ((_IOC_READ << 30) | (ABSINFO_SIZE << 16) |
            (_EV_TYPE << 8) | (_EV_ABS_BASE + axis))


def eviocsabs(axis):
    """EVIOCSABS (write) request: _IOW('E', 0x40 + axis, struct input_absinfo)."""
    return ((_IOC_WRITE << 30) | (ABSINFO_SIZE << 16) |
            (_EV_TYPE << 8) | (_EV_ABS_BASE + axis))


def find_pen_node(root):
    """Return the dev/input node whose sysfs device/name is the configured stylus node."""
    root = Path(root)
    input_dir = root / 'sys' / 'class' / 'input'
    try:
        entries = sorted(input_dir.glob('event*'))
    except OSError:
        entries = []
    for entry in entries:
        name_path = entry / 'device' / 'name'
        try:
            if not name_path.is_file() or name_path.is_symlink():
                continue
            name = name_path.read_text(encoding='utf-8', errors='replace').strip()
        except OSError:
            continue
        if name == TARGET_NAME:
            return root / 'dev' / 'input' / entry.name
    return None


def _read_abs(fd, axis):
    buf = bytearray(ABSINFO_SIZE)
    if fcntl is None:
        raise OSError('fcntl_unavailable')
    fcntl.ioctl(fd, eviocgabs(axis), buf, True)
    return list(struct.unpack(ABSINFO_FMT, buf))


def _write_abs(fd, axis, fields):
    if fcntl is None:
        raise OSError('fcntl_unavailable')
    fcntl.ioctl(fd, eviocsabs(axis), struct.pack(ABSINFO_FMT, *fields))


def _fields_record(fields):
    return {'value': fields[0], 'minimum': fields[1], 'maximum': fields[2],
            'fuzz': fields[3], 'flat': fields[4], 'resolution': fields[5]}


def _apply(root, dry_run):
    record = {
        'schema': 1,
        'tool': 'baremetal-pen-res-fix',
        'name': TARGET_NAME,
        'root': str(root),
        'node': None,
        'dry_run': bool(dry_run),
        'target_resolution': TARGET_RESOLUTION,
        'ok': False,
        'status': 'pending',
        'changed': 0,
        'axes': {},
        'errors': [],
    }
    node = find_pen_node(root)
    if node is None:
        record['status'] = 'absent'
        return record
    record['node'] = str(node)
    if not node.exists():
        record['status'] = 'node_missing'
        return record
    if dry_run:
        for axis, label in AXES:
            record['axes'][label] = {
                'axis': axis,
                'status': 'planned',
                'action': 'would_check_resolution',
                'target_resolution': TARGET_RESOLUTION,
            }
        record['ok'] = True
        record['status'] = 'dry_run'
        return record

    fd = None
    try:
        fd = os.open(str(node), os.O_RDWR)
        for axis, label in AXES:
            entry = {'axis': axis, 'changed': False}
            fields = _read_abs(fd, axis)
            entry['before'] = _fields_record(fields)
            resolution = fields[5]
            if resolution != 0:
                entry.update(status='skipped', action='skipped_nonzero')
                record['axes'][label] = entry
                continue
            new_fields = [fields[0], fields[1], fields[2], fields[3],
                          fields[4], TARGET_RESOLUTION]
            _write_abs(fd, axis, new_fields)
            check = _read_abs(fd, axis)
            entry['after'] = _fields_record(check)
            if check[5] != TARGET_RESOLUTION:
                entry.update(status='verify_failed', action='write_unverified')
                record['errors'].append('verify_' + label)
                record['axes'][label] = entry
                continue
            if check[:5] != fields[:5]:
                entry.update(status='preserve_failed', action='write_unverified')
                record['errors'].append('preserve_' + label)
                record['axes'][label] = entry
                continue
            entry.update(status='written', action='written', changed=True)
            record['changed'] += 1
            record['axes'][label] = entry
        if record['errors']:
            record['ok'] = False
            record['status'] = 'error'
        elif record['changed']:
            record['ok'] = True
            record['status'] = 'applied'
        else:
            record['ok'] = True
            record['status'] = 'skipped'
    except Exception as exc:  # noqa: BLE001 - fail-soft helper
        record['ok'] = False
        record['status'] = 'error'
        record['reason'] = type(exc).__name__
        record['diagnostic'] = exception_diagnostic(
            'pen_res_fix', 'apply', exc)
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
    return record


def parse_args(argv):
    root = '/'
    dry_run = False
    index = 0
    while index < len(argv):
        arg = argv[index]
        if arg == '--root':
            if index + 1 >= len(argv):
                raise ValueError('root_missing')
            root = argv[index + 1]
            index += 2
        elif arg.startswith('--root='):
            root = arg.split('=', 1)[1]
            index += 1
        elif arg == '--dry-run':
            dry_run = True
            index += 1
        elif arg == '--profile':
            if index + 1 >= len(argv):
                raise ValueError('profile_missing')
            from pathlib import Path as _Path
            try:
                from ..profile import load_profile
            except ImportError:
                from core.profile import load_profile
            configure_from_profile(load_profile(_Path(argv[index + 1])))
            index += 2
        elif arg.startswith('--profile='):
            from pathlib import Path as _Path
            try:
                from ..profile import load_profile
            except ImportError:
                from core.profile import load_profile
            configure_from_profile(load_profile(_Path(arg.split('=', 1)[1])))
            index += 1
        else:
            raise ValueError('unknown_arg')
    return Path(root), dry_run


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not any(a == '--profile' or a.startswith('--profile=') for a in argv):
        configure_from_env()
    record = None
    try:
        root, dry_run = parse_args(argv)
        record = _apply(root, dry_run)
    except Exception as exc:  # noqa: BLE001 - always emit one JSON line
        record = {
            'schema': 1, 'tool': 'baremetal-pen-res-fix', 'name': TARGET_NAME,
            'ok': False, 'status': 'error', 'reason': type(exc).__name__,
            'changed': 0, 'axes': {}, 'errors': [],
            'diagnostic': exception_diagnostic(
                'pen_res_fix', 'main', exc),
        }
    try:
        sys.stdout.write('BML_PEN_RES_FIX ' +
                         json.dumps(record, sort_keys=True, ensure_ascii=False) +
                         '\n')
        sys.stdout.flush()
    except Exception as exc:  # noqa: BLE001 - never fail the boot chain
        log_diagnostic('pen_res_fix', 'stdout_flush', exc)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
