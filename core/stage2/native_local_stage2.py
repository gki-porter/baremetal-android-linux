#!/usr/bin/env python3
# Copyright (c) 2026 BareMetal-Linux contributors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Stage 2 native session and desktop hardware orchestrator.

The default mode is a read-only plan (``--check-plan`` / ``--dry-run``) that
performs zero device writes and prints a complete JSON plan.  ``--live``
executes on the native device only and performs, in order:

1. idempotent repair of ``/dev/urandom``, ``/dev/random``, ``/dev/uhid`` and
   the ``/dev/shm`` tmpfs;
2. persistent ext4 mount, OverlayFS upper/work/merged layout and the ext4
   home bind mount under ``/mnt/kde_root/root``;
3. wall-clock and ``Asia/Shanghai`` timezone seeding (fail-soft);
4. runtime staging of the public helper modules from the package;
5. display/touch stack: Quad-LM ``LD_PRELOAD=libdrm_duallm_kde.so`` and the
   ``vts_thp_uinput`` touch bridge;
6. audio stack: PipeWire, WirePlumber, PipeWire-Pulse and the
   ``pw_agm_mic_bridge.py`` microphone bridge;
7. connectivity: WCN7750 Wi-Fi and the 8M Bluetooth UART/BlueZ stack;
8. ``hexagonrpcd`` sensors;
9. supervisor-owned ``powerkey_screen_fix.py``, ``touch_inhibit_fix.py``,
   ``thermal_guard_fix.py`` and the ``dynfreq.py`` daemon;
10. ``kwin_wayland`` + ``plasmashell`` + ``maliit-keyboard`` / ``fcitx5``
    session supervision, bounded safety timers and the
    ``teardown_return_fix.py`` safe-return handoff.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import time

sys.dont_write_bytecode = True

SCHEMA = 1
TIMEZONE = "Asia/Shanghai"
ZONEINFO_PATH = Path("/usr/share/zoneinfo/Asia/Shanghai")
DEV_ROOT = Path("/dev")
KDE_ROOT = Path("/mnt/kde_root")
KDE_LOWER = Path("/mnt/kde_lower")
PERSIST_ROOT = Path("/mnt/m3-persist")
PERSIST_DEVICE_CANDIDATES = (
    "/dev/block/by-name/userdata",
    "/dev/mapper/m3_data_rw",
)
OVERLAY_UPPER = PERSIST_ROOT / "overlay" / "upper"
OVERLAY_WORK = PERSIST_ROOT / "overlay" / "work"
PERSIST_HOME = PERSIST_ROOT / "home" / "root"
RUNTIME_DIR = Path("/run/baremetal-linux")
XDG_RUNTIME_REL = "run/baremetal-linux/xdg"
XDG_RUNTIME_IN = "/run/baremetal-linux/xdg"
HELPER_ROOT_IN = "/opt/baremetal-linux"
PROFILE_REL = "devices/vivo-pad6-pro-sm8850/device.yaml"
PROFILE_IN = HELPER_ROOT_IN + "/" + PROFILE_REL
BRIDGE_PRELOAD_IN = "/usr/lib/libdrm_duallm_kde.so"
BRIDGE_PRELOAD_ALT_IN = HELPER_ROOT_IN + "/bridges/libdrm_duallm_kde.so"
TOUCH_BRIDGE_IN = HELPER_ROOT_IN + "/bridges/vts_thp_uinput"
DEV_NODE_SPECS = (
    ("urandom", 1, 9, 0o666),
    ("random", 1, 8, 0o666),
)
OPTIONAL_DEV_NODE_SPECS = (
    ("uhid", 10, None, 0o660),
)
TIMERS_PUBLIC = {
    "cutoff": 1400, "session": 1450, "stable": 600,
    "soft": 2280, "hard": 2400, "manual_hard": 86400,
}
TIMERS_RUNTIME = {
    "cutoff": 1400, "session": 1450, "stable": 600,
    "child_deadline_up": 1450, "soft": 2280, "hard": 2400,
}
RUN_MARKER_RE = re.compile(r"[A-Za-z0-9_-]{1,40}")
BOOT_SHA_RE = re.compile(r"[0-9a-f]{16}")
HEX64_RE = re.compile(r"[0-9a-f]{64}")
HOST_EPOCH_MIN = 1577836800
HOST_EPOCH_MAX = 4102444800
REQUIRED_SESSION_ROLES = ("kwin_wayland", "plasmashell")
OPTIONAL_SESSION_ROLES = ("maliit-keyboard", "fcitx5")
PMIC_POWER_MARKERS = ("pmic_pwrkey", "pm8941_pwrkey")
POWER_KEY_SCAN_INTERVAL = 10.0
POWER_KEY_ARM_RETRY_INTERVAL = 5.0
THERMAL_SAMPLE_INTERVAL = 1.0
THERMAL_INVALID_LIMIT = 2
RUNTIME_FILES = (
    ("core/__init__.py", False),
    ("core/profile.py", False),
    ("core/power/__init__.py", False),
    ("core/power/input_events.py", False),
    ("core/power/powerkey_screen_fix.py", False),
    ("core/power/touch_inhibit_fix.py", False),
    ("core/thermal/thermal_guard_fix.py", False),
    ("core/thermal/dynfreq.py", False),
    ("core/audio/pw_agm_mic_bridge.py", False),
    ("core/handoff/teardown_return_fix.py", False),
    ("core/desktop/__init__.py", False),
    ("core/desktop/baremetal-health-check.py", False),
    ("core/desktop/pen_res_fix.py", False),
    ("core/desktop/autobright_toggle.sh", True),
    ("devices/vivo-pad6-pro-sm8850/device.yaml", False),
)
BRIDGE_FILES = (
    ("bridges/touch/vts_thp_uinput", "bridges/vts_thp_uinput", True),
    ("bridges/display/libdrm_duallm_kde.c", None, False),
    ("bridges/touch/nvt_diff_uinput.c", None, False),
)
BRIDGE_BINARIES = (
    ("vts_thp_uinput", True),
    ("nvt_diff_uinput", True),
    ("libdrm_duallm_kde.so", False),
)
MAX_LOG_LINES = 200


class Stage2Error(ValueError):
    """Fail-closed orchestrator error with a stable machine reason."""

    def __init__(self, reason):
        self.reason = str(reason)
        super().__init__(self.reason)


def _require(condition, reason):
    if not condition:
        raise Stage2Error(reason)


def _sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1048576), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _is_int(value):
    return type(value) is int


def _p(path):
    """Render a target-device path with POSIX separators on every host."""
    return Path(path).as_posix()


def _read_json_bounded(path, limit=262144):
    path = Path(path)
    info = os.lstat(path)
    _require(not stat.S_ISLNK(info.st_mode), "json_symlink")
    _require(stat.S_ISREG(info.st_mode), "json_not_regular")
    _require(0 < info.st_size <= limit, "json_size")
    try:
        return json.loads(path.read_bytes().decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise Stage2Error("json_invalid") from None


def _atomic_json(path, document):
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    data = (json.dumps(document, sort_keys=True, ensure_ascii=False)
            + "\n").encode("utf-8")
    temp = path.with_name("." + path.name + ".tmp." + os.urandom(4).hex())
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor = os.open(temp, flags, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    except OSError:
        try:
            if temp.exists():
                temp.unlink()
        except OSError:
            pass
        raise Stage2Error("write_failed:" + path.name) from None
    return data


def _uptime():
    try:
        return float(Path("/proc/uptime").read_text(encoding="ascii")
                     .split()[0])
    except (OSError, ValueError, IndexError):
        return 0.0


def _boot_sha16(boot_id_path=None):
    path = (Path(boot_id_path) if boot_id_path is not None
            else Path("/proc/sys/kernel/random/boot_id"))
    try:
        info = os.lstat(path)
    except OSError:
        return None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        return None
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    if len(raw) > 128:
        return None
    try:
        text = raw.decode("ascii").strip()
    except UnicodeDecodeError:
        return None
    if not re.fullmatch(
            r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
            text) or not any(ch != "0" for ch in text.replace("-", "")):
        return None
    return _sha256_bytes(text.encode("ascii"))[:16]


def _parse_epoch(value):
    if value is None:
        return None
    if type(value) is bool or type(value) is not int:
        raise Stage2Error("wall_clock_epoch_type")
    if not HOST_EPOCH_MIN <= value <= HOST_EPOCH_MAX:
        raise Stage2Error("wall_clock_epoch_range")
    return value


def _validate_timers(timers):
    if not isinstance(timers, dict):
        raise Stage2Error("timers_schema")
    if not all(_is_int(value) for value in timers.values()):
        raise Stage2Error("timers_type")
    if timers not in (TIMERS_PUBLIC, TIMERS_RUNTIME):
        raise Stage2Error("timers_value")
    merged = dict(TIMERS_PUBLIC)
    for key in ("cutoff", "session", "stable", "soft", "hard"):
        merged[key] = timers[key]
    if "manual_hard" in timers:
        merged["manual_hard"] = timers["manual_hard"]
    if "child_deadline_up" in timers:
        merged["child_deadline_up"] = timers["child_deadline_up"]
    return merged


def _parse_bool_like(value):
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    lowered = str(value).strip().lower()
    if lowered in ("1", "true", "yes", "on"):
        return True
    if lowered in ("0", "false", "no", "off"):
        return False
    raise Stage2Error("bool_invalid")


def _load_launch(path, manual_override=None):
    timers = dict(TIMERS_PUBLIC)
    manual_return = False
    host_epoch = None
    run_marker = None
    boot_pin = None
    seed_sha = None
    if path is not None:
        document = _read_json_bounded(path)
        required = {
            "schema", "kind", "run_marker", "boot_sha16",
            "manual_return", "timers", "host_epoch_utc", "timezone",
            "seed_sha256", "package_pins_sha256",
            "original_init_sha256", "original_safe_return_sha256",
        }
        optional = {"session_trace"}
        _require(isinstance(document, dict), "launch_schema")
        _require(required <= set(document) <= (required | optional),
                 "launch_fields")
        if "session_trace" in document:
            _require(type(document["session_trace"]) is bool,
                     "launch_session_trace")
        _require(_is_int(document["schema"]) and document["schema"] == 1
                 and document["kind"] == "bml-stage2-launch",
                 "launch_identity")
        _require(isinstance(document["run_marker"], str)
                 and RUN_MARKER_RE.fullmatch(document["run_marker"])
                 is not None, "launch_run_marker")
        _require(isinstance(document["boot_sha16"], str)
                 and BOOT_SHA_RE.fullmatch(document["boot_sha16"])
                 is not None, "launch_boot_sha16")
        _require(type(document["manual_return"]) is bool,
                 "launch_manual_return")
        _require(document["timezone"] == TIMEZONE, "launch_timezone")
        _require(isinstance(document["seed_sha256"], str)
                 and HEX64_RE.fullmatch(document["seed_sha256"])
                 is not None, "launch_seed_sha256")
        for key in ("package_pins_sha256", "original_init_sha256",
                    "original_safe_return_sha256"):
            _require(isinstance(document[key], str)
                     and HEX64_RE.fullmatch(document[key]) is not None,
                     "launch_sha:" + key)
        timers = _validate_timers(document["timers"])
        manual_return = document["manual_return"]
        host_epoch = _parse_epoch(document["host_epoch_utc"])
        run_marker = document["run_marker"]
        boot_pin = document["boot_sha16"]
        seed_sha = document["seed_sha256"]
    override = _parse_bool_like(manual_override)
    if override is not None:
        manual_return = override
    return {
        "timers": timers,
        "manual_return": manual_return,
        "host_epoch_utc": host_epoch,
        "run_marker": run_marker,
        "boot_sha16": boot_pin,
        "seed_sha256": seed_sha,
    }


def _effective_timers(timers, manual_return):
    effective = dict(timers)
    if manual_return:
        manual_hard = timers.get("manual_hard", 86400)
        effective["cutoff"] = manual_hard
        effective["session"] = manual_hard
        effective["stable"] = timers.get("stable", 600)
        effective["soft"] = manual_hard
        effective["hard"] = manual_hard
    return effective


def _mount_unescape(text):
    return (text.replace("\\040", " ").replace("\\011", "\t")
            .replace("\\012", "\n").replace("\\134", "\\"))


def _read_mountinfo(path=Path("/proc/self/mountinfo")):
    mounts = []
    try:
        lines = Path(path).read_text(encoding="utf-8",
                                     errors="replace").splitlines()
    except OSError:
        return mounts
    for line in lines:
        left, sep, right = line.partition(" - ")
        if not sep:
            continue
        fields = left.split()
        tail = right.split()
        if len(fields) < 6 or len(tail) < 2:
            continue
        mounts.append({
            "mount_id": fields[0],
            "parent_id": fields[1],
            "major_minor": fields[2],
            "root": _mount_unescape(fields[3]),
            "target": _mount_unescape(fields[4]),
            "options": fields[5],
            "fstype": tail[0],
            "source": _mount_unescape(tail[1]),
            "super_options": tail[2] if len(tail) > 2 else "",
        })
    return mounts


def _mount_for(mounts, target):
    return _top_mount_entry(_mount_entries_for(mounts, target))


def _mount_entries_for(mounts, target):
    target_text = _p(target)
    return [entry for entry in mounts
            if isinstance(entry, dict)
            and entry.get("target") == target_text]


def _top_mount_entry(entries):
    """Return the unambiguous topmost entry of a stacked mount point."""
    if not entries:
        return None
    if len(entries) == 1:
        return entries[0]
    mount_ids = [str(entry.get("mount_id")) for entry in entries]
    if (any(not mount_id.isdigit() for mount_id in mount_ids)
            or len(set(mount_ids)) != len(mount_ids)):
        return None
    # Linux lists a mount stack bottom-to-top and allocates increasing mount
    # IDs, so both signals must agree on which entry is on top.  Any
    # disagreement is ambiguous and fails closed.
    newest_id = max(mount_ids, key=int)
    if mount_ids[-1] != newest_id:
        return None
    return entries[-1]


def _dev_node_state(dev_root, name, major, minor, mode):
    path = Path(dev_root) / name
    base = {
        "name": name,
        "path": _p(path),
        "desired_major": major,
        "desired_minor": minor,
        "desired_mode": oct(mode),
    }
    try:
        info = os.lstat(path)
    except OSError:
        return dict(base, status="missing")
    if stat.S_ISLNK(info.st_mode):
        return dict(base, status="symlink")
    if not stat.S_ISCHR(info.st_mode):
        return dict(base, status="wrong_type")
    actual_major = os.major(info.st_rdev)
    actual_minor = os.minor(info.st_rdev)
    actual_mode = stat.S_IMODE(info.st_mode)
    if actual_major == major and (minor is None or actual_minor == minor):
        status = ("present_correct" if actual_mode == mode
                  else "present_mode_mismatch")
    else:
        status = "wrong_device"
    return dict(base, **{
        "status": status,
        "major": actual_major,
        "minor": actual_minor,
        "mode": oct(actual_mode),
    })


def _uhid_minor(proc_misc=Path("/proc/misc")):
    try:
        text = Path(proc_misc).read_text(encoding="ascii", errors="replace")
    except OSError:
        return None
    for line in text.splitlines():
        fields = line.split()
        if len(fields) == 2 and fields[1] == "uhid" and fields[0].isdigit():
            return int(fields[0])
    return None


def probe_dev_nodes(dev_root=DEV_ROOT, proc_misc=Path("/proc/misc")):
    """Read-only inspection of the entropy, shared-memory and uhid nodes."""
    dev_root = Path(dev_root)
    nodes = [
        _dev_node_state(dev_root, name, major, minor, mode)
        for name, major, minor, mode in DEV_NODE_SPECS
    ]
    uhid_minor = _uhid_minor(proc_misc)
    optional = []
    for name, major, _minor, mode in OPTIONAL_DEV_NODE_SPECS:
        if uhid_minor is None:
            optional.append({
                "name": name, "path": _p(dev_root / name),
                "status": "skipped_minor_unknown",
            })
        else:
            optional.append(_dev_node_state(
                dev_root, name, major, uhid_minor, mode))
    shm_path = dev_root / "shm"
    try:
        shm_info = os.lstat(shm_path)
    except OSError:
        shm_info = None
    if shm_info is None:
        shm_status = "missing"
        shm_mode = None
    elif stat.S_ISLNK(shm_info.st_mode):
        shm_status = "symlink"
        shm_mode = None
    elif not stat.S_ISDIR(shm_info.st_mode):
        shm_status = "wrong_type"
        shm_mode = None
    else:
        shm_mode = oct(stat.S_IMODE(shm_info.st_mode))
        shm_status = ("present_correct"
                      if stat.S_IMODE(shm_info.st_mode) == 0o1777
                      else "present_mode_mismatch")
    mounts = _read_mountinfo()
    shm_mount = _mount_for(mounts, shm_path)
    shm = {
        "path": _p(shm_path),
        "status": shm_status,
        "mode": shm_mode,
        "desired_mode": "0o1777",
        "mounted_tmpfs": bool(shm_mount
                              and shm_mount.get("fstype") == "tmpfs"),
        "mount_fstype": None if shm_mount is None
        else shm_mount.get("fstype"),
        "mount_action": (
            "skip" if shm_mount is not None
            and shm_mount.get("fstype") == "tmpfs" else "mount_tmpfs"),
    }
    actions = []
    for node in nodes:
        if node["status"] != "present_correct":
            actions.append({
                "action": "mknod",
                "path": node["path"],
                "major": node["desired_major"],
                "minor": node["desired_minor"],
                "mode": node["desired_mode"],
                "current": node["status"],
            })
    if shm["mount_action"] == "mount_tmpfs":
        actions.append({
            "action": "mount_tmpfs",
            "path": _p(shm_path),
            "options": "size=512m,mode=1777",
            "current": shm_status,
        })
    if shm_status != "present_correct":
        actions.append({
            "action": "chmod_dir",
            "path": _p(shm_path),
            "mode": "0o1777",
            "current": shm_status,
        })
    for node in optional:
        if node["status"] not in ("present_correct",
                                  "skipped_minor_unknown"):
            actions.append({
                "action": "mknod_optional",
                "path": node["path"],
                "major": node.get("desired_major"),
                "minor": node.get("desired_minor"),
                "mode": node.get("desired_mode"),
                "current": node["status"],
            })
    return {
        "dev_root": _p(dev_root),
        "nodes": nodes,
        "optional_nodes": optional,
        "shm": shm,
        "actions": actions,
        "idempotent": len(actions) == 0,
    }


def repair_dev_nodes(dev_root=DEV_ROOT, proc_misc=Path("/proc/misc"),
                     run=None):
    """Apply the idempotent node repair in live mode."""
    run = run or _run_command
    dev_root = Path(dev_root)
    before = probe_dev_nodes(dev_root, proc_misc)
    result = {"ok": True, "repaired": [], "failed": []}
    if not dev_root.is_dir():
        try:
            dev_root.mkdir(mode=0o755, parents=True, exist_ok=True)
        except OSError:
            return {"ok": False, "repaired": [], "failed": ["dev_root"]}
    for name, major, minor, mode in DEV_NODE_SPECS:
        state = _dev_node_state(dev_root, name, major, minor, mode)
        if state["status"] == "present_correct":
            continue
        target = dev_root / name
        try:
            if os.path.lexists(target):
                info = os.lstat(target)
                if stat.S_ISDIR(info.st_mode):
                    raise OSError("directory")
                target.unlink()
            os.mknod(str(target), stat.S_IFCHR | mode,
                     os.makedev(major, minor))
            os.chmod(target, mode)
            after = _dev_node_state(dev_root, name, major, minor, mode)
            if after["status"] != "present_correct":
                raise OSError("verify_failed")
            result["repaired"].append(name)
        except (OSError, AttributeError):
            result["ok"] = False
            result["failed"].append(name)
    uhid_minor = _uhid_minor(proc_misc)
    if uhid_minor is not None:
        name, major, _minor, mode = OPTIONAL_DEV_NODE_SPECS[0]
        state = _dev_node_state(dev_root, name, major, uhid_minor, mode)
        if state["status"] != "present_correct":
            target = dev_root / name
            try:
                if os.path.lexists(target):
                    info = os.lstat(target)
                    if stat.S_ISDIR(info.st_mode):
                        raise OSError("directory")
                    target.unlink()
                os.mknod(str(target), stat.S_IFCHR | mode,
                         os.makedev(major, uhid_minor))
                os.chmod(target, mode)
                result["repaired"].append(name)
            except (OSError, AttributeError):
                result["failed"].append(name)
    shm_path = dev_root / "shm"
    try:
        if not os.path.lexists(shm_path):
            shm_path.mkdir(mode=0o1777)
            os.chmod(shm_path, 0o1777)
            result["repaired"].append("shm_dir")
        else:
            info = os.lstat(shm_path)
            if stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode):
                if stat.S_IMODE(info.st_mode) != 0o1777:
                    os.chmod(shm_path, 0o1777)
                    result["repaired"].append("shm_mode")
            else:
                raise OSError("shm_not_directory")
        mounts = _read_mountinfo()
        shm_mount = _mount_for(mounts, shm_path)
        if not (shm_mount and shm_mount.get("fstype") == "tmpfs"):
            done = run(
                ["mount", "-t", "tmpfs", "-o", "size=512m,mode=1777",
                 "tmpfs", str(shm_path)], timeout=5)
            if done.returncode == 0:
                result["repaired"].append("shm_mount")
            else:
                result["failed"].append("shm_mount")
    except OSError:
        result["failed"].append("shm")
    if any(entry in result["failed"] for entry in ("urandom", "random",
                                                   "shm")):
        result["ok"] = False
    result["before"] = before["actions"]
    return result


KDE_ROOTFS_IMAGE_CANDIDATES = (
    "/data/gsi/baremetal-linux/kde-rootfs.img",
    "/mnt/m3-persist/kde-rootfs.img",
)


def build_mount_plan(kde_root=KDE_ROOT, lower=KDE_LOWER,
                     persist_root=PERSIST_ROOT,
                     persist_devices=PERSIST_DEVICE_CANDIDATES,
                     overlay_upper=OVERLAY_UPPER,
                     overlay_work=OVERLAY_WORK,
                     persist_home=PERSIST_HOME,
                     kde_rootfs_candidates=KDE_ROOTFS_IMAGE_CANDIDATES):
    """Build the persistent ext4 + kde_lower loop + OverlayFS + home bind mount plan."""
    kde_root = Path(kde_root)
    lower = Path(lower)
    persist_root = Path(persist_root)
    overlay_upper = Path(overlay_upper)
    overlay_work = Path(overlay_work)
    persist_home = Path(persist_home)
    mounts = _read_mountinfo()
    device_choice = None
    device_status = "missing"
    for candidate in persist_devices:
        candidate_path = Path(candidate)
        try:
            info = os.stat(candidate_path)
        except OSError:
            continue
        if stat.S_ISBLK(info.st_mode):
            device_choice = str(candidate_path)
            device_status = "block_device"
            break
        device_status = "not_block_device"
    persist_entry = _mount_for(mounts, persist_root)
    if persist_entry is not None:
        if persist_entry.get("fstype") == "ext4":
            persist_action = "skip"
            persist_status = "mounted_ext4"
        else:
            persist_action = "blocked"
            persist_status = "mounted_other_fs"
    elif device_choice is not None:
        persist_action = "mount"
        persist_status = "not_mounted"
    else:
        persist_action = "blocked"
        persist_status = "device_missing"
    operations = [{
        "id": "persistent_ext4_mount",
        "required": True,
        "fstype": "ext4",
        "source": device_choice,
        "candidates": list(persist_devices),
        "target": _p(persist_root),
        "options": "rw,noatime",
        "action": persist_action,
        "current": persist_status,
        "device_status": device_status,
        "idempotence": "skip when target already mounted as ext4",
    }]
    directory_targets = (
        (overlay_upper, 0o700),
        (overlay_work, 0o700),
        (persist_home, 0o700),
        (kde_root, 0o755),
    )
    for index, (target, mode) in enumerate(directory_targets):
        exists = target.is_dir()
        operations.append({
            "id": "stack_directory_%d" % index,
            "required": True,
            "action": "skip" if exists else "mkdir",
            "target": _p(target),
            "mode": oct(mode),
            "current": "present" if exists else "missing",
            "idempotence": "mkdir -p with fixed mode; never follows symlink",
        })
    lower_entry = _mount_for(mounts, lower)
    kde_img_choice = None
    for img_cand in (kde_rootfs_candidates or ()):
        img_path = Path(img_cand)
        if img_path.is_file():
            kde_img_choice = str(img_path)
            break
    if lower_entry is not None:
        lower_action = "skip"
        lower_status = "mounted"
    elif lower.is_dir() and any(lower.iterdir()):
        lower_action = "skip"
        lower_status = "present_dir"
    elif kde_img_choice is not None:
        lower_action = "mount"
        lower_status = "not_mounted"
    elif lower.is_dir():
        lower_action = "skip"
        lower_status = "present_dir"
    else:
        lower_action = "blocked"
        lower_status = "lower_missing"
    operations.append({
        "id": "kde_lower_loop_mount",
        "required": True,
        "fstype": "ext4",
        "source": kde_img_choice,
        "candidates": list(kde_rootfs_candidates or ()),
        "target": _p(lower),
        "options": "loop,ro",
        "action": lower_action,
        "current": lower_status,
        "idempotence": "skip when /mnt/kde_lower is already mounted or populated",
    })
    overlay_options = (
        "lowerdir=%s,upperdir=%s,workdir=%s"
        % (_p(lower), _p(overlay_upper), _p(overlay_work))
    )
    kde_entry = _mount_for(mounts, kde_root)
    if kde_entry is not None:
        if kde_entry.get("fstype") == "overlay":
            overlay_action = "skip"
            overlay_status = "mounted_overlay"
        else:
            overlay_action = "blocked"
            overlay_status = "mounted_other_fs"
    elif lower_action in ("skip", "mount"):
        overlay_action = "mount"
        overlay_status = ("not_mounted" if lower_action == "skip"
                          else "mount_after_lower_loop")
    else:
        overlay_action = "blocked"
        overlay_status = "lower_missing"
    operations.append({
        "id": "overlay_mount",
        "required": True,
        "fstype": "overlay",
        "source": "overlay",
        "lowerdir": _p(lower),
        "upperdir": _p(overlay_upper),
        "workdir": _p(overlay_work),
        "target": _p(kde_root),
        "options": overlay_options,
        "action": overlay_action,
        "current": overlay_status,
        "idempotence": "skip when target already mounted as overlay",
    })
    home_target = kde_root / "root"
    home_entry = _mount_for(mounts, home_target)
    if home_entry is not None:
        home_action = "skip"
        home_status = "mounted"
    elif persist_home.is_dir():
        home_action = "mount"
        home_status = "not_mounted"
    else:
        home_action = "mount_after_mkdir"
        home_status = "source_missing"
    operations.append({
        "id": "home_bind_mount",
        "required": True,
        "fstype": "bind",
        "source": _p(persist_home),
        "target": _p(home_target),
        "options": "rw,bind",
        "action": home_action,
        "current": home_status,
        "idempotence": "skip when target already mounted; ext4 home preserved",
    })
    return {
        "kde_root": _p(kde_root),
        "lowerdir": _p(lower),
        "persistent_ext4": _p(persist_root),
        "overlay_upper": _p(overlay_upper),
        "overlay_work": _p(overlay_work),
        "home_source": _p(persist_home),
        "home_target": _p(home_target),
        "mount_table_entries": len(mounts),
        "operations": operations,
    }


def _run_command(argv, timeout=10, env=None, cwd=None):
    try:
        return subprocess.run(
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, encoding="utf-8",
            errors="replace", timeout=timeout, env=env, cwd=cwd,
            check=False)
    except (OSError, subprocess.SubprocessError):
        return subprocess.CompletedProcess(argv, 127, "", "spawn_failed")


def apply_mount_plan(plan, run=None, mounts_reader=None):
    """Apply the mount plan; return records and owned mount points."""
    run = run or _run_command
    reader = mounts_reader or _read_mountinfo
    records = []
    owned = []
    result = {"ok": True, "operations": records, "owned_mounts": owned}
    for operation in plan["operations"]:
        action = operation["action"]
        record = {"id": operation["id"], "action": action, "ok": True}
        if action in ("skip", "blocked"):
            if action == "blocked" and operation.get("required"):
                record["ok"] = False
                record["reason"] = operation["current"]
                result["ok"] = False
            records.append(record)
            if not record["ok"]:
                break
            continue
        target = Path(operation["target"])
        try:
            if action == "mkdir":
                if os.path.lexists(target) and os.path.islink(target):
                    raise OSError("symlink")
                target.mkdir(mode=int(operation["mode"], 8),
                             parents=True, exist_ok=True)
                os.chmod(target, int(operation["mode"], 8))
                records.append(record)
                continue
            if action in ("mount", "mount_after_mkdir"):
                if action == "mount_after_mkdir":
                    target.mkdir(mode=0o700, parents=True, exist_ok=True)
                    os.chmod(target, 0o700)
                target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                target.mkdir(mode=0o755, parents=True, exist_ok=True)
                if operation["fstype"] == "overlay":
                    argv = ["mount", "-t", "overlay", "overlay", "-o",
                            operation["options"], str(target)]
                elif operation["fstype"] == "bind":
                    argv = ["mount", "--bind", operation["source"],
                            str(target)]
                else:
                    argv = ["mount", "-t", operation["fstype"], "-o",
                            operation["options"], operation["source"],
                            str(target)]
                done = run(argv, timeout=15)
                record["returncode"] = done.returncode
                if done.returncode != 0:
                    record["ok"] = False
                    record["reason"] = "mount_failed"
                    result["ok"] = False
                    records.append(record)
                    break
                # Capture the fresh mount identity immediately after mounting.
                # Cleanup compares this ID against the live mount table before
                # every unmount so a replaced/foreign mount is never removed.
                # A stacked target (e.g. an owned id=11 overmounted by a
                # foreign id=12 before this snapshot) is ambiguous: never
                # record the outer foreign mount as owned.
                mount_entries = _mount_entries_for(reader(), target)
                if len(mount_entries) > 1:
                    owned.append({"id": operation["id"],
                                  "target": str(target),
                                  "mount_id": None})
                    record["ok"] = False
                    record["reason"] = "stacked_mount_conflict"
                    record["stacked_mount_ids"] = [
                        item.get("mount_id") for item in mount_entries]
                    result["ok"] = False
                    records.append(record)
                    break
                mount_entry = _mount_for(mount_entries, target)
                mount_id = (None if mount_entry is None
                            else mount_entry.get("mount_id"))
                owned.append({"id": operation["id"], "target": str(target),
                              "mount_id": mount_id})
                if mount_id is None:
                    record["ok"] = False
                    record["reason"] = "mount_identity_missing"
                    result["ok"] = False
                    records.append(record)
                    break
                records.append(record)
                continue
        except OSError as exc:
            record["ok"] = False
            record["reason"] = type(exc).__name__
            result["ok"] = False
        records.append(record)
        if not record["ok"] and operation.get("required"):
            break
    if result["ok"]:
        mounts = reader()
        for required_target in (plan["kde_root"], plan["home_target"],
                                plan["persistent_ext4"]):
            if _mount_for(mounts, required_target) is None:
                result["ok"] = False
                result.setdefault("missing_targets", []).append(
                    required_target)
    return result


def _set_wall_clock_ctypes(epoch):
    import ctypes

    class Timespec(ctypes.Structure):
        _fields_ = [("tv_sec", ctypes.c_long),
                    ("tv_nsec", ctypes.c_long)]

    libc = ctypes.CDLL(None, use_errno=True)
    timespec = Timespec(int(epoch), 0)
    result = libc.clock_settime(0, ctypes.byref(timespec))
    if result != 0:
        raise OSError("clock_settime_failed")


def _install_localtime(kde_root):
    kde_root = Path(kde_root)
    record = {"status": "refused", "source": _p(ZONEINFO_PATH),
              "target": _p(kde_root / "etc" / "localtime"),
              "timezone": TIMEZONE, "reason": None}
    try:
        source_info = os.lstat(ZONEINFO_PATH)
        if stat.S_ISLNK(source_info.st_mode) or not stat.S_ISREG(
                source_info.st_mode):
            record["reason"] = "zoneinfo_not_regular"
            return record
        data = ZONEINFO_PATH.read_bytes()
        if not data.startswith(b"TZif"):
            record["reason"] = "zoneinfo_invalid"
            return record
        etc_dir = kde_root / "etc"
        if etc_dir.exists() and os.path.islink(etc_dir):
            record["reason"] = "etc_symlink"
            return record
        etc_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
        target = etc_dir / "localtime"
        if os.path.islink(target):
            target.unlink()
        temp = etc_dir / (".localtime.tmp." + os.urandom(4).hex())
        try:
            temp.write_bytes(data)
            os.chmod(temp, 0o644)
            os.replace(temp, target)
        finally:
            if temp.exists():
                temp.unlink()
        timezone_path = etc_dir / "timezone"
        if not os.path.islink(timezone_path):
            timezone_path.write_text(TIMEZONE + "\n", encoding="ascii")
        record["status"] = "applied"
        record["bytes"] = len(data)
    except OSError as exc:
        record["reason"] = type(exc).__name__
    return record


def build_clock_plan(launch):
    epoch = launch.get("host_epoch_utc")
    return {
        "host_epoch_utc": epoch,
        "host_utc": (None if epoch is None else time.strftime(
            "%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))),
        "timezone": TIMEZONE,
        "zoneinfo": _p(ZONEINFO_PATH),
        "localtime_target": _p(KDE_ROOT / "etc" / "localtime"),
        "timezone_file_target": _p(KDE_ROOT / "etc" / "timezone"),
        "env": {"TZ": TIMEZONE},
        "methods": ["clock_settime(CLOCK_REALTIME)", "date -u -s @epoch"],
        "fail_policy": "fail_soft_clock_seed_never_blocks_desktop",
    }


def apply_wall_clock(epoch, kde_root=KDE_ROOT, run=None, now=time.time):
    run = run or _run_command
    record = {
        "schema": 1,
        "status": "refused",
        "reason": None,
        "seed_epoch": epoch,
        "epoch_before": None,
        "epoch_after": None,
        "method": None,
        "timezone": "skipped",
        "timezone_reason": None,
    }
    try:
        epoch = _parse_epoch(epoch)
        if epoch is None:
            record["reason"] = "clock_seed_absent"
        else:
            epoch_before = int(now())
            record["epoch_before"] = epoch_before
            if abs(epoch_before - epoch) <= 5:
                record["status"] = "skipped"
                record["reason"] = "clock_already_close"
                record["method"] = "none"
            else:
                method = "clock_settime"
                try:
                    _set_wall_clock_ctypes(epoch)
                except (OSError, AttributeError):
                    done = run(["date", "-u", "-s", "@%d" % epoch],
                               timeout=3)
                    method = "date"
                    if done.returncode != 0:
                        method = "none"
                record["method"] = method
                epoch_after = int(now())
                record["epoch_after"] = epoch_after
                if abs(epoch_after - epoch) <= 5:
                    record["status"] = "applied"
                else:
                    record["status"] = "refused"
                    record["reason"] = "clock_set_not_observed"
    except Stage2Error as exc:
        record["reason"] = exc.reason
    except (OSError, ValueError, TypeError) as exc:
        record["status"] = "refused"
        record["reason"] = type(exc).__name__
    timezone = _install_localtime(kde_root)
    record["timezone"] = timezone["status"]
    record["timezone_reason"] = timezone["reason"]
    record["timezone_detail"] = timezone
    return record


def stage_runtime_plan(package_root):
    package_root = Path(package_root)
    files = []
    for relative, executable in RUNTIME_FILES:
        source = package_root / relative
        files.append({
            "source": relative,
            "source_present": (source.is_file()
                               and not source.is_symlink()),
            "target": HELPER_ROOT_IN + "/" + relative,
            "mode": "0o755" if executable else "0o644",
            "required": relative.startswith("core/") or relative == PROFILE_REL,
        })
    bridges = []
    for name, executable in BRIDGE_BINARIES:
        source = package_root / "bridges" / name
        bridges.append({
            "source": "bridges/" + name,
            "source_present": (source.is_file()
                               and not source.is_symlink()),
            "target": HELPER_ROOT_IN + "/bridges/" + name,
            "mode": "0o755" if executable else "0o644",
            "required": False,
        })
    return {
        "package_root": str(package_root),
        "helper_root": HELPER_ROOT_IN,
        "profile": PROFILE_IN,
        "files": files,
        "bridges": bridges,
        "display_preload_candidates": [
            BRIDGE_PRELOAD_IN, BRIDGE_PRELOAD_ALT_IN],
    }


def stage_runtime_files(package_root, kde_root=KDE_ROOT):
    package_root = Path(package_root)
    helper_root = Path(kde_root) / "opt" / "baremetal-linux"
    staged = []
    for relative, executable in RUNTIME_FILES:
        source = package_root / relative
        _require(source.is_file() and not source.is_symlink(),
                 "runtime_source_missing:" + relative)
        destination = helper_root / relative
        _require(not destination.is_symlink(),
                 "runtime_destination_symlink:" + relative)
        destination.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        data = source.read_bytes()
        destination.write_bytes(data)
        os.chmod(destination, 0o755 if executable else 0o644)
        staged.append({"path": relative, "bytes": len(data),
                       "sha256": _sha256_bytes(data)})
    for name, executable in BRIDGE_BINARIES:
        source = package_root / "bridges" / name
        if not source.is_file() or source.is_symlink():
            continue
        destination = helper_root / "bridges" / name
        _require(not destination.is_symlink(),
                 "bridge_destination_symlink:" + name)
        destination.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        data = source.read_bytes()
        destination.write_bytes(data)
        os.chmod(destination, 0o755 if executable else 0o644)
        staged.append({"path": "bridges/" + name, "bytes": len(data),
                       "sha256": _sha256_bytes(data)})
    return {"ok": True, "helper_root": str(helper_root), "staged": staged}


def _service_plan(package_root):
    return [
        {
            "role": "display_preload",
            "description": "Quad-LM display preload for KWin/Plasma",
            "source": "bridges/display/libdrm_duallm_kde.c",
            "library": "libdrm_duallm_kde.so",
            "preload_candidates": [BRIDGE_PRELOAD_IN,
                                   BRIDGE_PRELOAD_ALT_IN],
            "env": {"LD_PRELOAD": BRIDGE_PRELOAD_IN},
            "required": False,
            "idempotence": "shared object presence check; fail-soft if absent",
        },
        {
            "role": "touch_bridge",
            "description": "THP2 touch bridge vts_thp_uinput",
            "binary": TOUCH_BRIDGE_IN,
            "source": "bridges/touch/vts_thp_uinput.c",
            "argv": [TOUCH_BRIDGE_IN],
            "required": False,
            "fail_policy": "fail_soft_logged",
            "note": "KWin owns the resulting input event node; never grabbed",
        },
        {
            "role": "audio_pipewire",
            "description": "PipeWire / WirePlumber / PipeWire-Pulse stack",
            "components": ["pipewire", "wireplumber", "pipewire-pulse"],
            "env": {
                "XDG_RUNTIME_DIR": XDG_RUNTIME_IN,
                "PULSE_RUNTIME_PATH": XDG_RUNTIME_IN + "/pulse",
                "PULSE_SERVER": "unix:" + XDG_RUNTIME_IN + "/pulse/native",
                "TZ": TIMEZONE,
            },
            "sockets": [
                _p(KDE_ROOT / XDG_RUNTIME_REL / "pipewire-0"),
                _p(KDE_ROOT / XDG_RUNTIME_REL / "pulse" / "native"),
            ],
            "required": False,
            "fail_policy": "fail_soft_desktop_continues",
            "start_order": "before_plasmashell",
        },
        {
            "role": "audio_mic_bridge",
            "description": "On-demand WCD939x microphone bridge",
            "script": HELPER_ROOT_IN + "/core/audio/pw_agm_mic_bridge.py",
            "argv": [
                "python3", "-B",
                HELPER_ROOT_IN + "/core/audio/pw_agm_mic_bridge.py",
                "--log", "/run/baremetal-linux/mic-bridge.log",
                "--status", "/run/baremetal-linux/mic-bridge.json",
            ],
            "env": {
                "PYTHONPATH": HELPER_ROOT_IN,
                "BML_PROFILE": PROFILE_IN,
                "XDG_RUNTIME_DIR": XDG_RUNTIME_IN,
                "PULSE_SERVER": "unix:" + XDG_RUNTIME_IN + "/pulse/native",
                "TZ": TIMEZONE,
            },
            "depends_on": ["audio_pipewire"],
            "required": False,
            "fail_policy": "fail_soft_logged",
        },
        {
            "role": "wifi_wcn7750",
            "description": "WCN7750 Wi-Fi bring-up and supplicant service",
            "required": False,
            "fail_policy": "fail_soft_logged",
            "steps": [
                {"name": "link_up", "argv": ["/sbin/ip", "link", "set",
                                              "wlan0", "up"]},
                {"name": "supplicant",
                 "argv": ["/sbin/wpa_supplicant", "-B", "-D", "nl80211",
                          "-i", "wlan0", "-c",
                          "/etc/wpa_supplicant/wpa_supplicant.conf"]},
            ],
            "firmware_note":
                "WCN7750 firmware is supplied by the local rootfs; no binary "
                "blob is bundled in this source repository",
        },
        {
            "role": "bt_8m",
            "description": "8M UART H4 Bluetooth attach and BlueZ daemon",
            "required": False,
            "fail_policy": "fail_soft_logged",
            "steps": [
                {"name": "attach",
                 "argv": ["/usr/bin/btattach", "-B", "/dev/ttyHS0",
                          "-P", "qca"]},
                {"name": "bluetoothd",
                 "argv": ["/usr/lib/bluetooth/bluetoothd"]},
                {"name": "power_on",
                 "argv": ["/usr/bin/bluetoothctl", "power", "on"]},
            ],
            "firmware_note":
                "8M Bluetooth firmware is supplied by the local rootfs; "
                "no binary blob is bundled in this source repository",
        },
        {
            "role": "sensor_hexagonrpcd",
            "description": "hexagonrpcd sensor daemon",
            "binary_candidates": [
                HELPER_ROOT_IN + "/bin/hexagonrpcd",
                "/usr/bin/hexagonrpcd",
                "/usr/bin/hexagonrpcd_v2",
            ],
            "argv": ["/usr/bin/hexagonrpcd"],
            "required": False,
            "fail_policy": "fail_soft_logged",
        },
        {
            "role": "powerkey_screen_fix",
            "description": "Supervisor-owned KEY_POWER arm and screen toggle",
            "source": "core/power/powerkey_screen_fix.py",
            "mode": "supervisor_inprocess",
            "actions": [
                "discover_power_keys",
                "arm_all_available_key_nodes",
                "poll_evdev_power_key",
                "brightness_only_screen_off",
                "dpms_ensure_on_wake",
                "touch_inhibit_after_blank",
                "long_press_safe_return",
            ],
            "required": True,
        },
        {
            "role": "touch_inhibit_fix",
            "description": "Touch inhibit owner for screen-off blanking",
            "source": "core/power/touch_inhibit_fix.py",
            "mode": "supervisor_inprocess",
            "actions": [
                "discover_touch_nodes",
                "grab_allowlisted_touch_nodes_on_blank",
                "release_touch_on_wake_and_teardown",
            ],
            "required": True,
        },
        {
            "role": "thermal_guard_fix",
            "description": "Thermal and battery safety scanner",
            "source": "core/thermal/thermal_guard_fix.py",
            "mode": "supervisor_inprocess",
            "actions": [
                "scan_thermal_zones",
                "debounce_critical_scans",
                "battery_temperature_limit",
                "thermal_critical_safe_return",
            ],
            "required": True,
        },
        {
            "role": "dynfreq",
            "description": "Shadow-by-default CPU/GPU frequency governor daemon",
            "source": "core/thermal/dynfreq.py",
            "mode": "background_daemon",
            "argv": [
                "python3", "-B",
                HELPER_ROOT_IN + "/core/thermal/dynfreq.py",
                "--profile", PROFILE_IN, "--daemon",
            ],
            "env": {
                "PYTHONPATH": HELPER_ROOT_IN,
                "BML_PROFILE": PROFILE_IN,
                "TZ": TIMEZONE,
            },
            "required": False,
            "fail_policy": "fail_soft_logged",
        },
    ]


def _session_plan(package_root):
    return {
        "launcher": "chroot",
        "kde_root": _p(KDE_ROOT),
        "runtime_dir": XDG_RUNTIME_IN,
        "bus": "unix:path=" + XDG_RUNTIME_IN + "/bus",
        "wayland_display": "wayland-0",
        "ime_selection": {
            "default": "maliit-keyboard",
            "optional": "fcitx5",
            "selector": _p(KDE_ROOT / "root" / ".config" / "m5-ime"),
        },
        "environment": {
            "HOME": "/root",
            "USER": "root",
            "TZ": TIMEZONE,
            "XDG_RUNTIME_DIR": XDG_RUNTIME_IN,
            "XDG_CONFIG_HOME": "/root/.config",
            "XDG_CACHE_HOME": "/root/.cache",
            "XDG_DATA_HOME": "/root/.local/share",
            "XDG_SESSION_TYPE": "wayland",
            "WAYLAND_DISPLAY": "wayland-0",
            "QT_QPA_PLATFORM": "wayland",
            "DBUS_SESSION_BUS_ADDRESS":
                "unix:path=" + XDG_RUNTIME_IN + "/bus",
            "LD_PRELOAD": BRIDGE_PRELOAD_IN,
            "BML_PROFILE": PROFILE_IN,
            "PYTHONPATH": HELPER_ROOT_IN,
        },
        "components": [
            {
                "role": "dbus_daemon",
                "argv": [
                    "/usr/bin/dbus-daemon", "--session",
                    "--address=unix:path=" + XDG_RUNTIME_IN + "/bus",
                    "--fork",
                ],
                "required": True,
            },
            {
                "role": "kwin_wayland",
                "argv": ["/usr/bin/kwin_wayland", "--no-lockscreen"],
                "env_overrides": {"LD_PRELOAD": BRIDGE_PRELOAD_IN},
                "required": True,
                "readiness": _p(KDE_ROOT / XDG_RUNTIME_REL / "wayland-0"),
            },
            {
                "role": "plasmashell",
                "argv": ["/usr/bin/plasmashell", "--no-respawn"],
                "env_overrides": {"LD_PRELOAD": BRIDGE_PRELOAD_IN},
                "required": True,
            },
            {
                "role": "maliit-keyboard",
                "argv": ["/usr/bin/maliit-keyboard"],
                "required": False,
                "default_ime": True,
            },
            {
                "role": "fcitx5",
                "argv": ["/usr/bin/fcitx5", "-d"],
                "required": False,
                "optional_ime": True,
            },
        ],
        "supervision": {
            "tick_seconds": 0.5,
            "required_roles": list(REQUIRED_SESSION_ROLES),
            "optional_roles": list(OPTIONAL_SESSION_ROLES),
            "heartbeat": "/run/baremetal-linux/stage2-heartbeat.json",
            "status": "/run/baremetal-linux/stage2-status.json",
            "return_request_files": [
                "/run/baremetal-linux/return-requested",
                _p(KDE_ROOT / "run" / "baremetal-linux"
                   / "return-requested"),
            ],
            "safety_reasons": [
                "debug_cutoff", "local_return_request", "power_long_press",
                "thermal_zone_critical", "thermal_telemetry_missing",
                "thermal_guard_unavailable", "stage2_failure",
            ],
            "manual_return": "uses manual_hard bound; explicit request only",
        },
    }


def _teardown_plan():
    return {
        "helper": "core/handoff/teardown_return_fix.py",
        "interface": [
            "persist_return_reason", "release_return_mounts",
            "request_return_checked",
        ],
        "order": [
            "persist_return_reason",
            "stop_session_components",
            "stop_auxiliary_services",
            "close_power_keys_and_release_touch",
            "unmount_home_bind",
            "unmount_overlay",
            "unmount_owned_persistent_mount",
            "release_return_mounts",
            "write_return_intent",
            "invoke_safe_return_helper_if_present",
        ],
        "proofs": [
            "loop_detached", "home_restored", "owned_mounts_gone",
            "persistent_storage_clean", "same_boot", "services_stopped",
            "zram_clean",
        ],
        "safety": {
            "never_unmount_foreign_mounts": True,
            "bounded_command_timeouts": True,
            "fail_soft_cleanup_always_attempts_safe_return": True,
        },
    }


def build_plan(package_root, mode, launch, run_marker=None,
               boot_sha16=None):
    package_root = Path(package_root)
    effective = _effective_timers(launch["timers"],
                                  launch["manual_return"])
    dev_plan = probe_dev_nodes()
    mount_plan = build_mount_plan()
    plan = {
        "schema": SCHEMA,
        "ok": True,
        "mode": mode,
        "host_only": True,
        "device_actions": 0,
        "live_test_passed": False,
        "activation_released": False,
        "platform": sys.platform,
        "package_root": str(package_root),
        "run_marker": run_marker or launch.get("run_marker"),
        "boot": {
            "boot_sha16": boot_sha16 or launch.get("boot_sha16"),
            "source": ("argument" if boot_sha16 else
                       ("launch_json" if launch.get("boot_sha16")
                        else "not_bound")),
        },
        "timers": {
            "profile": dict(launch["timers"]),
            "effective": effective,
            "manual_return": launch["manual_return"],
            "cutoff": effective["cutoff"],
            "session": effective["session"],
            "stable": effective["stable"],
            "soft": effective["soft"],
            "hard": effective["hard"],
        },
        "clock_timezone": build_clock_plan(launch),
        "dev_nodes": dev_plan,
        "mounts": mount_plan,
        "runtime_staging": stage_runtime_plan(package_root),
        "services": _service_plan(package_root),
        "session": _session_plan(package_root),
        "teardown": _teardown_plan(),
        "steps": [
            "verify_launch_record",
            "probe_dev_nodes",
            "repair_dev_nodes",
            "mount_persistent_ext4",
            "mount_overlayfs",
            "mount_ext4_home_bind",
            "seed_wall_clock",
            "seed_timezone_asia_shanghai",
            "stage_runtime_helpers",
            "start_audio_pipewire_and_mic_bridge",
            "start_wcf_wifi_and_8m_bluetooth",
            "start_hexagonrpcd_sensors",
            "start_dynfreq_daemon",
            "arm_powerkey_touch_inhibit_thermal_guard",
            "launch_kwin_wayland_plasmashell_ime",
            "supervise_session_and_safety_timers",
            "teardown_return_fix_safe_return",
        ],
    }
    return plan


def _resolve_python_in_chroot(kde_root):
    candidates = ("/usr/bin/python3", "/usr/bin/python3.14",
                  "/usr/bin/python3.11")
    for candidate in candidates:
        if (Path(kde_root) / candidate.lstrip("/")).is_file():
            return candidate
    return None


def _select_preload(kde_root):
    if (Path(kde_root) / BRIDGE_PRELOAD_IN.lstrip("/")).is_file():
        return BRIDGE_PRELOAD_IN
    if (Path(kde_root) / BRIDGE_PRELOAD_ALT_IN.lstrip("/")).is_file():
        return BRIDGE_PRELOAD_ALT_IN
    return None


def _select_ime(kde_root):
    selector = Path(kde_root) / "root" / ".config" / "m5-ime"
    try:
        value = selector.read_text(encoding="utf-8",
                                   errors="replace").strip().lower()
    except OSError:
        value = ""
    return "fcitx5" if value == "fcitx5" else "maliit-keyboard"


def _session_env(kde_root, preload):
    env = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": "/root",
        "USER": "root",
        "LOGNAME": "root",
        "TZ": TIMEZONE,
        "XDG_RUNTIME_DIR": XDG_RUNTIME_IN,
        "XDG_CONFIG_HOME": "/root/.config",
        "XDG_CACHE_HOME": "/root/.cache",
        "XDG_DATA_HOME": "/root/.local/share",
        "XDG_SESSION_TYPE": "wayland",
        "WAYLAND_DISPLAY": "wayland-0",
        "QT_QPA_PLATFORM": "wayland",
        "DBUS_SESSION_BUS_ADDRESS":
            "unix:path=" + XDG_RUNTIME_IN + "/bus",
        "BML_PROFILE": PROFILE_IN,
        "PYTHONPATH": HELPER_ROOT_IN,
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    if preload:
        env["LD_PRELOAD"] = preload
    return env


class _Child:
    def __init__(self, role, process, log_path):
        self.role = role
        self.process = process
        self.log_path = log_path

    def alive(self):
        return self.process.poll() is None

    def returncode(self):
        return self.process.poll()


def _open_log(path):
    path = Path(path)
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags, 0o644)
    return os.fdopen(descriptor, "ab", buffering=0)


def _spawn_chroot(kde_root, role, argv, env, log_path, children,
                  expected_binary=None):
    full_argv = ["chroot", str(kde_root)] + list(argv)
    log_handle = _open_log(log_path)
    try:
        process = subprocess.Popen(
            full_argv, stdin=subprocess.DEVNULL, stdout=log_handle,
            stderr=subprocess.STDOUT, env=env, close_fds=True,
            start_new_session=True)
    except OSError as exc:
        log_handle.close()
        return {"role": role, "status": "spawn_failed",
                "error": type(exc).__name__}
    finally:
        try:
            log_handle.close()
        except OSError:
            pass
    child = _Child(role, process, log_path)
    children[role] = child
    return {"role": role, "status": "started", "pid": process.pid,
            "argv": list(argv)}


def _wait_socket(kde_root, relative, process, timeout=10.0):
    target = Path(kde_root) / relative
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process is not None and process.poll() is not None:
            return False
        try:
            info = os.lstat(target)
            if stat.S_ISSOCK(info.st_mode):
                return True
        except OSError:
            pass
        time.sleep(0.1)
    return False


def _binary_in_chroot(kde_root, path):
    return (Path(kde_root) / path.lstrip("/")).is_file()


def _start_audio(kde_root, python_bin, env, children):
    records = []
    runtime = Path(kde_root) / XDG_RUNTIME_REL
    runtime.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        os.chmod(runtime, 0o700)
    except OSError:
        pass
    audio_env = dict(env)
    audio_env.pop("LD_PRELOAD", None)
    audio_env["PULSE_RUNTIME_PATH"] = XDG_RUNTIME_IN + "/pulse"
    audio_env["PULSE_SERVER"] = "unix:" + XDG_RUNTIME_IN + "/pulse/native"
    audio_env["PIPEWIRE_RUNTIME_DIR"] = XDG_RUNTIME_IN
    if _binary_in_chroot(kde_root, "/usr/bin/pipewire"):
        result = _spawn_chroot(
            kde_root, "pipewire", ["/usr/bin/pipewire"], audio_env,
            "/run/baremetal-linux/pipewire.log", children)
        records.append(result)
        if result["status"] == "started":
            child = children.get("pipewire")
            if not _wait_socket(
                    kde_root, XDG_RUNTIME_REL + "/pipewire-0",
                    child.process if child else None, 10.0):
                records.append({"role": "pipewire",
                                "status": "socket_timeout"})
    else:
        records.append({"role": "pipewire", "status": "missing_binary"})
    if _binary_in_chroot(kde_root, "/usr/bin/wireplumber"):
        records.append(_spawn_chroot(
            kde_root, "wireplumber", ["/usr/bin/wireplumber"], audio_env,
            "/run/baremetal-linux/wireplumber.log", children))
    else:
        records.append({"role": "wireplumber", "status": "missing_binary"})
    if _binary_in_chroot(kde_root, "/usr/bin/pipewire-pulse"):
        pulse = _spawn_chroot(
            kde_root, "pipewire-pulse", ["/usr/bin/pipewire-pulse"],
            audio_env, "/run/baremetal-linux/pipewire-pulse.log", children)
        records.append(pulse)
        if pulse["status"] == "started":
            child = children.get("pipewire-pulse")
            if not _wait_socket(
                    kde_root, XDG_RUNTIME_REL + "/pulse/native",
                    child.process if child else None, 10.0):
                records.append({"role": "pipewire-pulse",
                                "status": "socket_timeout"})
    else:
        records.append({"role": "pipewire-pulse",
                        "status": "missing_binary"})
    if python_bin and _binary_in_chroot(
            kde_root, HELPER_ROOT_IN + "/core/audio/pw_agm_mic_bridge.py"):
        records.append(_spawn_chroot(
            kde_root, "pw_agm_mic_bridge",
            [python_bin, "-B",
             HELPER_ROOT_IN + "/core/audio/pw_agm_mic_bridge.py",
             "--log", "/run/baremetal-linux/mic-bridge.log",
             "--status", "/run/baremetal-linux/mic-bridge.json"],
            audio_env, "/run/baremetal-linux/mic-bridge.out.log",
            children))
    else:
        records.append({"role": "pw_agm_mic_bridge",
                        "status": "missing_binary"})
    return records


def _run_steps_best_effort(kde_root, role, steps, env, log_name, timeout=8):
    records = []
    for step in steps:
        argv = step["argv"]
        if not _binary_in_chroot(kde_root, argv[0]):
            records.append({"role": role, "step": step.get("name"),
                            "status": "missing_binary"})
            continue
        done = _run_command(["chroot", str(kde_root)] + list(argv),
                            timeout=timeout, env=env)
        records.append({"role": role, "step": step.get("name"),
                        "status": "ok" if done.returncode == 0
                        else "failed",
                        "returncode": done.returncode})
    return {"role": role, "log": "/run/baremetal-linux/" + log_name,
            "records": records}


def _start_connectivity(kde_root, env, children):
    wlan_env = dict(env)
    wlan_env.pop("LD_PRELOAD", None)
    wifi_steps = [
        {"name": "link_up",
         "argv": ["/sbin/ip", "link", "set", "wlan0", "up"]},
        {"name": "supplicant",
         "argv": ["/sbin/wpa_supplicant", "-B", "-D", "nl80211",
                  "-i", "wlan0", "-c",
                  "/etc/wpa_supplicant/wpa_supplicant.conf"]},
    ]
    wifi = _run_steps_best_effort(
        kde_root, "wifi_wcn7750", wifi_steps, wlan_env, "wifi.log")
    bt_records = []
    if (_binary_in_chroot(kde_root, "/usr/bin/btattach")
            and Path("/dev/ttyHS0").exists()):
        bt_records.append(_spawn_chroot(
            kde_root, "bt_8m_attach",
            ["/usr/bin/btattach", "-B", "/dev/ttyHS0", "-P", "qca"],
            wlan_env, "/run/baremetal-linux/bt8m.log", children))
    else:
        bt_records.append({"role": "bt_8m_attach",
                           "status": "missing_binary_or_uart"})
    if _binary_in_chroot(kde_root, "/usr/lib/bluetooth/bluetoothd"):
        bt_records.append(_spawn_chroot(
            kde_root, "bluetoothd",
            ["/usr/lib/bluetooth/bluetoothd"],
            wlan_env, "/run/baremetal-linux/bluetoothd.log", children))
    else:
        bt_records.append({"role": "bluetoothd", "status": "missing_binary"})
    return {"wifi_wcn7750": wifi, "bt_8m": {"records": bt_records}}


def _start_sensors(kde_root, env, children):
    sensor_env = dict(env)
    sensor_env.pop("LD_PRELOAD", None)
    for candidate in (
            HELPER_ROOT_IN + "/bin/hexagonrpcd",
            "/usr/bin/hexagonrpcd",
            "/usr/bin/hexagonrpcd_v2"):
        if _binary_in_chroot(kde_root, candidate):
            return _spawn_chroot(
                kde_root, "hexagonrpcd", [candidate], sensor_env,
                "/run/baremetal-linux/hexagonrpcd.log", children)
    return {"role": "hexagonrpcd", "status": "missing_binary"}


def _start_dynfreq(kde_root, python_bin, env, children):
    if not python_bin or not _binary_in_chroot(
            kde_root, HELPER_ROOT_IN + "/core/thermal/dynfreq.py"):
        return {"role": "dynfreq", "status": "missing_binary"}
    dyn_env = dict(env)
    dyn_env.pop("LD_PRELOAD", None)
    dyn_env["PYTHONPATH"] = HELPER_ROOT_IN
    dyn_env["BML_PROFILE"] = PROFILE_IN
    return _spawn_chroot(
        kde_root, "dynfreq",
        [python_bin, "-B",
         HELPER_ROOT_IN + "/core/thermal/dynfreq.py",
         "--profile", PROFILE_IN, "--daemon"],
        dyn_env, "/run/baremetal-linux/dynfreq.log", children)


def _start_bridges(kde_root, env, children):
    preload = _select_preload(kde_root)
    records = {"preload": preload or "missing", "children": []}
    if _binary_in_chroot(kde_root, TOUCH_BRIDGE_IN):
        bridge_env = dict(env)
        bridge_env.pop("LD_PRELOAD", None)
        records["children"].append(_spawn_chroot(
            kde_root, "vts_thp_uinput", [TOUCH_BRIDGE_IN], bridge_env,
            "/run/baremetal-linux/touch-bridge.log", children))
    else:
        records["children"].append({"role": "vts_thp_uinput",
                                    "status": "missing_binary"})
    return records


def _start_session(kde_root, python_bin, env, children):
    records = []
    preload = _select_preload(kde_root)
    session_env = _session_env(kde_root, preload)
    session_env["PATH"] = env.get("PATH", session_env["PATH"])
    # Create the private runtime directory in the KDE root.
    runtime = Path(kde_root) / XDG_RUNTIME_REL
    runtime.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        os.chmod(runtime, 0o700)
    except OSError:
        pass
    if _binary_in_chroot(kde_root, "/usr/bin/dbus-daemon"):
        done = _run_command(
            ["chroot", str(kde_root), "/usr/bin/dbus-daemon", "--session",
             "--address=unix:path=" + XDG_RUNTIME_IN + "/bus", "--fork"],
            timeout=5, env=session_env)
        records.append({"role": "dbus_daemon",
                        "status": "ok" if done.returncode == 0
                        else "failed",
                        "returncode": done.returncode})
        if done.returncode != 0:
            raise Stage2Error("dbus_session_start_failed")
    else:
        records.append({"role": "dbus_daemon", "status": "missing_binary"})
        raise Stage2Error("dbus_daemon_missing")
    if not _binary_in_chroot(kde_root, "/usr/bin/kwin_wayland"):
        raise Stage2Error("kwin_wayland_missing")
    kwin = _spawn_chroot(
        kde_root, "kwin_wayland", ["/usr/bin/kwin_wayland", "--no-lockscreen"],
        session_env, "/run/baremetal-linux/kwin_wayland.log", children)
    records.append(kwin)
    if kwin["status"] != "started":
        raise Stage2Error("kwin_wayland_spawn_failed")
    if not _wait_socket(kde_root, XDG_RUNTIME_REL + "/wayland-0",
                        children["kwin_wayland"].process, 30.0):
        raise Stage2Error("kwin_wayland_not_ready")
    if _binary_in_chroot(kde_root, "/usr/bin/plasmashell"):
        records.append(_spawn_chroot(
            kde_root, "plasmashell",
            ["/usr/bin/plasmashell", "--no-respawn"], session_env,
            "/run/baremetal-linux/plasmashell.log", children))
    else:
        raise Stage2Error("plasmashell_missing")
    ime = _select_ime(kde_root)
    if ime == "fcitx5" and _binary_in_chroot(
            kde_root, "/usr/bin/fcitx5"):
        records.append(_spawn_chroot(
            kde_root, "fcitx5", ["/usr/bin/fcitx5", "-d"], session_env,
            "/run/baremetal-linux/fcitx5.log", children))
    elif _binary_in_chroot(kde_root, "/usr/bin/maliit-keyboard"):
        records.append(_spawn_chroot(
            kde_root, "maliit-keyboard", ["/usr/bin/maliit-keyboard"],
            session_env, "/run/baremetal-linux/maliit-keyboard.log",
            children))
    else:
        records.append({"role": ime, "status": "missing_binary"})
    return records


def _load_helpers(package_root):
    package_root = str(Path(package_root))
    if package_root not in sys.path:
        sys.path.insert(0, package_root)
    from core.profile import load_profile
    from core.power import powerkey_screen_fix, touch_inhibit_fix
    from core.thermal import thermal_guard_fix
    profile_path = Path(package_root) / PROFILE_REL
    profile = load_profile(str(profile_path))
    touch_inhibit_fix.configure_from_profile(profile)
    powerkey_screen_fix.configure_from_profile(profile)
    thermal_guard_fix.configure_from_profile(profile)
    return {
        "profile": profile,
        "powerkey": powerkey_screen_fix,
        "touch": touch_inhibit_fix,
        "thermal": thermal_guard_fix,
    }


def _read_battery_temp_c():
    for path in ("/sys/class/power_supply/battery/temp",
                 "/sys/class/power_supply/battery/batt_temp"):
        try:
            raw = Path(path).read_text(encoding="ascii").strip()
            return int(raw) / 10.0
        except (OSError, ValueError):
            continue
    return None


def _write_heartbeat(kde_root, document):
    try:
        _atomic_json(RUNTIME_DIR / "stage2-heartbeat.json", document)
    except (OSError, Stage2Error):
        pass
    try:
        kde_runtime = Path(kde_root) / "run" / "baremetal-linux"
        if kde_runtime.is_dir():
            _atomic_json(kde_runtime / "stage2-heartbeat.json", document)
    except (OSError, Stage2Error):
        pass


def _return_requested():
    for path in (
            RUNTIME_DIR / "return-requested",
            KDE_ROOT / "run" / "baremetal-linux" / "return-requested"):
        try:
            info = os.lstat(path)
        except OSError:
            continue
        if stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
            return True
    return False


def _stop_children(children, timeout=3.0):
    for role in list(children):
        child = children[role]
        if child.alive():
            try:
                os.killpg(child.process.pid, signal.SIGTERM)
            except OSError:
                try:
                    child.process.terminate()
                except OSError:
                    pass
    deadline = time.monotonic() + timeout
    for role in list(children):
        child = children[role]
        remaining = deadline - time.monotonic()
        if child.alive() and remaining > 0:
            try:
                child.process.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                pass
    for role in list(children):
        child = children[role]
        if child.alive():
            try:
                os.killpg(child.process.pid, signal.SIGKILL)
            except OSError:
                try:
                    child.process.kill()
                except OSError:
                    pass
    for role in list(children):
        child = children[role]
        try:
            child.process.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            pass
    return {role: child.returncode() for role, child in children.items()}


def _unmount_owned(owned_mounts, run=None, mounts_reader=None):
    """Unmount only mounts whose live mount identity still matches ownership."""
    run = run or _run_command
    reader = mounts_reader or _read_mountinfo
    results = []
    for entry in reversed(owned_mounts):
        target = entry["target"]
        expected_id = entry.get("mount_id")

        def live_mount_state():
            entries = _mount_entries_for(reader(), target)
            top = _top_mount_entry(entries)
            return {
                "entries": entries,
                "top": top,
                "top_id": (None if top is None
                           else top.get("mount_id")),
                "stacked": len(entries) > 1,
                "mount_ids": [item.get("mount_id") for item in entries],
            }

        def current_mount_id():
            return live_mount_state()["top_id"]

        def identity_mismatch():
            state = live_mount_state()
            if state["stacked"]:
                # Never issue umount against a path with multiple mount
                # records unless our owned mount is the unambiguous topmost
                # entry; otherwise umount could remove a foreign overmount.
                if (state["top"] is None or expected_id is None
                        or str(state["top_id"]) != str(expected_id)):
                    return {"reason": "stacked_mount_conflict",
                            "mount_id_changed": True,
                            "current_mount_id": state["top_id"],
                            "stacked_mount_ids": state["mount_ids"]}
            if expected_id is None:
                return {"reason": "mount_identity_missing",
                        "mount_id_changed": True,
                        "current_mount_id": state["top_id"]}
            current = state["top_id"]
            if current is None or str(current) != str(expected_id):
                return {"reason": "owned_mount_changed",
                        "mount_id_changed": True,
                        "current_mount_id": current}
            return None

        record = {"id": entry["id"], "target": target,
                  "expected_mount_id": expected_id}
        mismatch = identity_mismatch()
        if mismatch is not None:
            record.update(mismatch)
            record.update({"returncode": None, "attempts": 0,
                           "ok": False})
            results.append(record)
            continue
        done = run(["umount", target], timeout=10)
        attempts = 1
        if done.returncode != 0:
            mismatch = identity_mismatch()
            if mismatch is not None:
                record.update(mismatch)
                record.update({"returncode": done.returncode,
                               "attempts": attempts, "ok": False})
                results.append(record)
                continue
            done = run(["umount", "-l", target], timeout=10)
            attempts = 2
        ok = done.returncode == 0
        remaining_state = live_mount_state()
        remaining = remaining_state["top_id"]
        still_owned = (expected_id is not None
                       and any(str(item) == str(expected_id)
                               for item in remaining_state["mount_ids"]))
        if ok and still_owned:
            ok = False
            record["reason"] = "unmount_readback"
        record.update({"returncode": done.returncode, "attempts": attempts,
                       "current_mount_id": remaining, "ok": ok})
        results.append(record)
    return results


def _persist_return_reason(package_root, reason, boot_pin, run_marker,
                           safety_status=None):
    try:
        helpers = _load_helpers(package_root)
        teardown = __import__(
            "core.handoff.teardown_return_fix", fromlist=["*"])
        del helpers

        class _Ops:
            @staticmethod
            def clock():
                return _uptime()

        class _Window:
            pass

        window = _Window()
        window.ops = _Ops()
        window.boot_pin = boot_pin or ""
        window.marker = run_marker or "manual"
        window.return_evidence = True
        window.return_reason_dir = RUNTIME_DIR
        window.persistent_home = Path("/root")
        window.pmsg_path = Path("/dev/pmsg0")
        window.safety_status = safety_status or {}
        window.kde = KDE_ROOT
        record = teardown.persist_return_reason(window, reason)
        return {"ok": True, "record": record}
    except Exception as exc:
        return {"ok": False, "error": type(exc).__name__}


def _write_return_intent(reason, boot_pin, run_marker, detail):
    document = {
        "schema": 1,
        "kind": "bml-stage2-return-intent",
        "reason": reason,
        "boot_sha16": boot_pin or "",
        "run_marker": run_marker or "manual",
        "up": round(_uptime(), 3),
        "detail": detail,
    }
    try:
        _atomic_json(RUNTIME_DIR / "return-intent.json", document)
        return True
    except (OSError, Stage2Error):
        return False


def _invoke_safe_return(package_root, kde_root):
    candidates = (
        Path(kde_root) / "opt" / "baremetal-linux" / "bin"
        / "safe-return-android",
        Path("/usr/local/bin/safe-return-android"),
        Path("/usr/local/bin/baremetal-safe-return.sh"),
    )
    for candidate in candidates:
        try:
            info = os.lstat(candidate)
        except OSError:
            continue
        if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
            continue
        done = _run_command([str(candidate)], timeout=30)
        return {"status": "invoked", "path": str(candidate),
                "returncode": done.returncode}
    return {"status": "not_present"}


def _ordered_power_rows(rows):
    """Order PMIC power-key nodes before any other KEY_POWER node."""
    def key(row):
        name = (row.get("name") or "").lower()
        return (0 if "pwrkey" in name else 1, str(row.get("event") or ""))
    return sorted(
        (dict(row) for row in rows
         if isinstance(row, dict) and row.get("event")), key=key)


def _power_key_node_readable(row):
    """Return whether a power-key event node exists and is readable now."""
    path = row.get("event") if isinstance(row, dict) else None
    if not isinstance(path, str) or not path:
        return False
    try:
        return os.path.exists(path) and os.access(path, os.R_OK)
    except OSError:
        return False


def _power_key_snapshot(powerkey, keys, state, now_mono):
    """Discover and arm late-arriving power-key nodes on a bounded cadence.

    Existing FDs are never closed or reopened: only newly discovered paths
    that are absent from ``keys.armed_events`` are handed to ``keys.arm``.
    Discovery is rate-limited to once per 10 s while the PMIC node is missing
    and arm attempts to once per 5 s.
    """
    cached = state.get("rows")
    rows = ([dict(row) for row in cached
             if isinstance(row, dict) and row.get("event")]
            if isinstance(cached, (list, tuple)) else [])
    has_pmic = any(
        any(marker in (row.get("name") or "").lower()
            for marker in PMIC_POWER_MARKERS)
        for row in rows)
    next_scan = state.get("next_scan", 0.0)
    due = (not isinstance(next_scan, (int, float))
           or now_mono >= next_scan)
    if due and (not rows or not has_pmic):
        state["next_scan"] = now_mono + POWER_KEY_SCAN_INTERVAL
        try:
            fresh = powerkey.discover_power_keys()
        except (OSError, ValueError, TypeError):
            fresh = []
        merged = {row["event"]: row for row in rows}
        for row in fresh if isinstance(fresh, (list, tuple)) else ():
            if isinstance(row, dict) and row.get("event"):
                merged[row["event"]] = dict(row)
        if merged:
            rows = _ordered_power_rows(merged.values())
    if rows:
        state["rows"] = rows
    armed = getattr(keys, "armed_events", None)
    if isinstance(armed, (list, tuple, set, frozenset)):
        armed_set = set(armed)
        unarmed = [row for row in rows if row.get("event") not in armed_set]
    else:
        unarmed = [] if getattr(keys, "fds", None) else list(rows)
    arm_due = now_mono >= state.get("next_arm", 0.0)
    if rows and unarmed and arm_due:
        state["arm_attempted"] = True
        state["next_arm"] = now_mono + POWER_KEY_ARM_RETRY_INTERVAL
        try:
            keys.arm([
                dict(row, readable=_power_key_node_readable(row))
                for row in unarmed
            ])
        except (OSError, ValueError):
            keys.arm_error = "power_key_arm_failed"
    elif not rows and not getattr(keys, "fds", None):
        keys.arm_error = "power_key_event_missing"
    elif (getattr(keys, "fds", None)
          and getattr(keys, "arm_error", None)
          == "power_key_event_missing"):
        keys.arm_error = None
    return rows


def _thermal_unavailable_verdict(status, error=None, failures=0,
                                 return_required=False):
    """Explicit non-safe thermal verdict when no fresh sample exists."""
    return {
        "safe_to_continue": False,
        "return_required": bool(return_required),
        "reasons": [{"code": status}],
        "thermal": {
            "zones": [],
            "valid_zone_count": 0,
            "warning_zones": [],
            "critical_zones": [],
            "next_states": {},
        },
        "available": False,
        "fresh": False,
        "status": status,
        "error": error,
        "consecutive_failures": failures,
    }


def _thermal_verdict_fresh(verdict):
    """A verdict is fresh with a valid zone or an explicit critical verdict."""
    if not isinstance(verdict, dict):
        return False
    if verdict.get("return_required") is True:
        return True
    thermal = verdict.get("thermal")
    if not isinstance(thermal, dict):
        return False
    try:
        return int(thermal.get("valid_zone_count", 0)) > 0
    except (TypeError, ValueError):
        return False


def _safe_return(package_root, kde_root, reason, boot_pin, run_marker,
                 children, pkeys, owned_mounts, safety_status):
    """Best-effort teardown; ``ok`` is false on any failed cleanup phase."""
    records = {"ok": True, "failures": [], "warnings": [],
               "safety_status": safety_status}

    def fail(code):
        records["failures"].append(str(code))
        records["ok"] = False

    try:
        records["reason"] = _persist_return_reason(
            package_root, reason, boot_pin, run_marker, safety_status)
        if (not isinstance(records["reason"], dict)
                or records["reason"].get("ok") is not True):
            fail("persist_return_reason")
    except BaseException as exc:
        records["reason"] = {"ok": False, "error": type(exc).__name__}
        fail("persist_return_reason:" + type(exc).__name__)
    try:
        records["children"] = _stop_children(children) if children else {}
    except BaseException as exc:
        records["children"] = {}
        fail("stop_children:" + type(exc).__name__)
    if pkeys is not None:
        try:
            pkeys.close()
            records["powerkeys"] = "closed"
        except BaseException as exc:
            records["powerkeys"] = {"ok": False,
                                    "error": type(exc).__name__}
            fail("powerkeys_close:" + type(exc).__name__)
    try:
        records["unmounts"] = _unmount_owned(owned_mounts)
    except BaseException as exc:
        records["unmounts"] = [{"ok": False,
                                "error": type(exc).__name__}]
        fail("unmounts:" + type(exc).__name__)
    for item in records.get("unmounts") or ():
        if isinstance(item, dict) and item.get("ok") is not True:
            fail("unmount:%s:%s" % (
                item.get("id"), item.get("reason")
                or item.get("error") or "failed"))
    try:
        teardown = __import__(
            "core.handoff.teardown_return_fix", fromlist=["*"])
        records["return_mounts"] = teardown.release_return_mounts(
            type("W", (), {"kde": KDE_ROOT})())
        if (not isinstance(records["return_mounts"], dict)
                or records["return_mounts"].get("ok") is not True):
            fail("return_mounts")
    except BaseException as exc:
        records["return_mounts"] = {"ok": False,
                                    "error": type(exc).__name__}
        fail("return_mounts:" + type(exc).__name__)
    try:
        records["return_intent_written"] = _write_return_intent(
            reason, boot_pin, run_marker, {
                "children": list(records["children"].keys()),
                "unmounts": len(records["unmounts"]),
            })
        if records["return_intent_written"] is not True:
            records["warnings"].append("return_intent_not_written")
    except BaseException as exc:
        records["return_intent_written"] = False
        fail("return_intent:" + type(exc).__name__)
    try:
        records["safe_return"] = _invoke_safe_return(
            package_root, kde_root)
    except BaseException as exc:
        records["safe_return"] = {"status": "error",
                                  "error": type(exc).__name__}
        fail("safe_return_exception:" + type(exc).__name__)
    safe_return = records["safe_return"]
    if not isinstance(safe_return, dict):
        fail("safe_return_status")
    elif safe_return.get("status") == "invoked":
        returncode = safe_return.get("returncode")
        if returncode != 0:
            fail("safe_return_helper_rc:" + str(returncode))
    elif safe_return.get("status") == "not_present":
        fail("safe_return_helper_not_present")
    else:
        fail("safe_return_status")
    return records


def run_live(args, package_root):
    """Execute the Stage 2 orchestrator on the native Linux device."""
    _require(sys.platform.startswith("linux"), "linux_only")
    _require(os.geteuid() == 0, "root_required")
    machine = os.uname().machine.lower() if hasattr(os, "uname") else ""
    _require(machine in ("aarch64", "arm64"), "arm64_required")
    launch = _load_launch(args.launch_json, args.manual_return)
    boot_pin = _boot_sha16()
    _require(boot_pin is not None, "boot_id_invalid")
    if args.boot_sha16 is not None:
        _require(args.boot_sha16 == boot_pin, "boot_sha16_mismatch")
    if launch["boot_sha16"] is not None:
        _require(launch["boot_sha16"] == boot_pin, "launch_boot_sha16_mismatch")
    run_marker = args.run_marker or launch["run_marker"] or "manual"
    _require(RUN_MARKER_RE.fullmatch(run_marker) is not None, "run_marker")
    timers = _effective_timers(launch["timers"], launch["manual_return"])
    RUNTIME_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        os.chmod(RUNTIME_DIR, 0o700)
    except OSError:
        pass
    status = {
        "schema": 1,
        "kind": "bml-stage2-live",
        "run_marker": run_marker,
        "boot_sha16": boot_pin,
        "manual_return": launch["manual_return"],
        "started_up": round(_uptime(), 3),
        "ok": False,
        "reason": None,
    }
    children = {}
    pkeys = None
    tg = None
    owned_mounts = []
    reason = "stage2_failure"
    detail = {}
    run_ok = False
    thermal_state = _thermal_unavailable_verdict("not_initialized")
    power_state = {"rows": [], "next_scan": 0.0, "next_arm": 0.0,
                   "arm_attempted": False}
    try:
        _require(_boot_sha16() == boot_pin, "boot_changed")
        dev_result = repair_dev_nodes()
        detail["dev_nodes"] = dev_result
        mount_plan = build_mount_plan()
        mount_result = apply_mount_plan(mount_plan)
        owned_mounts = list(mount_result.get("owned_mounts", []))
        detail["mounts"] = mount_result
        _require(mount_result.get("ok") is True, "mount_plan_failed")
        clock_result = apply_wall_clock(launch["host_epoch_utc"])
        detail["clock"] = clock_result
        detail["staging"] = stage_runtime_files(package_root)
        helpers = _load_helpers(package_root)
        profile = helpers["profile"]
        Python_bin = _resolve_python_in_chroot(KDE_ROOT)
        _require(Python_bin is not None, "chroot_python_missing")
        preload = _select_preload(KDE_ROOT)
        session_env = _session_env(KDE_ROOT, preload)
        detail["audio"] = _start_audio(
            KDE_ROOT, Python_bin, session_env, children)
        detail["connectivity"] = _start_connectivity(
            KDE_ROOT, session_env, children)
        detail["sensors"] = _start_sensors(
            KDE_ROOT, session_env, children)
        detail["dynfreq"] = _start_dynfreq(
            KDE_ROOT, Python_bin, session_env, children)
        detail["bridges"] = _start_bridges(
            KDE_ROOT, session_env, children)
        # Arm the supervisor-owned power key / touch inhibit / thermal guard.
        powerkey = helpers["powerkey"]
        thermal = helpers["thermal"]
        try:
            keys_found = powerkey.discover_power_keys()
            dpms = powerkey.DpmsControl(KDE_ROOT)
            pkeys = powerkey.PowerKeys(
                keys_found, allow_empty=True, dpms=dpms)
            pkeys.activate()
            power_state["rows"] = [
                dict(row) for row in keys_found
                if isinstance(row, dict) and row.get("event")]
            power_state["next_scan"] = 0.0
            power_state["next_arm"] = 0.0
            detail["powerkeys"] = {
                "armed_events": list(getattr(pkeys, "armed_events", [])),
                "active": bool(getattr(pkeys, "fds", [])),
            }
        except (OSError, ValueError) as exc:
            pkeys = None
            detail["powerkeys"] = {
                "active": False, "error": type(exc).__name__}
        try:
            tg = thermal.ThermalGuard(profile)
            detail["thermal"] = {"status": "initialized", "fresh": False}
        except (OSError, ValueError) as exc:
            tg = None
            detail["thermal"] = {
                "status": "init_failed", "fresh": False,
                "error": type(exc).__name__}
            thermal_state = _thermal_unavailable_verdict(
                "thermal_guard_unavailable", error=type(exc).__name__,
                failures=0, return_required=True)
            raise Stage2Error("thermal_guard_unavailable") from None
        detail["session"] = _start_session(
            KDE_ROOT, Python_bin, session_env, children)
        started_mono = time.monotonic()
        started_up = _uptime()
        last_thermal = 0.0
        thermal_failures = 0
        missing_ticks = 0
        while True:
            now_mono = time.monotonic()
            up = _uptime()
            if _boot_sha16() != boot_pin:
                reason = "stage2_failure"
                detail["failure"] = "boot_changed"
                break
            if _return_requested():
                reason = "local_return_request"
                break
            if pkeys is not None:
                try:
                    rows = _power_key_snapshot(
                        powerkey, pkeys, power_state, now_mono)
                    detail["powerkeys"] = {
                        "armed_events": list(
                            getattr(pkeys, "armed_events", [])),
                        "active": bool(getattr(pkeys, "fds", [])),
                        "discovered_events": [
                            row.get("event") for row in rows],
                        "arm_attempted": bool(
                            power_state.get("arm_attempted")),
                        "arm_error": getattr(pkeys, "arm_error", None),
                    }
                except (OSError, ValueError, TypeError) as exc:
                    detail["powerkey_scan_error"] = type(exc).__name__
                try:
                    held = pkeys.seconds(now_mono)
                except (OSError, ValueError) as exc:
                    detail["powerkey_error"] = type(exc).__name__
                    held = 0.0
                if held >= 3.0:
                    reason = "power_long_press"
                    break
            if (tg is not None
                    and now_mono - last_thermal >= THERMAL_SAMPLE_INTERVAL):
                last_thermal = now_mono
                try:
                    zones = thermal.scan_thermal_zones()
                    verdict = tg.sample(zones, _read_battery_temp_c())
                    if not _thermal_verdict_fresh(verdict):
                        raise ValueError("thermal_no_valid_zones")
                    thermal_failures = 0
                    thermal_state = dict(verdict)
                    thermal_state["fresh"] = True
                    thermal_state["status"] = "ok"
                    thermal_state["sampled_up"] = round(up, 3)
                    thermal_block = thermal_state.get("thermal")
                    detail["thermal"] = {
                        "status": "ok",
                        "fresh": True,
                        "valid_zone_count": (
                            thermal_block.get("valid_zone_count", 0)
                            if isinstance(thermal_block, dict) else 0),
                        "safe_to_continue":
                            thermal_state.get("safe_to_continue"),
                        "return_required":
                            thermal_state.get("return_required"),
                    }
                except (OSError, ValueError, TypeError) as exc:
                    thermal_failures += 1
                    thermal_state = _thermal_unavailable_verdict(
                        "thermal_telemetry_missing",
                        error=type(exc).__name__,
                        failures=thermal_failures,
                        return_required=(
                            thermal_failures >= THERMAL_INVALID_LIMIT))
                    detail["thermal"] = {
                        "status": "sample_failed",
                        "fresh": False,
                        "error": type(exc).__name__,
                        "consecutive_failures": thermal_failures,
                        "return_required": (
                            thermal_failures >= THERMAL_INVALID_LIMIT),
                    }
                    if thermal_failures >= THERMAL_INVALID_LIMIT:
                        reason = "thermal_telemetry_missing"
                        break
                if (thermal_failures == 0
                        and thermal_state.get("return_required") is True):
                    reason = "thermal_zone_critical"
                    break
            required_alive = True
            for role in REQUIRED_SESSION_ROLES:
                child = children.get(role)
                if child is None or not child.alive():
                    required_alive = False
                    break
            if not required_alive:
                missing_ticks += 1
                if missing_ticks >= 10:
                    reason = "stage2_failure"
                    detail["failure"] = "required_session_role_dead"
                    break
            else:
                missing_ticks = 0
            if not launch["manual_return"]:
                if up >= timers["cutoff"]:
                    reason = "debug_cutoff"
                    break
                if up >= timers["session"]:
                    reason = "debug_cutoff"
                    break
            else:
                if up >= timers["manual_hard"]:
                    reason = "session_complete"
                    break
            _write_heartbeat(KDE_ROOT, {
                "schema": 1,
                "run_marker": run_marker,
                "boot_sha16": boot_pin,
                "up": round(up, 3),
                "elapsed": round(now_mono - started_mono, 3),
                "manual_return": launch["manual_return"],
                "required_roles": {
                    role: (children.get(role) is not None
                           and children[role].alive())
                    for role in REQUIRED_SESSION_ROLES
                },
                "thermal": {
                    "safe_to_continue":
                        thermal_state.get("safe_to_continue"),
                    "return_required":
                        thermal_state.get("return_required"),
                    "fresh": thermal_state.get("fresh"),
                    "status": thermal_state.get("status"),
                },
                "powerkeys_active": bool(
                    pkeys is not None
                    and getattr(pkeys, "fds", None)),
                "powerkeys_armed": list(
                    getattr(pkeys, "armed_events", []))
                if pkeys is not None else [],
                "next_cutoff_up": timers["cutoff"],
                "started_up": round(started_up, 3),
            })
            time.sleep(0.5)
        run_ok = reason in ("debug_cutoff", "local_return_request",
                            "session_complete")
        status["reason"] = reason
    except BaseException as exc:
        reason = (exc.reason if isinstance(exc, Stage2Error)
                  else "stage2_failure")
        detail["error"] = reason
        run_ok = False
        status["reason"] = reason
    finally:
        try:
            detail["teardown"] = _safe_return(
                package_root, KDE_ROOT, reason, boot_pin, run_marker,
                children, pkeys, owned_mounts, thermal_state)
        except BaseException as exc:
            detail["teardown"] = {
                "ok": False,
                "failures": ["teardown_exception:" + type(exc).__name__],
                "error": type(exc).__name__}
        teardown = detail.get("teardown")
        teardown_ok = (isinstance(teardown, dict)
                       and teardown.get("ok") is True)
        status["teardown_ok"] = teardown_ok
        if not teardown_ok:
            failures = []
            if isinstance(teardown, dict):
                failures = [str(item) for item in
                            (teardown.get("failures") or [])]
            if not failures:
                failures = [str(
                    (teardown or {}).get("error") or "teardown_failed")]
            status["teardown_failures"] = failures
            status["failure"] = "teardown_failed"
            detail["teardown_failure"] = "teardown_failed"
            detail.setdefault("failure", "teardown_failed")
        status["ok"] = bool(run_ok and teardown_ok)
        status["finished_up"] = round(_uptime(), 3)
        status["detail"] = detail
        try:
            _atomic_json(RUNTIME_DIR / "stage2-status.json", status)
        except (OSError, Stage2Error):
            pass
    return status


def _build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--check-plan", action="store_true",
                       help="print the complete read-only plan")
    modes.add_argument("--dry-run", action="store_true",
                       help="alias for read-only planning")
    modes.add_argument("--live", action="store_true",
                       help="execute the Stage 2 orchestrator on device")
    parser.add_argument("--package-root", type=Path, default=None,
                        help="extracted bml-package directory")
    parser.add_argument("--launch-json", type=Path, default=None,
                        help="bound launch.json written by the bootstrap")
    parser.add_argument("--run-marker", default=None)
    parser.add_argument("--boot-sha16", default=None)
    parser.add_argument("--manual-return", nargs="?", const="1",
                        default=None)
    return parser


def _default_package_root():
    script = Path(__file__).resolve()
    if script.parent.name == "stage2" and script.parent.parent.name == "core":
        return script.parent.parent.parent
    return script.parent


def main(argv=None):
    args = _build_parser().parse_args(argv)
    package_root = (args.package_root if args.package_root is not None
                    else _default_package_root())
    try:
        if args.check_plan or args.dry_run or not args.live:
            mode = "dry_run" if args.dry_run else "check_plan"
            launch = _load_launch(args.launch_json, args.manual_return)
            if args.run_marker is not None:
                _require(RUN_MARKER_RE.fullmatch(args.run_marker)
                         is not None, "run_marker")
            if args.boot_sha16 is not None:
                _require(BOOT_SHA_RE.fullmatch(args.boot_sha16)
                         is not None, "boot_sha16")
            plan = build_plan(
                package_root, mode, launch,
                run_marker=args.run_marker,
                boot_sha16=args.boot_sha16)
            print(json.dumps(plan, sort_keys=True, allow_nan=False))
            return 0
        status = run_live(args, package_root)
        print(json.dumps(status, sort_keys=True, allow_nan=False))
        return 0 if status.get("ok") else 2
    except (Stage2Error, OSError, ValueError, KeyError, TypeError,
            subprocess.SubprocessError) as exc:
        reason = getattr(exc, "reason", None) or type(exc).__name__
        print("REFUSED: " + str(reason), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
