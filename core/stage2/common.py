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
"""Shared constants, bounded I/O helpers and mount-table parsers for Stage 2."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import posixpath
import re
import stat
import subprocess
import time

SCHEMA = 1
TIMEZONE = "Asia/Shanghai"
ZONEINFO_PATH = Path("/usr/share/zoneinfo/Asia/Shanghai")
DEV_ROOT = Path("/dev")
KDE_ROOT = Path("/mnt/kde_root")
KDE_LOWER = Path("/mnt/kde_lower")
PERSIST_ROOT = Path("/mnt/m3-persist")
PERSIST_DEVICE_NAME = "m3_data_rw"
PERSIST_DEVICE_PATH = "/dev/mapper/" + PERSIST_DEVICE_NAME
PERSIST_DEVICE_CANDIDATES = (PERSIST_DEVICE_PATH,)
RAW_USERDATA_PARTITION = "/dev/block/by-name/userdata"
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
SAFE_RETURN_MEMBER = "original-safe-return-android"
SAFE_RETURN_STAGED_REL = "bin/safe-return-android"
SAFE_RETURN_STAGED_IN = HELPER_ROOT_IN + "/" + SAFE_RETURN_STAGED_REL
KDE_LOWER_REQUIRED_FILES = ("usr/bin/kwin_wayland",)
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
    ("core/diagnostics.py", False),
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


def _run_command(argv, timeout=10, env=None, cwd=None):
    try:
        return subprocess.run(
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, encoding="utf-8",
            errors="replace", timeout=timeout, env=env, cwd=cwd,
            check=False)
    except (OSError, subprocess.SubprocessError):
        return subprocess.CompletedProcess(argv, 127, "", "spawn_failed")


_ORIGINAL_FUNCTIONS = {
    name: value for name, value in list(globals().items())
    if not name.startswith("__")
}
