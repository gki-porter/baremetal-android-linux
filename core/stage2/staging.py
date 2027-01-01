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
"""Wall-clock/timezone seeding and runtime helper staging for Stage 2."""
from __future__ import annotations

import os
from pathlib import Path
import stat
import time

from .common import (
    BRIDGE_BINARIES,
    BRIDGE_PRELOAD_ALT_IN,
    BRIDGE_PRELOAD_IN,
    HELPER_ROOT_IN,
    KDE_ROOT,
    PROFILE_IN,
    PROFILE_REL,
    RUNTIME_FILES,
    SAFE_RETURN_MEMBER,
    SAFE_RETURN_STAGED_IN,
    SAFE_RETURN_STAGED_REL,
    TIMEZONE,
    ZONEINFO_PATH,
    Stage2Error,
    _parse_epoch,
    _p,
    _require,
    _run_command,
    _sha256_bytes,
)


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


def _write_localtime_file(etc_dir, target, data):
    temp = etc_dir / (".localtime.tmp." + os.urandom(4).hex())
    try:
        temp.write_bytes(data)
        os.chmod(temp, 0o644)
        os.replace(temp, target)
    finally:
        if temp.exists():
            temp.unlink()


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
        _write_localtime_file(etc_dir, target, data)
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


def _apply_clock_epoch(record, epoch, run, now):
    if epoch is None:
        record["reason"] = "clock_seed_absent"
        return
    epoch_before = int(now())
    record["epoch_before"] = epoch_before
    if abs(epoch_before - epoch) <= 5:
        record["status"] = "skipped"
        record["reason"] = "clock_already_close"
        record["method"] = "none"
        return
    method = "clock_settime"
    try:
        _set_wall_clock_ctypes(epoch)
    except (OSError, AttributeError):
        done = run(["date", "-u", "-s", "@%d" % epoch], timeout=3)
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
        _apply_clock_epoch(record, epoch, run, now)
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
    safe_return_source = package_root / SAFE_RETURN_MEMBER
    safe_return_entry = {
        "source": SAFE_RETURN_MEMBER,
        "source_present": (safe_return_source.is_file()
                           and not safe_return_source.is_symlink()),
        "target": SAFE_RETURN_STAGED_IN,
        "mode": "0o755",
        "required": True,
    }
    files.append(safe_return_entry)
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
        "safe_return": dict(safe_return_entry),
        "bridges": bridges,
        "display_preload_candidates": [
            BRIDGE_PRELOAD_IN, BRIDGE_PRELOAD_ALT_IN],
    }


def _stage_one_runtime_file(package_root, helper_root, relative,
                            executable, require_present,
                            destination_reason=None):
    source = package_root / relative
    if require_present:
        _require(source.is_file() and not source.is_symlink(),
                 "runtime_source_missing:" + relative)
    elif not source.is_file() or source.is_symlink():
        return None
    destination = helper_root / relative
    _require(not destination.is_symlink(),
             destination_reason
             or ("runtime_destination_symlink:" + relative))
    destination.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    data = source.read_bytes()
    destination.write_bytes(data)
    os.chmod(destination, 0o755 if executable else 0o644)
    return {"path": relative, "bytes": len(data),
            "sha256": _sha256_bytes(data)}


def stage_runtime_files(package_root, kde_root=KDE_ROOT):
    package_root = Path(package_root)
    helper_root = Path(kde_root) / "opt" / "baremetal-linux"
    staged = []
    for relative, executable in RUNTIME_FILES:
        row = _stage_one_runtime_file(
            package_root, helper_root, relative, executable, True)
        staged.append(row)
    for name, executable in BRIDGE_BINARIES:
        row = _stage_one_runtime_file(
            package_root, helper_root, "bridges/" + name,
            executable, False,
            destination_reason="bridge_destination_symlink:" + name)
        if row is not None:
            staged.append(row)
    safe_return_source = package_root / SAFE_RETURN_MEMBER
    if os.path.lexists(safe_return_source):
        _require(safe_return_source.is_file()
                 and not safe_return_source.is_symlink(),
                 "runtime_source_invalid:" + SAFE_RETURN_MEMBER)
        destination = helper_root / SAFE_RETURN_STAGED_REL
        _require(not destination.is_symlink(),
                 "runtime_destination_symlink:" + SAFE_RETURN_STAGED_REL)
        destination.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        data = safe_return_source.read_bytes()
        destination.write_bytes(data)
        os.chmod(destination, 0o755)
        staged.append({"path": SAFE_RETURN_STAGED_REL, "bytes": len(data),
                       "sha256": _sha256_bytes(data)})
    return {"ok": True, "helper_root": str(helper_root), "staged": staged}


_ORIGINAL_FUNCTIONS = {
    name: value for name, value in list(globals().items())
    if not name.startswith("__")
}
