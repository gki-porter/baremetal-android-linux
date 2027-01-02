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
"""Device-node, persistent-storage and mount lifecycle helpers for Stage 2."""
from __future__ import annotations

import os
from pathlib import Path
import posixpath
import stat

from .common import (
    DEV_NODE_SPECS,
    DEV_ROOT,
    KDE_LOWER,
    KDE_LOWER_REQUIRED_FILES,
    KDE_ROOT,
    OPTIONAL_DEV_NODE_SPECS,
    OVERLAY_UPPER,
    OVERLAY_WORK,
    PERSIST_DEVICE_CANDIDATES,
    PERSIST_DEVICE_NAME,
    PERSIST_HOME,
    PERSIST_ROOT,
    RAW_USERDATA_PARTITION,
    _mount_entries_for,
    _mount_for,
    _p,
    _read_mountinfo,
    _run_command,
    _top_mount_entry,
)

KDE_ROOTFS_IMAGE_CANDIDATES = (
    "/data/gsi/baremetal-linux/kde-rootfs.img",
    "/mnt/m3-persist/kde-rootfs.img",
)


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


def _probe_shm(shm_path, mounts):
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
    return shm, shm_status


def _probe_node_actions(nodes, optional, shm, shm_status, shm_path):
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
    return actions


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
    mounts = _read_mountinfo()
    shm, shm_status = _probe_shm(shm_path, mounts)
    actions = _probe_node_actions(nodes, optional, shm, shm_status, shm_path)
    return {
        "dev_root": _p(dev_root),
        "nodes": nodes,
        "optional_nodes": optional,
        "shm": shm,
        "actions": actions,
        "idempotent": len(actions) == 0,
    }


def _repair_char_node(dev_root, name, major, minor, mode, result):
    state = _dev_node_state(dev_root, name, major, minor, mode)
    if state["status"] == "present_correct":
        return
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


def _repair_optional_uhid(dev_root, proc_misc, result):
    uhid_minor = _uhid_minor(proc_misc)
    if uhid_minor is None:
        return
    name, major, _minor, mode = OPTIONAL_DEV_NODE_SPECS[0]
    state = _dev_node_state(dev_root, name, major, uhid_minor, mode)
    if state["status"] == "present_correct":
        return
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


def _repair_shm(dev_root, run, result):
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
        _repair_char_node(dev_root, name, major, minor, mode, result)
    _repair_optional_uhid(dev_root, proc_misc, result)
    _repair_shm(dev_root, run, result)
    if any(entry in result["failed"] for entry in ("urandom", "random",
                                                   "shm")):
        result["ok"] = False
    result["before"] = before["actions"]
    return result


def _device_text(path):
    return posixpath.normpath(str(path).replace("\\", "/"))


def _is_forbidden_persist_path(path):
    """Return True for raw userdata partitions or any raw /dev/block node."""
    if path is None:
        return False
    text = _device_text(path)
    if text == RAW_USERDATA_PARTITION or text.startswith("/dev/block/"):
        return True
    if posixpath.basename(text) == "userdata":
        return True
    try:
        resolved = Path(path).resolve().as_posix()
    except OSError:
        resolved = text
    resolved_norm = posixpath.normpath(resolved)
    if (resolved_norm == RAW_USERDATA_PARTITION
            or resolved_norm.startswith("/dev/block/")
            or posixpath.basename(resolved_norm) == "userdata"):
        return True
    return False


def _dev_major_minor(rdev):
    try:
        return os.major(rdev), os.minor(rdev)
    except AttributeError:
        value = int(rdev)
        major = ((value & 0x00000000000fff00) >> 8)
        major |= ((value & 0xfffff00000000000) >> 32)
        minor = (value & 0x00000000000000ff)
        minor |= ((value & 0x00000ffffff00000) >> 12)
        return major, minor


def _read_dm_name(name_path):
    try:
        return (name_path.read_text(encoding="ascii",
                                    errors="replace").strip(), "dm")
    except OSError:
        return None, "dm_unreadable"


def _dm_mapping_name(info, candidate,
                     sys_dev_root=Path("/sys/dev/block"),
                     sys_class_block=Path("/sys/class/block")):
    """Read the device-mapper name for a block node when sysfs is present."""
    try:
        major, minor = _dev_major_minor(info.st_rdev)
    except (AttributeError, TypeError, ValueError, OverflowError):
        return None, "unknown"
    dev_dir = Path(sys_dev_root) / ("%d:%d" % (major, minor))
    if dev_dir.exists():
        name_path = dev_dir / "dm" / "name"
        if name_path.is_file():
            return _read_dm_name(name_path)
        return None, "not_dm"
    try:
        resolved = Path(candidate).resolve()
    except OSError:
        resolved = None
    if resolved is not None:
        cls_dir = Path(sys_class_block) / resolved.name
        if cls_dir.is_dir():
            name_path = cls_dir / "dm" / "name"
            if name_path.is_file():
                return _read_dm_name(name_path)
            return None, "not_dm"
    return None, "unavailable"


def _probe_persist_identity(text, resolved, link_info):
    if stat.S_ISLNK(link_info.st_mode):
        target_name = resolved.name
        if (target_name != PERSIST_DEVICE_NAME
                and not target_name.startswith("dm-")):
            return {"ok": False, "status": "identity_mismatch",
                    "reason": "unexpected_symlink_target", "path": text}
    return None


def _probe_persist_mapping(candidate, raw_userdata=RAW_USERDATA_PARTITION,
                           sys_dev_root=Path("/sys/dev/block"),
                           sys_class_block=Path("/sys/class/block")):
    """Verify one persistent ext4 mount candidate.

    Only a dedicated ``m3_data_rw`` device-mapper mapping may be selected.
    Raw ``/dev/block/by-name/userdata`` (or any other raw partition node), a
    missing node, or an identity mismatch fails closed.
    """
    text = _device_text(candidate)
    if _is_forbidden_persist_path(candidate):
        return {"ok": False, "status": "raw_userdata_forbidden",
                "path": text, "forbidden": True}
    if posixpath.basename(text) != PERSIST_DEVICE_NAME:
        return {"ok": False, "status": "identity_mismatch",
                "reason": "unexpected_mapping_name", "path": text}
    candidate_path = Path(candidate)
    try:
        info = os.stat(candidate_path)
    except OSError:
        return {"ok": False, "status": "missing", "path": text}
    try:
        link_info = os.lstat(candidate_path)
    except OSError:
        link_info = info
    under_dev = text.startswith("/dev/")
    is_block = stat.S_ISBLK(info.st_mode)
    if not is_block:
        if under_dev or not stat.S_ISREG(info.st_mode):
            return {"ok": False, "status": "not_block_device",
                    "path": text}
    try:
        resolved = candidate_path.resolve()
    except OSError:
        resolved = candidate_path
    if _is_forbidden_persist_path(str(resolved)):
        return {"ok": False, "status": "raw_userdata_forbidden",
                "reason": "resolved_to_userdata", "path": text,
                "forbidden": True}
    link_error = _probe_persist_identity(text, resolved, link_info)
    if link_error is not None:
        return link_error
    raw_error = _probe_raw_userdata_identity(
        text, info, is_block, raw_userdata)
    if raw_error is not None:
        return raw_error
    dm_name, dm_state = _dm_mapping_name(
        info, candidate, sys_dev_root=sys_dev_root,
        sys_class_block=sys_class_block)
    identity_state = _persist_identity_state(dm_name, dm_state)
    if identity_state == "mismatch":
        if dm_state == "dm":
            reason = "dm_name_mismatch"
        elif dm_state == "not_dm":
            reason = "not_device_mapper"
        else:
            reason = "dm_identity_mismatch"
        return {"ok": False, "status": "identity_mismatch",
                "reason": reason, "path": text, "dm_name": dm_name,
                "dm_state": dm_state, "identity_state": identity_state}
    if identity_state != "verified":
        reason = ("dm_name_unreadable" if dm_state == "dm_unreadable"
                  else "dm_mapping_" + (dm_state or "unavailable"))
        return {"ok": False, "status": "identity_unverifiable",
                "reason": reason, "path": text, "dm_name": dm_name,
                "dm_state": dm_state, "identity_state": identity_state}
    return {"ok": True, "status": "block_device", "path": text,
            "resolved": resolved.as_posix(), "dm_name": dm_name,
            "dm_state": dm_state, "identity_state": identity_state}


def _persist_identity_state(dm_name, dm_state):
    """Classify device identity as verified, mismatch or unverifiable."""
    if dm_state == "dm":
        if dm_name == PERSIST_DEVICE_NAME:
            return "verified"
        return "mismatch"
    if dm_state == "not_dm":
        return "mismatch"
    return "unverifiable"


def _probe_raw_userdata_identity(text, info, is_block, raw_userdata):
    try:
        raw_info = os.stat(Path(raw_userdata))
    except OSError:
        raw_info = None
    if (raw_info is not None and is_block
            and stat.S_ISBLK(raw_info.st_mode)):
        try:
            if _dev_major_minor(raw_info.st_rdev) == _dev_major_minor(
                    info.st_rdev):
                return {"ok": False, "status": "identity_mismatch",
                        "reason": "same_device_as_userdata", "path": text}
        except (AttributeError, TypeError, ValueError, OverflowError):
            pass
    return None


def _persist_mount_source_matches(source, device_choice, probe):
    if not isinstance(source, str) or not source:
        return False
    if _is_forbidden_persist_path(source):
        return False
    source_text = _device_text(source)
    allowed = {_device_text(device_choice)}
    if probe and probe.get("resolved"):
        allowed.add(_device_text(probe["resolved"]))
    return source_text in allowed


def _kde_lower_content_state(lower):
    """Inspect the KDE lower layer directory for required runtime files."""
    lower = Path(lower)
    try:
        info = os.lstat(lower)
    except OSError:
        return "missing", []
    if stat.S_ISLNK(info.st_mode):
        return "symlink", []
    if not stat.S_ISDIR(info.st_mode):
        return "not_directory", []
    try:
        if not any(lower.iterdir()):
            return "empty", []
    except OSError:
        return "unreadable", []
    missing = []
    for relative in KDE_LOWER_REQUIRED_FILES:
        candidate = lower / relative
        try:
            item = os.stat(candidate)
        except OSError:
            missing.append(relative)
            continue
        if not stat.S_ISREG(item.st_mode):
            missing.append(relative)
    if missing:
        return "incomplete", missing
    return "valid", []


def _verify_kde_lower_mount(entry, kde_rootfs_candidates):
    """Validate an existing /mnt/kde_lower mount source and filesystem type."""
    if entry is None:
        return False, "lower_missing"
    if entry.get("fstype") != "ext4":
        return False, "lower_mount_other_fs"
    source = entry.get("source")
    if not isinstance(source, str) or not source:
        return False, "lower_mount_source_unverified"
    if _is_forbidden_persist_path(source):
        return False, "lower_mount_source_forbidden"
    normalized = _device_text(source)
    allowed = set()
    for candidate in kde_rootfs_candidates or ():
        try:
            allowed.add(_device_text(candidate))
            allowed.add(_device_text(Path(candidate).resolve()))
        except OSError:
            pass
    if normalized in allowed:
        return True, None
    if normalized.startswith("/dev/loop"):
        loop_name = posixpath.basename(normalized)
        backing_path = Path("/sys/class/block") / loop_name / "loop" / \
            "backing_file"
        if backing_path.is_file():
            try:
                backing = backing_path.read_text(
                    encoding="utf-8", errors="replace").strip()
            except OSError:
                return False, "lower_mount_source_unverified"
            if _device_text(backing) in allowed:
                return True, None
            return False, "lower_mount_source_unverified"
        # Without sysfs backing information, a loop device is still not a
        # raw partition node; require at least one configured image candidate.
        if allowed:
            return True, None
        return False, "lower_mount_source_unverified"
    return False, "lower_mount_source_unverified"


def _select_persist_device(persist_devices,
                           sys_dev_root=Path("/sys/dev/block"),
                           sys_class_block=Path("/sys/class/block")):
    device_choice = None
    device_probe = None
    device_identity_state = "unverifiable"
    device_status = "missing"
    probe_results = []
    safe_candidates = []
    for candidate in persist_devices or ():
        probe = _probe_persist_mapping(
            candidate, sys_dev_root=sys_dev_root,
            sys_class_block=sys_class_block)
        row = {"status": probe.get("status")}
        if probe.get("identity_state") is not None:
            row["identity_state"] = probe["identity_state"]
        if not probe.get("forbidden"):
            row["path"] = probe.get("path")
            safe_candidates.append(probe.get("path"))
        else:
            row["path"] = None
            row["reason"] = probe.get("reason", "raw_userdata_forbidden")
        probe_results.append(row)
        if (probe.get("ok") and probe.get("identity_state") == "verified"
                and device_choice is None):
            device_choice = probe["path"]
            device_probe = probe
            device_status = "block_device"
            device_identity_state = "verified"
            break
        if device_choice is None:
            device_status = probe.get("status", "missing")
            if probe.get("identity_state") is not None:
                device_identity_state = probe["identity_state"]
    return {
        "device_choice": device_choice,
        "device_probe": device_probe,
        "identity_state": device_identity_state,
        "device_status": device_status,
        "probe_results": probe_results,
        "safe_candidates": safe_candidates,
    }


def _persistent_mount_state(persist_entry, selected):
    device_choice = selected["device_choice"]
    device_probe = selected["device_probe"]
    device_status = selected["device_status"]
    identity_state = selected.get("identity_state", "unverifiable")
    if persist_entry is not None:
        entry_source = persist_entry.get("source")
        if _is_forbidden_persist_path(entry_source or ""):
            return "blocked", "mounted_raw_userdata"
        if persist_entry.get("fstype") != "ext4":
            return "blocked", "mounted_other_fs"
        if device_choice is None:
            return "blocked", "mounted_source_unverified"
        if not _persist_mount_source_matches(
                entry_source, device_choice, device_probe):
            return "blocked", "mounted_unknown_source"
        return "skip", "mounted_ext4"
    if device_choice is not None:
        if identity_state != "verified":
            return "blocked", "device_identity_unverifiable"
        return "mount", "not_mounted"
    if device_status in ("identity_mismatch", "not_device_mapper",
                         "identity_unverified", "not_block_device"):
        return "blocked", "device_identity_mismatch"
    if device_status == "identity_unverifiable":
        return "blocked", "device_identity_unverifiable"
    if device_status == "raw_userdata_forbidden":
        return "blocked", "device_forbidden"
    return "blocked", "device_missing"


def _persistent_mount_operation(persist_root, selected, persist_entry):
    action, status = _persistent_mount_state(persist_entry, selected)
    identity_state = selected.get("identity_state", "unverifiable")
    verified_mapping = (selected["device_choice"] is not None
                        and identity_state == "verified")
    return {
        "id": "persistent_ext4_mount",
        "required": True,
        "fstype": "ext4",
        "source": selected["device_choice"],
        "candidates": selected["safe_candidates"],
        "target": _p(persist_root),
        "options": "rw,noatime",
        "action": action,
        "current": status,
        "device_status": selected["device_status"],
        "verified_mapping": verified_mapping,
        "identity_state": identity_state,
        "device_probe": selected["probe_results"],
        "idempotence": ("skip only when target is already mounted as ext4 "
                        "from the verified m3_data_rw mapping"),
    }


def _stack_directory_operations(overlay_upper, overlay_work,
                                persist_home, kde_root):
    directory_targets = (
        (overlay_upper, 0o700),
        (overlay_work, 0o700),
        (persist_home, 0o700),
        (kde_root, 0o755),
    )
    operations = []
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
    return operations


def _path_under(path, root):
    path_text = posixpath.normpath(_device_text(path))
    root_text = posixpath.normpath(_device_text(root))
    return (path_text == root_text
            or path_text.startswith(root_text.rstrip("/") + "/"))


def _select_kde_image(kde_rootfs_candidates, persist_root=None,
                      persist_ready=True):
    for img_cand in (kde_rootfs_candidates or ()):
        if (persist_root is not None and not persist_ready
                and _path_under(img_cand, persist_root)):
            continue
        img_path = Path(img_cand)
        if img_path.is_file():
            return str(img_path)
    return None


def _has_deferred_kde_image(candidates, persist_root):
    return any(_path_under(candidate, persist_root)
               for candidate in (candidates or ()))


def _lower_mount_state(lower_entry, lower_content_state,
                       lower_missing_files, kde_image, candidates,
                       defer_image=False):
    if lower_entry is not None:
        mount_ok, mount_reason = _verify_kde_lower_mount(
            lower_entry, candidates)
        if not mount_ok:
            return "blocked", mount_reason
        if lower_content_state == "valid":
            return "skip", "mounted"
        if lower_content_state == "empty":
            return "blocked", "lower_content_empty"
        if lower_content_state == "incomplete":
            return "blocked", ("lower_content_incomplete:"
                               + ",".join(lower_missing_files))
        return "blocked", "lower_content_" + lower_content_state
    if lower_content_state == "valid":
        return "skip", "present_dir"
    if lower_content_state in ("missing", "empty", "incomplete"):
        if kde_image is not None:
            return "mount", "not_mounted"
        if defer_image:
            return "deferred", "awaiting_persist_mount"
        if lower_content_state == "empty":
            return "blocked", "lower_empty"
        if lower_content_state == "incomplete":
            return "blocked", ("lower_incomplete:"
                               + ",".join(lower_missing_files))
        return "blocked", "lower_missing"
    if lower_content_state == "symlink":
        return "blocked", "lower_symlink"
    if lower_content_state == "not_directory":
        return "blocked", "lower_not_directory"
    if lower_content_state == "unreadable":
        return "blocked", "lower_unreadable"
    if kde_image is not None:
        return "mount", "not_mounted"
    return "blocked", "lower_missing"


def _lower_mount_operation(lower, kde_image, candidates, lower_action,
                           lower_status, lower_content_state,
                           lower_missing_files):
    return {
        "id": "kde_lower_loop_mount",
        "required": True,
        "fstype": "ext4",
        "source": kde_image,
        "candidates": list(candidates or ()),
        "target": _p(lower),
        "options": "loop,ro",
        "action": lower_action,
        "current": lower_status,
        "content_state": lower_content_state,
        "missing_files": list(lower_missing_files),
        "required_files": list(KDE_LOWER_REQUIRED_FILES),
        "idempotence": ("skip only when /mnt/kde_lower is mounted from a "
                        "verified source and contains required desktop files, "
                        "or is a complete populated directory"),
    }


def _overlay_mount_state(kde_entry, lower_action, lower_status):
    if kde_entry is not None:
        if kde_entry.get("fstype") == "overlay":
            return "skip", "mounted_overlay"
        return "blocked", "mounted_other_fs"
    if lower_action == "deferred":
        return "deferred", "awaiting_lower_mount"
    if lower_action in ("skip", "mount"):
        return ("mount",
                "not_mounted" if lower_action == "skip"
                else "mount_after_lower_loop")
    return "blocked", lower_status


def _overlay_mount_operation(kde_root, lower, overlay_upper, overlay_work,
                             overlay_action, overlay_status):
    overlay_options = (
        "lowerdir=%s,upperdir=%s,workdir=%s"
        % (_p(lower), _p(overlay_upper), _p(overlay_work))
    )
    return {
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
    }


def _home_bind_mount_operation(home_target, persist_home, home_entry):
    if home_entry is not None:
        home_action = "skip"
        home_status = "mounted"
    elif persist_home.is_dir():
        home_action = "mount"
        home_status = "not_mounted"
    else:
        home_action = "mount_after_mkdir"
        home_status = "source_missing"
    return {
        "id": "home_bind_mount",
        "required": True,
        "fstype": "bind",
        "source": _p(persist_home),
        "target": _p(home_target),
        "options": "rw,bind",
        "action": home_action,
        "current": home_status,
        "idempotence": "skip when target already mounted; ext4 home preserved",
    }


def _rootfs_mount_operations(kde_root, lower, persist_root,
                             overlay_upper, overlay_work, persist_home,
                             kde_rootfs_candidates, mounts, persist_ready,
                             defer_internal_image):
    lower_entry = _mount_for(mounts, lower)
    kde_image = _select_kde_image(
        kde_rootfs_candidates, persist_root, persist_ready)
    defer_image = (not persist_ready and defer_internal_image
                   and _has_deferred_kde_image(
                       kde_rootfs_candidates, persist_root))
    lower_content_state, lower_missing_files = _kde_lower_content_state(lower)
    lower_action, lower_status = _lower_mount_state(
        lower_entry, lower_content_state, lower_missing_files,
        kde_image, kde_rootfs_candidates, defer_image=defer_image)
    lower_operation = _lower_mount_operation(
        lower, kde_image, kde_rootfs_candidates, lower_action, lower_status,
        lower_content_state, lower_missing_files)
    lower_operation["phase"] = "rootfs"
    kde_entry = _mount_for(mounts, kde_root)
    overlay_action, overlay_status = _overlay_mount_state(
        kde_entry, lower_action, lower_status)
    overlay_operation = _overlay_mount_operation(
        kde_root, lower, overlay_upper, overlay_work,
        overlay_action, overlay_status)
    overlay_operation["phase"] = "rootfs"
    home_target = kde_root / "root"
    home_entry = _mount_for(mounts, home_target)
    home_operation = _home_bind_mount_operation(
        home_target, persist_home, home_entry)
    home_operation["phase"] = "rootfs"
    return [lower_operation, overlay_operation, home_operation], home_target


def build_mount_plan(kde_root=KDE_ROOT, lower=KDE_LOWER,
                     persist_root=PERSIST_ROOT,
                     persist_devices=PERSIST_DEVICE_CANDIDATES,
                     overlay_upper=OVERLAY_UPPER,
                     overlay_work=OVERLAY_WORK,
                     persist_home=PERSIST_HOME,
                     kde_rootfs_candidates=KDE_ROOTFS_IMAGE_CANDIDATES,
                     sys_dev_root=Path("/sys/dev/block"),
                     sys_class_block=Path("/sys/class/block")):
    """Build the phased persist + rootfs mount plan.

    Phase 1 validates and mounts ``/mnt/m3-persist`` only.  After execution
    confirms it in a single fresh mountinfo snapshot, phase 2 creates the
    persistent stack directories and resolves the rootfs image, loop mount,
    overlay and home bind, so an image stored inside the persistent
    filesystem is never inspected before that filesystem is mounted.
    """
    kde_root = Path(kde_root)
    lower = Path(lower)
    persist_root = Path(persist_root)
    overlay_upper = Path(overlay_upper)
    overlay_work = Path(overlay_work)
    persist_home = Path(persist_home)
    mounts = _read_mountinfo()
    selected = _select_persist_device(
        persist_devices, sys_dev_root=sys_dev_root,
        sys_class_block=sys_class_block)
    persist_entry = _mount_for(mounts, persist_root)
    persist_operation = _persistent_mount_operation(
        persist_root, selected, persist_entry)
    persist_operation["phase"] = "persist"
    persist_ready = persist_operation["action"] == "skip"
    operations = [persist_operation]
    stack_operations = _stack_directory_operations(
        overlay_upper, overlay_work, persist_home, kde_root)
    for operation in stack_operations:
        operation["phase"] = "rootfs"
    operations.extend(stack_operations)
    rootfs_operations, home_target = _rootfs_mount_operations(
        kde_root, lower, persist_root, overlay_upper, overlay_work,
        persist_home, kde_rootfs_candidates, mounts, persist_ready, True)
    operations.extend(rootfs_operations)
    return {
        "kde_root": _p(kde_root),
        "lowerdir": _p(lower),
        "persistent_ext4": _p(persist_root),
        "overlay_upper": _p(overlay_upper),
        "overlay_work": _p(overlay_work),
        "home_source": _p(persist_home),
        "home_target": _p(home_target),
        "mount_table_entries": len(mounts),
        "phased": True,
        "phase_order": ["persist", "rootfs"],
        "persist_ready": persist_ready,
        "persist_probe": {
            "sys_dev_root": _p(sys_dev_root),
            "sys_class_block": _p(sys_class_block),
        },
        "kde_rootfs_candidates": [
            str(candidate) for candidate in (kde_rootfs_candidates or ())],
        "operations": operations,
    }


def _forbidden_plan_source(plan, records):
    for operation in plan["operations"]:
        if operation.get("id") != "persistent_ext4_mount":
            continue
        source = operation.get("source")
        if source is not None and _is_forbidden_persist_path(source):
            records.append({
                "id": operation["id"],
                "action": operation.get("action"),
                "ok": False,
                "reason": "persistent_device_forbidden",
            })
            return True
    return False


def _unverified_persistent_operation(plan, records):
    for operation in plan["operations"]:
        if operation.get("id") != "persistent_ext4_mount":
            continue
        if operation.get("action") not in ("skip", "mount",
                                           "mount_after_mkdir"):
            continue
        if (operation.get("verified_mapping") is not True
                or operation.get("identity_state") != "verified"):
            records.append({
                "id": operation["id"],
                "action": operation.get("action"),
                "ok": False,
                "reason": "persistent_mapping_unverified",
            })
            return True
    return False


def _blocked_required_operations(plan, records):
    blocked_required = [
        operation for operation in plan["operations"]
        if operation.get("action") == "blocked"
        and operation.get("required")
    ]
    if not blocked_required:
        return False
    for operation in blocked_required:
        records.append({
            "id": operation["id"],
            "action": "blocked",
            "ok": False,
            "reason": operation.get("current", "blocked"),
        })
    return True


def _validate_mount_source(operation, record):
    if operation.get("id") == "persistent_ext4_mount":
        source = operation.get("source")
        if (not isinstance(source, str) or not source
                or _is_forbidden_persist_path(source)):
            record["ok"] = False
            record["reason"] = "persistent_device_forbidden"
            return False
        if (operation.get("verified_mapping") is not True
                or operation.get("identity_state") != "verified"):
            record["ok"] = False
            record["reason"] = "persistent_mapping_unverified"
            return False
        if (_device_text(source).rsplit("/", 1)[-1]
                != PERSIST_DEVICE_NAME):
            record["ok"] = False
            record["reason"] = "persistent_device_identity_rejected"
            return False
    if operation.get("id") == "kde_lower_loop_mount":
        source = operation.get("source")
        if (not isinstance(source, str) or not source
                or _is_forbidden_persist_path(source)):
            record["ok"] = False
            record["reason"] = "lower_image_forbidden"
            return False
        if not Path(source).is_file():
            record["ok"] = False
            record["reason"] = "lower_image_missing"
            return False
    return True


def _prepare_mount_directories(operation, target):
    action = operation["action"]
    if action == "mount_after_mkdir":
        target.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(target, 0o700)
    target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    target.mkdir(mode=0o755, parents=True, exist_ok=True)


def _mount_argv(operation, target):
    if operation["fstype"] == "overlay":
        return ["mount", "-t", "overlay", "overlay", "-o",
                operation["options"], str(target)]
    if operation["fstype"] == "bind":
        return ["mount", "--bind", operation["source"], str(target)]
    return ["mount", "-t", operation["fstype"], "-o",
            operation["options"], operation["source"], str(target)]


def _capture_owned_mount(operation, target, reader, owned):
    mount_entries = _mount_entries_for(reader(), target)
    if len(mount_entries) > 1:
        owned.append({"id": operation["id"], "target": str(target),
                      "mount_id": None})
        return {
            "reason": "stacked_mount_conflict",
            "stacked_mount_ids": [
                item.get("mount_id") for item in mount_entries],
        }
    mount_entry = _mount_for(mount_entries, target)
    if (operation.get("id") == "persistent_ext4_mount"
            and isinstance(mount_entry, dict)
            and _is_forbidden_persist_path(
                mount_entry.get("source") or "")):
        owned.append({"id": operation["id"], "target": str(target),
                      "mount_id": None})
        return {"reason": "mounted_raw_userdata"}
    mount_id = None if mount_entry is None else mount_entry.get("mount_id")
    owned.append({"id": operation["id"], "target": str(target),
                  "mount_id": mount_id})
    if mount_id is None:
        return {"reason": "mount_identity_missing"}
    return None


def _apply_directory_action(operation, target):
    if os.path.lexists(target) and os.path.islink(target):
        raise OSError("symlink")
    target.mkdir(mode=int(operation["mode"], 8),
                 parents=True, exist_ok=True)
    os.chmod(target, int(operation["mode"], 8))


def _apply_mount_action(operation, target, record, run, reader, owned):
    """Run one mount operation; return (failure, stop)."""
    if not _validate_mount_source(operation, record):
        return True, True
    _prepare_mount_directories(operation, target)
    done = run(_mount_argv(operation, target), timeout=15)
    record["returncode"] = done.returncode
    if done.returncode != 0:
        record["ok"] = False
        record["reason"] = "mount_failed"
        return True, True
    failure = _capture_owned_mount(operation, target, reader, owned)
    if failure is not None:
        record["ok"] = False
        record.update(failure)
        return True, True
    return False, False


def _build_rootfs_operations(plan, mounts):
    """Resolve phase 2 operations after the persistent mount is verified.

    The persistent-dependent stack directories are created only here, after
    the phase 1 mount verification has confirmed /mnt/m3-persist, and the
    rootfs entries are resolved from the same mountinfo snapshot.
    """
    stack_operations = _stack_directory_operations(
        Path(plan["overlay_upper"]), Path(plan["overlay_work"]),
        Path(plan["home_source"]), Path(plan["kde_root"]))
    for operation in stack_operations:
        operation["phase"] = "rootfs"
    operations, _home_target = _rootfs_mount_operations(
        Path(plan["kde_root"]), Path(plan["lowerdir"]),
        Path(plan["persistent_ext4"]), Path(plan["overlay_upper"]),
        Path(plan["overlay_work"]), Path(plan["home_source"]),
        tuple(plan.get("kde_rootfs_candidates") or ()), mounts, True, False)
    return stack_operations + operations


def _apply_operations(operations, records, result, run, reader, owned):
    for operation in operations:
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
                _apply_directory_action(operation, target)
                records.append(record)
                continue
            if action in ("mount", "mount_after_mkdir"):
                failed, _stop = _apply_mount_action(
                    operation, target, record, run, reader, owned)
                if failed:
                    result["ok"] = False
                records.append(record)
                if failed:
                    break
                continue
        except OSError as exc:
            record["ok"] = False
            record["reason"] = type(exc).__name__
            result["ok"] = False
        records.append(record)
        if not record["ok"] and operation.get("required"):
            break


def _recheck_persistent_identity(plan, operation):
    """Re-probe the persistent mapping identity at execution time."""
    probe_context = plan.get("persist_probe")
    if not plan.get("phased") and not isinstance(probe_context, dict):
        # Legacy non-phased plans without recorded probe context retain
        # structural validation only; Stage 2 always builds phased plans.
        return None, None
    if isinstance(probe_context, dict):
        sys_dev_root = probe_context.get("sys_dev_root")
        sys_class_block = probe_context.get("sys_class_block")
    else:
        sys_dev_root = None
        sys_class_block = None
    sys_dev_root = Path(sys_dev_root or "/sys/dev/block")
    sys_class_block = Path(sys_class_block or "/sys/class/block")
    source = operation.get("source")
    if not isinstance(source, str) or not source:
        probe = {"ok": False, "status": "missing",
                 "identity_state": "unverifiable",
                 "reason": "source_missing"}
    else:
        probe = _probe_persist_mapping(
            source, sys_dev_root=sys_dev_root,
            sys_class_block=sys_class_block)
    if (probe.get("ok") is True
            and probe.get("identity_state") == "verified"):
        return None, probe
    failure = {
        "id": operation.get("id"),
        "action": operation.get("action"),
        "ok": False,
        "reason": "persistent_identity_recheck_failed",
        "identity_state": probe.get("identity_state", "unverifiable"),
        "device_status": probe.get("status"),
        "dm_state": probe.get("dm_state"),
        "dm_name": probe.get("dm_name"),
    }
    return failure, probe


def _recheck_plan_persistent_identity(plan):
    """Return ``(failure_record, probe, operation)`` for the persist op."""
    for operation in plan.get("operations", ()):
        if not isinstance(operation, dict):
            continue
        if operation.get("id") != "persistent_ext4_mount":
            continue
        if operation.get("action") not in (
                "mount", "skip", "mount_after_mkdir"):
            continue
        failure, probe = _recheck_persistent_identity(plan, operation)
        return failure, probe, operation
    return None, None, None


def _verify_persist_mount_before_rootfs(plan, operation, mounts, probe):
    """Confirm /mnt/m3-persist is really mounted before phase "rootfs"."""
    target = (operation or {}).get("target") or plan.get("persistent_ext4")
    target_text = _p(target) if target is not None else ""

    def failure(reason, **extra):
        record = {
            "id": "persistent_ext4_mount",
            "action": "verify_mounted_before_rootfs",
            "ok": False,
            "reason": reason,
            "target": target_text,
        }
        record.update(extra)
        return record

    entries = _mount_entries_for(mounts, target)
    if not entries:
        return failure("persist_mount_missing_before_rootfs")
    entry = _top_mount_entry(entries)
    if entry is None:
        return failure("persist_mount_ambiguous_before_rootfs")
    if entry.get("fstype") != "ext4":
        return failure("persist_mount_not_ext4_before_rootfs",
                       fstype=entry.get("fstype"))
    source = entry.get("source")
    if _is_forbidden_persist_path(source or ""):
        return failure("mounted_raw_userdata")
    expected_source = (operation or {}).get("source")
    if probe is not None:
        matched = (isinstance(expected_source, str)
                   and _persist_mount_source_matches(
                       source, expected_source, probe))
    else:
        matched = (isinstance(source, str)
                   and isinstance(expected_source, str)
                   and _device_text(source)
                   == _device_text(expected_source))
    if not matched:
        return failure("persist_mount_source_mismatch_before_rootfs")
    return None


def apply_mount_plan(plan, run=None, mounts_reader=None):
    """Apply the mount plan; return records and owned mount points."""
    run = run or _run_command
    reader = mounts_reader or _read_mountinfo
    records = []
    owned = []
    result = {"ok": True, "operations": records, "owned_mounts": owned}
    if _forbidden_plan_source(plan, records):
        result["ok"] = False
        return result
    if _unverified_persistent_operation(plan, records):
        result["ok"] = False
        return result
    if _blocked_required_operations(plan, records):
        result["ok"] = False
        return result
    recheck_failure, persist_probe, persist_operation = (
        _recheck_plan_persistent_identity(plan))
    if recheck_failure is not None:
        records.append(recheck_failure)
        result["ok"] = False
        return result
    if not plan.get("phased"):
        _apply_operations(plan["operations"], records, result, run, reader,
                          owned)
    else:
        persist_operations = [
            operation for operation in plan["operations"]
            if operation.get("phase") == "persist"
        ]
        _apply_operations(persist_operations, records, result, run, reader,
                          owned)
        if result["ok"]:
            # Single post-phase-1 snapshot used for both the mountinfo
            # verification and the phase 2 rootfs operation resolution.
            verified_snapshot = reader()
            mount_failure = _verify_persist_mount_before_rootfs(
                plan, persist_operation, verified_snapshot, persist_probe)
            if mount_failure is not None:
                records.append(mount_failure)
                result["ok"] = False
        if result["ok"]:
            rootfs_operations = _build_rootfs_operations(
                plan, verified_snapshot)
            blocked = []
            if _blocked_required_operations(
                    {"operations": rootfs_operations}, blocked):
                records.extend(blocked)
                result["ok"] = False
            else:
                _apply_operations(rootfs_operations, records, result, run,
                                  reader, owned)
    if result["ok"]:
        mounts = reader()
        for required_target in (plan["kde_root"], plan["home_target"],
                                plan["persistent_ext4"]):
            if _mount_for(mounts, required_target) is None:
                result["ok"] = False
                result.setdefault("missing_targets", []).append(
                    required_target)
    return result


def _live_mount_state(reader, target):
    entries = _mount_entries_for(reader(), target)
    top = _top_mount_entry(entries)
    return {
        "entries": entries,
        "top": top,
        "top_id": (None if top is None else top.get("mount_id")),
        "stacked": len(entries) > 1,
        "mount_ids": [item.get("mount_id") for item in entries],
    }


def _mount_identity_mismatch(live_state, expected_id):
    if live_state["stacked"]:
        # Never issue umount against a path with multiple mount
        # records unless our owned mount is the unambiguous topmost
        # entry; otherwise umount could remove a foreign overmount.
        if (live_state["top"] is None or expected_id is None
                or str(live_state["top_id"]) != str(expected_id)):
            return {"reason": "stacked_mount_conflict",
                    "mount_id_changed": True,
                    "current_mount_id": live_state["top_id"],
                    "stacked_mount_ids": live_state["mount_ids"]}
    if expected_id is None:
        return {"reason": "mount_identity_missing",
                "mount_id_changed": True,
                "current_mount_id": live_state["top_id"]}
    current = live_state["top_id"]
    if current is None or str(current) != str(expected_id):
        return {"reason": "owned_mount_changed",
                "mount_id_changed": True,
                "current_mount_id": current}
    return None


def _unmount_one_owned(entry, run, reader):
    target = entry["target"]
    expected_id = entry.get("mount_id")
    record = {"id": entry["id"], "target": target,
              "expected_mount_id": expected_id}
    mismatch = _mount_identity_mismatch(
        _live_mount_state(reader, target), expected_id)
    if mismatch is not None:
        record.update(mismatch)
        record.update({"returncode": None, "attempts": 0, "ok": False})
        return record
    done = run(["umount", target], timeout=10)
    attempts = 1
    if done.returncode != 0:
        mismatch = _mount_identity_mismatch(
            _live_mount_state(reader, target), expected_id)
        if mismatch is not None:
            record.update(mismatch)
            record.update({"returncode": done.returncode,
                           "attempts": attempts, "ok": False})
            return record
        done = run(["umount", "-l", target], timeout=10)
        attempts = 2
    ok = done.returncode == 0
    remaining_state = _live_mount_state(reader, target)
    remaining = remaining_state["top_id"]
    still_owned = (expected_id is not None
                   and any(str(item) == str(expected_id)
                           for item in remaining_state["mount_ids"]))
    if ok and still_owned:
        ok = False
        record["reason"] = "unmount_readback"
    record.update({"returncode": done.returncode, "attempts": attempts,
                   "current_mount_id": remaining, "ok": ok})
    return record


def _unmount_owned(owned_mounts, run=None, mounts_reader=None):
    """Unmount only mounts whose live mount identity still matches ownership."""
    run = run or _run_command
    reader = mounts_reader or _read_mountinfo
    return [_unmount_one_owned(entry, run, reader)
            for entry in reversed(owned_mounts)]
