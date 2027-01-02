#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Mount an existing M3 persistent ext4 filesystem without formatting it.

Only a dedicated device-mapper mapping (``/dev/mapper/m3_data_rw`` by
default) or another explicitly verified non-raw device node is accepted.
Raw ``/dev/block/by-name/userdata`` and other raw partition nodes are always
rejected.  The helper never creates a filesystem and never writes to the
underlying block device; it only verifies the ext4 superblock magic and
performs an idempotent mount.  The default mode is a read-only dry-run;
actual mounting requires an explicit ``--apply`` flag.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import posixpath
import stat
import subprocess
import sys

DEFAULT_DEVICE = "/dev/mapper/m3_data_rw"
DEFAULT_MOUNT_POINT = "/mnt/m3-persist"
RAW_USERDATA_PARTITION = "/dev/block/by-name/userdata"
EXT4_MAGIC_OFFSET = 1024 + 0x38
EXT4_MAGIC = b"\x53\xef"


class MountHelperError(ValueError):
    pass


def _require(condition, message):
    if not condition:
        raise MountHelperError(message)


def validate_device_path(device):
    _require(isinstance(device, str) and device.strip() != "",
             "device path is required")
    text = device.replace("\\", "/")
    _require(text.startswith("/") or os.path.isabs(device),
             "device path must be absolute")
    normalized = (posixpath.normpath(text) if text.startswith("/")
                  else os.path.normpath(device))
    _require(".." not in normalized.split("/"), "device path traversal")
    normalized_text = normalized.replace("\\", "/")
    if (normalized == RAW_USERDATA_PARTITION
            or normalized_text.startswith("/dev/block/")
            or posixpath.basename(normalized_text) == "userdata"):
        raise MountHelperError(
            "raw userdata/block partition nodes are forbidden")
    try:
        resolved = Path(normalized).resolve().as_posix()
    except OSError:
        resolved = normalized
    if (resolved == RAW_USERDATA_PARTITION
            or resolved.startswith("/dev/block/")
            or posixpath.basename(resolved) == "userdata"):
        raise MountHelperError(
            "device resolves to a raw userdata/block partition node")
    return normalized


def validate_mount_point(mount_point):
    _require(isinstance(mount_point, str) and mount_point.strip() != "",
             "mount point is required")
    _require(os.path.isabs(mount_point),
             "mount point must be an absolute directory path")
    text = mount_point.replace("\\", "/")
    _require(".." not in text.split("/"), "mount point traversal")
    return os.path.normpath(mount_point)


def ext4_magic_ok(path):
    try:
        with open(str(path), "rb") as handle:
            handle.seek(EXT4_MAGIC_OFFSET)
            magic = handle.read(2)
    except OSError:
        return False
    return magic == EXT4_MAGIC


def _unescape(text):
    return (text.replace("\\040", " ").replace("\\011", "\t")
            .replace("\\012", "\n").replace("\\134", "\\"))


def read_mountinfo(path=Path("/proc/self/mountinfo")):
    rows = []
    try:
        lines = Path(path).read_text(encoding="utf-8",
                                     errors="replace").splitlines()
    except OSError:
        return rows
    for line in lines:
        left, sep, right = line.partition(" - ")
        if not sep:
            continue
        fields = left.split()
        tail = right.split()
        if len(fields) < 5 or len(tail) < 2:
            continue
        rows.append({
            "target": _unescape(fields[4]),
            "fstype": tail[0],
            "source": _unescape(tail[1]),
            "options": fields[5] if len(fields) > 5 else "",
        })
    return rows


def _mounts_at(mounts, target):
    text = posixpath.normpath(str(target))
    return [row for row in mounts if row.get("target") == text]


def build_mount_plan(device=DEFAULT_DEVICE, mount_point=DEFAULT_MOUNT_POINT,
                     options="rw,noatime", fstype="ext4",
                     mounts=None, dry_run=True):
    device = validate_device_path(device)
    mount_point = validate_mount_point(mount_point)
    _require(fstype == "ext4", "only ext4 is supported")
    _require(isinstance(options, str) and options,
             "mount options are required")
    mounts = read_mountinfo() if mounts is None else list(mounts)
    try:
        info = os.stat(device)
    except OSError:
        raise MountHelperError("device_missing:" + device) from None
    is_block = stat.S_ISBLK(info.st_mode)
    is_regular = stat.S_ISREG(info.st_mode)
    _require(is_block or (dry_run and is_regular),
             "device_node_not_block")
    _require(ext4_magic_ok(device), "ext4_superblock_magic_missing")
    existing = _mounts_at(mounts, mount_point)
    if existing:
        top = existing[-1]
        if top.get("fstype") == "ext4" and top.get("source") == device:
            return {
                "ok": True,
                "action": "skip",
                "reason": "already_mounted",
                "device": device,
                "mount_point": mount_point,
                "fstype": fstype,
                "options": options,
                "dry_run": bool(dry_run),
            }
        raise MountHelperError("mount_point_in_use_by_other_source")
    return {
        "ok": True,
        "action": "mount",
        "device": device,
        "mount_point": mount_point,
        "fstype": fstype,
        "options": options,
        "dry_run": bool(dry_run),
    }


def _run_mount(argv, timeout=30):
    try:
        return subprocess.run(
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, encoding="utf-8",
            errors="replace", timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return subprocess.CompletedProcess(argv, 127, "", type(exc).__name__)


def apply_mount_plan(plan, run=None, mounts_reader=None):
    run = run or _run_mount
    mounts_reader = mounts_reader or read_mountinfo
    result = dict(plan)
    result["dry_run"] = False
    if plan.get("action") == "skip":
        return result
    target = plan["mount_point"]
    Path(target).mkdir(mode=0o755, parents=True, exist_ok=True)
    argv = ["mount", "-t", plan["fstype"], "-o", plan["options"],
            plan["device"], target]
    done = run(argv, timeout=30)
    result["returncode"] = done.returncode
    if done.returncode != 0:
        result["ok"] = False
        result["error"] = (done.stderr or "mount_failed").strip()
        return result
    entries = _mounts_at(mounts_reader(), target)
    matched = [row for row in entries
               if row.get("fstype") == plan["fstype"]
               and row.get("source") in (plan["device"],
                                         str(Path(plan["device"]).resolve()))]
    result["mounted"] = bool(matched)
    result["ok"] = bool(matched)
    if not matched:
        result["error"] = "mount_readback_missing"
    return result


def build_parser():
    parser = argparse.ArgumentParser(
        description="Safely mount an existing M3 persistent ext4 device.",
        allow_abbrev=False)
    parser.add_argument("--device", default=DEFAULT_DEVICE,
                        help="dedicated device-mapper node "
                             "(default: /dev/mapper/m3_data_rw)")
    parser.add_argument("--mount-point", default=DEFAULT_MOUNT_POINT,
                        help="target mount directory")
    parser.add_argument("--fstype", default="ext4")
    parser.add_argument("--options", default="rw,noatime")
    parser.add_argument("--ro", action="store_true",
                        help="shorthand for read-only,noatime options")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true",
                      help="validate and print the plan without mounting "
                           "(default)")
    mode.add_argument("--apply", action="store_true",
                      help="explicitly perform the idempotent mount")
    parser.add_argument("--json", action="store_true")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    options = "ro,noatime" if args.ro else args.options
    apply = bool(args.apply)
    try:
        plan = build_mount_plan(
            device=args.device, mount_point=args.mount_point,
            options=options, fstype=args.fstype, dry_run=not apply)
        if apply:
            plan = apply_mount_plan(plan)
    except (MountHelperError, OSError, ValueError) as exc:
        print("ERROR: " + str(exc), file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(plan, sort_keys=True))
    else:
        print("M3_MOUNT_EXISTING action=%s device=%s mount_point=%s ok=%s"
              % (plan.get("action"), plan.get("device"),
                 plan.get("mount_point"), plan.get("ok")))
        if plan.get("error"):
            print("M3_MOUNT_ERROR " + plan["error"], file=sys.stderr)
    return 0 if plan.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
