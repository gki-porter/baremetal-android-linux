#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Device-mapper linear table planner and executor for M3 storage.

This helper builds and validates deterministic ``linear`` target tables for a
dedicated device-mapper mapping (``m3_data_rw`` by default).  Without
``--execute`` it only prints a JSON plan and performs zero device writes.
When ``--execute`` is supplied, ``dmsetup`` is invoked without a shell.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys

SECTOR_BYTES = 512
DEFAULT_NAME = "m3_data_rw"
DEFAULT_CONTROL = "/dev/mapper/control"
NAME_RE = re.compile(r"^[A-Za-z0-9._+-]{1,64}$")
DEVICE_RE = re.compile(r"^/dev/[A-Za-z0-9._/@:+-]+$")


class LinearHelperError(ValueError):
    pass


def _require(condition, message):
    if not condition:
        raise LinearHelperError(message)


def validate_name(name):
    _require(isinstance(name, str) and NAME_RE.fullmatch(name) is not None,
             "invalid mapping name")
    _require(name not in (".", ".."), "invalid mapping name")
    return name


def validate_device(device):
    _require(isinstance(device, str) and device.startswith("/dev/"),
             "backing device must be an absolute /dev path")
    _require(DEVICE_RE.fullmatch(device) is not None,
             "backing device contains unsafe characters")
    _require(".." not in device.split("/"), "backing device traversal")
    return device


def build_linear_table(length_sectors, backing_device,
                       backing_offset_sectors=0):
    """Return one canonical device-mapper linear table line."""
    _require(type(length_sectors) is int and length_sectors > 0,
             "length_sectors must be a positive integer")
    _require(type(backing_offset_sectors) is int
             and backing_offset_sectors >= 0,
             "backing_offset_sectors must be a non-negative integer")
    validate_device(backing_device)
    return "0 %d linear %s %d\n" % (
        length_sectors, backing_device, backing_offset_sectors)


def validate_linear_table(table, backing_sectors=None):
    """Validate one linear table line and return its parsed fields."""
    _require(isinstance(table, str), "table must be text")
    lines = [line.strip() for line in table.splitlines() if line.strip()]
    _require(len(lines) == 1, "expected exactly one linear table line")
    fields = lines[0].split()
    _require(len(fields) == 5 and fields[2] == "linear",
             "table must use the linear target")
    try:
        start = int(fields[0])
        length = int(fields[1])
        offset = int(fields[4])
    except ValueError:
        raise LinearHelperError("table offsets must be integers") from None
    _require(start == 0, "linear table must start at sector 0")
    _require(length > 0, "linear table length must be positive")
    _require(offset >= 0, "backing offset must be non-negative")
    validate_device(fields[3])
    if backing_sectors is not None:
        _require(type(backing_sectors) is int and backing_sectors > 0,
                 "backing_sectors must be a positive integer")
        _require(offset + length <= backing_sectors,
                 "linear mapping exceeds backing device size")
    return {
        "start_sector": start,
        "length_sectors": length,
        "backing_device": fields[3],
        "backing_offset_sectors": offset,
        "bytes": length * SECTOR_BYTES,
    }


def build_plan(name=DEFAULT_NAME, backing_device=None, length_sectors=None,
               backing_offset_sectors=0, start_sector=0, read_only=False,
               backing_sectors=None, action="create",
               control=DEFAULT_CONTROL):
    validate_name(name)
    _require(control.startswith("/dev/"), "control path must be absolute")
    _require(type(start_sector) is int and start_sector == 0,
             "--start-sector must be 0 for a single linear mapping")
    if action == "remove":
        return {
            "ok": True,
            "action": "remove",
            "name": name,
            "control": control,
            "dry_run": True,
        }
    _require(action == "create", "unsupported action")
    _require(isinstance(backing_device, str) and backing_device,
             "--device is required")
    _require(type(length_sectors) is int and length_sectors > 0,
             "--sectors must be a positive integer")
    table = build_linear_table(
        length_sectors, backing_device, backing_offset_sectors)
    parsed = validate_linear_table(table, backing_sectors=backing_sectors)
    return {
        "ok": True,
        "action": "create",
        "name": name,
        "control": control,
        "table": table,
        "read_only": bool(read_only),
        "dry_run": True,
        "geometry": parsed,
    }


def run_dmsetup(argv, timeout=30):
    try:
        return subprocess.run(
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, encoding="utf-8",
            errors="replace", timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return subprocess.CompletedProcess(argv, 127, "", type(exc).__name__)


def execute_plan(plan, run=None, dmsetup="dmsetup"):
    run = run or run_dmsetup
    result = dict(plan)
    result["dry_run"] = False
    name = validate_name(plan["name"])
    if plan["action"] == "remove":
        done = run([dmsetup, "remove", name], timeout=30)
        result["returncode"] = done.returncode
        result["ok"] = done.returncode == 0
        if done.returncode != 0:
            result["error"] = (done.stderr or "dmsetup_remove_failed").strip()
        return result
    argv = [dmsetup, "create"]
    if plan.get("read_only"):
        argv.append("--readonly")
    argv.extend([name, "--table", plan["table"]])
    done = run(argv, timeout=30)
    result["returncode"] = done.returncode
    result["argv"] = argv[:-1] + ["<table>"]
    if done.returncode != 0:
        result["ok"] = False
        result["error"] = (done.stderr or "dmsetup_create_failed").strip()
        return result
    info = run([dmsetup, "info", "-c", "--noheadings", "-o", "name", name],
               timeout=15)
    result["info_returncode"] = info.returncode
    result["mapping_present"] = (
        info.returncode == 0 and (info.stdout or "").strip() == name)
    result["ok"] = bool(result["mapping_present"])
    if not result["ok"]:
        result["error"] = "mapping_readback_missing"
    return result


def build_parser():
    parser = argparse.ArgumentParser(
        description="Plan or apply a device-mapper linear mapping.")
    parser.add_argument("--name", default=DEFAULT_NAME,
                        help="device-mapper name (default: m3_data_rw)")
    parser.add_argument("--device", "--backing-device", "--source",
                        dest="device", default=None,
                        help="backing block device node")
    parser.add_argument("--sectors", "--length-sectors",
                        dest="length_sectors", type=int, default=None,
                        help="number of 512-byte sectors to map")
    parser.add_argument("--start-sector", type=int, default=0,
                        help="logical start sector (must be 0)")
    parser.add_argument("--backing-offset-sectors", "--offset-sectors",
                        dest="backing_offset", type=int, default=0,
                        help="backing device start offset in sectors")
    parser.add_argument("--backing-sectors", type=int, default=None,
                        help="optional backing device capacity in sectors")
    parser.add_argument("--read-only", "--ro", dest="read_only",
                        action="store_true", help="create a read-only map")
    parser.add_argument("--control", default=DEFAULT_CONTROL)
    parser.add_argument("--remove", action="store_true",
                        help="plan removal of the named mapping")
    parser.add_argument("--execute", action="store_true",
                        help="apply the plan with dmsetup (default: dry-run)")
    parser.add_argument("--dmsetup", default="dmsetup")
    parser.add_argument("--json", action="store_true",
                        help="emit JSON output")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        plan = build_plan(
            name=args.name,
            backing_device=args.device,
            length_sectors=args.length_sectors,
            backing_offset_sectors=args.backing_offset,
            start_sector=args.start_sector,
            read_only=args.read_only,
            backing_sectors=args.backing_sectors,
            action="remove" if args.remove else "create",
            control=args.control)
        if args.execute:
            plan = execute_plan(plan, dmsetup=args.dmsetup)
        elif args.remove:
            plan["ok"] = True
    except (LinearHelperError, ValueError) as exc:
        print("ERROR: " + str(exc), file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(plan, sort_keys=True))
    else:
        if plan.get("action") == "remove":
            print("DM_LINEAR_REMOVE name=%s execute=%s"
                  % (plan["name"], args.execute))
        else:
            sys.stdout.write("DM_LINEAR_PLAN name=%s read_only=%s\n"
                             % (plan["name"], plan.get("read_only")))
            if "table" in plan:
                sys.stdout.write(plan["table"])
            if "error" in plan:
                print("DM_LINEAR_ERROR " + plan["error"], file=sys.stderr)
    return 0 if plan.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
