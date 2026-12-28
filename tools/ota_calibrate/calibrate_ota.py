#!/usr/bin/env python3
"""Read-only OTA calibration for the BareMetal-Linux device profile.

After an Android OTA updates the kernel, memory windows, the DTB initrd
layout and kernel release can drift.  This tool reads only:

* ``<root>/proc/sys/kernel/osrelease`` (or ``uname -r`` when running live);
* ``<root>/proc/iomem``;
* a DTB file (default ``<root>/sys/firmware/fdt`` or ``--dtb``);
* the declarative device profile and its four-gate preparation policy.

It performs no device writes and prints/writes a new ``ota-profile.json``
with observed values, validation checks and suggested profile updates.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import struct
import sys
import time
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

try:
    from core.profile import load_profile, ProfileError
except ImportError:  # pragma: no cover - direct script execution fallback
    ProfileError = ValueError
    load_profile = None


class CalibrationError(RuntimeError):
    pass


IOMEM_LINE_RE = re.compile(
    r"^\s*([0-9a-fA-F]{1,16})-([0-9a-fA-F]{1,16})\s*:\s*(.+?)\s*$")
FDT_MAGIC = 0xD00DFEED
FDT_HEADER_FMT = ">10I"
FDT_HEADER_SIZE = 40
FDT_BEGIN_NODE = 1
FDT_END_NODE = 2
FDT_PROP = 3
FDT_NOP = 4
FDT_END = 9


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


def _read_text_bounded(path, limit=4 * 1024 * 1024):
    path = Path(path)
    if path.is_symlink():
        raise CalibrationError("symlink_not_allowed:" + str(path.name))
    try:
        with path.open("rb") as handle:
            raw = handle.read(limit + 1)
    except OSError as exc:
        raise CalibrationError("read_failed:%s:%s" % (
            path.name, type(exc).__name__))
    if len(raw) > limit:
        raise CalibrationError("file_too_large:" + path.name)
    return raw


def read_kernel_release(root):
    rel_path = Path(root) / "proc" / "sys" / "kernel" / "osrelease"
    if rel_path.is_file() and not rel_path.is_symlink():
        raw = _read_text_bounded(rel_path, 4096)
        try:
            value = raw.decode("utf-8").strip()
        except UnicodeDecodeError:
            raise CalibrationError("kernel_release_encoding")
        if value:
            return value
    if str(root) in ("/", ""):
        try:
            proc = os.uname()
            return str(proc.release).strip()
        except (AttributeError, OSError):
            pass
    raise CalibrationError("kernel_release_missing")


def parse_iomem(text):
    if not isinstance(text, str):
        raise CalibrationError("iomem_not_text")
    entries = []
    malformed = 0
    for line in text.replace("\r", "").splitlines():
        if not line.strip():
            continue
        match = IOMEM_LINE_RE.match(line)
        if not match:
            malformed += 1
            continue
        start = int(match.group(1), 16)
        end = int(match.group(2), 16)
        if end < start:
            malformed += 1
            continue
        entries.append({
            "start": start, "end": end, "name": match.group(3),
        })
    if malformed:
        raise CalibrationError("iomem_malformed_lines:%d" % malformed)
    if not entries:
        raise CalibrationError("iomem_empty")
    if all(e["start"] == 0 and e["end"] == 0 for e in entries):
        raise CalibrationError("iomem_redacted")
    return entries


def read_iomem(root):
    path = Path(root) / "proc" / "iomem"
    raw = _read_text_bounded(path, 4 * 1024 * 1024)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise CalibrationError("iomem_encoding")
    entries = parse_iomem(text)
    system_ram = [
        {"start": e["start"], "end": e["end"], "name": e["name"]}
        for e in entries if "system ram" in e["name"].casefold()
    ]
    return {
        "sha256": _sha256(raw),
        "bytes": len(raw),
        "line_count": len(entries),
        "system_ram": system_ram,
        "entries": [
            {"start": e["start"], "end": e["end"], "name": e["name"]}
            for e in entries[:512]
        ],
    }, entries


def parse_fdt(data):
    if not isinstance(data, (bytes, bytearray)):
        raise CalibrationError("dtb_not_bytes")
    data = bytes(data)
    if len(data) < FDT_HEADER_SIZE:
        raise CalibrationError("dtb_short")
    fields = struct.unpack_from(FDT_HEADER_FMT, data, 0)
    (magic, totalsize, off_struct, off_strings, off_rsvmap, version,
     last_comp, _boot_cpu, size_strings, size_struct) = fields
    if magic != FDT_MAGIC:
        raise CalibrationError("dtb_magic")
    if version != 17 or last_comp != 16:
        raise CalibrationError("dtb_version")
    if not (FDT_HEADER_SIZE <= totalsize <= len(data)):
        raise CalibrationError("dtb_totalsize")
    if off_struct % 4 or off_strings % 4 or size_struct % 4:
        raise CalibrationError("dtb_alignment")
    if off_rsvmap < FDT_HEADER_SIZE or off_struct < off_rsvmap:
        raise CalibrationError("dtb_rsvmap")
    if off_struct + size_struct > totalsize:
        raise CalibrationError("dtb_struct_bounds")
    if off_strings + size_strings > totalsize:
        raise CalibrationError("dtb_strings_bounds")
    if size_struct <= 0 or size_strings <= 0:
        raise CalibrationError("dtb_empty_block")
    strings = data[off_strings:off_strings + size_strings]
    limit = off_struct + size_struct
    pos = off_struct
    stack = []
    chosen = {}
    while pos < limit:
        if pos + 4 > limit:
            raise CalibrationError("dtb_truncated")
        tok = struct.unpack_from(">I", data, pos)[0]
        pos += 4
        if tok == FDT_BEGIN_NODE:
            end = data.find(b"\0", pos, limit)
            if end < 0:
                raise CalibrationError("dtb_node_name")
            try:
                name = data[pos:end].decode("ascii")
            except UnicodeDecodeError:
                raise CalibrationError("dtb_node_ascii")
            pos = (end + 1 + 3) & ~3
            if pos > limit:
                raise CalibrationError("dtb_node_padding")
            if not stack:
                if name != "":
                    raise CalibrationError("dtb_root_name")
                stack.append("/")
            else:
                if not name:
                    raise CalibrationError("dtb_node_empty")
                parent = stack[-1]
                stack.append("/" + name if parent == "/"
                             else parent + "/" + name)
        elif tok == FDT_END_NODE:
            if not stack:
                raise CalibrationError("dtb_end_node")
            stack.pop()
        elif tok == FDT_PROP:
            if pos + 8 > limit:
                raise CalibrationError("dtb_prop_header")
            prop_len, nameoff = struct.unpack_from(">II", data, pos)
            pos += 8
            if pos + prop_len > limit:
                raise CalibrationError("dtb_prop_data")
            prop_data = data[pos:pos + prop_len]
            pos = (pos + prop_len + 3) & ~3
            if pos > limit:
                raise CalibrationError("dtb_prop_padding")
            if stack and stack[-1] == "/chosen":
                if nameoff >= len(strings):
                    raise CalibrationError("dtb_prop_nameoff")
                end = strings.find(b"\0", nameoff)
                if end < 0:
                    raise CalibrationError("dtb_prop_name")
                try:
                    prop_name = strings[nameoff:end].decode("ascii")
                except UnicodeDecodeError:
                    raise CalibrationError("dtb_prop_ascii")
                if prop_name in ("linux,initrd-start", "linux,initrd-end"):
                    if len(prop_data) not in (4, 8):
                        raise CalibrationError("dtb_initrd_prop_width")
                    if prop_name in chosen:
                        raise CalibrationError("dtb_initrd_prop_duplicate")
                    chosen[prop_name] = int.from_bytes(prop_data, "big")
                elif prop_name == "bootargs":
                    chosen["bootargs"] = prop_data
        elif tok == FDT_NOP:
            continue
        elif tok == FDT_END:
            break
        else:
            raise CalibrationError("dtb_token")
    if stack:
        raise CalibrationError("dtb_unclosed_node")
    if ("linux,initrd-start" not in chosen
            or "linux,initrd-end" not in chosen):
        raise CalibrationError("dtb_initrd_bounds_missing")
    bootargs = chosen.get("bootargs")
    if isinstance(bootargs, (bytes, bytearray)):
        bootargs = bytes(bootargs).rstrip(b"\x00").decode("utf-8", "replace")
    return {
        "initrd_start": chosen["linux,initrd-start"],
        "initrd_end": chosen["linux,initrd-end"],
        "bootargs": bootargs,
    }


def read_dtb(root, explicit_path=None):
    path = (Path(explicit_path) if explicit_path
            else Path(root) / "sys" / "firmware" / "fdt")
    if not path.exists():
        return {"status": "missing", "sha256": None, "bytes": None,
                "initrd_start": None, "initrd_end": None,
                "initrd_capacity": None, "bootargs": None}
    if path.is_symlink():
        raise CalibrationError("dtb_symlink_not_allowed")
    raw = _read_text_bounded(path, 64 * 1024 * 1024)
    info = parse_fdt(raw)
    capacity = info["initrd_end"] - info["initrd_start"]
    return {
        "status": "ok",
        "sha256": _sha256(raw),
        "bytes": len(raw),
        "initrd_start": info["initrd_start"],
        "initrd_end": info["initrd_end"],
        "initrd_capacity": capacity,
        "bootargs": info["bootargs"],
    }


def _covers(entries, address, size=1):
    target = address + max(size, 1) - 1
    return any(e["start"] <= address and target <= e["end"]
               for e in entries)


def calibrate(profile, root="/", dtb_path=None, now_epoch=None):
    """Run all read-only observations and return the ota-profile document."""
    if profile is None:
        raise CalibrationError("device_profile_required")
    root = Path(root)
    if not root.is_dir():
        raise CalibrationError("root_not_directory")
    kernel_release = read_kernel_release(root)
    iomem_doc, entries = read_iomem(root)
    dtb_doc = read_dtb(root, dtb_path)
    previous_kernel = profile.require("device.kernel_release")

    memory = profile.section("memory")
    dtb_policy = profile.section("dtb")
    gate_policy = dict(profile.require("orchestrator.gates"))
    checks = {}
    failed = []

    checks["iomem_present"] = bool(entries)
    if not checks["iomem_present"]:
        failed.append("iomem_present")

    span_addrs = {
        "kernel": int(memory["kernel_span_addr"]),
        "initrd": int(memory["initrd_span_addr"]),
        "dtb": int(memory["dtb_span_addr"]),
        "aux": int(memory["aux_span_addr"]),
    }
    for label, address in span_addrs.items():
        key = "iomem_covers_%s_span" % label
        checks[key] = _covers(entries, address)
        if not checks[key]:
            failed.append(key)

    checks["dtb_present"] = dtb_doc["status"] == "ok"
    if dtb_doc["status"] == "ok":
        dtb_bytes = dtb_doc["bytes"]
        checks["dtb_size_within_span"] = (
            0 < dtb_bytes <= int(memory["dtb_span_bytes"]))
        capacity = dtb_doc["initrd_capacity"]
        checks["initrd_bounds_ordered"] = (
            dtb_doc["initrd_start"] < dtb_doc["initrd_end"])
        checks["initrd_start_matches_profile"] = (
            dtb_doc["initrd_start"] == int(memory["initrd_span_addr"]))
        checks["initrd_capacity_within_limit"] = (
            0 < capacity <= int(memory["initrd_capacity_limit"]))
        checks["initrd_end_below_dtb_span"] = (
            dtb_doc["initrd_end"] <= int(memory["dtb_span_addr"]))
        if dtb_policy.get("require_bootargs_cpu_limit"):
            bootargs = dtb_doc.get("bootargs") or ""
            checks["bootargs_present"] = bool(bootargs)
    else:
        for key in ("dtb_size_within_span", "initrd_bounds_ordered",
                    "initrd_start_matches_profile",
                    "initrd_capacity_within_limit",
                    "initrd_end_below_dtb_span"):
            checks[key] = False
            failed.append(key)

    checks["kernel_release_observed"] = bool(kernel_release)
    checks["four_gate_policy_complete"] = all(
        key in gate_policy for key in (
            "expected_tables_used", "expected_published",
            "expected_result", "expected_install_rc",
            "require_entry_checks", "require_same_boot"))
    if not checks["four_gate_policy_complete"]:
        failed.append("four_gate_policy_complete")

    now_epoch = int(time.time()) if now_epoch is None else int(now_epoch)
    profile_bytes = (Path(profile.source).read_bytes()
                     if profile.source and Path(profile.source).is_file()
                     else json.dumps(profile.to_dict(), sort_keys=True,
                                     separators=(",", ":")).encode())
    suggested = {
        "device.kernel_release": kernel_release,
        "orchestrator.kgsl.expected_kernel": kernel_release,
        "orchestrator.gates": gate_policy,
    }
    if dtb_doc["status"] == "ok":
        suggested["memory.initrd_expected_end"] = dtb_doc["initrd_end"]
        suggested["memory.initrd_capacity_limit"] = dtb_doc["initrd_capacity"]
    return {
        "schema": 1,
        "kind": "baremetal-ota-profile",
        "generated_epoch": now_epoch,
        "profile_id": profile.device_id,
        "profile_sha256": _sha256(profile_bytes),
        "kernel": {
            "release": kernel_release,
            "previous_release": previous_kernel,
            "changed": kernel_release != previous_kernel,
        },
        "iomem": iomem_doc,
        "dtb": dtb_doc,
        "gates": {
            "ok": not failed,
            "checks": checks,
            "failed": failed,
            "policy": gate_policy,
            "profile_spans": span_addrs,
        },
        "suggested_profile_updates": suggested,
        "read_only": True,
    }


def _build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True,
                        help="path to device.yaml")
    parser.add_argument("--root", default="/",
                        help="read-only root prefix (test fixture or /)")
    parser.add_argument("--dtb", default=None,
                        help="explicit DTB path (default <root>/sys/firmware/fdt)")
    parser.add_argument("--out", default="ota-profile.json",
                        help="output JSON path (default ./ota-profile.json)")
    parser.add_argument("--dry-run", action="store_true",
                        help="print JSON to stdout without writing --out")
    parser.add_argument("--json", action="store_true",
                        help="emit compact JSON to stdout")
    return parser


def main(argv=None):
    parser = _build_parser()
    args = parser.parse_args(argv)
    if load_profile is None:
        parser.error("core.profile is not importable from this checkout")
    try:
        profile = load_profile(args.profile)
        document = calibrate(profile, root=args.root, dtb_path=args.dtb)
    except (CalibrationError, ProfileError, OSError, ValueError,
            struct.error) as exc:
        payload = {"ok": False, "error": type(exc).__name__,
                   "reason": str(exc)}
        print(json.dumps(payload, sort_keys=True))
        return 1
    text = json.dumps(document, sort_keys=True, indent=2) + "\n"
    if not args.dry_run:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        temp = out_path.with_name("." + out_path.name + ".tmp")
        temp.write_text(text, encoding="utf-8", newline="\n")
        os.replace(temp, out_path)
    if args.json or args.dry_run:
        sys.stdout.write(
            json.dumps(document, sort_keys=True) + "\n"
            if args.json else text)
    else:
        print("OTA_PROFILE %s gates_ok=%s out=%s" % (
            profile.device_id, document["gates"]["ok"], args.out))
    return 0 if document["gates"]["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
