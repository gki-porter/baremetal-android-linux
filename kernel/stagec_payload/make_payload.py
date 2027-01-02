# SPDX-License-Identifier: GPL-2.0
"""Assemble the 54 MiB staged payload image from kernel, initrd and DTB inputs.

The image contains four consecutive padded spans (kernel, initrd, DTB, aux)
whose sizes are fixed by the Stage C layout.  The generator validates the
inputs, updates /chosen/linux,initrd-start and linux,initrd-end in a copy of
the live DTB, adds reserved-memory entries for the staged spans and writes:

  <out-dir>/staged-current.dtb
  <out-dir>/payload.bin
  <out-dir>/payload-manifest.json

It is a pure host-side data staging tool: no device I/O is performed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

PAGE = 4096
PAGES = (10272, 2131, 227, 596)
ROLES = ("kernel", "initrd", "dtb", "aux")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_fdt(blob: bytes):
    if len(blob) < 40:
        raise ValueError("DTB shorter than header")
    header = struct.unpack_from(">10I", blob, 0)
    magic, total, off_struct, off_strings, off_rsvmap, version = header[:6]
    boot_cpu, size_strings, size_struct = header[7:10]
    if magic != 0xD00DFEED or total != len(blob) or version < 17:
        raise ValueError("invalid DTB header")
    if off_struct + size_struct > total or off_strings + size_strings > total:
        raise ValueError("DTB block bounds invalid")
    strings = blob[off_strings:off_strings + size_strings]
    nodes = []
    stack = []
    pos = off_struct
    end = off_struct + size_struct
    done = False
    while pos + 4 <= end:
        tag = struct.unpack_from(">I", blob, pos)[0]
        pos += 4
        if tag == 1:  # BEGIN_NODE
            zero = blob.index(0, pos, end)
            name = blob[pos:zero].decode("ascii")
            pos = (zero + 4) & ~3
            path = "/".join([node["name"] for node in stack] + [name]) or "/"
            node = {"name": name, "path": path, "props": [], "children": []}
            if stack:
                stack[-1]["children"].append(node)
            nodes.append(node)
            stack.append(node)
        elif tag == 2:  # END_NODE
            if not stack:
                raise ValueError("unbalanced DTB node end")
            stack.pop()
        elif tag == 3:  # PROP
            if not stack:
                raise ValueError("DTB property outside a node")
            size, nameoff = struct.unpack_from(">II", blob, pos)
            pos += 8
            if nameoff >= len(strings) or pos + size > end:
                raise ValueError("DTB property bounds invalid")
            name = strings[nameoff:strings.index(0, nameoff)].decode("ascii")
            if any(existing == name for existing, _ in stack[-1]["props"]):
                raise ValueError("duplicate DTB property")
            stack[-1]["props"].append((name, blob[pos:pos + size]))
            pos = (pos + size + 3) & ~3
        elif tag == 4:  # NOP
            continue
        elif tag == 9:  # END
            if stack:
                raise ValueError("unclosed DTB node")
            done = True
            break
        else:
            raise ValueError("bad DTB token")
    if not done or not nodes or nodes[0]["path"] != "/":
        raise ValueError("invalid DTB structure")
    reserves = []
    pos = off_rsvmap
    while True:
        if pos + 16 > len(blob):
            raise ValueError("truncated DTB memory reservation block")
        addr, size = struct.unpack_from(">QQ", blob, pos)
        pos += 16
        if not addr and not size:
            break
        if addr + size < addr:
            raise ValueError("DTB reservation overflow")
        reserves.append((addr, size))
    return nodes, reserves, boot_cpu


def serialize_fdt(tree, reserves, boot_cpu):
    strings = bytearray()
    offsets = {}
    body = bytearray()

    def word(value):
        body.extend(struct.pack(">I", value))

    def pad():
        while len(body) % 4:
            body.append(0)

    def emit(node):
        word(1)
        body.extend(node["name"].encode("ascii") + b"\0")
        pad()
        for key, value in node["props"]:
            if key not in offsets:
                offsets[key] = len(strings)
                strings.extend(key.encode("ascii") + b"\0")
            word(3)
            word(len(value))
            word(offsets[key])
            body.extend(value)
            pad()
        for child in node["children"]:
            emit(child)
        word(2)

    emit(tree)
    word(9)
    reserve = b"".join(struct.pack(">QQ", a, n) for a, n in reserves) + bytes(16)
    off_struct = 40 + len(reserve)
    off_strings = off_struct + len(body)
    total = off_strings + len(strings)
    header = struct.pack(">10I", 0xD00DFEED, total, off_struct, off_strings,
                         40, 17, 16, boot_cpu, len(strings), len(body))
    return header + reserve + bytes(body) + bytes(strings)


def parse_layout(text: str):
    parts = [item.strip() for item in text.replace(":", ",").split(",")
             if item.strip()]
    if len(parts) != 4:
        raise ValueError("--layout needs four addresses: kernel,initrd,dtb,aux")
    values = []
    for part in parts:
        try:
            value = int(part, 0)
        except ValueError as exc:
            raise ValueError("bad layout address: " + part) from exc
        if value <= 0:
            raise ValueError("layout address must be positive")
        values.append(value)
    return values


def prepare(out_dir: Path, layout, kernel_path: Path, initrd_path: Path,
            dtb_path: Path, expected=None, entry_page_path: Path | None = None,
            control_page_path: Path | None = None) -> dict:
    layout = list(layout)
    if len(layout) != 4:
        raise ValueError("layout must have exactly four entries")
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    kernel = Path(kernel_path).read_bytes()
    initrd = Path(initrd_path).read_bytes()
    live_dtb = Path(dtb_path).read_bytes()
    if len(kernel) < 64 or kernel[56:60] != b"ARMd":
        raise ValueError("kernel image is not an ARM64 Image")
    header_off, header_size, header_flags = struct.unpack_from("<QQQ", kernel, 8)
    if header_off != 0 or header_flags != 10:
        raise ValueError("unexpected ARM64 Image header fields")
    if not (0 < header_size <= PAGES[0] * PAGE) or len(kernel) > PAGES[0] * PAGE:
        raise ValueError("kernel image does not fit the kernel span")

    aux_prefix = b""
    entry_sha = None
    control_sha = None
    if entry_page_path is not None or control_page_path is not None:
        if entry_page_path is None or control_page_path is None:
            raise ValueError(
                "both --entry-page and --control-page must be provided together")
        entry_bytes = Path(entry_page_path).read_bytes()
        control_bytes = Path(control_page_path).read_bytes()
        if len(entry_bytes) != PAGE:
            raise ValueError("entry page must be exactly 4096 bytes")
        if len(control_bytes) != PAGE:
            raise ValueError("control page must be exactly 4096 bytes")
        aux_prefix = entry_bytes + control_bytes
        entry_sha = sha256_bytes(entry_bytes)
        control_sha = sha256_bytes(control_bytes)

    blobs = {"kernel": kernel, "initrd": initrd, "dtb": None, "aux": aux_prefix}
    if expected:
        for role, want in expected.items():
            data = kernel if role == "kernel" else initrd if role == "initrd" \
                else live_dtb if role == "dtb" else None
            if role in ("kernel", "initrd", "dtb") and data is not None \
                    and sha256_bytes(data) != want:
                raise ValueError("input SHA-256 mismatch for " + role)

    nodes, reserves, boot_cpu = parse_fdt(live_dtb)
    chosen = next((node for node in nodes if node["path"] == "/chosen"), None)
    if chosen is None:
        raise ValueError("DTB has no /chosen node")
    original = {node["path"]: dict(node["props"]) for node in nodes}
    props = dict(chosen["props"])
    initrd_start = layout[1]
    props["linux,initrd-start"] = struct.pack(">Q", initrd_start)
    props["linux,initrd-end"] = struct.pack(">Q", initrd_start + len(initrd))
    chosen["props"] = list(props.items())

    added = []
    for index in range(4):
        size = PAGES[index] * PAGE
        lo = layout[index]
        hi = lo + size
        if hi > (1 << 40):
            raise ValueError("layout address exceeds expected low range")
        if lo % PAGE:
            raise ValueError("layout address is not page aligned")
        for prev_index, prev in enumerate(layout[:index]):
            if not (hi <= prev
                    or prev + PAGES[prev_index] * PAGE <= lo):
                raise ValueError("layout spans overlap")
        if (lo, size) not in reserves:
            reserves.append((lo, size))
            added.append((lo, size))

    dtb = serialize_fdt(nodes[0], reserves, boot_cpu)
    if len(dtb) > PAGES[2] * PAGE:
        raise ValueError("generated DTB does not fit DTB span")
    check_nodes, check_res, check_boot = parse_fdt(dtb)
    now = {node["path"]: dict(node["props"]) for node in check_nodes}
    if now.keys() != original.keys():
        raise ValueError("DTB node set changed unexpectedly")
    for path, old_props in original.items():
        if path != "/chosen" and now[path] != old_props:
            raise ValueError("unrelated DTB node changed: " + path)
    for key, value in original["/chosen"].items():
        if key not in ("linux,initrd-start", "linux,initrd-end") \
                and now["/chosen"].get(key) != value:
            raise ValueError("unrelated /chosen property changed: " + key)
    if now["/chosen"].get("linux,initrd-start") != props["linux,initrd-start"] \
            or now["/chosen"].get("linux,initrd-end") != props["linux,initrd-end"]:
        raise ValueError("patched /chosen initrd bounds mismatch")
    if check_res != reserves or check_boot != boot_cpu:
        raise ValueError("DTB round-trip mismatch")
    blobs["dtb"] = dtb
    (out_dir / "staged-current.dtb").write_bytes(dtb)

    rows = []
    aggregate = hashlib.sha256()
    offset = 0
    payload_path = out_dir / "payload.bin"
    with payload_path.open("xb") as handle:
        for index, role in enumerate(ROLES):
            data = blobs[role]
            capacity = PAGES[index] * PAGE
            if len(data) > capacity:
                raise ValueError(role + " does not fit its span")
            padded = data + bytes(capacity - len(data))
            handle.write(padded)
            aggregate.update(padded)
            rows.append({
                "role": role,
                "offset": offset,
                "capacity": capacity,
                "input_bytes": len(data),
                "zero_bytes": capacity - len(data),
                "padded_sha256": sha256_bytes(padded),
                "pa_at_hold": "0x%x" % layout[index],
            })
            offset += capacity
    report = {
        "scope": "data staging payload only; not a boot-ready handoff DTB",
        "boot_ready": False,
        "native_transition": False,
        "total_bytes": offset,
        "sha256": aggregate.hexdigest(),
        "roles": rows,
        "source_live_fdt_sha256": sha256_bytes(live_dtb),
        "staged_fdt_sha256": sha256_bytes(dtb),
        "added_memreserve": added,
        "changed_properties": [
            "/chosen/linux,initrd-start",
            "/chosen/linux,initrd-end",
        ],
        "inputs": {
            "kernel_sha256": sha256_bytes(kernel),
            "initrd_sha256": sha256_bytes(initrd),
            "dtb_sha256": sha256_bytes(live_dtb),
            "entry_page_sha256": entry_sha,
            "control_page_sha256": control_sha,
        },
        "unresolved": [
            "original bootargs and driver states retained",
            "display CMA reservation and driver DMA interaction not resolved",
            "no MMU/CPU/device handoff or new kernel execution",
            "addresses are only valid for the matching custody allocation",
        ],
    }
    (out_dir / "payload-manifest.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8",
        newline="\n")
    return report


def build_parser():
    parser = argparse.ArgumentParser(
        description="Generate the staged 54 MiB payload.bin and staged DTB.")
    parser.add_argument("--kernel", required=True, help="ARM64 Image payload")
    parser.add_argument("--initrd", required=True, help="initrd image")
    parser.add_argument("--dtb", required=True, help="live FDT/DTB input")
    parser.add_argument("--layout", required=True,
                        help="kernel,initrd,dtb,aux physical addresses")
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--entry-page", default=None,
                        help="4096-byte reviewed/compiled aux page 0 entry page")
    parser.add_argument("--control-page", default=None,
                        help="4096-byte reviewed/compiled aux page 1 control page")
    parser.add_argument("--expected-kernel-sha256", default=None)
    parser.add_argument("--expected-initrd-sha256", default=None)
    parser.add_argument("--expected-dtb-sha256", default=None)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    expected = {}
    for role, value in (
        ("kernel", args.expected_kernel_sha256),
        ("initrd", args.expected_initrd_sha256),
        ("dtb", args.expected_dtb_sha256),
    ):
        if value is not None:
            if len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
                print("ERROR: malformed expected SHA-256 for " + role,
                      file=sys.stderr)
                return 2
            expected[role] = value
    try:
        report = prepare(
            Path(args.out_dir), parse_layout(args.layout),
            Path(args.kernel), Path(args.initrd), Path(args.dtb),
            expected=expected,
            entry_page_path=(Path(args.entry_page) if args.entry_page else None),
            control_page_path=(Path(args.control_page) if args.control_page else None),
        )
    except (OSError, ValueError) as exc:
        print("ERROR: " + str(exc), file=sys.stderr)
        return 1
    print(json.dumps({
        "ok": True, "out_dir": str(Path(args.out_dir).resolve()),
        "total_bytes": report["total_bytes"],
        "payload_sha256": report["sha256"],
        "staged_fdt_sha256": report["staged_fdt_sha256"],
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
