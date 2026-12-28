#!/usr/bin/env python3
"""Generate standard M3 persistent-storage metadata (zero device writes).

Produces the three metadata files consumed by the runtime storage verifier:

  manifest.json      - pinned carrier identity, FIEMAP extents and geometry
  bounded-view.json  - read-only guard-bounded view of the same carrier
  m3-verify.json     - prefix/suffix guard SHA-256 expectations

Modes:
  * local simulation (default): deterministic synthetic extents and guard bytes
    for a local working directory; no device or block read is performed.
  * --carrier-file PATH: derive inode and guard hashes from an existing local
    carrier file (only prefix/suffix guards and stat metadata are read).
  * --device: read-only probe of the on-device carrier path, userdata partition
    geometry and FIEMAP.  Never writes to a device or block node.

Always pass --dry-run to print the plan and validation result without writing
the three output files.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
RUNTIME_DIR = REPO_ROOT / "devices" / "vivo-pad6-pro-sm8850" / "runtime"
if str(RUNTIME_DIR) not in sys.path:
    sys.path.insert(0, str(RUNTIME_DIR))

import storage  # noqa: E402

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
DEFAULT_SIM_PHYSICAL_BASE = 1024 * 1024          # 1 MiB, 4 KiB aligned
DEFAULT_SIM_PARTITION_SIZE = 64 * 1024 ** 3      # 64 GiB simulated userdata
DEFAULT_SIM_START_SECTOR = 0
DEFAULT_SIM_INODE = 1


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_json(path: Path, doc: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    temp = path.with_name("." + path.name + ".tmp." + os.urandom(6).hex())
    try:
        with open(str(temp), "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(str(temp), str(path))
    finally:
        try:
            if temp.exists():
                temp.unlink()
        except OSError:
            pass


def _fiemap_text(extents) -> str:
    lines = []
    for index, extent in enumerate(extents):
        lines.append("%d %016x %016x %016x %08x" % (
            index, int(extent["logical"]), int(extent["physical"]),
            int(extent["length"]), int(extent.get("flags", 0))))
    return "\n".join(lines) + "\n"


def _simulated_extents(image_size: int, physical_base: int):
    if physical_base <= 0 or physical_base % storage.SECTOR_BYTES:
        raise ValueError("physical base must be positive and 4 KiB aligned")
    extents = [{
        "logical": 0,
        "physical": physical_base,
        "length": image_size,
        "flags": 0x1000,
    }]
    return extents


def _read_fiemap_file(path: Path):
    text = Path(path).read_text(encoding="utf-8")
    return storage.parse_fiemap(text)


def _physical_to_logical(extents, physical):
    for extent in extents:
        start = int(extent["physical"])
        end = start + int(extent["length"])
        if start <= physical < end:
            return int(extent["logical"]) + (physical - start)
    return None


def _validate_metadata(manifest, expected, bounded_view, prefix_guard,
                       suffix_guard, extents, image_size, guard_bytes,
                       inode, pin_output=None):
    """Run the exact storage.py manifest validator against in-memory data."""
    current_stat = "file_size=%d inode=%d" % (image_size, inode)
    if pin_output is None:
        pin_output = "pinned with 0 blocks moved\n"
    fiemap_output = _fiemap_text(extents)

    def read_at(physical, length):
        logical = _physical_to_logical(extents, physical)
        if logical is None:
            raise AssertionError("read_at outside extents")
        if logical < guard_bytes:
            offset = logical
            if offset + length > guard_bytes:
                raise AssertionError("unexpected guard read across boundary")
            return prefix_guard[offset:offset + length]
        if logical >= image_size - guard_bytes:
            offset = logical - (image_size - guard_bytes)
            if offset + length > guard_bytes:
                raise AssertionError("unexpected guard read across boundary")
            return suffix_guard[offset:offset + length]
        return bytes(length)

    report = storage._m3_manifest_validate(
        manifest, expected, bounded_view, current_stat, pin_output,
        fiemap_output, read_at, image_size=image_size,
        guard_bytes=guard_bytes)
    if report.get("ok") is not True:
        raise ValueError("storage validator rejected generated metadata")
    return {
        "ok": True,
        "extent_count": report["extent_count"],
        "prefix_sha256": report["prefix_sha256"],
        "suffix_sha256": report["suffix_sha256"],
    }


def _device_probe(args):
    """Read-only probe of device geometry, stat, pin state and FIEMAP."""
    start_path = Path(storage.M3_SYS_PARTITION) / "start"
    size_path = Path(storage.M3_SYS_PARTITION) / "size"
    uevent_path = Path(storage.M3_SYS_PARTITION) / "uevent"
    if not (start_path.is_file() and size_path.is_file() and uevent_path.is_file()):
        raise ValueError("device sysfs partition geometry unavailable")
    start_sector = int(start_path.read_text(encoding="ascii").strip())
    sectors = int(size_path.read_text(encoding="ascii").strip())
    uevent = uevent_path.read_text(encoding="utf-8", errors="replace")
    if "PARTNAME=userdata" not in uevent:
        raise ValueError("sysfs partition is not userdata")
    partition_size = sectors * 512
    if partition_size <= 0 or start_sector < 0:
        raise ValueError("invalid userdata partition geometry")
    carrier = Path(args.carrier)
    if not carrier.is_file():
        raise ValueError("carrier file missing: " + str(carrier))
    stat = carrier.stat()
    if stat.st_size != args.image_size:
        raise ValueError("carrier image_size mismatch")
    proc = subprocess.run(
        ["f2fs_io", "fiemap", "0", str(args.image_size // storage.SECTOR_BYTES),
         str(carrier)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    if proc.returncode != 0:
        raise ValueError("f2fs_io fiemap failed with rc=%d" % proc.returncode)
    extents = storage.parse_fiemap(proc.stdout.decode("utf-8", "replace"))
    pin_proc = subprocess.run(
        ["f2fs_io", "pinfile", "get", str(carrier)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    pin_output = pin_proc.stdout.decode("utf-8", "replace")
    if (pin_proc.returncode != 0
            or "pinned with 0 blocks moved" not in pin_output.lower()):
        raise ValueError("carrier is not pinned with 0 blocks moved")
    with carrier.open("rb") as handle:
        prefix = handle.read(args.guard_bytes)
        handle.seek(args.image_size - args.guard_bytes)
        suffix = handle.read(args.guard_bytes)
    if len(prefix) != args.guard_bytes or len(suffix) != args.guard_bytes:
        raise ValueError("short carrier guard read")
    return (partition_size, start_sector, stat.st_ino, extents,
            prefix, suffix, pin_output)


def generate_metadata(output_dir: Path, *, dry_run: bool = False,
                      carrier: str = storage.M3_CARRIER,
                      image_size: int = storage.M3_IMAGE_SIZE,
                      guard_bytes: int = storage.M3_GUARD_BYTES,
                      partition_size: int = DEFAULT_SIM_PARTITION_SIZE,
                      partition_start_sector: int = DEFAULT_SIM_START_SECTOR,
                      inode: int | None = None,
                      physical_base: int = DEFAULT_SIM_PHYSICAL_BASE,
                      carrier_file: str | None = None,
                      fiemap_file: str | None = None,
                      use_device: bool = False,
                      raw_sha256: str | None = None,
                      ext4_sha256: str | None = None,
                      ext4_uuid_hex: str | None = None) -> dict:
    image_size = int(image_size)
    guard_bytes = int(guard_bytes)
    if image_size <= 0 or image_size % storage.SECTOR_BYTES:
        raise ValueError("image size must be positive and 4 KiB aligned")
    if guard_bytes <= 0 or guard_bytes % storage.SECTOR_BYTES:
        raise ValueError("guard bytes must be positive and 4 KiB aligned")
    if guard_bytes * 2 >= image_size:
        raise ValueError("guards must be smaller than the image")
    if raw_sha256 is not None and not HEX64_RE.match(raw_sha256):
        raise ValueError("raw SHA-256 must be 64 lowercase hex digits")
    carrier = str(carrier)
    if not carrier:
        raise ValueError("carrier path must not be empty")

    if use_device:
        if carrier_file is not None or fiemap_file is not None:
            raise ValueError("--device cannot be combined with local file options")
        (partition_size, partition_start_sector, inode, extents, prefix,
         suffix, pin_output) = _device_probe(argparse.Namespace(
             carrier=carrier, image_size=image_size,
             guard_bytes=guard_bytes))
    elif carrier_file is not None:
        pin_output = None
        cpath = Path(carrier_file)
        if not cpath.is_file():
            raise ValueError("carrier file not found: " + str(cpath))
        stat = cpath.stat()
        if stat.st_size != image_size:
            raise ValueError("carrier file size does not equal image size")
        if inode is None:
            inode = int(stat.st_ino)
        if fiemap_file is not None:
            extents = _read_fiemap_file(Path(fiemap_file))
        else:
            extents = _simulated_extents(image_size, int(physical_base))
        with cpath.open("rb") as handle:
            prefix = handle.read(guard_bytes)
            handle.seek(image_size - guard_bytes)
            suffix = handle.read(guard_bytes)
        if len(prefix) != guard_bytes or len(suffix) != guard_bytes:
            raise ValueError("short carrier guard read")
    else:
        pin_output = None
        if fiemap_file is not None:
            extents = _read_fiemap_file(Path(fiemap_file))
        else:
            extents = _simulated_extents(image_size, int(physical_base))
        prefix = storage.build_guard("prefix", guard_bytes)
        suffix = storage.build_guard("suffix", guard_bytes)

    partition_size = int(partition_size)
    partition_start_sector = int(partition_start_sector)
    if inode is None:
        inode = DEFAULT_SIM_INODE
    inode = int(inode)
    storage.validate_extents(extents, image_size, partition_size)

    prefix_sha = _sha256(prefix)
    suffix_sha = _sha256(suffix)
    metadata_source = "device-readonly" if use_device else "local-simulated"
    manifest = {
        "pinned": True,
        "file": carrier,
        "image_size": image_size,
        "partition_size": partition_size,
        "partition_start_sector": partition_start_sector,
        "inode": inode,
        "extents": extents,
        "metadata_source": metadata_source,
    }
    if use_device:
        manifest["device_identity"] = {
            "partition": "userdata",
            "partition_start_sector": partition_start_sector,
            "partition_size": partition_size,
            "inode": inode,
            "pin_state": "pinned_with_0_blocks_moved",
        }
    if raw_sha256 is not None:
        manifest["raw_sha256"] = raw_sha256
    view = {
        "pinned": True,
        "file": carrier,
        "image_size": image_size - 2 * guard_bytes,
        "partition_size": partition_size,
        "partition_start_sector": partition_start_sector,
        "inode": inode,
        "extents": extents,
        "metadata_source": metadata_source,
    }
    bounded_view = {
        "plan_only": True,
        "write_authorized": False,
        "parent_bytes": image_size,
        "prefix_guard_bytes": guard_bytes,
        "suffix_guard_bytes": guard_bytes,
        "view": view,
        "metadata_source": metadata_source,
    }
    test_blob = b"BML-M3-GUARD-TEST\n" + prefix[:4096] + suffix[-4096:]
    expected = {
        "event": "M3_METADATA_READY",
        "test_sha256": _sha256(test_blob),
        "test_bytes": len(test_blob),
        "prefix_sha256": prefix_sha,
        "suffix_sha256": suffix_sha,
        "metadata_source": metadata_source,
    }
    if ext4_sha256 is not None:
        if not HEX64_RE.match(ext4_sha256):
            raise ValueError("ext4 SHA-256 must be 64 lowercase hex digits")
        expected["ext4_sha256"] = ext4_sha256
    if ext4_uuid_hex is not None:
        if not re.fullmatch(r"[0-9a-f]{32}", ext4_uuid_hex):
            raise ValueError("ext4 UUID must be 32 lowercase hex digits")
        expected["ext4_uuid_hex"] = ext4_uuid_hex

    validation = _validate_metadata(
        manifest, expected, bounded_view, prefix, suffix, extents,
        image_size, guard_bytes, inode, pin_output=pin_output)

    files = {
        "manifest.json": manifest,
        "bounded-view.json": bounded_view,
        "m3-verify.json": expected,
    }
    output_dir = Path(output_dir)
    paths = {name: str((output_dir / name).resolve()) for name in files}
    if not dry_run:
        for name in ("manifest.json", "bounded-view.json", "m3-verify.json"):
            _write_json(output_dir / name, files[name])
    return {
        "ok": True,
        "mode": "device-readonly" if use_device else "local-simulated",
        "dry_run": bool(dry_run),
        "output_dir": str(output_dir.resolve()),
        "files": paths,
        "validation": validation,
        "manifest": manifest,
        "bounded_view": bounded_view,
        "expected": expected,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate M3 persistent-storage metadata without device writes.")
    parser.add_argument("--output-dir", "--out-dir", dest="output_dir",
                        default="m3-metadata",
                        help="directory for the three metadata files")
    parser.add_argument("--carrier", default=storage.M3_CARRIER,
                        help="manifest carrier path")
    parser.add_argument("--carrier-file", default=None,
                        help="local carrier file to stat and hash guards from")
    parser.add_argument("--fiemap-file", default=None,
                        help="optional f2fs_io fiemap text to parse extents from")
    parser.add_argument("--image-size", type=int, default=storage.M3_IMAGE_SIZE)
    parser.add_argument("--guard-bytes", type=int, default=storage.M3_GUARD_BYTES)
    parser.add_argument("--partition-size", type=int,
                        default=DEFAULT_SIM_PARTITION_SIZE)
    parser.add_argument("--partition-start-sector", type=int,
                        default=DEFAULT_SIM_START_SECTOR)
    parser.add_argument("--inode", type=int, default=None,
                        help="override inode (default: stat for file/device, "
                             "1 for local simulation)")
    parser.add_argument("--physical-base", type=int,
                        default=DEFAULT_SIM_PHYSICAL_BASE)
    parser.add_argument("--raw-sha256", default=None)
    parser.add_argument("--ext4-sha256", default=None)
    parser.add_argument("--ext4-uuid-hex", default=None)
    parser.add_argument("--simulate", action="store_true",
                        help="explicitly use deterministic local simulation")
    parser.add_argument("--device", action="store_true",
                        help="read-only probe of device geometry and FIEMAP")
    parser.add_argument("--dry-run", action="store_true",
                        help="validate and print the plan without writing files")
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.simulate and args.device:
        print("ERROR: --simulate and --device are mutually exclusive",
              file=sys.stderr)
        return 2
    if args.simulate:
        args.carrier_file = None
        args.fiemap_file = None
    try:
        result = generate_metadata(
            Path(args.output_dir), dry_run=args.dry_run,
            carrier=args.carrier, image_size=args.image_size,
            guard_bytes=args.guard_bytes, partition_size=args.partition_size,
            partition_start_sector=args.partition_start_sector,
            inode=args.inode,
            physical_base=args.physical_base,
            carrier_file=args.carrier_file, fiemap_file=args.fiemap_file,
            use_device=args.device, raw_sha256=args.raw_sha256,
            ext4_sha256=args.ext4_sha256, ext4_uuid_hex=args.ext4_uuid_hex)
    except (OSError, ValueError, storage.StorageError) as exc:
        print("ERROR: " + str(exc), file=sys.stderr)
        return 1
    summary = {
        "ok": True,
        "dry_run": result["dry_run"],
        "mode": result["mode"],
        "output_dir": result["output_dir"],
        "files": result["files"],
        "validation": result["validation"],
    }
    print(json.dumps(summary, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
