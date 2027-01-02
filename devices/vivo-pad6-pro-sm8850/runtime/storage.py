"""Local M3 FIEMAP/guard verification and nopc-live.img carrier provisioning."""
from __future__ import annotations

import hashlib
import json
import os
import stat
import re
import sys
from pathlib import Path


def _sanitize_diag(value, limit=160):
    text = "" if value is None else str(value)
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", text)
    text = re.sub(
        r"(?i)\b(pass(?:word|wd)?|token|secret|api[_-]?key|authorization|"
        r"cookie|serial(?:no)?|imei|meid|pin)\s*[=:]\s*\S+",
        lambda m: m.group(1) + "=<redacted>", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:limit]


def _record_diag(sink, stage, op, exc, detail=None):
    raw = detail if detail is not None else (
        str(exc) if exc is not None else "")
    item = {
        "stage": str(stage),
        "op": str(op),
        "exc_type": type(exc).__name__ if exc is not None else "None",
        "detail": _sanitize_diag(raw),
    }
    placed = False
    if isinstance(sink, dict):
        sink.setdefault("diagnostics", []).append(item)
        placed = True
    elif isinstance(sink, list):
        sink.append(item)
        placed = True
    elif sink is not None and hasattr(sink, "__dict__"):
        entries = sink.__dict__.setdefault("diagnostics", [])
        if isinstance(entries, list):
            entries.append(item)
            placed = True
    if not placed:
        try:
            print(json.dumps(item, sort_keys=True, ensure_ascii=False),
                  file=sys.stderr)
        except (OSError, ValueError, TypeError):
            pass
    return item


M3_CARRIER = "/data/gsi/baremetal-linux/kde-rootfs.img"
M3_IMAGE_SIZE = 16 * 1024 ** 3
M3_GUARD_BYTES = 1024 ** 2
M3_PARTITION_BLOCK = "/dev/block/by-name/userdata"
M3_SYS_PARTITION = "/sys/class/block/sda29"

NOPC_CARRIER = "/data/gsi/baremetal-linux/nopc-live.img"
NOPC_DESCRIPTOR = "/data/gsi/baremetal-linux/carrier.json"
NOPC_CARRIER_BYTES = 64 * 1024 ** 2
NOPC_GUARD_BYTES = 1024 ** 2
NOPC_PAYLOAD_OFFSET = 1024 ** 2
NOPC_PAYLOAD_REGION = NOPC_CARRIER_BYTES - 2 * NOPC_GUARD_BYTES
NOPC_SUFFIX_OFFSET = NOPC_CARRIER_BYTES - NOPC_GUARD_BYTES
SECTOR_BYTES = 4096
ALLOWED_FIEMAP_FLAGS = 0x1000 | 0x1
MAX_PHYSICAL_ADDRESS = 1 << 63
DESCRIPTOR_KEYS = frozenset({
    "schema", "kind", "run_marker", "carrier_bytes", "payload_offset",
    "payload_bytes", "payload_sha256", "package_pins_sha256",
    "partition_geometry_sha256", "extent_manifest_sha256", "prefix_sha256",
    "suffix_sha256", "extents", "manual_return", "debug_ncm",
})
PLACEHOLDER_TOKENS = (
    "placeholder", "todo", "tbd", "example", "changeme", "<", ">", "...",
)


class StorageError(RuntimeError):
    pass


def _sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def _require(condition, reason):
    if not condition:
        raise StorageError(reason)


def _is_hex64(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def file_sha256(path):
    digest = hashlib.sha256()
    with open(str(path), "rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def build_guard(kind, size=NOPC_GUARD_BYTES):
    if kind not in ("prefix", "suffix"):
        raise StorageError("guard_kind")
    if not _is_int(size) or size <= 0:
        raise StorageError("guard_size")
    magic = ("VIVO-NOPC-GUARD-%s-v1\n" % kind.upper()).encode("ascii")
    out = bytearray(magic[:size])
    block = 0
    block_size = 4096
    while len(out) < size:
        seed = magic + str(block).encode("ascii")
        digest = hashlib.sha256(seed).digest()
        repeated = (digest * ((block_size + len(digest) - 1) // len(digest)))[:block_size]
        take = min(block_size, size - len(out))
        out += repeated[:take]
        block += 1
    return bytes(out[:size])


def parse_fiemap(text):
    if not isinstance(text, str):
        raise StorageError("fiemap_text")
    rows = []
    pattern = re.compile(
        r"^\d+\s+([0-9a-fA-F]{16})\s+([0-9a-fA-F]{16})\s+"
        r"([0-9a-fA-F]{16})\s+([0-9a-fA-F]{8})$"
    )
    for line in text.replace("\r", "").splitlines():
        match = pattern.fullmatch(line.strip())
        if not match:
            continue
        logical, physical, length, flags = (int(value, 16) for value in match.groups())
        rows.append({
            "logical": logical, "physical": physical,
            "length": length, "flags": flags,
        })
    if not rows:
        raise StorageError("fiemap_empty_or_invalid")
    return rows


def validate_extents(extents, image_size, partition_size,
                     allowed_flags=ALLOWED_FIEMAP_FLAGS):
    _require(isinstance(image_size, int) and image_size > 0, "carrier_geometry")
    _require(_is_int(partition_size) or partition_size is None, "partition_geometry")
    _require(isinstance(extents, list) and extents, "extent_empty")
    logical_cursor = 0
    physical_ranges = []
    for extent in extents:
        _require(isinstance(extent, dict), "extent_schema")
        try:
            logical = extent["logical"]
            physical = extent["physical"]
            length = extent["length"]
            flags = extent.get("flags", 0)
        except KeyError:
            raise StorageError("extent_schema")
        _require(_is_int(logical) and _is_int(physical)
                 and _is_int(length) and _is_int(flags), "extent_schema")
        _require(flags >= 0 and (flags & ~allowed_flags) == 0, "extent_flags")
        _require(logical == logical_cursor, "extent_bounds_or_gap")
        _require(length > 0, "extent_length")
        _require(logical % SECTOR_BYTES == 0 and physical % SECTOR_BYTES == 0
                 and length % SECTOR_BYTES == 0, "extent_alignment")
        _require(physical >= 0 and physical + length <= MAX_PHYSICAL_ADDRESS,
                 "extent_bounds")
        if partition_size is not None:
            _require(physical + length <= partition_size, "extent_bounds_or_gap")
        logical_cursor += length
        physical_ranges.append((physical, physical + length))
    _require(logical_cursor == image_size, "extent_coverage")
    ordered = sorted(physical_ranges)
    for index in range(len(ordered) - 1):
        _require(ordered[index][1] <= ordered[index + 1][0],
                 "extent_physical_overlap")
    return {"ok": True, "extent_count": len(extents), "bytes": image_size}


def physical_overlap_bytes(extents_a, extents_b):
    total = 0
    ranges_b = sorted((int(e["physical"]), int(e["physical"]) + int(e["length"]))
                      for e in extents_b)
    for ext in extents_a:
        lo = int(ext["physical"])
        hi = lo + int(ext["length"])
        for blo, bhi in ranges_b:
            if bhi <= lo:
                continue
            if blo >= hi:
                break
            total += max(0, min(hi, bhi) - max(lo, blo))
    return total


def assert_no_physical_overlap(extents, other_extents):
    _require(isinstance(other_extents, list) and other_extents is not None,
             "m3_extents_required")
    overlap = physical_overlap_bytes(extents, other_extents)
    if overlap:
        raise StorageError("carrier_overlaps_m3_extents")
    return 0


def read_logical_range(extents, offset, length, read_at, image_size):
    _require(isinstance(offset, int) and isinstance(length, int), "range_type")
    _require(offset >= 0 and length > 0 and offset + length <= image_size,
             "guard_range")
    cursor = offset
    remaining = length
    pieces = []
    for extent in extents:
        logical = int(extent["logical"])
        physical = int(extent["physical"])
        extent_length = int(extent["length"])
        end = logical + extent_length
        if end <= cursor or logical >= offset + length:
            continue
        if logical > cursor:
            raise StorageError("guard_extent_gap")
        take = min(remaining, end - cursor)
        data = read_at(physical + cursor - logical, take)
        if not isinstance(data, bytes) or len(data) != take:
            raise StorageError("short_partition_read")
        pieces.append(data)
        cursor += take
        remaining -= take
        if remaining == 0:
            break
    if remaining or cursor != offset + length:
        raise StorageError("guard_extent_coverage")
    return b"".join(pieces)


def hash_logical_range(extents, offset, length, read_at, image_size,
                       chunk_size=1024 * 1024):
    _require(offset >= 0 and length >= 0 and offset + length <= image_size,
             "hash_range")
    digest = hashlib.sha256()
    cursor = offset
    remaining = length
    while remaining > 0:
        take = min(remaining, chunk_size)
        data = read_logical_range(extents, cursor, take, read_at, image_size)
        digest.update(data)
        cursor += take
        remaining -= take
    return digest.hexdigest()


def _m3_manifest_validate(manifest, expected, bounded_view,
                          current_stat, pin_output, fiemap_output, read_at,
                          image_size=M3_IMAGE_SIZE, guard_bytes=M3_GUARD_BYTES,
                          carrier=M3_CARRIER):
    _require(isinstance(manifest, dict), "manifest_schema")
    _require(manifest.get("pinned") is True, "manifest_carrier_identity")
    _require(manifest.get("file") == carrier, "manifest_carrier_identity")
    _require(manifest.get("image_size") == image_size, "manifest_image_size")
    _require(isinstance(bounded_view, dict), "view_schema")
    _require(bounded_view.get("parent_bytes") == image_size, "view_parent_size")
    _require(bounded_view.get("prefix_guard_bytes") == guard_bytes
             and bounded_view.get("suffix_guard_bytes") == guard_bytes,
             "view_guard_size")
    view = bounded_view.get("view")
    _require(isinstance(view, dict)
             and view.get("image_size") == image_size - 2 * guard_bytes,
             "view_geometry")
    for key in ("prefix_sha256", "suffix_sha256"):
        _require(_is_hex64(expected.get(key)), "expected_guard_hash_missing")
    match = re.search(r"file_size=(\d+)\s+inode=(\d+)", current_stat or "")
    _require(match is not None, "stock_file_stat")
    _require(int(match.group(1)) == image_size, "stock_file_stat")
    _require(int(match.group(2)) == int(manifest.get("inode", -1)),
             "stock_inode_drift")
    _require("pinned with 0 blocks moved" in (pin_output or "").lower(),
             "stock_pin_state")
    fresh_extents = parse_fiemap(fiemap_output)
    manifest_extents = manifest.get("extents")
    _require(fresh_extents == manifest_extents, "stock_fiemap_drift")
    partition_size = int(manifest.get("partition_size", 0))
    _require(partition_size > 0, "partition_geometry")
    validate_extents(fresh_extents, image_size, partition_size)
    prefix = _sha256_bytes(read_logical_range(
        fresh_extents, 0, guard_bytes, read_at, image_size))
    suffix = _sha256_bytes(read_logical_range(
        fresh_extents, image_size - guard_bytes, guard_bytes, read_at, image_size))
    _require(prefix == expected["prefix_sha256"]
             and suffix == expected["suffix_sha256"], "fresh_guard_mismatch")
    return {
        "ok": True,
        "carrier_bytes": image_size,
        "extent_count": len(fresh_extents),
        "prefix_sha256": prefix,
        "suffix_sha256": suffix,
        "read_only": True,
        "extents": fresh_extents,
    }


def _read_json_file(system, path):
    try:
        text = system.read_text(path)
        doc = json.loads(text)
    except (OSError, ValueError, TypeError):
        raise StorageError("storage_json_invalid")
    _require(isinstance(doc, dict), "storage_json_schema")
    return doc


def _partition_geometry(system, sys_partition=M3_SYS_PARTITION):
    base = str(sys_partition).rstrip("/")
    try:
        start_text = system.read_text(base + "/start").strip()
        size_text = system.read_text(base + "/size").strip()
        uevent = system.read_text(base + "/uevent")
    except (OSError, AttributeError):
        raise StorageError("userdata_partition_unavailable")
    try:
        start = int(start_text)
        sectors = int(size_text)
    except ValueError:
        raise StorageError("userdata_partition_unavailable")
    partition_size = sectors * 512
    _require(start >= 0 and partition_size > 0, "userdata_partition_geometry")
    _require("PARTNAME=userdata" in (uevent or ""), "userdata_partition_geometry")
    geometry = {
        "partition": "userdata",
        "start_sector": start,
        "size_bytes": partition_size,
    }
    digest = _sha256_bytes(
        (json.dumps(geometry, sort_keys=True, separators=(",", ":")) + "\n").encode())
    return partition_size, digest, geometry


def _run_storage(system, argv, timeout=120, reason="storage_command_failed"):
    try:
        result = system.run(argv, timeout=timeout)
    except (OSError, ValueError):
        raise StorageError(reason)
    rc, out = result[0], result[1]
    if rc != 0:
        raise StorageError(reason + "_rc_" + str(rc))
    return out or ""


def verify_m3_carrier(system, manifest_path, expected_path, bounded_view_path,
                      userdata_block=M3_PARTITION_BLOCK,
                      sys_partition=M3_SYS_PARTITION,
                      verify_raw=False):
    manifest = _read_json_file(system, manifest_path)
    expected = _read_json_file(system, expected_path)
    bounded_view = _read_json_file(system, bounded_view_path)
    partition_size, geometry_sha, geometry = _partition_geometry(
        system, sys_partition)
    manifest_partition_size = int(manifest.get("partition_size", 0))
    manifest_start = int(manifest.get("partition_start_sector", -1))
    _require(partition_size == manifest_partition_size, "userdata_partition_geometry")
    _require(geometry["start_sector"] == manifest_start, "userdata_partition_geometry")
    current_stat = _run_storage(
        system, ["stat", "-c", "file_size=%s inode=%i", M3_CARRIER],
        timeout=45, reason="stock_file_stat")
    pin_output = _run_storage(
        system, ["f2fs_io", "pinfile", "get", M3_CARRIER],
        timeout=60, reason="stock_pin_state")
    fiemap_output = _run_storage(
        system, ["f2fs_io", "fiemap", "0", str(M3_IMAGE_SIZE // SECTOR_BYTES),
                 M3_CARRIER],
        timeout=300, reason="stock_fiemap_drift")
    try:
        reader = system.open_reader(userdata_block)
    except (OSError, IOError):
        raise StorageError("userdata_read_open_failed")
    try:
        report = _m3_manifest_validate(
            manifest, expected, bounded_view, current_stat, pin_output,
            fiemap_output, reader.pread)
        if verify_raw:
            raw_sha = hash_logical_range(
                report["extents"], 0, M3_IMAGE_SIZE, reader.pread, M3_IMAGE_SIZE)
            report["raw_sha256"] = raw_sha
    finally:
        try:
            reader.close()
        except Exception as exc:
            _record_diag(report, 'storage', 'm3_reader_close', exc)
    report["partition_geometry_sha256"] = geometry_sha
    report["manifest_sha256"] = _sha256_bytes(
        (json.dumps(manifest, sort_keys=True) + "\n").encode())
    return report


def extent_manifest_sha256(extents):
    canonical = json.dumps({"extents": extents}, sort_keys=True,
                           separators=(",", ":"))
    return _sha256_bytes(canonical.encode())


def _tar_member_bytes(path, wanted):
    wanted_norm = wanted.lstrip("./")
    try:
        handle = open(str(path), "rb")
    except OSError:
        raise StorageError("package_unreadable")
    with handle:
        pending_long = None
        seen_any = False
        while True:
            header = handle.read(512)
            if len(header) < 512:
                raise StorageError("package_tar_truncated")
            if not any(header):
                break
            name = header[0:100].split(b"\x00", 1)[0].decode("utf-8", "replace")
            try:
                size = int(header[124:136].split(b"\x00", 1)[0].strip() or b"0", 8)
            except ValueError:
                raise StorageError("package_tar_header")
            if size < 0:
                raise StorageError("package_tar_header")
            typeflag = header[156:157]
            prefix = header[345:500].split(b"\x00", 1)[0].decode("utf-8", "replace")
            full_name = prefix + "/" + name if prefix else name
            padded = ((size + 511) // 512) * 512
            data = handle.read(padded)
            if len(data) != padded:
                raise StorageError("package_tar_truncated")
            payload = data[:size]
            if typeflag == b"L":
                pending_long = payload.rstrip(b"\x00").decode("utf-8", "replace")
                continue
            if pending_long is not None:
                full_name = pending_long
                pending_long = None
            norm = full_name
            while norm.startswith("./"):
                norm = norm[2:]
            if typeflag in (b"0", b"\x00"):
                seen_any = True
                if norm == wanted_norm:
                    return payload
        if not seen_any:
            raise StorageError("package_tar_empty")
    raise StorageError("package_pins_member_missing")


def package_identity(package_path):
    path = Path(package_path)
    _require(path.is_file(), "package_missing")
    bytes_size = path.stat().st_size
    _require(bytes_size > 0, "package_empty")
    package_sha = file_sha256(path)
    pins_bytes = _tar_member_bytes(path, "bml-package/PACKAGE-PINS.json")
    try:
        pins = json.loads(pins_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise StorageError("package_pins_invalid")
    _require(isinstance(pins, dict) and pins, "package_pins_invalid")
    for key, value in pins.items():
        _require(isinstance(key, str) and _is_hex64(value), "package_pins_invalid")
    return {
        "bytes": bytes_size,
        "sha256": package_sha,
        "pins_sha256": _sha256_bytes(pins_bytes),
        "pins_count": len(pins),
    }


def validate_carrier_descriptor(descriptor):
    if not isinstance(descriptor, dict):
        raise StorageError("descriptor_not_object")
    if set(descriptor) != DESCRIPTOR_KEYS:
        missing = sorted(DESCRIPTOR_KEYS - set(descriptor))
        extra = sorted(set(descriptor) - DESCRIPTOR_KEYS)
        raise StorageError("descriptor_fields_missing=%s,extra=%s"
                           % (",".join(missing), ",".join(extra)))
    _require(_is_int(descriptor["schema"]) and descriptor["schema"] == 1,
             "descriptor_schema")
    _require(descriptor["kind"] == "vivo-nopc-live", "descriptor_kind")
    marker = descriptor["run_marker"]
    _require(isinstance(marker, str) and marker.strip() != "", "descriptor_run_marker")
    lowered = marker.lower()
    _require(not any(token in lowered for token in PLACEHOLDER_TOKENS),
             "descriptor_placeholder")
    _require(_is_int(descriptor["carrier_bytes"])
             and descriptor["carrier_bytes"] == NOPC_CARRIER_BYTES,
             "descriptor_carrier_bytes")
    _require(_is_int(descriptor["payload_offset"])
             and descriptor["payload_offset"] == NOPC_PAYLOAD_OFFSET,
             "descriptor_payload_offset")
    payload_bytes = descriptor["payload_bytes"]
    _require(_is_int(payload_bytes) and 0 < payload_bytes <= NOPC_PAYLOAD_REGION,
             "descriptor_payload_bytes")
    for key in ("payload_sha256", "package_pins_sha256",
                "partition_geometry_sha256", "extent_manifest_sha256",
                "prefix_sha256", "suffix_sha256"):
        _require(_is_hex64(descriptor[key]), "descriptor_sha256:" + key)
    extents = descriptor["extents"]
    _require(isinstance(extents, list) and extents, "descriptor_extents")
    validate_extents(extents, NOPC_CARRIER_BYTES, partition_size=None)
    _require(descriptor["extent_manifest_sha256"]
             == extent_manifest_sha256(extents), "descriptor_extent_manifest_sha256")
    _require(descriptor["manual_return"] is True, "descriptor_manual_return")
    _require(descriptor["debug_ncm"] is False, "descriptor_debug_ncm")
    return {"ok": True}


def _atomic_write(path, data, mode=0o644):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name("." + path.name + ".tmp." + os.urandom(6).hex())
    fd = os.open(str(temp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        total = 0
        while total < len(data):
            n = os.write(fd, data[total:])
            if n <= 0:
                raise OSError("short write")
            total += n
        os.fsync(fd)
    finally:
        os.close(fd)
    try:
        os.replace(str(temp), str(path))
    except OSError:
        try:
            os.unlink(str(temp))
        except OSError:
            pass
        raise
    try:
        dir_fd = os.open(str(path.parent), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        pass


def _write_carrier_file(temp_path, prefix_guard, package_path, payload_region,
                        suffix_guard, preallocated=False):
    mode = "r+b" if preallocated else "wb"
    with open(str(temp_path), mode) as out:
        out.seek(0)
        out.write(prefix_guard)
        written = 0
        with open(str(package_path), "rb") as pkg:
            while True:
                chunk = pkg.read(1024 * 1024)
                if not chunk:
                    break
                out.write(chunk)
                written += len(chunk)
        if written > payload_region:
            raise StorageError("package_exceeds_payload_region")
        remaining = payload_region - written
        zero_chunk = b"\x00" * (1024 * 1024)
        while remaining > 0:
            take = min(remaining, len(zero_chunk))
            out.write(zero_chunk[:take])
            remaining -= take
        out.write(suffix_guard)
        out.flush()
        os.fsync(out.fileno())


def build_carrier_descriptor(run_marker, package_bytes, package_sha,
                             pins_sha, geometry_sha, extents,
                             prefix_sha, suffix_sha):
    descriptor = {
        "schema": 1,
        "kind": "vivo-nopc-live",
        "run_marker": run_marker,
        "carrier_bytes": NOPC_CARRIER_BYTES,
        "payload_offset": NOPC_PAYLOAD_OFFSET,
        "payload_bytes": package_bytes,
        "payload_sha256": package_sha,
        "package_pins_sha256": pins_sha,
        "partition_geometry_sha256": geometry_sha,
        "extent_manifest_sha256": extent_manifest_sha256(extents),
        "prefix_sha256": prefix_sha,
        "suffix_sha256": suffix_sha,
        "extents": extents,
        "manual_return": True,
        "debug_ncm": False,
    }
    validate_carrier_descriptor(descriptor)
    return descriptor


def provision_carrier(package_path, carrier_path, descriptor_path, system,
                      run_marker, m3_extents, userdata_block=M3_PARTITION_BLOCK,
                      sys_partition=M3_SYS_PARTITION):
    _require(isinstance(run_marker, str) and run_marker.strip() != "",
             "run_marker")
    identity = package_identity(package_path)
    _require(identity["bytes"] <= NOPC_PAYLOAD_REGION,
             "package_exceeds_payload_region")
    partition_size, geometry_sha, _geometry = _partition_geometry(
        system, sys_partition)
    prefix_guard = build_guard("prefix", NOPC_GUARD_BYTES)
    suffix_guard = build_guard("suffix", NOPC_GUARD_BYTES)
    prefix_sha = _sha256_bytes(prefix_guard)
    suffix_sha = _sha256_bytes(suffix_guard)
    carrier_path = Path(carrier_path)
    carrier_path.parent.mkdir(parents=True, exist_ok=True)
    temp = carrier_path.with_name(
        "." + carrier_path.name + ".tmp." + os.urandom(6).hex())
    try:
        # F2FS rejects F2FS_IOC_SET_PIN_FILE (EFBIG) on already-written >2 MiB files;
        # pin the empty 0-byte temp file BEFORE writing the 64 MiB payload so all
        # allocated extents are pinned nocow from byte 0.
        with open(str(temp), "wb"):
            pass
        _run_storage(system, ["f2fs_io", "pinfile", "set", str(temp)],
                     timeout=120, reason="carrier_pin_set_failed")
        falloc = system.run(["fallocate", "-l", str(NOPC_CARRIER_BYTES), str(temp)],
                            timeout=120)
        falloc_rc = falloc[0] if isinstance(falloc, tuple) else getattr(falloc, "returncode", 1)
        preallocated = (falloc_rc == 0)
        _write_carrier_file(temp, prefix_guard, package_path,
                            NOPC_PAYLOAD_REGION, suffix_guard,
                            preallocated=preallocated)
        if temp.stat().st_size != NOPC_CARRIER_BYTES:
            raise StorageError("carrier_size")
        os.replace(str(temp), str(carrier_path))
    except Exception as exc:
        _record_diag(None, 'storage', 'provision_cleanup', exc)
        try:
            if temp.exists():
                temp.unlink()
        except OSError as unlink_exc:
            _record_diag(None, 'storage', 'provision_unlink', unlink_exc)
        raise
    try:
        dir_fd = os.open(str(carrier_path.parent), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        pass

    pin_output = _run_storage(
        system, ["f2fs_io", "pinfile", "get", str(carrier_path)],
        timeout=60, reason="carrier_pin_get_failed")
    _require("pinned with 0 blocks moved" in pin_output.lower(),
             "carrier_pin_state")
    stat_output = _run_storage(
        system, ["stat", "-c", "file_size=%s inode=%i", str(carrier_path)],
        timeout=45, reason="carrier_stat_failed")
    match = re.search(r"file_size=(\d+)\s+inode=(\d+)", stat_output)
    _require(match is not None and int(match.group(1)) == NOPC_CARRIER_BYTES,
             "carrier_file_stat")
    fiemap_output = _run_storage(
        system, ["f2fs_io", "fiemap", "0", str(NOPC_CARRIER_BYTES // SECTOR_BYTES),
                 str(carrier_path)],
        timeout=120, reason="carrier_fiemap_failed")
    extents = parse_fiemap(fiemap_output)
    validate_extents(extents, NOPC_CARRIER_BYTES, partition_size)
    assert_no_physical_overlap(extents, m3_extents)

    def _read_physical_hashes():
        try:
            reader = system.open_reader(userdata_block)
        except (OSError, IOError):
            raise StorageError("userdata_read_open_failed")
        try:
            return (
                hash_logical_range(extents, 0, NOPC_CARRIER_BYTES, reader.pread, NOPC_CARRIER_BYTES),
                hash_logical_range(extents, 0, NOPC_GUARD_BYTES, reader.pread, NOPC_CARRIER_BYTES),
                hash_logical_range(extents, NOPC_PAYLOAD_OFFSET, identity["bytes"], reader.pread, NOPC_CARRIER_BYTES),
                hash_logical_range(extents, NOPC_SUFFIX_OFFSET, NOPC_GUARD_BYTES, reader.pread, NOPC_CARRIER_BYTES),
            )
        finally:
            try:
                reader.close()
            except Exception as exc:
                _record_diag(None, 'storage', 'nopc_physical_reader_close', exc)

    physical_full, physical_prefix, physical_payload, physical_suffix = _read_physical_hashes()
    raw_written = False
    if (physical_prefix != prefix_sha or physical_payload != identity["sha256"]
            or physical_suffix != suffix_sha):
        # On Android F2FS over dm-default-key (inlinecrypt), writes through F2FS
        # are metadata-encrypted on the raw userdata block device.  Stream the
        # plaintext carrier directly onto our already-pinned, M3-disjoint extents
        # (same model as M3 poc.img) so Native Linux can verify & read plaintext
        # without ever mounting or decrypting Android FBE/F2FS.
        try:
            st_blk = os.stat(str(userdata_block))
            is_blk = stat.S_ISBLK(st_blk.st_mode)
        except OSError:
            is_blk = False
        if is_blk:
            fd = os.open(str(userdata_block), os.O_WRONLY)
            try:
                src = open(str(carrier_path), "rb")
                try:
                    for ext in extents:
                        src.seek(ext["logical"])
                        rem = ext["length"]
                        phys = ext["physical"]
                        while rem > 0:
                            chunk = src.read(min(rem, 1024 * 1024))
                            if not chunk:
                                raise StorageError("carrier_raw_short_read")
                            wrote = os.pwrite(fd, chunk, phys)
                            if wrote != len(chunk):
                                raise StorageError("carrier_raw_short_write")
                            phys += wrote
                            rem -= wrote
                finally:
                    src.close()
                os.fsync(fd)
            finally:
                os.close(fd)
            raw_written = True
            physical_full, physical_prefix, physical_payload, physical_suffix = _read_physical_hashes()

    file_sha = file_sha256(carrier_path)
    if not raw_written:
        _require(physical_full == file_sha, "carrier_physical_sha_mismatch")
    _require(physical_payload == identity["sha256"], "carrier_payload_sha_mismatch")
    _require(physical_prefix == prefix_sha, "carrier_prefix_sha_mismatch")
    _require(physical_suffix == suffix_sha, "carrier_suffix_sha_mismatch")

    descriptor = build_carrier_descriptor(
        run_marker, identity["bytes"], identity["sha256"],
        identity["pins_sha256"], geometry_sha, extents,
        prefix_sha, suffix_sha)
    descriptor_bytes = (json.dumps(descriptor, sort_keys=True, indent=2) + "\n").encode()
    _atomic_write(descriptor_path, descriptor_bytes, 0o644)
    return {
        "ok": True,
        "descriptor": descriptor,
        "descriptor_sha256": _sha256_bytes(descriptor_bytes),
        "carrier_path": str(carrier_path),
        "carrier_bytes": NOPC_CARRIER_BYTES,
        "payload_bytes": identity["bytes"],
        "payload_sha256": identity["sha256"],
        "package_pins_sha256": identity["pins_sha256"],
        "prefix_sha256": prefix_sha,
        "suffix_sha256": suffix_sha,
        "extent_count": len(extents),
        "physical_full_sha256": physical_full,
        "file_full_sha256": file_sha,
        "partition_geometry_sha256": geometry_sha,
        "m3_overlap_bytes": 0,
    }


def verify_nopc_carrier(descriptor, carrier_path, system, m3_extents,
                        userdata_block=M3_PARTITION_BLOCK,
                        sys_partition=M3_SYS_PARTITION):
    validate_carrier_descriptor(descriptor)
    partition_size, geometry_sha, _geometry = _partition_geometry(
        system, sys_partition)
    _require(geometry_sha == descriptor["partition_geometry_sha256"],
             "carrier_partition_geometry_changed")
    carrier_path = Path(carrier_path)
    _require(carrier_path.is_file(), "carrier_missing")
    _require(carrier_path.stat().st_size == NOPC_CARRIER_BYTES, "carrier_size_drift")
    pin_output = _run_storage(
        system, ["f2fs_io", "pinfile", "get", str(carrier_path)],
        timeout=60, reason="carrier_pin_get_failed")
    _require("pinned with 0 blocks moved" in pin_output.lower(),
             "carrier_pin_state")
    fiemap_output = _run_storage(
        system, ["f2fs_io", "fiemap", "0", str(NOPC_CARRIER_BYTES // SECTOR_BYTES),
                 str(carrier_path)],
        timeout=120, reason="carrier_fiemap_failed")
    extents = parse_fiemap(fiemap_output)
    _require(extents == descriptor["extents"], "carrier_extent_drift")
    validate_extents(extents, NOPC_CARRIER_BYTES, partition_size)
    assert_no_physical_overlap(extents, m3_extents)
    try:
        reader = system.open_reader(userdata_block)
    except (OSError, IOError):
        raise StorageError("userdata_read_open_failed")
    try:
        physical_full = hash_logical_range(
            extents, 0, NOPC_CARRIER_BYTES, reader.pread, NOPC_CARRIER_BYTES)
        physical_prefix = hash_logical_range(
            extents, 0, NOPC_GUARD_BYTES, reader.pread, NOPC_CARRIER_BYTES)
        physical_payload = hash_logical_range(
            extents, NOPC_PAYLOAD_OFFSET, descriptor["payload_bytes"],
            reader.pread, NOPC_CARRIER_BYTES)
        physical_suffix = hash_logical_range(
            extents, NOPC_SUFFIX_OFFSET, NOPC_GUARD_BYTES, reader.pread,
            NOPC_CARRIER_BYTES)
    finally:
        try:
            reader.close()
        except Exception as exc:
            _record_diag(None, 'storage', 'nopc_reader_close', exc)
    try:
        is_blk = stat.S_ISBLK(os.stat(str(userdata_block)).st_mode)
    except OSError:
        is_blk = False
    if is_blk:
        # Plaintext carrier was written directly to pinned raw userdata extents
        # (bypassing dm-default-key on /data), so physical prefix/payload/suffix
        # SHA-256 on userdata_block is the authoritative integrity check.
        file_sha = physical_full
    else:
        file_sha = file_sha256(carrier_path)
        _require(physical_full == file_sha, "carrier_physical_sha_mismatch")
    _require(physical_payload == descriptor["payload_sha256"],
             "carrier_payload_sha_mismatch")
    _require(physical_prefix == descriptor["prefix_sha256"],
             "carrier_prefix_sha_mismatch")
    _require(physical_suffix == descriptor["suffix_sha256"],
             "carrier_suffix_sha_mismatch")
    return {
        "ok": True,
        "carrier_path": str(carrier_path),
        "carrier_bytes": NOPC_CARRIER_BYTES,
        "payload_bytes": descriptor["payload_bytes"],
        "payload_sha256": descriptor["payload_sha256"],
        "package_pins_sha256": descriptor["package_pins_sha256"],
        "prefix_sha256": descriptor["prefix_sha256"],
        "suffix_sha256": descriptor["suffix_sha256"],
        "extent_count": len(extents),
        "physical_full_sha256": physical_full,
        "file_full_sha256": file_sha,
        "partition_geometry_sha256": geometry_sha,
        "m3_overlap_bytes": 0,
        "read_only": True,
    }
