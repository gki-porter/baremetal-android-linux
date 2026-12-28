"""FIEMAP/guard verification and carrier-image provisioning helpers.

All geometry and path values come from the active ``DeviceProfile``.  Guard
bytes are deterministic SHA-256 expansions so prefix/suffix corruption is
detectable without embedding any binary fixture in the repository.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path


class StorageError(RuntimeError):
    pass


PLACEHOLDER_TOKENS = (
    "placeholder", "todo", "tbd", "example", "changeme", "<", ">", "...",
)
DESCRIPTOR_KEYS = frozenset({
    "schema", "kind", "run_marker", "carrier_bytes", "payload_offset",
    "payload_bytes", "payload_sha256", "package_pins_sha256",
    "partition_geometry_sha256", "extent_manifest_sha256", "prefix_sha256",
    "suffix_sha256", "extents", "manual_return", "debug_ncm",
})


def storage_config(profile):
    section = profile.require("orchestrator.storage")
    merged = dict(section)
    merged.setdefault("allowed_fiemap_flags", 0x1000 | 0x1)
    merged.setdefault("max_physical_address", 1 << 63)
    merged["payload_region"] = (
        int(merged["carrier_bytes"]) - 2 * int(merged["guard_bytes"]))
    merged["suffix_offset"] = (
        int(merged["carrier_bytes"]) - int(merged["guard_bytes"]))
    return merged


def _require(condition, reason):
    if not condition:
        raise StorageError(reason)


def _sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def _is_hex64(value):
    return (isinstance(value, str)
            and re.fullmatch(r"[0-9a-f]{64}", value) is not None)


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


def build_guard(kind, size, prefix="BML-NOPC-GUARD-"):
    if kind not in ("prefix", "suffix"):
        raise StorageError("guard_kind")
    if not _is_int(size) or size <= 0:
        raise StorageError("guard_size")
    magic = (prefix + kind.upper() + "-v1\n").encode("ascii")
    out = bytearray(magic[:size])
    block = 0
    block_size = 4096
    while len(out) < size:
        seed = magic + str(block).encode("ascii")
        digest = hashlib.sha256(seed).digest()
        repeated = (digest * ((block_size + len(digest) - 1) // len(digest))
                    )[:block_size]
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
        r"([0-9a-fA-F]{16})\s+([0-9a-fA-F]{8})$")
    for line in text.replace("\r", "").splitlines():
        match = pattern.fullmatch(line.strip())
        if not match:
            continue
        logical, physical, length, flags = (
            int(value, 16) for value in match.groups())
        rows.append({
            "logical": logical, "physical": physical,
            "length": length, "flags": flags,
        })
    if not rows:
        raise StorageError("fiemap_empty_or_invalid")
    return rows


def validate_extents(extents, image_size, partition_size,
                     allowed_flags=0x1000 | 0x1, sector_bytes=4096,
                     max_extents=4096, max_physical_address=1 << 63):
    _require(_is_int(image_size) and image_size > 0, "carrier_geometry")
    _require(_is_int(partition_size) or partition_size is None,
             "partition_geometry")
    _require(isinstance(extents, list) and extents, "extent_empty")
    _require(len(extents) <= max_extents, "extent_count_limit")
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
        _require(flags >= 0 and (flags & ~allowed_flags) == 0,
                 "extent_flags")
        _require(logical == logical_cursor, "extent_bounds_or_gap")
        _require(length > 0, "extent_length")
        _require(logical % sector_bytes == 0
                 and physical % sector_bytes == 0
                 and length % sector_bytes == 0, "extent_alignment")
        _require(physical >= 0
                 and physical + length <= max_physical_address,
                 "extent_bounds")
        if partition_size is not None:
            _require(physical + length <= partition_size,
                     "extent_bounds_or_gap")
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
            total += min(hi, bhi) - max(lo, blo)
    return total


def assert_no_physical_overlap(extents, other_extents):
    overlap = physical_overlap_bytes(extents, other_extents or [])
    _require(overlap == 0, "extent_overlaps_reserved_region")
    return {"ok": True, "overlap_bytes": 0}


def _mapped_physical(extents, logical, length, image_size):
    _require(_is_int(logical) and _is_int(length)
             and logical >= 0 and length >= 0, "logical_range")
    _require(logical + length <= image_size, "logical_range_out_of_bounds")
    pieces = []
    cursor = logical
    remaining = length
    for extent in extents:
        ext_lo = int(extent["logical"])
        ext_hi = ext_lo + int(extent["length"])
        if ext_hi <= cursor:
            continue
        if ext_lo > cursor and remaining > 0:
            raise StorageError("logical_gap")
        if remaining == 0:
            break
        if ext_lo <= cursor < ext_hi:
            take = min(remaining, ext_hi - cursor)
            physical = int(extent["physical"]) + (cursor - ext_lo)
            pieces.append((physical, take))
            cursor += take
            remaining -= take
    _require(remaining == 0, "logical_short_coverage")
    return pieces


def read_logical_range(extents, offset, length, read_at, image_size):
    chunks = []
    for physical, take in _mapped_physical(
            extents, offset, length, image_size):
        data = read_at(physical, take)
        if isinstance(data, str):
            data = data.encode("utf-8")
        if not isinstance(data, (bytes, bytearray)) or len(data) != take:
            raise StorageError("physical_short_read")
        chunks.append(bytes(data))
    return b"".join(chunks)


def hash_logical_range(extents, offset, length, read_at, image_size,
                       max_bytes=None):
    if max_bytes is not None:
        _require(length <= max_bytes, "logical_range_too_large")
    return hashlib.sha256(
        read_logical_range(extents, offset, length, read_at, image_size)
    ).hexdigest()


def extent_manifest_sha256(extents):
    body = json.dumps(
        [{"logical": int(e["logical"]), "physical": int(e["physical"]),
          "length": int(e["length"])} for e in extents],
        sort_keys=True, separators=(",", ":")).encode("utf-8")
    return _sha256_bytes(body)


def _tar_member_bytes(path, wanted):
    import tarfile
    with tarfile.open(str(path), "r:") as archive:
        try:
            member = archive.getmember(wanted)
        except KeyError:
            raise StorageError("package_member_missing:" + wanted)
        if not member.isfile() or member.size > 16 * 1024 * 1024:
            raise StorageError("package_member_invalid:" + wanted)
        return archive.extractfile(member).read()


def package_identity(package_path, config=None):
    payload_region = (config["payload_region"] if config is not None
                      else 64 * 1024 ** 2 - 2 * 1024 ** 2)
    prefix = (config["package_member_prefix"] if config is not None
              else "bml-package")
    path = Path(package_path)
    _require(path.is_file(), "package_missing")
    size = path.stat().st_size
    _require(0 < size <= payload_region, "package_exceeds_payload_region")
    package_sha = file_sha256(path)
    pins_bytes = _tar_member_bytes(
        path, prefix.rstrip("/") + "/PACKAGE-PINS.json")
    try:
        pins = json.loads(pins_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise StorageError("package_pins_invalid")
    _require(isinstance(pins, dict) and pins, "package_pins_invalid")
    for key, value in pins.items():
        _require(isinstance(key, str) and _is_hex64(value),
                 "package_pins_invalid")
    return {
        "bytes": size,
        "sha256": package_sha,
        "pins_sha256": _sha256_bytes(pins_bytes),
        "pins_count": len(pins),
    }


def validate_carrier_descriptor(descriptor, config):
    if not isinstance(descriptor, dict):
        raise StorageError("descriptor_not_object")
    if set(descriptor) != DESCRIPTOR_KEYS:
        missing = sorted(DESCRIPTOR_KEYS - set(descriptor))
        extra = sorted(set(descriptor) - DESCRIPTOR_KEYS)
        raise StorageError("descriptor_fields_missing=%s,extra=%s"
                           % (",".join(missing), ",".join(extra)))
    _require(_is_int(descriptor["schema"]) and descriptor["schema"] == 1,
             "descriptor_schema")
    _require(descriptor["kind"] == config["descriptor_kind"],
             "descriptor_kind")
    marker = descriptor["run_marker"]
    _require(isinstance(marker, str) and marker.strip() != "",
             "descriptor_run_marker")
    lowered = marker.lower()
    _require(not any(token in lowered for token in PLACEHOLDER_TOKENS),
             "descriptor_placeholder")
    _require(_is_int(descriptor["carrier_bytes"])
             and descriptor["carrier_bytes"] == config["carrier_bytes"],
             "descriptor_carrier_bytes")
    _require(_is_int(descriptor["payload_offset"])
             and descriptor["payload_offset"] == config["payload_offset"],
             "descriptor_payload_offset")
    payload_bytes = descriptor["payload_bytes"]
    _require(_is_int(payload_bytes)
             and 0 < payload_bytes <= config["payload_region"],
             "descriptor_payload_bytes")
    for key in ("payload_sha256", "package_pins_sha256",
                "partition_geometry_sha256", "extent_manifest_sha256",
                "prefix_sha256", "suffix_sha256"):
        _require(_is_hex64(descriptor[key]), "descriptor_sha256:" + key)
    extents = descriptor["extents"]
    _require(isinstance(extents, list) and extents, "descriptor_extents")
    validate_extents(
        extents, config["carrier_bytes"], None,
        allowed_flags=config["allowed_fiemap_flags"],
        sector_bytes=config["sector_bytes"],
        max_extents=config["max_fiemap_extents"],
        max_physical_address=config["max_physical_address"])
    _require(descriptor["extent_manifest_sha256"]
             == extent_manifest_sha256(extents),
             "descriptor_extent_manifest_sha256")
    _require(descriptor["manual_return"] is True, "descriptor_manual_return")
    _require(descriptor["debug_ncm"] is False, "descriptor_debug_ncm")
    return {"ok": True}


def build_carrier_descriptor(run_marker, package_bytes, package_sha,
                             pins_sha, geometry_sha, extents,
                             prefix_sha, suffix_sha, config):
    descriptor = {
        "schema": 1,
        "kind": config["descriptor_kind"],
        "run_marker": run_marker,
        "carrier_bytes": config["carrier_bytes"],
        "payload_offset": config["payload_offset"],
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
    validate_carrier_descriptor(descriptor, config)
    return descriptor


def build_carrier_bytes(package_path, config, run_marker=None):
    """Build one guard-wrapped carrier image in memory (bounded by profile)."""
    identity = package_identity(package_path, config)
    guard = build_guard("prefix", config["guard_bytes"],
                        config["guard_prefix"])
    suffix = build_guard("suffix", config["guard_bytes"],
                         config["guard_prefix"])
    package = Path(package_path).read_bytes()
    payload_region = config["payload_region"]
    _require(len(package) <= payload_region,
             "package_exceeds_payload_region")
    filler_len = config["payload_offset"] - len(guard)
    _require(filler_len >= 0, "carrier_geometry")
    _require(filler_len + len(package) <= payload_region,
             "package_exceeds_payload_region")
    blob = (guard + b"\x00" * filler_len + package
            + b"\x00" * (payload_region - filler_len - len(package))
            + suffix)
    _require(len(blob) == config["carrier_bytes"], "carrier_size")
    return {
        "blob": blob,
        "identity": identity,
        "prefix_sha256": _sha256_bytes(guard),
        "suffix_sha256": _sha256_bytes(suffix),
    }


def _partition_geometry(system, sys_partition):
    base = "/sys/class/block/" + str(sys_partition).rstrip("/").split("/")[-1]
    size_path = base + "/size"
    try:
        sectors = int(system.read_text(size_path).strip())
        sector_bytes = 512
        size = sectors * sector_bytes
        if size <= 0:
            raise ValueError("size")
    except (OSError, ValueError):
        raise StorageError("partition_geometry")
    geometry = {"sys_partition": base, "sectors": sectors,
                "sector_bytes": sector_bytes, "bytes": size}
    digest = _sha256_bytes(
        json.dumps(geometry, sort_keys=True, separators=(",", ":")).encode())
    return size, digest, geometry


def provision_carrier(package_path, carrier_path, descriptor_path, system,
                      profile, extents, run_marker, partition_size=None):
    config = storage_config(profile)
    _require(isinstance(run_marker, str) and run_marker.strip() != "",
             "run_marker")
    built = build_carrier_bytes(package_path, config, run_marker=run_marker)
    identity = built["identity"]
    blob = built["blob"]
    if partition_size is None:
        partition_size, geometry_sha, _geometry = _partition_geometry(
            system, config["partition_sys"])
    else:
        geometry_sha = _sha256_bytes(
            json.dumps({"partition_size": int(partition_size)},
                       sort_keys=True, separators=(",", ":")).encode())
    validate_extents(
        extents, config["carrier_bytes"], partition_size,
        allowed_flags=config["allowed_fiemap_flags"],
        sector_bytes=config["sector_bytes"],
        max_extents=config["max_fiemap_extents"],
        max_physical_address=config["max_physical_address"])
    if system.exists(str(carrier_path)):
        raise StorageError("carrier_path_already_exists")
    system.write_file(str(carrier_path), blob, fsync=True)
    descriptor = build_carrier_descriptor(
        run_marker, identity["bytes"], identity["sha256"],
        identity["pins_sha256"], geometry_sha, extents,
        built["prefix_sha256"], built["suffix_sha256"], config)
    descriptor_bytes = (
        json.dumps(descriptor, sort_keys=True, indent=2) + "\n").encode()
    system.write_file(str(descriptor_path), descriptor_bytes, fsync=True)
    return {
        "ok": True,
        "descriptor": descriptor,
        "descriptor_sha256": _sha256_bytes(descriptor_bytes),
        "carrier_path": str(carrier_path),
        "carrier_bytes": config["carrier_bytes"],
        "payload_bytes": identity["bytes"],
        "payload_sha256": identity["sha256"],
        "package_pins_sha256": identity["pins_sha256"],
        "prefix_sha256": built["prefix_sha256"],
        "suffix_sha256": built["suffix_sha256"],
        "extent_count": len(extents),
        "partition_geometry_sha256": geometry_sha,
    }


def verify_carrier_file(descriptor, carrier_path, profile, system=None):
    """Verify a materialized carrier file against its descriptor (read-only)."""
    config = storage_config(profile)
    validate_carrier_descriptor(descriptor, config)
    path = Path(carrier_path)
    _require(path.is_file(), "carrier_missing")
    _require(path.stat().st_size == config["carrier_bytes"],
             "carrier_size_drift")
    data = path.read_bytes()
    guard = config["guard_bytes"]
    prefix_sha = _sha256_bytes(data[:guard])
    suffix_sha = _sha256_bytes(data[config["suffix_offset"]:])
    payload = data[config["payload_offset"]:
                   config["payload_offset"] + descriptor["payload_bytes"]]
    _require(prefix_sha == descriptor["prefix_sha256"],
             "carrier_prefix_sha_mismatch")
    _require(suffix_sha == descriptor["suffix_sha256"],
             "carrier_suffix_sha_mismatch")
    _require(_sha256_bytes(payload) == descriptor["payload_sha256"],
             "carrier_payload_sha_mismatch")
    return {
        "ok": True,
        "carrier_path": str(path),
        "carrier_bytes": config["carrier_bytes"],
        "payload_bytes": descriptor["payload_bytes"],
        "payload_sha256": descriptor["payload_sha256"],
        "prefix_sha256": prefix_sha,
        "suffix_sha256": suffix_sha,
        "extent_count": len(descriptor["extents"]),
        "read_only": True,
    }
