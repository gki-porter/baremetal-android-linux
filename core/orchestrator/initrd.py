"""Pure-Python newc/gzip initrd builder, launch seed and readback validation."""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
import stat
import time
from pathlib import Path, PurePosixPath

from . import storage


class InitrdError(RuntimeError):
    def __init__(self, reason):
        self.reason = str(reason)
        super().__init__(self.reason)


LAUNCH_SEED_KIND = "baremetal-nopc-launch-seed"
READY_MARKER = b"NOPC-READY v1\n"
PREPARED_KEYS = ("initrd", "manifest", "view", "expected", "guard_report")
SEED_KEYS = frozenset({
    "schema", "kind", "run_marker", "host_epoch_utc", "manual_return",
    "session_trace", "debug_ncm", "timers", "prepared_sha256",
    "guard_report", "original_init_sha256", "original_safe_return_sha256",
    "descriptor_sha256", "carrier_bytes", "payload_offset", "payload_bytes",
    "payload_sha256", "package_pins_sha256", "extent_manifest_sha256",
    "prefix_sha256", "suffix_sha256",
})
HOST_EPOCH_MIN = 1577836800
HOST_EPOCH_MAX = 4102444800
RUN_MARKER_RE = re.compile(r"[A-Za-z0-9_-]{1,40}")


def _require(condition, reason):
    if not condition:
        raise InitrdError(reason)


def _digest_bytes(data):
    return hashlib.sha256(data).hexdigest()


def _is_hex(value, length):
    return (isinstance(value, str)
            and re.fullmatch("[0-9a-f]{%d}" % length, value) is not None)


def _encoded(doc):
    return (json.dumps(doc, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False) + "\n").encode("utf-8")


def initrd_config(profile):
    section = profile.require("orchestrator.initrd")
    memory = profile.require("memory")
    return {
        "max_compressed_bytes": min(
            int(section["max_compressed_bytes"]),
            int(memory["max_compressed_initrd"])),
        "max_uncompressed_bytes": min(
            int(section["max_uncompressed_bytes"]),
            int(memory["max_uncompressed_initrd"])),
        "forbidden_members": list(section["forbidden_members"]),
        "nopc_members": list(section["nopc_members"]),
        "diag_obs_member": section["diag_obs_member"],
        "descriptor_kind": section["descriptor_kind"],
        "seed_filename": section["seed_filename"],
        "timers": dict(profile.require("orchestrator.timers")),
    }


def parse_package_pins(pins_bytes):
    try:
        pins = json.loads(bytes(pins_bytes).decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise InitrdError("package_pins_invalid")
    _require(isinstance(pins, dict) and pins, "package_pins_invalid")
    for key, value in pins.items():
        _require(isinstance(key, str) and _is_hex(value, 64),
                 "package_pins_invalid")
    return pins


def validate_native_descriptor(descriptor, profile):
    config = storage.storage_config(profile)
    storage.validate_carrier_descriptor(descriptor, config)
    return {"ok": True}


def canonical_descriptor_bytes(descriptor):
    return (json.dumps(descriptor, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False) + "\n").encode("utf-8")


def generate_launch_seed(native_descriptor, host_epoch_utc, prepared_sha256,
                         guard_report, package_pins_bytes,
                         init_override_sha256, profile):
    validate_native_descriptor(native_descriptor, profile)
    config = initrd_config(profile)
    _require(isinstance(host_epoch_utc, int)
             and not isinstance(host_epoch_utc, bool),
             "launch_seed_host_epoch_type")
    _require(HOST_EPOCH_MIN <= host_epoch_utc <= HOST_EPOCH_MAX,
             "launch_seed_host_epoch_range")
    _require(isinstance(prepared_sha256, dict)
             and set(prepared_sha256) == set(PREPARED_KEYS),
             "launch_seed_prepared_fields")
    for key in PREPARED_KEYS:
        _require(_is_hex(prepared_sha256[key], 64),
                 "launch_seed_prepared_sha:" + key)
    _require(isinstance(guard_report, dict), "launch_seed_guard_report")
    _require(_is_hex(init_override_sha256, 64),
             "launch_seed_original_init_sha256")
    _require(isinstance(package_pins_bytes, (bytes, bytearray)),
             "launch_seed_package_pins_bytes")
    _require(_digest_bytes(bytes(package_pins_bytes))
             == native_descriptor["package_pins_sha256"],
             "launch_seed_package_pins_mismatch")
    pins = parse_package_pins(package_pins_bytes)
    _require("original-init" in pins
             and pins["original-init"] == init_override_sha256,
             "launch_seed_original_init_mismatch")
    safe_return_sha = pins.get("original-safe-return-android")
    _require(_is_hex(safe_return_sha, 64),
             "launch_seed_safe_return_pin")
    descriptor_sha = _digest_bytes(
        canonical_descriptor_bytes(native_descriptor))
    seed = {
        "schema": 1,
        "kind": LAUNCH_SEED_KIND,
        "run_marker": native_descriptor["run_marker"],
        "host_epoch_utc": host_epoch_utc,
        "manual_return": True,
        "session_trace": False,
        "debug_ncm": False,
        "timers": dict(config["timers"]),
        "prepared_sha256": {key: prepared_sha256[key]
                            for key in sorted(PREPARED_KEYS)},
        "guard_report": guard_report,
        "original_init_sha256": pins["original-init"],
        "original_safe_return_sha256": safe_return_sha,
        "descriptor_sha256": descriptor_sha,
        "carrier_bytes": native_descriptor["carrier_bytes"],
        "payload_offset": native_descriptor["payload_offset"],
        "payload_bytes": native_descriptor["payload_bytes"],
        "payload_sha256": native_descriptor["payload_sha256"],
        "package_pins_sha256": native_descriptor["package_pins_sha256"],
        "extent_manifest_sha256":
            native_descriptor["extent_manifest_sha256"],
        "prefix_sha256": native_descriptor["prefix_sha256"],
        "suffix_sha256": native_descriptor["suffix_sha256"],
    }
    _require(set(seed) == SEED_KEYS, "launch_seed_fields")
    validate_launch_seed(seed, profile, native_descriptor)
    return seed


def validate_launch_seed(seed, profile, descriptor=None):
    config = initrd_config(profile)
    _require(isinstance(seed, dict), "launch_seed_schema")
    _require(set(seed) == SEED_KEYS, "launch_seed_fields")
    _require(type(seed["schema"]) is int and seed["schema"] == 1
             and seed["kind"] == LAUNCH_SEED_KIND,
             "launch_seed_header")
    _require(isinstance(seed["run_marker"], str)
             and RUN_MARKER_RE.fullmatch(seed["run_marker"]) is not None,
             "launch_seed_run_marker")
    epoch = seed["host_epoch_utc"]
    _require(isinstance(epoch, int) and not isinstance(epoch, bool)
             and HOST_EPOCH_MIN <= epoch <= HOST_EPOCH_MAX,
             "launch_seed_host_epoch")
    _require(seed["manual_return"] is True, "launch_seed_manual_return")
    _require(seed["session_trace"] is False,
             "launch_seed_session_trace")
    _require(type(seed["debug_ncm"]) is bool, "launch_seed_debug_ncm")
    _require(isinstance(seed["timers"], dict)
             and seed["timers"] == config["timers"],
             "launch_seed_timers")
    prepared = seed["prepared_sha256"]
    _require(isinstance(prepared, dict)
             and set(prepared) == set(PREPARED_KEYS),
             "launch_seed_prepared_fields")
    for key in PREPARED_KEYS:
        _require(_is_hex(prepared[key], 64),
                 "launch_seed_prepared_sha:" + key)
    _require(isinstance(seed["guard_report"], dict),
             "launch_seed_guard_report")
    for key in ("original_init_sha256", "original_safe_return_sha256",
                "descriptor_sha256", "payload_sha256",
                "package_pins_sha256", "extent_manifest_sha256",
                "prefix_sha256", "suffix_sha256"):
        _require(_is_hex(seed[key], 64), "launch_seed_sha:" + key)
    _require(type(seed["carrier_bytes"]) is int
             and seed["payload_bytes"] > 0,
             "launch_seed_geometry")
    if descriptor is not None:
        validate_native_descriptor(descriptor, profile)
        _require(seed["descriptor_sha256"]
                 == _digest_bytes(canonical_descriptor_bytes(descriptor)),
                 "launch_seed_descriptor_mismatch")
        for key in ("run_marker", "carrier_bytes", "payload_offset",
                    "payload_bytes", "payload_sha256",
                    "package_pins_sha256", "extent_manifest_sha256",
                    "prefix_sha256", "suffix_sha256"):
            _require(seed[key] == descriptor[key],
                     "launch_seed_descriptor_mismatch:" + key)
    return {"ok": True}


def _dir_fields(mode=0o755):
    return [0, stat.S_IFDIR | mode, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0]


def _file_fields(mode=0o644):
    return [0, stat.S_IFREG | mode, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]


def pack_newc_rows(rows):
    """Serialize ``(name, data, fields)`` rows into a deterministic newc archive."""
    chunks = []
    ino = 1
    for row in rows:
        if not isinstance(row, (tuple, list)) or len(row) != 3:
            raise InitrdError("row_schema")
        name, data, fields = row
        if not isinstance(name, str) or not name:
            raise InitrdError("row_name")
        if not isinstance(data, (bytes, bytearray)):
            raise InitrdError("row_data")
        data = bytes(data)
        if len(data) > 32 * 1024 * 1024:
            raise InitrdError("row_data_too_large")
        if not isinstance(fields, (tuple, list)) or len(fields) != 13:
            raise InitrdError("row_fields")
        name_bytes = name.encode("utf-8") + b"\x00"
        mode = int(fields[1])
        header = [
            ino, mode, int(fields[2]), int(fields[3]),
            int(fields[4]), int(fields[5]), len(data),
            int(fields[7]), int(fields[8]), int(fields[9]),
            int(fields[10]), len(name_bytes), int(fields[12]),
        ]
        encoded = "070701" + "".join("%08x" % (value & 0xFFFFFFFF)
                                     for value in header)
        chunks.append(encoded.encode("ascii"))
        chunks.append(name_bytes)
        chunks.append(b"\x00" * ((4 - ((110 + len(name_bytes)) % 4)) % 4))
        chunks.append(data)
        chunks.append(b"\x00" * ((4 - (len(data) % 4)) % 4))
        ino += 1
    trailer = "TRAILER!!!"
    trailer_name = trailer.encode("ascii") + b"\x00"
    header = [0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(trailer_name), 0]
    encoded = "070701" + "".join("%08x" % (value & 0xFFFFFFFF)
                                 for value in header)
    chunks.append(encoded.encode("ascii"))
    chunks.append(trailer_name)
    chunks.append(b"\x00" * ((4 - ((110 + len(trailer_name)) % 4)) % 4))
    return b"".join(chunks)


def unpack_newc(raw, max_uncompressed=None):
    if not isinstance(raw, (bytes, bytearray)):
        raise InitrdError("initrd_raw_type")
    raw = bytes(raw)
    if max_uncompressed is not None and len(raw) > max_uncompressed:
        raise InitrdError("initrd_uncompressed_too_large")
    rows = []
    pos = 0
    total = len(raw)
    seen_trailer = False
    while pos < total:
        if pos + 110 > total:
            raise InitrdError("newc_header_truncated")
        magic = raw[pos:pos + 6]
        if magic != b"070701":
            raise InitrdError("newc_magic")
        try:
            values = [int(raw[pos + 6 + i * 8:pos + 6 + (i + 1) * 8]
                          .decode("ascii"), 16) for i in range(13)]
        except (UnicodeDecodeError, ValueError):
            raise InitrdError("newc_header_invalid")
        pos += 110
        filesize = values[6]
        namesize = values[11]
        if namesize <= 0 or namesize > 4096:
            raise InitrdError("newc_namesize")
        if pos + namesize > total:
            raise InitrdError("newc_name_truncated")
        name_raw = raw[pos:pos + namesize]
        if not name_raw.endswith(b"\x00"):
            raise InitrdError("newc_name_terminator")
        try:
            name = name_raw[:-1].decode("utf-8")
        except UnicodeDecodeError:
            raise InitrdError("newc_name_encoding")
        pos += namesize
        pos += (4 - (pos % 4)) % 4
        if name == "TRAILER!!!":
            seen_trailer = True
            break
        if filesize > 32 * 1024 * 1024 or pos + filesize > total:
            raise InitrdError("newc_data_truncated")
        data = raw[pos:pos + filesize]
        pos += filesize
        pos += (4 - (pos % 4)) % 4
        fields = list(values)
        fields[6] = filesize
        rows.append((name, data, fields))
    if not seen_trailer:
        raise InitrdError("newc_trailer_missing")
    return rows, raw[:pos]


def unpack_newc_gzip_bytes(blob, profile=None):
    if not isinstance(blob, (bytes, bytearray)):
        raise InitrdError("initrd_blob_type")
    max_comp = None
    max_uncomp = None
    if profile is not None:
        config = initrd_config(profile)
        max_comp = config["max_compressed_bytes"]
        max_uncomp = config["max_uncompressed_bytes"]
    if max_comp is not None and len(blob) > max_comp:
        raise InitrdError("initrd_compressed_capacity_exceeded")
    try:
        with gzip.GzipFile(fileobj=__import__("io").BytesIO(bytes(blob)),
                           mode="rb") as stream:
            raw = stream.read((max_uncomp + 1)
                              if max_uncomp is not None else 64 * 1024 * 1024)
    except (OSError, EOFError) as exc:
        raise InitrdError("initrd_gzip_invalid:" + type(exc).__name__)
    if max_uncomp is not None and len(raw) > max_uncomp:
        raise InitrdError("initrd_uncompressed_capacity_exceeded")
    return unpack_newc(raw, max_uncompressed=max_uncomp)


def unpack_newc_gzip(path, profile=None):
    return unpack_newc_gzip_bytes(Path(path).read_bytes(), profile=profile)


def _add_member(rows, name, data, mode=0o644):
    for row_name, row_data, _fields in rows:
        if row_name == name:
            if row_data != data:
                raise InitrdError("member_collision:" + name)
            return
    rows.append((name, data, _file_fields(mode)))


def _ensure_parent_dirs(rows):
    names = {row[0] for row in rows}
    additions = []
    for name, _data, _fields in list(rows):
        for parent in reversed(PurePosixPath(name).parents):
            parent_text = str(parent)
            if parent_text not in (".", "") and parent_text not in names:
                names.add(parent_text)
                additions.append((parent_text, b"", _dir_fields()))
    additions.sort(key=lambda item: (item[0].count("/"), item[0]))
    rows[:0] = additions


def validate_forbidden_members(rows, profile):
    config = initrd_config(profile)
    forbidden = set(config["forbidden_members"])
    names = {row[0] for row in rows}
    hits = sorted(name for name in names
                  if name in forbidden or "/" + name in forbidden)
    _require(not hits, "forbidden_member_present:" + ",".join(hits))
    return {"ok": True, "forbidden_members": []}


def add_nopc_members(rows, descriptor, launch_seed, profile,
                     local_bootstrap_sh=None, diag_obs=False):
    config = initrd_config(profile)
    _require(type(diag_obs) is bool, "diag_obs_bool")
    validate_native_descriptor(descriptor, profile)
    validate_launch_seed(launch_seed, profile, descriptor)
    script = local_bootstrap_sh
    if script is None:
        script = (b"#!/bin/sh\n"
                  b"set -eu\n"
                  b"test -s /nopc/launch-seed.json || exit 2\n"
                  b"echo BML_LOCAL_BOOTSTRAP\n")
    if isinstance(script, str):
        script = script.encode("utf-8")
    _require(isinstance(script, bytes) and script.startswith(b"#!"),
             "local_bootstrap_script")
    _require(b"\r" not in script, "local_bootstrap_crlf")
    descriptor_bytes = canonical_descriptor_bytes(descriptor)
    seed_bytes = _encoded(launch_seed)
    ready = (
        "NOPC-READY v1\n"
        "run_marker=%s\n"
        "descriptor_sha256=%s\n"
        "launch_seed_sha256=%s\n"
        "manual_return=1\n"
        "debug_ncm=0\n"
    ) % (descriptor["run_marker"], _digest_bytes(descriptor_bytes),
         _digest_bytes(seed_bytes))
    names = {row[0] for row in rows}
    if "nopc" not in names:
        rows.append(("nopc", b"", _dir_fields()))
    _add_member(rows, "nopc/carrier.json", descriptor_bytes, 0o644)
    _add_member(rows, "nopc/" + config["seed_filename"], seed_bytes, 0o644)
    _add_member(rows, "nopc/local-bootstrap.sh", script, 0o755)
    _add_member(rows, "nopc/READY", ready.encode("utf-8"), 0o644)
    if diag_obs:
        _add_member(rows, config["diag_obs_member"],
                    b"NOPC-DIAG-OBS v1\n", 0o644)
    _ensure_parent_dirs(rows)
    return rows


def verify_nopc_readback(rows, descriptor, launch_seed, profile,
                         local_bootstrap_sh=None, compressed_bytes=None,
                         uncompressed_bytes=None, diag_obs=False):
    config = initrd_config(profile)
    _require(type(diag_obs) is bool, "diag_obs_bool")
    validate_native_descriptor(descriptor, profile)
    if isinstance(rows, list):
        row_map = {name: data for name, data, _fields in rows}
    elif isinstance(rows, dict):
        row_map = {}
        for name, value in rows.items():
            row_map[name] = value[1] if isinstance(value, tuple) else value
    else:
        raise InitrdError("readback_rows_schema")
    validate_forbidden_members(rows if isinstance(rows, list)
                               else [(k, v, None) for k, v in row_map.items()],
                               profile)
    for member in config["nopc_members"]:
        _require("nopc/" + member in row_map,
                 "nopc_member_missing:" + member)
    descriptor_bytes = canonical_descriptor_bytes(descriptor)
    _require(row_map["nopc/carrier.json"] == descriptor_bytes,
             "nopc_descriptor_mismatch")
    try:
        seed = json.loads(
            row_map["nopc/" + config["seed_filename"]].decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise InitrdError("nopc_seed_invalid")
    validate_launch_seed(seed, profile, descriptor)
    _require(seed["descriptor_sha256"]
             == _digest_bytes(row_map["nopc/carrier.json"]),
             "nopc_seed_descriptor_sha256_mismatch")
    if launch_seed is not None:
        _require(row_map["nopc/" + config["seed_filename"]]
                 == _encoded(launch_seed), "nopc_seed_mismatch")
    script = row_map["nopc/local-bootstrap.sh"]
    _require(script.startswith(b"#!") and b"\r" not in script,
             "nopc_bootstrap_script")
    if diag_obs:
        _require(row_map.get(config["diag_obs_member"])
                 == b"NOPC-DIAG-OBS v1\n", "diag_obs_marker")
    else:
        _require(config["diag_obs_member"] not in row_map,
                 "diag_obs_marker_unexpected")
    _require(row_map["nopc/READY"].startswith(READY_MARKER),
             "nopc_ready_marker")
    _require("init" in row_map, "init_missing")
    if not diag_obs:
        _require(_digest_bytes(row_map["init"])
                 == seed["original_init_sha256"],
                 "nopc_init_sha256_mismatch")
    if compressed_bytes is not None:
        _require(type(compressed_bytes) is int
                 and 0 < compressed_bytes <= config["max_compressed_bytes"],
                 "initrd_compressed_capacity_exceeded")
    if uncompressed_bytes is not None:
        _require(type(uncompressed_bytes) is int
                 and 0 < uncompressed_bytes
                 <= config["max_uncompressed_bytes"],
                 "initrd_uncompressed_capacity_exceeded")
    return {
        "ok": True,
        "nopc_members": ["nopc/" + name
                         for name in config["nopc_members"]],
        "descriptor_sha256": _digest_bytes(row_map["nopc/carrier.json"]),
        "seed_sha256": _digest_bytes(
            row_map["nopc/" + config["seed_filename"]]),
        "ready_sha256": _digest_bytes(row_map["nopc/READY"]),
        "init_sha256": _digest_bytes(row_map["init"]),
        "manual_return": True,
        "host_epoch_utc": seed["host_epoch_utc"],
        "debug_ncm": False,
    }


def build_daily_initrd(template_initrd, descriptor, launch_seed, output_path,
                       profile, local_bootstrap_sh=None, init_override=None,
                       diag_obs=False):
    config = initrd_config(profile)
    _require(type(diag_obs) is bool, "diag_obs_bool")
    validate_native_descriptor(descriptor, profile)
    validate_launch_seed(launch_seed, profile, descriptor)
    template_initrd = Path(template_initrd)
    output_path = Path(output_path)
    _require(template_initrd.is_file(), "template_initrd_missing")
    _require(not output_path.exists() and not output_path.is_symlink(),
             "new_output_path_required")
    rows, _raw = unpack_newc_gzip(template_initrd, profile=profile)
    validate_forbidden_members(rows, profile)
    init_rows = [row for row in rows if row[0] == "init"]
    _require(len(init_rows) == 1, "init_member_anchor")
    if init_override is None:
        init_data = init_rows[0][1]
    elif isinstance(init_override, bytes):
        init_data = init_override
    else:
        init_data = bytes(init_override)
    _require(init_data.startswith(b"#!") and b"\r" not in init_data,
             "init_override_invalid")
    _require(_digest_bytes(init_data)
             == launch_seed["original_init_sha256"],
             "init_original_init_sha256_mismatch")
    rows = [(name, init_data if name == "init" else data, fields)
            for name, data, fields in rows]
    add_nopc_members(rows, descriptor, launch_seed, profile,
                     local_bootstrap_sh, diag_obs=diag_obs)
    raw = pack_newc_rows(rows)
    if len(raw) > config["max_uncompressed_bytes"]:
        raise InitrdError("initrd_uncompressed_capacity_exceeded")
    blob = gzip.compress(raw, compresslevel=9, mtime=0)
    if not (0 < len(blob) <= config["max_compressed_bytes"]):
        raise InitrdError("initrd_compressed_capacity_exceeded")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(output_path),
                 os.O_WRONLY | os.O_CREAT | os.O_EXCL
                 | getattr(os, "O_BINARY", 0), 0o600)
    try:
        total = 0
        while total < len(blob):
            written = os.write(fd, blob[total:])
            if written <= 0:
                raise OSError("short write")
            total += written
        os.fsync(fd)
    finally:
        os.close(fd)
    read_rows, read_raw = unpack_newc_gzip_bytes(
        output_path.read_bytes(), profile=profile)
    readback = verify_nopc_readback(
        read_rows, descriptor, launch_seed, profile, local_bootstrap_sh,
        compressed_bytes=len(blob), uncompressed_bytes=len(raw),
        diag_obs=diag_obs)
    if read_raw != raw:
        raise InitrdError("readback_raw_mismatch")
    return {
        "ok": True,
        "candidate_path": str(output_path),
        "candidate_sha256": _digest_bytes(blob),
        "compressed_bytes": len(blob),
        "uncompressed_bytes": len(raw),
        "manual_return": True,
        "timers": dict(config["timers"]),
        "local_capable": True,
        "host_epoch_utc": launch_seed["host_epoch_utc"],
        "debug_ncm": False,
        "init_sha256": readback["init_sha256"],
        "nopc_members": readback["nopc_members"],
        "descriptor_sha256": readback["descriptor_sha256"],
        "seed_sha256": readback["seed_sha256"],
        "ready_sha256": readback["ready_sha256"],
        "forbidden_members": [],
    }


def now_epoch():
    return int(time.time())
