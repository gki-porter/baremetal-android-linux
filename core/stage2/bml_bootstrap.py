#!/usr/bin/env python3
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
"""Stage 2 bootstrap entry for the No-PC local launch chain.

Stage 1 ``local-bootstrap.sh`` invokes this script as:

    "$PKG_DIR/python" -B "$PKG_DIR/bml_bootstrap.py" --local-seed "$SEED_JSON"

Before handing control to ``native_local_stage2.py`` the bootstrap verifies
every member pinned in ``PACKAGE-PINS.json``, validates the strict 21-field
``launch-seed.json`` against the package pins, binds the current native boot
identity from ``/proc/sys/kernel/random/boot_id``, resolves the persistent
ext4 carrier geometry and clock/timezone seed, acquires a once-only re-entry
lock, writes the bound ``launch.json`` record and then launches the Stage 2
desktop and hardware-service orchestrator.

All pin or seed mismatches fail closed with a non-zero exit code.  Host-only
planning modes (``--check-plan`` and ``--dry-run``) perform zero writes and
zero device actions.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import time

sys.dont_write_bytecode = True

SCHEMA = 1
PACKAGE_PINS_NAME = "PACKAGE-PINS.json"
LAUNCH_NAME = "launch.json"
HEX64_RE = re.compile(r"[0-9a-f]{64}")
RUN_MARKER_RE = re.compile(r"[A-Za-z0-9_-]{1,40}")
BOOT_ID_RE = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
MAX_JSON_BYTES = 262144
MAX_PINS_BYTES = 1048576
HOST_EPOCH_MIN = 1577836800
HOST_EPOCH_MAX = 4102444800
TIMEZONE = "Asia/Shanghai"
PERSIST_ROOT = "/mnt/m3-persist"
PERSIST_HOME = PERSIST_ROOT + "/home/root"
OVERLAY_UPPER = PERSIST_ROOT + "/overlay/upper"
OVERLAY_WORK = PERSIST_ROOT + "/overlay/work"

SEED_KEYS = frozenset({
    "schema", "kind", "run_marker", "host_epoch_utc", "manual_return",
    "session_trace", "debug_ncm", "timers", "prepared_sha256",
    "guard_report", "original_init_sha256", "original_safe_return_sha256",
    "descriptor_sha256", "carrier_bytes", "payload_offset", "payload_bytes",
    "payload_sha256", "package_pins_sha256", "extent_manifest_sha256",
    "prefix_sha256", "suffix_sha256",
})
PREPARED_KEYS = frozenset({
    "initrd", "manifest", "view", "expected", "guard_report",
})
SEED_KINDS = frozenset({
    "baremetal-nopc-launch-seed", "vivo-nopc-launch-seed",
})
TIMERS_PUBLIC = {
    "cutoff": 1400, "session": 1450, "stable": 600,
    "soft": 2280, "hard": 2400, "manual_hard": 86400,
}
TIMERS_RUNTIME = {
    "cutoff": 1400, "session": 1450, "stable": 600,
    "child_deadline_up": 1450, "soft": 2280, "hard": 2400,
}
REQUIRED_PINS = (
    "bml_bootstrap.py",
    "original-init",
    "core/stage2/native_local_stage2.py",
)
DESCRIPTOR_KEYS = frozenset({
    "schema", "kind", "run_marker", "carrier_bytes", "payload_offset",
    "payload_bytes", "payload_sha256", "package_pins_sha256",
    "partition_geometry_sha256", "extent_manifest_sha256", "prefix_sha256",
    "suffix_sha256", "extents", "manual_return", "debug_ncm",
})
EXTENT_KEYS = frozenset({
    "device", "carrier_offset", "length", "physical_offset",
})


class BootstrapError(ValueError):
    """Fail-closed bootstrap refusal with a stable machine reason."""

    def __init__(self, reason):
        self.reason = str(reason)
        super().__init__(self.reason)


def _require(condition, reason):
    if not condition:
        raise BootstrapError(reason)


def _sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1048576), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _regular_stat(path):
    path = Path(path)
    try:
        info = os.lstat(path)
    except OSError:
        raise BootstrapError("file_missing") from None
    _require(not stat.S_ISLNK(info.st_mode), "file_is_symlink")
    _require(stat.S_ISREG(info.st_mode), "file_not_regular")
    _require(info.st_nlink == 1, "file_link_count")
    return info


def _read_regular_bytes(path, limit, reason):
    path = Path(path)
    info = _regular_stat(path)
    _require(info.st_size <= limit, reason + "_size")
    try:
        return path.read_bytes()
    except OSError:
        raise BootstrapError(reason + "_read") from None


def _load_json_regular(path, limit, reason):
    raw = _read_regular_bytes(path, limit, reason)
    _require(len(raw) > 0, reason + "_empty")
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise BootstrapError(reason + "_invalid_json") from None
    return doc, raw


def _is_hex64(value):
    return (isinstance(value, str) and HEX64_RE.fullmatch(value) is not None
            and len(set(value)) > 1)


def _is_int(value):
    return type(value) is int


def _json_bytes(doc):
    return (json.dumps(doc, sort_keys=True, indent=2, ensure_ascii=False)
            + "\n").encode("utf-8")


def _canonical_json_bytes(doc):
    return (json.dumps(doc, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False) + "\n").encode("utf-8")


def _validate_member_name(name, reason):
    _require(isinstance(name, str) and name and "\x00" not in name
             and "\\" not in name and not name.startswith("/"),
             reason)
    posix = PurePosixPath(name)
    _require(str(posix) == name, reason)
    parts = name.split("/")
    _require(all(part not in ("", ".", "..") for part in parts), reason)
    return posix


def _verify_regular_chain(root, relative):
    current = Path(root)
    for part in relative.parts:
        current = current / part
        try:
            info = os.lstat(current)
        except OSError:
            raise BootstrapError("package_member_missing:" + str(relative)) \
                from None
        _require(not stat.S_ISLNK(info.st_mode),
                 "package_member_symlink:" + str(relative))
    return current


def verify_package(package_root):
    """Verify every PACKAGE-PINS.json member and required pin."""
    root = Path(package_root)
    _require(root.is_dir(), "package_root_missing")
    _require(not root.is_symlink(), "package_root_symlink")
    pins_path = root / PACKAGE_PINS_NAME
    pins, pins_raw = _load_json_regular(
        pins_path, MAX_PINS_BYTES, "package_pins")
    _require(isinstance(pins, dict) and pins, "package_pins_schema")
    _require(PACKAGE_PINS_NAME not in pins, "package_pins_self_pin")
    verified = {}
    for name, expected in pins.items():
        relative = _validate_member_name(name, "package_pin_path")
        _require(_is_hex64(expected), "package_pin_digest:" + name)
        target = _verify_regular_chain(root, relative)
        info = os.lstat(target)
        _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
                 "package_member_not_regular:" + name)
        actual = _sha256_file(target)
        _require(actual == expected, "package_pin_mismatch:" + name)
        verified[name] = actual
    for required in REQUIRED_PINS:
        _require(required in pins, "package_required_pin:" + required)
    return {
        "ok": True,
        "root": root,
        "pins": pins,
        "pins_count": len(pins),
        "pins_sha256": _sha256_bytes(pins_raw),
        "verified": verified,
    }


def _validate_timers(timers):
    _require(isinstance(timers, dict), "seed_timers_schema")
    _require(all(_is_int(value) for value in timers.values()),
             "seed_timers_type")
    _require(timers in (TIMERS_PUBLIC, TIMERS_RUNTIME), "seed_timers_value")
    return dict(timers)


def _validate_extent_manifest(extents, carrier_bytes):
    _require(isinstance(extents, list) and 1 <= len(extents) <= 4096,
             "carrier_extents")
    expected_offset = 0
    devices = set()
    physical = []
    for extent in extents:
        _require(isinstance(extent, dict)
                 and set(extent) == set(EXTENT_KEYS), "carrier_extent_fields")
        device = extent["device"]
        _require(isinstance(device, str)
                 and re.fullmatch(r"/dev/(?:block|dm-|mapper/)[A-Za-z0-9._/@:-]+",
                                  device) is not None
                 and ".." not in device, "carrier_extent_device")
        devices.add(device)
        offsets = (extent["carrier_offset"], extent["length"],
                   extent["physical_offset"])
        _require(all(_is_int(value) for value in offsets),
                 "carrier_extent_type")
        carrier_offset, length, physical_offset = offsets
        _require(carrier_offset >= 0 and length > 0
                 and physical_offset >= 0, "carrier_extent_range")
        _require(carrier_offset % 4096 == 0 and length % 4096 == 0
                 and physical_offset % 4096 == 0,
                 "carrier_extent_alignment")
        _require(carrier_offset == expected_offset,
                 "carrier_extent_order")
        expected_offset = carrier_offset + length
        _require(expected_offset <= carrier_bytes, "carrier_extent_bounds")
        physical.append((physical_offset, physical_offset + length))
    _require(len(devices) == 1, "carrier_extent_device_mixed")
    _require(expected_offset == carrier_bytes, "carrier_extent_coverage")
    physical.sort()
    for (_prev_start, prev_end), (next_start, _next_end) in zip(
            physical, physical[1:]):
        _require(next_start >= prev_end, "carrier_extent_overlap")
    return hashlib.sha256(json.dumps(
        extents, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def validate_carrier_descriptor(path, seed):
    """Validate an optional No-PC carrier descriptor against the seed."""
    descriptor_path = Path(path)
    descriptor, raw = _load_json_regular(
        descriptor_path, MAX_JSON_BYTES, "carrier_descriptor")
    _require(isinstance(descriptor, dict)
             and set(descriptor) == set(DESCRIPTOR_KEYS),
             "carrier_descriptor_fields")
    _require(_is_int(descriptor["schema"]) and descriptor["schema"] == 1
             and descriptor["kind"] in ("vivo-nopc-live", "baremetal-nopc-live"),
             "carrier_descriptor_identity")
    _require(isinstance(descriptor["run_marker"], str)
             and RUN_MARKER_RE.fullmatch(descriptor["run_marker"]) is not None,
             "carrier_descriptor_run_marker")
    for key in ("payload_sha256", "package_pins_sha256",
                "partition_geometry_sha256", "extent_manifest_sha256",
                "prefix_sha256", "suffix_sha256"):
        _require(_is_hex64(descriptor[key]),
                 "carrier_descriptor_sha:" + key)
    _require(descriptor["manual_return"] is True,
             "carrier_descriptor_manual_return")
    _require(type(descriptor["debug_ncm"]) is bool,
             "carrier_descriptor_debug_ncm")
    _require(_is_int(descriptor["carrier_bytes"])
             and descriptor["carrier_bytes"] > 0
             and _is_int(descriptor["payload_offset"])
             and descriptor["payload_offset"] >= 4096
             and descriptor["payload_offset"] % 4096 == 0
             and _is_int(descriptor["payload_bytes"])
             and descriptor["payload_bytes"] > 0,
             "carrier_descriptor_geometry")
    manifest_sha = _validate_extent_manifest(
        descriptor["extents"], descriptor["carrier_bytes"])
    _require(descriptor["extent_manifest_sha256"] == manifest_sha,
             "carrier_descriptor_extent_manifest")
    canonical = _canonical_json_bytes(descriptor)
    _require(seed["descriptor_sha256"] == _sha256_bytes(canonical),
             "seed_descriptor_sha256")
    for key in ("run_marker", "carrier_bytes", "payload_offset",
                "payload_bytes", "payload_sha256", "package_pins_sha256",
                "extent_manifest_sha256", "prefix_sha256", "suffix_sha256"):
        _require(seed[key] == descriptor[key],
                 "seed_descriptor_mismatch:" + key)
    return {
        "verified": True,
        "path": str(descriptor_path),
        "sha256": _sha256_bytes(raw),
        "device": descriptor["extents"][0]["device"],
        "extents": len(descriptor["extents"]),
        "persistent_ext4": {
            "mount": PERSIST_ROOT,
            "home": PERSIST_HOME,
            "overlay_upper": OVERLAY_UPPER,
            "overlay_work": OVERLAY_WORK,
        },
    }


def validate_seed(seed, package, package_root, manual_return=None):
    """Validate every field of the strict launch seed against package pins."""
    pins = package["pins"]
    _require(isinstance(seed, dict) and set(seed) == set(SEED_KEYS),
             "seed_fields")
    _require(_is_int(seed["schema"]) and seed["schema"] == 1
             and seed["kind"] in SEED_KINDS, "seed_identity")
    _require(isinstance(seed["run_marker"], str)
             and RUN_MARKER_RE.fullmatch(seed["run_marker"]) is not None,
             "seed_run_marker")
    epoch = seed["host_epoch_utc"]
    _require(_is_int(epoch) and HOST_EPOCH_MIN <= epoch <= HOST_EPOCH_MAX,
             "seed_host_epoch")
    _require(seed["manual_return"] is True, "seed_manual_return")
    _require(seed["session_trace"] is False, "seed_session_trace")
    _require(type(seed["debug_ncm"]) is bool, "seed_debug_ncm")
    timers = _validate_timers(seed["timers"])
    prepared = seed["prepared_sha256"]
    _require(isinstance(prepared, dict)
             and set(prepared) == set(PREPARED_KEYS),
             "seed_prepared_fields")
    for key in PREPARED_KEYS:
        _require(_is_hex64(prepared[key]), "seed_prepared_sha:" + key)
    _require(isinstance(seed["guard_report"], dict),
             "seed_guard_report")
    for key in ("original_init_sha256", "original_safe_return_sha256",
                "descriptor_sha256", "payload_sha256",
                "package_pins_sha256", "extent_manifest_sha256",
                "prefix_sha256", "suffix_sha256"):
        _require(_is_hex64(seed[key]), "seed_sha:" + key)
    _require(seed["package_pins_sha256"] == package["pins_sha256"],
             "seed_package_pins_sha256")
    _require(seed["original_init_sha256"] == pins["original-init"],
             "seed_original_init_pin")
    if "original-safe-return-android" in pins:
        _require(seed["original_safe_return_sha256"]
                 == pins["original-safe-return-android"],
                 "seed_safe_return_pin")
    carrier_bytes = seed["carrier_bytes"]
    payload_offset = seed["payload_offset"]
    payload_bytes = seed["payload_bytes"]
    _require(_is_int(carrier_bytes) and 0 < carrier_bytes <= 536870912,
             "seed_carrier_bytes")
    _require(_is_int(payload_offset) and payload_offset >= 4096
             and payload_offset % 4096 == 0,
             "seed_payload_offset")
    _require(_is_int(payload_bytes) and payload_bytes > 0,
             "seed_payload_bytes")
    _require(payload_offset + payload_bytes <= carrier_bytes,
             "seed_payload_bounds")
    effective_manual = True
    if manual_return is not None:
        _require(manual_return is True, "manual_return_required")
        effective_manual = True
    _require(effective_manual is True, "manual_return_required")
    return {
        "ok": True,
        "kind": seed["kind"],
        "run_marker": seed["run_marker"],
        "host_epoch_utc": epoch,
        "host_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                  time.gmtime(epoch)),
        "timezone": TIMEZONE,
        "manual_return": effective_manual,
        "session_trace": False,
        "timers": timers,
        "carrier": {
            "carrier_bytes": carrier_bytes,
            "payload_offset": payload_offset,
            "payload_bytes": payload_bytes,
            "payload_sha256": seed["payload_sha256"],
            "extent_manifest_sha256": seed["extent_manifest_sha256"],
            "prefix_sha256": seed["prefix_sha256"],
            "suffix_sha256": seed["suffix_sha256"],
            "persistent_ext4": {
                "mount": PERSIST_ROOT,
                "home": PERSIST_HOME,
                "overlay_upper": OVERLAY_UPPER,
                "overlay_work": OVERLAY_WORK,
            },
        },
        "original_init_sha256": seed["original_init_sha256"],
        "original_safe_return_sha256":
            seed["original_safe_return_sha256"],
        "descriptor_sha256": seed["descriptor_sha256"],
        "prepared_sha256": dict(prepared),
        "guard_report": seed["guard_report"],
    }


def bind_boot_id(boot_id_path=None, plan_mode=False):
    """Read and validate the kernel boot id, returning its sha16 binding."""
    explicit = boot_id_path is not None
    path = (Path(boot_id_path) if explicit
            else Path("/proc/sys/kernel/random/boot_id"))
    try:
        available = path.is_file() and not path.is_symlink()
    except OSError:
        available = False
    if not available:
        if explicit:
            raise BootstrapError("boot_id_missing")
        if plan_mode and not sys.platform.startswith("linux"):
            return {
                "verified": False,
                "source": "host-plan-placeholder",
                "reason": "boot_id_unavailable_on_host",
                "boot_sha16":
                    _sha256_bytes(b"baremetal-stage2-host-plan")[:16],
            }
        raise BootstrapError("boot_id_missing")
    info = _regular_stat(path)
    _require(info.st_size <= 128, "boot_id_size")
    raw = path.read_bytes()
    try:
        text = raw.decode("ascii").strip()
    except UnicodeDecodeError:
        raise BootstrapError("boot_id_format") from None
    _require(BOOT_ID_RE.fullmatch(text) is not None, "boot_id_format")
    compact = text.replace("-", "")
    _require(any(ch != "0" for ch in compact), "boot_id_zero")
    return {
        "verified": True,
        "source": "file" if explicit else "proc",
        "boot_sha16": _sha256_bytes(text.encode("ascii"))[:16],
    }


def parse_manual_return(value):
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    lowered = str(value).strip().lower()
    if lowered in ("1", "true", "yes", "on"):
        return True
    if lowered in ("0", "false", "no", "off"):
        return False
    raise BootstrapError("manual_return_invalid")


def find_stage2_module(package_root):
    root = Path(package_root)
    candidates = (
        root / "core" / "stage2" / "native_local_stage2.py",
        root / "native_local_stage2.py",
    )
    for candidate in candidates:
        try:
            info = os.lstat(candidate)
        except OSError:
            continue
        if stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode):
            return candidate
    raise BootstrapError("stage2_module_missing")


def build_launch_record(seed_info, boot_info, seed_sha256, package):
    return {
        "schema": 1,
        "kind": "bml-stage2-launch",
        "run_marker": seed_info["run_marker"],
        "boot_sha16": boot_info["boot_sha16"],
        "manual_return": seed_info["manual_return"],
        "session_trace": False,
        "host_epoch_utc": seed_info["host_epoch_utc"],
        "timezone": seed_info["timezone"],
        "timers": seed_info["timers"],
        "seed_sha256": seed_sha256,
        "package_pins_sha256": package["pins_sha256"],
        "original_init_sha256": seed_info["original_init_sha256"],
        "original_safe_return_sha256":
            seed_info["original_safe_return_sha256"],
    }


def lock_path_for(runtime_dir, run_marker, boot_sha16):
    name = "bml-stage2-%s-%s" % (run_marker, boot_sha16)
    clean = name.replace("/", "_")
    return Path(runtime_dir) / clean


def _write_atomic(path, data, mode=0o644):
    path = Path(path)
    temp = path.with_name("." + path.name + ".tmp."
                          + os.urandom(4).hex())
    try:
        with temp.open("xb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(temp, mode)
        except OSError:
            pass
        os.replace(temp, path)
    finally:
        try:
            if temp.exists():
                temp.unlink()
        except OSError:
            pass


def plan_bootstrap(package_root, seed_path, carrier_json=None,
                   boot_id_file=None, mode="check_plan",
                   manual_return=None):
    """Run the complete read-only validation and return the launch plan."""
    package = verify_package(package_root)
    root = package["root"]
    stage2_path = find_stage2_module(root)
    seed_raw = None
    seed_info = None
    carrier_info = {"verified": False, "present": False}
    if seed_path is not None:
        seed, seed_raw = _load_json_regular(
            seed_path, MAX_JSON_BYTES, "launch_seed")
        seed_info = validate_seed(
            seed, package, root, manual_return=manual_return)
        if carrier_json is not None:
            carrier_info = validate_carrier_descriptor(carrier_json, seed)
        else:
            default_descriptor = Path("/nopc/carrier.json")
            if default_descriptor.is_file() and not default_descriptor.is_symlink():
                carrier_info = validate_carrier_descriptor(
                    default_descriptor, seed)
            else:
                carrier_info = {
                    "verified": False,
                    "present": False,
                    "persistent_ext4":
                        seed_info["carrier"]["persistent_ext4"],
                }
        boot_info = bind_boot_id(boot_id_file, plan_mode=True)
        host_sha16 = _sha256_bytes(seed_raw)
        launch_record = build_launch_record(
            seed_info, boot_info, host_sha16, package)
        lock_path = lock_path_for(
            "/run", seed_info["run_marker"], boot_info["boot_sha16"])
    else:
        _require(mode in ("check_plan", "dry_run"), "local_seed_required")
        boot_info = bind_boot_id(boot_id_file, plan_mode=True)
        host_sha16 = None
        launch_record = None
        lock_path = None
    stage2_argv = [
        sys.executable, "-B", str(stage2_path),
        "--check-plan" if mode == "check_plan" else "--dry-run",
        "--package-root", str(root),
    ]
    if seed_info is not None:
        stage2_argv.extend([
            "--run-marker", seed_info["run_marker"],
            "--boot-sha16", boot_info["boot_sha16"],
            "--manual-return",
            "1" if seed_info["manual_return"] else "0",
        ])
    return {
        "schema": 1,
        "ok": True,
        "mode": mode,
        "host_only": True,
        "device_actions": 0,
        "live_test_passed": False,
        "activation_released": False,
        "package": {
            "root": str(root),
            "verified": True,
            "pins_count": package["pins_count"],
            "pins_sha256": package["pins_sha256"],
            "has_bml_bootstrap": "bml_bootstrap.py" in package["pins"],
            "has_python_bin": "python" in package["pins"],
            "has_original_init": "original-init" in package["pins"],
            "has_native_stage2":
                "core/stage2/native_local_stage2.py" in package["pins"],
        },
        "seed": None if seed_info is None else {
            "verified": True,
            "sha256": host_sha16,
            **seed_info,
        },
        "boot": boot_info,
        "carrier": carrier_info,
        "launch": {
            "path": str(root / LAUNCH_NAME),
            "exists": (root / LAUNCH_NAME).exists(),
            "record": launch_record,
            "manual_return": (None if seed_info is None
                              else seed_info["manual_return"]),
            "timezone": TIMEZONE,
        },
        "lock": {
            "path": str(lock_path) if lock_path is not None else None,
            "held": False,
            "exists": (lock_path.exists()
                       if lock_path is not None else False),
        },
        "stage2": {
            "module": str(stage2_path),
            "argv": stage2_argv,
        },
        "steps": [
            "verify_package_pins",
            "parse_launch_seed",
            "validate_seed_binding",
            "verify_carrier_descriptor",
            "bind_boot_id",
            "resolve_persistent_ext4",
            "seed_clock_timezone",
            "acquire_reentry_lock",
            "write_bound_launch_record",
            "launch_native_local_stage2",
        ],
    }


def _clean_env():
    env = dict(os.environ)
    for key in ("PYTHONHOME", "PYTHONPATH", "LD_PRELOAD", "LD_LIBRARY_PATH"):
        env.pop(key, None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def execute_local_seed(package_root, seed_path, carrier_json=None,
                       boot_id_file=None, manual_return=None,
                       runtime_dir="/run", live_override=False):
    """Bind the native boot and launch Stage 2 (live device only)."""
    _require(live_override, "live_mode_required")
    _require(sys.platform.startswith("linux"), "linux_required")
    _require(os.geteuid() == 0, "root_required")
    package = verify_package(package_root)
    root = package["root"]
    stage2_path = find_stage2_module(root)
    seed, seed_raw = _load_json_regular(
        seed_path, MAX_JSON_BYTES, "launch_seed")
    seed_info = validate_seed(
        seed, package, root, manual_return=manual_return)
    if carrier_json is not None:
        carrier_info = validate_carrier_descriptor(carrier_json, seed)
    else:
        default_descriptor = Path("/nopc/carrier.json")
        if default_descriptor.is_file() and not default_descriptor.is_symlink():
            carrier_info = validate_carrier_descriptor(
                default_descriptor, seed)
        else:
            carrier_info = {"verified": False, "present": False}
    _require(seed_path is not None, "launch_seed_required")
    # Re-resolve the seed path as an absolute regular file for hashing.
    _regular_stat(seed_path)
    boot_info = bind_boot_id(boot_id_file, plan_mode=False)
    lock_path = lock_path_for(
        runtime_dir, seed_info["run_marker"], boot_info["boot_sha16"])
    _require(not os.path.lexists(lock_path), "reentry_lock_exists")
    try:
        os.mkdir(lock_path, 0o700)
    except FileExistsError:
        raise BootstrapError("reentry_lock_exists") from None
    except OSError:
        raise BootstrapError("reentry_lock_failed") from None
    launch_record = build_launch_record(
        seed_info, boot_info, _sha256_bytes(seed_raw), package)
    launch_bytes = (json.dumps(launch_record, sort_keys=True,
                               separators=(",", ":"), ensure_ascii=False)
                    + "\n").encode("utf-8")
    launch_path = root / LAUNCH_NAME
    if os.path.lexists(launch_path):
        raise BootstrapError("launch_record_exists")
    try:
        descriptor = os.open(
            launch_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0),
            0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(launch_bytes)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(launch_path, 0o600)
    except OSError:
        raise BootstrapError("launch_record_write_failed") from None
    _require(_sha256_file(launch_path) == _sha256_bytes(launch_bytes),
             "launch_record_readback")
    # Bind the new launch record into the package pins and read it back.
    new_pins = dict(package["pins"])
    new_pins[LAUNCH_NAME] = _sha256_bytes(launch_bytes)
    pins_path = root / PACKAGE_PINS_NAME
    _write_atomic(pins_path, _json_bytes(new_pins), 0o644)
    _require(_sha256_file(pins_path) == _sha256_bytes(_json_bytes(new_pins)),
             "package_pins_readback")
    argv = [
        sys.executable, "-B", str(stage2_path),
        "--live",
        "--package-root", str(root),
        "--launch-json", str(launch_path),
        "--run-marker", seed_info["run_marker"],
        "--boot-sha16", boot_info["boot_sha16"],
        "--manual-return",
        "1" if seed_info["manual_return"] else "0",
    ]
    try:
        completed = subprocess.run(
            argv, stdin=subprocess.DEVNULL, env=_clean_env(),
            timeout=None, check=False)
    except (OSError, subprocess.SubprocessError):
        raise BootstrapError("stage2_launch_failed") from None
    return {
        "ok": completed.returncode == 0,
        "mode": "live",
        "device_actions": 1,
        "run_marker": seed_info["run_marker"],
        "boot_sha16": boot_info["boot_sha16"],
        "carrier": carrier_info,
        "launch": {
            "path": str(launch_path),
            "record": launch_record,
            "pins_sha256": _sha256_file(pins_path),
        },
        "lock": {"path": str(lock_path), "held": True},
        "stage2": {"module": str(stage2_path), "argv": argv,
                   "returncode": completed.returncode},
    }


def _build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--check-plan", action="store_true",
                       help="read-only validation and launch plan")
    modes.add_argument("--dry-run", action="store_true",
                       help="alias for read-only planning")
    modes.add_argument("--live", action="store_true",
                       help="execute on the native device")
    parser.add_argument("--local-seed", type=Path, default=None,
                        help="path to the strict launch-seed.json")
    parser.add_argument("--package-root", type=Path, default=None,
                        help="extracted bml-package directory")
    parser.add_argument("--carrier-json", type=Path, default=None,
                        help="optional No-PC carrier descriptor")
    parser.add_argument("--boot-id-file", type=Path, default=None,
                        help="override /proc/sys/kernel/random/boot_id")
    parser.add_argument("--runtime-dir", default="/run",
                        help="directory for the once-only lock")
    parser.add_argument("--manual-return", nargs="?", const="1",
                        default=None,
                        help="explicit manual-return mode (default: seed)")
    return parser


def main(argv=None):
    args = _build_parser().parse_args(argv)
    package_root = (args.package_root if args.package_root is not None
                    else Path(__file__).resolve().parent)
    try:
        manual = parse_manual_return(args.manual_return)
        if args.live or (not args.check_plan and not args.dry_run
                         and args.local_seed is not None):
            _require(args.local_seed is not None, "local_seed_required")
            result = execute_local_seed(
                package_root, args.local_seed,
                carrier_json=args.carrier_json,
                boot_id_file=args.boot_id_file,
                manual_return=manual,
                runtime_dir=args.runtime_dir,
                live_override=True)
        else:
            mode = "dry_run" if args.dry_run else "check_plan"
            result = plan_bootstrap(
                package_root, args.local_seed,
                carrier_json=args.carrier_json,
                boot_id_file=args.boot_id_file,
                mode=mode, manual_return=manual)
        print(json.dumps(result, sort_keys=True, allow_nan=False))
        return 0 if result.get("ok") else 2
    except (BootstrapError, OSError, ValueError, KeyError, TypeError,
            subprocess.SubprocessError) as exc:
        reason = getattr(exc, "reason", None) or type(exc).__name__
        print("REFUSED: " + str(reason), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
