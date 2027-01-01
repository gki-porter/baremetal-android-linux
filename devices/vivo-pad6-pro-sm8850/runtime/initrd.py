"""Local launch seed generation and pure-Python newc/gzip daily initrd builder."""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
import stat
import sys
import time
from pathlib import Path, PurePosixPath

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import kgsl
import storage

DEFAULT_STORAGE_HELPERS_DIR = (
    _HERE.parents[2] / "core" / "initrd" / "storage-helpers")


MAX_COMPRESSED_INITRD = 8_728_348
MAX_UNCOMPRESSED_INITRD = 33_554_432
FORBIDDEN_MEMBERS = {
    "usr/bin/python3.14",
    "/usr/bin/python3.14",
    "p1/python",
    "m4-daily-overlay.tar.gz",
    "start-kde-session-m3.sh",
    "m4-safe-return-android",
}
NOPC_MEMBERS = (
    "carrier.json", "launch-seed.json", "local-bootstrap.sh", "READY",
)
DIAG_OBS_MEMBER = "nopc/DIAG_OBS"
DIAG_OBS_CONTENT = b"NOPC-DIAG-OBS v1\n"
DIAG_CPU_ONLINE_BLOCK = (
    b"nopc_online_big() {\n"
    b"    test -e /nopc/carrier.json || return 0\n"
    b"\n"
    b"    IFS= read -r hp_cmd < /proc/cmdline || return 1\n"
    b'    case " $hp_cmd " in\n'
    b'        *" maxcpus=6 "*) ;;\n'
    b"        *) return 0 ;;\n"
    b"    esac\n"
    b"\n"
    b"    hp_dir=/sys/devices/system/cpu\n"
    b"\n"
    b'    read -r hp_present < "$hp_dir/present" || return 1\n'
    b'    read -r hp_mask < "$hp_dir/online" || return 1\n'
    b"\n"
    b'    test "$hp_present/$hp_mask" = "0-7/0-5" ||\n'
    b"        return 1\n"
    b"\n"
    b"    for hp_n in 6 7; do\n"
    b"        hp_file=$hp_dir/cpu$hp_n/online\n"
    b"\n"
    b'        test -w "$hp_file" || return 1\n'
    b"        printf '1\\n' > \"$hp_file\" || return 1\n"
    b"\n"
    b'        read -r hp_mask < "$hp_dir/online" ||\n'
    b"            return 1\n"
    b"\n"
    b'        test "$hp_mask" = "0-$hp_n" ||\n'
    b"            return 1\n"
    b"    done\n"
    b"\n"
    b"    printf 'NOPC_CPU_ONLINE 0-5 -> 0-7\\n' \\\n"
    b"        > /dev/kmsg || :\n"
    b"    printf 'NOPC_CPU_ONLINE 0-5 -> 0-7\\n' \\\n"
    b"        >> /probe.log 2>/dev/null || :\n"
    b"}\n"
    b"\n"
    b"nopc_online_big || {\n"
    b"    printf 'NOPC_CPU_ONLINE failed\\n' \\\n"
    b"        > /dev/kmsg || :\n"
    b"    printf 'NOPC_CPU_ONLINE failed\\n' \\\n"
    b"        >> /probe.log 2>/dev/null || :\n"
    b"}\n"
    b"\n"
    b"unset hp_cmd\n"
)
LOCAL_BOOTSTRAP_CPU_ONLINE_BLOCK = (
    b"nopc_online_big() {\n"
    b"    _hp_cmd=\n"
    b"    IFS= read -r _hp_cmd < /proc/cmdline 2>/dev/null || :\n"
    b"    [ -n \"$_hp_cmd\" ] || return 0\n"
    b'    case " $_hp_cmd " in\n'
    b'        *" maxcpus=6 "*) ;;\n'
    b"        *) return 0 ;;\n"
    b"    esac\n"
    b"    _hp_dir=/sys/devices/system/cpu\n"
    b"    _hp_mask=\n"
    b'    IFS= read -r _hp_mask < "$_hp_dir/online" 2>/dev/null || :\n'
    b'    case "$_hp_mask" in\n'
    b'        "0-7") return 0 ;;\n'
    b'        "0-5") ;;\n'
    b"        *) return 0 ;;\n"
    b"    esac\n"
    b"    for _hp_n in 6 7; do\n"
    b'        _hp_file=$_hp_dir/cpu$_hp_n/online\n'
    b'        [ -w "$_hp_file" ] || return 0\n'
    b'        printf \'1\\n\' > "$_hp_file" || return 0\n'
    b"    done\n"
    b"    printf 'NOPC_CPU_ONLINE 0-5 -> 0-7\\n' > /dev/kmsg 2>/dev/null || :\n"
    b"    printf 'NOPC_CPU_ONLINE 0-5 -> 0-7\\n' >> /probe.log 2>/dev/null || :\n"
    b"    return 0\n"
    b"}\n"
    b"nopc_online_big || true\n"
)
FIX736_DESCRIPTOR_KEYS = frozenset({
    "schema", "kind", "run_marker", "carrier_bytes", "payload_offset",
    "payload_bytes", "payload_sha256", "package_pins_sha256",
    "partition_geometry_sha256", "extent_manifest_sha256", "prefix_sha256",
    "suffix_sha256", "extents", "manual_return", "debug_ncm",
})
FIX736_EXTENT_KEYS = frozenset({
    "device", "carrier_offset", "length", "physical_offset",
})
FIX736_SEED_KEYS = frozenset({
    "schema", "kind", "run_marker", "host_epoch_utc", "manual_return",
    "session_trace", "debug_ncm", "timers", "prepared_sha256",
    "guard_report", "original_init_sha256", "original_safe_return_sha256",
    "descriptor_sha256", "carrier_bytes", "payload_offset", "payload_bytes",
    "payload_sha256", "package_pins_sha256", "extent_manifest_sha256",
    "prefix_sha256", "suffix_sha256",
})
FIX736_TIMERS = {
    "cutoff": 1400, "session": 1450, "stable": 600,
    "child_deadline_up": 1450, "soft": 2280, "hard": 2400,
}
FIX736_PREPARED_KEYS = frozenset({
    "initrd", "manifest", "view", "expected", "guard_report",
})
FIX736_DESCRIPTOR_DEVICE = "/dev/block/sda29"
FIX736_DEVICE_RE = re.compile(r"/dev/(?:block|dm-|mapper/)[A-Za-z0-9._/@:-]+")
FIX736_RUN_MARKER_RE = re.compile(r"[A-Za-z0-9_-]{1,40}")
FIX736_CARRIER_BYTES = 64 * 1024 ** 2
FIX736_PAYLOAD_OFFSET = 1024 ** 2
FIX736_PAYLOAD_LIMIT = FIX736_CARRIER_BYTES - 2 * 1024 ** 2
FIX736_PACKAGE_PINS_MEMBER = "bml-package/PACKAGE-PINS.json"
FIX736_SAFE_RETURN_SHA256 = (
    "02758e97f438513f07b6ef9c70af028d9ef27e0c1ef1fe00b59501253c0a76b1")
FIX736_HOST_EPOCH_MIN = 1577836800
FIX736_HOST_EPOCH_MAX = 4102444800
DEFAULT_LOCAL_BOOTSTRAP = b"""#!/bin/sh
set -eu
# Native local bootstrap entry (invoked from Stage 1 local mode).
PKG=/opt/baremetal-nopc
SEED=/nopc/launch-seed.json
ONCE=/tmp/.native-launch-once/started
test -s "$SEED" || { echo "NOPC_SEED_MISSING" >&2; exit 2; }
test -x "$PKG/python" || { echo "NOPC_PYTHON_MISSING" >&2; exit 2; }
mkdir -p /tmp/.native-launch-once
if test -e "$ONCE"; then
    echo "NOPC_ONCE_ALREADY_STARTED"
    exit 0
fi
: > "$ONCE"
exec "$PKG/python" "$PKG/nopc_bootstrap.py" --local-seed "$SEED"
"""


class InitrdError(RuntimeError):
    pass


def validate_nopc_descriptor(descriptor):
    """Validate the Android-side FIEMAP descriptor (storage.py schema)."""
    return storage.validate_carrier_descriptor(descriptor)


def _require(condition, reason):
    if not condition:
        raise InitrdError(reason)


def validate_candidate_dtb_initrd(dtb, compressed_initrd_bytes):
    """Verify the final candidate DTB initrd window covers the compressed image."""
    _require(type(compressed_initrd_bytes) is int and compressed_initrd_bytes > 0,
             "compressed_initrd_bytes_invalid")
    _require(compressed_initrd_bytes <= MAX_COMPRESSED_INITRD,
             "initrd_compressed_capacity_exceeded")
    try:
        bounds = kgsl.validate_candidate_dtb_bounds(
            dtb, compressed_initrd_bytes)
    except kgsl.KgslError as exc:
        raise InitrdError(str(exc)) from exc
    _require(bounds["initrd_start"] == kgsl.DTB_INITRD_START,
             "dtb_initrd_start_mismatch")
    _require(0 < compressed_initrd_bytes <= bounds["initrd_capacity"]
             <= kgsl.DTB_INITRD_CAPACITY_LIMIT,
             "dtb_initrd_capacity_bounds")
    return bounds


def _digest_bytes(data):
    return hashlib.sha256(data).hexdigest()


def _encoded(doc):
    return (json.dumps(doc, sort_keys=True, separators=(",", ":"))
            + "\n").encode("utf-8")


def _is_hex(value, length):
    return isinstance(value, str) and re.fullmatch(
        "[0-9a-f]{%d}" % length, value) is not None


def _is_fix736_hex64(value):
    return _is_hex(value, 64) and len(set(value)) > 1


def _require_fix736_hex64(value, reason):
    _require(_is_fix736_hex64(value), reason)
    return value


def fix736_extent_manifest_sha256(extents):
    """Exact canonical hash required by nopc_bootstrap.py."""
    canonical = json.dumps(extents, sort_keys=True, separators=(",", ":"))
    return _digest_bytes(canonical.encode("utf-8"))


def validate_native_descriptor(descriptor):
    """Strict mirror of FIX736 _nopc_validate_descriptor for /nopc/carrier.json."""
    _require(isinstance(descriptor, dict), "native_descriptor_object")
    _require(set(descriptor) == FIX736_DESCRIPTOR_KEYS,
             "native_descriptor_fields")
    _require(type(descriptor["schema"]) is int
             and descriptor["schema"] == 1
             and descriptor["kind"] == "vivo-nopc-live",
             "native_descriptor_identity")
    run_marker = descriptor["run_marker"]
    _require(isinstance(run_marker, str)
             and FIX736_RUN_MARKER_RE.fullmatch(run_marker) is not None,
             "native_descriptor_run_marker")
    _require(type(descriptor["carrier_bytes"]) is int
             and descriptor["carrier_bytes"] == FIX736_CARRIER_BYTES,
             "native_descriptor_carrier_bytes")
    _require(type(descriptor["payload_offset"]) is int
             and descriptor["payload_offset"] == FIX736_PAYLOAD_OFFSET,
             "native_descriptor_payload_offset")
    payload_bytes = descriptor["payload_bytes"]
    _require(type(payload_bytes) is int
             and 0 < payload_bytes <= FIX736_PAYLOAD_LIMIT,
             "native_descriptor_payload_bytes")
    for key in ("payload_sha256", "package_pins_sha256",
                "partition_geometry_sha256", "extent_manifest_sha256",
                "prefix_sha256", "suffix_sha256"):
        _require_fix736_hex64(descriptor[key],
                              "native_descriptor_sha:" + key)
    _require(descriptor["manual_return"] is True,
             "native_descriptor_manual_return")
    _require(descriptor["debug_ncm"] is False,
             "native_descriptor_debug_ncm")
    extents = descriptor["extents"]
    _require(isinstance(extents, list) and 1 <= len(extents) <= 4096,
             "native_descriptor_extents")
    expected = 0
    devices = set()
    physical = []
    for extent in extents:
        _require(isinstance(extent, dict)
                 and set(extent) == FIX736_EXTENT_KEYS,
                 "native_extent_fields")
        device = extent["device"]
        _require(isinstance(device, str)
                 and FIX736_DEVICE_RE.fullmatch(device) is not None
                 and ".." not in device,
                 "native_extent_device")
        devices.add(device)
        coff, length, poff = (extent["carrier_offset"], extent["length"],
                              extent["physical_offset"])
        _require(all(type(v) is int for v in (coff, length, poff))
                 and coff >= 0 and length > 0 and poff >= 0,
                 "native_extent_range")
        _require(coff % 4096 == 0 and length % 4096 == 0
                 and poff % 4096 == 0, "native_extent_alignment")
        _require(coff == expected, "native_extent_overlap_or_gap")
        expected = coff + length
        _require(expected <= FIX736_CARRIER_BYTES,
                 "native_extent_bounds")
        physical.append((poff, poff + length))
    _require(len(devices) == 1, "native_extent_device_mixed")
    _require(expected == FIX736_CARRIER_BYTES, "native_extent_coverage")
    physical.sort()
    for (_start, prev_end), (next_start, _end) in zip(
            physical, physical[1:]):
        _require(next_start >= prev_end, "native_extent_physical_overlap")
    _require(descriptor["extent_manifest_sha256"]
             == fix736_extent_manifest_sha256(extents),
             "native_extent_manifest_sha256")
    return descriptor


def translate_descriptor(descriptor,
                         device=FIX736_DESCRIPTOR_DEVICE):
    """Translate verified Android FIEMAP descriptor into FIX736 native schema."""
    validate_nopc_descriptor(descriptor)
    _require(isinstance(device, str)
             and FIX736_DEVICE_RE.fullmatch(device) is not None
             and ".." not in device,
             "native_descriptor_device")
    extents = [{
        "device": device,
        "carrier_offset": extent["logical"],
        "physical_offset": extent["physical"],
        "length": extent["length"],
    } for extent in descriptor["extents"]]
    native = dict(descriptor)
    native["extents"] = extents
    native["extent_manifest_sha256"] = (
        fix736_extent_manifest_sha256(extents))
    validate_native_descriptor(native)
    return native


def canonical_descriptor_bytes(native_descriptor):
    validate_native_descriptor(native_descriptor)
    return _encoded(native_descriptor)


def parse_package_pins(pins_bytes):
    _require(isinstance(pins_bytes, (bytes, bytearray)),
             "package_pins_bytes")
    try:
        pins = json.loads(bytes(pins_bytes).decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise InitrdError("package_pins_invalid")
    _require(isinstance(pins, dict) and pins, "package_pins_invalid")
    for name, digest in pins.items():
        _require(isinstance(name, str) and _is_fix736_hex64(digest),
                 "package_pins_invalid")
    return pins


def package_pins_from_tar(tar_path):
    data = storage._tar_member_bytes(tar_path, FIX736_PACKAGE_PINS_MEMBER)
    parse_package_pins(data)
    return data


def build_prepared_sha256(prepared_dir, prepared_initrd, guard_report):
    """Hash the exact prepared M3 assets and guard report bound in the seed."""
    prepared_dir = Path(prepared_dir)
    _require(prepared_dir.is_dir(), "prepared_dir_missing")
    digests = {}
    for key, filename in (
        ("manifest", "manifest.json"),
        ("view", "bounded-view.json"),
        ("expected", "m3-verify.json"),
    ):
        source = prepared_dir / filename
        _require(source.is_file(), "prepared_asset_missing:" + filename)
        digests[key] = _digest_bytes(source.read_bytes())
    _require(prepared_initrd is not None
             and Path(prepared_initrd).is_file(),
             "prepared_initrd_missing")
    digests["initrd"] = _digest_bytes(Path(prepared_initrd).read_bytes())
    _require(isinstance(guard_report, dict),
             "prepared_guard_report_invalid")
    guard_bytes = json.dumps(
        guard_report, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digests["guard_report"] = _digest_bytes(guard_bytes)
    for key in FIX736_PREPARED_KEYS:
        _require_fix736_hex64(digests.get(key),
                              "prepared_sha256:" + key)
    return digests


def unpack_newc_gzip_bytes(blob):
    try:
        raw = gzip.decompress(blob)
    except (OSError, ValueError):
        raise InitrdError("bad_initrd_gzip")
    if len(raw) > MAX_UNCOMPRESSED_INITRD:
        raise InitrdError("initrd_uncompressed_capacity_exceeded")
    rows = []
    pos = 0
    while pos + 110 <= len(raw):
        head = raw[pos:pos + 110]
        if head[:6] != b"070701":
            raise InitrdError("bad_cpio_magic")
        try:
            fields = [int(head[6 + index * 8:14 + index * 8], 16)
                      for index in range(13)]
        except ValueError:
            raise InitrdError("bad_cpio_header")
        size, namesize = fields[6], fields[11]
        if namesize < 1:
            raise InitrdError("bad_cpio_name")
        pos += 110
        if pos + namesize > len(raw):
            raise InitrdError("truncated_cpio_name")
        name_bytes = raw[pos:pos + namesize]
        if name_bytes[-1:] != b"\x00":
            raise InitrdError("bad_cpio_name")
        name = name_bytes[:-1].decode("utf-8", "surrogateescape")
        pos = (pos + namesize + 3) & ~3
        if pos + size > len(raw):
            raise InitrdError("truncated_cpio_body")
        data = raw[pos:pos + size]
        pos = (pos + size + 3) & ~3
        if name == "TRAILER!!!":
            if size != 0:
                raise InitrdError("bad_cpio_trailer")
            break
        rows.append((name, data, fields))
    if not rows:
        raise InitrdError("empty_cpio")
    return rows, raw


def unpack_newc_gzip(path):
    return unpack_newc_gzip_bytes(Path(path).read_bytes())


def pack_newc_rows(rows):
    out = bytearray()
    items = list(rows) + [("TRAILER!!!", b"", [0] * 13)]
    for name, data, fields in items:
        fields = list(fields)
        while len(fields) < 13:
            fields.append(0)
        fields[6] = len(data)
        fields[11] = len(name.encode("utf-8")) + 1
        out += b"070701"
        out += b"".join(("%08x" % value).encode("ascii") for value in fields[:13])
        out += name.encode("utf-8") + b"\x00"
        out += b"\x00" * ((-len(out)) % 4)
        out += data
        out += b"\x00" * ((-len(out)) % 4)
    return bytes(out)


def _stage1_replace_once(init, old, new, label):
    old_bytes, new_bytes = old.encode("utf-8"), new.encode("utf-8")
    if init.count(old_bytes) != 1:
        raise InitrdError("stage1_optionb_anchor_" + label)
    return init.replace(old_bytes, new_bytes, 1)


def _stage1_optionb_init(init):
    out = _stage1_replace_once(
        init,
        '                    if test "$streamed" = "8" || test "$streamed" = "15"; then\n'
        '                        echo "NOPC_PMSG USB_HARD_REBIND_SSUSB streamed=$streamed" > /dev/pmsg0 2>/dev/null || true\n'
        '                        echo a600000.ssusb > /sys/bus/platform/drivers/msm-dwc3/unbind 2>/dev/null || true\n'
        '                        sleep 1\n'
        '                        echo a600000.ssusb > /sys/bus/platform/drivers/msm-dwc3/bind 2>/dev/null || true\n'
        '                        sleep 1\n'
        '                    fi\n',
        '                    if test "$streamed" = "8" || test "$streamed" = "15"; then\n'
        '                        echo "NOPC_PMSG USB_HARD_REBIND_SKIPPED streamed=$streamed reason=platform_driver_unbind_disabled" > /dev/pmsg0 2>/dev/null || true\n'
        '                    fi\n',
        "hard_rebind",
    )
    out = _stage1_replace_once(
        out,
        '                    echo "$stream_udc" > "$g/UDC" 2>/dev/null\n'
        '                    rebind_rc=$?\n',
        '                    rebind_rc=1\n'
        '                    rebind_i=0\n'
        '                    while test "$rebind_i" -lt 3; do\n'
        '                        echo "$stream_udc" > "$g/UDC" 2>/dev/null\n'
        '                        rebind_rc=$?\n'
        '                        test "$rebind_rc" = 0 && break\n'
        '                        rebind_i=$((rebind_i + 1))\n'
        '                        usleep 500000 2>/dev/null || sleep 1\n'
        '                    done\n',
        "configfs_retry",
    )
    out = _stage1_replace_once(
        out,
        '                    echo "NOPC_PMSG USB_SOFT_REBIND_DONE streamed=$streamed unbind_rc=$unbind_rc rebind_rc=$rebind_rc state=$(cat "$g/UDC" 2>/dev/null)" > /dev/pmsg0 2>/dev/null || true\n',
        '                    echo "NOPC_PMSG USB_SOFT_REBIND_DONE streamed=$streamed unbind_rc=$unbind_rc rebind_rc=$rebind_rc retry=$rebind_i hard_rebind=disabled state=$(cat "$g/UDC" 2>/dev/null)" > /dev/pmsg0 2>/dev/null || true\n',
        "soft_rebind_done",
    )
    out = _stage1_replace_once(
        out,
        'finish() { echo "STOP sleep=$1"; if test "$pmsg_ready" = 1; then pmsg_checkpoint "finish-$1"; fi; dmesg; sleep "$1"; reboot -f; while true; do sleep 60; done; }\n',
        'finish() { echo "STOP sleep=$1 reason=${2:-unknown}"; [ -e /dev/pmsg0 ] && printf \'STAGE1_FINISH sleep=%s reason=%s\\n\' "$1" "${2:-unknown}" > /dev/pmsg0 2>/dev/null || true; if test "$pmsg_ready" = 1; then pmsg_checkpoint "finish-$1"; fi; dmesg; sleep "$1"; reboot -f; while true; do sleep 60; done; }\n',
        "finish_log",
    )
    for old, new in (
        ('mount -t proc proc /proc || finish 6\n',
         'mount -t proc proc /proc || finish 6 mount_proc_failed\n'),
        ('mount -t sysfs sysfs /sys || finish 6\n',
         'mount -t sysfs sysfs /sys || finish 6 mount_sysfs_failed\n'),
        ('mount -t tmpfs -o mode=0755 tmpfs /dev || finish 6\n',
         'mount -t tmpfs -o mode=0755 tmpfs /dev || finish 6 mount_dev_failed\n'),
        ('mknod -m 666 /dev/null c 1 3 || finish 6\n',
         'mknod -m 666 /dev/null c 1 3 || finish 6 mknod_null_failed\n'),
        ('mknod -m 600 /dev/console c 5 1 || finish 6\n',
         'mknod -m 600 /dev/console c 5 1 || finish 6 mknod_console_failed\n'),
        ('mknod -m 600 /dev/kmsg c 1 11 || finish 6\n',
         'mknod -m 600 /dev/kmsg c 1 11 || finish 6 mknod_kmsg_failed\n'),
        ('test -r /sys/class/pmsg/pmsg0/dev || finish 12\n',
         'test -r /sys/class/pmsg/pmsg0/dev || finish 12 pmsg_dev_missing\n'),
        ('IFS=: read pmsg_major pmsg_minor < /sys/class/pmsg/pmsg0/dev || finish 12\n',
         'IFS=: read pmsg_major pmsg_minor < /sys/class/pmsg/pmsg0/dev || finish 12 pmsg_dev_read_failed\n'),
        ('mknod -m 600 /dev/pmsg0 c "$pmsg_major" "$pmsg_minor" || finish 12\n',
         'mknod -m 600 /dev/pmsg0 c "$pmsg_major" "$pmsg_minor" || finish 12 mknod_pmsg_failed\n'),
        ('            test ! -e "$device/driver" || finish 24\n',
         '            test ! -e "$device/driver" || finish 24 heap_driver_present\n'),
        ('            echo nopc_diag_hold > "$device/driver_override" || finish 24\n',
         '            echo nopc_diag_hold > "$device/driver_override" || finish 24 heap_override_write_failed\n'),
        ('            read override < "$device/driver_override" || finish 24\n',
         '            read override < "$device/driver_override" || finish 24 heap_override_read_failed\n'),
        ('            test "$override" = nopc_diag_hold || finish 24\n',
         '            test "$override" = nopc_diag_hold || finish 24 heap_override_mismatch\n'),
        ('        test "$heap_count" = 1 || finish 24\n',
         '        test "$heap_count" = 1 || finish 24 heap_count_invalid\n'),
        ('        read autoprobe < /sys/bus/platform/drivers_autoprobe || finish 24\n',
         '        read autoprobe < /sys/bus/platform/drivers_autoprobe || finish 24 autoprobe_read_failed\n'),
        ('        test "$autoprobe" = 1 || finish 24\n',
         '        test "$autoprobe" = 1 || finish 24 autoprobe_disabled\n'),
    ):
        out = _stage1_replace_once(out, old, new, "finish_call")
    if b"msm-dwc3/unbind" in out:
        raise InitrdError("stage1_optionb_unbind_present")
    if b"USB_HARD_REBIND_SSUSB" in out:
        raise InitrdError("stage1_optionb_hard_marker_present")
    for marker in (
        b"USB_HARD_REBIND_SKIPPED",
        b"reason=platform_driver_unbind_disabled",
        b"retry=$rebind_i hard_rebind=disabled",
        b"STAGE1_FINISH sleep=%s reason=%s",
    ):
        if marker not in out:
            raise InitrdError("stage1_optionb_marker_missing")
    return out


def derive_daily_init(init, manual_return=True, local_capable=False):
    if type(manual_return) is not bool:
        raise InitrdError("manual_return_bool")
    if type(local_capable) is not bool:
        raise InitrdError("local_capable_bool")
    if (init.count(b"sleep 2400;") != 1
            or init.count(b"GADGET_STREAM_SECONDS=2280") != 1):
        raise InitrdError("original_watchdog_contract")
    out = _stage1_optionb_init(init)
    if manual_return:
        out = (out.replace(b"sleep 2400;", b"sleep 86400;", 1)
                  .replace(b"GADGET_STREAM_SECONDS=2280",
                           b"GADGET_STREAM_SECONDS=86400", 1))
    return out


def manual_daily_init(init):
    return derive_daily_init(init, True)


def ensure_local_bootstrap_sleep2(script):
    """Idempotently insert `sleep 2` after the PATH export."""
    if isinstance(script, str):
        script = script.encode("utf-8")
    _require(isinstance(script, bytes) and script.startswith(b"#!"),
             "local_bootstrap_script")
    _require(b"\r" not in script, "local_bootstrap_crlf")
    path_anchor = b"export PATH=/sbin:/bin:/usr/sbin:/usr/bin\n"
    sleep_line = b"sleep 2\n"
    _require(script.count(path_anchor) == 1, "local_bootstrap_path_anchor")
    injected = path_anchor + sleep_line
    if injected in script:
        return script
    out = script.replace(path_anchor, injected, 1)
    _require(out.count(injected) == 1, "local_bootstrap_sleep_once")
    _require(b"\r" not in out, "local_bootstrap_crlf")
    return out


def ensure_local_bootstrap_online_big(script):
    """Idempotently restore CPU 6/7 after sleep 2 when maxcpus=6 is active."""
    if isinstance(script, str):
        script = script.encode("utf-8")
    _require(isinstance(script, bytes) and script.startswith(b"#!"),
             "local_bootstrap_script")
    _require(b"\r" not in script, "local_bootstrap_crlf")
    marker = b"nopc_online_big() {"
    if marker in script:
        _require(script.count(marker) == 1,
                 "local_bootstrap_online_big_duplicate")
        _require(script.count(b"nopc_online_big || true\n") == 1,
                 "local_bootstrap_online_big_call")
        return script
    anchor = b"export PATH=/sbin:/bin:/usr/sbin:/usr/bin\nsleep 2\n"
    if anchor not in script:
        path_anchor = b"export PATH=/sbin:/bin:/usr/sbin:/usr/bin\n"
        if path_anchor not in script:
            return script
        script = ensure_local_bootstrap_sleep2(script)
        _require(anchor in script, "local_bootstrap_online_big_anchor")
    _require(script.count(anchor) == 1, "local_bootstrap_online_big_anchor")
    out = script.replace(
        anchor, anchor + LOCAL_BOOTSTRAP_CPU_ONLINE_BLOCK, 1)
    _require(out.count(marker) == 1, "local_bootstrap_online_big_once")
    _require(b"\r" not in out, "local_bootstrap_crlf")
    return out


def ensure_ufs_local_bootstrap(script):
    """Inject Stage 1 UFS bring-up + anti-hibern8 guards + sleep 2 (idempotent)."""
    if isinstance(script, str):
        script = script.encode("utf-8")
    _require(isinstance(script, bytes) and script.startswith(b"#!"),
             "local_bootstrap_script")
    _require(b"\r" not in script, "local_bootstrap_crlf")
    if b"ufs-qcom.ko" in script:
        if b"export PATH=/sbin:/bin:/usr/sbin:/usr/bin\n" in script:
            script = ensure_local_bootstrap_sleep2(script)
            script = ensure_local_bootstrap_online_big(script)
        return script
    ufs_anchor = b"ready=0\n_wait=0\n"
    _require(script.count(ufs_anchor) == 1, "ufs_bootstrap_ufs_anchor")
    ufs_block = (
        b"if [ ! -e /sys/class/block/sda29 ] && [ -f /lib/modules/ufs-qcom.ko ]; then\n"
        b"    insmod /lib/modules/ufs-qcom.ko 2>/dev/null || true\n"
        b"    echo on > /sys/bus/platform/devices/1d84000.ufshc/power/control 2>/dev/null || true\n"
        b"    echo 0 > /sys/bus/platform/devices/1d84000.ufshc/auto_hibern8 2>/dev/null || true\n"
        b"fi\n"
        b"ready=0\n_wait=0\n"
    )
    out = script.replace(ufs_anchor, ufs_block, 1)
    sready_anchor = b"nopc_mark NOPC_STORAGE_READY\n"
    _require(out.count(sready_anchor) == 1, "ufs_bootstrap_sready_anchor")
    sready_block = (
        b"echo on > /sys/bus/platform/devices/1d84000.ufshc/power/control 2>/dev/null || true\n"
        b"echo 0 > /sys/bus/platform/devices/1d84000.ufshc/auto_hibern8 2>/dev/null || true\n"
        b"for _sp in /sys/class/scsi_device/*/device/power/control; do\n"
        b"    [ -w \"$_sp\" ] && echo on > \"$_sp\" 2>/dev/null || true\n"
        b"done\n"
        b"nopc_mark NOPC_STORAGE_READY\n"
    )
    out = out.replace(sready_anchor, sready_block, 1)
    out = ensure_local_bootstrap_sleep2(out)
    out = ensure_local_bootstrap_online_big(out)
    _require(b"\r" not in out, "ufs_bootstrap_crlf")
    return out


def patch_diag_local_bootstrap(script):
    """Add diagnostic marker mirroring and /init restoration to bootstrap."""
    if isinstance(script, str):
        script = script.encode("utf-8")
    _require(isinstance(script, bytes) and script.startswith(b"#!"),
             "local_bootstrap_script")
    _require(b"\r" not in script, "local_bootstrap_crlf")
    mark_anchor = (
        b"    printf '%s %s\\n' \"$_tag\" \"$_extra\" >> /probe.log "
        b"2>/dev/null || true\n")
    _require(script.count(mark_anchor) == 1,
             "diag_obs_bootstrap_mark_anchor")
    kmsg_line = (
        b"    printf '<6>NOPC %s %s\\n' \"$_tag\" \"$_extra\" "
        b"> /dev/kmsg 2>/dev/null || true\n")
    out = script.replace(mark_anchor, mark_anchor + kmsg_line, 1)
    enter_anchor = b'[ -f "$CARRIER_JSON" ] || nopc_fail carrier_missing\n'
    _require(out.count(enter_anchor) == 1,
             "diag_obs_bootstrap_enter_anchor")
    out = out.replace(
        enter_anchor,
        b"nopc_mark NOPC_SCRIPT_ENTER\n" + enter_anchor,
        1)
    launch_anchor = (
        b"nopc_mark NOPC_BOOTSTRAP_STARTED\n"
        b"if command -v setsid >/dev/null 2>&1; then\n")
    _require(out.count(launch_anchor) == 1,
             "diag_obs_bootstrap_launch_anchor")
    restore_block = (
        b"nopc_mark NOPC_BOOTSTRAP_STARTED\n"
        b"_diag_init_expected=$(json_str_from \"$SEED_JSON\" "
        b"original_init_sha256)\n"
        b"_diag_init_sha=$(sha256sum \"$PKG_DIR/original-init\" 2>/dev/null "
        b"| awk '{print $1}')\n"
        b"[ -n \"$_diag_init_expected\" ] && "
        b"[ \"$_diag_init_sha\" = \"$_diag_init_expected\" ] || "
        b"nopc_fail diag_init_pin_mismatch\n"
        b"cp \"$PKG_DIR/original-init\" /tmp/nopc-diag-init.restore || "
        b"nopc_fail diag_init_restore_copy\n"
        b"chmod 0755 /tmp/nopc-diag-init.restore || "
        b"nopc_fail diag_init_restore_chmod\n"
        b"mv -f /tmp/nopc-diag-init.restore /init || "
        b"nopc_fail diag_init_restore_move\n"
        b"nopc_mark NOPC_DIAG_INIT_RESTORED\n"
        b"if command -v setsid >/dev/null 2>&1; then\n")
    out = out.replace(launch_anchor, restore_block, 1)
    for marker in (
        b"<6>NOPC %s %s\\n",
        b"> /dev/kmsg",
        b"nopc_mark NOPC_SCRIPT_ENTER\n",
        b"NOPC_DIAG_INIT_RESTORED",
    ):
        _require(marker in out, "diag_obs_bootstrap_marker")
    _require(b"\r" not in out, "diag_obs_bootstrap_crlf")
    return out


def patch_diag_init(init):
    """Patch the nopc branch to run observation alongside local bootstrap."""
    _require(isinstance(init, bytes), "init_missing")
    _require(b"\r" not in init, "init_crlf")
    anchor = (
        b'    echo "NOPC_INIT_ENTER run_marker=${nopc_run_marker:-unknown} '
        b'up=$nopc_up" > /dev/pmsg0 2>/dev/null || true\n'
        b'    if test ! -e /nopc/READY; then\n')
    _require(init.count(anchor) == 1, "diag_obs_init_anchor")
    replacement = (
        b'    echo "NOPC_INIT_ENTER run_marker=${nopc_run_marker:-unknown} '
        b'up=$nopc_up" > /dev/pmsg0 2>/dev/null || true\n'
        b'    if test -e /nopc/DIAG_OBS; then\n'
        b'        echo "NOPC_DIAG_OBS run_marker=${nopc_run_marker:-unknown} '
        b'up=$nopc_up" > /dev/pmsg0 2>/dev/null || true\n'
        b'        printf \'<6>NOPC_DIAG_OBS run_marker=%s up=%s\\n\' '
        b'"${nopc_run_marker:-unknown}" "$nopc_up" > /dev/kmsg '
        b'2>/dev/null || true\n'
        b'        ( gadget_first ) >/tmp/nopc-gadget.log 2>&1 &\n'
        b'        if test ! -e /nopc/READY; then\n'
        b'            echo "NOPC_FAILURE '
        b'run_marker=${nopc_run_marker:-unknown} up=$nopc_up '
        b'reason=local_ready_missing" > /dev/pmsg0 2>/dev/null || true\n'
        b'        elif test ! -x /nopc/local-bootstrap.sh; then\n'
        b'            echo "NOPC_FAILURE '
        b'run_marker=${nopc_run_marker:-unknown} up=$nopc_up '
        b'reason=local_bootstrap_missing" > /dev/pmsg0 '
        b'2>/dev/null || true\n'
        b'        else\n'
        b'            sleep 2\n'
        b'            /nopc/local-bootstrap.sh '
        b'>/tmp/nopc-local-bootstrap-sh.log 2>&1\n'
        b'            nopc_rc=$?\n'
        b'            if test "$nopc_rc" -ne 0; then\n'
        b'                read nopc_up nopc_idle < /proc/uptime '
        b'2>/dev/null || nopc_up=0\n'
        b'                echo "NOPC_FAILURE '
        b'run_marker=${nopc_run_marker:-unknown} up=$nopc_up '
        b'reason=local_bootstrap_rc_$nopc_rc" > /dev/pmsg0 '
        b'2>/dev/null || true\n'
        b'            fi\n'
        b'        fi\n'
        b'    elif test ! -e /nopc/READY; then\n')
    out = init.replace(anchor, replacement, 1)
    ci_anchor = b"\nci_n=0\n"
    _require(out.count(ci_anchor) == 1, "diag_obs_init_ci_anchor")
    out = out.replace(
        ci_anchor,
        b"\n" + DIAG_CPU_ONLINE_BLOCK + b"ci_n=0\n",
        1)
    for marker in (
        b">/tmp/nopc-gadget.log 2>&1 &",
        b"/nopc/local-bootstrap.sh >/tmp/nopc-local-bootstrap-sh.log 2>&1",
        b"/nopc/DIAG_OBS",
        b"/dev/kmsg",
        b"nopc_online_big() {",
        b"test -e /nopc/carrier.json || return 0",
        b'case " $hp_cmd " in',
        b'*" maxcpus=6 "*) ;;',
        b"for hp_n in 6 7; do",
        b"NOPC_CPU_ONLINE 0-5 -> 0-7",
        b">> /probe.log 2>/dev/null || :",
    ):
        _require(marker in out, "diag_obs_init_marker")
    _require(out.index(b"nopc_online_big() {")
             < out.index(b"\nci_n=0\n"),
             "diag_obs_init_cpu_order")
    _require(out.index(b"nopc_online_big || {")
             < out.index(b"\nci_n=0\n")
             < out.index(b"for ci_s in /sys/devices/system/cpu/cpu*/cpuidle/"),
             "diag_obs_init_cpu_position")
    _require(b"\r" not in out, "diag_obs_init_crlf")
    return out


def _verify_init_markers(init, manual=True):
    _require(isinstance(init, bytes), "init_missing")
    _require(b"msm-dwc3/unbind" not in init, "init_hard_rebind_present")
    _require(b"USB_HARD_REBIND_SSUSB" not in init, "init_hard_rebind_marker_present")
    _require(b"USB_HARD_REBIND_SKIPPED" in init, "init_optionb_marker_missing")
    _require(b"STAGE1_FINISH" in init, "init_stage1_finish_missing")
    if manual:
        _require(init.count(b"sleep 86400;") == 1, "init_manual_sleep_missing")
        _require(init.count(b"GADGET_STREAM_SECONDS=86400") == 1,
                 "init_manual_stream_missing")
        _require(b"sleep 2400;" not in init, "init_timed_sleep_present")
    return True


def generate_launch_seed(native_descriptor, host_epoch_utc,
                         prepared_sha256, guard_report, package_pins_bytes,
                         init_override_sha256):
    """Build FIX736's exact 21-field /nopc/launch-seed.json."""
    validate_native_descriptor(native_descriptor)
    _require(isinstance(host_epoch_utc, int)
             and not isinstance(host_epoch_utc, bool),
             "launch_seed_host_epoch_type")
    _require(FIX736_HOST_EPOCH_MIN <= host_epoch_utc
             <= FIX736_HOST_EPOCH_MAX,
             "launch_seed_host_epoch_range")
    _require(isinstance(prepared_sha256, dict)
             and set(prepared_sha256) == FIX736_PREPARED_KEYS,
             "launch_seed_prepared_fields")
    for key in FIX736_PREPARED_KEYS:
        _require_fix736_hex64(prepared_sha256[key],
                              "launch_seed_prepared_sha:" + key)
    _require(isinstance(guard_report, dict), "launch_seed_guard_report")
    _require(_is_fix736_hex64(init_override_sha256),
             "launch_seed_original_init_sha256")
    _require(isinstance(package_pins_bytes, (bytes, bytearray)),
             "launch_seed_package_pins_bytes")
    _require(_digest_bytes(bytes(package_pins_bytes))
             == native_descriptor["package_pins_sha256"],
             "launch_seed_package_pins_mismatch")
    pins = parse_package_pins(package_pins_bytes)
    _require(pins["original-init"] == init_override_sha256,
             "launch_seed_original_init_mismatch")
    descriptor_bytes = canonical_descriptor_bytes(native_descriptor)
    descriptor_sha = _digest_bytes(descriptor_bytes)
    seed = {
        "schema": 1,
        "kind": "vivo-nopc-launch-seed",
        "run_marker": native_descriptor["run_marker"],
        "host_epoch_utc": host_epoch_utc,
        "manual_return": True,
        "session_trace": False,
        "debug_ncm": False,
        "timers": dict(FIX736_TIMERS),
        "prepared_sha256": {key: prepared_sha256[key]
                            for key in sorted(FIX736_PREPARED_KEYS)},
        "guard_report": guard_report,
        "original_init_sha256": pins["original-init"],
        "original_safe_return_sha256":
            pins["original-safe-return-android"],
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
    _require(set(seed) == FIX736_SEED_KEYS, "launch_seed_fields")
    validate_launch_seed(seed, native_descriptor)
    return seed


def validate_launch_seed(seed, descriptor=None,
                         expected_safe_return_sha256=None):
    """Strict mirror of FIX736 _nopc_validate_seed with dynamic pin support."""
    _require(isinstance(seed, dict), "launch_seed_schema")
    _require(set(seed) == FIX736_SEED_KEYS, "launch_seed_fields")
    _require(type(seed["schema"]) is int and seed["schema"] == 1
             and seed["kind"] == "vivo-nopc-launch-seed",
             "launch_seed_header")
    _require(isinstance(seed["run_marker"], str)
             and FIX736_RUN_MARKER_RE.fullmatch(seed["run_marker"])
             is not None, "launch_seed_run_marker")
    epoch = seed["host_epoch_utc"]
    _require(isinstance(epoch, int) and not isinstance(epoch, bool)
             and FIX736_HOST_EPOCH_MIN <= epoch <= FIX736_HOST_EPOCH_MAX,
             "launch_seed_host_epoch")
    _require(seed["manual_return"] is True, "launch_seed_manual_return")
    _require(seed["session_trace"] is False, "launch_seed_session_trace")
    _require(type(seed["debug_ncm"]) is bool, "launch_seed_debug_ncm")
    timers = seed["timers"]
    _require(isinstance(timers, dict)
             and set(timers) == set(FIX736_TIMERS)
             and all(type(v) is int for v in timers.values())
             and timers == FIX736_TIMERS,
             "launch_seed_timers")
    prepared = seed["prepared_sha256"]
    _require(isinstance(prepared, dict)
             and set(prepared) == FIX736_PREPARED_KEYS,
             "launch_seed_prepared_fields")
    for key in FIX736_PREPARED_KEYS:
        _require_fix736_hex64(prepared[key],
                              "launch_seed_prepared_sha:" + key)
    _require(isinstance(seed["guard_report"], dict),
             "launch_seed_guard_report")
    for key in ("original_init_sha256", "original_safe_return_sha256",
                "descriptor_sha256", "payload_sha256",
                "package_pins_sha256", "extent_manifest_sha256",
                "prefix_sha256", "suffix_sha256"):
        _require_fix736_hex64(seed[key], "launch_seed_sha:" + key)
    if expected_safe_return_sha256 is not None:
        _require(seed["original_safe_return_sha256"]
                 == expected_safe_return_sha256,
                 "launch_seed_safe_return_pin")
    else:
        _require(seed["original_safe_return_sha256"] != "0" * 64,
                 "launch_seed_safe_return_pin")
    _require(type(seed["carrier_bytes"]) is int
             and seed["carrier_bytes"] == FIX736_CARRIER_BYTES,
             "launch_seed_carrier_bytes")
    _require(type(seed["payload_offset"]) is int
             and seed["payload_offset"] == FIX736_PAYLOAD_OFFSET,
             "launch_seed_payload_offset")
    _require(type(seed["payload_bytes"]) is int
             and 0 < seed["payload_bytes"] <= FIX736_PAYLOAD_LIMIT,
             "launch_seed_payload_bytes")
    if descriptor is not None:
        validate_native_descriptor(descriptor)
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


def _add_member(rows, name, data, mode=0o644):
    existing = {row[0] for row in rows}
    if name in existing:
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
    # deterministic shallow-first insertion
    additions.sort(key=lambda item: (item[0].count("/"), item[0]))
    rows[:0] = additions


def _maybe_add_m3_members(rows, prepared_dir, prepared_initrd, fixed_tar,
                          storage_helpers_dir=None):
    names = {row[0] for row in rows}
    needed_helpers = (
        "m3-mount-existing.py", "dm_linear_helper.py", "verify_readback.py",
    )
    helpers_dir = (Path(storage_helpers_dir)
                   if storage_helpers_dir is not None
                   else DEFAULT_STORAGE_HELPERS_DIR)
    prepared_rows = {}
    if prepared_initrd is not None and Path(prepared_initrd).is_file():
        prepared_rows = {name: data for name, data, _fields
                         in unpack_newc_gzip(prepared_initrd)[0]}
    if prepared_dir is not None:
        prepared_dir = Path(prepared_dir)
        for member_name, host_name in (
            ("m3-manifest.json", "manifest.json"),
            ("m3-view.json", "bounded-view.json"),
            ("m3-expected.json", "m3-verify.json"),
        ):
            source = prepared_dir / host_name
            if source.is_file():
                _add_member(rows, member_name, source.read_bytes(), 0o644)
    for helper in needed_helpers:
        if helper in names:
            continue
        if helper in prepared_rows:
            _add_member(rows, helper, prepared_rows[helper], 0o755)
            continue
        if fixed_tar is not None and Path(fixed_tar).is_file():
            try:
                data = storage._tar_member_bytes(
                    fixed_tar, "fixed/" + helper)
            except storage.StorageError:
                data = None
            if data:
                _add_member(rows, helper, data, 0o755)
                continue
        default_helper = helpers_dir / helper
        if (default_helper.is_file()
                and not default_helper.is_symlink()):
            data = default_helper.read_bytes()
            if data:
                _add_member(rows, helper, data, 0o755)
                continue
        raise InitrdError("prepared_storage_helper_missing:" + helper)


def add_nopc_members(rows, descriptor, launch_seed, local_bootstrap_sh=None,
                     diag_obs=False):
    _require(type(diag_obs) is bool, "diag_obs_bool")
    validate_native_descriptor(descriptor)
    validate_launch_seed(launch_seed, descriptor)
    script = local_bootstrap_sh if local_bootstrap_sh is not None else DEFAULT_LOCAL_BOOTSTRAP
    if isinstance(script, str):
        script = script.encode("utf-8")
    _require(isinstance(script, bytes) and script.startswith(b"#!"),
             "local_bootstrap_script")
    _require(b"\r" not in script, "local_bootstrap_crlf")
    script = ensure_ufs_local_bootstrap(script)
    if diag_obs:
        script = patch_diag_local_bootstrap(script)
    descriptor_bytes = canonical_descriptor_bytes(descriptor)
    seed_bytes = _encoded(launch_seed)
    request = _digest_bytes(descriptor_bytes)
    seed_sha = _digest_bytes(seed_bytes)
    ready = (
        "NOPC-READY v1\n"
        "run_marker=%s\n"
        "descriptor_sha256=%s\n"
        "launch_seed_sha256=%s\n"
        "manual_return=1\n"
        "debug_ncm=0\n"
    ) % (descriptor["run_marker"], request, seed_sha)
    names = {row[0] for row in rows}
    if "nopc" not in names:
        rows.append(("nopc", b"", _dir_fields()))
    _add_member(rows, "nopc/carrier.json", descriptor_bytes, 0o644)
    _add_member(rows, "nopc/launch-seed.json", seed_bytes, 0o644)
    _add_member(rows, "nopc/local-bootstrap.sh", script, 0o755)
    _add_member(rows, "nopc/READY", ready.encode("utf-8"), 0o644)
    if diag_obs:
        _add_member(rows, DIAG_OBS_MEMBER, DIAG_OBS_CONTENT, 0o644)
    _ensure_parent_dirs(rows)
    return rows


def verify_nopc_readback(rows, descriptor, launch_seed=None,
                         local_bootstrap_sh=None, compressed_bytes=None,
                         uncompressed_bytes=None, diag_obs=False,
                         expected_init_sha256=None):
    _require(type(diag_obs) is bool, "diag_obs_bool")
    validate_native_descriptor(descriptor)
    if isinstance(rows, list):
        row_map = {name: data for name, data, _fields in rows}
    elif isinstance(rows, dict):
        row_map = {}
        for name, value in rows.items():
            row_map[name] = value[1] if isinstance(value, tuple) else value
    else:
        raise InitrdError("readback_rows_schema")
    forbidden = FORBIDDEN_MEMBERS.intersection(row_map)
    _require(not forbidden, "forbidden_member_present")
    for member in NOPC_MEMBERS:
        _require("nopc/" + member in row_map, "nopc_member_missing:" + member)
    descriptor_bytes = canonical_descriptor_bytes(descriptor)
    _require(row_map["nopc/carrier.json"] == descriptor_bytes,
             "nopc_descriptor_mismatch")
    try:
        seed = json.loads(row_map["nopc/launch-seed.json"].decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise InitrdError("nopc_seed_invalid")
    validate_launch_seed(seed, descriptor)
    _require(seed["descriptor_sha256"] == _digest_bytes(
        row_map["nopc/carrier.json"]),
        "nopc_seed_descriptor_sha256_mismatch")
    if launch_seed is not None:
        _require(row_map["nopc/launch-seed.json"] == _encoded(launch_seed),
                 "nopc_seed_mismatch")
    script = row_map["nopc/local-bootstrap.sh"]
    _require(script.startswith(b"#!") and b"\r" not in script,
             "nopc_bootstrap_script")
    _require(ensure_ufs_local_bootstrap(script) == script,
             "nopc_bootstrap_ufs_missing")
    _require(script.count(
        b"export PATH=/sbin:/bin:/usr/sbin:/usr/bin\nsleep 2\n") == 1,
        "nopc_bootstrap_sleep_missing")
    _require(script.count(b"insmod /lib/modules/ufs-qcom.ko") <= 1,
             "nopc_bootstrap_ufs_duplicate")
    if local_bootstrap_sh is not None:
        expected = (local_bootstrap_sh.encode("utf-8")
                    if isinstance(local_bootstrap_sh, str)
                    else local_bootstrap_sh)
        expected = ensure_ufs_local_bootstrap(expected)
        if diag_obs:
            expected = patch_diag_local_bootstrap(expected)
        _require(script == expected, "nopc_bootstrap_mismatch")
    if diag_obs:
        _require(row_map.get(DIAG_OBS_MEMBER) == DIAG_OBS_CONTENT,
                 "diag_obs_marker")
    else:
        _require(DIAG_OBS_MEMBER not in row_map, "diag_obs_marker_unexpected")
    _require(row_map["nopc/READY"].startswith(b"NOPC-READY v1\n"),
             "nopc_ready_marker")
    _require("init" in row_map, "init_missing")
    _verify_init_markers(row_map["init"], manual=True)
    if diag_obs:
        _require(b"/nopc/DIAG_OBS" in row_map["init"],
                 "diag_obs_init_marker")
        _require(
            b"( gadget_first ) >/tmp/nopc-gadget.log 2>&1 &"
            in row_map["init"], "diag_obs_init_gadget")
        _require(
            b"/nopc/local-bootstrap.sh >/tmp/nopc-local-bootstrap-sh.log "
            b"2>&1" in row_map["init"], "diag_obs_init_bootstrap")
        if expected_init_sha256 is not None:
            _require(
                _digest_bytes(row_map["init"]) == expected_init_sha256,
                "diag_obs_init_sha256_mismatch")
    else:
        _require(
            _digest_bytes(row_map["init"]) == seed["original_init_sha256"],
            "nopc_init_sha256_mismatch")
    if compressed_bytes is not None:
        _require(type(compressed_bytes) is int
                 and 0 < compressed_bytes <= MAX_COMPRESSED_INITRD,
                 "initrd_compressed_capacity_exceeded")
    if uncompressed_bytes is not None:
        _require(uncompressed_bytes <= MAX_UNCOMPRESSED_INITRD,
                 "initrd_uncompressed_capacity_exceeded")
    result = {
        "ok": True,
        "nopc_members": ["nopc/" + name for name in NOPC_MEMBERS],
        "descriptor_sha256": _digest_bytes(row_map["nopc/carrier.json"]),
        "seed_sha256": _digest_bytes(row_map["nopc/launch-seed.json"]),
        "ready_sha256": _digest_bytes(row_map["nopc/READY"]),
        "init_sha256": _digest_bytes(row_map["init"]),
        "manual_return": True,
        "host_epoch_utc": seed["host_epoch_utc"],
        "debug_ncm": False,
    }
    if diag_obs:
        result["diag_obs"] = True
        result["diag_obs_members"] = [DIAG_OBS_MEMBER]
    return result


def build_daily_initrd(template_initrd, descriptor, launch_seed, output_path,
                       local_bootstrap_sh=None, manual_return=True,
                       prepared_dir=None, prepared_initrd=None,
                       fixed_tar=None, init_override=None, diag_obs=False,
                       storage_helpers_dir=None):
    _require(type(diag_obs) is bool, "diag_obs_bool")
    validate_native_descriptor(descriptor)
    validate_launch_seed(launch_seed, descriptor)
    _require(manual_return is True, "local_manual_return_required")
    template_initrd = Path(template_initrd)
    output_path = Path(output_path)
    _require(template_initrd.is_file(), "template_initrd_missing")
    _require(not output_path.exists() and not output_path.is_symlink(),
             "new_output_path_required")
    rows, _raw = unpack_newc_gzip(template_initrd)
    init_rows = [row for row in rows if row[0] == "init"]
    _require(len(init_rows) == 1, "init_member_anchor")
    _require(init_override is not None, "init_override_required")
    init_data = (init_override if isinstance(init_override, bytes)
                 else bytes(init_override))
    _verify_init_markers(init_data, manual=True)
    _require(b"/nopc/local-bootstrap.sh" in init_data,
             "init_missing_nopc_branch")
    _require(_digest_bytes(init_data) == launch_seed["original_init_sha256"],
             "init_original_init_sha256_mismatch")
    init_out = patch_diag_init(init_data) if diag_obs else init_data
    rows = [(name, init_out if name == "init" else data, fields)
            for name, data, fields in rows]
    if prepared_dir is not None:
        _maybe_add_m3_members(
            rows, prepared_dir, prepared_initrd, fixed_tar,
            storage_helpers_dir=storage_helpers_dir)
    add_nopc_members(rows, descriptor, launch_seed, local_bootstrap_sh,
                     diag_obs=diag_obs)
    raw = pack_newc_rows(rows)
    blob = gzip.compress(raw, compresslevel=9, mtime=0)
    _require(0 < len(blob) <= MAX_COMPRESSED_INITRD,
             "initrd_compressed_capacity_exceeded")
    _require(len(raw) <= MAX_UNCOMPRESSED_INITRD,
             "initrd_uncompressed_capacity_exceeded")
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
    read_rows, read_raw = unpack_newc_gzip_bytes(output_path.read_bytes())
    read_map = {name: data for name, data, _fields in read_rows}
    readback = verify_nopc_readback(
        read_map, descriptor, launch_seed, local_bootstrap_sh,
        compressed_bytes=len(blob), uncompressed_bytes=len(raw),
        diag_obs=diag_obs,
        expected_init_sha256=(_digest_bytes(init_out)
                              if diag_obs else None))
    if read_raw != raw:
        raise InitrdError("readback_raw_mismatch")
    summary = {
        "ok": True,
        "candidate_path": str(output_path),
        "candidate_sha256": _digest_bytes(blob),
        "compressed_bytes": len(blob),
        "uncompressed_bytes": len(raw),
        "manual_return": True,
        "timers": dict(FIX736_TIMERS),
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
    if diag_obs:
        summary["diag_obs"] = True
        summary["diag_obs_members"] = [DIAG_OBS_MEMBER]
    return summary


def now_epoch():
    return int(time.time())
