"""KGSL ledger collection, /proc/iomem snapshot and DTB generation helpers.

Reference-device module for the vivo Pad6 Pro (SM8850) KGSL tier2_8c release
policy.  Pure-Python FDT parsing and validation are usable offline; all paths
and expected values can also be loaded from the device profile via
``configure_from_profile``.
"""
from __future__ import annotations

import hashlib
import json
import re
import struct
import subprocess
import sys
import time
from pathlib import Path


def _record_diag(sink, stage, op, exc, detail=None):
    raw = detail if detail is not None else (
        str(exc) if exc is not None else "")
    raw = re.sub(r"[\x00-\x1f\x7f]+", " ", raw)
    raw = re.sub(
        r"(?i)\b(pass(?:word|wd)?|token|secret|api[_-]?key|authorization|"
        r"cookie|serial(?:no)?|imei|meid|pin)\s*[=:]\s*\S+",
        lambda m: m.group(1) + "=<redacted>", raw)
    item = {
        "stage": stage,
        "op": op,
        "exc_type": type(exc).__name__ if exc is not None else "None",
        "detail": re.sub(r"\s+", " ", raw).strip()[:160],
    }
    if isinstance(sink, dict):
        sink.setdefault("diagnostics", []).append(item)
    elif isinstance(sink, list):
        sink.append(item)
    return item

import sys as _sys
_HERE = Path(__file__).resolve().parent
_REPO_ROOT = _HERE.parents[1]
for _path in (str(_HERE), str(_REPO_ROOT)):
    if _path not in _sys.path:
        _sys.path.insert(0, _path)
try:
    from core.orchestrator import gates
except ImportError:
    import gates  # type: ignore
import ledger_parser


LEDGER_KO_SHA256 = "a66b705a39af78af734aea88556c4e82cdb6aaa8f9a39b0eac55d9e02ab4abea"
LEDGER_MODULE = "ram16g_ro_ledger"
LEDGER_PROC = "/proc/ram16g_ro_ledger"
EXPECTED_KERNEL_RELEASE = "6.12.58-android16-6-g0a092cc0037a-abogki521987229-4k"
DTB_SPAN_BYTES = 929792
DTB_MAGIC = b"\xd0\x0d\xfe\xed"
DTB_MODE = "tier2_8c"
DTB_FILENAME = "safe_kgsl_tier2_8c.dtb"
FDT_MAGIC = 0xD00DFEED
FDT_HEADER_FMT = ">10I"
FDT_HEADER_SIZE = 40
FDT_BEGIN_NODE = 1
FDT_END_NODE = 2
FDT_PROP = 3
FDT_NOP = 4
FDT_END = 9
DTB_INITRD_START = 0xE4C20000
DTB_INITRD_END_FROZEN = 0xE5472F1C
DTB_INITRD_CAPACITY_LIMIT = 2131 * 4096
CRASH_RE = re.compile(
    r"Oops|Kernel panic|Unable to handle kernel|Internal error:|"
    r"SEA|synchronous external abort", re.I)
IOMEM_LINE_RE = re.compile(r"^\s*([0-9a-fA-F]+)-([0-9a-fA-F]+)\s*:\s*(.+)$")


def configure_from_profile(profile):
    """Apply DTB policy and KGSL expectation values from DeviceProfile."""
    global LEDGER_KO_SHA256, LEDGER_MODULE, LEDGER_PROC
    global EXPECTED_KERNEL_RELEASE, DTB_SPAN_BYTES, DTB_MODE, DTB_FILENAME
    global DTB_INITRD_START, DTB_INITRD_END_FROZEN
    global DTB_INITRD_CAPACITY_LIMIT
    memory = profile.section("memory")
    dtb_section = profile.section("dtb")
    kgsl = profile.section("orchestrator").get("kgsl", {})
    DTB_SPAN_BYTES = int(memory["dtb_span_bytes"])
    DTB_INITRD_START = int(memory["initrd_span_addr"])
    DTB_INITRD_END_FROZEN = int(memory["initrd_expected_end"])
    DTB_INITRD_CAPACITY_LIMIT = int(memory["initrd_capacity_limit"])
    DTB_MODE = dtb_section["kgsl_mode"]
    DTB_FILENAME = dtb_section["dtb_filename"]
    if kgsl:
        LEDGER_MODULE = kgsl["ledger_module"]
        LEDGER_PROC = kgsl["ledger_proc"]
        EXPECTED_KERNEL_RELEASE = kgsl["expected_kernel"]
        LEDGER_KO_SHA256 = kgsl["ledger_ko_sha256"]
    return {
        "mode": DTB_MODE, "filename": DTB_FILENAME,
        "span_bytes": DTB_SPAN_BYTES,
        "expected_kernel": EXPECTED_KERNEL_RELEASE,
    }


class KgslError(RuntimeError):
    pass


def _require(condition, reason):
    if not condition:
        raise KgslError(reason)


def _file_sha(path):
    digest = hashlib.sha256()
    with open(str(path), "rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _fdt_u32(data, pos, reason="dtb_fdt_truncated"):
    _require(pos >= 0 and pos + 4 <= len(data), reason)
    return struct.unpack_from(">I", data, pos)[0]


def _fdt_prop_name(strings, nameoff):
    _require(0 <= nameoff < len(strings), "dtb_fdt_prop_nameoff")
    end = strings.find(b"\0", nameoff)
    _require(end >= 0 and end > nameoff, "dtb_fdt_prop_name")
    try:
        return strings[nameoff:end].decode("ascii")
    except UnicodeDecodeError as exc:
        raise KgslError("dtb_fdt_prop_name_ascii") from exc


def read_fdt_initrd_bounds(dtb_bytes):
    """Pure-Python FDT walk returning /chosen linux,initrd-start/end."""
    _require(isinstance(dtb_bytes, (bytes, bytearray, memoryview)),
             "dtb_fdt_not_bytes")
    data = bytes(dtb_bytes)
    _require(len(data) >= FDT_HEADER_SIZE, "dtb_fdt_short")
    fields = struct.unpack_from(FDT_HEADER_FMT, data, 0)
    (magic, totalsize, off_struct, off_strings, off_rsvmap, version,
     last_comp, _boot_cpu, size_strings, size_struct) = fields
    _require(magic == FDT_MAGIC, "dtb_fdt_magic")
    _require(version == 17 and last_comp == 16, "dtb_fdt_version")
    _require(FDT_HEADER_SIZE <= totalsize <= len(data),
             "dtb_fdt_totalsize")
    _require(off_struct % 4 == 0 and off_strings % 4 == 0
             and size_struct % 4 == 0, "dtb_fdt_alignment")
    _require(off_rsvmap >= FDT_HEADER_SIZE
             and not (off_struct < off_rsvmap),
             "dtb_fdt_rsvmap")
    _require(off_struct + size_struct <= totalsize,
             "dtb_fdt_struct_bounds")
    _require(off_strings + size_strings <= totalsize,
             "dtb_fdt_strings_bounds")
    _require(size_struct > 0 and size_strings > 0,
             "dtb_fdt_empty_block")
    strings = data[off_strings:off_strings + size_strings]
    limit = off_struct + size_struct
    pos = off_struct
    stack = []
    props = {}
    while pos < limit:
        tok = _fdt_u32(data, pos, "dtb_fdt_truncated")
        pos += 4
        if tok == FDT_BEGIN_NODE:
            end = data.find(b"\0", pos, limit)
            _require(end >= 0, "dtb_fdt_node_name")
            try:
                name = data[pos:end].decode("ascii")
            except UnicodeDecodeError as exc:
                raise KgslError("dtb_fdt_node_ascii") from exc
            pos = (end + 1 + 3) & ~3
            _require(pos <= limit, "dtb_fdt_node_padding")
            if not stack:
                _require(name == "", "dtb_fdt_root_name")
                path = "/"
            else:
                _require(name != "", "dtb_fdt_node_empty")
                path = ("/" + name if stack[-1] == "/"
                        else stack[-1] + "/" + name)
            stack.append(path)
        elif tok == FDT_END_NODE:
            _require(stack, "dtb_fdt_end_node")
            stack.pop()
        elif tok == FDT_PROP:
            _require(pos + 8 <= limit, "dtb_fdt_prop_header")
            prop_len, nameoff = struct.unpack_from(">II", data, pos)
            pos += 8
            _require(pos + prop_len <= limit, "dtb_fdt_prop_data")
            prop_data = data[pos:pos + prop_len]
            pos = (pos + prop_len + 3) & ~3
            _require(pos <= limit, "dtb_fdt_prop_padding")
            if stack and stack[-1] == "/chosen":
                prop_name = _fdt_prop_name(strings, nameoff)
                if prop_name in ("linux,initrd-start", "linux,initrd-end"):
                    _require(prop_name not in props,
                             "dtb_fdt_initrd_prop_duplicate")
                    _require(len(prop_data) in (4, 8),
                             "dtb_fdt_initrd_prop_width")
                    props[prop_name] = int.from_bytes(prop_data, "big")
        elif tok == FDT_NOP:
            continue
        elif tok == FDT_END:
            break
        else:
            raise KgslError("dtb_fdt_token")
    _require(not stack, "dtb_fdt_unclosed_node")
    _require("linux,initrd-start" in props
             and "linux,initrd-end" in props,
             "dtb_fdt_initrd_bounds_missing")
    return props["linux,initrd-start"], props["linux,initrd-end"]


def read_fdt_chosen_bootargs(dtb_bytes):
    """Pure-Python FDT walk returning raw /chosen/bootargs bytes."""
    _require(isinstance(dtb_bytes, (bytes, bytearray, memoryview)),
             "dtb_fdt_not_bytes")
    data = bytes(dtb_bytes)
    _require(len(data) >= FDT_HEADER_SIZE, "dtb_fdt_short")
    fields = struct.unpack_from(FDT_HEADER_FMT, data, 0)
    (magic, totalsize, off_struct, off_strings, off_rsvmap, version,
     last_comp, _boot_cpu, size_strings, size_struct) = fields
    _require(magic == FDT_MAGIC, "dtb_fdt_magic")
    _require(version == 17 and last_comp == 16, "dtb_fdt_version")
    _require(FDT_HEADER_SIZE <= totalsize <= len(data),
             "dtb_fdt_totalsize")
    _require(off_struct % 4 == 0 and off_strings % 4 == 0
             and size_struct % 4 == 0, "dtb_fdt_alignment")
    _require(off_rsvmap >= FDT_HEADER_SIZE
             and not (off_struct < off_rsvmap),
             "dtb_fdt_rsvmap")
    _require(off_struct + size_struct <= totalsize,
             "dtb_fdt_struct_bounds")
    _require(off_strings + size_strings <= totalsize,
             "dtb_fdt_strings_bounds")
    _require(size_struct > 0 and size_strings > 0,
             "dtb_fdt_empty_block")
    strings = data[off_strings:off_strings + size_strings]
    limit = off_struct + size_struct
    pos = off_struct
    stack = []
    found = []
    while pos < limit:
        tok = _fdt_u32(data, pos, "dtb_fdt_truncated")
        pos += 4
        if tok == FDT_BEGIN_NODE:
            end = data.find(b"\0", pos, limit)
            _require(end >= 0, "dtb_fdt_node_name")
            try:
                name = data[pos:end].decode("ascii")
            except UnicodeDecodeError as exc:
                raise KgslError("dtb_fdt_node_ascii") from exc
            pos = (end + 1 + 3) & ~3
            _require(pos <= limit, "dtb_fdt_node_padding")
            if not stack:
                _require(name == "", "dtb_fdt_root_name")
                path = "/"
            else:
                _require(name != "", "dtb_fdt_node_empty")
                path = ("/" + name if stack[-1] == "/"
                        else stack[-1] + "/" + name)
            stack.append(path)
        elif tok == FDT_END_NODE:
            _require(stack, "dtb_fdt_end_node")
            stack.pop()
        elif tok == FDT_PROP:
            _require(pos + 8 <= limit, "dtb_fdt_prop_header")
            prop_len, nameoff = struct.unpack_from(">II", data, pos)
            pos += 8
            _require(pos + prop_len <= limit, "dtb_fdt_prop_data")
            prop_data = data[pos:pos + prop_len]
            pos = (pos + prop_len + 3) & ~3
            _require(pos <= limit, "dtb_fdt_prop_padding")
            if stack and stack[-1] == "/chosen":
                prop_name = _fdt_prop_name(strings, nameoff)
                if prop_name == "bootargs":
                    found.append(prop_data)
        elif tok == FDT_NOP:
            continue
        elif tok == FDT_END:
            break
        else:
            raise KgslError("dtb_fdt_token")
    _require(not stack, "dtb_fdt_unclosed_node")
    _require(len(found) == 1, "dtb_fdt_bootargs_missing_or_duplicate")
    return found[0]


def validate_boot_six_cpus_bootargs(dtb):
    """Require exactly one maxcpus=6 token and no conflicting CPU limits."""
    if isinstance(dtb, (bytes, bytearray, memoryview)):
        data = bytes(dtb)
    else:
        path = Path(dtb)
        _require(path.is_file(), "dtb_missing")
        size = path.stat().st_size
        _require(0 < size <= DTB_SPAN_BYTES, "dtb_size_exceeds_span")
        data = path.read_bytes()
    _require(data[:4] == DTB_MAGIC, "dtb_magic_mismatch")
    raw = read_fdt_chosen_bootargs(data)
    _require(bool(raw) and raw[-1] == 0 and b"\0" not in raw[:-1],
             "dtb_bootargs_format")
    try:
        text = raw[:-1].decode("ascii")
    except UnicodeDecodeError as exc:
        raise KgslError("dtb_bootargs_ascii") from exc
    tokens = text.split()
    _require(tokens.count("maxcpus=6") == 1,
             "dtb_boot_six_maxcpus_missing")
    maxcpus = [t for t in tokens if t.partition("=")[0] == "maxcpus"]
    _require(len(maxcpus) == 1, "dtb_boot_six_maxcpus_conflict")
    for token in tokens:
        key = token.partition("=")[0]
        _require(key not in ("isolcpus", "nr_cpus", "nosmp"),
                 "dtb_boot_six_conflicting_param:" + key)
    return {
        "ok": True,
        "maxcpus": "6",
        "token_count": len(tokens),
    }


def validate_candidate_dtb_bounds(dtb, compressed_initrd_bytes=None):
    """Validate final candidate DTB initrd bounds against the frozen layout."""
    if isinstance(dtb, (bytes, bytearray, memoryview)):
        data = bytes(dtb)
    else:
        path = Path(dtb)
        _require(path.is_file(), "dtb_missing")
        size = path.stat().st_size
        _require(0 < size <= DTB_SPAN_BYTES, "dtb_size_exceeds_span")
        data = path.read_bytes()
    _require(data[:4] == DTB_MAGIC, "dtb_magic_mismatch")
    start, end = read_fdt_initrd_bounds(data)
    _require(start == DTB_INITRD_START, "dtb_initrd_start_mismatch")
    capacity = end - start
    _require(0 < capacity <= DTB_INITRD_CAPACITY_LIMIT,
             "dtb_initrd_capacity_bounds")
    if compressed_initrd_bytes is not None:
        _require(type(compressed_initrd_bytes) is int
                 and compressed_initrd_bytes > 0,
                 "initrd_compressed_bytes_invalid")
        _require(compressed_initrd_bytes <= capacity,
                 "initrd_exceeds_dtb_capacity")
    return {
        "ok": True,
        "initrd_start": start,
        "initrd_end": end,
        "initrd_capacity": capacity,
        "initrd_capacity_limit": DTB_INITRD_CAPACITY_LIMIT,
        "frozen_initrd_end": DTB_INITRD_END_FROZEN,
        "compressed_initrd_bytes": compressed_initrd_bytes,
    }


def stock_snapshot(system, expected_kernel=EXPECTED_KERNEL_RELEASE):
    def run_text(argv, timeout=60):
        rc, out, _err = system.run(argv, timeout=timeout)
        return (out or "").strip() if rc == 0 else ""

    vb = run_text(["getprop", "ro.boot.verifiedbootstate"])
    locked = run_text(["getprop", "ro.boot.flash.locked"])
    selinux = run_text(["getenforce"])
    panic = run_text(["cat", "/proc/sys/kernel/panic_on_oops"])
    if not panic:
        try:
            panic = system.read_text("/proc/sys/kernel/panic_on_oops").strip()
        except OSError:
            panic = ""
    uname = run_text(["uname", "-r"])
    uptime = ""
    try:
        uptime = system.read_text("/proc/uptime").split()[0]
    except (OSError, IndexError):
        uptime = ""
    proc_exists = "1" if system.exists(LEDGER_PROC) else "0"
    modules_text = ""
    try:
        modules_text = system.read_text("/proc/modules")
    except OSError:
        modules_text = ""
    module_names = [line.split(None, 1)[0] for line in modules_text.splitlines()
                    if line.strip()]
    mod_ledger = sum(1 for name in module_names if name == LEDGER_MODULE)
    mod_membuf = sum(1 for name in module_names if name == "mem_buf_dev")
    mod_iommu = sum(1 for name in module_names if name == "qcom_iommu_util")
    dmesg_rc, dmesg_out, _err = system.run(["dmesg"], timeout=120)
    dmesg_text = dmesg_out if dmesg_rc == 0 else ""
    crash_count = sum(1 for line in dmesg_text.splitlines() if CRASH_RE.search(line))
    boot_sha16 = ""
    try:
        raw_boot = system.read_text("/proc/sys/kernel/random/boot_id").strip()
        if raw_boot:
            boot_sha16 = hashlib.sha256(raw_boot.encode("utf-8")).hexdigest()[:16]
    except OSError:
        pass
    return {
        "VB": vb,
        "LOCKED": locked,
        "SELINUX": selinux,
        "PANIC": panic,
        "UNAME": uname,
        "UPTIME": uptime,
        "PROC_EXISTS": proc_exists,
        "MOD_LEDGER": str(mod_ledger),
        "MOD_MEMBUF": str(mod_membuf),
        "MOD_IOMMU": str(mod_iommu),
        "CRASH_COUNT": str(crash_count),
        "BOOT_SHA16": boot_sha16,
        "dmesg_rc": dmesg_rc,
        "expected_kernel": expected_kernel,
    }


def snapshot_ok(snap, expected_kernel=EXPECTED_KERNEL_RELEASE):
    bad = []
    if snap.get("VB") != "green":
        bad.append("verified_boot=%r" % snap.get("VB"))
    if snap.get("LOCKED") != "1":
        bad.append("flash_locked=%r" % snap.get("LOCKED"))
    if snap.get("SELINUX") != "Enforcing":
        bad.append("selinux=%r" % snap.get("SELINUX"))
    if snap.get("PANIC") != "1":
        bad.append("panic_on_oops=%r" % snap.get("PANIC"))
    if snap.get("UNAME") != expected_kernel:
        bad.append("kernel_release_mismatch")
    if snap.get("PROC_EXISTS") != "0":
        bad.append("proc_node_already_exists")
    if snap.get("MOD_LEDGER") != "0":
        bad.append("ledger_module_already_loaded")
    if snap.get("MOD_MEMBUF") != "1":
        bad.append("mem_buf_dev_not_loaded")
    if snap.get("MOD_IOMMU") != "1":
        bad.append("qcom_iommu_util_not_loaded")
    return (not bad), bad


def _invariants(snap, ok, bad):
    return {
        "ok": ok,
        "bad": bad,
        "verified_boot_green": snap.get("VB") == "green",
        "flash_locked_1": snap.get("LOCKED") == "1",
        "selinux_enforcing": snap.get("SELINUX") == "Enforcing",
        "panic_on_oops_1": snap.get("PANIC") == "1",
        "kernel_release_match": snap.get("UNAME") == snap.get("expected_kernel"),
        "mem_buf_dev_loaded": snap.get("MOD_MEMBUF") == "1",
        "qcom_iommu_util_loaded": snap.get("MOD_IOMMU") == "1",
        "ledger_absent": snap.get("PROC_EXISTS") == "0",
        "crash_markers": snap.get("CRASH_COUNT"),
        "uptime_before": snap.get("UPTIME"),
        "boot_sha16": snap.get("BOOT_SHA16"),
    }


def live_ledger_status_ok(result):
    status = result.get("kgsl_status")
    if status is None and isinstance(result.get("bucket_report"), dict):
        status = result["bucket_report"].get("kgsl_status")
    return status == "OK"


def validate_ledger_result(result):
    _require(isinstance(result, dict), "ledger_result_invalid")
    _require(result.get("ok") is True, "ledger_ok_false")
    _require(result.get("report_complete") is True, "ledger_report_incomplete")
    _require(live_ledger_status_ok(result), "ledger_kgsl_status_not_ok")
    _require(type(result.get("rmmod_rc")) is int and result.get("rmmod_rc") == 0,
             "ledger_rmmod_rc_not_zero")
    _require(result.get("cleanup_ok") is True, "ledger_cleanup_not_ok")
    invariants_post = result.get("invariants_post")
    if isinstance(invariants_post, dict):
        _require(invariants_post.get("ok") is True, "ledger_post_invariants_failed")
    return {"ok": True}


def collect_local_ledger(system, ko_path, raw_out_path, json_out_path,
                         expected_ko_sha256=LEDGER_KO_SHA256,
                         expected_kernel=EXPECTED_KERNEL_RELEASE,
                         sleep_fn=None):
    ko_path = Path(ko_path)
    _require(ko_path.is_file(), "ledger_module_missing")
    module_sha = _file_sha(ko_path)
    _require(module_sha == expected_ko_sha256, "ledger_module_sha256_mismatch")
    module_bytes = ko_path.stat().st_size
    result = {
        "ok": False,
        "stage": "init",
        "privacy": "no serial/boot_id/mac/wifi/session output",
        "module_sha256": module_sha,
        "module_bytes": module_bytes,
        "invariants_pre": {},
        "invariants_post": {},
        "cleanup_ok": False,
        "rmmod_rc": None,
    }
    raw_text = None
    loaded = False
    failure = None
    pre_ok = False
    crash_pre = None
    boot_pre = None
    try:
        result["stage"] = "pre_invariants"
        pre = stock_snapshot(system, expected_kernel)
        ok_pre, bad_pre = snapshot_ok(pre, expected_kernel)
        result["invariants_pre"] = _invariants(pre, ok_pre, bad_pre)
        pre_ok = ok_pre
        crash_pre = pre.get("CRASH_COUNT")
        boot_pre = pre.get("BOOT_SHA16")
        if not ok_pre:
            raise KgslError("pre_invariants_failed:" + ",".join(bad_pre))
        result["stage"] = "insmod"
        rc, _out, err = system.run(["insmod", str(ko_path)], timeout=30)
        if rc != 0:
            raise KgslError("insmod_failed_rc_" + str(rc))
        loaded = True
        if sleep_fn is not None:
            sleep_fn(0.2)
        else:
            system.sleep(0.2)
        result["stage"] = "read_proc"
        raw_text = system.read_text(LEDGER_PROC)
        if not isinstance(raw_text, str) or not raw_text:
            raise KgslError("ledger_proc_report_empty")
        Path(raw_out_path).write_text(raw_text, encoding="utf-8")
    except Exception as exc:
        failure = str(exc) or type(exc).__name__
        result["error"] = failure
        _record_diag(result, 'kgsl', 'collect_ledger', exc)
    finally:
        if loaded:
            try:
                rc, _out, _err = system.run(["rmmod", LEDGER_MODULE], timeout=30)
                result["rmmod_rc"] = 0 if rc == 0 else "error"
            except Exception as exc:
                result["rmmod_rc"] = "error"
                result["rmmod_error"] = type(exc).__name__
                _record_diag(result, 'kgsl', 'rmmod_ledger', exc)
        else:
            result["rmmod_rc"] = 0

    if failure is not None and raw_text is None:
        result["stage"] = "error"
        result["cleanup_ok"] = False
        Path(json_out_path).write_text(
            json.dumps(result, indent=2, default=str) + "\n", encoding="utf-8")
        raise KgslError(failure)

    try:
        result["stage"] = "post_invariants"
        post = stock_snapshot(system, expected_kernel)
        ok_post, bad_post = snapshot_ok(post, expected_kernel)
        crash_post = None
        try:
            crash_post = int(post.get("CRASH_COUNT"))
        except (TypeError, ValueError):
            crash_post = None
        same_boot = False
        if boot_pre and post.get("BOOT_SHA16"):
            same_boot = post.get("BOOT_SHA16") == boot_pre
        try:
            crash_pre_int = int(crash_pre)
        except (TypeError, ValueError):
            crash_pre_int = None
        no_new_crash = (crash_pre_int is not None and crash_post is not None
                        and crash_post <= crash_pre_int)
        result["invariants_post"] = {
            "ok": ok_post,
            "bad": bad_post,
            "proc_node_absent": post.get("PROC_EXISTS") == "0",
            "module_absent": post.get("MOD_LEDGER") == "0",
            "mem_buf_dev_loaded": post.get("MOD_MEMBUF") == "1",
            "qcom_iommu_util_loaded": post.get("MOD_IOMMU") == "1",
            "same_boot": same_boot,
            "no_new_crash_markers": no_new_crash,
            "crash_markers_after": crash_post,
            "uptime_after": post.get("UPTIME"),
            "boot_sha16": post.get("BOOT_SHA16"),
        }
        if not ok_post or not same_boot or not no_new_crash:
            warnings = list(bad_post)
            if not same_boot:
                warnings.append("boot_not_same")
            if not no_new_crash:
                warnings.append("new_crash_markers")
            result["post_warnings"] = warnings
        result["cleanup_ok"] = bool(
            result.get("rmmod_rc") == 0
            and post.get("PROC_EXISTS") == "0"
            and post.get("MOD_LEDGER") == "0")
    except Exception as exc:
        result["post_check_error"] = type(exc).__name__
        result["cleanup_ok"] = False
        _record_diag(result, 'kgsl', 'post_check', exc)

    parsed = ledger_parser.parse_report(raw_text)
    bucket = ledger_parser.build_bucket_report(parsed)
    result["stage"] = "parse"
    result["report_complete"] = bucket["report_complete"]
    result["incomplete_reasons"] = bucket["incomplete_reasons"]
    result["bucket_report"] = bucket
    result["kgsl_status"] = bucket.get("kgsl_status")
    result["kgsl_secure_run_list"] = parsed["kgsl_secure_run_list"]
    result["ok"] = bool(
        bucket["report_complete"]
        and result.get("rmmod_rc") == 0
        and result.get("cleanup_ok") is True
        and result.get("invariants_post", {}).get("ok") is True)
    if not result["ok"]:
        result["error"] = result.get("error") or "ledger_collection_not_clean"
    Path(json_out_path).write_text(
        json.dumps(result, indent=2, default=str) + "\n", encoding="utf-8")
    validate_ledger_result(result)
    return result


def snapshot_iomem(system, out_path):
    out_path = Path(out_path)
    try:
        text = system.read_text("/proc/iomem")
    except OSError:
        raise KgslError("iomem_snapshot_missing")
    if not isinstance(text, str) or not text.strip():
        raise KgslError("iomem_snapshot_empty")
    lines = text.replace("\r", "").splitlines()
    entries = []
    for line in lines:
        if not line.strip():
            continue
        match = IOMEM_LINE_RE.match(line)
        if not match:
            raise KgslError("iomem_snapshot_malformed")
        lo = int(match.group(1), 16)
        hi = int(match.group(2), 16)
        desc = match.group(3).strip()
        entries.append((lo, hi, desc))
    if not entries:
        raise KgslError("iomem_snapshot_empty")
    system_reserved = [e for e in entries if "System RAM" in e[2]]
    reserved = [e for e in entries if "reserved" in e[2].lower()]
    if not system_reserved:
        raise KgslError("iomem_snapshot_no_system_ram")
    if all(lo == 0 and hi == 0 for lo, hi, _d in entries):
        raise KgslError("iomem_snapshot_redacted")
    if any(lo == 0 and hi == 0 and desc for lo, hi, desc in entries):
        raise KgslError("iomem_snapshot_redacted")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    digest = hashlib.sha256(out_path.read_bytes()).hexdigest()
    return {
        "ok": True,
        "bytes": out_path.stat().st_size,
        "sha256": digest,
        "line_count": len(entries),
        "system_ram_lines": len(system_reserved),
        "reserved_lines": len(reserved),
    }


def validate_dtb_output(out_dir, mode=DTB_MODE, boot_six_cpus=False):
    out_dir = Path(out_dir)
    _require(type(boot_six_cpus) is bool, "dtb_boot_six_bool")
    dtb_path = out_dir / DTB_FILENAME
    _require(dtb_path.is_file(), "dtb_missing")
    size = dtb_path.stat().st_size
    _require(0 < size <= DTB_SPAN_BYTES, "dtb_size_exceeds_span")
    with dtb_path.open("rb") as handle:
        _require(handle.read(4) == DTB_MAGIC, "dtb_magic_mismatch")
    manifest_path = out_dir / "BUILD-MANIFEST.json"
    _require(manifest_path.is_file(), "dtb_manifest_missing")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise KgslError("dtb_manifest_invalid")
    tier2 = manifest.get("tier2") if isinstance(manifest, dict) else None
    info = tier2.get(mode) if isinstance(tier2, dict) else None
    _require(isinstance(info, dict), "dtb_manifest_mode_missing")
    _require(info.get("filename") == DTB_FILENAME and info.get("bytes") == size,
             "dtb_manifest_mismatch")
    coverage = info.get("kgsl_secure_coverage")
    _require(isinstance(coverage, dict)
             and type(coverage.get("exposed_pages")) is int
             and coverage.get("exposed_pages") == 0,
             "dtb_exposed_pages_nonzero")
    _require(info.get("iomem_reserved_intersection_bytes") == 0,
             "dtb_iomem_reserved_intersection")
    _require(info.get("release_outside_system_ram_bytes") == 0,
             "dtb_release_outside_system_ram")
    bounds = validate_candidate_dtb_bounds(dtb_path)
    bootargs_cpu_limit = None
    if boot_six_cpus:
        _require(info.get("boot_six_cpus") is True,
                 "dtb_boot_six_report_missing")
        bootargs_cpu_limit = validate_boot_six_cpus_bootargs(dtb_path)
    dtb_sha = _file_sha(dtb_path)
    report = {
        "ok": True,
        "dtb_path": str(dtb_path),
        "dtb_sha256": dtb_sha,
        "bytes": size,
        "magic": "0xd00dfeed",
        "mode": mode,
        "exposed_pages": coverage["exposed_pages"],
        "covered_pages": coverage.get("covered_pages"),
        "total_pages": coverage.get("total_pages"),
        "iomem_reserved_intersection_bytes": info["iomem_reserved_intersection_bytes"],
        "release_outside_system_ram_bytes": info["release_outside_system_ram_bytes"],
        "net_release_gib": info.get("net_release_gib"),
        "margin_bytes": info.get("margin_bytes"),
        "double_build_byte_identical": info.get("double_build_byte_identical"),
        "initrd_start": bounds["initrd_start"],
        "initrd_end": bounds["initrd_end"],
        "initrd_capacity": bounds["initrd_capacity"],
        "initrd_capacity_limit": bounds["initrd_capacity_limit"],
    }
    if boot_six_cpus:
        report["boot_six_cpus"] = True
        report["bootargs_cpu_limit"] = bootargs_cpu_limit
    return report


def generate_dtb(generator_path, baseline_path, ledger_json, raw_txt,
                 iomem_path, out_dir, asset_pins=None, python=None,
                 timeout=180, mode=DTB_MODE, boot_six_cpus=False,
                 fatal_sig_diag=False):
    generator_path = Path(generator_path).resolve()
    baseline_path = Path(baseline_path).resolve()
    _require(generator_path.is_file(), "dtb_generator_missing")
    _require(baseline_path.is_file(), "dtb_baseline_missing")
    ledger_json = Path(ledger_json).resolve()
    raw_txt = Path(raw_txt).resolve()
    iomem_path = Path(iomem_path).resolve()
    check = json.loads(ledger_json.read_text(encoding="utf-8"))
    validate_ledger_result(check)
    out_dir = Path(out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    python = python or sys.executable
    cmd = [
        str(python), "-B", str(generator_path), "--mode", mode,
        "--baseline", str(baseline_path),
        "--ledger", str(ledger_json), "--raw", str(raw_txt),
        "--iomem", str(iomem_path), "--out-dir", str(out_dir),
    ]
    if asset_pins is not None:
        cmd += ["--asset-pins", str(Path(asset_pins).resolve())]
    if boot_six_cpus:
        cmd.append("--boot-six-cpus")
    if fatal_sig_diag:
        cmd.append("--fatal-sig-diag")
    try:
        proc = subprocess.run(
            cmd, capture_output=True, timeout=timeout, cwd=str(out_dir))
    except Exception as exc:
        _record_diag(None, 'kgsl', 'dtb_generator', exc)
        raise KgslError("dtb_generator_failed:" + type(exc).__name__)
    stdout = (proc.stdout or b"").decode("utf-8", "replace")
    stderr = (proc.stderr or b"").decode("utf-8", "replace")
    if proc.returncode != 0:
        raise KgslError("dtb_generator_rc_" + str(proc.returncode) + ":" + stderr[-200:])
    report = validate_dtb_output(
        out_dir, mode, boot_six_cpus=boot_six_cpus)
    report["generator_stdout_tail"] = stdout[-400:]
    return report


def collect_kgsl_and_dtb(system, ko_path, work_dir, generator_path,
                         baseline_path, asset_pins=None, python=None,
                         expected_kernel=EXPECTED_KERNEL_RELEASE,
                         boot_six_cpus=False, fatal_sig_diag=False):
    work_dir = Path(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    raw_path = work_dir / "kgsl_v132_raw.txt"
    ledger_path = work_dir / "kgsl_v132_ledger.json"
    iomem_path = work_dir / "proc-iomem.txt"
    dtb_dir = work_dir / "kgsl_dtb"
    ledger = collect_local_ledger(
        system, ko_path, raw_path, ledger_path,
        expected_kernel=expected_kernel)
    iomem = snapshot_iomem(system, iomem_path)
    dtb = generate_dtb(
        generator_path, baseline_path, ledger_path, raw_path, iomem_path,
        dtb_dir, asset_pins=asset_pins, python=python,
        boot_six_cpus=boot_six_cpus, fatal_sig_diag=fatal_sig_diag)
    return {
        "ok": True,
        "ledger": ledger,
        "ledger_summary": {
            "ok": ledger.get("ok"),
            "report_complete": ledger.get("report_complete"),
            "kgsl_status": ledger.get("kgsl_status"),
            "rmmod_rc": ledger.get("rmmod_rc"),
            "cleanup_ok": ledger.get("cleanup_ok"),
            "run_count": len(ledger.get("kgsl_secure_run_list", [])),
            "module_sha256": ledger.get("module_sha256"),
            "invariants_pre": ledger.get("invariants_pre"),
            "invariants_post": ledger.get("invariants_post"),
        },
        "iomem": iomem,
        "dtb": dtb,
        "paths": {
            "raw": str(raw_path),
            "ledger_json": str(ledger_path),
            "iomem": str(iomem_path),
        },
    }
