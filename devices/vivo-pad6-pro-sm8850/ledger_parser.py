"""Pure-Python parser for the ram16g_ro_ledger /proc report (v1.3.2).

Derived from the host collector's parsing/validation functions only; contains
no transport or device-access code. Reference device: vivo Pad6 Pro (SM8850).
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import re


MODULE_NAME = "ram16g_ro_ledger"
PROC_PATH = "/proc/ram16g_ro_ledger"
REMOTE_KO = "/data/local/tmp/ram16g_ro_ledger.ko"
EXPECTED_KERNEL = "6.12.58-android16-6-g0a092cc0037a-abogki521987229-4k"
BUCKET_SHIFT = 28  # 256 MiB
BUCKET_SIZE = 1 << BUCKET_SHIFT
MEM_LIMIT_END = 0xBD8000000  # Stock /proc/zoneinfo Normal end / mem= limit

EXCLUDES = [
    ("84a", 0x0000000084A00000, 0x000000008AA00000, 1),
    ("880", 0x0000000880000000, 0x00000008AF6FD000, 2),
    ("8c", 0x00000008C0000000, 0x0000000A00000000, 4),
    ("bc", 0x0000000BC0000000, 0x0000000C00000000, 8),
]
KNOWN_STATIC = {
    "880": [(0x880000000, 0x886000000, "lcp_dare_96MiB")],
}
COVERAGE_GAPS = [
    "qcom_dma_heaps secure system pools (not in mem_buf_dev vmperm)",
    "gh_rm / qcom-scm memparcel ownership without a mem_buf vmperm",
    "old mem_buf module objects (archive binary missing; xmem_total_size=0 only)",
    "qrtr-gunyah / msm_sharedmem (no exported global page ledger)",
    "secure_buffer hyp_assign events are transient; no persistent table",
    "qcom_iommu_util only covers its own page_pool_xa, not every IOMMU table",
    "qcom_iommu_util page_pool_xa lists idle cached pgtable pages only; active SMMU page-table pages (vmid 0/9/10/11) are not in any global list",
    "qcom_iommu_util vmid!=0 pages use SCM ACL HLOS(3:6)+subsys(vmid:4) (HLOS retains RW); vmid=0 pages skip SCM entirely",
    "mem_buf_dev vmperm_list/xa record mem_buf vmperms (live all HLOS vmid=3 perm=7); direct qcom_scm_assign_mem/hyp_assign_table/ghd_rm_mem_lend users are not globally enumerated",
    "msm_kgsl global memdescs are enumerated fail-closed (flags & 0x10 secure); per-process/context secure memdescs via kgsl_alloc_secure_page / kgsl_lock_sgt are not in a global list and remain uncovered",
    "firmware / Gunyah / XPU static protections are invisible to HLOS ledgers",
]


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_kv(tokens: str) -> dict:
    out = {}
    for tok in tokens.split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k] = v
    return out


def parse_report(text: str) -> dict:
    lines = [ln.rstrip("\r\n") for ln in text.splitlines()]
    rep = {
        "header_ok": bool(lines and lines[0].startswith(
            "# ram16g_ro_ledger")),
        "end_seen": False,
        "symbols": {},
        "resolver_detail": {},
        "symbol_details": {},
        "exclude_defs": {},
        "limits": {},
        "self": {},
        "list_entries": {},
        "xa_entries": {},
        "list_count": 0,
        "xa_count": 0,
        "sgl_ranges": [],
        "sgl_issues": [],
        "sgl_cov": {},
        "coverage_issues": [],
        "iommu_pages": {},
        "iommu_pfn_dumps": {},
        "membuf_current_vmid": {},
        "iommu_allocs": [],
        "iommu_buckets": {},
        "iommu_overflow_pages": 0,
        "iommu_page_pool_count_raw": None,
        "iommu_summary": {},
        "membuf_list_summary": {},
        "membuf_xa_summary": {},
        "kgsl_driver": None,
        "kgsl_status": None,
        "kgsl_globals": [],
        "kgsl_diags": [],
        "kgsl_secure_buckets": {},
        "kgsl_secure_summary": {},
        "kgsl_secure_runs": {},
        "kgsl_secure_run_list": [],
        "kgsl_issues": [],
        "anomaly_lines": [],
        "truncation_lines": [],
        "unknown_lines": [],
    }
    for raw in lines:
        ln = raw.strip()
        if not ln:
            continue
        if ln.startswith("#"):
            continue
        if "=" not in ln:
            rep["unknown_lines"].append(ln[:120])
            continue
        key, val = ln.split("=", 1)
        kv = parse_kv(val)
        if key == "end":
            if val.strip() == "1":
                rep["end_seen"] = True
        elif key == "symbols":
            rep["symbols"] = kv
        elif key == "resolver_detail":
            rep["resolver_detail"] = kv
        elif key == "symbol_detail":
            if "name" in kv:
                rep["symbol_details"][kv["name"]] = kv
            else:
                rep["unknown_lines"].append(ln[:120])
        elif key == "exclude":
            # value uses name:lo-hi comma-separated
            for part in val.split(","):
                if ":" in part and "-" in part:
                    nm, rng = part.split(":", 1)
                    lo_s, hi_s = rng.split("-", 1)
                    try:
                        rep["exclude_defs"][nm] = (int(lo_s, 16),
                                                   int(hi_s, 16))
                    except ValueError:
                        rep["unknown_lines"].append(ln[:120])
        elif key == "limits":
            rep["limits"] = kv
        elif key == "self":
            rep["self"] = kv
        elif key == "membuf_list":
            if "obj" in kv:
                try:
                    obj = int(kv["obj"])
                except ValueError:
                    rep["anomaly_lines"].append(ln[:160])
                    continue
                entry = {
                    "obj": obj,
                    "handle": int(kv.get("handle", "0")),
                    "handle_hex": kv.get("handle_hex", ""),
                    "state": kv.get("state", ""),
                    "cur_perm": kv.get("cur_perm", ""),
                    "size": int(kv.get("size", "0")),
                    "nvmids": int(kv.get("nvmids", "0")),
                    "max_vmids": int(kv.get("max_vmids", "0")),
                    "xa_member": int(kv.get("xa_member", "0")),
                    "truncated": int(kv.get("truncated", "0")),
                    "vmids": [],
                    "sgl": [],
                }
                rep["list_entries"][obj] = entry
                rep["list_count"] += 1
            elif kv.get("unavailable") or "error" in kv:
                rep["anomaly_lines"].append(ln[:160])
        elif key == "membuf_vmid":
            if "obj" in kv:
                try:
                    obj = int(kv["obj"])
                except ValueError:
                    continue
                e = rep["list_entries"].get(obj)
                if e is not None:
                    e["vmids"].append({
                        "idx": int(kv.get("idx", "0")),
                        "vmid": int(kv.get("vmid", "0")),
                        "perm": int(kv.get("perm", "0")),
                    })
        elif key == "membuf_sgl":
            if "pa" in kv and "-" in kv["pa"]:
                try:
                    lo_s, hi_s = kv["pa"].split("-", 1)
                    lo, hi = int(lo_s, 16), int(hi_s, 16)
                    obj = int(kv.get("obj", "-1"))
                    rec = {
                        "obj": obj,
                        "range": int(kv.get("range", "0")),
                        "lo": lo,
                        "hi": hi,
                        "bytes": int(kv.get("bytes", "0")),
                        "excl_mask": int(kv.get("excl_mask", "0")),
                    }
                    rep["sgl_ranges"].append(rec)
                    if obj in rep["list_entries"]:
                        rep["list_entries"][obj]["sgl"].append(rec)
                except ValueError:
                    rep["sgl_issues"].append(ln[:160])
            elif "error" in kv or "chain_unsupported" in kv:
                rep["sgl_issues"].append(ln[:160])
            elif "chain_error" in kv:
                rep["sgl_issues"].append(ln[:160])
        elif key == "membuf_sgl_cov":
            try:
                obj = int(kv["obj"])
                cov = {
                    "obj": obj,
                    "walked_entries": int(kv["walked_entries"]),
                    "expected_entries": int(kv["expected_entries"]),
                    "chain_jumps": int(kv.get("chain_jumps", "0")),
                    "sgl_bytes_sum": int(kv["sgl_bytes_sum"]),
                    "range_bytes_sum": int(kv["range_bytes_sum"]),
                    "vmperm_size": int(kv["vmperm_size"]),
                    "coverage_gap_bytes": int(kv["coverage_gap_bytes"]),
                    "truncated": int(kv.get("truncated", "0")),
                    "end_seen": int(kv.get("end_seen", "0")),
                    "coverage_short": int(kv.get("coverage_short", "0")),
                }
                rep["sgl_cov"][obj] = cov
                if obj in rep["list_entries"]:
                    rep["list_entries"][obj]["cov"] = cov
            except (KeyError, ValueError):
                rep["sgl_issues"].append(ln[:160])
        elif key == "membuf_sgl_truncated":
            rep["truncation_lines"].append(ln[:160])
        elif key == "membuf_list_truncated":
            rep["truncation_lines"].append(ln[:160])
        elif key == "membuf_list_anomaly":
            rep["anomaly_lines"].append(ln[:160])
        elif key == "membuf_list_summary":
            rep["membuf_list_summary"] = kv
        elif key == "membuf_xa":
            if "key" in kv:
                try:
                    key_i = int(kv["key"], 16)
                    rec = {
                        "key": key_i,
                        "handle": int(kv.get("handle", "0")),
                        "size": int(kv.get("size", "0")),
                        "nvmids": int(kv.get("nvmids", "0")),
                        "max_vmids": int(kv.get("max_vmids", "0")),
                        "truncated": int(kv.get("truncated", "0")),
                        "match": int(kv.get("match", "0")),
                        "vmids": [],
                    }
                    rep["xa_entries"][key_i] = rec
                    rep["xa_count"] += 1
                except ValueError:
                    rep["sgl_issues"].append(ln[:160])
            elif "unavailable" in kv or "error" in kv:
                rep["anomaly_lines"].append(ln[:160])
        elif key == "membuf_xa_vmid":
            if "key" in kv:
                try:
                    key_i = int(kv["key"], 16)
                    e = rep["xa_entries"].get(key_i)
                    if e is not None:
                        e["vmids"].append({
                            "idx": int(kv.get("idx", "0")),
                            "vmid": int(kv.get("vmid", "0")),
                            "perm": int(kv.get("perm", "0")),
                        })
                except ValueError:
                    pass
        elif key == "membuf_xa_summary":
            rep["membuf_xa_summary"] = kv
        elif key == "membuf_xa_anomaly":
            rep["anomaly_lines"].append(ln[:160])
        elif key == "iommu_pool_alloc":
            if "key" in kv:
                rep["iommu_allocs"].append(kv)
            else:
                rep["anomaly_lines"].append(ln[:160])
        elif key == "iommu_pool_page":
            if "key" in kv and "pfn" in kv and "pa" in kv:
                try:
                    k = int(kv["key"], 0)
                    rep["iommu_pages"].setdefault(k, []).append({
                        "index": int(kv.get("index", "0")),
                        "vmid": int(kv.get("vmid", "0")),
                        "pfn": int(kv["pfn"], 16),
                        "pa": int(kv["pa"], 16),
                    })
                except ValueError:
                    rep["anomaly_lines"].append(ln[:160])
            else:
                rep["anomaly_lines"].append(ln[:160])
        elif key == "iommu_pool_pfn_dump":
            if "key" in kv:
                try:
                    k = int(kv["key"], 0)
                    rep["iommu_pfn_dumps"][k] = {
                        "key": k,
                        "pages": int(kv.get("pages", "0")),
                        "emitted": int(kv.get("emitted", "0")),
                        "limit": int(kv.get("limit", "0")),
                        "complete": int(kv.get("complete", "0")),
                    }
                except ValueError:
                    rep["anomaly_lines"].append(ln[:160])
            else:
                rep["anomaly_lines"].append(ln[:160])
        elif key == "iommu_bucket":
            try:
                b = int(kv["bucket"])
                rep["iommu_buckets"][b] = {
                    "bucket": b,
                    "start": int(kv.get("start", "0"), 16),
                    "size": int(kv.get("size", "0"), 16),
                    "pages": int(kv.get("pages", "0")),
                    "bytes": int(kv.get("bytes", "0")),
                    "excl_mask": int(kv.get("excl_mask", "0")),
                }
            except (ValueError, KeyError):
                rep["anomaly_lines"].append(ln[:160])
        elif key == "iommu_bucket_overflow":
            try:
                rep["iommu_overflow_pages"] = int(kv.get("pages", "0"))
            except ValueError:
                pass
        elif key == "iommu_page_pool_count":
            rep["iommu_page_pool_count_raw"] = kv.get("raw")
        elif key == "iommu_summary":
            rep["iommu_summary"] = kv
        elif key == "iommu_pool":
            if "unavailable" in kv or "error" in kv:
                rep["anomaly_lines"].append(ln[:160])
        elif key == "membuf_sgt":
            if "obj" in kv:
                try:
                    obj = int(kv["obj"])
                    if obj in rep["list_entries"]:
                        rep["list_entries"][obj]["sgt"] = {
                            "nents": int(kv.get("nents", "0")),
                            "orig_nents": int(kv.get("orig_nents", "0")),
                        }
                except ValueError:
                    rep["sgl_issues"].append(ln[:160])
        elif key == "membuf_current_vmid":
            rep["membuf_current_vmid"] = kv
        elif key == "kgsl_driver":
            rep["kgsl_driver"] = val.strip()
        elif key == "kgsl_status":
            rep["kgsl_status"] = val.strip()
        elif key == "kgsl_error":
            rep["kgsl_issues"].append(ln[:160])
        elif key == "kgsl_global_diag":
            m_name = re.search(r"(?:^|\s)name=(.*?)(?=\s+size=)", val)
            fields = {}
            if m_name:
                nm = m_name.group(1).strip()
                if len(nm) >= 2 and nm[0] == '"' and nm[-1] == '"':
                    nm = nm[1:-1]
                prefix = val[:m_name.start()]
                rest = val[m_name.end():]
                for tok in (prefix.split() + rest.split()):
                    if "=" in tok:
                        k2, v2 = tok.split("=", 1)
                        fields[k2] = v2
            else:
                nm = ""
                for tok in val.split():
                    if "=" in tok:
                        k2, v2 = tok.split("=", 1)
                        fields[k2] = v2
            try:
                rec = {
                    "idx": int(fields["idx"]),
                    "name": nm,
                    "size": int(fields["size"]),
                    "flags": int(fields["flags"], 0),
                    "sgt_raw": int(fields["sgt_raw"], 0),
                }
                if not nm or any(not (0x20 <= ord(ch) <= 0x7e)
                                 for ch in nm):
                    rep["kgsl_issues"].append(ln[:160])
                else:
                    rep["kgsl_diags"].append(rec)
            except (KeyError, ValueError):
                rep["kgsl_issues"].append(ln[:160])
        elif key == "kgsl_global":
            m_name = re.search(r"(?:^|\s)name=(.*?)(?=\s+size=)", val)
            fields = {}
            if m_name:
                nm = m_name.group(1).strip()
                if len(nm) >= 2 and nm[0] == '"' and nm[-1] == '"':
                    nm = nm[1:-1]
                prefix = val[:m_name.start()]
                rest = val[m_name.end():]
                for tok in (prefix.split() + rest.split()):
                    if "=" in tok:
                        k2, v2 = tok.split("=", 1)
                        fields[k2] = v2
            else:
                nm = ""
                for tok in val.split():
                    if "=" in tok:
                        k2, v2 = tok.split("=", 1)
                        fields[k2] = v2
            try:
                rec = {
                    "idx": int(fields["idx"]),
                    "name": nm,
                    "size": int(fields["size"]),
                    "flags": int(fields["flags"], 0),
                    "secure": int(fields["secure"]),
                    "nents": int(fields["nents"]),
                    "walked": int(fields["walked"]),
                    "bytes_sum": int(fields["bytes_sum"]),
                    "gap": int(fields["gap"]),
                    "sgt_null": int(fields.get("sgt_null", "0")),
                    "has_sgt_null": "sgt_null" in fields,
                }
                for opt in ("orig_nents", "chain_jumps", "pages"):
                    if opt in fields:
                        rec[opt] = int(fields[opt])
                if not nm or any(not (0x20 <= ord(ch) <= 0x7e)
                                 for ch in nm):
                    rep["kgsl_issues"].append(ln[:160])
                rep["kgsl_globals"].append(rec)
            except (KeyError, ValueError):
                rep["kgsl_issues"].append(ln[:160])
        elif key == "kgsl_secure_bucket":
            try:
                b = int(kv["bucket"])
                rec = {
                    "bucket": b,
                    "start": int(kv["start"], 16),
                    "size": int(kv["size"], 16),
                    "pages": int(kv["pages"]),
                    "bytes": int(kv["bytes"]),
                    "excl_mask": int(kv["excl_mask"]),
                }
                if b in rep["kgsl_secure_buckets"]:
                    rep["kgsl_issues"].append(
                        f"duplicate kgsl_secure_bucket bucket={b}")
                rep["kgsl_secure_buckets"][b] = rec
            except (KeyError, ValueError):
                rep["kgsl_issues"].append(ln[:160])
        elif key == "kgsl_secure_summary":
            rep["kgsl_secure_summary"] = kv
        elif key == "kgsl_secure_runs":
            rep["kgsl_secure_runs"] = kv
        elif key == "kgsl_secure_run":
            try:
                need = ("idx", "start", "end", "pages", "bytes",
                        "excl_mask")
                if any(k not in kv for k in need):
                    raise KeyError("missing field")
                rec = {
                    "idx": int(kv["idx"]),
                    "start": int(kv["start"], 0),
                    "end": int(kv["end"], 0),
                    "pages": int(kv["pages"]),
                    "bytes": int(kv["bytes"]),
                    "excl_mask": int(kv["excl_mask"]),
                }
                if any(r["idx"] == rec["idx"]
                       for r in rep["kgsl_secure_run_list"]):
                    rep["kgsl_issues"].append(
                        f"duplicate kgsl_secure_run idx={rec['idx']}")
                rep["kgsl_secure_run_list"].append(rec)
            except (KeyError, ValueError):
                rep["kgsl_issues"].append(ln[:160])
        elif key in ("report",):
            pass
        else:
            rep["unknown_lines"].append(ln[:120])
    return rep


def report_complete(rep: dict) -> tuple[bool, list[str]]:
    reasons = []
    version = str(rep["self"].get("version", ""))
    is_v13 = version.startswith("1.3.")
    is_v131 = version.startswith(("1.3.1", "1.3.2"))
    is_v132 = version.startswith("1.3.2")
    if not rep["header_ok"]:
        reasons.append("missing module header")
    if not rep["end_seen"]:
        reasons.append("missing end=1 terminator")
    self_kv = rep["self"]
    if self_kv.get("status") != "OK":
        reasons.append(f"self status={self_kv.get('status')!r}")
    for k in ("nofault_errors", "limit_hits", "anomalies", "missing_symbols"):
        try:
            if int(self_kv.get(k, "1")) != 0:
                reasons.append(f"{k}={self_kv.get(k)}")
        except ValueError:
            reasons.append(f"{k} unparsable")
    sym = rep["symbols"]
    if sym.get("resolver") != "ok" and sym.get("module_resolver") != "ok":
        reasons.append(f"resolver={sym.get('resolver')!r} "
                       f"module_resolver={sym.get('module_resolver')!r}")
    required_syms = ("vmperm_list", "vmperm_xa", "vmperm_list_lock",
                     "page_pool_xa", "page_pool_xa_lock")
    if is_v13:
        required_syms = required_syms + ("kgsl_driver",)
    for k in required_syms:
        if sym.get(k) != "ok":
            reasons.append(f"symbol {k}={sym.get(k)!r}")
        if k in rep["symbol_details"]:
            detail_status = rep["symbol_details"][k].get("status")
            if detail_status != sym.get(k):
                reasons.append(
                    f"symbol detail mismatch {k}: "
                    f"{detail_status!r} vs {sym.get(k)!r}")
    if rep["anomaly_lines"]:
        reasons.append(f"{len(rep['anomaly_lines'])} anomaly lines")
    if rep["kgsl_issues"]:
        reasons.append(f"{len(rep['kgsl_issues'])} KGSL issue lines: " +
                       "; ".join(rep["kgsl_issues"][:4]))
    if rep["sgl_issues"]:
        reasons.append(f"{len(rep['sgl_issues'])} SGL issue lines")
    if rep["truncation_lines"]:
        reasons.append(f"{len(rep['truncation_lines'])} truncation lines")
    if rep["iommu_overflow_pages"]:
        reasons.append("iommu bucket overflow")
    for e in rep["list_entries"].values():
        if e["truncated"]:
            reasons.append(f"vmperm obj={e['obj']} vmid list truncated")
        if e["xa_member"] == 2:
            reasons.append(f"vmperm obj={e['obj']} xa membership unknown")
    for e in rep["xa_entries"].values():
        if e["truncated"]:
            reasons.append(f"xa key=0x{e['key']:x} vmid list truncated")
    if rep["membuf_list_summary"]:
        for k in ("bad",):
            if int(rep["membuf_list_summary"].get(k, "0")) != 0:
                reasons.append(f"list summary {k}!=0")
    if rep["membuf_xa_summary"]:
        if int(rep["membuf_xa_summary"].get("truncated", "0")) != 0:
            reasons.append("xa summary truncated")
    if rep["iommu_summary"]:
        if int(rep["iommu_summary"].get("bad", "0")) != 0:
            reasons.append("iommu summary bad!=0")
        if int(rep["iommu_summary"].get("truncated", "0")) != 0:
            reasons.append("iommu summary truncated")
    # Cross-check exclude definitions against frozen safe.dtb values.
    for nm, lo, hi, _mask in EXCLUDES:
        got = rep["exclude_defs"].get(nm)
        if got != (lo, hi):
            reasons.append(f"exclude {nm} mismatch: {got} vs {(lo, hi)}")
    # xa/list consistency
    list_handles = {e["handle"] for e in rep["list_entries"].values()}
    for key, e in rep["xa_entries"].items():
        if e["match"] != 1:
            reasons.append(f"xa key=0x{key:x} handle mismatch")
        if e["handle"] not in list_handles:
            reasons.append(f"xa handle 0x{e['handle']:x} not in vmperm_list")
    for e in rep["list_entries"].values():
        h = e["handle"]
        if h != -1 and e["xa_member"] != 1:
            reasons.append(f"list handle {h} not matched in vmperm_xa")
    # If any list handle is present in xa, the counts should agree.
    if rep["xa_count"] and not rep["truncation_lines"]:
        xa_handles = {e["handle"] for e in rep["xa_entries"].values()}
        if xa_handles != (list_handles - {-1}):
            reasons.append("vmperm_xa handle set != vmperm_list handles(-1)")

    # v1.2 strict SGL coverage accounting.  Every vmperm_list object must
    # have a membuf_sgl_cov line proving that the walk consumed all
    # orig_nents entries, summed to the vmperm size, and that the printed
    # merged ranges cover exactly the same bytes.  Old v1.1 reports lack
    # these lines and therefore remain fail-closed incomplete.
    cov_issues = []
    missing_cov = []
    for obj, e in rep["list_entries"].items():
        cov = e.get("cov")
        if cov is None:
            missing_cov.append(obj)
            continue
        sgt = e.get("sgt")
        if sgt is not None:
            if cov["expected_entries"] != sgt["orig_nents"]:
                cov_issues.append(
                    f"obj={obj} cov expected_entries={cov['expected_entries']} "
                    f"!= orig_nents={sgt['orig_nents']}")
        if cov["walked_entries"] != cov["expected_entries"]:
            cov_issues.append(
                f"obj={obj} walked_entries={cov['walked_entries']} "
                f"!= expected_entries={cov['expected_entries']}")
        if cov["sgl_bytes_sum"] != e["size"]:
            cov_issues.append(
                f"obj={obj} sgl_bytes_sum={cov['sgl_bytes_sum']} "
                f"!= vmperm size={e['size']}")
        if cov["range_bytes_sum"] != cov["sgl_bytes_sum"]:
            cov_issues.append(
                f"obj={obj} range_bytes_sum={cov['range_bytes_sum']} "
                f"!= sgl_bytes_sum={cov['sgl_bytes_sum']}")
        if cov["coverage_gap_bytes"] != 0:
            cov_issues.append(
                f"obj={obj} coverage_gap_bytes={cov['coverage_gap_bytes']}")
        if cov["coverage_short"] != 0:
            cov_issues.append(f"obj={obj} coverage_short=1")
        if cov["truncated"] != 0:
            cov_issues.append(f"obj={obj} cov truncated=1")
        parsed_range_bytes = sum(r["bytes"] for r in e["sgl"])
        if parsed_range_bytes != cov["range_bytes_sum"]:
            cov_issues.append(
                f"obj={obj} parsed range bytes={parsed_range_bytes} "
                f"!= range_bytes_sum={cov['range_bytes_sum']}")
    if missing_cov:
        cov_issues.append(
            f"missing membuf_sgl_cov lines for {len(missing_cov)} objects")
    extra_cov = sorted(set(rep["sgl_cov"]) - set(rep["list_entries"]))
    if extra_cov:
        cov_issues.append(
            f"membuf_sgl_cov for unknown objects: {extra_cov[:8]}")

    # v1.2 exact PFN dump for qcom_iommu_util page_pool_xa when <= limit.
    # For v1.2 reports every allocator must carry an iommu_pool_pfn_dump
    # line; when complete=1 the exact page list must match the summary and
    # the 256 MiB bucket histogram.
    is_v12 = version.startswith(("1.2.", "1.3."))
    exact_bucket_pages = {}
    exact_total = 0
    all_exact_complete = True
    alloc_by_key = {}
    for kv in rep["iommu_allocs"]:
        try:
            k = int(kv.get("key", "0"), 0)
            alloc_by_key[k] = kv
        except ValueError:
            cov_issues.append(f"bad iommu_pool_alloc key: {kv}")
    for k, kv in alloc_by_key.items():
        try:
            pages = int(kv.get("pages", "0"))
            vmid = int(kv.get("vmid", "0"))
        except ValueError:
            cov_issues.append(f"bad iommu_pool_alloc fields key={k}")
            continue
        dump = rep["iommu_pfn_dumps"].get(k)
        if dump is None:
            if is_v12:
                cov_issues.append(f"missing iommu_pool_pfn_dump key={k}")
            continue
        if dump["pages"] != pages:
            cov_issues.append(
                f"iommu key={k} dump pages={dump['pages']} != {pages}")
        plist = rep["iommu_pages"].get(k, [])
        if pages <= dump["limit"]:
            if dump["complete"] != 1 or dump["emitted"] != pages:
                cov_issues.append(
                    f"iommu key={k} dump incomplete "
                    f"(pages={pages} emitted={dump['emitted']} "
                    f"complete={dump['complete']})")
            if len(plist) != pages:
                cov_issues.append(
                    f"iommu key={k} exact page lines={len(plist)} != {pages}")
            seen_idx = set()
            for p in plist:
                if p["vmid"] != vmid:
                    cov_issues.append(
                        f"iommu key={k} page vmid={p['vmid']} != {vmid}")
                    break
                if p["index"] in seen_idx:
                    cov_issues.append(
                        f"iommu key={k} duplicate page index={p['index']}")
                    break
                seen_idx.add(p["index"])
                if p["pa"] != (p["pfn"] << 12):
                    cov_issues.append(
                        f"iommu key={k} page pfn/pa mismatch")
                    break
                b = p["pa"] >> BUCKET_SHIFT
                exact_bucket_pages[b] = exact_bucket_pages.get(b, 0) + 1
                exact_total += 1
            if pages and plist:
                pmin = min(p["pfn"] for p in plist)
                pmax = max(p["pfn"] for p in plist)
                try:
                    if pmin != int(kv.get("pfn_min", "0"), 16):
                        cov_issues.append(
                            f"iommu key={k} exact pfn_min mismatch")
                    if pmax != int(kv.get("pfn_max", "0"), 16):
                        cov_issues.append(
                            f"iommu key={k} exact pfn_max mismatch")
                except ValueError:
                    cov_issues.append(f"iommu key={k} bad pfn min/max")
        else:
            all_exact_complete = False
            if dump["complete"] != 0 or dump["emitted"] != 0:
                cov_issues.append(
                    f"iommu key={k} over-limit dump not marked incomplete")
            if plist:
                cov_issues.append(
                    f"iommu key={k} over-limit dump has page lines")
    if all_exact_complete and rep["iommu_pfn_dumps"]:
        if len(rep["iommu_pfn_dumps"]) != len(alloc_by_key):
            all_exact_complete = False
    if all_exact_complete and exact_total:
        for b, cnt in sorted(exact_bucket_pages.items()):
            got = rep["iommu_buckets"].get(b)
            if not got or got["pages"] != cnt:
                cov_issues.append(
                    f"iommu exact page bucket {b} count={cnt} "
                    f"!= bucket histogram")
        if rep["iommu_summary"]:
            try:
                if int(rep["iommu_summary"].get("pages", "0")) != exact_total:
                    cov_issues.append(
                        f"iommu exact pages={exact_total} != summary pages")
            except ValueError:
                cov_issues.append("bad iommu_summary pages")
    rep["coverage_issues"] = cov_issues
    if cov_issues:
        reasons.append(
            f"{len(cov_issues)} SGL/IOMMU coverage issues: " +
            "; ".join(cov_issues[:6]))

    # v1.3 fail-closed KGSL global secure enumeration gates.  v1.2 reports
    # have no kgsl_* lines and remain accepted by the v1.2 rules above.
    if is_v13:
        if rep.get("kgsl_driver") != "ok":
            reasons.append(f"kgsl_driver={rep.get('kgsl_driver')!r}")
        if sym.get("kgsl_driver") != "ok":
            reasons.append(
                f"symbol kgsl_driver={sym.get('kgsl_driver')!r}")
        if rep.get("kgsl_status") != "OK":
            reasons.append(f"kgsl_status={rep.get('kgsl_status')!r}")
        kgsl_globals = rep["kgsl_globals"]
        seen_idx = set()
        secure_globals_calc = 0
        secure_pages_calc = 0
        if not kgsl_globals:
            reasons.append("missing kgsl_global lines")
        for g in kgsl_globals:
            gi = g["idx"]
            if gi in seen_idx:
                reasons.append(f"duplicate kgsl_global idx={gi}")
            seen_idx.add(gi)
            if g["size"] <= 0 or (g["size"] & 0xfff):
                reasons.append(
                    f"kgsl idx={gi} size={g['size']} not 4KiB aligned >0")
            if is_v131 and not g.get("has_sgt_null"):
                reasons.append(
                    f"kgsl idx={gi} missing sgt_null field (v1.3.1)")
            sgt_null = g.get("sgt_null", 0)
            if sgt_null not in (0, 1):
                reasons.append(f"kgsl idx={gi} sgt_null={sgt_null} invalid")
            if g["secure"] != (1 if (g["flags"] & 0x10) else 0):
                reasons.append(
                    f"kgsl idx={gi} secure={g['secure']} "
                    f"flags=0x{g['flags']:x}")
            if sgt_null == 1:
                # Only non-secure fixed/MMIO/carveout globals may have no
                # sgt.  Secure globals with sgt_null are fail-closed.
                if g["secure"]:
                    reasons.append(
                        f"kgsl idx={gi} secure global sgt_null=1")
                if g["nents"] != 0 or g["walked"] != 0:
                    reasons.append(
                        f"kgsl idx={gi} sgt_null=1 but nents/walked nonzero")
                if g["bytes_sum"] != 0:
                    reasons.append(
                        f"kgsl idx={gi} sgt_null=1 bytes_sum="
                        f"{g['bytes_sum']} != 0")
                if g["gap"] != 0:
                    reasons.append(
                        f"kgsl idx={gi} sgt_null=1 gap={g['gap']}")
                if "pages" in g and g["pages"] != 0:
                    reasons.append(
                        f"kgsl idx={gi} sgt_null=1 pages={g['pages']}")
            else:
                if g["gap"] != 0:
                    reasons.append(f"kgsl idx={gi} gap={g['gap']}")
                if g["bytes_sum"] != g["size"]:
                    reasons.append(
                        f"kgsl idx={gi} bytes_sum={g['bytes_sum']} "
                        f"!= size={g['size']}")
                if g["walked"] != g["nents"]:
                    reasons.append(
                        f"kgsl idx={gi} walked={g['walked']} "
                        f"!= nents={g['nents']}")
                if "orig_nents" in g and g["orig_nents"] != g["nents"]:
                    reasons.append(
                        f"kgsl idx={gi} orig_nents={g['orig_nents']} "
                        f"!= nents={g['nents']}")
            if g["secure"]:
                secure_globals_calc += 1
                secure_pages_calc += g["size"] >> 12
            if sgt_null == 0 and "pages" in g and \
                    g["pages"] != (g["size"] >> 12):
                reasons.append(
                    f"kgsl idx={gi} pages={g['pages']} "
                    f"!= size/4096={g['size'] >> 12}")
        if secure_globals_calc < 1:
            reasons.append("kgsl secure_globals=0 (fail-closed)")
        if secure_pages_calc < 1:
            reasons.append("kgsl secure pages=0 (fail-closed)")
        ks = rep["kgsl_secure_summary"]
        if not ks:
            reasons.append("missing kgsl_secure_summary")
        else:
            need = ("globals", "secure_globals", "total_pages",
                    "total_bytes", "bucket_count", "in_excl_84a",
                    "in_excl_880", "in_excl_8c", "in_excl_bc",
                    "in_baseline_safe", "bad", "truncated")
            parsed = {}
            for k in need:
                try:
                    parsed[k] = int(ks[k])
                except (KeyError, ValueError):
                    reasons.append(f"kgsl summary bad/missing {k}")
            if len(parsed) == len(need):
                if parsed["bad"] != 0:
                    reasons.append(f"kgsl summary bad={parsed['bad']}")
                if parsed["truncated"] != 0:
                    reasons.append(
                        f"kgsl summary truncated={parsed['truncated']}")
                if parsed["globals"] != len(kgsl_globals):
                    reasons.append(
                        f"kgsl summary globals={parsed['globals']} "
                        f"!= kgsl_global lines={len(kgsl_globals)}")
                if parsed["secure_globals"] != secure_globals_calc:
                    reasons.append(
                        f"kgsl summary secure_globals="
                        f"{parsed['secure_globals']} "
                        f"!= {secure_globals_calc}")
                if parsed["total_pages"] != secure_pages_calc:
                    reasons.append(
                        f"kgsl summary total_pages={parsed['total_pages']} "
                        f"!= secure global pages={secure_pages_calc}")
                if parsed["total_bytes"] != parsed["total_pages"] * 4096:
                    reasons.append("kgsl summary total_bytes != pages*4096")
                excl_sum = (parsed["in_excl_84a"] + parsed["in_excl_880"] +
                            parsed["in_excl_8c"] + parsed["in_excl_bc"] +
                            parsed["in_baseline_safe"])
                if any(parsed[k] < 0 for k in
                       ("in_excl_84a", "in_excl_880", "in_excl_8c",
                        "in_excl_bc", "in_baseline_safe")):
                    reasons.append("kgsl summary negative exclusion count")
                if excl_sum != parsed["total_pages"]:
                    reasons.append(
                        f"kgsl excl+baseline={excl_sum} "
                        f"!= total_pages={parsed['total_pages']}")
                kb = rep["kgsl_secure_buckets"]
                if parsed["bucket_count"] != len(kb):
                    reasons.append(
                        f"kgsl summary bucket_count="
                        f"{parsed['bucket_count']} != buckets={len(kb)}")
                sum_bpages = 0
                sum_bbytes = 0
                for b, rec in kb.items():
                    if not (0 <= b < 256):
                        reasons.append(f"kgsl bucket out of range: {b}")
                        continue
                    if rec["start"] != (b << BUCKET_SHIFT):
                        reasons.append(
                            f"kgsl bucket={b} start=0x{rec['start']:x}")
                    if rec["size"] != BUCKET_SIZE:
                        reasons.append(
                            f"kgsl bucket={b} size=0x{rec['size']:x}")
                    if rec["pages"] <= 0:
                        reasons.append(
                            f"kgsl bucket={b} pages={rec['pages']}")
                    if rec["bytes"] != rec["pages"] * 4096:
                        reasons.append(
                            f"kgsl bucket={b} bytes!=pages*4096")
                    exp_mask = 0
                    blo = b << BUCKET_SHIFT
                    bhi = blo + BUCKET_SIZE
                    for _nm, elo, ehi, bit in EXCLUDES:
                        if blo < ehi and bhi > elo:
                            exp_mask |= bit
                    if rec["excl_mask"] != exp_mask:
                        reasons.append(
                            f"kgsl bucket={b} excl_mask={rec['excl_mask']} "
                            f"expected={exp_mask}")
                    sum_bpages += rec["pages"]
                    sum_bbytes += rec["bytes"]
                if sum_bpages != parsed["total_pages"]:
                    reasons.append(
                        f"kgsl bucket pages sum={sum_bpages} "
                        f"!= total_pages={parsed['total_pages']}")
                if sum_bbytes != parsed["total_bytes"]:
                    reasons.append(
                        f"kgsl bucket bytes sum={sum_bbytes} "
                        f"!= total_bytes={parsed['total_bytes']}")
                runs = rep["kgsl_secure_runs"]
                if not runs:
                    reasons.append("missing kgsl_secure_runs")
                else:
                    try:
                        rc = int(runs["count"])
                        if rc < 1 or rc > parsed["total_pages"]:
                            reasons.append(
                                f"kgsl runs count={rc} invalid for "
                                f"pages={parsed['total_pages']}")
                        if "pages" in runs and int(runs["pages"]) != \
                                parsed["total_pages"]:
                            reasons.append("kgsl runs pages mismatch")
                        if "bytes" in runs and int(runs["bytes"]) != \
                                parsed["total_bytes"]:
                            reasons.append("kgsl runs bytes mismatch")
                        if "max_run_pages" in runs and "max_run_bytes" in \
                                runs:
                            if int(runs["max_run_bytes"]) != \
                                    int(runs["max_run_pages"]) * 4096:
                                reasons.append("kgsl max run bytes mismatch")
                    except (KeyError, ValueError):
                        reasons.append("kgsl_secure_runs unparsable")

    # v1.3.2 bounded exact per-run interval list.  Every secure KGSL page
    # must be represented exactly once as a 4 KiB-aligned [start,end) run,
    # and sum(run.pages) must equal the summary total_pages.
    if is_v132:
        run_list = rep["kgsl_secure_run_list"]
        if not run_list:
            reasons.append("missing kgsl_secure_run lines (v1.3.2)")
        else:
            prev_end = -1
            seen_run_idx = set()
            sum_run_pages = 0
            sum_run_bytes = 0
            max_run_pages = 0
            run_bucket_pages = {}
            run_excl_pages = {1: 0, 2: 0, 4: 0, 8: 0, 0: 0}
            for pos, r in enumerate(run_list):
                ri = r["idx"]
                if ri in seen_run_idx:
                    reasons.append(f"duplicate kgsl_secure_run idx={ri}")
                if ri != pos:
                    reasons.append(
                        f"kgsl_secure_run idx={ri} out of order "
                        f"(position={pos})")
                seen_run_idx.add(ri)
                start, end = r["start"], r["end"]
                pages, rbytes, mask = r["pages"], r["bytes"], r["excl_mask"]
                if start % 4096 or end % 4096:
                    reasons.append(
                        f"kgsl_secure_run idx={ri} not 4KiB aligned "
                        f"start=0x{start:x} end=0x{end:x}")
                if pages <= 0:
                    reasons.append(
                        f"kgsl_secure_run idx={ri} pages={pages} invalid")
                if end <= start or rbytes != end - start:
                    reasons.append(
                        f"kgsl_secure_run idx={ri} end-start="
                        f"{end - start} != bytes={rbytes}")
                if rbytes != pages * 4096:
                    reasons.append(
                        f"kgsl_secure_run idx={ri} bytes={rbytes} "
                        f"!= pages*4096={pages * 4096}")
                if start < prev_end:
                    reasons.append(
                        f"kgsl_secure_run idx={ri} overlapping or "
                        f"unsorted start=0x{start:x} prev_end=0x{prev_end:x}")
                prev_end = end
                exp_mask = 0
                for _nm, elo, ehi, bit in EXCLUDES:
                    if start < ehi and end > elo:
                        exp_mask |= bit
                if mask != exp_mask:
                    reasons.append(
                        f"kgsl_secure_run idx={ri} excl_mask={mask} "
                        f"expected={exp_mask}")
                sum_run_pages += pages
                sum_run_bytes += rbytes
                if pages > max_run_pages:
                    max_run_pages = pages
                if start % 4096 == 0 and end > start:
                    for pa in range(start, end, 4096):
                        b = pa >> BUCKET_SHIFT
                        run_bucket_pages[b] = \
                            run_bucket_pages.get(b, 0) + 1
                        pm = 0
                        for _nm, elo, ehi, bit in EXCLUDES:
                            if pa < ehi and pa + 4096 > elo:
                                pm |= bit
                        run_excl_pages[pm] = run_excl_pages.get(pm, 0) + 1
            ks = rep["kgsl_secure_summary"]
            if not ks:
                reasons.append(
                    "missing kgsl_secure_summary for v1.3.2 runs")
            else:
                try:
                    tp = int(ks["total_pages"])
                    tb = int(ks["total_bytes"])
                    if sum_run_pages != tp:
                        reasons.append(
                            f"kgsl run pages sum={sum_run_pages} "
                            f"!= total_pages={tp}")
                    if sum_run_bytes != tb:
                        reasons.append(
                            f"kgsl run bytes sum={sum_run_bytes} "
                            f"!= total_bytes={tb}")
                    exp_excl = {
                        "in_excl_84a": run_excl_pages.get(1, 0),
                        "in_excl_880": run_excl_pages.get(2, 0),
                        "in_excl_8c": run_excl_pages.get(4, 0),
                        "in_excl_bc": run_excl_pages.get(8, 0),
                        "in_baseline_safe": run_excl_pages.get(0, 0),
                    }
                    for k, v in exp_excl.items():
                        if int(ks.get(k, "-1")) != v:
                            reasons.append(
                                f"kgsl summary {k}={ks.get(k)} "
                                f"!= runs={v}")
                except (KeyError, ValueError):
                    reasons.append(
                        "kgsl summary unparsable for v1.3.2 runs")
            runs_sum = rep["kgsl_secure_runs"]
            if runs_sum:
                try:
                    if int(runs_sum["count"]) != len(run_list):
                        reasons.append(
                            f"kgsl runs count={runs_sum['count']} "
                            f"!= kgsl_secure_run lines={len(run_list)}")
                    if "max_run_pages" in runs_sum and \
                            int(runs_sum["max_run_pages"]) != max_run_pages:
                        reasons.append(
                            f"kgsl runs max_run_pages="
                            f"{runs_sum['max_run_pages']} "
                            f"!= run list max={max_run_pages}")
                except (KeyError, ValueError):
                    reasons.append(
                        "kgsl_secure_runs summary unparsable for v1.3.2")
            kb = rep["kgsl_secure_buckets"]
            if kb:
                if len(kb) != len(run_bucket_pages):
                    reasons.append(
                        f"kgsl bucket count={len(kb)} != "
                        f"run list buckets={len(run_bucket_pages)}")
                for b, rec in kb.items():
                    if rec["pages"] != run_bucket_pages.get(b, 0):
                        reasons.append(
                            f"kgsl bucket={b} pages={rec['pages']} "
                            f"!= run list pages={run_bucket_pages.get(b, 0)}")
    return (not reasons), reasons


def build_bucket_report(rep: dict) -> dict:
    complete, reasons = report_complete(rep)
    ranges = rep["sgl_ranges"]
    buckets = []
    for nm, ex_lo, ex_hi, mask in EXCLUDES:
        b0 = ex_lo >> BUCKET_SHIFT
        b1 = (ex_hi - 1) >> BUCKET_SHIFT
        for b in range(b0, b1 + 1):
            b_lo = b << BUCKET_SHIFT
            b_hi = b_lo + BUCKET_SIZE
            lo = max(b_lo, ex_lo)
            hi = min(b_hi, ex_hi)
            owned = []
            for r in ranges:
                olo = max(r["lo"], lo)
                ohi = min(r["hi"], hi)
                if olo < ohi:
                    owned.append([olo, ohi])
            owned.sort()
            merged = []
            for a, c in owned:
                if merged and a <= merged[-1][1]:
                    merged[-1][1] = max(merged[-1][1], c)
                else:
                    merged.append([a, c])
            owned_bytes = sum(c - a for a, c in merged)
            iommu = rep["iommu_buckets"].get(b)
            iommu_pages = iommu["pages"] if iommu else 0
            iommu_bytes = iommu["bytes"] if iommu else 0
            kgsl = rep["kgsl_secure_buckets"].get(b)
            kgsl_pages = kgsl["pages"] if kgsl else 0
            kgsl_bytes = kgsl["bytes"] if kgsl else 0
            static_notes = []
            for slo, shi, sname in KNOWN_STATIC.get(nm, []):
                if slo < hi and shi > lo:
                    static_notes.append(sname)
            beyond = max(0, hi - max(lo, MEM_LIMIT_END))
            if not complete:
                verdict = "UNKNOWN_REPORT_INCOMPLETE"
            elif kgsl_pages > 0:
                verdict = "NOT_CLEAN_KGSL_SECURE"
            elif owned_bytes > 0 or iommu_pages > 0:
                verdict = "NOT_CLEAN_LEDGER_OWNER"
            elif static_notes or beyond > 0:
                verdict = "NOT_AUTO_CLEAN_STATIC_OR_LIMIT"
            else:
                verdict = "NO_OWNED_IN_SCANNED_LEDGERS"
            buckets.append({
                "exclude": nm,
                "exclude_start": ex_lo,
                "exclude_end": ex_hi,
                "bucket": b,
                "bucket_start": b_lo,
                "bucket_end": b_hi,
                "intersection_start": lo,
                "intersection_end": hi,
                "mem_buf_owned_bytes": owned_bytes,
                "mem_buf_owned_ranges": [[f"0x{a:016x}", f"0x{c:016x}"]
                                         for a, c in merged[:16]],
                "mem_buf_range_count": len(merged),
                "iommu_bucket_pages": iommu_pages,
                "iommu_bucket_bytes": iommu_bytes,
                "kgsl_secure_pages": kgsl_pages,
                "kgsl_secure_bytes": kgsl_bytes,
                "known_static": static_notes,
                "beyond_mem_limit_bytes": beyond,
                "verdict": verdict,
            })
    cov_entries = list(rep["sgl_cov"].values())
    iommu_exact_pages = []
    for k in sorted(rep["iommu_pages"]):
        for p in sorted(rep["iommu_pages"][k], key=lambda x: x["index"]):
            iommu_exact_pages.append({
                "key": k,
                "index": p["index"],
                "vmid": p["vmid"],
                "pfn": p["pfn"],
                "pa": p["pa"],
            })
    return {
        "report_complete": complete,
        "incomplete_reasons": reasons,
        "list_count": rep["list_count"],
        "xa_count": rep["xa_count"],
        "membuf_total_bytes": sum(e["size"] for e in
                                  rep["list_entries"].values()),
        "membuf_sgl_range_count": len(ranges),
        "membuf_sgl_cov": {
            "objects": len(cov_entries),
            "walked_entries": sum(c["walked_entries"] for c in cov_entries),
            "expected_entries": sum(c["expected_entries"] for c in cov_entries),
            "sgl_bytes_sum": sum(c["sgl_bytes_sum"] for c in cov_entries),
            "range_bytes_sum": sum(c["range_bytes_sum"] for c in cov_entries),
            "max_coverage_gap_bytes": max(
                (c["coverage_gap_bytes"] for c in cov_entries), default=0),
            "total_chain_jumps": sum(c["chain_jumps"] for c in cov_entries),
            "issues": rep["coverage_issues"],
        },
        "membuf_current_vmid": rep["membuf_current_vmid"],
        "iommu_exact_page_count": len(iommu_exact_pages),
        "iommu_exact_pages": iommu_exact_pages,
        "iommu_pfn_dumps": {str(k): v for k, v in
                            sorted(rep["iommu_pfn_dumps"].items())},
        "iommu_alloc_count": len(rep["iommu_allocs"]),
        "iommu_buckets": rep["iommu_buckets"],
        "iommu_summary": rep["iommu_summary"],
        "kgsl_driver": rep["kgsl_driver"],
        "kgsl_status": rep["kgsl_status"],
        "kgsl_global_count": len(rep["kgsl_globals"]),
        "kgsl_secure_global_count": sum(
            1 for g in rep["kgsl_globals"] if g["secure"]),
        "kgsl_globals": rep["kgsl_globals"],
        "kgsl_global_diags": rep["kgsl_diags"],
        "kgsl_secure_buckets": rep["kgsl_secure_buckets"],
        "kgsl_secure_summary": rep["kgsl_secure_summary"],
        "kgsl_secure_runs": rep["kgsl_secure_runs"],
        "kgsl_secure_run_list": rep["kgsl_secure_run_list"],
        "kgsl_issues": rep["kgsl_issues"],
        "self": rep["self"],
        "buckets": buckets,
        "coverage_gaps": COVERAGE_GAPS,
        "note": ("Clean verdict here means only: no owner in the scanned "
                 "Stock ledgers (mem_buf_dev vmperm_list/vmperm_xa, "
                 "qcom_iommu_util page_pool_xa and msm_kgsl global secure "
                 "memdescs for v1.3). Any bucket with KGSL secure pages is "
                 "NOT_CLEAN_KGSL_SECURE. It is NOT authorization to delete "
                 "any DTB exclusion; uncovered owners and static/XPU "
                 "protections remain."),
    }


def render_bucket_report(rep: dict, bucket_rep: dict) -> str:
    out = []
    out.append("# Stock 16GB read-only page ledger report")
    out.append("")
    out.append(f"report_complete={bucket_rep['report_complete']}")
    if bucket_rep["incomplete_reasons"]:
        out.append("incomplete_reasons=" +
                   "; ".join(bucket_rep["incomplete_reasons"]))
    out.append(f"vmperm_list_entries={bucket_rep['list_count']} "
               f"vmperm_xa_entries={bucket_rep['xa_count']} "
               f"vmperm_total_bytes={bucket_rep['membuf_total_bytes']} "
               f"membuf_sgl_ranges={bucket_rep['membuf_sgl_range_count']}")
    cov = bucket_rep.get("membuf_sgl_cov", {})
    out.append(f"membuf_sgl_coverage objects={cov.get('objects', 0)} "
               f"walked_entries={cov.get('walked_entries', 0)} "
               f"sgl_bytes_sum={cov.get('sgl_bytes_sum', 0)} "
               f"range_bytes_sum={cov.get('range_bytes_sum', 0)} "
               f"max_coverage_gap_bytes={cov.get('max_coverage_gap_bytes', 0)} "
               f"chain_jumps={cov.get('total_chain_jumps', 0)} "
               f"issues={len(cov.get('issues', []))}")
    if bucket_rep.get("membuf_current_vmid"):
        out.append("membuf_current_vmid=" + json.dumps(
            bucket_rep["membuf_current_vmid"], sort_keys=True))
    out.append(f"iommu_pool_allocs={bucket_rep['iommu_alloc_count']} "
               f"iommu_summary={json.dumps(bucket_rep['iommu_summary'], sort_keys=True)}")
    out.append(f"iommu_exact_pages_emitted={bucket_rep.get('iommu_exact_page_count', 0)} "
               f"iommu_pfn_dumps=" + json.dumps(
                   bucket_rep.get("iommu_pfn_dumps", {}), sort_keys=True))
    if bucket_rep.get("kgsl_driver") is not None or \
            bucket_rep.get("kgsl_status") is not None:
        out.append(f"kgsl_driver={bucket_rep.get('kgsl_driver')} "
                   f"kgsl_status={bucket_rep.get('kgsl_status')} "
                   f"kgsl_global_count="
                   f"{bucket_rep.get('kgsl_global_count', 0)} "
                   f"kgsl_secure_global_count="
                   f"{bucket_rep.get('kgsl_secure_global_count', 0)}")
        out.append("kgsl_secure_summary=" + json.dumps(
            bucket_rep.get("kgsl_secure_summary", {}), sort_keys=True))
        out.append("kgsl_secure_runs=" + json.dumps(
            bucket_rep.get("kgsl_secure_runs", {}), sort_keys=True))
        out.append("kgsl_secure_run_list_count="
                   f"{len(bucket_rep.get('kgsl_secure_run_list', []))}")
        out.append("kgsl_secure_buckets=" + json.dumps(
            bucket_rep.get("kgsl_secure_buckets", {}), sort_keys=True))
        if bucket_rep.get("kgsl_issues"):
            out.append("kgsl_issues=" + json.dumps(
                bucket_rep["kgsl_issues"]))
        if bucket_rep.get("kgsl_global_diags"):
            out.append("kgsl_global_diags=" + json.dumps(
                bucket_rep["kgsl_global_diags"], sort_keys=True))
    out.append("")
    out.append("## mem_buf_dev vmperm entries (handle / size / VMID ACL / SGL)")
    if not rep["list_entries"]:
        out.append("- (none)")
    for obj, e in sorted(rep["list_entries"].items()):
        vmids = ",".join(f"{v['vmid']}:{v['perm']}" for v in e["vmids"])
        out.append(
            f"- obj={obj} handle=0x{e['handle'] & 0xffffffff:08x} "
            f"state={e['state']} cur_perm={e['cur_perm']} size={e['size']} "
            f"xa_member={e['xa_member']} vmids(perm)={vmids or '-'} "
            f"sgl_ranges={len(e['sgl'])}")
        ec = e.get("cov")
        if ec:
            out.append(f"  - SGL coverage walked={ec['walked_entries']}/"
                       f"{ec['expected_entries']} "
                       f"sgl_bytes_sum={ec['sgl_bytes_sum']} "
                       f"range_bytes_sum={ec['range_bytes_sum']} "
                       f"gap={ec['coverage_gap_bytes']} "
                       f"chain_jumps={ec['chain_jumps']} "
                       f"end_seen={ec['end_seen']}")
        for r in e["sgl"][:32]:
            out.append(f"  - SGL 0x{r['lo']:016x}-0x{r['hi']:016x} "
                       f"bytes={r['bytes']} excl_mask={r['excl_mask']}")
        if len(e["sgl"]) > 32:
            out.append(f"  - ... {len(e['sgl']) - 32} more SGL ranges")
    out.append("")
    out.append("## mem_buf_dev vmperm_xa entries")
    if not rep["xa_entries"]:
        out.append("- (none)")
    for key, e in sorted(rep["xa_entries"].items()):
        vmids = ",".join(f"{v['vmid']}:{v['perm']}" for v in e["vmids"])
        out.append(f"- key=0x{key:x} handle=0x{e['handle'] & 0xffffffff:08x} "
                   f"size={e['size']} match={e['match']} vmids(perm)={vmids or '-'}")
    out.append("")
    out.append("## msm_kgsl global memdescs")
    if not rep["kgsl_globals"]:
        out.append("- (none / v1.2 report)")
    for g in rep["kgsl_globals"]:
        out.append(
            f"- idx={g['idx']} name={g['name']} size={g['size']} "
            f"flags=0x{g['flags']:08x} secure={g['secure']} "
            f"nents={g['nents']} walked={g['walked']} "
            f"bytes_sum={g['bytes_sum']} gap={g['gap']} "
            f"sgt_null={g.get('sgt_null', 0)}")
    out.append("")
    out.append("## qcom_iommu_util page_pool_xa 256 MiB buckets")
    if not rep["iommu_buckets"]:
        out.append("- (no pool pages)")
    for b, v in sorted(rep["iommu_buckets"].items()):
        out.append(f"- bucket={b} start=0x{v['start']:016x} "
                   f"pages={v['pages']} bytes={v['bytes']} "
                   f"excl_mask={v['excl_mask']}")
    for k in sorted(rep["iommu_pfn_dumps"]):
        d = rep["iommu_pfn_dumps"][k]
        out.append(f"- pfn_dump key={k} pages={d['pages']} "
                   f"emitted={d['emitted']} limit={d['limit']} "
                   f"complete={d['complete']}")
    out.append("")
    out.append("## Per-256-MiB sub-block cleanliness (4 profile_exclude regions)")
    out.append("")
    out.append("| exclude | bucket | intersection PA | mem_buf owned B | "
               "iommu bucket pages | kgsl secure pages | kgsl secure B | "
               "verdict | notes |")
    out.append("|---|---:|---|---:|---:|---:|---:|---|---|")
    for b in bucket_rep["buckets"]:
        notes = []
        if b["known_static"]:
            notes.append("static_overlap=" + ",".join(b["known_static"]))
        if b["beyond_mem_limit_bytes"]:
            notes.append(f"beyond_mem_limit={b['beyond_mem_limit_bytes']}B")
        if b["mem_buf_range_count"] > 16:
            notes.append(f"ranges_truncated_{b['mem_buf_range_count']}")
        out.append(
            f"| {b['exclude']} | {b['bucket']} | "
            f"0x{b['intersection_start']:x}-0x{b['intersection_end']:x} | "
            f"{b['mem_buf_owned_bytes']} | {b['iommu_bucket_pages']} | "
            f"{b.get('kgsl_secure_pages', 0)} | "
            f"{b.get('kgsl_secure_bytes', 0)} | "
            f"{b['verdict']} | {' '.join(notes) or '-'} |")
    out.append("")
    out.append("## Coverage gaps / honest boundary")
    for g in COVERAGE_GAPS:
        out.append(f"- {g}")
    out.append("- " + bucket_rep["note"])
    return "\n".join(out) + "\n"
