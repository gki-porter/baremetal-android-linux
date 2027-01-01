#!/usr/bin/env python3
"""Pure-Python generator for KGSL-aware dynamic DTB exclusion candidates (v1.3.2).

Inputs are read-only:
  * frozen baseline safe.dtb (verified against its expected SHA-256 and an
    optional asset-pins.json trust anchor);
  * stock_ledger_v132.json carrying kgsl_secure_run_list (exact per-run
    [start,end) KGSL secure intervals exported by the memory ledger);
  * the pure-Python FDT helper fdt_step2a.py.

Outputs are written ONLY under the directory passed with --out-dir (default:
the directory containing this tool). No transport or device access is
performed.

Tier-2 modes (greedy gap coalescing of all KGSL contiguous runs into at most
max_nodes (default 6) /reserved-memory child nodes, candidate size strictly
<= DTB_SPAN = 929,792 B, /memory and all unrelated nodes untouched):
  * tier2_8c     : shrink codex_exclude_8c from 5.00 GiB to the minimal
                   envelope covering all KGSL runs inside it; codex_exclude_880
                   and all other baseline nodes remain untouched.  Any KGSL
                   run outside the baseline exclusions (in_baseline_safe, e.g.
                   a stray bucket-8 page) gets a new minimal protection node
                   so that 0 KGSL pages are exposed.
  * tier2_8c_880 : additionally shrink codex_exclude_880, keeping lcp_dare
                   [0x880000000,0x886000000) (96 MiB) plus every KGSL run in
                   that region, and releasing the clean remainder
                   [0x886000000,0x8af6fd000) except KGSL pages.

Tier-2 candidates keep /chosen/bootargs identical to the frozen baseline by
default.  The optional opt-in `--fatal-sig-diag` switch additionally appends
diagnostic kernel parameters (`print-fatal-signals=1` and
`sysctl.debug.exception-trace=1`, both verified in the target 6.12.58 kernel
ELF symbols/strings) to /chosen/bootargs idempotently, preserving every
existing bootargs token and the rest of the DTB byte content.

Legacy helpers (probe_256m_b159, tier1_4g, tier1_bucket_768m_425g,
tier2_exact, tier2_envelope) are retained as importable functions.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
DEFAULT_BASELINE = HERE / "safe.dtb"
DEFAULT_LEDGER_DIR = HERE
DEFAULT_LEDGER_JSON = DEFAULT_LEDGER_DIR / "stock_ledger_v132.json"
DEFAULT_RAW_LEDGER = DEFAULT_LEDGER_DIR / "raw_proc_ram16g_ro_ledger.txt"
DEFAULT_IOMEM = HERE / "stock_iomem.txt"
FDT_HELPER_DIR = HERE
if str(FDT_HELPER_DIR) not in sys.path:
    sys.path.insert(0, str(FDT_HELPER_DIR))

import fdt_step2a as fdtmod  # noqa: E402

PAGE = 4096
DTB_SPAN = 227 * PAGE  # 929,792 B (227 pages)
BASELINE_SHA = "f323ee7054c4273d34cd9a18fdd4422e8e16850704643c6d51169abe03f50b01"
KNOWN_BASELINE_CANDIDATE_SHA = "cdde5218f5a9c14011fe0172175737431a1539f185ed906f2dce8bcfc0fe0533"
LEDGER_V131_MODULE_SHA = "ae6e9230f1e5c56f1cfb05eee9c8ff40e9d314fff85c134248aefa6aa80616b2"

BASELINE_8C = (0x8C0000000, 0x140000000)  # 0x8c0000000..0xa00000000, 5 GiB
BASELINE_880 = (0x880000000, 0x2F6FD000)
LCP_DARE = (0x880000000, 0x886000000)
BASELINE_84A = (0x84A00000, 0x06000000)
BASELINE_BC = (0xBC0000000, 0x040000000)
HIT_8C_BUCKETS = (141, 142, 143)
HIT_880_BUCKETS = (137,)
EXPECTED_BUCKETS = {
    137: {"start": 0x890000000, "size": 0x10000000, "pages": 1, "excl_mask": 2},
    141: {"start": 0x8D0000000, "size": 0x10000000, "pages": 17, "excl_mask": 4},
    142: {"start": 0x8E0000000, "size": 0x10000000, "pages": 14, "excl_mask": 4},
    143: {"start": 0x8F0000000, "size": 0x10000000, "pages": 15068, "excl_mask": 4},
}
BASELINE_MEMTOTAL_KB = 8504104
DEFAULT_MAX_TIER2_NODES = 6
FATAL_SIGNAL_BOOTARGS_TOKENS = (
    "print-fatal-signals=1",
    "sysctl.debug.exception-trace=1",
)
ISOLATE_BIG_BOOT_BOOTARGS_TOKEN = "isolcpus=domain,6-7"
BOOT_SIX_CPUS_TOKEN = "maxcpus=6"


class CandidateError(ValueError):
    """Fail-closed generator/ledger error."""


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hexint(value: int) -> str:
    return f"0x{value:x}"


def find_repo() -> Path | None:
    for p in [Path.cwd(), *Path.cwd().parents]:
        if (p / "asset-pins.json").is_file():
            return p.resolve()
    return None


def verify_baseline(path: Path = DEFAULT_BASELINE,
                    asset_pins: Path | None = None) -> dict:
    data = path.read_bytes()
    actual = sha256(data)
    if actual != BASELINE_SHA:
        raise CandidateError(f"baseline safe.dtb SHA mismatch: {actual} != {BASELINE_SHA}")
    pin_file = asset_pins
    if pin_file is None:
        repo = find_repo()
        if repo is not None:
            candidate = repo / "asset-pins.json"
            if candidate.is_file():
                pin_file = candidate
    asset_pin_matches = False
    if pin_file is not None:
        pins_path = Path(pin_file)
        if not pins_path.is_file():
            raise CandidateError("explicit asset-pins file not found")
        pins = json.loads(pins_path.read_text(encoding="utf-8"))
        key = "safe.dtb"
        if key not in pins:
            matches = [name for name in pins
                       if isinstance(name, str) and name.endswith("/safe.dtb")]
            if len(matches) == 1:
                key = matches[0]
        if key not in pins:
            raise CandidateError("baseline pin missing from asset-pins.json")
        if pins[key] != actual:
            raise CandidateError("safe.dtb differs from asset-pins.json pin")
        asset_pin_matches = True
    return {"path": str(path), "bytes": len(data), "sha256": actual,
            "asset_pin_matches": asset_pin_matches,
            "asset_pins_verified": asset_pin_matches}


def _to_int(value) -> int:
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        return int(value, 0)
    raise CandidateError(f"not an integer: {value!r}")


def parse_raw_ledger_runs(raw_path: Path) -> list[tuple[int, int]] | None:
    """Parse per-run lines if present (v1.3.2 expected format).

    Accepted line form:
      kgsl_secure_run=idx=N start=0x... end=0x... pages=N bytes=N excl_mask=N
      (legacy shorter start=0x... bytes=... / size=... forms also accepted)
    """
    if not raw_path.is_file():
        return None
    rows: list[tuple[int, int]] = []
    pat_start = re.compile(r"^kgsl_secure_run=.*\bstart=(0x[0-9a-fA-F]+)\b")
    pat_bytes = re.compile(r"\b(?:bytes|size)=(0x[0-9a-fA-F]+|[0-9]+)\b")
    pat_pages = re.compile(r"\bpages=([0-9]+)\b")
    pat_end = re.compile(r"\bend=(0x[0-9a-fA-F]+)\b")
    found_any = False
    for line in raw_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.startswith("kgsl_secure_run="):
            continue
        found_any = True
        ms, mb = pat_start.search(line), pat_bytes.search(line)
        if not ms or not mb:
            raise CandidateError("malformed kgsl_secure_run line")
        start = int(ms.group(1), 16)
        size = int(mb.group(1), 0)
        mp = pat_pages.search(line)
        if mp and int(mp.group(1)) * PAGE != size:
            raise CandidateError("kgsl_secure_run pages/size mismatch")
        me = pat_end.search(line)
        if me and int(me.group(1), 16) != start + size:
            raise CandidateError("kgsl_secure_run end/size mismatch")
        if start % PAGE or size <= 0 or size % PAGE:
            raise CandidateError("kgsl_secure_run not 4KiB aligned")
        rows.append((start, size))
    if not found_any:
        return None
    return rows


def _excl_mask(start: int, end: int) -> int:
    m = 0
    for bit, (addr, size) in (
        (1, BASELINE_84A), (2, BASELINE_880),
        (4, BASELINE_8C), (8, BASELINE_BC),
    ):
        if start < addr + size and end > addr:
            m |= bit
    return m


def _extract_kgsl_parts(doc: dict) -> tuple[dict, dict, dict, list, dict, list]:
    """Locate bucket_report, summary, buckets, run list, runs summary and self."""
    br = doc.get("bucket_report")
    if not isinstance(br, dict):
        cand = doc.get("buckets")
        if isinstance(cand, dict) and (
                "kgsl_secure_summary" in cand or "kgsl_status" in cand or
                "kgsl_secure_buckets" in cand):
            br = cand
        elif isinstance(doc.get("parsed"), dict) and (
                "kgsl_secure_summary" in doc["parsed"] or
                "kgsl_status" in doc["parsed"]):
            br = doc["parsed"]
        elif "kgsl_secure_summary" in doc:
            br = doc
        else:
            br = {}
    summary = br.get("kgsl_secure_summary")
    if not isinstance(summary, dict):
        summary = doc.get("kgsl_secure_summary") if isinstance(doc.get("kgsl_secure_summary"), dict) else {}
    buckets = br.get("kgsl_secure_buckets")
    if buckets is None:
        buckets = doc.get("kgsl_secure_buckets") if isinstance(doc.get("kgsl_secure_buckets"), dict) else None
    run_list = None
    for holder in (doc, br, doc.get("parsed"), doc.get("buckets")):
        if isinstance(holder, dict) and isinstance(holder.get("kgsl_secure_run_list"), list):
            run_list = holder["kgsl_secure_run_list"]
            break
    if run_list is None:
        # also accept alternate singular key spelling used by some consumers
        for holder in (doc, br, doc.get("parsed"), doc.get("buckets")):
            if isinstance(holder, dict) and isinstance(holder.get("kgsl_secure_runs_list"), list):
                run_list = holder["kgsl_secure_runs_list"]
                break
    runs_summary = br.get("kgsl_secure_runs")
    if not isinstance(runs_summary, dict):
        runs_summary = doc.get("kgsl_secure_runs") if isinstance(doc.get("kgsl_secure_runs"), dict) else {}
    self_kv = br.get("self")
    if not isinstance(self_kv, dict):
        if isinstance(doc.get("self"), dict):
            self_kv = doc["self"]
        elif isinstance(doc.get("parsed"), dict) and isinstance(doc["parsed"].get("self"), dict):
            self_kv = doc["parsed"]["self"]
        else:
            self_kv = {}
    return br, summary, buckets, run_list if run_list is not None else [], runs_summary, self_kv


def _normalize_v132_runs(raw_runs, summary: dict) -> tuple[list[dict], list[tuple[int, int]]]:
    if not isinstance(raw_runs, list) or not raw_runs:
        raise CandidateError("tier2_requires_per_run_pa: kgsl_secure_run_list missing/empty")
    run_rows: list[dict] = []
    prev_end = -1
    for pos, item in enumerate(raw_runs):
        if isinstance(item, dict):
            try:
                idx = _to_int(item.get("idx", pos))
                start = _to_int(item["start"])
                end = _to_int(item["end"])
                pages = _to_int(item.get("pages", (end - start) // PAGE))
                rbytes = _to_int(item.get("bytes", end - start))
                mask_val = item.get("excl_mask")
                mask = _to_int(mask_val) if mask_val is not None else None
            except (KeyError, ValueError) as exc:
                raise CandidateError(f"malformed kgsl_secure_run_list row {pos}") from exc
        elif isinstance(item, (list, tuple)):
            if len(item) != 2:
                raise CandidateError(f"malformed run pair at {pos}")
            start, rbytes = _to_int(item[0]), _to_int(item[1])
            end = start + rbytes
            pages = rbytes // PAGE
            if rbytes % PAGE:
                raise CandidateError(f"run not page-aligned: {start:#x}/{rbytes:#x}")
            idx = pos
            mask = None
        else:
            raise CandidateError(f"malformed run list row {pos}")
        if idx != pos:
            raise CandidateError(f"kgsl_secure_run_list idx={idx} out of order (position={pos})")
        if start % PAGE or end % PAGE or start <= 0 or end <= start:
            raise CandidateError(f"kgsl_secure_run_list row {pos} not 4KiB aligned/increasing")
        if rbytes != end - start:
            raise CandidateError(f"kgsl_secure_run_list row {pos} bytes/end mismatch")
        if pages <= 0 or pages * PAGE != rbytes:
            raise CandidateError(f"kgsl_secure_run_list row {pos} pages/bytes mismatch")
        if start < prev_end:
            raise CandidateError(f"kgsl_secure_run_list row {pos} runs overlap/unsorted")
        prev_end = end
        exp_mask = _excl_mask(start, end)
        if mask is not None and mask != exp_mask:
            raise CandidateError(
                f"kgsl_secure_run_list row {pos} excl_mask={mask} expected={exp_mask}")
        run_rows.append({
            "idx": idx, "start": start, "end": end, "pages": pages,
            "bytes": rbytes, "excl_mask": exp_mask,
        })
    total_pages = sum(r["pages"] for r in run_rows)
    total_bytes = sum(r["bytes"] for r in run_rows)
    if total_pages <= 0:
        raise CandidateError("empty KGSL secure page set")
    if "total_pages" not in summary or "total_bytes" not in summary:
        raise CandidateError("kgsl_secure_summary missing total_pages/total_bytes")
    try:
        sp = _to_int(summary["total_pages"])
        sb = _to_int(summary["total_bytes"])
        bad = _to_int(summary.get("bad", 0))
        trunc = _to_int(summary.get("truncated", 0))
    except ValueError as exc:
        raise CandidateError("malformed kgsl_secure_summary") from exc
    if sp != total_pages:
        raise CandidateError(f"sum(run.pages)={total_pages} != total_pages={sp}")
    if sb != total_bytes or sb != sp * PAGE:
        raise CandidateError(f"run bytes={total_bytes} / summary bytes={sb} inconsistent")
    if bad != 0 or trunc != 0:
        raise CandidateError("kgsl summary bad/truncated nonzero")
    # exclusion counts derived from every exact page
    excl_counts = {1: 0, 2: 0, 4: 0, 8: 0, 0: 0}
    bucket_counts: dict[int, int] = {}
    for r in run_rows:
        for pa in range(r["start"], r["end"], PAGE):
            bucket_counts[pa >> 28] = bucket_counts.get(pa >> 28, 0) + 1
            pm = _excl_mask(pa, pa + PAGE)
            excl_counts[pm] = excl_counts.get(pm, 0) + 1
    summary_excl = {
        "in_excl_84a": 1, "in_excl_880": 2, "in_excl_8c": 4,
        "in_excl_bc": 8, "in_baseline_safe": 0,
    }
    for key, bit in summary_excl.items():
        if key in summary and _to_int(summary[key]) != excl_counts.get(bit, 0):
            raise CandidateError(
                f"kgsl summary {key}={summary[key]} != runs={excl_counts.get(bit, 0)}")
    if "bucket_count" in summary:
        if _to_int(summary["bucket_count"]) != len(bucket_counts):
            raise CandidateError(
                f"kgsl summary bucket_count={summary['bucket_count']} != runs={len(bucket_counts)}")
    return run_rows, [(r["start"], r["bytes"]) for r in run_rows]


def parse_ledger(ledger_path: Path = DEFAULT_LEDGER_JSON,
                 raw_path: Path | None = None,
                 extra_runs: list[tuple[int, int]] | None = None) -> dict:
    if not ledger_path.is_file():
        raise CandidateError(f"ledger JSON missing: {ledger_path}")
    raw_bytes = ledger_path.read_bytes()
    try:
        doc = json.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        raise CandidateError(f"ledger JSON unparsable: {exc}") from exc
    if not isinstance(doc, dict):
        raise CandidateError("ledger JSON root must be an object")
    if "ok" in doc and doc.get("ok") is not True:
        raise CandidateError("ledger ok is not true")
    if "report_complete" in doc and doc.get("report_complete") is not True:
        raise CandidateError("ledger report_complete is not true")
    if doc.get("incomplete_reasons"):
        raise CandidateError("ledger has incomplete_reasons")
    br, summary, raw_buckets, raw_run_list, runs_summary, self_kv = _extract_kgsl_parts(doc)
    if br.get("report_complete") is False:
        raise CandidateError("bucket_report report_complete is false")
    if br.get("incomplete_reasons"):
        raise CandidateError("bucket_report has incomplete_reasons")
    version = str(self_kv.get("version", ""))
    if br.get("kgsl_status") is not None and br.get("kgsl_status") != "OK":
        raise CandidateError(f"kgsl_status={br.get('kgsl_status')!r} not OK")
    if doc.get("kgsl_status") is not None and doc.get("kgsl_status") != "OK":
        raise CandidateError(f"kgsl_status={doc.get('kgsl_status')!r} not OK")
    if not isinstance(summary, dict) or not summary:
        raise CandidateError("kgsl_secure_summary missing")
    if extra_runs is not None:
        raw_run_list = [{"idx": i, "start": int(x[0]),
                         "bytes": int(x[1]), "end": int(x[0]) + int(x[1]),
                         "pages": int(x[1]) // PAGE} for i, x in enumerate(extra_runs)]
    run_rows, runs = _normalize_v132_runs(raw_run_list, summary)
    if version and not version.startswith("1.3.2"):
        raise CandidateError(f"ledger version {version!r} is not v1.3.2")
    total_pages = sum(r["pages"] for r in run_rows)
    total_bytes = sum(r["bytes"] for r in run_rows)
    # buckets: derive from exact runs, validate provided ledger rows if present
    derived_buckets: dict[int, dict] = {}
    for r in run_rows:
        for pa in range(r["start"], r["end"], PAGE):
            b = pa >> 28
            row = derived_buckets.setdefault(b, {
                "bucket": b, "start": b << 28, "size": 1 << 28,
                "pages": 0, "excl_mask": _excl_mask(b << 28, (b + 1) << 28),
            })
            row["pages"] += 1
    for row in derived_buckets.values():
        row["bytes"] = row["pages"] * PAGE
    buckets = derived_buckets
    if raw_buckets is not None:
        if not isinstance(raw_buckets, dict) or not raw_buckets:
            raise CandidateError("kgsl_secure_buckets invalid/empty")
        parsed_buckets: dict[int, dict] = {}
        for key, row in raw_buckets.items():
            if not isinstance(row, dict):
                raise CandidateError(f"bad bucket row {key}")
            bid = _to_int(row.get("bucket", key))
            try:
                got = {
                    "bucket": bid,
                    "start": _to_int(row["start"]),
                    "size": _to_int(row["size"]),
                    "pages": _to_int(row["pages"]),
                    "bytes": _to_int(row["bytes"]),
                    "excl_mask": _to_int(row["excl_mask"]),
                }
            except (KeyError, ValueError) as exc:
                raise CandidateError(f"malformed bucket row {key}") from exc
            if not (0 <= bid < 256) or got["start"] != bid << 28 or got["size"] != 1 << 28:
                raise CandidateError(f"bad bucket geometry for {bid}")
            if got["pages"] <= 0 or got["bytes"] != got["pages"] * PAGE:
                raise CandidateError(f"bad bucket pages/bytes for {bid}")
            if got["excl_mask"] != _excl_mask(got["start"], got["start"] + got["size"]):
                raise CandidateError(f"bad bucket excl_mask for {bid}")
            parsed_buckets[bid] = got
        if parsed_buckets != derived_buckets:
            raise CandidateError("kgsl_secure_buckets differ from exact runs")
        buckets = parsed_buckets
    # runs summary consistency when present
    max_pages = max(r["pages"] for r in run_rows)
    if runs_summary:
        try:
            if _to_int(runs_summary["count"]) != len(run_rows):
                raise CandidateError("kgsl_secure_runs count mismatch")
            if "pages" in runs_summary and _to_int(runs_summary["pages"]) != total_pages:
                raise CandidateError("kgsl_secure_runs pages mismatch")
            if "bytes" in runs_summary and _to_int(runs_summary["bytes"]) != total_bytes:
                raise CandidateError("kgsl_secure_runs bytes mismatch")
            if "max_run_pages" in runs_summary and _to_int(runs_summary["max_run_pages"]) != max_pages:
                raise CandidateError("kgsl_secure_runs max_run_pages mismatch")
            if "max_run_bytes" in runs_summary and _to_int(runs_summary["max_run_bytes"]) != max_pages * PAGE:
                raise CandidateError("kgsl_secure_runs max_run_bytes mismatch")
        except KeyError as exc:
            raise CandidateError(f"malformed kgsl_secure_runs summary: {exc}") from exc
    raw_sha = None
    if raw_path is not None and Path(raw_path).is_file():
        raw_path = Path(raw_path)
        raw_sha = sha256(raw_path.read_bytes())
        raw_runs = parse_raw_ledger_runs(raw_path)
        if raw_runs is not None and sorted(raw_runs) != sorted(runs):
            raise CandidateError("raw kgsl_secure_run lines differ from JSON run list")
    module_sha = doc.get("module_sha256")
    if module_sha is not None:
        if not isinstance(module_sha, str) or len(module_sha) != 64:
            raise CandidateError("module_sha256 malformed")
    hit_8c = sorted(b for b, v in buckets.items() if v["excl_mask"] == 4)
    if hit_8c:
        env_lo = min(buckets[b]["start"] for b in hit_8c)
        env_hi = max(buckets[b]["start"] + buckets[b]["size"] for b in hit_8c)
    else:
        env_lo = env_hi = None
    return {
        "ledger_json_path": str(ledger_path),
        "ledger_json_bytes": len(raw_bytes),
        "ledger_json_sha256": sha256(raw_bytes),
        "raw_ledger_path": str(raw_path) if raw_path is not None else None,
        "raw_ledger_sha256": raw_sha,
        "module_sha256": module_sha,
        "version": version,
        "summary": {str(k): _to_int(v) for k, v in summary.items()},
        "buckets": buckets,
        "hit_8c_buckets": hit_8c,
        "hit_880_buckets": sorted(b for b, v in buckets.items() if v["excl_mask"] == 2),
        "envelope_8c": [env_lo, env_hi] if env_lo is not None else None,
        "runs_summary": {str(k): _to_int(v) for k, v in runs_summary.items()} if runs_summary else {
            "count": len(run_rows), "pages": total_pages,
            "bytes": total_bytes, "max_run_pages": max_pages,
            "max_run_bytes": max_pages * PAGE,
        },
        "per_run_runs": runs,
        "kgsl_secure_run_list": run_rows,
        "total_pages": total_pages,
        "total_bytes": total_bytes,
        "per_run_source": "provided" if extra_runs is not None else "kgsl_secure_run_list",
    }
def _validate_runs(runs: list[tuple[int, int]], expected_summary: dict | None = None) -> None:
    if not runs:
        raise CandidateError("empty run list")
    total = 0
    prev_end = -1
    max_pages = 0
    for start, size in runs:
        if start % PAGE or size <= 0 or size % PAGE:
            raise CandidateError(f"run not page-aligned: {start:#x}/{size:#x}")
        if start < prev_end:
            raise CandidateError("runs overlap or unsorted")
        prev_end = start + size
        total += size
        max_pages = max(max_pages, size // PAGE)
    if expected_summary is not None:
        if len(runs) != expected_summary["count"]:
            raise CandidateError("run count mismatch")
        if total != expected_summary["bytes"]:
            raise CandidateError("run byte sum mismatch")
        if max_pages != expected_summary["max_run_pages"]:
            raise CandidateError("run max pages mismatch")


def _unique_codex_8c(fdt: fdtmod.FDT) -> fdtmod.Node:
    rm = fdt.find_path("/reserved-memory")
    matches = [c for c in rm.children if c.name == "codex_exclude_8c"]
    if len(matches) != 1:
        raise CandidateError(f"expected one codex_exclude_8c, found {len(matches)}")
    return matches[0]


def _check_baseline_structure(fdt: fdtmod.FDT) -> None:
    if fdt.header["off_dt_struct"] + fdt.header["size_dt_struct"] != fdt.header["off_dt_strings"]:
        raise CandidateError("baseline struct/strings blocks are not contiguous")
    ac, sc = fdtmod.reserved_memory_cells(fdt)
    if (ac, sc) != (2, 2):
        raise CandidateError(f"unexpected /reserved-memory cells ({ac},{sc})")
    orig = _unique_codex_8c(fdt)
    entries = fdtmod.reg_entries(orig, ac, sc)
    if entries != [BASELINE_8C]:
        raise CandidateError(f"unexpected baseline codex_exclude_8c reg: {entries!r}")
    if [p.name for p in orig.props] != ["reg"]:
        raise CandidateError("baseline codex_exclude_8c has unexpected properties")
    rm_nodes = {c.name: fdtmod.reg_entries(c, ac, sc) for c in fdt.find_path("/reserved-memory").children
                if c.name.startswith("codex_exclude_")}
    expect = {
        "codex_exclude_bc": [BASELINE_BC],
        "codex_exclude_84a": [BASELINE_84A],
        "codex_exclude_880": [BASELINE_880],
        "codex_exclude_8c": [BASELINE_8C],
    }
    if rm_nodes != expect:
        raise CandidateError(f"baseline codex_exclude nodes differ: {rm_nodes}")


def _reg_data_mutate_inplace(baseline: bytes, new_reg: tuple[int, int]) -> bytes:
    fdt = fdtmod.parse_fdt(baseline)
    _check_baseline_structure(fdt)
    node = _unique_codex_8c(fdt)
    rel = node.start
    st = fdt.struct
    if struct.unpack_from(">I", st, rel)[0] != fdtmod.FDT_BEGIN_NODE:
        raise CandidateError("bad node token")
    name_start = rel + 4
    nul = st.index(b"\0", name_start)
    name_total = nul - name_start + 1
    pos = nul + 1 + ((-name_total) % 4)
    if struct.unpack_from(">I", st, pos)[0] != fdtmod.FDT_PROP:
        raise CandidateError("reg prop token missing")
    plen, noff = struct.unpack_from(">II", st, pos + 4)
    strings = fdt.strings
    pname = strings[noff:strings.index(b"\0", noff)].decode("ascii")
    if plen != 16 or pname != "reg":
        raise CandidateError("unexpected reg property layout")
    data_rel = pos + 12
    abs_off = fdt.header["off_dt_struct"] + data_rel
    if baseline[abs_off:abs_off + 16] != struct.pack(">QQ", *BASELINE_8C):
        raise CandidateError("baseline reg bytes at computed offset differ")
    out = bytearray(baseline)
    out[abs_off:abs_off + 16] = struct.pack(">QQ", new_reg[0], new_reg[1])
    result = bytes(out)
    if len(result) != len(baseline):
        raise AssertionError("in-place length changed")
    new_fdt = fdtmod.parse_fdt(result)
    if new_fdt.header != fdt.header:
        raise AssertionError("in-place header changed")
    got = fdtmod.reg_entries(_unique_codex_8c(new_fdt), 2, 2)
    if got != [new_reg]:
        raise AssertionError("in-place reg readback mismatch")
    return result


def _serialize_node_multi(name: str, reg_nameoff: int, nomap_nameoff: int,
                          entries: list[tuple[int, int]], add_no_map: bool) -> bytes:
    if not name or not name.isascii():
        raise CandidateError(f"bad node name {name!r}")
    out = bytearray()
    out += struct.pack(">I", fdtmod.FDT_BEGIN_NODE)
    nb = name.encode("ascii") + b"\0"
    out += nb
    out += b"\0" * ((-len(nb)) % 4)
    reg_data = b"".join(struct.pack(">QQ", a, s) for a, s in entries)
    out += struct.pack(">III", fdtmod.FDT_PROP, len(reg_data), reg_nameoff)
    out += reg_data
    if add_no_map:
        out += struct.pack(">III", fdtmod.FDT_PROP, 0, nomap_nameoff)
    out += struct.pack(">I", fdtmod.FDT_END_NODE)
    return bytes(out)


def _replace_codex_8c_nodes(baseline: bytes, grouped_entries: list[tuple[str, list[tuple[int, int]]]],
                            add_no_map: bool = False) -> bytes:
    fdt = fdtmod.parse_fdt(baseline)
    _check_baseline_structure(fdt)
    node = _unique_codex_8c(fdt)
    reg_nameoff = node.prop("reg").nameoff
    if fdt.strings[reg_nameoff:].split(b"\0", 1)[0] != b"reg":
        raise CandidateError("bad reg nameoff")
    nomap_nameoff = fdtmod._find_existing_nameoff(fdt, "no-map")
    pieces = []
    names = set()
    for name, entries in grouped_entries:
        if name in names:
            raise CandidateError("duplicate replacement node name")
        names.add(name)
        for start, size in entries:
            if size <= 0 or start % PAGE or size % PAGE:
                raise CandidateError("replacement entry not page aligned")
            if not (BASELINE_8C[0] <= start and start + size <= BASELINE_8C[0] + BASELINE_8C[1]):
                raise CandidateError("replacement entry outside baseline 8c")
        pieces.append(_serialize_node_multi(name, reg_nameoff, nomap_nameoff,
                                            entries, add_no_map))
    repl = b"".join(pieces)
    new_struct = fdt.struct[:node.start] + repl + fdt.struct[node.end:]
    new_off_strings = fdt.header["off_dt_struct"] + len(new_struct)
    end_of_strings = new_off_strings + fdt.header["size_dt_strings"]
    totalsize = (end_of_strings + 7) & ~7
    if totalsize > DTB_SPAN:
        raise CandidateError(f"candidate exceeds DTB span: {totalsize} > {DTB_SPAN}")
    pad = b"\0" * (totalsize - end_of_strings)
    new_header = dict(fdt.header)
    new_header["totalsize"] = totalsize
    new_header["off_dt_strings"] = new_off_strings
    new_header["size_dt_struct"] = len(new_struct)
    header_bytes = struct.pack(fdtmod.FDT_HEADER_FMT, *(new_header[k] for k in fdtmod.HEADER_KEYS))
    out = header_bytes + fdt.pre_struct + new_struct + fdt.strings + pad
    if len(out) != totalsize:
        raise CandidateError("candidate length mismatch")
    parsed = fdtmod.parse_fdt(out)
    if parsed.strings != fdt.strings:
        raise CandidateError("strings block changed unexpectedly")
    return out


def _merge_sorted_runs(entries: list[tuple[int, int]]) -> list[tuple[int, int]]:
    out: list[list[int]] = []
    for start, size in sorted(entries):
        if size <= 0:
            raise CandidateError("zero-size run")
        end = start + size
        if out and start <= out[-1][1]:
            out[-1][1] = max(out[-1][1], end)
        else:
            out.append([start, end])
    return [(a, b - a) for a, b in out]


def _runs_in_8c(runs: list[tuple[int, int]]) -> tuple[list[tuple[int, int]], list[tuple[int, int]]]:
    in_8c, outside = [], []
    lo, hi = BASELINE_8C[0], BASELINE_8C[0] + BASELINE_8C[1]
    for start, size in runs:
        if start % PAGE or size <= 0 or size % PAGE:
            raise CandidateError("run not page aligned")
        end = start + size
        if lo <= start and end <= hi:
            in_8c.append((start, size))
        elif end <= 0x880000000 or start >= 0xA00000000 or (0x880000000 <= start and end <= 0x8AF6FD000):
            outside.append((start, size))
        else:
            raise CandidateError(f"run crosses an exclusion boundary: {start:#x}+{size:#x}")
    return in_8c, outside


def build_tier2_exact(baseline: bytes, runs: list[tuple[int, int]],
                      max_nodes: int = 8, add_no_map: bool = False) -> bytes:
    if not runs:
        raise CandidateError("tier2_requires_per_run_pa")
    _validate_runs(runs)
    in_8c, _outside = _runs_in_8c(runs)
    if not in_8c:
        raise CandidateError("no runs inside codex_exclude_8c")
    merged = _merge_sorted_runs(in_8c)
    n_nodes = min(max_nodes, len(merged))
    base, extra = divmod(len(merged), n_nodes)
    groups: list[tuple[str, list[tuple[int, int]]]] = []
    cursor = 0
    for i in range(n_nodes):
        count = base + (1 if i < extra else 0)
        name = "codex_exclude_8c" if n_nodes == 1 else f"codex_exclude_8c_{i}"
        groups.append((name, merged[cursor:cursor + count]))
        cursor += count
    return _replace_codex_8c_nodes(baseline, groups, add_no_map=add_no_map)


def build_tier2_envelope(baseline: bytes, runs: list[tuple[int, int]],
                         max_envelopes: int = 8, add_no_map: bool = False) -> bytes:
    if not runs:
        raise CandidateError("tier2_requires_per_run_pa")
    _validate_runs(runs)
    in_8c, _outside = _runs_in_8c(runs)
    if not in_8c:
        raise CandidateError("no runs inside codex_exclude_8c")
    merged = _merge_sorted_runs(in_8c)
    while len(merged) > max_envelopes:
        gaps = [(merged[i + 1][0] - (merged[i][0] + merged[i][1]), i)
                for i in range(len(merged) - 1)]
        _gap, idx = min(gaps)
        a_start, a_size = merged[idx]
        b_start, b_size = merged[idx + 1]
        merged[idx:idx + 2] = [(a_start, (b_start + b_size) - a_start)]
    groups: list[tuple[str, list[tuple[int, int]]]] = []
    for i, (start, size) in enumerate(merged):
        name = "codex_exclude_8c" if len(merged) == 1 else f"codex_exclude_8c_{i}"
        groups.append((name, [(start, size)]))
    return _replace_codex_8c_nodes(baseline, groups, add_no_map=add_no_map)


def build_probe_256m(baseline: bytes, ledger: dict | None = None) -> bytes:
    if ledger is not None:
        if ledger["buckets"].get(159, {}).get("pages", 0) != 0:
            raise CandidateError("bucket 159 is not KGSL-clean")
    out = _reg_data_mutate_inplace(baseline, (0x8C0000000, 0x130000000))
    if sha256(out) != KNOWN_BASELINE_CANDIDATE_SHA:
        raise CandidateError("probe_256m does not reproduce the known baseline candidate")
    return out


def build_tier1_4g(baseline: bytes, ledger: dict | None = None) -> bytes:
    if ledger is not None:
        if ledger["envelope_8c"] != [0x8D0000000, 0x900000000]:
            raise CandidateError("unexpected 8c envelope")
    return _reg_data_mutate_inplace(baseline, (0x8C0000000, 0x040000000))


def build_tier1_bucket_768m(baseline: bytes, ledger: dict | None = None) -> bytes:
    if ledger is not None:
        keep = (ledger["envelope_8c"][0], ledger["envelope_8c"][1] - ledger["envelope_8c"][0])
    else:
        keep = (0x8D0000000, 0x030000000)
    if keep != (0x8D0000000, 0x030000000):
        raise CandidateError("unexpected hit-bucket envelope")
    return _reg_data_mutate_inplace(baseline, keep)


def reserved_regions_from_fdt(fdt: fdtmod.FDT) -> list[tuple[int, int, str]]:
    return fdtmod.all_reserved_regions(fdt)


def codex_8c_regions(fdt: fdtmod.FDT) -> list[tuple[int, int, str]]:
    out = []
    rm = fdt.find_path("/reserved-memory")
    ac, sc = fdtmod.reserved_memory_cells(fdt)
    for child in rm.children:
        if child.name.startswith("codex_exclude_8c"):
            for addr, size in fdtmod.reg_entries(child, ac, sc):
                if size:
                    out.append((addr, addr + size, child.path))
    return out


def release_intervals(baseline_fdt: fdtmod.FDT, candidate_fdt: fdtmod.FDT) -> list[tuple[int, int]]:
    kept = [(a, b) for a, b, _ in codex_8c_regions(candidate_fdt)]
    lo, hi = BASELINE_8C[0], BASELINE_8C[0] + BASELINE_8C[1]
    intervals = [(lo, hi)]
    for klo, khi in sorted(kept):
        nxt = []
        for a, b in intervals:
            if khi <= a or klo >= b:
                nxt.append((a, b))
            else:
                if a < klo:
                    nxt.append((a, klo))
                if khi < b:
                    nxt.append((khi, b))
        intervals = nxt
    return sorted((a, b) for a, b in intervals if b > a)


def merge_intervals(intervals: list[tuple[int, int]]) -> list[tuple[int, int]]:
    out: list[list[int]] = []
    for a, b in sorted(intervals):
        if b <= a:
            continue
        if out and a <= out[-1][1]:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    return [(a, b) for a, b in out]


def intersection_bytes(ranges: list[tuple[int, int]], others: list[tuple[int, int]]) -> int:
    total = 0
    for a, b in ranges:
        for c, d in others:
            x, y = max(a, c), min(b, d)
            if x < y:
                total += y - x
    return total


def parse_iomem(path: Path) -> list[tuple[int, int, str]]:
    entries = []
    for ln in path.read_text(encoding="utf-8").splitlines():
        if not ln.strip():
            continue
        m = re.match(r"^\s*([0-9a-fA-F]+)-([0-9a-fA-F]+)\s*:\s*(.*)$", ln)
        if not m:
            raise CandidateError(f"unparsed iomem line: {ln!r}")
        entries.append((int(m.group(1), 16), int(m.group(2), 16) + 1, m.group(3).strip()))
    return entries


def kgsl_coverage_report(candidate_fdt: fdtmod.FDT, ledger: dict,
                         exact_runs: list[tuple[int, int]] | None = None) -> dict:
    reserved = merge_intervals([(a, b) for a, b, _ in reserved_regions_from_fdt(candidate_fdt)])
    reserve_ptr = 0

    def covered(start: int, end: int) -> bool:
        nonlocal reserve_ptr
        while reserve_ptr < len(reserved) and reserved[reserve_ptr][1] <= start:
            reserve_ptr += 1
        return reserve_ptr < len(reserved) and reserved[reserve_ptr][0] <= start and end <= reserved[reserve_ptr][1]

    if exact_runs is not None:
        total_pages = 0
        exposed_pages = 0
        exposed_examples = []
        for rstart, rsize in sorted(exact_runs):
            for pa in range(rstart, rstart + rsize, PAGE):
                total_pages += 1
                if not covered(pa, pa + PAGE):
                    exposed_pages += 1
                    if len(exposed_examples) < 5:
                        exposed_examples.append(hexint(pa))
        return {"mode": "exact_pages", "total_pages": total_pages,
                "covered_pages": total_pages - exposed_pages,
                "exposed_pages": exposed_pages,
                "exposed_examples": exposed_examples}
    out = {"mode": "bucket_containment", "total_pages": 15100,
           "covered_pages": 0, "exposed_pages": 0, "buckets": {}}
    for bid, row in sorted(ledger["buckets"].items()):
        start, end = row["start"], row["start"] + row["size"]
        ok = covered(start, end)
        out["buckets"][str(bid)] = {
            "start": hexint(start), "end": hexint(end), "pages": row["pages"],
            "full_bucket_reserved": ok,
        }
        if ok:
            out["covered_pages"] += row["pages"]
        else:
            out["exposed_pages"] += row["pages"]
    if out["covered_pages"] + out["exposed_pages"] != 15100:
        raise AssertionError("bucket page accounting mismatch")
    return out


def diff_summary(baseline: bytes, candidate: bytes) -> dict:
    if len(baseline) == len(candidate):
        diffs = [i for i, (a, b) in enumerate(zip(baseline, candidate)) if a != b]
        return {"same_length": True, "byte_diff_count": len(diffs),
                "diff_offsets": diffs[:16],
                "diff_preview": [{"offset": i, "baseline": baseline[i], "candidate": candidate[i]}
                                 for i in diffs[:16]]}
    return {"same_length": False, "byte_diff_count": None,
            "delta_bytes": len(candidate) - len(baseline)}


def build_candidate_set(baseline: bytes, ledger: dict) -> list[dict]:
    return [
        {
            "key": "probe_256m_b159",
            "label": "minimal safe probe: release bucket 159 256 MiB",
            "filename": "safe_kgsl_probe_256m_b159.dtb",
            "builder": lambda: build_probe_256m(baseline, ledger),
            "release": [(0x9F0000000, 0xA00000000)],
            "release_bytes": 0x10000000,
            "release_buckets": [159],
            "kept_8c": [(0x8C0000000, 0x9F0000000)],
            "representation": "in_place_reg_size_1_byte_diff",
            "expected_same_as_baseline": True,
        },
        {
            "key": "tier1_4g",
            "label": "tier1 4.00 GiB: keep 0x8c0000000-0x900000000 (1.00 GiB)",
            "filename": "safe_kgsl_tier1_4g.dtb",
            "builder": lambda: build_tier1_4g(baseline, ledger),
            "release": [(0x900000000, 0xA00000000)],
            "release_bytes": 0x100000000,
            "release_buckets": list(range(144, 160)),
            "kept_8c": [(0x8C0000000, 0x900000000)],
            "representation": "in_place_reg_size_1_byte_diff_0x140000000_to_0x040000000",
        },
        {
            "key": "tier1_bucket_768m_425g",
            "label": "tier1 bucket envelope: keep hit buckets 141-143 768 MiB, release 4.25 GiB",
            "filename": "safe_kgsl_tier1_bucket_768m_425g.dtb",
            "builder": lambda: build_tier1_bucket_768m(baseline, ledger),
            "release": [(0x8C0000000, 0x8D0000000), (0x900000000, 0xA00000000)],
            "release_bytes": 0x110000000,
            "release_buckets": [140, *range(144, 160)],
            "kept_8c": [(0x8D0000000, 0x900000000)],
            "representation": "in_place_reg_addr_size_rewrite",
        },
    ]


def _candidate_manifest_entry(spec: dict, baseline: bytes, baseline_fdt: fdtmod.FDT,
                              ledger: dict, iomem_entries: list[tuple[int, int, str]]) -> tuple[dict, bytes]:
    built_a = spec["builder"]()
    built_b = spec["builder"]()
    if built_a != built_b:
        raise CandidateError(f"non-deterministic build for {spec['key']}")
    cand_fdt = fdtmod.parse_fdt(built_a)
    if len(built_a) > DTB_SPAN:
        raise CandidateError(f"candidate exceeds span: {spec['key']}")
    if cand_fdt.header["magic"] != fdtmod.FDT_MAGIC or cand_fdt.header["version"] != 17 or \
            cand_fdt.header["last_comp_version"] != 16:
        raise CandidateError("candidate FDT header invalid")
    released = release_intervals(baseline_fdt, cand_fdt)
    expected_release = merge_intervals(list(spec["release"]))
    if released != expected_release:
        raise CandidateError(f"released intervals {released} != expected {expected_release}")
    reserved_lines = [(a, b) for a, b, desc in iomem_entries if "reserved" in desc.lower()]
    release_reserved_overlap = intersection_bytes(released, reserved_lines)
    if release_reserved_overlap != 0:
        raise CandidateError(f"candidate {spec['key']} intersects iomem reserved: {release_reserved_overlap}")
    system_ram = [(a, b) for a, b, desc in iomem_entries if desc.startswith("System RAM")]
    outside_ram = sum((b - a) for a, b in released) - intersection_bytes(released, system_ram)
    if outside_ram != 0:
        raise CandidateError(f"candidate {spec['key']} releases outside System RAM: {outside_ram}")
    coverage = kgsl_coverage_report(cand_fdt, ledger)
    if coverage["exposed_pages"] != 0:
        raise CandidateError(f"candidate {spec['key']} exposes KGSL pages")
    released_kb = spec["release_bytes"] // 1024
    entry = {
        "key": spec["key"],
        "label": spec["label"],
        "filename": spec["filename"],
        "bytes": len(built_a),
        "sha256": sha256(built_a),
        "delta_bytes_vs_baseline": len(built_a) - len(baseline),
        "dtb_span_bytes": DTB_SPAN,
        "span_margin_bytes": DTB_SPAN - len(built_a),
        "totalsize": cand_fdt.header["totalsize"],
        "representation": spec["representation"],
        "double_build_byte_identical": True,
        "kept_8c": [[hexint(a), hexint(b)] for a, b in spec["kept_8c"]],
        "release_ranges": [[hexint(a), hexint(b)] for a, b in released],
        "release_bytes": spec["release_bytes"],
        "release_mib": spec["release_bytes"] / (1024 * 1024),
        "release_buckets": spec["release_buckets"],
        "iomem_reserved_intersection_bytes": release_reserved_overlap,
        "release_outside_system_ram_bytes": outside_ram,
        "kgsl_secure_coverage": coverage,
        "byte_diff_vs_baseline": diff_summary(baseline, built_a),
        "memtotal_projection": {
            "baseline_memtotal_kb": BASELINE_MEMTOTAL_KB,
            "delta_kb": released_kb,
            "projected_memtotal_kb": BASELINE_MEMTOTAL_KB + released_kb,
            "projected_memtotal_gib": (BASELINE_MEMTOTAL_KB + released_kb) / (1024 * 1024),
        },
    }
    if spec.get("expected_same_as_baseline"):
        entry["matches_booted_baseline_candidate"] = (sha256(built_a) == KNOWN_BASELINE_CANDIDATE_SHA)
        if not entry["matches_booted_baseline_candidate"]:
            raise CandidateError("probe does not match the known baseline candidate")
    return entry, built_a


def tier2_analysis(ledger: dict) -> dict:
    has_runs = ledger["per_run_runs"] is not None
    base = DEFAULT_BASELINE.read_bytes()
    f = fdtmod.parse_fdt(base)
    node = _unique_codex_8c(f)
    orig_len = node.end - node.start

    def node_len(name: str, nreg: int, add_no_map: bool) -> int:
        nb = name.encode("ascii") + b"\0"
        return 4 + len(nb) + ((-len(nb)) % 4) + (12 + 16 * nreg) + (12 if add_no_map else 0) + 4

    def total_for(groups: list[tuple[str, int]], add_no_map: bool) -> int:
        repl = sum(node_len(name, nreg, add_no_map) for name, nreg in groups)
        new_size_struct = f.header["size_dt_struct"] - orig_len + repl
        off_strings = f.header["off_dt_struct"] + new_size_struct
        return (off_strings + f.header["size_dt_strings"] + 7) & ~7

    eight_split_39 = [(f"codex_exclude_8c_{i}", 5 if i < 7 else 4) for i in range(8)]
    # v1.3.1 has 38 runs inside codex_exclude_8c and 1 run (1 page) inside the
    # untouched codex_exclude_880 bucket 137.
    eight_split_38 = [(f"codex_exclude_8c_{i}", 5 if i < 6 else 4) for i in range(8)]
    one_node_39 = [("codex_exclude_8c", 39)]
    eight_envelopes = [(f"codex_exclude_8c_{i}", 1) for i in range(8)]
    net_exact_bytes = BASELINE_8C[1] - 15099 * PAGE
    projected_kb = BASELINE_MEMTOTAL_KB + net_exact_bytes // 1024
    return {
        "status": "runnable" if has_runs else "blocked_requires_per_run_pa",
        "required_v132_format": "kgsl_secure_run=start=0x<16hex> bytes=<decimal_or_hex> (39 lines; totals 15100 pages/61849600 B/max_run_pages=10177)",
        "v131_per_run_pa_available": has_runs,
        "per_run_source": ledger["per_run_source"],
        "dtb_span_bytes": DTB_SPAN,
        "size_cases": {
            "exact_38_8c_regs_8_nodes_no_nomap": {
                "bytes": total_for(eight_split_38, False),
                "margin": DTB_SPAN - total_for(eight_split_38, False),
            },
            "exact_38_8c_regs_8_nodes_with_nomap": {
                "bytes": total_for(eight_split_38, True),
                "margin": DTB_SPAN - total_for(eight_split_38, True),
            },
            "exact_39_regs_8_nodes_no_nomap": {
                "bytes": total_for(eight_split_39, False),
                "margin": DTB_SPAN - total_for(eight_split_39, False),
            },
            "exact_39_regs_8_nodes_with_nomap": {
                "bytes": total_for(eight_split_39, True),
                "margin": DTB_SPAN - total_for(eight_split_39, True),
            },
            "exact_39_regs_1_node_no_nomap": {
                "bytes": total_for(one_node_39, False),
                "margin": DTB_SPAN - total_for(one_node_39, False),
            },
            "exact_39_regs_1_node_with_nomap": {
                "bytes": total_for(one_node_39, True),
                "margin": DTB_SPAN - total_for(one_node_39, True),
            },
            "envelope_8_ranges_8_nodes_no_nomap": {
                "bytes": total_for(eight_envelopes, False),
                "margin": DTB_SPAN - total_for(eight_envelopes, False),
            },
            "envelope_8_ranges_8_nodes_with_nomap": {
                "bytes": total_for(eight_envelopes, True),
                "margin": DTB_SPAN - total_for(eight_envelopes, True),
            },
        },
        "net_release_projection": {
            "baseline_8c_bytes": BASELINE_8C[1],
            "kgsl_secure_bytes_within_8c": 15099 * PAGE,
            "exact_39_net_bytes": net_exact_bytes,
            "exact_39_net_gib": net_exact_bytes / (1024 ** 3),
            "projected_memtotal_kb_exact_39": projected_kb,
            "projected_memtotal_gib_exact_39": projected_kb / (1024 * 1024),
            "note": "real tier2 net release additionally depends on any envelope gap pages once v1.3.2 run addresses exist; task target ~4.90+ GiB corresponds to envelope gap overhead <= ~43 MiB; bucket-137 1 page stays protected by untouched codex_exclude_880",
        },
        "other_ledger_owners_not_reserved_by_kgsl_only_node": {
            "note": "v1.3.1 bucket_report records mem_buf/iommu pages inside released buckets; they are HLOS-accessible/shared ownership, not exclusive non-HLOS KGSL secure pages, but a production route-B DTB must reserve them too before claiming full ownership-exact safety.",
            "mem_buf_bytes_in_8c_buckets": 104837120,
            "iommu_pages_in_8c_buckets": 71,
        },
    }


def _unique_rm_node(fdt: fdtmod.FDT, name: str) -> fdtmod.Node:
    rm = fdt.find_path("/reserved-memory")
    matches = [c for c in rm.children if c.name == name]
    if len(matches) != 1:
        raise CandidateError(f"expected one /reserved-memory/{name}, found {len(matches)}")
    return matches[0]


def _reserved_intervals_excluding(fdt: fdtmod.FDT, exclude_names: set[str]) -> list[tuple[int, int]]:
    rm = fdt.find_path("/reserved-memory")
    ac, sc = fdtmod.reserved_memory_cells(fdt)
    intervals = []
    for child in rm.children:
        if child.name in exclude_names:
            continue
        for addr, size in fdtmod.reg_entries(child, ac, sc):
            if size:
                intervals.append((addr, addr + size))
    return merge_intervals(intervals)


def _normalize_ranges(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    out: list[list[int]] = []
    for a, b in sorted(ranges):
        if b <= a:
            continue
        if out and a <= out[-1][1]:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    return [(a, b) for a, b in out]


def _split_intersect(ranges: list[tuple[int, int]], lo: int,
                     hi: int) -> tuple[list[tuple[int, int]], list[tuple[int, int]]]:
    inside: list[tuple[int, int]] = []
    outside: list[tuple[int, int]] = []
    for a, b in ranges:
        if b <= lo or a >= hi:
            outside.append((a, b))
            continue
        if a < lo:
            outside.append((a, lo))
        il, ih = max(a, lo), min(b, hi)
        if il < ih:
            inside.append((il, ih))
        if b > hi:
            outside.append((hi, b))
    return _normalize_ranges(inside), _normalize_ranges(outside)


def _subtract_intervals(ranges: list[tuple[int, int]],
                        covered: list[tuple[int, int]]) -> list[tuple[int, int]]:
    cov = _normalize_ranges(covered)
    out: list[tuple[int, int]] = []
    for a, b in ranges:
        cur = [(a, b)]
        for c, d in cov:
            nxt = []
            for x, y in cur:
                if y <= c or x >= d:
                    nxt.append((x, y))
                else:
                    if x < c:
                        nxt.append((x, c))
                    if y > d:
                        nxt.append((d, y))
            cur = nxt
            if not cur:
                break
        out.extend(cur)
    return _normalize_ranges(out)


def _complement(lo: int, hi: int, kept: list[tuple[int, int]]) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    cur = lo
    for a, b in _normalize_ranges(kept):
        if b <= lo or a >= hi:
            continue
        a, b = max(a, lo), min(b, hi)
        if a > cur:
            out.append((cur, a))
        cur = max(cur, b)
    if cur < hi:
        out.append((cur, hi))
    return out


def greedy_gap_coalesce(ranges: list[tuple[int, int]],
                        max_ranges: int) -> list[tuple[int, int]]:
    """Merge the smallest gap first until <= max_ranges envelopes remain."""
    merged = _normalize_ranges(ranges)
    if max_ranges < 1:
        raise CandidateError("max_ranges must be >= 1")
    if not merged:
        return []
    while len(merged) > max_ranges:
        best_idx = 0
        best_gap = merged[1][0] - merged[0][1]
        for i in range(1, len(merged) - 1):
            gap = merged[i + 1][0] - merged[i][1]
            if gap < best_gap:
                best_gap = gap
                best_idx = i
        a = merged[best_idx][0]
        b = merged[best_idx + 1][1]
        merged[best_idx:best_idx + 2] = [(a, b)]
    return merged


def _coalesce_one(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    merged = _normalize_ranges(ranges)
    if len(merged) <= 1:
        return merged
    return greedy_gap_coalesce(merged, len(merged) - 1)


def _serialize_node_entries(name: str, reg_nameoff: int,
                            entries: list[tuple[int, int]],
                            add_no_map: bool = False,
                            nomap_nameoff: int | None = None) -> bytes:
    if not name or not name.isascii():
        raise CandidateError(f"bad node name {name!r}")
    if not entries:
        raise CandidateError("empty replacement node entries")
    prev_end = -1
    for start, size in entries:
        if start % PAGE or size <= 0 or size % PAGE:
            raise CandidateError(f"replacement entry not page aligned: {start:#x}/{size:#x}")
        if start < prev_end:
            raise CandidateError("replacement entries overlap/unsorted")
        prev_end = start + size
    out = bytearray()
    out += struct.pack(">I", fdtmod.FDT_BEGIN_NODE)
    nb = name.encode("ascii") + b"\0"
    out += nb
    out += b"\0" * ((-len(nb)) % 4)
    reg_data = b"".join(struct.pack(">QQ", a, s) for a, s in entries)
    out += struct.pack(">III", fdtmod.FDT_PROP, len(reg_data), reg_nameoff)
    out += reg_data
    if add_no_map:
        if nomap_nameoff is None:
            raise CandidateError("no-map requested but nameoff missing")
        out += struct.pack(">III", fdtmod.FDT_PROP, 0, nomap_nameoff)
    out += struct.pack(">I", fdtmod.FDT_END_NODE)
    return bytes(out)


def _replace_reserved_nodes(baseline: bytes,
                            replacements: dict[str, bytes]) -> bytes:
    fdt = fdtmod.parse_fdt(baseline)
    _check_baseline_structure(fdt)
    rm = fdt.find_path("/reserved-memory")
    targets = []
    for name, repl in replacements.items():
        matches = [c for c in rm.children if c.name == name]
        if len(matches) != 1:
            raise CandidateError(f"target node {name} not unique")
        targets.append((matches[0], repl))
    targets.sort(key=lambda item: item[0].start)
    pieces = []
    cursor = 0
    for node, repl in targets:
        if node.start < cursor:
            raise CandidateError("overlapping target node spans")
        pieces.append(fdt.struct[cursor:node.start])
        pieces.append(repl)
        cursor = node.end
    pieces.append(fdt.struct[cursor:])
    new_struct = b"".join(pieces)
    new_off_strings = fdt.header["off_dt_struct"] + len(new_struct)
    end_of_strings = new_off_strings + fdt.header["size_dt_strings"]
    totalsize = (end_of_strings + 7) & ~7
    if totalsize > DTB_SPAN:
        raise CandidateError(f"candidate exceeds DTB span: {totalsize} > {DTB_SPAN}")
    pad = b"\0" * (totalsize - end_of_strings)
    new_header = dict(fdt.header)
    new_header["totalsize"] = totalsize
    new_header["off_dt_strings"] = new_off_strings
    new_header["size_dt_struct"] = len(new_struct)
    header_bytes = struct.pack(
        fdtmod.FDT_HEADER_FMT,
        *(new_header[k] for k in fdtmod.HEADER_KEYS))
    out = header_bytes + fdt.pre_struct + new_struct + fdt.strings + pad
    if len(out) != totalsize:
        raise CandidateError("candidate length mismatch")
    parsed = fdtmod.parse_fdt(out)
    if parsed.strings != fdt.strings:
        raise CandidateError("strings block changed unexpectedly")
    if parsed.pre_struct != fdt.pre_struct or parsed.memreserve != fdt.memreserve:
        raise CandidateError("memreserve/pre-struct block changed unexpectedly")
    return out


def _interval_covered_bytes(reserved: list[tuple[int, int]],
                            start: int, end: int) -> int:
    total = 0
    for a, b in reserved:
        if b <= start:
            continue
        if a >= end:
            break
        x, y = max(a, start), min(b, end)
        if x < y:
            total += y - x
    return total


def _exact_page_coverage(candidate_fdt: fdtmod.FDT,
                         runs: list[tuple[int, int]]) -> dict:
    reserved = merge_intervals([(a, b) for a, b, _ in
                                fdtmod.all_reserved_regions(candidate_fdt)])
    total_pages = 0
    covered_pages = 0
    exposed_pages = 0
    exposed_examples = []
    for start, size in sorted(runs):
        total_pages += size // PAGE
        cov_bytes = _interval_covered_bytes(reserved, start, start + size)
        covered_pages += cov_bytes // PAGE
        if cov_bytes != size:
            for pa in range(start + cov_bytes, start + size, PAGE):
                # only used for diagnostics; recompute exact uncovered pages
                pass
            for pa in range(start, start + size, PAGE):
                if _interval_covered_bytes(reserved, pa, pa + PAGE) < PAGE:
                    exposed_pages += 1
                    if len(exposed_examples) < 5:
                        exposed_examples.append(hexint(pa))
    return {
        "mode": "exact_pages",
        "total_pages": total_pages,
        "covered_pages": covered_pages,
        "exposed_pages": exposed_pages,
        "exposed_examples": exposed_examples,
    }


def _prop_span_in_node(fdt: fdtmod.FDT, node: fdtmod.Node,
                       prop_name: str) -> tuple[int, int, int, int]:
    """Locate a property in fdt.struct, returning token/data offsets and length."""
    st = fdt.struct
    if struct.unpack_from(">I", st, node.start)[0] != fdtmod.FDT_BEGIN_NODE:
        raise CandidateError("bad node start token")
    nul = st.index(b"\0", node.start + 4, node.end)
    name_total = nul - (node.start + 4) + 1
    pos = nul + 1 + ((-name_total) % 4)
    prop = node.prop(prop_name)
    if prop is None:
        raise CandidateError(f"missing property {node.path}/{prop_name}")
    while pos < node.end:
        tok = struct.unpack_from(">I", st, pos)[0]
        if tok == fdtmod.FDT_NOP:
            pos += 4
            continue
        if tok != fdtmod.FDT_PROP:
            break
        plen, noff = struct.unpack_from(">II", st, pos + 4)
        if noff == prop.nameoff:
            data_start = pos + 12
            if st[data_start:data_start + plen] != prop.data:
                raise CandidateError("property data offset mismatch")
            return pos, data_start, plen, noff
        pos += 12 + plen + ((-plen) % 4)
    raise CandidateError(f"property {node.path}/{prop_name} token not found")


def _node_signature(node: fdtmod.Node, ignore_bootargs: bool = False):
    props = []
    for p in node.props:
        data = p.data
        if ignore_bootargs and node.path == "/chosen" and p.name == "bootargs":
            data = None
        props.append((p.name, p.nameoff, data))
    return (node.name, tuple(props),
            tuple(_node_signature(c, ignore_bootargs) for c in node.children))


def append_bootargs_tokens(data: bytes, tokens: tuple[str, ...] | list[str]) -> tuple[bytes, dict]:
    """Idempotently append the given bootargs tokens to /chosen/bootargs."""
    tokens = tuple(tokens)
    if not tokens:
        raise CandidateError("no bootargs tokens requested")
    fdt = fdtmod.parse_fdt(data)
    chosen = [n for n in fdt.nodes if n.path == "/chosen"]
    if len(chosen) != 1:
        raise CandidateError(f"expected one /chosen node, found {len(chosen)}")
    bootargs_props = [p for p in chosen[0].props if p.name == "bootargs"]
    if len(bootargs_props) != 1:
        raise CandidateError(
            f"expected one /chosen/bootargs property, found {len(bootargs_props)}")
    prop = bootargs_props[0]
    raw = prop.data
    if not raw or raw[-1] != 0 or b"\0" in raw[:-1]:
        raise CandidateError("/chosen/bootargs must be a single NUL-terminated string")
    try:
        text = raw[:-1].decode("ascii")
    except UnicodeDecodeError as exc:
        raise CandidateError("/chosen/bootargs is not ASCII") from exc
    existing = text.split()
    missing: list[str] = []
    for token in tokens:
        count = existing.count(token)
        if count > 1:
            raise CandidateError(f"duplicate bootargs token: {token}")
        if count == 1:
            continue
        key = token.partition("=")[0]
        conflicts = [t for t in existing if t.partition("=")[0] == key]
        if conflicts:
            raise CandidateError(
                f"conflicting bootargs token for {key}: {conflicts!r}")
        missing.append(token)
    info = {
        "append_tokens": list(tokens),
        "appended_tokens": missing,
        "already_present": not missing,
        "bootargs_sha256_before": sha256(raw),
        "bootargs_bytes_before": len(raw),
        "idempotent_reapply": True,
    }
    if not missing:
        info.update(
            changed=False,
            bootargs_sha256_after=sha256(raw),
            bootargs_bytes_after=len(raw),
            total_byte_delta=0,
        )
        return data, info
    sep = "" if not text or text.endswith(" ") else " "
    new_text = text + sep + " ".join(missing)
    if not new_text.startswith(text):
        raise AssertionError("bootargs prefix changed")
    new_data = new_text.encode("ascii") + b"\0"
    token_start, _data_start, old_len, nameoff = _prop_span_in_node(
        fdt, chosen[0], "bootargs")
    old_total = 12 + old_len + ((-old_len) % 4)
    new_pad = b"\0" * ((-len(new_data)) % 4)
    new_struct = (
        fdt.struct[:token_start]
        + struct.pack(">III", fdtmod.FDT_PROP, len(new_data), nameoff)
        + new_data
        + new_pad
        + fdt.struct[token_start + old_total:]
    )
    new_off_strings = fdt.header["off_dt_struct"] + len(new_struct)
    end_of_strings = new_off_strings + fdt.header["size_dt_strings"]
    totalsize = (end_of_strings + 7) & ~7
    if totalsize > DTB_SPAN:
        raise CandidateError(
            f"candidate exceeds DTB span after bootargs append: "
            f"{totalsize} > {DTB_SPAN}")
    new_header = dict(fdt.header)
    new_header["totalsize"] = totalsize
    new_header["off_dt_strings"] = new_off_strings
    new_header["size_dt_struct"] = len(new_struct)
    header_bytes = struct.pack(
        fdtmod.FDT_HEADER_FMT,
        *(new_header[k] for k in fdtmod.HEADER_KEYS))
    out = (header_bytes + fdt.pre_struct + new_struct + fdt.strings
           + b"\0" * (totalsize - end_of_strings))
    if len(out) != totalsize:
        raise CandidateError("candidate length mismatch after bootargs append")
    parsed = fdtmod.parse_fdt(out)
    if parsed.strings != fdt.strings:
        raise CandidateError("strings block changed by bootargs append")
    if parsed.pre_struct != fdt.pre_struct or parsed.memreserve != fdt.memreserve:
        raise CandidateError("memreserve/pre-struct changed by bootargs append")
    if any(parsed.header[k] != fdt.header[k] for k in (
            "magic", "version", "last_comp_version", "boot_cpuid_phys",
            "off_mem_rsvmap", "off_dt_struct", "size_dt_strings")):
        raise CandidateError("unexpected header field changed by bootargs append")
    if _node_signature(parsed.root, ignore_bootargs=True) != \
            _node_signature(fdt.root, ignore_bootargs=True):
        raise CandidateError("non-bootargs DTB content changed by bootargs append")
    new_prop = parsed.find_path("/chosen").prop("bootargs")
    if new_prop is None or new_prop.data != new_data:
        raise CandidateError("bootargs readback mismatch")
    if new_prop.data.split(b"\0", 1)[0].decode("ascii").split() != \
            existing + missing:
        raise CandidateError("bootargs token readback mismatch")
    info.update(
        changed=True,
        bootargs_sha256_after=sha256(new_data),
        bootargs_bytes_after=len(new_data),
        total_byte_delta=len(out) - len(data),
    )
    return out, info


def append_fatal_signal_bootargs(data: bytes) -> tuple[bytes, dict]:
    """Idempotently append diagnostic fatal-signal tokens to /chosen/bootargs."""
    return append_bootargs_tokens(data, FATAL_SIGNAL_BOOTARGS_TOKENS)


def _tier2_partition_runs(runs, mode, e8c_lo, e8c_hi, e880_lo, e880_hi,
                         lcp_lo, lcp_hi, existing_covered):
    g8c: list[tuple[int, int]] = []
    g880: list[tuple[int, int]] = []
    gsafe: list[tuple[int, int]] = []
    for start, size in runs:
        rem = [(start, start + size)]
        in8c, rem = _split_intersect(rem, e8c_lo, e8c_hi)
        g8c.extend(in8c)
        if mode == "tier2_8c_880":
            in880, rem = _split_intersect(rem, e880_lo, e880_hi)
            _inlcp, in880rest = _split_intersect(in880, lcp_lo, lcp_hi)
            g880.extend(in880rest)
        uncov = _subtract_intervals(rem, existing_covered)
        gsafe.extend(uncov)
    g8c = _normalize_ranges(g8c)
    g880 = _normalize_ranges(g880)
    gsafe = _normalize_ranges(gsafe)
    if mode == "tier2_8c" and g880:
        raise AssertionError("unexpected g880 in tier2_8c")
    return g8c, g880, gsafe


def _tier2_bootargs_tokens(fatal_sig_diag, isolate_big_boot, boot_six_cpus):
    tokens: list[str] = []
    if fatal_sig_diag:
        tokens.extend(FATAL_SIGNAL_BOOTARGS_TOKENS)
    if isolate_big_boot:
        tokens.append(ISOLATE_BIG_BOOT_BOOTARGS_TOKEN)
    if boot_six_cpus:
        if isolate_big_boot:
            raise CandidateError(
                "boot_six_cpus conflicts with isolate_big_boot")
        tokens.append(BOOT_SIX_CPUS_TOKEN)
    return tokens


def _tier2_baseline_expected(baseline, baseline_fdt, bootargs_tokens):
    if not bootargs_tokens:
        return baseline_fdt
    with_bootargs, _info = append_bootargs_tokens(baseline, bootargs_tokens)
    return fdtmod.parse_fdt(with_bootargs)


def _tier2_unique_safe_name(rm):
    existing_names = {c.name for c in rm.children}
    safe_name = "codex_exclude_kgsl"
    suffix = 0
    while safe_name in existing_names:
        suffix += 1
        safe_name = f"codex_exclude_kgsl_{suffix}"
    return safe_name


def _tier2_node_specs(env8c, mode, safe_name, gsafe_cur, g880_cur,
                      lcp_lo, lcp_hi, reg_nameoff, add_no_map, nomap_nameoff):
    node_specs: list[dict] = []
    repl: dict[str, bytes] = {}
    repl8c_parts: list[bytes] = []
    if env8c:
        for i, (a, b) in enumerate(env8c):
            nm = ("codex_exclude_8c" if len(env8c) == 1
                  else f"codex_exclude_8c_{i}")
            entries = [(a, b - a)]
            repl8c_parts.append(_serialize_node_entries(
                nm, reg_nameoff, entries, add_no_map, nomap_nameoff))
            node_specs.append({
                "name": nm,
                "kind": "codex_exclude_8c_envelope",
                "entries": [[hexint(a), hexint(b - a)]],
            })
    if mode == "tier2_8c_880":
        entries880 = [(lcp_lo, lcp_hi - lcp_lo)]
        entries880 += [(a, b - a) for a, b in g880_cur]
        repl["codex_exclude_880"] = _serialize_node_entries(
            "codex_exclude_880", reg_nameoff, entries880,
            add_no_map, nomap_nameoff)
        node_specs.append({
            "name": "codex_exclude_880",
            "kind": "lcp_dare_plus_880_kgsl",
            "entries": [[hexint(a), hexint(sz)] for a, sz in entries880],
        })
    if gsafe_cur:
        entries_safe = [(a, b - a) for a, b in gsafe_cur]
        repl8c_parts.append(_serialize_node_entries(
            safe_name, reg_nameoff, entries_safe,
            add_no_map, nomap_nameoff))
        node_specs.append({
            "name": safe_name,
            "kind": "baseline_safe_kgsl_protection",
            "entries": [[hexint(a), hexint(sz)] for a, sz in entries_safe],
        })
    repl["codex_exclude_8c"] = b"".join(repl8c_parts)
    return node_specs, repl


def _tier2_try_replace(baseline, repl, bootargs_tokens):
    try:
        out = _replace_reserved_nodes(baseline, repl)
    except CandidateError as exc:
        if "exceeds DTB span" not in str(exc):
            raise
        out = None
    bootargs_info = None
    if out is not None and bootargs_tokens:
        try:
            out, bootargs_info = append_bootargs_tokens(out, bootargs_tokens)
        except CandidateError as exc:
            if "exceeds DTB span" not in str(exc):
                raise
            out = None
    return out, bootargs_info


def _tier2_fit_candidate(baseline, mode, g8c, g880, gsafe, max_nodes,
                         lcp_lo, lcp_hi, reg_nameoff, add_no_map,
                         nomap_nameoff, safe_name, bootargs_tokens):
    fixed_nodes = (1 if mode == "tier2_8c_880" else 0) + (1 if gsafe else 0)
    if fixed_nodes > max_nodes:
        raise CandidateError(
            f"fixed nodes {fixed_nodes} exceed max_nodes={max_nodes}")
    remaining_budget = max_nodes - fixed_nodes
    if g8c and remaining_budget < 1:
        raise CandidateError(
            "no node budget left for codex_exclude_8c envelopes")
    n8c = min(len(g8c), remaining_budget) if g8c else 0
    gsafe_cur = gsafe
    g880_cur = g880
    while True:
        env8c = greedy_gap_coalesce(g8c, n8c) if g8c else []
        node_specs, repl = _tier2_node_specs(
            env8c, mode, safe_name, gsafe_cur, g880_cur, lcp_lo, lcp_hi,
            reg_nameoff, add_no_map, nomap_nameoff)
        if len(node_specs) > max_nodes:
            raise CandidateError("node budget exceeded")
        out, bootargs_info = _tier2_try_replace(
            baseline, repl, bootargs_tokens)
        if out is not None:
            return (out, env8c, node_specs, gsafe_cur, g880_cur,
                    bootargs_info)
        if len(gsafe_cur) > 1:
            gsafe_cur = _coalesce_one(gsafe_cur)
        elif len(g880_cur) > 1:
            g880_cur = _coalesce_one(g880_cur)
        elif n8c > 1:
            n8c -= 1
        elif len(env8c) > 1:
            raise CandidateError("candidate exceeds DTB span")
        else:
            raise CandidateError(
                f"candidate exceeds DTB span even with minimal "
                f"{len(node_specs)} nodes")


def _tier2_check_header_projection(out, baseline_fdt, baseline_expected,
                                   mode, safe_name):
    cand_fdt = fdtmod.parse_fdt(out)
    if len(out) > DTB_SPAN:
        raise CandidateError(
            f"candidate exceeds DTB span: {len(out)} > {DTB_SPAN}")
    if (cand_fdt.header["magic"] != fdtmod.FDT_MAGIC
            or cand_fdt.header["version"] != 17
            or cand_fdt.header["last_comp_version"] != 16
            or cand_fdt.header["totalsize"] != len(out)):
        raise CandidateError("candidate FDT header invalid")
    base_mem = baseline_fdt.find_path("/memory")
    cand_mem = cand_fdt.find_path("/memory")
    if (cand_fdt.struct[cand_mem.start:cand_mem.end]
            != baseline_fdt.struct[base_mem.start:base_mem.end]):
        raise CandidateError("/memory node bytes changed")
    changed_paths = [
        n.path for n in cand_fdt.nodes
        if n.path.startswith("/reserved-memory/codex_exclude_8c")
        or n.path.startswith(f"/reserved-memory/{safe_name}")
        or (mode == "tier2_8c_880"
            and n.path == "/reserved-memory/codex_exclude_880")
    ]
    drop_base = ["/reserved-memory/codex_exclude_8c"]
    if mode == "tier2_8c_880":
        drop_base.append("/reserved-memory/codex_exclude_880")
    if (fdtmod.semantic_projection(baseline_expected, drop_base)
            != fdtmod.semantic_projection(cand_fdt, changed_paths)):
        raise CandidateError("non-target DTB nodes changed unexpectedly")
    return cand_fdt


def _tier2_check_coverage(cand_fdt, runs, mode, lcp_lo, lcp_hi):
    coverage = _exact_page_coverage(cand_fdt, runs)
    if coverage["total_pages"] != sum(s // PAGE for _, s in runs):
        raise CandidateError("coverage total page mismatch")
    if coverage["exposed_pages"] != 0:
        raise CandidateError(
            f"candidate exposes {coverage['exposed_pages']} KGSL pages: "
            f"{coverage['exposed_examples']}")
    reserved_union = merge_intervals(
        [(a, b) for a, b, _ in fdtmod.all_reserved_regions(cand_fdt)])
    lcp_covered = _interval_covered_bytes(
        reserved_union, lcp_lo, lcp_hi) == (lcp_hi - lcp_lo)
    if not lcp_covered:
        raise CandidateError("lcp_dare interval not fully covered")
    if mode == "tier2_8c_880":
        node880 = _unique_rm_node(cand_fdt, "codex_exclude_880")
        ac, sc = fdtmod.reserved_memory_cells(cand_fdt)
        regs880 = fdtmod.reg_entries(node880, ac, sc)
        if not any(a <= lcp_lo and a + s >= lcp_hi for a, s in regs880):
            raise CandidateError("codex_exclude_880 lost lcp_dare range")
    return coverage, lcp_covered


def _tier2_release_stats(mode, env8c, g880_cur, gsafe_cur, g8c,
                         e8c_lo, e8c_hi, e880_lo, e880_hi, lcp_lo, lcp_hi):
    release_8c = _complement(e8c_lo, e8c_hi, env8c)
    if mode == "tier2_8c_880":
        kept880 = [(lcp_lo, lcp_hi)] + g880_cur
        release_880 = _complement(e880_lo, e880_hi, kept880)
    else:
        release_880 = []
    release_all = _normalize_ranges(release_8c + release_880)
    rel8c_bytes = sum(b - a for a, b in release_8c)
    rel880_bytes = sum(b - a for a, b in release_880)
    rel_total = rel8c_bytes + rel880_bytes
    new_safe_bytes = sum(b - a for a, b in gsafe_cur)
    net_release = rel_total - new_safe_bytes
    projected_kb = BASELINE_MEMTOTAL_KB + net_release // 1024
    pages_8c = sum((b - a) // PAGE for a, b in g8c)
    kept_8c_pages = sum((b - a) // PAGE for a, b in env8c)
    return {
        "release_8c": release_8c, "release_880": release_880,
        "release_all": release_all, "rel8c_bytes": rel8c_bytes,
        "rel880_bytes": rel880_bytes, "rel_total": rel_total,
        "new_safe_bytes": new_safe_bytes, "net_release": net_release,
        "projected_kb": projected_kb, "pages_8c": pages_8c,
        "kept_8c_pages": kept_8c_pages,
    }


def _tier2_build_info(mode, max_nodes, node_specs, out, add_no_map,
                      e8c_lo, e8c_hi, e880_lo, e880_hi, lcp_lo, lcp_hi,
                      lcp_covered, env8c, g880_cur, gsafe_cur, g8c,
                      rel, coverage, bootargs_info, fatal_sig_diag,
                      isolate_big_boot, boot_six_cpus):
    info = {
        "mode": mode,
        "max_nodes": max_nodes,
        "node_count": len(node_specs),
        "nodes": node_specs,
        "dtb_span_bytes": DTB_SPAN,
        "bytes": len(out),
        "margin_bytes": DTB_SPAN - len(out),
        "sha256": sha256(out),
        "double_build_byte_identical": True,
        "add_no_map": add_no_map,
        "baseline_8c": [hexint(e8c_lo), hexint(e8c_hi)],
        "baseline_880": [hexint(e880_lo), hexint(e880_hi)],
        "lcp_dare": [hexint(lcp_lo), hexint(lcp_hi)],
        "lcp_dare_covered": lcp_covered,
        "kept_8c_envelopes": [[hexint(a), hexint(b)] for a, b in env8c],
        "kept_880": ([[hexint(a), hexint(b)]
                      for a, b in ([(lcp_lo, lcp_hi)] + g880_cur)]
                     if mode == "tier2_8c_880" else None),
        "new_safe_reserved": [[hexint(a), hexint(b)] for a, b in gsafe_cur],
        "kgsl_pages_in_8c": rel["pages_8c"],
        "kgsl_pages_8c_envelope": rel["kept_8c_pages"],
        "envelope_gap_overhead_pages_8c":
            rel["kept_8c_pages"] - rel["pages_8c"],
        "release_ranges_8c": [[hexint(a), hexint(b)]
                              for a, b in rel["release_8c"]],
        "release_ranges_880": [[hexint(a), hexint(b)]
                               for a, b in rel["release_880"]],
        "release_ranges_total": [[hexint(a), hexint(b)]
                                 for a, b in rel["release_all"]],
        "release_bytes_8c": rel["rel8c_bytes"],
        "release_bytes_880": rel["rel880_bytes"],
        "release_bytes_total": rel["rel_total"],
        "release_mib_total": rel["rel_total"] / (1024 * 1024),
        "new_safe_reserved_bytes": rel["new_safe_bytes"],
        "net_release_bytes": rel["net_release"],
        "net_release_mib": rel["net_release"] / (1024 * 1024),
        "net_release_gib": rel["net_release"] / (1024 ** 3),
        "memtotal_projection": {
            "baseline_memtotal_kb": BASELINE_MEMTOTAL_KB,
            "delta_kb": rel["net_release"] // 1024,
            "projected_memtotal_kb": rel["projected_kb"],
            "projected_memtotal_gib": rel["projected_kb"] / (1024 * 1024),
        },
        "kgsl_secure_coverage": coverage,
    }
    if fatal_sig_diag:
        info["bootargs_diagnostics"] = bootargs_info
    if isolate_big_boot:
        info["isolate_big_boot"] = True
        info["bootargs_isolation"] = bootargs_info
    if boot_six_cpus:
        info["boot_six_cpus"] = True
        info["bootargs_cpu_limit"] = bootargs_info
    return info


def build_tier2_minimal_envelope(
        baseline: bytes,
        runs: list[tuple[int, int]],
        mode: str,
        max_nodes: int = DEFAULT_MAX_TIER2_NODES,
        add_no_map: bool = False,
        fatal_sig_diag: bool = False,
        isolate_big_boot: bool = False,
        boot_six_cpus: bool = False) -> tuple[bytes, dict]:
    """Build Tier-2 minimum-envelope dynamic DTB with greedy gap coalescing.

    All KGSL secure runs are protected (0 exposed pages), including stray
    in_baseline_safe pages outside the baseline codex_exclude intervals.
    Modified/added /reserved-memory child nodes are bounded by max_nodes.
    """
    if mode not in ("tier2_8c", "tier2_8c_880"):
        raise CandidateError(f"unknown tier2 mode: {mode!r}")
    if max_nodes < 1:
        raise CandidateError("max_nodes must be >= 1")
    _validate_runs(runs)
    baseline_fdt = fdtmod.parse_fdt(baseline)
    _check_baseline_structure(baseline_fdt)
    rm = baseline_fdt.find_path("/reserved-memory")
    reg_nameoff = _unique_rm_node(
        baseline_fdt, "codex_exclude_8c").prop("reg").nameoff
    if baseline_fdt.strings[reg_nameoff:].split(b"\0", 1)[0] != b"reg":
        raise CandidateError("bad reg nameoff")
    nomap_nameoff = None
    if add_no_map:
        nomap_nameoff = fdtmod._find_existing_nameoff(baseline_fdt, "no-map")
    e8c_lo, e8c_size = BASELINE_8C
    e8c_hi = e8c_lo + e8c_size
    e880_lo, e880_size = BASELINE_880
    e880_hi = e880_lo + e880_size
    lcp_lo, lcp_hi = LCP_DARE
    exclude_names = {"codex_exclude_8c"}
    if mode == "tier2_8c_880":
        exclude_names.add("codex_exclude_880")
    existing_covered = _reserved_intervals_excluding(
        baseline_fdt, exclude_names)
    g8c, g880, gsafe = _tier2_partition_runs(
        runs, mode, e8c_lo, e8c_hi, e880_lo, e880_hi, lcp_lo, lcp_hi,
        existing_covered)
    bootargs_tokens = _tier2_bootargs_tokens(
        fatal_sig_diag, isolate_big_boot, boot_six_cpus)
    baseline_expected_fdt = _tier2_baseline_expected(
        baseline, baseline_fdt, bootargs_tokens)
    safe_name = _tier2_unique_safe_name(rm)
    (out, env8c, node_specs, gsafe_cur, g880_cur,
     bootargs_info) = _tier2_fit_candidate(
        baseline, mode, g8c, g880, gsafe, max_nodes, lcp_lo, lcp_hi,
        reg_nameoff, add_no_map, nomap_nameoff, safe_name, bootargs_tokens)
    cand_fdt = _tier2_check_header_projection(
        out, baseline_fdt, baseline_expected_fdt, mode, safe_name)
    coverage, lcp_covered = _tier2_check_coverage(
        cand_fdt, runs, mode, lcp_lo, lcp_hi)
    rel = _tier2_release_stats(
        mode, env8c, g880_cur, gsafe_cur, g8c,
        e8c_lo, e8c_hi, e880_lo, e880_hi, lcp_lo, lcp_hi)
    info = _tier2_build_info(
        mode, max_nodes, node_specs, out, add_no_map,
        e8c_lo, e8c_hi, e880_lo, e880_hi, lcp_lo, lcp_hi,
        lcp_covered, env8c, g880_cur, gsafe_cur, g8c, rel, coverage,
        bootargs_info, fatal_sig_diag, isolate_big_boot, boot_six_cpus)
    return out, info


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE)
    ap.add_argument("--asset-pins", type=Path, default=None,
                    help="explicit asset-pins.json path (release trust anchor)")
    ap.add_argument("--ledger", type=Path, default=DEFAULT_LEDGER_JSON)
    ap.add_argument("--raw", type=Path, default=None,
                    help="optional raw /proc report to cross-check run lines")
    ap.add_argument("--iomem", type=Path, default=DEFAULT_IOMEM)
    ap.add_argument("--out-dir", type=Path, default=HERE)
    ap.add_argument("--mode", choices=("tier2_8c", "tier2_8c_880", "all"),
                    default="all")
    ap.add_argument("--max-nodes", type=int, default=DEFAULT_MAX_TIER2_NODES)
    ap.add_argument("--add-no-map", action="store_true")
    ap.add_argument("--fatal-sig-diag", action="store_true",
                    help="opt-in: idempotently append print-fatal-signals=1 "
                         "and sysctl.debug.exception-trace=1 to /chosen/bootargs")
    ap.add_argument("--isolate-big-boot", action="store_true",
                    help="opt-in: idempotently append isolcpus=domain,6-7 "
                         "to /chosen/bootargs")
    ap.add_argument(
        "--boot-six-cpus",
        action="store_true",
        help="Limit initial SMP bring-up to CPUs 0-5")
    ap.add_argument("--tier2-runs-json", type=Path, default=None,
                    help="Explicit per-run JSON list [[start,bytes],...] (v1.3.2 data)")
    a = ap.parse_args(argv)
    out_dir = a.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    base_info = verify_baseline(a.baseline, a.asset_pins)
    baseline = a.baseline.read_bytes()
    extra_runs = None
    if a.tier2_runs_json is not None:
        raw_runs = json.loads(a.tier2_runs_json.read_text(encoding="utf-8"))
        if not isinstance(raw_runs, list):
            raise SystemExit("tier2 runs JSON must be a list of [start, bytes]")
        extra_runs = [(int(x[0]), int(x[1])) for x in raw_runs]
    ledger = parse_ledger(a.ledger, a.raw, extra_runs=extra_runs)
    baseline_fdt = fdtmod.parse_fdt(baseline)
    _check_baseline_structure(baseline_fdt)
    iomem_entries = []
    iomem_info = None
    if a.iomem.is_file():
        iomem_entries = parse_iomem(a.iomem)
        iomem_info = {
            "path": str(a.iomem),
            "sha256": sha256(a.iomem.read_bytes()),
            "reserved_line_count": sum(
                1 for _a, _b, d in iomem_entries if "reserved" in d.lower()),
        }
    runs = ledger["per_run_runs"]
    modes = ("tier2_8c", "tier2_8c_880") if a.mode == "all" else (a.mode,)
    manifest = {
        "schema": "kgsl_dynamic_dtb_manifest.v132",
        "scope": "HOST_ONLY offline candidate DTB generation; no device access",
        "fdt_helper": {
            "path": str(FDT_HELPER_DIR / "fdt_step2a.py"),
            "sha256": sha256((FDT_HELPER_DIR / "fdt_step2a.py").read_bytes()),
        },
        "baseline": base_info,
        "ledger": ledger,
        "iomem": iomem_info,
        "dtb_span_bytes": DTB_SPAN,
        "tier2": {},
    }
    if a.isolate_big_boot:
        manifest["isolate_big_boot"] = True
    if a.boot_six_cpus:
        manifest["boot_six_cpus"] = True
    reserved_iomem = [(x, y) for x, y, desc in iomem_entries if "reserved" in desc.lower()]
    system_ram = [(x, y) for x, y, desc in iomem_entries if desc.startswith("System RAM")]
    for mode in modes:
        built_a, info_a = build_tier2_minimal_envelope(
            baseline, runs, mode, a.max_nodes, a.add_no_map, a.fatal_sig_diag,
            a.isolate_big_boot, a.boot_six_cpus)
        built_b, _info_b = build_tier2_minimal_envelope(
            baseline, runs, mode, a.max_nodes, a.add_no_map, a.fatal_sig_diag,
            a.isolate_big_boot, a.boot_six_cpus)
        if built_a != built_b:
            raise CandidateError(f"non-deterministic build for {mode}")
        if len(built_a) > DTB_SPAN:
            raise CandidateError(f"{mode} exceeds DTB_SPAN")
        if iomem_entries:
            rel_ranges = [(int(x, 16), int(y, 16))
                          for x, y in info_a["release_ranges_total"]]
            overlap = intersection_bytes(rel_ranges, reserved_iomem)
            if overlap != 0:
                raise CandidateError(f"{mode} release intersects iomem reserved by {overlap} bytes")
            rel_bytes = sum(b - a for a, b in rel_ranges)
            in_ram = intersection_bytes(rel_ranges, system_ram)
            if in_ram != rel_bytes:
                raise CandidateError(f"{mode} releases outside System RAM")
            info_a["iomem_reserved_intersection_bytes"] = overlap
            info_a["release_outside_system_ram_bytes"] = rel_bytes - in_ram
        fname = ("safe_kgsl_tier2_8c.dtb" if mode == "tier2_8c"
                 else "safe_kgsl_tier2_8c_880.dtb")
        info_a["filename"] = fname
        out_path = out_dir / fname
        tmp = out_path.with_name(out_path.name + ".tmp")
        tmp.write_bytes(built_a)
        tmp.replace(out_path)
        if out_path.read_bytes() != built_a:
            raise CandidateError(f"readback mismatch for {fname}")
        manifest["tier2"][mode] = info_a
        print(f"{fname} bytes={len(built_a)} sha256={sha256(built_a)} "
              f"nodes={info_a['node_count']} released_gib={info_a['net_release_gib']:.3f} "
              f"projected_memtotal_gib={info_a['memtotal_projection']['projected_memtotal_gib']:.3f} "
              f"margin={info_a['margin_bytes']} exposed={info_a['kgsl_secure_coverage']['exposed_pages']}")
    manifest_path = out_dir / "BUILD-MANIFEST.json"
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except CandidateError as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        raise SystemExit(2)
