"""Transition backend interface, local Stage C backend and offline fake."""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import gates
import preflight
import receipts


PAGE = 4096
PAYLOAD_PAGES = 13226
PAYLOAD_BYTES = PAYLOAD_PAGES * PAGE
AUX_OFFSET_PAGE = 12630
AUX84_PAGES = 84
STAGEC_NAME = "stagec_joint"
STAGEC_MODULE_SHA256 = "a64153a29c496a92f86c7718dabe458d5c76039f0a657d8c110671ef3e0ab624"
STAGEC_BASE_SHA256 = "1888e3ba7b72dbb5235a99004f4acc0a35c708d6549b13b45e68949aff4cee75"
CONTROL_DIAG_LEGACY_SHA256 = "ca51f916faa0058343323304a3f5bab71ed6709558e8f64abf83aa026aee87d1"
MANIFEST_FILENAME = "release-manifest.json"
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
ENTRY_CHECKS_OK_RC = 0x5A5A  # 23130
ROOT_OFFSET = 84 * PAGE
DIAG_EXTRA_PA = 0xCFC2F000  # 3485990912, ramoops no-map tail scratch page
STAGE_C_HELPER_FILES = (
    "build_aux_content.py", "make_payload_with_content.py",
    "emulate_entry_validation.py", "emulate_control_validation.py",
    "initrd_format.py",
)

WDT_DISABLE = "/sys/devices/platform/soc/17600000.qcom,wdt/disable"
UFSHC_RUNTIME = "/sys/devices/platform/soc/1d84000.ufshc/power/runtime_status"
UFSHC_CONTROL = "/sys/devices/platform/soc/1d84000.ufshc/power/control"
UFSHC_CLK_STATUS = "/sys/devices/platform/soc/1d84000.ufshc/qcom/clk_status"
UFSHC_AUTO_HIBERN8 = "/sys/devices/platform/soc/1d84000.ufshc/auto_hibern8"
UFSPHY_RUNTIME = "/sys/devices/platform/soc/1d80000.ufsphy_mem/power/runtime_status"
UFSPHY_CONTROL = "/sys/devices/platform/soc/1d80000.ufsphy_mem/power/control"
MDSS_RUNTIME = "/sys/devices/platform/soc/9800000.qcom,mdss_mdp/power/runtime_status"
KGSL_RUNTIME = "/sys/devices/platform/soc/3d00000.qcom,kgsl-3d0/power/runtime_status"
PCIE_RUNTIME = "/sys/devices/platform/soc/1c00000.pcie/power/runtime_status"
REMOTEPROC_DIR = "/sys/class/remoteproc"
CPU_ONLINE = "/sys/devices/system/cpu/online"
CPU_ONLINE_TMPL = "/sys/devices/system/cpu/cpu%d/online"
MODULE_DIR = "/sys/module/" + STAGEC_NAME
PARAM_BASE = "/sys/module/" + STAGEC_NAME + "/parameters/"
CTL_PATH = PARAM_BASE + "control"
DIAG_EXTRA_PATH = PARAM_BASE + "diag_extra_pa"
PEEK_PATH = PARAM_BASE + "peek_pa"
DEV_NODE = "/dev/" + STAGEC_NAME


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

DIAG_RE = re.compile(
    r"BUG:|Oops|Kernel panic|RCU stall|WARNING:|KFENCE|KASAN|"
    r"page allocation failure")
PREJUMP_INVARIANTS = {
    "wdt_disable": "1",
    "ufshc_runtime": "active",
    "ufsphy_runtime": "active",
    "ufshc_clk_status": "1",
    "ufshc_auto_hibern8": "0",
    "wifi_on": "0",
    "tainted": "4608",
    "cpu_online": "0-7",
}


class BackendError(RuntimeError):
    pass


class ManifestError(ValueError):
    """Invalid or incomplete local release-manifest.json."""


def _require(condition, reason):
    if not condition:
        raise BackendError(reason)


def validate_release_manifest(doc):
    """Validate and normalize a local release-manifest.json document."""
    if not isinstance(doc, dict):
        raise ManifestError("manifest_not_object")
    schema = doc.get("schema", 1)
    if isinstance(schema, bool) or schema != 1:
        raise ManifestError("manifest_schema")
    assets = doc.get("assets")
    if not isinstance(assets, dict) or not assets:
        raise ManifestError("manifest_assets_missing")
    normalized = {}
    for name, digest in assets.items():
        if (not isinstance(name, str) or not name or "\x00" in name
                or name.startswith("/") or "\\" in name
                or ".." in name.split("/")):
            raise ManifestError("manifest_asset_name")
        if not isinstance(digest, str) or not HEX64_RE.fullmatch(digest):
            raise ManifestError("manifest_asset_sha256:" + name)
        normalized[name] = digest
    return {"schema": 1, "assets": normalized}


def load_release_manifest(path):
    """Load and validate a release manifest; raise ManifestError on failure."""
    path = Path(path)
    if not path.is_file():
        raise ManifestError("manifest_missing")
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ManifestError("manifest_invalid_json") from exc
    return validate_release_manifest(doc)


def manifest_asset_sha256(manifest, names):
    """Look up an asset digest in a validated manifest by exact/base name."""
    if isinstance(names, str):
        names = [names]
    assets = manifest.get("assets") if isinstance(manifest, dict) else None
    if not isinstance(assets, dict):
        raise ManifestError("manifest_assets_missing")
    for name in names:
        if isinstance(name, str) and name in assets:
            return assets[name]
    matches = set()
    for candidate, digest in assets.items():
        if isinstance(candidate, str) and candidate.rsplit("/", 1)[-1] in names:
            matches.add(digest)
    if len(matches) == 1:
        return next(iter(matches))
    raise ManifestError("manifest_asset_missing:" + str(names[0]))


def _sha256_file(path):
    digest = hashlib.sha256()
    with open(str(path), "rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _epoch():
    return int(time.time())


def _utc_text(epoch=None):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ",
                         time.gmtime(_epoch() if epoch is None else epoch))


def build_jump_trigger_command(ctl_path=CTL_PATH):
    return (
        "setsid /system/bin/sh -c 'sleep 0.6; printf 9 > "
        + ctl_path
        + "' </dev/null >/dev/null 2>&1 & sleep 0.1"
    )


def parse_status(text):
    return dict(re.findall(r"(\w+)=([^\s]+)", text or ""))


class TransitionBackend:
    def prepare(self, approved_inputs):
        raise NotImplementedError

    def quiesce_hardware(self, transaction=None):
        raise NotImplementedError

    def handoff_once(self, approved_transaction):
        raise NotImplementedError

    def recover_prejump(self, transaction=None):
        raise NotImplementedError


class LocalStageCBackend(TransitionBackend):
    def __init__(self, system, tools_stage_c_dir=None, module_path=None,
                 control_page_path=None, base_payload_path=None,
                 tools_kgsl_dir=None, dtb_path=None, initrd_path=None,
                 wall_fn=time.time, mono_fn=time.monotonic,
                 sleep_fn=None, python_executable=None,
                 ctl_path=CTL_PATH, dev_node=DEV_NODE,
                 post_jump_wait=3.5, observe_timeout=150.0,
                 manifest_path=None, release_dir=None, manifest=None):
        self.system = system
        here = Path(__file__).resolve().parent
        self.tools_stage_c_dir = Path(
            tools_stage_c_dir or (here / "tools" / "stage_c"))
        self.module_path = module_path
        self.control_page_path = control_page_path
        self.base_payload_path = base_payload_path
        self.dtb_path = dtb_path
        self.initrd_path = initrd_path
        self.wall_fn = wall_fn
        self.mono_fn = mono_fn
        self.sleep_fn = sleep_fn or system.sleep
        self.python = python_executable or sys.executable
        self.ctl_path = ctl_path
        self.dev_node = dev_node
        self.post_jump_wait = post_jump_wait
        self.observe_timeout = observe_timeout
        self.manifest_path = manifest_path
        self.release_dir = release_dir
        self._manifest = manifest
        self.loaded = False
        self.parked = False
        self._quiesce_proof = None
        self.calls = []

    # ---- direct local helpers ----
    def _read(self, path):
        try:
            return self.system.read_text(path).strip()
        except OSError:
            return ""

    def _write(self, path, value):
        raw = value if isinstance(value, bytes) else str(value).encode("utf-8")
        return self.system.write_file(path, raw)

    def _run_py_tool(self, script_path, args, cwd, timeout=600):
        cmd = [str(self.python), "-B", str(script_path)] + [str(x) for x in args]
        try:
            proc = subprocess.run(
                cmd, cwd=str(cwd), stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                timeout=timeout)
        except subprocess.TimeoutExpired:
            raise BackendError("stagec_tool_timeout:" + Path(script_path).name)
        except OSError as exc:
            raise BackendError("stagec_tool_exec_failed:" + type(exc).__name__)
        out = (proc.stdout or b"").decode("utf-8", "replace")
        err = (proc.stderr or b"").decode("utf-8", "replace")
        return proc.returncode, out, err

    def _status(self):
        return parse_status(self._read(self.ctl_path))

    def _facts(self):
        def run_text(argv, timeout=30):
            rc, out, _err = self.system.run(argv, timeout=timeout)
            return (out or "").strip() if rc == 0 else ""

        boot_sha = preflight.current_boot_sha16(self.system) or ""
        id_out = run_text(["id"])
        cpu = self._read(CPU_ONLINE)
        tainted = self._read("/proc/sys/kernel/tainted")
        panic = self._read("/proc/sys/kernel/panic_on_oops")
        selinux = run_text(["getenforce"])
        vb = run_text(["getprop", "ro.boot.verifiedbootstate"])
        locked = run_text(["getprop", "ro.boot.flash.locked"])
        modules_text = self._read("/proc/modules")
        module_hits = 0
        for line in modules_text.splitlines():
            name = line.split(None, 1)[0] if line.strip() else ""
            if name in ("stageb", "stagec"):
                module_hits += 1
        return {
            "id": id_out,
            "boot_sha16": boot_sha,
            "cpu_online": cpu,
            "tainted": tainted,
            "panic_on_oops": panic,
            "selinux": selinux,
            "verifiedboot": vb,
            "flash_locked": locked,
            "module_hits": module_hits,
        }

    def _verify_facts(self, expected_boot_sha16):
        facts = self._facts()
        _require("uid=0(root)" in facts["id"], "facts_uid_not_root")
        _require("u:r:ksu:s0" in facts["id"]
                 or facts.get("selinux") == "Enforcing", "facts_context")
        _require(facts["boot_sha16"] == expected_boot_sha16,
                 "facts_boot_changed")
        _require(facts["cpu_online"] == "0-7", "facts_cpu_online")
        _require(facts["tainted"] == "4608", "facts_tainted")
        _require(facts["panic_on_oops"] == "1", "facts_panic_on_oops")
        _require(facts["selinux"] == "Enforcing", "facts_selinux")
        _require(facts["verifiedboot"] == "green", "facts_verifiedboot")
        _require(facts["flash_locked"] == "1", "facts_flash_locked")
        _require(facts["module_hits"] == 0, "facts_module_present")
        return facts

    def _copy_stage_tools(self, tools_work):
        tools_work = Path(tools_work)
        tools_work.mkdir(parents=True, exist_ok=True)
        for name in STAGE_C_HELPER_FILES:
            source = self.tools_stage_c_dir / name
            _require(source.is_file(), "stagec_tool_missing:" + name)
            (tools_work / name).write_bytes(source.read_bytes())
        return tools_work

    def _select_manifest(self, inputs):
        inputs = inputs or {}
        if isinstance(inputs.get("release_manifest"), dict):
            return validate_release_manifest(inputs["release_manifest"]), None
        manifest_path = inputs.get("manifest_path")
        if manifest_path:
            p = Path(manifest_path)
            return load_release_manifest(p), p
        if self._manifest is not None:
            return validate_release_manifest(self._manifest), None
        if self.manifest_path is not None:
            p = Path(self.manifest_path)
            return load_release_manifest(p), p
        if self.release_dir is not None:
            for candidate in (
                    Path(self.release_dir) / MANIFEST_FILENAME,
                    Path(self.release_dir) / "assets" / MANIFEST_FILENAME):
                if candidate.is_file():
                    return load_release_manifest(candidate), candidate
        return None, None

    def _resolve_asset_hashes(self, inputs, module_path, payload_path,
                              control_path):
        """Return expected asset SHA-256 values from manifest or legacy pins."""
        inputs = inputs or {}
        current_inputs = (inputs.get("current_inputs")
                          if isinstance(inputs.get("current_inputs"), dict)
                          else {})
        approved_manifest_sha = (
            inputs.get("release_manifest_sha256")
            or current_inputs.get("release_manifest_sha256")
        )
        approved_module_sha = inputs.get("module_sha256")
        approved_payload_sha = (
            inputs.get("payload_sha256")
            or inputs.get("base_payload_sha256")
        )
        approved_control_sha = (
            inputs.get("control_sha256")
            or inputs.get("control_page_sha256")
        )
        try:
            manifest, manifest_file = self._select_manifest(inputs)
            if manifest is None:
                for asset_path in (module_path, payload_path, control_path):
                    parent = Path(str(asset_path or "")).parent
                    for candidate in (
                            parent / MANIFEST_FILENAME,
                            parent.parent / MANIFEST_FILENAME):
                        if candidate.is_file():
                            manifest = load_release_manifest(candidate)
                            manifest_file = candidate
                            break
                    if manifest is not None:
                        break
            if approved_manifest_sha is not None and manifest_file is not None:
                _require(_sha256_file(manifest_file) == approved_manifest_sha,
                         "approved_manifest_sha256_mismatch")
            if manifest is not None:
                module_sha = manifest_asset_sha256(
                    manifest, [Path(str(module_path)).name, "stagec_joint.ko"])
                payload_sha = manifest_asset_sha256(
                    manifest, [Path(str(payload_path)).name, "payload.bin"])
                control_sha = manifest_asset_sha256(
                    manifest, [Path(str(control_path)).name,
                               "control-progress-linked-page.bin"])
                if approved_module_sha is not None:
                    _require(module_sha == approved_module_sha,
                             "approved_module_sha256_mismatch")
                if approved_payload_sha is not None:
                    _require(payload_sha == approved_payload_sha,
                             "approved_payload_sha256_mismatch")
                if approved_control_sha is not None:
                    _require(control_sha == approved_control_sha,
                             "approved_control_sha256_mismatch")
                return {
                    "module_sha256": module_sha,
                    "payload_sha256": payload_sha,
                    "control_sha256": control_sha,
                    "source": "release-manifest",
                    "manifest": manifest,
                    "manifest_sha256": (_sha256_file(manifest_file)
                                        if manifest_file is not None else None),
                }
        except ManifestError as exc:
            raise BackendError(str(exc))
        if approved_module_sha is not None:
            _require(STAGEC_MODULE_SHA256 == approved_module_sha,
                     "approved_module_sha256_mismatch")
        if approved_payload_sha is not None:
            _require(STAGEC_BASE_SHA256 == approved_payload_sha,
                     "approved_payload_sha256_mismatch")
        if approved_control_sha is not None:
            _require(CONTROL_DIAG_LEGACY_SHA256 == approved_control_sha,
                     "approved_control_sha256_mismatch")
        return {
            "module_sha256": STAGEC_MODULE_SHA256,
            "payload_sha256": STAGEC_BASE_SHA256,
            "control_sha256": CONTROL_DIAG_LEGACY_SHA256,
            "source": "legacy-pinned",
            "manifest": None,
            "manifest_sha256": None,
        }

    def _new_report(self, inputs, expected_boot):
        return {
            "scope": "local Stage C preparation (one-way transition backend)",
            "route": "android-local",
            "run_id": inputs.get("run_id"),
            "module_build": "local-pinned",
            "module_sha256": ((inputs or {}).get("module_sha256")
                              or STAGEC_MODULE_SHA256),
            "control_sha256": ((inputs or {}).get("control_page_sha256")
                               or CONTROL_DIAG_LEGACY_SHA256),
            "control_role": "diagnostic",
            "control_variant": "diagnostic-legacy-linked",
            "native_transition": False,
            "native_jump_attempted": False,
            "entry_checks_pass": False,
            "entry_checks_rc": None,
            "result": "started",
            "steps": [],
            "boot_expected_sha16": expected_boot,
            "boot_sha16": expected_boot,
            "post_boot_sha16": None,
            "module_present_after": None,
        }

    def _step(self, report, label, fn):
        value = fn()
        report["steps"].append({
            "label": label, "ok": True,
            "epoch_utc": _epoch(), "utc": _utc_text(),
        })
        return value

    def _dmesg_hits(self, text):
        return [line for line in (text or "").splitlines() if DIAG_RE.search(line)]

    def _clean_recovery(self, report):
        if self.parked:
            try:
                for cpu in range(1, 8):
                    try:
                        self._write(CPU_ONLINE_TMPL % cpu, b"1")
                    except Exception as exc:
                        _record_diag(report, 'backend', 'cleanup_unpark_cpu', exc)
            except Exception as exc:
                report["cleanup_unpark_error"] = type(exc).__name__
                _record_diag(report, 'backend', 'cleanup_unpark', exc)
            self.parked = False
        try:
            st = self._status()
            report["cleanup_state_before"] = st.get("state")
            if str(st.get("state", "")).startswith("HELD"):
                self._write(self.ctl_path, b"2")
                st = self._status()
            if not str(st.get("state", "")).startswith(("RELEASED", "IDLE")):
                self._write(self.ctl_path, b"6")
            report["cleanup_state_after"] = self._status().get("state")
        except Exception as exc:
            report["cleanup_error"] = type(exc).__name__
            _record_diag(report, 'backend', 'cleanup_state', exc)
        try:
            if self.system.exists(MODULE_DIR):
                rc, _out, _err = self.system.run(
                    ["rmmod", STAGEC_NAME], timeout=60)
                if rc != 0:
                    report["cleanup_rmmod_error"] = "rc_" + str(rc)
                else:
                    self.loaded = False
            else:
                self.loaded = False
        except Exception as exc:
            report["cleanup_rmmod_error"] = type(exc).__name__
            _record_diag(report, 'backend', 'cleanup_rmmod', exc)
        try:
            report["module_present_after"] = (
                "PRESENT" if self.system.exists(MODULE_DIR) else "ABSENT")
        except Exception as exc:
            report["module_present_error"] = type(exc).__name__
            report["module_present_after"] = "UNKNOWN"
            _record_diag(report, 'backend', 'cleanup_module_present', exc)
        try:
            report["post_boot_sha16"] = preflight.current_boot_sha16(self.system)
        except Exception as exc:
            _record_diag(report, 'backend', 'cleanup_post_boot', exc)
        return report

    def _prepare_paths_and_pins(self, inputs, report):
        stagec_dir = Path(inputs.get("stagec_dir") or
                          (Path(inputs.get("run_dir")) / "stagec-work"))
        stagec_dir.mkdir(parents=True, exist_ok=True)
        tools_work = self._copy_stage_tools(stagec_dir / "tools")
        module_path = Path(inputs.get("module_path") or self.module_path)
        payload_path = Path(
            inputs.get("base_payload_path") or self.base_payload_path)
        control_path = Path(
            inputs.get("control_page_path") or self.control_page_path)
        dtb_path = Path(inputs.get("dtb_path") or self.dtb_path)
        initrd_path = Path(inputs.get("initrd_path") or self.initrd_path)
        pins = self._resolve_asset_hashes(
            inputs, module_path, payload_path, control_path)
        report["module_sha256"] = pins["module_sha256"]
        report["control_sha256"] = pins["control_sha256"]
        report["asset_pin_source"] = pins["source"]
        report["module_build"] = (
            "local-manifest" if pins["manifest"] is not None
            else "local-pinned")
        _require(module_path.is_file(), "stagec_module_missing")
        _require(_sha256_file(module_path) == pins["module_sha256"],
                 "stagec_module_sha256_mismatch")
        _require(payload_path.is_file(), "stagec_base_payload_missing")
        _require(_sha256_file(payload_path) == pins["payload_sha256"],
                 "stagec_base_payload_sha256_mismatch")
        _require(control_path.is_file(), "stagec_control_page_missing")
        _require(_sha256_file(control_path) == pins["control_sha256"],
                 "stagec_control_page_sha256_mismatch")
        _require(dtb_path.is_file() and 0 < dtb_path.stat().st_size <= 929792,
                 "stagec_dtb_invalid")
        _require(dtb_path.read_bytes()[:4] == b"\xd0\x0d\xfe\xed",
                 "stagec_dtb_magic")
        _require(initrd_path.is_file(), "stagec_initrd_missing")
        expected_boot = inputs.get("stock_boot_sha16")
        _require(isinstance(expected_boot, str) and len(expected_boot) == 16,
                 "stagec_expected_boot")
        return {
            "stagec_dir": stagec_dir, "tools_work": tools_work,
            "module_path": module_path, "payload_path": payload_path,
            "control_path": control_path, "dtb_path": dtb_path,
            "initrd_path": initrd_path, "pins": pins,
            "expected_boot": expected_boot,
        }

    def _prepare_before_probe(self, report, expected_boot):
        before_facts = self._step(
            report, "before", lambda: self._verify_facts(expected_boot))
        report["boot_sha16"] = before_facts["boot_sha16"]
        report["boot_expected_sha16"] = expected_boot
        dmesg_rc, dmesg_out, _ = self.system.run(["dmesg"], timeout=120)
        pre_hits = self._dmesg_hits(dmesg_out if dmesg_rc == 0 else "")
        report["dmesg_preexisting_hit_count"] = len(pre_hits)
        self._step(report, "dmesg-before", lambda: len(pre_hits))

    def _prepare_load_and_scan(self, report, module_path):
        def load_module():
            rc, out, err = self.system.run(
                ["insmod", str(module_path)], timeout=30)
            _require(rc == 0, "stagec_insmod_failed")
            return rc
        self._step(report, "load", load_module)
        self.loaded = True
        self._step(report, "acquire", lambda: self._write(self.ctl_path, b"1"))
        st = self._step(report, "held", self._status)
        _require(str(st.get("state", "")).startswith("HELD"),
                 "stagec_acquire_failed")
        self._step(report, "scan", lambda: self._write(self.ctl_path, b"2"))
        st = self._step(report, "scanned", self._status)
        _require(st.get("scan_rc") == "0" and st.get("once") == "13226",
                 "stagec_scan_failed")
        return st

    def _prepare_spans_and_registers(self, report, st):
        spans = {key: st.get("span%d" % index)
                 for index, key in enumerate(("kernel", "initrd", "dtb", "aux"))}
        _require(all(isinstance(v, str)
                     and re.fullmatch(r"0x[0-9a-fA-F]+", v)
                     for v in spans.values()), "stagec_spans_missing")
        report["spans"] = spans
        try:
            regs = {
                "mair": int(st["mair"], 16),
                "tcr": int(st["tcr"], 16),
                "sctlr": int(st["sctlr"], 16),
                "ctr": int(st["ctr"], 16),
                "spsel": int(st["spsel"], 16),
                "cpu": int(st["cpu"]),
            }
        except (KeyError, ValueError):
            raise BackendError("stagec_registers_missing")
        report["sampled_registers"] = {
            key: ("%d" % value if key in ("cpu", "spsel") else "0x%x" % value)
            for key, value in regs.items()
        }
        _require(regs["spsel"] == 1, "stagec_spsel")
        _require((regs["mair"] & 0xFF) == 0xFF, "stagec_mair")
        _require((regs["tcr"] & 0xFFFF) == 0x3519, "stagec_tcr")
        _require(((regs["tcr"] >> 32) & 7) == 4, "stagec_tcr_ips")
        _require(not (regs["tcr"] & ((1 << 7) | (1 << 23))),
                 "stagec_tcr_epd")
        _require(not (regs["tcr"] & (1 << 59)), "stagec_tcr_ds")
        _require((regs["sctlr"] & 0x1005) == 0x1005, "stagec_sctlr")
        root_expected = int(spans["aux"], 16) + ROOT_OFFSET
        report["root_expected"] = "0x%x" % root_expected
        return spans, regs, root_expected

    def _prepare_generate_content(self, report, tools_work, spans, regs,
                                  root_expected):
        def generate_content():
            rc, out, err = self._run_py_tool(
                tools_work / "build_aux_content.py",
                ["--kernel", spans["kernel"], "--initrd", spans["initrd"],
                 "--dtb", spans["dtb"], "--aux", spans["aux"],
                 "--root", hex(root_expected),
                 "--mair", hex(regs["mair"]), "--tcr", hex(regs["tcr"]),
                 "--sctlr-runtime", hex(regs["sctlr"])],
                tools_work, timeout=600)
            _require(rc == 0, "stagec_generate_content_failed")
            content_report = json.loads(
                (tools_work / "content" / "aux-content.json").read_text(
                    encoding="utf-8"))
            _require(content_report.get("all_pass") is True,
                     "stagec_content_checks_failed")
            _require(content_report.get("root_pa") == hex(root_expected),
                     "stagec_content_root_mismatch")
            report["content_sha256"] = content_report["aux_content_sha256"]
            return content_report
        self._step(report, "generate-content", generate_content)

    def _prepare_splice(self, report, paths, spans, pins):
        tools_work = paths["tools_work"]
        stagec_dir = paths["stagec_dir"]
        report["control_used"] = str(paths["control_path"])
        report["control_sha256"] = pins["control_sha256"]
        image_path = stagec_dir / "payload.bin"

        def splice():
            rc, out, err = self._run_py_tool(
                tools_work / "make_payload_with_content.py",
                ["--payload", str(paths["payload_path"]),
                 "--content", str(tools_work / "content" / "aux-content.bin"),
                 "--aux", spans["aux"],
                 "--control", str(paths["control_path"]),
                 "--dtb", str(paths["dtb_path"]),
                 "--initrd", str(paths["initrd_path"]),
                 "--out", str(image_path)],
                tools_work, timeout=600)
            _require(rc == 0, "stagec_splice_failed")
            srep = json.loads(
                (Path(str(image_path) + ".json")).read_text(
                    encoding="utf-8"))
            _require(srep.get("all_pass") is True,
                     "stagec_splice_checks_failed")
            for key in ("entry_page_patched", "control_page_patched",
                        "dtb_patched", "initrd_patched"):
                _require(srep.get(key) is True,
                         "stagec_splice_missing:" + key)
            report["image_sha256"] = srep["payload_out_sha256"]
            report["entry_page_patched"] = srep["entry_page_patched"]
            report["control_page_patched"] = srep["control_page_patched"]
            report["dtb_patched"] = srep["dtb_patched"]
            report["dtb_sha256"] = srep.get("dtb_sha256")
            report["initrd_patched"] = srep["initrd_patched"]
            report["initrd_sha256"] = srep.get("initrd_sha256")
            report["control_page_sha256"] = srep.get("control_page_sha256")
            return srep
        self._step(report, "splice", splice)
        return image_path

    def _prepare_host_emulations(self, report, tools_work, image_path, spans,
                                 regs, pins):
        def host_entry_emulation():
            out_path = Path(str(image_path)).parent / "entry-emulation-host.json"
            rc, out, err = self._run_py_tool(
                tools_work / "emulate_entry_validation.py",
                ["--payload", str(image_path), "--aux", spans["aux"],
                 "--mair", hex(regs["mair"]), "--tcr", hex(regs["tcr"]),
                 "--sctlr", hex(regs["sctlr"]),
                 "--control-sha", pins["control_sha256"],
                 "--out", str(out_path)],
                tools_work, timeout=300)
            _require(rc == 0, "stagec_host_entry_emulation_failed")
            doc = json.loads(out_path.read_text(encoding="utf-8"))
            _require(doc.get("verdict") == "PASS",
                     "stagec_host_entry_verdict")
            report["host_entry_emulation"] = {
                "verdict": "PASS", "passed": doc.get("passed"),
                "total": doc.get("total"),
            }
            return doc
        self._step(report, "host-entry-emulation", host_entry_emulation)

        def host_control_emulation():
            rc, out, err = self._run_py_tool(
                tools_work / "emulate_control_validation.py", [],
                tools_work, timeout=300)
            _require(rc == 0, "stagec_host_control_emulation_failed")
            doc = json.loads(
                (tools_work / "content"
                 / "aux-content-emulation.json").read_text(encoding="utf-8"))
            _require(doc.get("all_pass") is True,
                     "stagec_host_control_verdict")
            report["host_control_emulation"] = {
                "all_pass": True, "passed": doc.get("passed"),
                "checked": doc.get("checked"),
            }
            return doc
        self._step(report, "host-control-emulation", host_control_emulation)

    def _prepare_write_and_tables(self, report, image_path):
        def write_image():
            written = self.system.write_device_from_file(
                self.dev_node, str(image_path))
            report["device_written_bytes"] = written
            _require(written == PAYLOAD_BYTES, "stagec_device_write_short")
            st_w = self._status()
            _require(st_w.get("written") == str(PAYLOAD_BYTES),
                     "stagec_device_written_status_mismatch")
            digest, total, _slice = self.system.read_device_stream(
                self.dev_node, max_bytes=PAYLOAD_BYTES + PAGE)
            _require(total == PAYLOAD_BYTES, "stagec_device_readback_size")
            _require(digest == report["image_sha256"],
                     "stagec_device_readback_sha_mismatch")
            return written
        self._step(report, "write", write_image)
        self._step(report, "set-diag-extra", lambda: self._write(
            DIAG_EXTRA_PATH, str(DIAG_EXTRA_PA)))
        self._step(report, "build-tables", lambda: self._write(
            self.ctl_path, b"3"))
        st = self._step(report, "tables", self._status)
        _require(st.get("tables_rc") == "0", "stagec_tables_rc")
        _require(st.get("root") == report["root_expected"],
                 "stagec_root_mismatch")
        report["tables"] = {key: st.get(key)
                            for key in ("used", "blocks", "leaves", "root")}
        self._step(report, "verify-tables", lambda: self._write(
            self.ctl_path, b"4"))
        st = self._step(report, "verified", self._status)
        _require(st.get("tables_rc") == "0" and st.get("verified") == "1",
                 "stagec_verify_tables_failed")
        self._step(report, "publish", lambda: self._write(
            self.ctl_path, b"8"))
        st = self._step(report, "published", self._status)
        _require(int(st.get("published", "0") or 0) > 0,
                 "stagec_publish_failed")
        report["published"] = st.get("published")

    def _prepare_read_aux84(self, report, stagec_dir):
        aux84_path = stagec_dir / "aux84-device.bin"
        aux82_path = stagec_dir / "aux82-device.bin"

        def read_aux84():
            digest, total, sliced = self.system.read_device_stream(
                self.dev_node, slice_offset=AUX_OFFSET_PAGE * PAGE,
                slice_length=AUX84_PAGES * PAGE,
                max_bytes=PAYLOAD_BYTES + PAGE)
            _require(total == PAYLOAD_BYTES, "stagec_device_stream_size")
            report["post_publish_stream_sha256"] = digest
            _require(len(sliced) == AUX84_PAGES * PAGE,
                     "stagec_aux84_short")
            aux84_path.write_bytes(sliced)
            aux82_path.write_bytes(sliced[2 * PAGE:])
            aux_sha = hashlib.sha256(sliced).hexdigest()
            report["aux84_sha256"] = aux_sha
            return aux_sha
        self._step(report, "read-aux84", read_aux84)
        return aux84_path, aux82_path

    def _prepare_device_emulations(self, report, tools_work, aux84_path,
                                   aux82_path, spans, regs, pins):
        def device_entry_emulation():
            out_path = Path(str(tools_work)).parent / "entry-emulation-device.json"
            rc, out, err = self._run_py_tool(
                tools_work / "emulate_entry_validation.py",
                ["--rawwith-base", str(aux84_path), "--aux", spans["aux"],
                 "--mair", hex(regs["mair"]), "--tcr", hex(regs["tcr"]),
                 "--sctlr", hex(regs["sctlr"]),
                 "--control-sha", pins["control_sha256"],
                 "--out", str(out_path)],
                tools_work, timeout=300)
            _require(rc == 0, "stagec_device_entry_emulation_failed")
            doc = json.loads(out_path.read_text(encoding="utf-8"))
            _require(doc.get("verdict") == "PASS",
                     "stagec_device_entry_verdict")
            return doc
        self._step(report, "device-entry-emulation", device_entry_emulation)

        def device_control_emulation():
            rc, out, err = self._run_py_tool(
                tools_work / "emulate_control_validation.py",
                ["--blob", str(aux82_path), "--aux", spans["aux"],
                 "--mair", hex(regs["mair"]), "--tcr", hex(regs["tcr"]),
                 "--sctlr", hex(regs["sctlr"])],
                tools_work, timeout=300)
            _require(rc == 0, "stagec_device_control_emulation_failed")
            doc = json.loads(
                (tools_work / "content"
                 / "aux-content-emulation-device.json").read_text(
                     encoding="utf-8"))
            _require(doc.get("all_pass") is True,
                     "stagec_device_control_verdict")
            return doc
        self._step(report, "device-control-emulation",
                   device_control_emulation)

    def _prepare_ufs_drain(self, report, allow_jump):
        if not allow_jump:
            return
        def post_splice_ufs_drain():
            self.system.sync()
            self.sleep_fn(1.0)
            self.system.sync()
            final_val = ""
            polls = 0
            zero = False
            for _ in range(30):
                polls += 1
                final_val = self._read("/sys/block/sda/inflight").strip()
                if final_val.split() == ["0", "0"]:
                    zero = True
                    break
                self.sleep_fn(0.1)
            self.system.sync()
            return {
                "inflight_final": final_val,
                "inflight_polls": polls,
                "inflight_zero": zero,
            }
        report["post_splice_ufs_drain"] = self._step(
            report, "post-splice-ufs-drain", post_splice_ufs_drain)

    def _prepare_park_and_checks(self, report, stagec_dir, image_path):
        try:
            os.sched_setaffinity(0, {0})
        except (AttributeError, OSError):
            pass
        self.parked = True
        for cpu in range(7, 0, -1):
            cpu_online = "/sys/devices/system/cpu/cpu%d/online" % cpu
            self._step(report, "park-%d" % cpu,
                       lambda p=cpu_online: self._write(p, b"0\n"))
            st = self._status()
            _require(int(st.get("online", "0") or 0) == cpu,
                     "stagec_park_cpu_%d_failed" % cpu)
        st = self._step(report, "parked", self._status)
        _require(str(st.get("online")) == "1", "stagec_parked_not_1")
        report["parked_mono"] = float(self.mono_fn())
        self._step(report, "install-checks", lambda: self._write(
            self.ctl_path, b"10"))
        st = self._step(report, "checks-status", self._status)
        try:
            rc10 = int(st.get("install_rc", "-1"))
        except ValueError:
            rc10 = -1
        report["install_rc"] = str(rc10)
        report["entry_checks_pass"] = (rc10 == ENTRY_CHECKS_OK_RC)
        report["entry_checks_rc"] = rc10
        _require(rc10 == ENTRY_CHECKS_OK_RC, "stagec_entry_checks_failed")
        report["_stagec_dir"] = str(stagec_dir)
        report["_image_path"] = str(image_path)

    def _prepare_cycle(self, inputs, report, allow_jump=False):
        paths = self._prepare_paths_and_pins(inputs, report)
        pins = paths["pins"]
        self._prepare_before_probe(report, paths["expected_boot"])
        st = self._prepare_load_and_scan(report, paths["module_path"])
        spans, regs, root_expected = self._prepare_spans_and_registers(
            report, st)
        self._prepare_generate_content(
            report, paths["tools_work"], spans, regs, root_expected)
        image_path = self._prepare_splice(report, paths, spans, pins)
        self._prepare_host_emulations(
            report, paths["tools_work"], image_path, spans, regs, pins)
        self._prepare_write_and_tables(report, image_path)
        aux84_path, aux82_path = self._prepare_read_aux84(
            report, paths["stagec_dir"])
        self._prepare_device_emulations(
            report, paths["tools_work"], aux84_path, aux82_path,
            spans, regs, pins)
        self._prepare_ufs_drain(report, allow_jump)
        self._prepare_park_and_checks(
            report, paths["stagec_dir"], image_path)
        return report

    # ---- public backend interface ----
    def prepare(self, approved_inputs):
        self.calls.append("prepare")
        expected_boot = approved_inputs.get("stock_boot_sha16")
        report = self._new_report(approved_inputs, expected_boot)
        success = False
        try:
            self._prepare_cycle(approved_inputs, report, allow_jump=False)
            success = True
        except Exception as exc:
            report["result"] = "stopped"
            report["error"] = str(exc) or type(exc).__name__
            _record_diag(report, 'backend', 'prepare', exc)
        finally:
            if self.loaded or self.system.exists(MODULE_DIR):
                self._clean_recovery(report)
            else:
                try:
                    report["module_present_after"] = (
                        "PRESENT" if self.system.exists(MODULE_DIR) else "ABSENT")
                    report["post_boot_sha16"] = (
                        preflight.current_boot_sha16(self.system))
                except Exception as exc:
                    report["module_present_after"] = "UNKNOWN"
                    _record_diag(report, 'backend', 'prepare_module_present', exc)
            report["native_transition"] = False
            report["native_jump_attempted"] = False
            if success and report.get("entry_checks_pass") is True \
                    and report.get("module_present_after") == "ABSENT":
                report["result"] = "prep-checks-ok"
            elif success:
                report["result"] = "stopped"
                report.setdefault("error", "cleanup_not_clean")
            try:
                report["post_boot_sha16"] = preflight.current_boot_sha16(
                    self.system)
            except Exception as exc:
                _record_diag(report, 'backend', 'prepare_post_boot', exc)
            report.pop("_stagec_dir", None)
            report.pop("_image_path", None)
        return report

    def _read_wakefulness(self):
        rc, out, _err = self.system.run(["dumpsys", "power"], timeout=15)
        if rc != 0:
            return ""
        match = re.search(r"mWakefulness=([^\s]+)", out or "")
        return match.group(1) if match else ""

    def _read_adsp(self):
        try:
            names = self.system.list_dir(REMOTEPROC_DIR)
        except OSError:
            names = []
        for name in names:
            base = REMOTEPROC_DIR + "/" + name
            if "remoteproc-adsp" in self._read(base + "/name"):
                return {
                    "path": base,
                    "name": self._read(base + "/name"),
                    "state": self._read(base + "/state"),
                    "recovery": self._read(base + "/recovery"),
                }
        return None

    def read_prejump_state(self):
        rc, wifi_out, _err = self.system.run(
            ["settings", "get", "global", "wifi_on"], timeout=15)
        wifi = (wifi_out or "").strip() if rc == 0 else ""
        adsp = self._read_adsp()
        return {
            "wdt_disable": self._read(WDT_DISABLE),
            "ufshc_runtime": self._read(UFSHC_RUNTIME),
            "ufshc_control": self._read(UFSHC_CONTROL),
            "ufshc_clk_status": self._read(UFSHC_CLK_STATUS),
            "ufshc_auto_hibern8": self._read(UFSHC_AUTO_HIBERN8),
            "ufsphy_runtime": self._read(UFSPHY_RUNTIME),
            "ufsphy_control": self._read(UFSPHY_CONTROL),
            "mdss_mdp_runtime": self._read(MDSS_RUNTIME),
            "kgsl_runtime": self._read(KGSL_RUNTIME),
            "pcie_runtime": self._read(PCIE_RUNTIME),
            "wifi_on": wifi,
            "tainted": self._read("/proc/sys/kernel/tainted"),
            "cpu_online": self._read(CPU_ONLINE),
            "adsp_state": adsp.get("state") if adsp else "",
            "adsp_recovery": adsp.get("recovery") if adsp else "",
            "boot_sha16": preflight.current_boot_sha16(self.system) or "",
        }

    def ensure_prejump_sysfs(self):
        self.system.run(["svc", "wifi", "disable"], timeout=15)
        self._write(WDT_DISABLE, b"1")
        self._write(UFSHC_CONTROL, b"on")
        self._write(UFSHC_AUTO_HIBERN8, b"0")
        self._write(UFSPHY_CONTROL, b"on")
        self.sleep_fn(0.5)

    def _wait_until(self, predicate, timeout_s, interval=0.5):
        deadline = self.mono_fn() + timeout_s
        max_iter = int(timeout_s / interval) + 2
        for _ in range(max_iter):
            value = predicate()
            if value:
                return value
            if self.mono_fn() > deadline:
                break
            self.sleep_fn(interval)
        return None

    def _adsp_stop(self):
        adsp = self._read_adsp()
        _require(adsp is not None, "adsp_not_found")
        base = adsp["path"]
        before_state = adsp["state"]
        before_recovery = adsp["recovery"]
        self._write(base + "/recovery", b"disabled")
        self._write(base + "/state", b"stop")
        self.sleep_fn(1.0)
        state = self._read(base + "/state")
        recovery = self._read(base + "/recovery")
        if state != "offline" or recovery != "disabled":
            try:
                self._write(base + "/state", b"start")
                self._write(base + "/recovery", b"enabled")
            except Exception as exc:
                _record_diag(None, 'backend', 'adsp_stop_restore', exc)
            raise BackendError("adsp_offline_required")
        return {
            "ok": True, "path": base, "name": adsp["name"],
            "before_state": before_state, "before_recovery": before_recovery,
            "state": state, "recovery": recovery,
        }

    def assert_prejump_invariants(self, state):
        for key, expected in PREJUMP_INVARIANTS.items():
            _require(str(state.get(key)) == expected,
                     "prejump_invariant:" + key)
        _require(state.get("mdss_mdp_runtime") == "suspended",
                 "prejump_mdss_not_suspended")
        _require(state.get("adsp_state") == "offline"
                 and state.get("adsp_recovery") == "disabled",
                 "prejump_adsp_not_offline")
        return True

    def quiesce_hardware(self, transaction=None):
        self.calls.append("quiesce_hardware")
        transaction = transaction or {}
        expected_boot = transaction.get("stock_boot_sha16")
        boot_before = preflight.current_boot_sha16(self.system) or ""
        if expected_boot is not None:
            _require(boot_before == expected_boot, "quiesce_boot_changed")
        # bounded inflight drain + sync
        self.system.sync()
        self.sleep_fn(1.0)
        self.system.sync()
        self.ensure_prejump_sysfs()
        wake = self._read_wakefulness()
        if wake not in ("Asleep", "Dozing"):
            self.system.run(["input", "keyevent", "223"], timeout=15)

        def display_sleeping():
            wake_now = self._read_wakefulness()
            mdp_now = self._read(MDSS_RUNTIME)
            return (wake_now, mdp_now) if (
                wake_now in ("Asleep", "Dozing")
                and mdp_now == "suspended") else None

        pair = self._wait_until(display_sleeping, 15.0, 0.5)
        _require(pair is not None, "display_suspend_timeout")
        self.sleep_fn(1.5)

        def gpu_pcie_settled():
            st_now = self.read_prejump_state()
            return st_now if (st_now.get("kgsl_runtime") == "suspended"
                              and st_now.get("pcie_runtime") == "suspended") else None

        self._wait_until(gpu_pcie_settled, 8.0, 0.5)
        post = self.read_prejump_state()
        if post.get("wdt_disable") != "1":
            self.ensure_prejump_sysfs()
            post = self.read_prejump_state()
        wake_final = self._read_wakefulness()
        if (wake_final not in ("Asleep", "Dozing")
                or post.get("mdss_mdp_runtime") != "suspended"):
            self.system.run(["input", "keyevent", "223"], timeout=15)

            def again_sleeping():
                w = self._read_wakefulness()
                m = self._read(MDSS_RUNTIME)
                return (w, m) if (w in ("Asleep", "Dozing")
                                  and m == "suspended") else None

            pair2 = self._wait_until(again_sleeping, 10.0, 0.5)
            _require(pair2 is not None, "display_not_stable_before_proof")
            wake_final = pair2[0]
            post = self.read_prejump_state()
        _require(post.get("boot_sha16") == boot_before, "boot_changed_during_sleep")
        _require(wake_final in ("Asleep", "Dozing"), "wakefulness_not_asleep")
        _require(post.get("mdss_mdp_runtime") == "suspended",
                 "mdss_not_suspended")
        _require(post.get("wifi_on") == "0", "wifi_on_before_jump")
        _require(post.get("wdt_disable") == "1", "wdt_disable_not_1")
        _require(post.get("ufshc_runtime") == "active"
                 and post.get("ufsphy_runtime") == "active"
                 and post.get("ufshc_clk_status") == "1"
                 and post.get("ufshc_auto_hibern8") == "0",
                 "ufs_prejump_invariant")
        _require(post.get("tainted") == "4608", "tainted_prejump_changed")
        _require(post.get("cpu_online") == "0-7", "cpu_online_prejump")
        adsp = self._adsp_stop()
        post_after_adsp = self.read_prejump_state()
        _require(post_after_adsp.get("adsp_state") == "offline"
                 and post_after_adsp.get("adsp_recovery") == "disabled",
                 "adsp_prejump_state")
        _require(post_after_adsp.get("boot_sha16") == boot_before,
                 "boot_changed_during_adsp_stop")
        proof = {
            "schema": 1,
            "run_id": transaction.get("run_id"),
            "utc_epoch": int(self.wall_fn()),
            "mono": float(self.mono_fn()),
            "pre_boot_sha16": boot_before,
            "post_boot_sha16": post_after_adsp.get("boot_sha16"),
            "screen_off_before_jump": {
                "requested": True,
                "wakefulness": wake_final,
                "mdss_mdp_runtime": post_after_adsp.get("mdss_mdp_runtime"),
                "kgsl_runtime": post_after_adsp.get("kgsl_runtime"),
                "pcie_runtime": post_after_adsp.get("pcie_runtime"),
            },
            "post_sleep_state": {
                key: post_after_adsp.get(key) for key in (
                    "wdt_disable", "ufshc_runtime", "ufshc_control",
                    "ufshc_clk_status", "ufshc_auto_hibern8",
                    "ufsphy_runtime", "ufsphy_control", "mdss_mdp_runtime",
                    "kgsl_runtime", "pcie_runtime", "wifi_on", "tainted",
                    "cpu_online",
                )
            },
            "prejump_adsp_stop": adsp,
            "adsp_offline": True,
            "adsp_recovery_disabled": True,
        }
        self._quiesce_proof = proof
        return proof

    def _verify_handoff_approval(self, transaction):
        approval = transaction.get("approval")
        inputs = transaction.get("current_inputs")
        current_boot = preflight.current_boot_sha16(self.system) or ""
        return receipts.verify_approval(
            approval, current_boot, inputs, self.wall_fn(), self.mono_fn())

    def handoff_once(self, approved_transaction):
        self.calls.append("handoff_once")
        transaction = approved_transaction or {}
        try:
            approval_check = self._verify_handoff_approval(transaction)
        except Exception as exc:
            _record_diag(transaction if isinstance(transaction, dict) else None,
                         'backend', 'handoff_approval', exc)
            raise BackendError("handoff_approval_rejected:" + str(exc))
        expected_boot = transaction.get("stock_boot_sha16")
        proof = transaction.get("quiesce_proof") or self._quiesce_proof
        _require(isinstance(proof, dict), "handoff_quiesce_proof_missing")
        _require(proof.get("pre_boot_sha16") == expected_boot,
                 "handoff_proof_boot_mismatch")
        age = self.mono_fn() - float(proof.get("mono", 0))
        _require(0 <= age <= 300.0, "handoff_proof_stale")
        report = self._new_report(transaction, expected_boot)
        inputs = dict(transaction)
        inputs.setdefault("stock_boot_sha16", expected_boot)
        pins = self._resolve_asset_hashes(
            inputs,
            Path(str(inputs.get("module_path") or self.module_path or "")),
            Path(str(inputs.get("base_payload_path")
                     or self.base_payload_path or "")),
            Path(str(inputs.get("control_page_path")
                     or self.control_page_path or "")))
        report["module_sha256"] = pins["module_sha256"]
        report["control_sha256"] = pins["control_sha256"]
        report["asset_pin_source"] = pins["source"]
        report["module_build"] = (
            "local-manifest" if pins["manifest"] is not None
            else "local-pinned")
        success = False
        returned_outcome = None
        try:
            state = self.read_prejump_state()
            self.assert_prejump_invariants(state)
            _require(state.get("boot_sha16") == expected_boot,
                     "handoff_boot_changed")
            # Golden PC handoff parity: bounded UFS inflight drain + sync
            # immediately before the actual allocation cycle.
            self.system.sync()
            self.sleep_fn(1.0)
            self.system.sync()
            inflight_final = None
            inflight_polls = 0
            inflight_zero = False
            for _poll in range(20):
                inflight_final = self._read("/sys/block/sda/inflight")
                inflight_polls += 1
                if inflight_final.split() == ["0", "0"]:
                    inflight_zero = True
                    break
                self.sleep_fn(0.1)
            report["inflight_final"] = inflight_final
            report["inflight_polls"] = inflight_polls
            report["inflight_zero"] = inflight_zero
            # Persist the pre-trigger evidence BEFORE _prepare_cycle parks
            # CPUs 7..1; no new /data write is added while they are parked.
            run_dir = inputs.get("run_dir") or getattr(self, "run_dir", None)
            if run_dir:
                precycle = {
                    "schema": 1,
                    "kind": "vivo-nopc-handoff-precycle",
                    "run_id": transaction.get("run_id"),
                    "stock_boot_sha16": expected_boot,
                    "phase": "after-ufs-drain-before-prepare-cycle",
                    "cpus_parked": False,
                    "written_epoch": int(self.wall_fn()),
                    "written_mono": float(self.mono_fn()),
                    "inflight_final": inflight_final,
                    "inflight_polls": inflight_polls,
                    "inflight_zero": inflight_zero,
                    "control_sha256": pins["control_sha256"],
                }
                receipt_path = Path(run_dir) / "handoff-precycle.json"
                receipts.atomic_write_json(receipt_path, precycle)
                report["handoff_precycle_receipt"] = str(receipt_path)
                report["handoff_precycle_sha256"] = _sha256_file(receipt_path)
            self.system.sync()
            self._prepare_cycle(inputs, report, allow_jump=True)
            # Equivalent four-gate enforcement for the actual handoff allocation.
            spans = report["spans"]
            _require(0 < int(spans["kernel"], 16) < int(spans["dtb"], 16),
                     "handoff_kernel_first")
            _require(0 < int(spans["initrd"], 16) < int(spans["dtb"], 16),
                     "handoff_initrd_layout")
            _require(str(report.get("tables", {}).get("used")) == "5",
                     "handoff_tables")
            _require(str(report.get("published")) == "448",
                     "handoff_published")
            _require(report.get("entry_checks_pass") is True
                     and report.get("entry_checks_rc") == ENTRY_CHECKS_OK_RC,
                     "handoff_entry_checks")
            _require(str(report.get("install_rc")) == "23130",
                     "handoff_install_rc")
            _require(report.get("native_jump_attempted") is False,
                     "handoff_prior_jump")
            # CPUs 7..1 are already parked by _prepare_cycle before op=10;
            # confirm online == 1 and state == TABLES before firing control=9.
            st_parked = self._status()
            _require(st_parked.get("online") == "1"
                     and str(st_parked.get("state", "")).startswith("TABLES"),
                     "handoff_parked_state")
            success = True
            report["native_transition"] = True
            report["native_jump_attempted"] = True
            report["jump_requested_epoch"] = int(self.wall_fn())
            report["jump_requested_utc"] = _utc_text()
            report["jump_trigger_mode"] = "async-setsid"
            report["step_install_jump"] = True
            cmd = build_jump_trigger_command(self.ctl_path)
            parked_mono = report.get("parked_mono")
            _require(isinstance(parked_mono, (int, float))
                     and not isinstance(parked_mono, bool),
                     "handoff_parked_time_missing")
            report["park_to_jump_seconds"] = round(
                max(0.0, float(self.mono_fn()) - float(parked_mono)), 6)
            report["jump_spawner_rc"] = self.system.trigger_async(
                ["/system/bin/sh", "-c", cmd], timeout=10)
            self.sleep_fn(self.post_jump_wait)
            outcome = "unknown"
            new_boot = None
            last_same_boot = False
            deadline = self.mono_fn() + self.observe_timeout
            max_iter = int(self.observe_timeout / 2.0) + 2
            for _ in range(max_iter):
                current = preflight.current_boot_sha16(self.system) or ""
                if current and current != expected_boot:
                    outcome, new_boot = "rebooted", current
                    break
                if current == expected_boot:
                    last_same_boot = True
                    try:
                        st_ret = self._status()
                    except Exception as exc:
                        _record_diag(report, 'backend', 'handoff_status', exc)
                        st_ret = {}
                    attempted = str(st_ret.get("install_attempted", "0"))
                    if attempted != "0":
                        outcome = "returned"
                        report["returned_install_attempted"] = attempted
                        break
                if self.mono_fn() > deadline:
                    break
                self.sleep_fn(2.0)
            if outcome == "unknown" and last_same_boot:
                outcome = "returned"
                report["return_timeout"] = True
            report["outcome"] = outcome
            report["new_boot_sha16"] = new_boot
            report["approval_digest"] = approval_check.get("digest")
            if outcome == "returned":
                st_ret = self._status()
                report["returned_status"] = st_ret
                rc = int(st_ret.get("install_rc", "0") or 0)
                report["install_rc"] = str(rc)
                dmesg_rc, dmesg_out, _ = self.system.run(["dmesg"], timeout=120)
                lines = [line for line in (dmesg_out if dmesg_rc == 0 else "").splitlines()
                         if ("INSTALL_RETURN" in line or "INSTALLJUMP" in line
                             or "INSTALL_REJECT" in line)]
                report["install_return_lines"] = lines
                if any("precommit_reject=1" in line for line in lines):
                    kind = "precommit-reject-rolled-back"
                elif any("INSTALLJUMP" in line for line in lines):
                    kind = "ambiguous"
                elif any("INSTALL_REJECT" in line for line in lines) and rc < 0:
                    kind = "precheck-refused"
                else:
                    kind = "ambiguous"
                report["return_kind"] = kind
                self._clean_recovery(report)
                report["result"] = "returned-" + kind
                returned_outcome = report["result"]
            elif outcome == "rebooted":
                report["result"] = "rebooted"
            else:
                report["result"] = "hung"
            report["handoff_completed"] = True
            return {
                "ok": outcome in ("rebooted", "returned"),
                "outcome": outcome,
                "result": report["result"],
                "report": report,
                "approval_digest": approval_check.get("digest"),
            }
        except Exception as exc:
            report["result"] = "stopped"
            report["error"] = str(exc) or type(exc).__name__
            _record_diag(report, 'backend', 'handoff', exc)
            if self.loaded and not report.get("native_jump_attempted"):
                self._clean_recovery(report)
            raise BackendError(report["error"])

    def recover_prejump(self, transaction=None):
        self.calls.append("recover_prejump")
        transaction = transaction or {}
        proof = (transaction.get("quiesce_proof")
                 if isinstance(transaction, dict) else None) or self._quiesce_proof
        result = {"ok": True}
        current_boot = preflight.current_boot_sha16(self.system) or ""
        proof_boot = (proof or {}).get("pre_boot_sha16") if isinstance(proof, dict) else None
        same_boot = bool(proof_boot and current_boot == proof_boot)
        result["same_boot"] = same_boot
        if same_boot and isinstance(proof, dict):
            adsp_info = proof.get("prejump_adsp_stop") or {}
            base = adsp_info.get("path")
            if base:
                before_state = adsp_info.get("before_state")
                before_recovery = adsp_info.get("before_recovery")
                try:
                    if before_recovery in ("enabled", "disabled"):
                        self._write(base + "/recovery",
                                    before_recovery.encode("ascii"))
                    if before_state == "running":
                        self._write(base + "/state", b"start")
                    elif before_state == "offline":
                        self._write(base + "/state", b"stop")
                    self.sleep_fn(1.0)
                    result["adsp_restore"] = {
                        "state": self._read(base + "/state"),
                        "recovery": self._read(base + "/recovery"),
                        "before_state": before_state,
                        "before_recovery": before_recovery,
                    }
                except Exception as exc:
                    result["ok"] = False
                    result["adsp_restore_error"] = type(exc).__name__
                    _record_diag(result, 'backend', 'adsp_restore', exc)
        try:
            for cpu in range(1, 8):
                try:
                    self._write(CPU_ONLINE_TMPL % cpu, b"1")
                except Exception as exc:
                    _record_diag(result, 'backend', 'unpark_cpu', exc)
            result["cpu_online"] = self._read(CPU_ONLINE)
        except Exception as exc:
            result["ok"] = False
            result["unpark_error"] = type(exc).__name__
            _record_diag(result, 'backend', 'unpark', exc)
        if self.loaded or self.system.exists(MODULE_DIR):
            report = {}
            self._clean_recovery(report)
            result["module_present_after"] = report.get("module_present_after")
            result["cleanup"] = report
        else:
            result["module_present_after"] = (
                "PRESENT" if self.system.exists(MODULE_DIR) else "ABSENT")
        result["clean"] = bool(result.get("ok")
                               and result.get("module_present_after") == "ABSENT")
        return result


def default_golden_report():
    return {
        "scope": "local Stage C preparation (offline fake baseline)",
        "route": "fake-offline",
        "module_build": "local-pinned",
        "module_sha256": STAGEC_MODULE_SHA256,
        "control_sha256": CONTROL_DIAG_LEGACY_SHA256,
        "control_role": "diagnostic",
        "control_variant": "diagnostic-legacy-linked",
        "spans": {
            "kernel": "0xe2400000", "initrd": "0xe4c20000",
            "dtb": "0xe5473000", "aux": "0xe5556000",
        },
        "tables": {
            "used": "5", "blocks": "24", "leaves": "939",
            "root": "0xe55aa000",
        },
        "published": "448",
        "entry_checks_pass": True,
        "entry_checks_rc": 23130,
        "result": "prep-checks-ok",
        "install_rc": "23130",
        "native_transition": False,
        "native_jump_attempted": False,
        "module_present_after": "ABSENT",
        "post_boot_sha16": "a738d1994192f650",
        "steps": [],
    }


class FakeTransitionBackend(TransitionBackend):
    """Offline backend used to exercise the complete controller state machine."""

    def __init__(self, report=None, on_prepare=None, on_quiesce=None,
                 on_handoff=None):
        self.report = report if report is not None else default_golden_report()
        self.on_prepare = on_prepare
        self.on_quiesce = on_quiesce
        self.on_handoff = on_handoff
        self.calls = []
        self.prepare_calls = 0
        self.handoff_count = 0
        self.quiesced = False
        self.recovered = False
        self.prepared = False

    def prepare(self, approved_inputs):
        self.calls.append("prepare")
        self.prepare_calls += 1
        if self.on_prepare is not None:
            self.on_prepare(approved_inputs)
        doc = json.loads(json.dumps(self.report))
        boot = (approved_inputs or {}).get("stock_boot_sha16")
        if isinstance(boot, str) and len(boot) == 16:
            if doc.get("post_boot_sha16") is None:
                doc["post_boot_sha16"] = boot
            if doc.get("boot_sha16") is None:
                doc["boot_sha16"] = boot
        self.prepared = True
        return doc

    def quiesce_hardware(self, transaction=None):
        self.calls.append("quiesce_hardware")
        self.quiesced = True
        if self.on_quiesce is not None:
            self.on_quiesce(transaction)
        boot = (transaction or {}).get("stock_boot_sha16") or "a738d1994192f650"
        return {
            "schema": 1,
            "run_id": (transaction or {}).get("run_id"),
            "pre_boot_sha16": boot,
            "post_boot_sha16": boot,
            "screen_off_before_jump": {
                "requested": True, "wakefulness": "Asleep",
                "mdss_mdp_runtime": "suspended",
            },
            "post_sleep_state": {
                "wdt_disable": "1", "ufshc_runtime": "active",
                "ufsphy_runtime": "active", "ufshc_clk_status": "1",
                "ufshc_auto_hibern8": "0", "mdss_mdp_runtime": "suspended",
                "wifi_on": "0", "tainted": "4608", "cpu_online": "0-7",
            },
            "prejump_adsp_stop": {
                "ok": True, "before_state": "running",
                "before_recovery": "enabled",
                "state": "offline", "recovery": "disabled",
            },
            "adsp_offline": True,
            "adsp_recovery_disabled": True,
            "fake": True,
        }

    def handoff_once(self, approved_transaction):
        self.calls.append("handoff_once")
        self.handoff_count += 1
        if self.on_handoff is not None:
            self.on_handoff(approved_transaction)
        return {
            "ok": True,
            "outcome": "handoff-intent",
            "result": "handoff-intent",
            "native_jump_attempted": True,
            "handoff_count": self.handoff_count,
            "note": "offline fake: intent recorded, no hardware handoff",
        }

    def recover_prejump(self, transaction=None):
        self.calls.append("recover_prejump")
        self.recovered = True
        return {
            "ok": True,
            "clean": True,
            "same_boot": True,
            "module_present_after": "ABSENT",
            "cpu_online": "0-7",
        }
