#!/usr/bin/env python3
"""Android-local No-PC boot controller entry point."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import backend as backend_mod
import gates
import initrd
import kgsl
import preflight
import receipts
import runtime_check
import storage
import sysio


DEFAULT_ROOT = Path("/data/adb/vivo-native")
RUN_MARKER = "v020-preview"
APPROVAL_LIFETIME_S = 60.0
CONTROLLER_DIR = Path(__file__).resolve().parent
UNCERTAIN_STATES = ("HANDOFF_INTENT", "NATIVE_STARTED", "KDE_READY",
                    "RETURN_REQUESTED")


class RunAbort(RuntimeError):
    def __init__(self, reason, detail=None):
        super().__init__(reason)
        self.reason = reason
        self.detail = detail


def _require_boot_six_cpus_allowed(env):
    boot_six_cpus = getattr(env, "boot_six_cpus", False)
    if type(boot_six_cpus) is not bool:
        raise RunAbort("boot_six_cpus_bool")
    diag_obs = getattr(env, "diag_obs", False)
    if type(diag_obs) is not bool:
        raise RunAbort("diag_obs_bool")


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


def _digest_obj(obj):
    body = json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False) + "\n"
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def _sha256_file(path):
    digest = hashlib.sha256()
    with open(str(path), "rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def _emit(env, text):
    out = env.out if env.out is not None else sys.stdout
    out.write(text + "\n")
    try:
        out.flush()
    except Exception as exc:
        _record_diag(env, 'main', 'emit_flush', exc)


def _default_preflight(env):
    return preflight.run_preflight(env.system)


def _default_storage(env, run_dir, mode):
    manifest = env.asset("manifest.json")
    expected = env.asset("m3-verify.json")
    view = env.asset("bounded-view.json")
    if not manifest or not expected or not view:
        raise RunAbort("release_m3_assets_missing")
    m3 = storage.verify_m3_carrier(
        env.system, manifest, expected, view,
        verify_raw=(mode == "boot"))
    descriptor_path = Path(env.carrier_descriptor)
    try:
        descriptor = json.loads(descriptor_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise RunAbort("carrier_descriptor_missing_or_invalid")
    initrd.validate_nopc_descriptor(descriptor)
    carrier = storage.verify_nopc_carrier(
        descriptor, env.carrier_path, env.system, m3["extents"])
    m3_summary = {key: value for key, value in m3.items() if key != "extents"}
    guard_report = {
        "ok": True,
        "carrier_bytes": m3["carrier_bytes"],
        "extent_count": m3["extent_count"],
        "prefix_sha256": m3["prefix_sha256"],
        "suffix_sha256": m3["suffix_sha256"],
        "raw_sha256": m3.get("raw_sha256"),
        "read_only": True,
        "carrier_prefix_sha256": carrier["prefix_sha256"],
        "carrier_suffix_sha256": carrier["suffix_sha256"],
        "partition_geometry_sha256": m3.get("partition_geometry_sha256"),
    }
    receipt = {
        "ok": True,
        "m3": m3_summary,
        "carrier": carrier,
        "guard_report": guard_report,
        "descriptor_sha256": _digest_obj(descriptor),
        "m3_extent_count": m3["extent_count"],
    }
    return {
        "ok": True,
        "descriptor": descriptor,
        "descriptor_sha256": _digest_obj(descriptor),
        "guard_report": guard_report,
        "receipt": receipt,
    }


def _default_kgsl(env, run_dir):
    _require_boot_six_cpus_allowed(env)
    ko = env.asset("ram16g_ro_ledger.ko")
    generator = env.tool("kgsl", "gen_kgsl_dynamic_dtb.py")
    baseline = env.asset("safe.dtb")
    asset_pins = env.asset("asset-pins.json")
    if not ko or not generator or not baseline:
        raise RunAbort("release_kgsl_assets_missing")
    expected_ko_sha256 = env.asset_sha256("ram16g_ro_ledger.ko")
    kgsl_kwargs = {
        "asset_pins": asset_pins,
        "boot_six_cpus": getattr(env, "boot_six_cpus", False),
        "expected_ko_sha256": expected_ko_sha256,
    }
    if getattr(env, "fatal_sig_diag", False):
        kgsl_kwargs["fatal_sig_diag"] = True
    result = kgsl.collect_kgsl_and_dtb(
        env.system, ko, Path(run_dir) / "kgsl-work", generator, baseline,
        **kgsl_kwargs)
    return {
        "ok": True,
        "summary": {
            "ok": result["ok"],
            "ledger": result["ledger_summary"],
            "iomem": result["iomem"],
            "paths": result["paths"],
        },
        "dtb": result["dtb"],
    }


def _default_kgsl_dry(env):
    ko = env.asset("ram16g_ro_ledger.ko")
    generator = env.tool("kgsl", "gen_kgsl_dynamic_dtb.py")
    baseline = env.asset("safe.dtb")
    checks = {
        "ledger_ko_present": bool(ko and Path(ko).is_file()),
        "dtb_generator_present": bool(generator and Path(generator).is_file()),
        "safe_dtb_present": bool(baseline and Path(baseline).is_file()),
        "fresh_ledger": "NOT_COLLECTED_READ_ONLY_MODE",
        "module_load_performed": False,
    }
    expected_ko_sha256 = env.asset_sha256("ram16g_ro_ledger.ko")
    checks["ledger_ko_sha256_ok"] = (
        True if expected_ko_sha256 is None
        else bool(checks["ledger_ko_present"]
                  and _sha256_file(ko) == expected_ko_sha256))
    ok = (checks["ledger_ko_present"] and checks["dtb_generator_present"]
          and checks["safe_dtb_present"] and checks["ledger_ko_sha256_ok"])
    return {"ok": ok, **checks}


def _find_package_tar(env):
    candidates = []
    pkg_dir = env.release_dir / "package"
    if pkg_dir.is_dir():
        exact = pkg_dir / "release.tar"
        if exact.is_file():
            candidates.append(exact)
        candidates.extend(sorted(
            path for path in pkg_dir.glob("*.tar") if path != exact))
    for base in (env.release_dir / "assets", env.release_dir,
                 env.root / "assets"):
        exact = base / "release.tar"
        if exact.is_file():
            candidates.append(exact)
    return candidates[0] if candidates else None


def _load_nopc_package_binding(env, descriptor):
    """Extract and hash PACKAGE-PINS.json bound to the package tar."""
    package_pins_bytes = None
    pins_source = None
    package_tar = _find_package_tar(env)
    if package_tar is not None:
        if _sha256_file(package_tar) != descriptor["payload_sha256"]:
            raise RunAbort("package_tar_sha256_mismatch")
        package_pins_bytes = storage._tar_member_bytes(
            package_tar, initrd.FIX736_PACKAGE_PINS_MEMBER)
        pins_source = str(package_tar)
    else:
        for base in (env.release_dir / "assets", env.release_dir,
                     env.root / "assets"):
            candidate = base / "PACKAGE-PINS.json"
            if candidate.is_file():
                package_pins_bytes = candidate.read_bytes()
                pins_source = str(candidate)
                break
    if package_pins_bytes is None:
        raise RunAbort("package_pins_source_missing")
    if hashlib.sha256(package_pins_bytes).hexdigest() != \
            descriptor["package_pins_sha256"]:
        raise RunAbort("package_pins_sha256_mismatch")
    pins = initrd.parse_package_pins(package_pins_bytes)
    return package_pins_bytes, pins, pins_source


def _default_initrd(env, run_dir, pre, storage_res, kgsl_res):
    descriptor = storage_res.get("descriptor")
    if not descriptor:
        raise RunAbort("descriptor_missing_for_initrd")
    _require_boot_six_cpus_allowed(env)
    diag_obs = getattr(env, "diag_obs", False)
    if type(diag_obs) is not bool:
        raise RunAbort("diag_obs_bool")
    template = None
    for name in (
        "daily-initrd-template.cpio.gz", "initrd-daily.cpio.gz",
        "daily-initrd.cpio.gz", "initrd-m3-ext4.cpio.gz",
        "initrd-1860-soft2280-hard2400.cpio.gz",
    ):
        candidate = env.asset(name)
        if candidate and Path(candidate).is_file():
            template = candidate
            break
    if template is None:
        raise RunAbort("initrd_template_missing")
    bootstrap = env.asset("local-bootstrap.sh")
    if not bootstrap or not Path(bootstrap).is_file():
        raise RunAbort("local_bootstrap_asset_missing")
    script_bytes = Path(bootstrap).read_bytes()
    prepared_dir = env.asset_dir()
    prep_dir = prepared_dir if (prepared_dir
                                and (prepared_dir / "manifest.json").is_file()) else None
    if prep_dir is None:
        raise RunAbort("prepared_m3_assets_missing")
    guard_report = storage_res.get("guard_report") or {}
    fresh_raw_sha = guard_report.get("raw_sha256")
    if isinstance(fresh_raw_sha, str) and len(fresh_raw_sha) == 64:
        fresh_prep = Path(run_dir) / "prepared"
        fresh_prep.mkdir(parents=True, exist_ok=True)
        m_doc = json.loads((prep_dir / "manifest.json").read_text(encoding="utf-8"))
        m_doc["raw_sha256"] = fresh_raw_sha
        (fresh_prep / "manifest.json").write_text(
            json.dumps(m_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        for extra_name in ("bounded-view.json", "m3-verify.json"):
            src_extra = prep_dir / extra_name
            if src_extra.is_file():
                (fresh_prep / extra_name).write_bytes(src_extra.read_bytes())
        prep_dir = fresh_prep
    prepared_initrd = env.asset("initrd-m3-ext4.cpio.gz")
    if not prepared_initrd or not Path(prepared_initrd).is_file():
        raise RunAbort("prepared_initrd_missing")
    fixed_tar = env.asset("p1-preflight-fixed.tar")
    package_pins_bytes, pins, _pins_source = (
        _load_nopc_package_binding(env, descriptor))
    init_override = None
    orig_init_asset = env.asset("original-init")
    if orig_init_asset and Path(orig_init_asset).is_file():
        init_override = Path(orig_init_asset).read_bytes()
    if init_override is None:
        package_tar = _find_package_tar(env)
        if package_tar is not None:
            init_override = storage._tar_member_bytes(
                package_tar, "bml-package/original-init")
    if not init_override:
        raise RunAbort("original_init_missing")
    if _sha256_bytes(init_override) != pins["original-init"]:
        raise RunAbort("original_init_pin_mismatch")
    native_descriptor = initrd.translate_descriptor(descriptor)
    prepared_sha256 = initrd.build_prepared_sha256(
        prep_dir, prepared_initrd, guard_report)
    seed = initrd.generate_launch_seed(
        native_descriptor, int(env.wall()), prepared_sha256,
        guard_report, package_pins_bytes,
        init_override_sha256=_sha256_bytes(init_override))
    output = Path(run_dir) / "daily-initrd.cpio.gz"
    summary = initrd.build_daily_initrd(
        template, native_descriptor, seed, output,
        local_bootstrap_sh=script_bytes, manual_return=True,
        prepared_dir=prep_dir, prepared_initrd=prepared_initrd,
        fixed_tar=fixed_tar, init_override=init_override,
        diag_obs=diag_obs)
    if isinstance(kgsl_res, dict):
        dtb_report = kgsl_res.get("dtb")
        if isinstance(dtb_report, dict) and dtb_report.get("dtb_path"):
            summary["dtb_initrd_bounds"] = initrd.validate_candidate_dtb_initrd(
                Path(dtb_report["dtb_path"]), summary["compressed_bytes"])
    return {
        "ok": True,
        "report": summary,
        "seed": seed,
        "initrd_path": summary["candidate_path"],
        "initrd_sha256": summary["candidate_sha256"],
    }


class Environment:
    def __init__(self, system=None, root=None, release_dir=None,
                 carrier_path=None, carrier_descriptor=None,
                 clock_wall=time.time, clock_mono=time.monotonic,
                 sleeper=time.sleep, preflight_fn=None, storage_fn=None,
                 kgsl_fn=None, kgsl_dry_fn=None, initrd_fn=None,
                 backend=None, runtime_check_fn=None, release_check_fn=None,
                 provision_fn=None, out=None, countdown_seconds=5,
                 release_manifest_sha256=None, manifest_path=None,
                 runtime_zip=None,
                 dynload_dir=None, recompute_inputs_fn=None,
                 fixture_check_fn=None, m3_extents_fn=None, diag_obs=False,
                 boot_six_cpus=False, fatal_sig_diag=False):
        self.system = system if system is not None else sysio.LocalSystem()
        self.root = Path(root) if root is not None else DEFAULT_ROOT
        self.release_dir = (Path(release_dir) if release_dir is not None
                            else self.root / "releases" / "current")
        self.state_dir = self.root / "state"
        self.runs_dir = self.root / "runs"
        self.carrier_path = (Path(carrier_path) if carrier_path is not None
                             else Path(storage.NOPC_CARRIER))
        self.carrier_descriptor = (
            Path(carrier_descriptor) if carrier_descriptor is not None
            else Path(storage.NOPC_DESCRIPTOR))
        self.wall = clock_wall
        self.mono = clock_mono
        self.sleeper = sleeper
        self._preflight_fn = preflight_fn
        self._storage_fn = storage_fn
        self._kgsl_fn = kgsl_fn
        self._kgsl_dry_fn = kgsl_dry_fn
        self._initrd_fn = initrd_fn
        self._backend = backend
        self._runtime_check_fn = runtime_check_fn
        self._release_check_fn = release_check_fn
        self._provision_fn = provision_fn
        self.out = out
        self.countdown_seconds = int(countdown_seconds)
        self._release_manifest_sha256 = release_manifest_sha256
        self.manifest_path = (Path(manifest_path)
                              if manifest_path is not None else None)
        self._release_manifest_loaded = False
        self._release_manifest_cache = None
        self.runtime_zip = Path(runtime_zip) if runtime_zip is not None else None
        self.dynload_dir = Path(dynload_dir) if dynload_dir is not None else None
        self._recompute_inputs_fn = recompute_inputs_fn
        self._fixture_check_fn = fixture_check_fn
        self._m3_extents_fn = m3_extents_fn
        self.diag_obs = bool(diag_obs)
        self.boot_six_cpus = bool(boot_six_cpus)
        self.fatal_sig_diag = bool(fatal_sig_diag)

    def asset_dir(self):
        for candidate in (self.release_dir / "assets", self.release_dir,
                          self.root / "assets"):
            if candidate.is_dir():
                return candidate
        return None

    def asset(self, name):
        for base in (self.release_dir / "assets", self.release_dir,
                     self.root / "assets"):
            candidate = base / name
            if candidate.is_file():
                return candidate
        return None

    def tool(self, group, name):
        for candidate in (
            self.release_dir / "tools" / group / name,
            self.release_dir / "tools" / name,
            CONTROLLER_DIR / "tools" / group / name,
            CONTROLLER_DIR / "tools" / name,
        ):
            if candidate.is_file():
                return candidate
        return None

    def get_release_manifest_path(self):
        """Return the active manifest path, or None when legacy mode is used."""
        if self.manifest_path is not None:
            return self.manifest_path
        for base in (self.release_dir, self.release_dir / "assets"):
            for name in ("release-manifest.json", "RELEASE-MANIFEST.json",
                         "RELEASE.json", "BUILD-MANIFEST.json"):
                path = base / name
                if path.is_file():
                    return path
        return None

    def get_release_manifest_sha256(self):
        if self._release_manifest_sha256 is not None:
            return self._release_manifest_sha256
        path = self.get_release_manifest_path()
        if path is not None and path.is_file():
            return _sha256_file(path)
        return None

    def load_release_manifest(self):
        """Load release-manifest.json when present; fail closed if invalid."""
        if self._release_manifest_loaded:
            return self._release_manifest_cache
        if self.manifest_path is not None:
            path = self.manifest_path
            if not path.is_file():
                raise RunAbort("manifest_missing")
        else:
            path = self.release_dir / "release-manifest.json"
            if not path.is_file():
                assets_cand = self.release_dir / "assets" / "release-manifest.json"
                path = assets_cand if assets_cand.is_file() else None
            if path is None:
                self._release_manifest_loaded = True
                self._release_manifest_cache = None
                return None
        try:
            manifest = backend_mod.load_release_manifest(path)
        except backend_mod.ManifestError as exc:
            raise RunAbort(str(exc))
        self._release_manifest_loaded = True
        self._release_manifest_cache = manifest
        return manifest

    def asset_sha256(self, name):
        """Return manifest-pinned SHA-256 for an asset, or None in legacy mode."""
        manifest = self.load_release_manifest()
        if manifest is None:
            return None
        names = [name] if isinstance(name, str) else list(name)
        try:
            return backend_mod.manifest_asset_sha256(manifest, names)
        except backend_mod.ManifestError as exc:
            raise RunAbort(str(exc))

    def current_boot_sha16(self):
        return preflight.current_boot_sha16(self.system)

    def do_preflight(self):
        fn = self._preflight_fn or _default_preflight
        return fn(self)

    def do_storage(self, run_dir, mode):
        if self._storage_fn is not None:
            return self._storage_fn(self, run_dir, mode)
        return _default_storage(self, run_dir, mode)

    def do_kgsl(self, run_dir):
        if self._kgsl_fn is not None:
            return self._kgsl_fn(self, run_dir)
        return _default_kgsl(self, run_dir)

    def do_kgsl_dry(self):
        if self._kgsl_dry_fn is not None:
            return self._kgsl_dry_fn(self)
        return _default_kgsl_dry(self)

    def do_initrd(self, run_dir, pre, storage_res, kgsl_res):
        if self._initrd_fn is not None:
            return self._initrd_fn(self, run_dir, pre, storage_res, kgsl_res)
        return _default_initrd(self, run_dir, pre, storage_res, kgsl_res)

    def do_runtime_check(self):
        if self._runtime_check_fn is not None:
            return self._runtime_check_fn(self)
        zip_path = self.runtime_zip
        dyn = self.dynload_dir
        if zip_path is None:
            for base in (self.root / "runtime", self.release_dir / "runtime",
                         self.release_dir):
                cand = base / "usr" / "lib" / "python314.zip"
                if cand.is_file():
                    zip_path = cand
                    if dyn is None:
                        dyn_cand = base / "usr" / "lib" / "python3.14" / "lib-dynload"
                        if dyn_cand.is_dir():
                            dyn = dyn_cand
                    break
        if zip_path is None or not Path(zip_path).is_file():
            return {"ok": False, "error": "runtime_python314_zip_absent"}
        return runtime_check.check_import_closure(
            CONTROLLER_DIR, zip_path, dyn)

    def do_release_check(self):
        if self._release_check_fn is not None:
            return self._release_check_fn(self)
        checks = {}
        checks["release_manifest_path"] = (
            str(self.get_release_manifest_path())
            if self.get_release_manifest_path() is not None else None)
        release_sha = self.get_release_manifest_sha256()
        checks["release_manifest_sha256"] = release_sha
        checks["release_manifest_ok"] = bool(release_sha
                                             and re.fullmatch("[0-9a-f]{64}",
                                                              release_sha))
        if checks["release_manifest_ok"]:
            path = self.get_release_manifest_path()
            if (path is not None and path.name == "release-manifest.json") \
                    or (self.manifest_path is not None):
                try:
                    manifest = self.load_release_manifest()
                    checks["release_manifest_assets"] = (
                        len(manifest["assets"]) if manifest else 0)
                except RunAbort as exc:
                    checks["release_manifest_ok"] = False
                    checks["release_manifest_error"] = str(exc)
        return {"ok": checks["release_manifest_ok"], "checks": checks}

    def do_fixture_check(self):
        if self._fixture_check_fn is not None:
            return self._fixture_check_fn(self)
        return {"ok": True, "mode": "offline-fixture-not-provided"}

    def get_m3_extents(self):
        if self._m3_extents_fn is not None:
            return self._m3_extents_fn(self)
        manifest = self.asset("manifest.json")
        expected = self.asset("m3-verify.json")
        view = self.asset("bounded-view.json")
        if not manifest or not expected or not view:
            raise RunAbort("release_m3_assets_missing")
        m3 = storage.verify_m3_carrier(
            self.system, manifest, expected, view, verify_raw=False)
        return m3["extents"]

    def recompute_inputs(self, run_dir):
        if self._recompute_inputs_fn is not None:
            return self._recompute_inputs_fn(self, run_dir)
        run_dir = Path(run_dir)
        storage_receipt = receipts.read_json_strict(run_dir / "storage.json")
        prepare_report = receipts.read_json_strict(run_dir / "prepare-report.json")
        dtb_report = receipts.read_json_strict(run_dir / "dtb-report.json")
        initrd_report = receipts.read_json_strict(run_dir / "initrd-report.json")
        try:
            descriptor = json.loads(
                self.carrier_descriptor.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise RunAbort("carrier_descriptor_missing")
        dtb_sha = dtb_report.get("dtb_sha256")
        dtb_path = dtb_report.get("dtb_path")
        if dtb_path and Path(dtb_path).is_file():
            dtb_sha = _sha256_file(dtb_path)
        initrd_sha = initrd_report.get("candidate_sha256")
        initrd_path = initrd_report.get("candidate_path")
        if initrd_path and Path(initrd_path).is_file():
            initrd_sha = _sha256_file(initrd_path)
        return {
            "release_manifest_sha256": self.get_release_manifest_sha256(),
            "package_sha256": descriptor.get("payload_sha256"),
            "package_pins_sha256": descriptor.get("package_pins_sha256"),
            "dtb_sha256": dtb_sha,
            "initrd_sha256": initrd_sha,
            "storage_report_sha256": _digest_obj(storage_receipt),
            "guard_report_sha256": _digest_obj(
                storage_receipt.get("guard_report", {})),
            "carrier_descriptor_sha256": _digest_obj(descriptor),
            "prepare_report_sha256": _digest_obj(prepare_report),
        }

    def provision_carrier(self, package_path, run_marker):
        if self._provision_fn is not None:
            return self._provision_fn(self, package_path, run_marker)
        m3_extents = self.get_m3_extents()
        return storage.provision_carrier(
            package_path, self.carrier_path, self.carrier_descriptor,
            self.system, run_marker, m3_extents)

    def get_backend(self):
        if self._backend is not None:
            return self._backend
        stage_c_dir = self.release_dir / "tools" / "stage_c"
        if not (stage_c_dir / "make_payload_with_content.py").is_file():
            controller_stage_c = CONTROLLER_DIR / "tools" / "stage_c"
            if (controller_stage_c / "make_payload_with_content.py").is_file():
                stage_c_dir = controller_stage_c
        return backend_mod.LocalStageCBackend(
            self.system,
            tools_stage_c_dir=stage_c_dir,
            manifest_path=self.manifest_path,
            release_dir=self.release_dir,
            wall_fn=self.wall, mono_fn=self.mono,
            sleep_fn=self.system.sleep)


def _prepare_dirs(env):
    for path in (env.root, env.state_dir, env.runs_dir):
        path.mkdir(parents=True, exist_ok=True, mode=0o700)


def _new_run_id(env):
    return "%s-%d-%s" % (RUN_MARKER, int(env.wall()), os.urandom(4).hex())


def _check_prior_handoff(env):
    try:
        active = receipts.read_active_run(env.state_dir)
    except receipts.ReceiptError:
        raise RunAbort("active_run_receipt_corrupt")
    if isinstance(active, dict) and active.get("state") in UNCERTAIN_STATES:
        raise RunAbort("prior_handoff_outcome_uncertain")
    return active


def _common_stages(env, store, run_id, mode):
    transitions = []
    run_dir = Path(store.run_dir)
    _require_boot_six_cpus_allowed(env)

    def transition(state, **extra):
        transitions.append(state)
        fields = {
            "state": state, "run_id": run_id, "mode": mode,
            "epoch": int(env.wall()), "mono": float(env.mono()),
        }
        fields.update(extra)
        store.append_event("state", fields)
        receipts.write_active_run(env.state_dir, {
            "run_id": run_id, "mode": mode, "state": state,
            "states": list(transitions),
            "updated_epoch": int(env.wall()),
            "updated_mono": float(env.mono()),
            "handoff_intent": state == "HANDOFF_INTENT",
        })

    transition("CREATED")
    pre = env.do_preflight()
    if not isinstance(pre, dict):
        raise RunAbort("preflight_result_invalid")
    store.write_json("preflight.json", pre)
    store.append_event("preflight", {
        "ok": pre.get("ok"), "boot_sha16": pre.get("boot_sha16"),
        "passed_required": pre.get("passed_required"),
        "missing": pre.get("missing"),
    })
    preflight.assert_preflight_ok(pre)
    boot_sha16 = pre["boot_sha16"]
    transition("PREFLIGHT_OK", boot_sha16=boot_sha16)

    storage_res = env.do_storage(run_dir, mode)
    if not isinstance(storage_res, dict) or storage_res.get("ok") is not True:
        raise RunAbort("storage_verification_failed")
    descriptor = storage_res.get("descriptor")
    if descriptor is not None:
        initrd.validate_nopc_descriptor(descriptor)
    storage_receipt = storage_res.get("receipt")
    if not isinstance(storage_receipt, dict):
        storage_receipt = {
            key: value for key, value in storage_res.items()
            if key not in ("descriptor",)
        }
    storage_receipt.setdefault("ok", True)
    clean_storage = store.write_json("storage.json", storage_receipt)
    guard_report = clean_storage.get("guard_report")
    if guard_report is None:
        guard_report = storage_res.get("guard_report") or {}
    store.append_event("storage_verified", {
        "descriptor_sha256": storage_res.get("descriptor_sha256"),
        "guard_report_sha256": _digest_obj(
            receipts.redact_value(guard_report)),
    })
    transition("STORAGE_VERIFIED",
               descriptor_sha256=storage_res.get("descriptor_sha256"))

    kgsl_res = env.do_kgsl(run_dir)
    if not isinstance(kgsl_res, dict) or kgsl_res.get("ok") is not True:
        raise RunAbort("kgsl_dtb_failed")
    dtb_report = kgsl_res.get("dtb")
    if not isinstance(dtb_report, dict) or not dtb_report.get("dtb_sha256"):
        raise RunAbort("dtb_report_missing")
    kgsl_summary = kgsl_res.get("summary") or {
        "ok": True, "ledger": kgsl_res.get("ledger_summary"),
        "iomem": kgsl_res.get("iomem"),
    }
    store.write_json("kgsl-summary.json", kgsl_summary)
    clean_dtb = store.write_json("dtb-report.json", dtb_report)
    transition("DTB_VERIFIED", dtb_sha256=clean_dtb.get("dtb_sha256"))

    initrd_res = env.do_initrd(run_dir, pre, storage_res, kgsl_res)
    if not isinstance(initrd_res, dict) or initrd_res.get("ok") is False:
        raise RunAbort("initrd_build_failed")
    initrd_report = initrd_res.get("report")
    if not isinstance(initrd_report, dict):
        initrd_report = initrd_res
    dtb_path = clean_dtb.get("dtb_path") or clean_dtb.get("path")
    compressed_bytes = (initrd_report.get("compressed_bytes")
                        if isinstance(initrd_report, dict) else None)
    if not (isinstance(dtb_path, str) and dtb_path
            and type(compressed_bytes) is int):
        raise RunAbort("candidate_dtb_bounds_missing")
    try:
        candidate_bounds = initrd.validate_candidate_dtb_initrd(
            Path(dtb_path), compressed_bytes)
    except initrd.InitrdError as exc:
        raise RunAbort("candidate_dtb_bounds_failed:" + str(exc))
    initrd_report = dict(initrd_report)
    initrd_report["dtb_initrd_bounds"] = candidate_bounds
    clean_initrd = store.write_json("initrd-report.json", initrd_report)
    if initrd_res.get("seed") is not None:
        store.write_json("launch-seed.json", initrd_res["seed"])
    if storage_res.get("descriptor") is not None:
        store.write_json("carrier.json", storage_res["descriptor"])
    initrd_sha = clean_initrd.get("candidate_sha256") \
        or initrd_res.get("initrd_sha256")
    if not (isinstance(initrd_sha, str) and re.fullmatch("[0-9a-f]{64}",
                                                        initrd_sha)):
        raise RunAbort("initrd_digest_missing")
    transition("INITRD_VERIFIED", initrd_sha256=initrd_sha)
    return {
        "transitions": transitions,
        "pre": pre,
        "boot_sha16": boot_sha16,
        "storage_res": storage_res,
        "clean_storage": clean_storage,
        "guard_report": receipts.redact_value(guard_report),
        "kgsl_res": kgsl_res,
        "clean_dtb": clean_dtb,
        "initrd_res": initrd_res,
        "initrd_report": clean_initrd,
        "initrd_sha": initrd_sha,
        "transition": transition,
    }


def _approved_inputs(env, run_id, store, common):
    run_dir = Path(store.run_dir)
    dtb = common["clean_dtb"]
    initrd_rep = common["initrd_report"]
    dtb_path = dtb.get("dtb_path") or dtb.get("path")
    initrd_path = (initrd_rep.get("candidate_path")
                   or common["initrd_res"].get("initrd_path"))
    control_asset = (env.asset("control-progress-linked-page.bin")
                     or env.asset("control-progress-legacy-page.bin"))
    control_name = (Path(str(control_asset)).name if control_asset
                    else "control-progress-linked-page.bin")
    manifest_path = env.manifest_path
    if manifest_path is None:
        candidate = env.release_dir / "release-manifest.json"
        manifest_path = candidate if candidate.is_file() else None
    return {
        "run_id": run_id,
        "stock_boot_sha16": common["boot_sha16"],
        "run_dir": str(run_dir),
        "stagec_dir": str(run_dir / "stagec-work"),
        "module_path": str(env.asset("stagec_joint.ko") or ""),
        "base_payload_path": str(env.asset("payload.bin") or ""),
        "control_page_path": str(control_asset or ""),
        "manifest_path": str(manifest_path) if manifest_path is not None else "",
        "module_sha256": env.asset_sha256("stagec_joint.ko"),
        "base_payload_sha256": env.asset_sha256("payload.bin"),
        "control_page_sha256": env.asset_sha256(
            [control_name, "control-progress-linked-page.bin"]),
        "dtb_path": dtb_path,
        "initrd_path": initrd_path,
        "tools_stage_c_dir": str(env.tool("stage_c", "build_aux_content.py")
                                 and env.tool("stage_c", "build_aux_content.py").parent
                                 or ""),
        "descriptor_sha256": common["storage_res"].get("descriptor_sha256"),
        "dtb_sha256": dtb.get("dtb_sha256"),
        "initrd_sha256": common["initrd_sha"],
        "guard_report_sha256": _digest_obj(common["guard_report"]),
    }


def _input_digests(env, run_id, store, common):
    run_dir = Path(store.run_dir)
    descriptor = common["storage_res"].get("descriptor")
    if not isinstance(descriptor, dict):
        raise RunAbort("descriptor_missing")
    release_sha = env.get_release_manifest_sha256()
    if not (isinstance(release_sha, str)
            and re.fullmatch("[0-9a-f]{64}", release_sha)):
        raise RunAbort("release_manifest_missing")
    dtb = common["clean_dtb"]
    prepare = store.read_json("prepare-report.json")
    return {
        "release_manifest_sha256": release_sha,
        "package_sha256": descriptor["payload_sha256"],
        "package_pins_sha256": descriptor["package_pins_sha256"],
        "dtb_sha256": dtb["dtb_sha256"],
        "initrd_sha256": common["initrd_sha"],
        "storage_report_sha256": _digest_obj(
            store.read_json("storage.json")),
        "guard_report_sha256": _digest_obj(common["guard_report"]),
        "carrier_descriptor_sha256": _digest_obj(descriptor),
        "prepare_report_sha256": _digest_obj(prepare),
    }


def _write_result(store, doc):
    try:
        store.write_json("result.json", doc)
    except Exception as exc:
        _record_diag(doc, 'main', 'write_result', exc)


def _run_dry(env, args):
    report = {
        "mode": "dry-run",
        "ok": False,
        "evidence_kind": "dry-run-simulated",
        "writes_performed": 0,
        "transition_performed": False,
        "hardware_gates": "NOT_EXECUTED",
        "gates_source": "not-executed",
        "boot_authorized": False,
        "simulated_gates": {
            "kernel_first": "NOT_EXECUTED",
            "tables_used": "NOT_EXECUTED",
            "published": "NOT_EXECUTED",
            "entry_checks_pass": "NOT_EXECUTED",
        },
        "errors": [],
    }
    checks = {}
    for name, fn in (
        ("runtime", lambda: env.do_runtime_check()),
        ("release", lambda: env.do_release_check()),
        ("preflight", lambda: env.do_preflight()),
        ("storage", lambda: env.do_storage(None, "dry-run")),
        ("kgsl", lambda: env.do_kgsl_dry()),
        ("fixture", lambda: env.do_fixture_check()),
    ):
        try:
            value = fn()
            if name == "storage" and isinstance(value, dict):
                value = {
                    "ok": value.get("ok"),
                    "descriptor_sha256": value.get("descriptor_sha256"),
                    "guard_report": value.get("guard_report"),
                    "receipt": value.get("receipt"),
                }
            checks[name] = value
            if not isinstance(value, dict) or value.get("ok") is not True:
                report["errors"].append(name + "_check_failed")
        except Exception as exc:
            reason = getattr(exc, "reason", None) or str(exc) or type(exc).__name__
            checks[name] = {"ok": False, "error": reason}
            _record_diag(report, 'main', 'dry_' + name, exc)
            report["errors"].append(name + "_check_failed")
    report["checks"] = checks
    report["ok"] = not report["errors"]
    _emit(env, json.dumps(report, sort_keys=True, indent=2))
    return 0 if report["ok"] else 2


def _run_provision(env, args):
    _prepare_dirs(env)
    run_id = args.run_id or ("provision-" + _new_run_id(env))
    run_marker = RUN_MARKER
    lock = receipts.OwnerLock(env.state_dir / "owner.lock")
    try:
        lock.acquire()
    except receipts.LockHeldError:
        _emit(env, json.dumps({"mode": "provision-carrier", "ok": False,
                               "error": "owner_lock_held"}))
        return 3
    store = receipts.ReceiptStore(env.runs_dir / run_id)
    try:
        store.append_event("state", {
            "state": "CREATED", "run_id": run_id,
            "mode": "provision-carrier", "epoch": int(env.wall()),
            "mono": float(env.mono()),
        })
        pre = env.do_preflight()
        store.write_json("preflight.json", pre)
        preflight.assert_preflight_ok(pre)
        result = env.provision_carrier(args.provision_carrier, run_marker)
        if not isinstance(result, dict) or result.get("ok") is not True:
            raise RunAbort("carrier_provision_failed")
        initrd.validate_nopc_descriptor(result.get("descriptor"))
        summary = {key: value for key, value in result.items()
                   if key != "descriptor"}
        summary["descriptor_sha256"] = result.get("descriptor_sha256")
        clean = store.write_json("carrier-provision.json", summary)
        store.append_event("carrier_provisioned", clean)
        receipts.write_active_run(env.state_dir, {
            "run_id": run_id, "mode": "provision-carrier",
            "state": "STORAGE_VERIFIED",
            "updated_epoch": int(env.wall()),
            "updated_mono": float(env.mono()),
            "handoff_intent": False,
        })
        _write_result(store, {"ok": True, "mode": "provision-carrier",
                              "run_id": run_id, "result": clean})
        _emit(env, json.dumps({"mode": "provision-carrier", "ok": True,
                               "run_id": run_id, "result": clean},
                              sort_keys=True))
        return 0
    except Exception as exc:
        reason = getattr(exc, "reason", None) or str(exc) or type(exc).__name__
        _record_diag(env, 'main', 'provision_carrier', exc)
        store.append_event("failure", {"mode": "provision-carrier",
                                       "reason": reason})
        _write_result(store, {"ok": False, "mode": "provision-carrier",
                              "run_id": run_id, "error": reason})
        _emit(env, json.dumps({"mode": "provision-carrier", "ok": False,
                               "error": reason}))
        return 2
    finally:
        lock.release()


def _run_stage_only(env, args):
    _prepare_dirs(env)
    run_id = args.run_id or _new_run_id(env)
    lock = receipts.OwnerLock(env.state_dir / "owner.lock")
    try:
        lock.acquire()
    except receipts.LockHeldError:
        _emit(env, json.dumps({"mode": "stage-only", "ok": False,
                               "error": "owner_lock_held"}))
        return 3
    store = receipts.ReceiptStore(env.runs_dir / run_id)
    backend = env.get_backend()
    transitions = []
    common = None
    recovery = None
    ok = False
    error = None
    try:
        common = _common_stages(env, store, run_id, "stage-only")
        transitions = common["transitions"]
        inputs = _approved_inputs(env, run_id, store, common)
        report = backend.prepare(inputs)
        if not isinstance(report, dict):
            raise RunAbort("backend_prepare_report_invalid")
        clean_report = store.write_json("prepare-report.json", report)
        gate_checks = gates.validate_prepare_report(
            clean_report, expected_boot_sha16=common["boot_sha16"])
        store.append_event("gates", {
            "ok": True, "checks": gate_checks,
            "run_id": run_id, "mode": "stage-only",
        })
        common["transition"]("PREPARED", gates_ok=True,
                             tables_used=str(clean_report["tables"]["used"]),
                             published=str(clean_report["published"]),
                             entry_checks_pass=True)
        recovery = backend.recover_prejump({
            "run_id": run_id,
            "stock_boot_sha16": common["boot_sha16"],
        })
        store.write_json("recovery.json", recovery)
        store.append_event("recover_prejump", {
            "ok": bool(isinstance(recovery, dict) and recovery.get("ok")),
            "clean": bool(isinstance(recovery, dict) and recovery.get("clean")),
            "module_present_after": (
                recovery.get("module_present_after")
                if isinstance(recovery, dict) else None),
        })
        ok = bool(isinstance(recovery, dict) and recovery.get("ok")
                  and recovery.get("module_present_after") in (None, "ABSENT")
                  and getattr(backend, "handoff_count", 0) == 0)
        _write_result(store, {
            "ok": ok, "mode": "stage-only", "run_id": run_id,
            "states": list(transitions),
            "handoff_performed": False,
            "gates": gate_checks, "recovery": recovery,
        })
        _emit(env, json.dumps({
            "mode": "stage-only", "ok": ok, "run_id": run_id,
            "gates_ok": True, "handoff_performed": False,
            "recovery_clean": bool(isinstance(recovery, dict)
                                   and recovery.get("clean")),
        }, sort_keys=True))
        return 0 if ok else 2
    except Exception as exc:
        error = getattr(exc, "reason", None) or str(exc) or type(exc).__name__
        _record_diag(env, 'main', 'stage_only', exc)
        if common is not None:
            transitions = common["transitions"]
        try:
            if backend is not None and (getattr(backend, "calls", None) is not None):
                recovery = backend.recover_prejump({
                    "run_id": run_id,
                    "stock_boot_sha16": (common or {}).get("boot_sha16"),
                })
                store.write_json("recovery.json", recovery)
                store.append_event("recover_prejump", {
                    "ok": bool(isinstance(recovery, dict)
                               and recovery.get("ok")),
                    "error_path": True,
                })
        except Exception as rec_exc:
            _record_diag(env, 'main', 'stage_only_recover', rec_exc)
            recovery = {"ok": False, "clean": False,
                        "error": type(rec_exc).__name__}
        store.append_event("failure", {"mode": "stage-only",
                                       "reason": error})
        _write_result(store, {
            "ok": False, "mode": "stage-only", "run_id": run_id,
            "states": transitions, "error": error, "recovery": recovery,
            "handoff_performed": False,
        })
        _emit(env, json.dumps({"mode": "stage-only", "ok": False,
                               "run_id": run_id, "error": error},
                              sort_keys=True))
        return 2
    finally:
        lock.release()


def _countdown(env, run_id, approval, boot_sha16):
    seconds = max(0, int(env.countdown_seconds))
    for remaining in range(seconds, 0, -1):
        _emit(env, "HANDOFF_READY run_id=%s boot_sha16=%s countdown=%d "
                   "manual_return=True" % (run_id, boot_sha16, remaining))
        if remaining > 1:
            env.sleeper(1.0)
        elif seconds > 0:
            env.sleeper(1.0)
    return seconds


def _boot_prepare_cycle(env, store, run_id, common, backend):
    inputs = _approved_inputs(env, run_id, store, common)
    report = backend.prepare(inputs)
    if not isinstance(report, dict):
        raise RunAbort("backend_prepare_report_invalid")
    clean_report = store.write_json("prepare-report.json", report)
    gate_checks = gates.validate_prepare_report(
        clean_report, expected_boot_sha16=common["boot_sha16"])
    store.append_event("gates", {
        "ok": True, "checks": gate_checks,
        "run_id": run_id, "mode": "boot",
    })
    common["transition"]("PREPARED", gates_ok=True,
                         tables_used=str(clean_report["tables"]["used"]),
                         published=str(clean_report["published"]),
                         entry_checks_pass=True)
    input_digests = _input_digests(env, run_id, store, common)
    now_wall, now_mono = env.wall(), env.mono()
    approval = receipts.make_approval(
        run_id, common["boot_sha16"], input_digests,
        now_wall, now_mono, lifetime=APPROVAL_LIFETIME_S)
    store.write_json("approval.json", approval)
    approval_sha = receipts.approval_digest(approval)
    common["transition"]("APPROVED", approval_digest=approval_sha)
    return inputs, gate_checks, input_digests, approval, approval_sha


def _boot_perform_recheck(env, store, run_id, approval, stage):
    current_boot = env.current_boot_sha16()
    if not current_boot:
        raise RunAbort("boot_identity_unavailable")
    current_inputs = env.recompute_inputs(store.run_dir)
    check = receipts.verify_approval(
        approval, current_boot, current_inputs,
        env.wall(), env.mono())
    prep_again = store.read_json("prepare-report.json")
    gate_again = gates.validate_prepare_report(
        prep_again, expected_boot_sha16=current_boot)
    doc = {
        "ok": True,
        "stage": stage,
        "run_id": run_id,
        "stock_boot_sha16": current_boot,
        "approval_digest": check["digest"],
        "approval_age_s": check["age_s"],
        "approval_remaining_s": check["remaining_s"],
        "gates": gate_again,
        "checked_epoch": int(env.wall()),
        "checked_mono": float(env.mono()),
    }
    store.write_json("final-recheck.json", doc)
    store.append_event("recheck", {
        "stage": stage, "ok": True,
        "boot_sha16": current_boot,
        "approval_remaining_s": check["remaining_s"],
    })
    return doc


def _boot_build_tx(run_id, common, approval, approval_sha, input_digests,
                   inputs, store, countdown_seconds):
    return {
        "run_id": run_id,
        "mode": "boot",
        "stock_boot_sha16": common["boot_sha16"],
        "approval": approval,
        "approval_digest": approval_sha,
        "current_inputs": input_digests,
        "run_dir": str(store.run_dir),
        "stagec_dir": str(Path(store.run_dir) / "stagec-work"),
        "module_path": inputs["module_path"],
        "base_payload_path": inputs["base_payload_path"],
        "control_page_path": inputs["control_page_path"],
        "manifest_path": inputs.get("manifest_path", ""),
        "module_sha256": inputs.get("module_sha256"),
        "base_payload_sha256": inputs.get("base_payload_sha256"),
        "control_page_sha256": inputs.get("control_page_sha256"),
        "dtb_path": inputs["dtb_path"],
        "initrd_path": inputs["initrd_path"],
        "tools_stage_c_dir": inputs["tools_stage_c_dir"],
        "countdown_seconds": countdown_seconds,
    }


def _boot_write_intent(env, store, run_id, common, approval, approval_sha,
                       input_digests, countdown_seconds, backend):
    intent = {
        "schema": 1,
        "kind": "vivo-nopc-handoff-intent",
        "run_id": run_id,
        "nonce": approval["nonce"],
        "approval_digest": approval_sha,
        "stock_boot_sha16": common["boot_sha16"],
        "issued_wall": float(env.wall()),
        "issued_mono": float(env.mono()),
        "manual_return": True,
        "timers": dict(receipts.TIMERS),
        "input_digests": input_digests,
        "quiesce_proof_sha256": _digest_obj(
            store.read_json("quiesce-proof.json")),
        "backend": type(backend).__name__,
        "single_attempt": True,
        "countdown_seconds": countdown_seconds,
    }
    clean_intent = store.write_json("handoff.intent", intent)
    common["transition"]("HANDOFF_INTENT",
                         handoff_intent_sha256=_digest_obj(clean_intent),
                         single_attempt=True)


def _boot_invoke_handoff(backend, tx, store):
    try:
        handoff_outcome = backend.handoff_once(tx)
    except Exception as exc:
        handoff_outcome = {
            "ok": False, "outcome": "error",
            "error": str(exc) or type(exc).__name__,
        }
        _record_diag(handoff_outcome, "main", "handoff_once", exc)
    store.write_json("handoff-result.json", handoff_outcome)
    store.append_event("handoff_once_returned", {
        "ok": bool(isinstance(handoff_outcome, dict)
                   and handoff_outcome.get("ok")),
        "outcome": (handoff_outcome.get("outcome")
                    if isinstance(handoff_outcome, dict) else None),
        "result": (handoff_outcome.get("result")
                   if isinstance(handoff_outcome, dict) else None),
        "native_jump_attempted": (
            handoff_outcome.get("native_jump_attempted")
            if isinstance(handoff_outcome, dict) else None),
    })
    return handoff_outcome


def _boot_recover_after_handoff(env, store, backend, tx, handoff_outcome):
    try:
        recovery = backend.recover_prejump(tx)
        store.write_json("recovery.json", recovery)
        store.append_event("recover_prejump", {
            "ok": bool(recovery.get("ok")),
            "clean": bool(recovery.get("clean")),
        })
    except Exception as exc:
        _record_diag(handoff_outcome, "main",
                     "recover_prejump_after_handoff", exc)


def _boot_finalize_success(env, store, run_id, transitions, gate_checks,
                           recheck_doc, countdown_seconds, handoff_outcome):
    ok = bool(isinstance(handoff_outcome, dict)
              and handoff_outcome.get("ok") is True)
    final_state = "HANDOFF_INTENT"
    active = receipts.read_active_run(env.state_dir) or {}
    active.update({
        "state": final_state,
        "handoff_intent": True,
        "handoff_outcome": (handoff_outcome.get("outcome")
                            if isinstance(handoff_outcome, dict) else None),
        "handoff_result": (handoff_outcome.get("result")
                           if isinstance(handoff_outcome, dict) else None),
        "updated_epoch": int(env.wall()),
        "updated_mono": float(env.mono()),
    })
    receipts.write_active_run(env.state_dir, active)
    _write_result(store, {
        "ok": ok, "mode": "boot", "run_id": run_id,
        "states": list(transitions),
        "handoff_performed": True,
        "handoff_outcome": handoff_outcome,
        "gate_checks": gate_checks,
        "final_recheck": recheck_doc,
        "countdown_seconds": countdown_seconds,
    })
    _emit(env, json.dumps({
        "mode": "boot", "ok": ok, "run_id": run_id,
        "final_state": final_state,
        "handoff_outcome": (handoff_outcome.get("outcome")
                            if isinstance(handoff_outcome, dict) else None),
        "handoff_result": (handoff_outcome.get("result")
                           if isinstance(handoff_outcome, dict) else None),
    }, sort_keys=True))
    return ok


def _boot_handle_error(env, store, run_id, exc, common, state, backend, tx):
    error = getattr(exc, "reason", None) or str(exc) or type(exc).__name__
    _record_diag(state["diagnostics"], "main", "run_boot", exc)
    transitions = state["transitions"]
    if common is not None:
        transitions = common["transitions"]
    if state["quiesced"] and backend is not None and tx is not None:
        try:
            recovery = backend.recover_prejump(tx)
            store.write_json("recovery.json", recovery)
            store.append_event("recover_prejump", {
                "ok": bool(isinstance(recovery, dict)
                           and recovery.get("ok")),
                "reason": error,
            })
        except Exception as rec_exc:
            _record_diag(state["diagnostics"], "main",
                         "recover_prejump", rec_exc)
    store.append_event("failure", {"mode": "boot", "reason": error})
    try:
        active = receipts.read_active_run(env.state_dir) or {
            "run_id": run_id, "mode": "boot",
            "states": transitions,
        }
        active["last_error"] = error
        active["updated_epoch"] = int(env.wall())
        active["updated_mono"] = float(env.mono())
        receipts.write_active_run(env.state_dir, active)
    except Exception as active_exc:
        _record_diag(state["diagnostics"], "main",
                     "active_run_update", active_exc)
    result_doc = {
        "ok": False, "mode": "boot", "run_id": run_id,
        "states": transitions, "error": error,
        "handoff_performed": bool(
            (store.run_dir / "handoff.intent").exists()),
    }
    if state["diagnostics"]:
        result_doc["diagnostics"] = list(state["diagnostics"])
    _write_result(store, result_doc)
    _emit(env, json.dumps({"mode": "boot", "ok": False,
                           "run_id": run_id, "error": error},
                          sort_keys=True))
    return 2


def _run_boot(env, args):
    _prepare_dirs(env)
    run_id = args.run_id or _new_run_id(env)
    lock = receipts.OwnerLock(env.state_dir / "owner.lock")
    try:
        lock.acquire()
    except receipts.LockHeldError:
        _emit(env, json.dumps({"mode": "boot", "ok": False,
                               "error": "owner_lock_held"}))
        return 3
    store = receipts.ReceiptStore(env.runs_dir / run_id)
    backend = env.get_backend()
    common = None
    tx = None
    state = {"transitions": [], "quiesced": False, "diagnostics": []}
    try:
        _check_prior_handoff(env)
        common = _common_stages(env, store, run_id, "boot")
        state["transitions"] = common["transitions"]
        (inputs, gate_checks, input_digests, approval,
         approval_sha) = _boot_prepare_cycle(
            env, store, run_id, common, backend)
        recheck_doc = _boot_perform_recheck(
            env, store, run_id, approval, "post-approval")
        common["transition"]("RECHECK_OK",
                             approval_digest=approval_sha,
                             approval_remaining_s=recheck_doc[
                                 "approval_remaining_s"])
        countdown_seconds = _countdown(
            env, run_id, approval, common["boot_sha16"])
        recheck_doc = _boot_perform_recheck(
            env, store, run_id, approval, "post-countdown")
        tx = _boot_build_tx(
            run_id, common, approval, approval_sha, input_digests,
            inputs, store, countdown_seconds)
        proof = backend.quiesce_hardware(tx)
        state["quiesced"] = True
        if (not isinstance(proof, dict)
                or proof.get("adsp_offline") is not True):
            raise RunAbort("quiesce_failed")
        tx["quiesce_proof"] = proof
        store.write_json("quiesce-proof.json", proof)
        store.append_event("quiesce_hardware", {
            "ok": True,
            "wakefulness": (proof.get("screen_off_before_jump") or {}).get(
                "wakefulness"),
            "mdss": (proof.get("screen_off_before_jump") or {}).get(
                "mdss_mdp_runtime"),
            "adsp_offline": proof.get("adsp_offline"),
            "adsp_recovery_disabled": proof.get("adsp_recovery_disabled"),
        })
        current_boot = env.current_boot_sha16()
        if current_boot != common["boot_sha16"]:
            raise RunAbort("boot_changed_after_quiesce")
        _boot_write_intent(
            env, store, run_id, common, approval, approval_sha,
            input_digests, countdown_seconds, backend)
        handoff_outcome = _boot_invoke_handoff(backend, tx, store)
        if (isinstance(handoff_outcome, dict)
                and handoff_outcome.get("ok") is not True):
            _boot_recover_after_handoff(
                env, store, backend, tx, handoff_outcome)
        ok = _boot_finalize_success(
            env, store, run_id, common["transitions"], gate_checks,
            recheck_doc, countdown_seconds, handoff_outcome)
        return 0 if ok else 2
    except Exception as exc:
        return _boot_handle_error(
            env, store, run_id, exc, common, state, backend, tx)
    finally:
        lock.release()


def _latest_run_dir(env):
    if not env.runs_dir.is_dir():
        return None
    dirs = [p for p in env.runs_dir.iterdir() if p.is_dir()]
    if not dirs:
        return None
    dirs.sort(key=lambda p: (p.stat().st_mtime, p.name), reverse=True)
    return dirs[0]


def _run_status(env, args):
    active = None
    active_error = None
    try:
        active = receipts.read_active_run(env.state_dir)
    except receipts.ReceiptError as exc:
        active_error = str(exc)
    latest = _latest_run_dir(env)
    doc = {
        "mode": "status",
        "ok": active_error is None,
        "root": str(env.root),
        "active_run": active,
        "active_run_error": active_error,
        "owner_lock_file": str(env.state_dir / "owner.lock"),
        "owner_lock_metadata": receipts.OwnerLock(
            env.state_dir / "owner.lock").read_metadata(),
        "latest_run_dir": str(latest) if latest else None,
        "handoff_intent_present": bool(
            latest and (latest / "handoff.intent").exists()),
    }
    _emit(env, json.dumps(doc, sort_keys=True, indent=2))
    return 0 if active_error is None else 2


def _run_last_report(env, args):
    latest = _latest_run_dir(env)
    if latest is None:
        _emit(env, json.dumps({"mode": "last-report", "found": False}))
        return 2
    try:
        store = receipts.ReceiptStore(latest)
        report = store.read_json("prepare-report.json", required=False)
        approval = store.read_json("approval.json", required=False)
        recheck = store.read_json("final-recheck.json", required=False)
        result = store.read_json("result.json", required=False)
        events = store.read_events()
    except receipts.ReceiptError as exc:
        _emit(env, json.dumps({"mode": "last-report", "found": True,
                               "ok": False, "error": str(exc),
                               "run_dir": str(latest)}))
        return 2
    summary = {
        "mode": "last-report",
        "found": True,
        "ok": True,
        "run_dir": str(latest),
        "prepare_report": ({
            key: report.get(key) for key in (
                "result", "install_rc", "entry_checks_pass",
                "entry_checks_rc", "published", "tables", "spans",
                "native_jump_attempted", "module_present_after",
                "post_boot_sha16", "error",
            ) if key in report
        } if report else None),
        "approval": ({
            key: approval.get(key) for key in (
                "run_id", "nonce", "stock_boot_sha16", "issued_wall",
                "expires_wall", "manual_return", "lifetime_s",
            ) if key in approval
        } if approval else None),
        "final_recheck": recheck,
        "result": result,
        "events_tail": events[-12:],
        "handoff_intent_present": (latest / "handoff.intent").exists(),
    }
    _emit(env, json.dumps(summary, sort_keys=True, indent=2))
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        prog="vivo-nopc-boot",
        description="Android-local No-PC boot preparation controller")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--dry-run", action="store_true",
                       help="read-only self check; zero writes, zero transition")
    group.add_argument("--provision-carrier", metavar="PKG_TAR",
                       help="provision the 64 MiB nopc-live carrier from a package")
    group.add_argument("--stage-only", action="store_true",
                       help="fresh preparation, four gates and clean recovery")
    group.add_argument("--boot", action="store_true",
                       help="full preflight, gates, approval, recheck, one handoff")
    group.add_argument("--status", action="store_true",
                       help="print current ownership/active-run status")
    group.add_argument("--last-report", action="store_true",
                       help="print the latest run receipts summary")
    parser.add_argument("--root", default=None,
                        help="controller persistent root (default /data/adb/vivo-native)")
    parser.add_argument("--release-dir", default=None)
    parser.add_argument("--manifest", default=None,
                        help="local release-manifest.json path with asset "
                             "SHA-256 pins (default: release-dir/"
                             "release-manifest.json when present)")
    parser.add_argument("--carrier", default=None)
    parser.add_argument("--carrier-descriptor", default=None)
    parser.add_argument("--run-id", default=None)
    parser.add_argument("--countdown-seconds", type=int, default=None)
    parser.add_argument("--diag-obs", action="store_true", default=False,
                        help="include Stage 1 live observation markers "
                             "(default off; production initrd unchanged)")
    parser.add_argument("--boot-six-cpus", action="store_true", default=False,
                        help="opt-in: append maxcpus=6 and restore CPU 6/7 in "
                             "Stage 1")
    parser.add_argument("--fatal-sig-diag", action="store_true", default=False,
                        help="opt-in: append print-fatal-signals=1 for early "
                             "PID 1 register capture")
    # Accepted for deploy/provision CLI compatibility; runtime derives its
    # own policy from the local environment.
    parser.add_argument("--profile", default=None,
                        help="device profile path (CLI compatibility)")
    parser.add_argument("--prepare-report", default=None,
                        help="prepare report path (CLI compatibility)")
    parser.add_argument("--boot-sha16", default=None,
                        help="expected boot sha16 (CLI compatibility)")
    parser.add_argument("--json", action="store_true",
                        help="emit JSON output (CLI compatibility)")
    parser.add_argument("--state-dir", default=None,
                        help="state directory override (CLI compatibility)")
    return parser


def build_env_from_args(args):
    env = Environment(
        root=args.root if args.root is not None else DEFAULT_ROOT,
        release_dir=(args.release_dir if args.release_dir is not None
                     else ((Path(args.root) / "releases" / "current")
                           if args.root is not None else None)),
        carrier_path=args.carrier,
        carrier_descriptor=args.carrier_descriptor,
        countdown_seconds=(args.countdown_seconds
                           if args.countdown_seconds is not None else 5),
        diag_obs=bool(getattr(args, "diag_obs", False)),
        boot_six_cpus=bool(getattr(args, "boot_six_cpus", False)),
        fatal_sig_diag=bool(getattr(args, "fatal_sig_diag", False)),
        manifest_path=getattr(args, "manifest", None),
    )
    return env


def run_cli(argv=None, env=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if env is None:
        env = build_env_from_args(args)
    else:
        if args.root is not None:
            env.root = Path(args.root)
            env.state_dir = env.root / "state"
            env.runs_dir = env.root / "runs"
        if args.release_dir is not None:
            env.release_dir = Path(args.release_dir)
            env._release_manifest_loaded = False
            env._release_manifest_cache = None
        if getattr(args, "manifest", None) is not None:
            env.manifest_path = Path(args.manifest)
            env._release_manifest_loaded = False
            env._release_manifest_cache = None
        if args.carrier is not None:
            env.carrier_path = Path(args.carrier)
        if args.carrier_descriptor is not None:
            env.carrier_descriptor = Path(args.carrier_descriptor)
        if args.countdown_seconds is not None:
            env.countdown_seconds = int(args.countdown_seconds)
        if getattr(args, "diag_obs", False):
            env.diag_obs = True
        if getattr(args, "boot_six_cpus", False):
            env.boot_six_cpus = True
        if getattr(args, "fatal_sig_diag", False):
            env.fatal_sig_diag = True
    if args.dry_run:
        return _run_dry(env, args)
    if args.provision_carrier:
        return _run_provision(env, args)
    if args.stage_only:
        return _run_stage_only(env, args)
    if args.boot:
        return _run_boot(env, args)
    if args.status:
        return _run_status(env, args)
    if args.last_report:
        return _run_last_report(env, args)
    return 2


def main(argv=None):
    return run_cli(argv)


if __name__ == "__main__":
    raise SystemExit(main())
