"""Device-agnostic four-gate staging runner.

This module performs only local, user-space staging and receipt operations.
It never flashes a partition, unlocks a bootloader, escalates privileges or
executes a kernel handoff by itself.  Every decision is driven by the loaded
``DeviceProfile`` and every safety check is fail-closed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path

from ..profile import DeviceProfile, ProfileError, load_profile
from . import gates, preflight, receipts
from .sysio import LocalSystem


class RunnerError(RuntimeError):
    def __init__(self, reason, details=None):
        super().__init__(reason)
        self.reason = reason
        self.details = details or {}


def _profile_sha256(profile):
    if profile.source and Path(profile.source).is_file():
        return hashlib.sha256(Path(profile.source).read_bytes()).hexdigest()
    body = json.dumps(profile.to_dict(), sort_keys=True,
                      separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(body).hexdigest()


REQUIRED_REAL_DIGEST_KEYS = tuple(receipts.INPUT_KEYS)


def _derived_digest(profile, profile_sha, key):
    seed = (profile.device_id + "|" + profile_sha + "|" + key).encode()
    return hashlib.sha256(seed).hexdigest()


def _canonical_report_sha(prepare_report):
    report_bytes = json.dumps(prepare_report, sort_keys=True,
                              separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(report_bytes).hexdigest()


def _is_hex64(value):
    return (isinstance(value, str)
            and re.fullmatch(r"[0-9a-f]{64}", value) is not None)


def _is_real_hex64(value):
    """Reject malformed digests and degenerate constant-char placeholders."""
    return _is_hex64(value) and len(set(value)) > 1


def compute_input_digests(profile, prepare_report, extra=None):
    """Bind approval to the profile, gate report and optional artifact digests.

    Missing artifact digests use deterministic derived placeholders so the
    approval envelope is structurally valid.  Placeholders are explicitly NOT
    accepted as real evidence for ``execution_ready`` (see
    ``resolve_real_digests``).
    """
    profile_sha = _profile_sha256(profile)
    report_sha = _canonical_report_sha(prepare_report)
    digests = {}
    for key in receipts.INPUT_KEYS:
        digests[key] = _derived_digest(profile, profile_sha, key)
    digests["prepare_report_sha256"] = report_sha
    if isinstance(extra, dict):
        for key, value in extra.items():
            if key not in receipts.INPUT_KEYS:
                continue
            if isinstance(value, bytes):
                candidate = hashlib.sha256(value).hexdigest()
            elif _is_hex64(value):
                candidate = value
            else:
                continue
            if key == "prepare_report_sha256":
                if candidate == report_sha:
                    digests[key] = candidate
                continue
            digests[key] = candidate
    return digests


def resolve_real_digests(profile, prepare_report, input_digests=None):
    """Return normalized approval digests plus missing real-asset digest keys.

    Every key in ``receipts.INPUT_KEYS`` must be a genuine, non-degenerate
    64-hex digest (not a derived placeholder, empty string, constant-char hex
    like all zeros, or mismatched prepare-report digest) for
    ``missing_real_digests`` to be empty and ``execution_ready`` to be True.
    """
    profile_sha = _profile_sha256(profile)
    report_sha = _canonical_report_sha(prepare_report)
    placeholders = {
        key: _derived_digest(profile, profile_sha, key)
        for key in receipts.INPUT_KEYS
    }
    base = compute_input_digests(profile, prepare_report)
    normalized = dict(base)
    supplied = input_digests if isinstance(input_digests, dict) else None
    missing = []
    for key in REQUIRED_REAL_DIGEST_KEYS:
        value = base.get(key) if supplied is None else supplied.get(key)
        if isinstance(value, bytes):
            value = hashlib.sha256(value).hexdigest()
        valid = _is_real_hex64(value)
        if valid and key == "prepare_report_sha256":
            valid = value == report_sha
        elif valid:
            valid = value != placeholders.get(key)
        if valid:
            normalized[key] = value
        else:
            normalized[key] = (report_sha if key == "prepare_report_sha256"
                               else placeholders.get(key, base.get(key)))
            missing.append(key)
    return normalized, missing


def validate_profile_and_policy(profile):
    policy = gates.policy_from_profile(profile)
    pre = profile.require("orchestrator.preflight")
    if len(pre["required_checks"]) != int(pre["required_passed"]):
        raise RunnerError("preflight_required_count_mismatch")
    if int(profile.require("orchestrator.timers").get("cutoff", 0)) <= 0:
        raise RunnerError("timer_invalid")
    return policy


def stage_only(system, profile, prepare_report, boot_sha16,
               state_dir, run_id=None, now_wall=None, now_mono=None,
               input_digests=None, write_receipts=True):
    """Run all fail-closed staging checks and persist sanitized receipts."""
    validate_profile_and_policy(profile)
    now_wall = time.time() if now_wall is None else float(now_wall)
    now_mono = time.monotonic() if now_mono is None else float(now_mono)
    run_id = run_id or ("run-" + os.urandom(6).hex())
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", run_id):
        raise RunnerError("run_id_invalid")

    gate_result = gates.evaluate_prepare_report(
        prepare_report, expected_boot_sha16=boot_sha16, profile=profile)
    if not gate_result.get("ok"):
        raise RunnerError("four_gate_failed",
                          {"failed": gate_result.get("failed", [])})

    pf_report = preflight.run_preflight(system, profile)
    try:
        preflight.assert_preflight_ok(pf_report, profile)
    except preflight.PreflightError as exc:
        raise RunnerError("preflight_failed",
                          {"missing": pf_report.get("missing", []),
                           "error": str(exc)})

    digests, missing_real_digests = resolve_real_digests(
        profile, prepare_report, input_digests)
    execution_ready = not missing_real_digests
    lifetime = float(profile.require("orchestrator.approval_lifetime_s"))
    timers = profile.timers
    try:
        approval = receipts.make_approval(
            run_id, boot_sha16, digests, now_wall, now_mono,
            lifetime=lifetime, timers=timers)
        verified = receipts.verify_approval(
            approval, boot_sha16, digests, now_wall, now_mono,
            timers=timers)
    except receipts.ApprovalError as exc:
        raise RunnerError("approval_failed", {"error": exc.reason})

    state_root = Path(state_dir or profile.require("orchestrator.state_root"))
    state_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    lock_path = state_root / "owner.lock"
    store = receipts.ReceiptStore(state_root / "runs" / run_id)
    stored = {}
    if write_receipts:
        lock = receipts.OwnerLock(lock_path)
        try:
            lock.acquire()
        except receipts.LockHeldError as exc:
            raise RunnerError("owner_lock_busy", {"error": str(exc)})
        try:
            stored["preflight"] = store.write_json(
                "preflight.json", pf_report)
            stored["gates"] = store.write_json(
                "gates.json", gate_result)
            store.write_json("approval.json", approval)
            stored["active"] = receipts.write_active_run(
                state_root, {
                    "schema": 1,
                    "run_id": run_id,
                    "device_id": profile.device_id,
                    "stage": "staged",
                    "stock_boot_sha16": boot_sha16,
                    "approval_digest": verified["digest"],
                    "execution_ready": execution_ready,
                    "missing_real_digests": missing_real_digests,
                    "device_actions": 0,
                })
            stored["report"] = store.write_json("stage-report.json", {
                "ok": True,
                "stage": "staged",
                "run_id": run_id,
                "device_id": profile.device_id,
                "boot_sha16": boot_sha16,
                "execution_ready": execution_ready,
                "missing_real_digests": missing_real_digests,
                "required_real_digests": list(REQUIRED_REAL_DIGEST_KEYS),
            })
            store.append_event("stage_only_pass", {
                "run_id": run_id,
                "device_id": profile.device_id,
                "boot_sha16": boot_sha16,
                "execution_ready": execution_ready,
                "missing_real_digests": missing_real_digests,
                "checks": dict(preflight_pass_summary(pf_report)),
            })
        finally:
            lock.release()

    return {
        "ok": True,
        "stage": "staged",
        "mode": "stage-only",
        "device_id": profile.device_id,
        "run_id": run_id,
        "boot_sha16": boot_sha16,
        "four_gate_checks": gate_result["checks"],
        "preflight_checks": pf_report["checks"],
        "preflight_passed": pf_report["passed_required"],
        "preflight_required": pf_report["required_total"],
        "approval": verified,
        "timers": timers,
        "state_dir": str(state_root),
        "receipts_written": bool(write_receipts),
        "execution_ready": execution_ready,
        "missing_real_digests": missing_real_digests,
        "required_real_digests": list(REQUIRED_REAL_DIGEST_KEYS),
        "device_actions": 0,
    }


def preflight_pass_summary(report):
    return {
        "passed": report.get("passed_required"),
        "required": report.get("required_total"),
        "missing": list(report.get("missing", [])),
    }


def dry_run(profile, run_id=None):
    """Return the declarative staging plan without touching any device."""
    policy = validate_profile_and_policy(profile)
    return {
        "ok": True,
        "mode": "dry-run",
        "device_id": profile.device_id,
        "model_ids": list(profile.model_ids),
        "run_id": run_id or "",
        "device_actions": 0,
        "gates": policy,
        "timers": profile.timers,
        "preflight_required": list(
            profile.require("orchestrator.preflight.required_checks")),
        "state_root": profile.require("orchestrator.state_root"),
        "storage": {
            "carrier_path": profile.require("orchestrator.storage.carrier_path"),
            "descriptor_path": profile.require(
                "orchestrator.storage.descriptor_path"),
        },
    }


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", default=os.environ.get("BML_PROFILE"),
                        help="path to device.yaml (or set BML_PROFILE)")
    parser.add_argument("--json", action="store_true",
                        help="emit one JSON object")
    parser.add_argument("--dry-run", action="store_true",
                        help="validate policy and print plan; zero device I/O")
    parser.add_argument("--stage-only", action="store_true",
                        help="validate four gates + preflight and write receipts")
    parser.add_argument("--prepare-report", default=None,
                        help="JSON file containing a prepare report")
    parser.add_argument("--boot-sha16", default=None,
                        help="expected 16-hex boot identity for same-boot gate")
    parser.add_argument("--state-dir", default=None)
    parser.add_argument("--run-id", default=None)
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.profile:
        parser.error("--profile or BML_PROFILE is required")
    try:
        profile = load_profile(args.profile)
    except ProfileError as exc:
        payload = {"ok": False, "error": "profile_invalid",
                   "reason": exc.reason}
        print(json.dumps(payload, sort_keys=True))
        return 2
    try:
        if args.dry_run or not args.stage_only:
            result = dry_run(profile, run_id=args.run_id)
        else:
            if not args.prepare_report:
                raise RunnerError("prepare_report_required")
            if not args.boot_sha16 or not re.fullmatch(
                    r"[0-9a-f]{16}", args.boot_sha16):
                raise RunnerError("boot_sha16_required")
            report = json.loads(
                Path(args.prepare_report).read_text(encoding="utf-8"))
            result = stage_only(
                LocalSystem(), profile, report, args.boot_sha16,
                args.state_dir, run_id=args.run_id)
    except (RunnerError, ProfileError, OSError, ValueError) as exc:
        result = {"ok": False, "error": type(exc).__name__,
                  "reason": getattr(exc, "reason", str(exc)),
                  "details": getattr(exc, "details", {})}
        if args.json:
            print(json.dumps(result, sort_keys=True))
        else:
            sys.stderr.write("runner: %s\n" % result["reason"])
        return 1
    if args.json:
        print(json.dumps(result, sort_keys=True))
    else:
        sys.stdout.write("BML_STAGE %s device=%s actions=%d\n" % (
            result.get("mode") or result.get("stage"),
            result.get("device_id"), result.get("device_actions", 0)))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
