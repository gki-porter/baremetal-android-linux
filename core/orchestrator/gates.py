"""Fail-closed four-gate validation for native handoff preparation reports.

The four hardware safety gates are:

1. ``kernel_first`` -- the kernel image span lies below the DTB span;
2. ``tables`` -- the page-table usage matches the calibrated profile value;
3. ``published`` -- the published entry count matches the profile baseline;
4. ``entry_checks`` -- the entry validation explicitly passed.

Additional fail-closed checks cover layout, result string, install return code,
prior-JUMP state, module cleanup and same-boot identity.  Any malformed input
returns a structured failure and never raises from ``evaluate_prepare_report``.
"""
from __future__ import annotations

import re


class GateError(RuntimeError):
    def __init__(self, reason, checks=None):
        super().__init__(reason)
        self.reason = reason
        self.checks = checks or {}


def _policy_defaults():
    return {
        "expected_tables_used": 5,
        "expected_published": 448,
        "expected_result": "prep-checks-ok",
        "expected_install_rc": 23130,
        "require_entry_checks": True,
        "require_same_boot": True,
    }


def policy_from_profile(profile):
    """Extract the declarative gate policy from a ``DeviceProfile``."""
    policy = _policy_defaults()
    if profile is not None:
        section = profile.require("orchestrator.gates")
        policy.update(section)
    return policy


def _hex_span(spans, key):
    if not isinstance(spans, dict) or key not in spans:
        raise GateError("missing_span:" + key)
    value = spans.get(key)
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise GateError("malformed_span:" + key)
    if isinstance(value, int):
        if value <= 0:
            raise GateError("span_not_positive:" + key)
        return value
    if not re.fullmatch(r"0x[0-9a-fA-F]+|[0-9a-fA-F]+", value):
        raise GateError("malformed_span:" + key)
    parsed = int(value, 16)
    if parsed <= 0:
        raise GateError("span_not_positive:" + key)
    return parsed


def evaluate_prepare_report(report, expected_boot_sha16=None, profile=None,
                            policy=None):
    """Return a structured evaluation; never raises on malformed input."""
    try:
        active_policy = _policy_defaults()
        if profile is not None:
            active_policy.update(policy_from_profile(profile))
        if policy is not None:
            active_policy.update(policy)
    except (GateError, ValueError, TypeError, KeyError) as exc:
        return {"ok": False, "checks": {}, "failed": ["bad_gate_policy"]}

    checks = {}
    failed = []
    try:
        if not isinstance(report, dict):
            raise GateError("report_not_object")
        spans = report.get("spans")
        if not isinstance(spans, dict):
            raise GateError("missing_or_bad_spans")
        kernel = _hex_span(spans, "kernel")
        initrd = _hex_span(spans, "initrd")
        dtb = _hex_span(spans, "dtb")
        checks["kernel_first"] = 0 < kernel < dtb
        checks["initrd_layout"] = 0 < initrd < dtb

        tables = report.get("tables")
        if not isinstance(tables, dict) or "used" not in tables:
            raise GateError("missing_tables_used")
        used = tables.get("used")
        expected_used = active_policy["expected_tables_used"]
        checks["tables"] = (
            not isinstance(used, bool)
            and used is not None
            and str(used) == str(expected_used))

        published = report.get("published")
        expected_published = active_policy["expected_published"]
        checks["published"] = (
            not isinstance(published, bool)
            and published is not None
            and str(published) == str(expected_published))

        if active_policy["require_entry_checks"]:
            checks["entry_checks"] = report.get("entry_checks_pass") is True
        else:
            checks["entry_checks"] = True

        checks["result"] = (
            report.get("result") == active_policy["expected_result"])
        install_rc = report.get("install_rc")
        checks["install_rc"] = (
            not isinstance(install_rc, bool)
            and install_rc is not None
            and str(install_rc) == str(active_policy["expected_install_rc"]))
        checks["prior_jump"] = report.get("native_jump_attempted") is False
        checks["cleanup"] = report.get("module_present_after") == "ABSENT"

        if active_policy["require_same_boot"] and expected_boot_sha16 is not None:
            post_boot = report.get("post_boot_sha16")
            checks["same_boot"] = (
                isinstance(post_boot, str)
                and re.fullmatch(r"[0-9a-f]{16}", post_boot) is not None
                and post_boot == expected_boot_sha16)
        else:
            checks["same_boot"] = True

        for name in (
                "kernel_first", "initrd_layout", "tables", "published",
                "entry_checks", "result", "install_rc", "prior_jump",
                "cleanup", "same_boot"):
            if not checks.get(name):
                failed.append(name)
        return {"ok": not failed, "checks": checks, "failed": failed}
    except GateError as exc:
        failed.append(exc.reason)
        return {"ok": False, "checks": checks, "failed": failed}
    except (TypeError, ValueError, KeyError) as exc:
        failed.append("malformed_report:" + type(exc).__name__)
        return {"ok": False, "checks": checks, "failed": failed}


def validate_prepare_report(report, expected_boot_sha16=None, profile=None,
                            policy=None):
    """Raise GateError unless every four-gate and cleanup condition holds."""
    result = evaluate_prepare_report(
        report, expected_boot_sha16=expected_boot_sha16,
        profile=profile, policy=policy)
    if not result["ok"]:
        reason = result["failed"][0] if result["failed"] else "gate_failed"
        raise GateError(reason, result)
    return result["checks"]
