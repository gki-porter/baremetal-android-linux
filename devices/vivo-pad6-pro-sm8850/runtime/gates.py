"""Fail-closed four-gate validation for Stage C preparation reports."""
from __future__ import annotations

import re


class GateError(RuntimeError):
    def __init__(self, reason, checks=None):
        super().__init__(reason)
        self.reason = reason
        self.checks = checks or {}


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


def evaluate_prepare_report(report, expected_boot_sha16=None):
    """Return a structured evaluation; never raises on malformed input."""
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
        if isinstance(used, bool) or used is None:
            checks["tables"] = False
        else:
            checks["tables"] = str(used) == "5"

        published = report.get("published")
        if isinstance(published, bool) or published is None:
            checks["published"] = False
        else:
            checks["published"] = str(published) == "448"

        checks["entry_checks"] = report.get("entry_checks_pass") is True
        checks["result"] = report.get("result") == "prep-checks-ok"

        install_rc = report.get("install_rc")
        if isinstance(install_rc, bool) or install_rc is None:
            checks["install_rc"] = False
        else:
            checks["install_rc"] = str(install_rc) == "23130"

        checks["prior_jump"] = report.get("native_jump_attempted") is False
        checks["cleanup"] = report.get("module_present_after") == "ABSENT"

        if expected_boot_sha16 is not None:
            post_boot = report.get("post_boot_sha16")
            checks["same_boot"] = (
                isinstance(post_boot, str)
                and re.fullmatch(r"[0-9a-f]{16}", post_boot) is not None
                and post_boot == expected_boot_sha16
            )
        else:
            checks["same_boot"] = True

        for name in (
            "kernel_first", "initrd_layout", "tables", "published",
            "entry_checks", "result", "install_rc", "prior_jump",
            "cleanup", "same_boot",
        ):
            if not checks.get(name):
                failed.append(name)
        return {
            "ok": not failed,
            "checks": checks,
            "failed": failed,
        }
    except GateError as exc:
        failed.append(exc.reason)
        return {"ok": False, "checks": checks, "failed": failed}
    except (TypeError, ValueError, KeyError) as exc:
        failed.append("malformed_report:" + type(exc).__name__)
        return {"ok": False, "checks": checks, "failed": failed}


def validate_prepare_report(report, expected_boot_sha16=None):
    """Raise GateError unless every four-gate and cleanup condition holds."""
    result = evaluate_prepare_report(report, expected_boot_sha16)
    if not result["ok"]:
        reason = result["failed"][0] if result["failed"] else "gate_failed"
        raise GateError(reason, result)
    return result["checks"]
