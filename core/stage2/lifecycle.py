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
"""Stage 2 plan assembly, live supervision loop and safe-return handoff."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import time

from core.diagnostics import record_diagnostic

from .common import (
    BOOT_SHA_RE,
    KDE_ROOT,
    PMIC_POWER_MARKERS,
    POWER_KEY_ARM_RETRY_INTERVAL,
    POWER_KEY_SCAN_INTERVAL,
    PROFILE_REL,
    REQUIRED_SESSION_ROLES,
    RUN_MARKER_RE,
    RUNTIME_DIR,
    SAFE_RETURN_MEMBER,
    SAFE_RETURN_STAGED_IN,
    SCHEMA,
    THERMAL_INVALID_LIMIT,
    THERMAL_SAMPLE_INTERVAL,
    Stage2Error,
    _atomic_json,
    _effective_timers,
    _load_launch,
    _require,
    _run_command,
    _sha256_file,
    _boot_sha16,
    _uptime,
    HEX64_RE,
)
from .mounts import (
    _unmount_owned,
    apply_mount_plan,
    build_mount_plan,
    probe_dev_nodes,
    repair_dev_nodes,
)
from .services import (
    _resolve_python_in_chroot,
    _select_preload,
    _service_plan,
    _session_env,
    _session_plan,
    _start_audio,
    _start_bridges,
    _start_connectivity,
    _start_dynfreq,
    _start_sensors,
    _start_session,
    _teardown_plan,
)
from .staging import (
    apply_wall_clock,
    build_clock_plan,
    stage_runtime_files,
    stage_runtime_plan,
)


def _load_helpers(package_root):
    package_root = str(Path(package_root))
    if package_root not in sys.path:
        sys.path.insert(0, package_root)
    from core.profile import load_profile
    from core.power import powerkey_screen_fix, touch_inhibit_fix
    from core.thermal import thermal_guard_fix
    profile_path = Path(package_root) / PROFILE_REL
    profile = load_profile(str(profile_path))
    touch_inhibit_fix.configure_from_profile(profile)
    powerkey_screen_fix.configure_from_profile(profile)
    thermal_guard_fix.configure_from_profile(profile)
    return {
        "profile": profile,
        "powerkey": powerkey_screen_fix,
        "touch": touch_inhibit_fix,
        "thermal": thermal_guard_fix,
    }


def _read_battery_temp_c():
    for path in ("/sys/class/power_supply/battery/temp",
                 "/sys/class/power_supply/battery/batt_temp"):
        try:
            raw = Path(path).read_text(encoding="ascii").strip()
            return int(raw) / 10.0
        except (OSError, ValueError):
            continue
    return None


def _write_heartbeat(kde_root, document):
    try:
        _atomic_json(RUNTIME_DIR / "stage2-heartbeat.json", document)
    except (OSError, Stage2Error):
        pass
    try:
        kde_runtime = Path(kde_root) / "run" / "baremetal-linux"
        if kde_runtime.is_dir():
            _atomic_json(kde_runtime / "stage2-heartbeat.json", document)
    except (OSError, Stage2Error):
        pass


def _return_requested():
    for path in (
            RUNTIME_DIR / "return-requested",
            KDE_ROOT / "run" / "baremetal-linux" / "return-requested"):
        try:
            info = os.lstat(path)
        except OSError:
            continue
        if stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
            return True
    return False


def _stop_children(children, timeout=3.0):
    for role in list(children):
        child = children[role]
        if child.alive():
            try:
                os.killpg(child.process.pid, signal.SIGTERM)
            except OSError:
                try:
                    child.process.terminate()
                except OSError:
                    pass
    deadline = time.monotonic() + timeout
    for role in list(children):
        child = children[role]
        remaining = deadline - time.monotonic()
        if child.alive() and remaining > 0:
            try:
                child.process.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                pass
    for role in list(children):
        child = children[role]
        if child.alive():
            try:
                os.killpg(child.process.pid, signal.SIGKILL)
            except OSError:
                try:
                    child.process.kill()
                except OSError:
                    pass
    for role in list(children):
        child = children[role]
        try:
            child.process.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            pass
    return {role: child.returncode() for role, child in children.items()}


def _persist_return_reason(package_root, reason, boot_pin, run_marker,
                           safety_status=None):
    try:
        _load_helpers(package_root)
        teardown = __import__(
            "core.handoff.teardown_return_fix", fromlist=["*"])

        class _Ops:
            @staticmethod
            def clock():
                return _uptime()

        class _Window:
            pass

        window = _Window()
        window.ops = _Ops()
        window.boot_pin = boot_pin or ""
        window.marker = run_marker or "manual"
        window.return_evidence = True
        window.return_reason_dir = RUNTIME_DIR
        window.persistent_home = Path("/root")
        window.pmsg_path = Path("/dev/pmsg0")
        window.safety_status = safety_status or {}
        window.kde = KDE_ROOT
        record = teardown.persist_return_reason(window, reason)
        return {"ok": True, "record": record}
    except Exception as exc:
        diagnostic = record_diagnostic(
            None, "safe_return", "persist_return_reason", exc)
        return {"ok": False, "error": type(exc).__name__,
                "diagnostic": diagnostic}


def _write_return_intent(reason, boot_pin, run_marker, detail):
    document = {
        "schema": 1,
        "kind": "bml-stage2-return-intent",
        "reason": reason,
        "boot_sha16": boot_pin or "",
        "run_marker": run_marker or "manual",
        "up": round(_uptime(), 3),
        "detail": detail,
    }
    try:
        _atomic_json(RUNTIME_DIR / "return-intent.json", document)
        return True
    except (OSError, Stage2Error):
        return False


def _safe_return_pin(package_root):
    pins_path = Path(package_root) / "PACKAGE-PINS.json"
    try:
        info = os.lstat(pins_path)
    except OSError:
        return None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        return None
    try:
        pins = json.loads(pins_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    if not isinstance(pins, dict):
        return None
    pin = pins.get(SAFE_RETURN_MEMBER)
    if (not isinstance(pin, str)
            or HEX64_RE.fullmatch(pin) is None):
        return None
    return pin


def _safe_return_candidates(package_root, kde_root):
    package_root = Path(package_root)
    return (
        Path(kde_root) / SAFE_RETURN_STAGED_IN.lstrip("/"),
        package_root / SAFE_RETURN_MEMBER,
        package_root / "bml-package" / SAFE_RETURN_MEMBER,
        Path("/usr/local/bin/safe-return-android"),
        Path("/usr/local/bin/baremetal-safe-return.sh"),
    )


def _invoke_safe_return_candidate(candidate, pin, errors):
    try:
        info = os.lstat(candidate)
    except OSError:
        return None
    if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
        errors.append("safe_return_not_regular")
        return None
    if info.st_size <= 0:
        errors.append("safe_return_empty")
        return None
    if pin is not None:
        try:
            digest = _sha256_file(candidate)
        except OSError:
            errors.append("safe_return_unreadable")
            return None
        if digest != pin:
            errors.append("safe_return_pin_mismatch")
            return None
    done = _run_command([str(candidate)], timeout=30)
    return {"status": "invoked", "path": str(candidate),
            "returncode": done.returncode}


def _invoke_safe_return(package_root, kde_root):
    pin = _safe_return_pin(package_root)
    candidates = _safe_return_candidates(package_root, kde_root)
    if pin is not None:
        candidates = candidates[:3]
    errors = []
    for candidate in candidates:
        result = _invoke_safe_return_candidate(candidate, pin, errors)
        if result is not None:
            return result
    if errors:
        return {"status": "error", "reason": errors[0]}
    return {"status": "not_present"}


def _ordered_power_rows(rows):
    """Order PMIC power-key nodes before any other KEY_POWER node."""
    def key(row):
        name = (row.get("name") or "").lower()
        return (0 if "pwrkey" in name else 1, str(row.get("event") or ""))
    return sorted(
        (dict(row) for row in rows
         if isinstance(row, dict) and row.get("event")), key=key)


def _power_key_node_readable(row):
    """Return whether a power-key event node exists and is readable now."""
    path = row.get("event") if isinstance(row, dict) else None
    if not isinstance(path, str) or not path:
        return False
    try:
        return os.path.exists(path) and os.access(path, os.R_OK)
    except OSError:
        return False


def _discover_power_key_rows(powerkey, state, rows, now_mono):
    has_pmic = any(
        any(marker in (row.get("name") or "").lower()
            for marker in PMIC_POWER_MARKERS)
        for row in rows)
    next_scan = state.get("next_scan", 0.0)
    due = (not isinstance(next_scan, (int, float))
           or now_mono >= next_scan)
    if not (due and (not rows or not has_pmic)):
        return rows
    state["next_scan"] = now_mono + POWER_KEY_SCAN_INTERVAL
    try:
        fresh = powerkey.discover_power_keys()
    except (OSError, ValueError, TypeError) as exc:
        record_diagnostic(state.setdefault("diagnostics", []),
                          "powerkey", "discover_power_keys", exc)
        fresh = []
    merged = {row["event"]: row for row in rows}
    for row in fresh if isinstance(fresh, (list, tuple)) else ():
        if isinstance(row, dict) and row.get("event"):
            merged[row["event"]] = dict(row)
    if merged:
        return _ordered_power_rows(merged.values())
    return rows


def _arm_power_key_rows(keys, rows, state, now_mono, node_readable=None):
    armed = getattr(keys, "armed_events", None)
    if isinstance(armed, (list, tuple, set, frozenset)):
        armed_set = set(armed)
        unarmed = [row for row in rows if row.get("event") not in armed_set]
    else:
        unarmed = [] if getattr(keys, "fds", None) else list(rows)
    arm_due = now_mono >= state.get("next_arm", 0.0)
    if node_readable is None:
        node_readable = _power_key_node_readable
    if rows and unarmed and arm_due:
        state["arm_attempted"] = True
        state["next_arm"] = now_mono + POWER_KEY_ARM_RETRY_INTERVAL
        try:
            keys.arm([
                dict(row, readable=node_readable(row))
                for row in unarmed
            ])
        except (OSError, ValueError) as exc:
            record_diagnostic(state.setdefault("diagnostics", []),
                              "powerkey", "arm", exc)
            keys.arm_error = "power_key_arm_failed"
    elif not rows and not getattr(keys, "fds", None):
        keys.arm_error = "power_key_event_missing"
    elif (getattr(keys, "fds", None)
          and getattr(keys, "arm_error", None)
          == "power_key_event_missing"):
        keys.arm_error = None
    return rows


def _power_key_snapshot(powerkey, keys, state, now_mono,
                        node_readable=None):
    """Discover and arm late-arriving power-key nodes on a bounded cadence.

    Existing FDs are never closed or reopened: only newly discovered paths
    that are absent from ``keys.armed_events`` are handed to ``keys.arm``.
    Discovery is rate-limited to once per 10 s while the PMIC node is missing
    and arm attempts to once per 5 s.
    """
    cached = state.get("rows")
    rows = ([dict(row) for row in cached
             if isinstance(row, dict) and row.get("event")]
            if isinstance(cached, (list, tuple)) else [])
    rows = _discover_power_key_rows(powerkey, state, rows, now_mono)
    if rows:
        state["rows"] = rows
    return _arm_power_key_rows(
        keys, rows, state, now_mono, node_readable=node_readable)


def _thermal_unavailable_verdict(status, error=None, failures=0,
                                 return_required=False):
    """Explicit non-safe thermal verdict when no fresh sample exists."""
    return {
        "safe_to_continue": False,
        "return_required": bool(return_required),
        "reasons": [{"code": status}],
        "thermal": {
            "zones": [],
            "valid_zone_count": 0,
            "warning_zones": [],
            "critical_zones": [],
            "next_states": {},
        },
        "available": False,
        "fresh": False,
        "status": status,
        "error": error,
        "consecutive_failures": failures,
    }


def _thermal_verdict_fresh(verdict):
    """A verdict is fresh with a valid zone or an explicit critical verdict."""
    if not isinstance(verdict, dict):
        return False
    if verdict.get("return_required") is True:
        return True
    thermal = verdict.get("thermal")
    if not isinstance(thermal, dict):
        return False
    try:
        return int(thermal.get("valid_zone_count", 0)) > 0
    except (TypeError, ValueError):
        return False


def _safe_return_persist(records, fail, package_root, reason, boot_pin,
                         run_marker, safety_status):
    try:
        records["reason"] = _persist_return_reason(
            package_root, reason, boot_pin, run_marker, safety_status)
        if (not isinstance(records["reason"], dict)
                or records["reason"].get("ok") is not True):
            fail("persist_return_reason")
    except BaseException as exc:
        records["reason"] = {"ok": False, "error": type(exc).__name__}
        record_diagnostic(records["diagnostics"], "safe_return",
                          "persist_return_reason", exc)
        fail("persist_return_reason:" + type(exc).__name__)


def _safe_return_children(records, fail, children):
    try:
        records["children"] = _stop_children(children) if children else {}
    except BaseException as exc:
        records["children"] = {}
        record_diagnostic(records["diagnostics"], "safe_return",
                          "stop_children", exc)
        fail("stop_children:" + type(exc).__name__)


def _safe_return_powerkeys(records, fail, pkeys):
    if pkeys is None:
        return
    try:
        pkeys.close()
        records["powerkeys"] = "closed"
    except BaseException as exc:
        records["powerkeys"] = {"ok": False,
                                "error": type(exc).__name__}
        record_diagnostic(records["diagnostics"], "safe_return",
                          "powerkeys_close", exc)
        fail("powerkeys_close:" + type(exc).__name__)


def _safe_return_unmounts(records, fail, owned_mounts):
    try:
        records["unmounts"] = _unmount_owned(owned_mounts)
    except BaseException as exc:
        records["unmounts"] = [{"ok": False,
                                "error": type(exc).__name__}]
        record_diagnostic(records["diagnostics"], "safe_return",
                          "unmount_owned", exc)
        fail("unmounts:" + type(exc).__name__)
    for item in records.get("unmounts") or ():
        if isinstance(item, dict) and item.get("ok") is not True:
            fail("unmount:%s:%s" % (
                item.get("id"), item.get("reason")
                or item.get("error") or "failed"))


def _safe_return_release_mounts(records, fail):
    try:
        teardown = __import__(
            "core.handoff.teardown_return_fix", fromlist=["*"])
        records["return_mounts"] = teardown.release_return_mounts(
            type("W", (), {"kde": KDE_ROOT})())
        if (not isinstance(records["return_mounts"], dict)
                or records["return_mounts"].get("ok") is not True):
            fail("return_mounts")
    except BaseException as exc:
        records["return_mounts"] = {"ok": False,
                                    "error": type(exc).__name__}
        record_diagnostic(records["diagnostics"], "safe_return",
                          "release_return_mounts", exc)
        fail("return_mounts:" + type(exc).__name__)


def _safe_return_write_intent(records, fail, reason, boot_pin, run_marker):
    try:
        records["return_intent_written"] = _write_return_intent(
            reason, boot_pin, run_marker, {
                "children": list(records["children"].keys()),
                "unmounts": len(records["unmounts"]),
            })
        if records["return_intent_written"] is not True:
            records["warnings"].append("return_intent_not_written")
    except BaseException as exc:
        records["return_intent_written"] = False
        record_diagnostic(records["diagnostics"], "safe_return",
                          "write_return_intent", exc)
        fail("return_intent:" + type(exc).__name__)


def _safe_return_invoke(records, fail, package_root, kde_root):
    try:
        records["safe_return"] = _invoke_safe_return(
            package_root, kde_root)
    except BaseException as exc:
        records["safe_return"] = {"status": "error",
                                  "error": type(exc).__name__}
        record_diagnostic(records["diagnostics"], "safe_return",
                          "invoke_safe_return", exc)
        fail("safe_return_exception:" + type(exc).__name__)
    safe_return = records["safe_return"]
    if not isinstance(safe_return, dict):
        fail("safe_return_status")
    elif safe_return.get("status") == "invoked":
        returncode = safe_return.get("returncode")
        if returncode != 0:
            fail("safe_return_helper_rc:" + str(returncode))
    elif safe_return.get("status") == "not_present":
        fail("safe_return_helper_not_present")
    elif safe_return.get("status") == "error":
        fail("safe_return_status:" + str(
            safe_return.get("reason") or "error"))
    else:
        fail("safe_return_status")


def _safe_return(package_root, kde_root, reason, boot_pin, run_marker,
                 children, pkeys, owned_mounts, safety_status):
    """Best-effort teardown; ``ok`` is false on any failed cleanup phase."""
    records = {"ok": True, "failures": [], "warnings": [],
               "safety_status": safety_status, "diagnostics": []}

    def fail(code):
        records["failures"].append(str(code))
        records["ok"] = False

    _safe_return_persist(records, fail, package_root, reason, boot_pin,
                         run_marker, safety_status)
    _safe_return_children(records, fail, children)
    _safe_return_powerkeys(records, fail, pkeys)
    _safe_return_unmounts(records, fail, owned_mounts)
    _safe_return_release_mounts(records, fail)
    _safe_return_write_intent(records, fail, reason, boot_pin, run_marker)
    _safe_return_invoke(records, fail, package_root, kde_root)
    return records


def build_plan(package_root, mode, launch, run_marker=None,
               boot_sha16=None):
    package_root = Path(package_root)
    effective = _effective_timers(launch["timers"],
                                  launch["manual_return"])
    dev_plan = probe_dev_nodes()
    mount_plan = build_mount_plan()
    plan = {
        "schema": SCHEMA,
        "ok": True,
        "mode": mode,
        "host_only": True,
        "device_actions": 0,
        "live_test_passed": False,
        "activation_released": False,
        "platform": sys.platform,
        "package_root": str(package_root),
        "run_marker": run_marker or launch.get("run_marker"),
        "boot": {
            "boot_sha16": boot_sha16 or launch.get("boot_sha16"),
            "source": ("argument" if boot_sha16 else
                       ("launch_json" if launch.get("boot_sha16")
                        else "not_bound")),
        },
        "timers": {
            "profile": dict(launch["timers"]),
            "effective": effective,
            "manual_return": launch["manual_return"],
            "cutoff": effective["cutoff"],
            "session": effective["session"],
            "stable": effective["stable"],
            "soft": effective["soft"],
            "hard": effective["hard"],
        },
        "clock_timezone": build_clock_plan(launch),
        "dev_nodes": dev_plan,
        "mounts": mount_plan,
        "runtime_staging": stage_runtime_plan(package_root),
        "services": _service_plan(package_root),
        "session": _session_plan(package_root),
        "teardown": _teardown_plan(),
        "steps": [
            "verify_launch_record",
            "probe_dev_nodes",
            "repair_dev_nodes",
            "mount_persistent_ext4",
            "mount_overlayfs",
            "mount_ext4_home_bind",
            "seed_wall_clock",
            "seed_timezone_asia_shanghai",
            "stage_runtime_helpers",
            "start_audio_pipewire_and_mic_bridge",
            "start_wcf_wifi_and_8m_bluetooth",
            "start_hexagonrpcd_sensors",
            "start_dynfreq_daemon",
            "arm_powerkey_touch_inhibit_thermal_guard",
            "launch_kwin_wayland_plasmashell_ime",
            "supervise_session_and_safety_timers",
            "teardown_return_fix_safe_return",
        ],
    }
    return plan


def _dep(ctx, name, default):
    return ctx.get("deps", {}).get(name, default)


def _live_preflight(args, package_root, deps=None):
    _require(sys.platform.startswith("linux"), "linux_only")
    _require(os.geteuid() == 0, "root_required")
    machine = os.uname().machine.lower() if hasattr(os, "uname") else ""
    _require(machine in ("aarch64", "arm64"), "arm64_required")
    launch = _load_launch(args.launch_json, args.manual_return)
    boot_pin = _boot_sha16()
    _require(boot_pin is not None, "boot_id_invalid")
    if args.boot_sha16 is not None:
        _require(args.boot_sha16 == boot_pin, "boot_sha16_mismatch")
    if launch["boot_sha16"] is not None:
        _require(launch["boot_sha16"] == boot_pin, "launch_boot_sha16_mismatch")
    run_marker = args.run_marker or launch["run_marker"] or "manual"
    _require(RUN_MARKER_RE.fullmatch(run_marker) is not None, "run_marker")
    timers = _effective_timers(launch["timers"], launch["manual_return"])
    RUNTIME_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        os.chmod(RUNTIME_DIR, 0o700)
    except OSError:
        pass
    status = {
        "schema": 1,
        "kind": "bml-stage2-live",
        "run_marker": run_marker,
        "boot_sha16": boot_pin,
        "manual_return": launch["manual_return"],
        "started_up": round(_uptime(), 3),
        "ok": False,
        "reason": None,
    }
    return {
        "args": args,
        "package_root": package_root,
        "deps": dict(deps or ()),
        "launch": launch,
        "boot_pin": boot_pin,
        "run_marker": run_marker,
        "timers": timers,
        "status": status,
        "children": {},
        "pkeys": None,
        "tg": None,
        "owned_mounts": [],
        "reason": "stage2_failure",
        "detail": {},
        "run_ok": False,
        "thermal_state": _thermal_unavailable_verdict("not_initialized"),
        "power_state": {"rows": [], "next_scan": 0.0, "next_arm": 0.0,
                        "arm_attempted": False},
        "phase": "preflight",
    }


def _live_mount_phase(ctx):
    detail = ctx["detail"]
    ctx["phase"] = "boot_check"
    _require(_dep(ctx, "_boot_sha16", _boot_sha16)() == ctx["boot_pin"],
             "boot_changed")
    ctx["phase"] = "repair_dev_nodes"
    detail["dev_nodes"] = _dep(ctx, "repair_dev_nodes", repair_dev_nodes)()
    ctx["phase"] = "mount_plan"
    mount_plan = _dep(ctx, "build_mount_plan", build_mount_plan)()
    mount_result = _dep(ctx, "apply_mount_plan", apply_mount_plan)(
        mount_plan)
    ctx["owned_mounts"] = list(mount_result.get("owned_mounts", []))
    detail["mounts"] = mount_result
    mount_failures = [
        str(op.get("reason") or op.get("current") or "unknown")
        for op in mount_result.get("operations", ())
        if isinstance(op, dict) and op.get("ok") is False
    ]
    if mount_failures:
        detail["mount_failure"] = mount_failures[0]
    detail["mount_failures"] = mount_failures
    _require(mount_result.get("ok") is True, "mount_plan_failed")


def _live_services_phase(ctx):
    detail = ctx["detail"]
    launch = ctx["launch"]
    package_root = ctx["package_root"]
    kde_root = _dep(ctx, "KDE_ROOT", KDE_ROOT)
    ctx["phase"] = "wall_clock"
    detail["clock"] = _dep(ctx, "apply_wall_clock", apply_wall_clock)(
        launch["host_epoch_utc"])
    ctx["phase"] = "runtime_staging"
    detail["staging"] = _dep(ctx, "stage_runtime_files", stage_runtime_files)(
        package_root)
    ctx["phase"] = "load_helpers"
    helpers = _dep(ctx, "_load_helpers", _load_helpers)(package_root)
    ctx["helpers"] = helpers
    ctx["profile"] = helpers["profile"]
    ctx["phase"] = "chroot_python"
    python_bin = _dep(ctx, "_resolve_python_in_chroot",
                      _resolve_python_in_chroot)(kde_root)
    ctx["python_bin"] = python_bin
    _require(python_bin is not None, "chroot_python_missing")
    preload = _dep(ctx, "_select_preload", _select_preload)(kde_root)
    session_env = _dep(ctx, "_session_env", _session_env)(kde_root, preload)
    ctx["session_env"] = session_env
    ctx["phase"] = "start_audio"
    detail["audio"] = _dep(ctx, "_start_audio", _start_audio)(
        kde_root, python_bin, session_env, ctx["children"])
    ctx["phase"] = "start_connectivity"
    detail["connectivity"] = _dep(
        ctx, "_start_connectivity", _start_connectivity)(
        kde_root, session_env, ctx["children"])
    ctx["phase"] = "start_sensors"
    detail["sensors"] = _dep(ctx, "_start_sensors", _start_sensors)(
        kde_root, session_env, ctx["children"])
    ctx["phase"] = "start_dynfreq"
    detail["dynfreq"] = _dep(ctx, "_start_dynfreq", _start_dynfreq)(
        kde_root, python_bin, session_env, ctx["children"])
    ctx["phase"] = "start_bridges"
    detail["bridges"] = _dep(ctx, "_start_bridges", _start_bridges)(
        kde_root, session_env, ctx["children"])


def _live_arm_phase(ctx):
    detail = ctx["detail"]
    helpers = ctx["helpers"]
    kde_root = _dep(ctx, "KDE_ROOT", KDE_ROOT)
    ctx["phase"] = "arm_powerkeys"
    powerkey = helpers["powerkey"]
    thermal = helpers["thermal"]
    ctx["powerkey"] = powerkey
    ctx["thermal"] = thermal
    try:
        keys_found = powerkey.discover_power_keys()
        dpms = powerkey.DpmsControl(kde_root)
        pkeys = powerkey.PowerKeys(
            keys_found, allow_empty=True, dpms=dpms)
        pkeys.activate()
        ctx["pkeys"] = pkeys
        ctx["power_state"]["rows"] = [
            dict(row) for row in keys_found
            if isinstance(row, dict) and row.get("event")]
        ctx["power_state"]["next_scan"] = 0.0
        ctx["power_state"]["next_arm"] = 0.0
        detail["powerkeys"] = {
            "armed_events": list(getattr(pkeys, "armed_events", [])),
            "active": bool(getattr(pkeys, "fds", [])),
        }
    except (OSError, ValueError) as exc:
        ctx["pkeys"] = None
        detail["powerkeys"] = {
            "active": False, "error": type(exc).__name__}
        record_diagnostic(detail.setdefault("diagnostics", []),
                          "arm_powerkeys", "initialize", exc)
    ctx["phase"] = "initialize_thermal"
    try:
        tg = thermal.ThermalGuard(ctx["profile"])
        ctx["tg"] = tg
        detail["thermal"] = {"status": "initialized", "fresh": False}
    except (OSError, ValueError) as exc:
        ctx["tg"] = None
        detail["thermal"] = {
            "status": "init_failed", "fresh": False,
            "error": type(exc).__name__}
        record_diagnostic(detail.setdefault("diagnostics", []),
                          "initialize_thermal", "ThermalGuard", exc)
        ctx["thermal_state"] = _thermal_unavailable_verdict(
            "thermal_guard_unavailable", error=type(exc).__name__,
            failures=0, return_required=True)
        raise Stage2Error("thermal_guard_unavailable") from None
    ctx["phase"] = "start_session"
    detail["session"] = _dep(ctx, "_start_session", _start_session)(
        kde_root, ctx["python_bin"], ctx["session_env"], ctx["children"])
    ctx["started_mono"] = time.monotonic()
    ctx["started_up"] = _dep(ctx, "_uptime", _uptime)()
    ctx["last_thermal"] = 0.0
    ctx["thermal_failures"] = 0
    ctx["missing_ticks"] = 0


def _live_check_boot_and_return(ctx):
    if _dep(ctx, "_boot_sha16", _boot_sha16)() != ctx["boot_pin"]:
        ctx["detail"]["failure"] = "boot_changed"
        return "stage2_failure"
    if _dep(ctx, "_return_requested", _return_requested)():
        return "local_return_request"
    return None


def _live_powerkey_tick(ctx, now_mono):
    pkeys = ctx["pkeys"]
    if pkeys is None:
        return None
    detail = ctx["detail"]
    try:
        rows = _dep(ctx, "_power_key_snapshot", _power_key_snapshot)(
            ctx["powerkey"], pkeys, ctx["power_state"], now_mono)
        detail["powerkeys"] = {
            "armed_events": list(getattr(pkeys, "armed_events", [])),
            "active": bool(getattr(pkeys, "fds", [])),
            "discovered_events": [row.get("event") for row in rows],
            "arm_attempted": bool(ctx["power_state"].get("arm_attempted")),
            "arm_error": getattr(pkeys, "arm_error", None),
        }
    except (OSError, ValueError, TypeError) as exc:
        detail["powerkey_scan_error"] = type(exc).__name__
        record_diagnostic(detail.setdefault("diagnostics", []),
                          "supervise_powerkey", "scan", exc)
    try:
        held = pkeys.seconds(now_mono)
    except (OSError, ValueError) as exc:
        detail["powerkey_error"] = type(exc).__name__
        record_diagnostic(detail.setdefault("diagnostics", []),
                          "supervise_powerkey", "seconds", exc)
        held = 0.0
    if held >= 3.0:
        return "power_long_press"
    return None


def _live_record_thermal_success(ctx, up, verdict):
    ctx["thermal_failures"] = 0
    thermal_state = dict(verdict)
    thermal_state["fresh"] = True
    thermal_state["status"] = "ok"
    thermal_state["sampled_up"] = round(up, 3)
    ctx["thermal_state"] = thermal_state
    thermal_block = thermal_state.get("thermal")
    ctx["detail"]["thermal"] = {
        "status": "ok",
        "fresh": True,
        "valid_zone_count": (
            thermal_block.get("valid_zone_count", 0)
            if isinstance(thermal_block, dict) else 0),
        "safe_to_continue": thermal_state.get("safe_to_continue"),
        "return_required": thermal_state.get("return_required"),
    }


def _live_record_thermal_failure(ctx, exc):
    ctx["thermal_failures"] += 1
    failures = ctx["thermal_failures"]
    ctx["thermal_state"] = _thermal_unavailable_verdict(
        "thermal_telemetry_missing", error=type(exc).__name__,
        failures=failures,
        return_required=failures >= THERMAL_INVALID_LIMIT)
    ctx["detail"]["thermal"] = {
        "status": "sample_failed",
        "fresh": False,
        "error": type(exc).__name__,
        "consecutive_failures": failures,
        "return_required": failures >= THERMAL_INVALID_LIMIT,
    }
    record_diagnostic(ctx["detail"].setdefault("diagnostics", []),
                      "supervise_thermal", "sample", exc)
    return "thermal_telemetry_missing" if failures >= THERMAL_INVALID_LIMIT \
        else None


def _live_thermal_tick(ctx, now_mono, up):
    tg = ctx["tg"]
    if tg is None or now_mono - ctx["last_thermal"] < THERMAL_SAMPLE_INTERVAL:
        return None
    ctx["last_thermal"] = now_mono
    try:
        zones = ctx["thermal"].scan_thermal_zones()
        verdict = tg.sample(
            zones, _dep(ctx, "_read_battery_temp_c", _read_battery_temp_c)())
        if not _thermal_verdict_fresh(verdict):
            raise ValueError("thermal_no_valid_zones")
        _live_record_thermal_success(ctx, up, verdict)
    except (OSError, ValueError, TypeError) as exc:
        reason = _live_record_thermal_failure(ctx, exc)
        if reason is not None:
            return reason
    if (ctx["thermal_failures"] == 0
            and ctx["thermal_state"].get("return_required") is True):
        return "thermal_zone_critical"
    return None


def _live_session_health(ctx):
    required_alive = True
    for role in REQUIRED_SESSION_ROLES:
        child = ctx["children"].get(role)
        if child is None or not child.alive():
            required_alive = False
            break
    if not required_alive:
        ctx["missing_ticks"] += 1
        if ctx["missing_ticks"] >= 10:
            ctx["detail"]["failure"] = "required_session_role_dead"
            return "stage2_failure"
    else:
        ctx["missing_ticks"] = 0
    return None


def _live_timer_reason(ctx, up):
    timers = ctx["timers"]
    if not ctx["launch"]["manual_return"]:
        if up >= timers["cutoff"]:
            return "debug_cutoff"
        if up >= timers["session"]:
            return "debug_cutoff"
    elif up >= timers["manual_hard"]:
        return "session_complete"
    return None


def _live_write_heartbeat(ctx, now_mono, up):
    children = ctx["children"]
    pkeys = ctx["pkeys"]
    thermal_state = ctx["thermal_state"]
    timers = ctx["timers"]
    _dep(ctx, "_write_heartbeat", _write_heartbeat)(
        _dep(ctx, "KDE_ROOT", KDE_ROOT), {
        "schema": 1,
        "run_marker": ctx["run_marker"],
        "boot_sha16": ctx["boot_pin"],
        "up": round(up, 3),
        "elapsed": round(now_mono - ctx["started_mono"], 3),
        "manual_return": ctx["launch"]["manual_return"],
        "required_roles": {
            role: (children.get(role) is not None
                   and children[role].alive())
            for role in REQUIRED_SESSION_ROLES
        },
        "thermal": {
            "safe_to_continue": thermal_state.get("safe_to_continue"),
            "return_required": thermal_state.get("return_required"),
            "fresh": thermal_state.get("fresh"),
            "status": thermal_state.get("status"),
        },
        "powerkeys_active": bool(
            pkeys is not None and getattr(pkeys, "fds", None)),
        "powerkeys_armed": list(
            getattr(pkeys, "armed_events", []))
        if pkeys is not None else [],
        "next_cutoff_up": timers["cutoff"],
        "started_up": round(ctx["started_up"], 3),
    })


def _live_supervise(ctx):
    ctx["phase"] = "supervise"
    while True:
        now_mono = time.monotonic()
        up = _dep(ctx, "_uptime", _uptime)()
        ctx["phase"] = "supervise_boot_check"
        reason = _live_check_boot_and_return(ctx)
        if reason is None:
            ctx["phase"] = "supervise_powerkey"
            reason = _live_powerkey_tick(ctx, now_mono)
        if reason is None:
            ctx["phase"] = "supervise_thermal"
            reason = _live_thermal_tick(ctx, now_mono, up)
        if reason is None:
            ctx["phase"] = "supervise_session"
            reason = _live_session_health(ctx)
        if reason is None:
            ctx["phase"] = "supervise_timers"
            reason = _live_timer_reason(ctx, up)
        if reason is not None:
            ctx["reason"] = reason
            break
        ctx["phase"] = "supervise_heartbeat"
        _live_write_heartbeat(ctx, now_mono, up)
        time.sleep(0.5)
    ctx["run_ok"] = ctx["reason"] in (
        "debug_cutoff", "local_return_request", "session_complete")
    ctx["status"]["reason"] = ctx["reason"]


def _live_record_failure(ctx, exc):
    detail = ctx["detail"]
    phase = ctx.get("phase") or "startup"
    detail["phase"] = phase
    detail["exception_type"] = type(exc).__name__
    diagnostic = record_diagnostic(
        detail.setdefault("diagnostics", []), phase, "run_live", exc)
    detail["exception"] = diagnostic
    if isinstance(exc, Stage2Error):
        reason = exc.reason
        detail["error"] = reason
    else:
        reason = "stage2_failure"
        detail["error"] = "stage2_failure:%s:%s" % (
            phase, type(exc).__name__)
    ctx["reason"] = reason
    ctx["run_ok"] = False
    ctx["status"]["reason"] = reason


def _live_finalize(ctx):
    detail = ctx["detail"]
    try:
        detail["teardown"] = _dep(ctx, "_safe_return", _safe_return)(
            ctx["package_root"], _dep(ctx, "KDE_ROOT", KDE_ROOT),
            ctx["reason"], ctx["boot_pin"],
            ctx["run_marker"], ctx["children"], ctx["pkeys"],
            ctx["owned_mounts"], ctx["thermal_state"])
    except BaseException as exc:
        diagnostic = record_diagnostic(
            detail.setdefault("diagnostics", []), "teardown",
            "safe_return", exc)
        detail["teardown"] = {
            "ok": False,
            "failures": ["teardown_exception:" + type(exc).__name__],
            "error": type(exc).__name__,
            "diagnostics": [diagnostic]}
    teardown = detail.get("teardown")
    teardown_ok = (isinstance(teardown, dict)
                   and teardown.get("ok") is True)
    status = ctx["status"]
    status["teardown_ok"] = teardown_ok
    if not teardown_ok:
        failures = []
        if isinstance(teardown, dict):
            failures = [str(item) for item in
                        (teardown.get("failures") or [])]
        if not failures:
            failures = [str(
                (teardown or {}).get("error") or "teardown_failed")]
        status["teardown_failures"] = failures
        status["failure"] = "teardown_failed"
        detail["teardown_failure"] = "teardown_failed"
        detail.setdefault("failure", "teardown_failed")
    status["ok"] = bool(ctx["run_ok"] and teardown_ok)
    status["finished_up"] = round(_dep(ctx, "_uptime", _uptime)(), 3)
    status["detail"] = detail
    try:
        _atomic_json(
            _dep(ctx, "RUNTIME_DIR", RUNTIME_DIR) / "stage2-status.json",
            status)
    except (OSError, Stage2Error):
        pass


def run_live(args, package_root, deps=None):
    """Execute the Stage 2 orchestrator on the native Linux device."""
    ctx = _live_preflight(args, package_root, deps)
    try:
        _live_mount_phase(ctx)
        _live_services_phase(ctx)
        _live_arm_phase(ctx)
        _live_supervise(ctx)
    except BaseException as exc:
        _live_record_failure(ctx, exc)
    finally:
        _live_finalize(ctx)
    return ctx["status"]


def _build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--check-plan", action="store_true",
                       help="print the complete read-only plan")
    modes.add_argument("--dry-run", action="store_true",
                       help="alias for read-only planning")
    modes.add_argument("--live", action="store_true",
                       help="execute the Stage 2 orchestrator on device")
    parser.add_argument("--package-root", type=Path, default=None,
                        help="extracted bml-package directory")
    parser.add_argument("--launch-json", type=Path, default=None,
                        help="bound launch.json written by the bootstrap")
    parser.add_argument("--run-marker", default=None)
    parser.add_argument("--boot-sha16", default=None)
    parser.add_argument("--manual-return", nargs="?", const="1",
                        default=None)
    return parser


def _default_package_root():
    script = Path(__file__).resolve()
    if script.parent.name == "stage2" and script.parent.parent.name == "core":
        return script.parent.parent.parent
    return script.parent


def main(argv=None):
    args = _build_parser().parse_args(argv)
    package_root = (args.package_root if args.package_root is not None
                    else _default_package_root())
    try:
        if args.check_plan or args.dry_run or not args.live:
            mode = "dry_run" if args.dry_run else "check_plan"
            launch = _load_launch(args.launch_json, args.manual_return)
            if args.run_marker is not None:
                _require(RUN_MARKER_RE.fullmatch(args.run_marker)
                         is not None, "run_marker")
            if args.boot_sha16 is not None:
                _require(BOOT_SHA_RE.fullmatch(args.boot_sha16)
                         is not None, "boot_sha16")
            plan = build_plan(
                package_root, mode, launch,
                run_marker=args.run_marker,
                boot_sha16=args.boot_sha16)
            print(json.dumps(plan, sort_keys=True, allow_nan=False))
            return 0
        status = run_live(args, package_root)
        print(json.dumps(status, sort_keys=True, allow_nan=False))
        return 0 if status.get("ok") else 2
    except (Stage2Error, OSError, ValueError, KeyError, TypeError,
            subprocess.SubprocessError) as exc:
        reason = getattr(exc, "reason", None) or type(exc).__name__
        print("REFUSED: " + str(reason), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
