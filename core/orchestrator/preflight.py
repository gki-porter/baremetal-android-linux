"""Profile-driven, read-only Stock Android preflight checks."""
from __future__ import annotations

import hashlib
import re
import time


BOOT_ID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


class PreflightError(RuntimeError):
    pass


def _read(system, path):
    try:
        return system.read_text(path), 0
    except (OSError, IOError):
        return None, 1


def _cmd(system, argv, timeout=30):
    try:
        rc, out, _err = system.run(argv, timeout=timeout)
    except (OSError, ValueError):
        return None, None
    if rc != 0:
        return rc, None
    return rc, out


def boot_sha16_from_id(boot_id):
    if not isinstance(boot_id, str):
        return ""
    value = boot_id.strip()
    if not value:
        return ""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def read_boot_id(system):
    text, rc = _read(system, "/proc/sys/kernel/random/boot_id")
    if rc != 0 or not isinstance(text, str):
        return None
    value = text.strip()
    return value or None


def current_boot_sha16(system):
    boot_id = read_boot_id(system)
    if not boot_id or not BOOT_ID_RE.fullmatch(boot_id):
        return None
    return boot_sha16_from_id(boot_id)


def _parse_battery(text):
    level = temp = status = voltage = None
    if not isinstance(text, str):
        return level, temp, status, voltage
    m = re.search(r"(?m)^\s*level:\s*(-?\d+)", text)
    if not m:
        m = re.search(r"(?:^|;)\s*level:(-?\d+)", text)
    if m:
        level = int(m.group(1))
    m = re.search(r"(?m)^\s*temperature:\s*(-?\d+)", text)
    if not m:
        m = re.search(r"(?:^|;)\s*temperature:(-?\d+)", text)
    if m:
        temp = int(m.group(1))
    m = re.search(r"(?m)^\s*status:\s*(-?\d+)", text)
    if m:
        status = int(m.group(1))
    m = re.search(r"(?m)^\s*voltage:\s*(-?\d+)", text)
    if m:
        voltage = int(m.group(1))
    return level, temp, status, voltage


def _collect_preflight_basic(system, profile, cfg):
    fields = {}
    read_status = {}
    for label, prop in (
            ("MODEL", "ro.product.model"),
            ("DEVICE", "ro.product.device"),
            ("LOCKED", "ro.boot.flash.locked"),
            ("SLOT", "ro.boot.slot_suffix"),
            ("AVB", "ro.boot.verifiedbootstate"),
            ("COMPLETE", "sys.boot_completed"),
            ("BOOTREASON", "ro.boot.bootreason")):
        rc, out = _cmd(system, ["getprop", prop])
        fields[label] = (out or "").strip() if rc == 0 else ""

    rc, out = _cmd(system, ["getenforce"])
    fields["SELINUX"] = (out or "").strip() if rc == 0 else ""
    read_status["selinux_rc"] = rc if rc is not None else -1

    rc, out = _cmd(system, ["id"])
    id_out = out if rc == 0 else ""
    attr_text, attr_rc = _read(system, "/proc/self/attr/current")
    context_joined = id_out + "\n" + (attr_text or "")
    read_status["id_rc"] = rc if rc is not None else -1
    read_status["self_attr_rc"] = attr_rc

    panic, panic_rc = _read(system, "/proc/sys/kernel/panic_on_oops")
    tainted, tainted_rc = _read(system, "/proc/sys/kernel/tainted")
    kgsl_control_path = cfg.get(
        "kgsl_power_control_path",
        profile.get("orchestrator.preflight.kgsl_runtime_path",
                    "/sys/class/kgsl/kgsl-3d0/power/runtime_status")
        .replace("/runtime_status", "/control"))
    kgsl_runtime_path = cfg["kgsl_runtime_path"]
    kgsl_power, kgsl_power_rc = _read(system, kgsl_control_path)
    kgsl_rt, kgsl_rt_rc = _read(system, kgsl_runtime_path)
    cpu, cpu_rc = _read(system, "/sys/devices/system/cpu/online")
    modules_text, modules_read_rc = _read(system, "/proc/modules")
    fields["BOOTSHA16_RC"] = str(
        0 if read_status.get("boot_id_rc", 0) == 0 else 1)

    boot_id = None
    boot_text, boot_rc = _read(system, "/proc/sys/kernel/random/boot_id")
    if boot_rc == 0 and isinstance(boot_text, str):
        boot_id = boot_text.strip()
    boot_sha16 = boot_sha16_from_id(boot_id) if boot_id else ""
    fields["BOOTSHA16"] = boot_sha16
    read_status["boot_sha16_rc"] = boot_rc
    read_status["boot_id_rc"] = boot_rc

    bootreason = fields["BOOTREASON"]
    uptime_text, uptime_rc = _read(system, "/proc/uptime")
    uptime_s = (uptime_text.split()[0]
                if uptime_rc == 0 and uptime_text else "")

    rc, bt_text = _cmd(system, ["settings", "get", "global", "bluetooth_on"])
    bt = (bt_text or "").strip() if rc == 0 else None
    read_status["bt_rc"] = rc if rc is not None else -1
    bt_rc = read_status["bt_rc"]

    rc, power_text = _cmd(system, ["dumpsys", "power"])
    wake_match = re.search(r"mWakefulness=([^\s]+)", power_text or "")
    wakefulness = wake_match.group(1) if wake_match else ""
    read_status["wakefulness_rc"] = rc if rc is not None else -1

    rc, battery_text = _cmd(system, ["dumpsys", "battery"])
    battery_level, temp, battery_status, battery_voltage = _parse_battery(
        battery_text if rc == 0 else None)
    read_status["battery_rc"] = rc if rc is not None else -1
    read_status["battery_parsed"] = battery_level is not None
    return {
        "fields": fields, "read_status": read_status, "cfg": cfg,
        "id_out": id_out, "context_joined": context_joined,
        "panic": panic, "panic_rc": panic_rc,
        "tainted": tainted, "tainted_rc": tainted_rc,
        "kgsl_power": kgsl_power, "kgsl_power_rc": kgsl_power_rc,
        "kgsl_rt": kgsl_rt, "kgsl_rt_rc": kgsl_rt_rc,
        "cpu": cpu, "cpu_rc": cpu_rc,
        "modules_text": modules_text,
        "modules_read_rc": modules_read_rc,
        "boot_id": boot_id, "boot_rc": boot_rc, "boot_sha16": boot_sha16,
        "bootreason": bootreason, "uptime_s": uptime_s,
        "bt": bt, "bt_rc": bt_rc, "wakefulness": wakefulness,
        "battery_level": battery_level, "temp": temp,
        "battery_status": battery_status,
        "battery_voltage": battery_voltage,
    }


def _finalize_preflight_data(system, data):
    fields = data["fields"]
    read_status = data["read_status"]
    cfg = data["cfg"]
    panic_rc = data["panic_rc"]
    kgsl_power_rc = data["kgsl_power_rc"]
    fields["PANIC"] = ((data["panic"] or "").strip()
                       if panic_rc == 0 else None)
    fields["BT"] = data["bt"]
    fields["KGSL_POWER"] = ((data["kgsl_power"] or "").strip()
                            if kgsl_power_rc == 0 else None)
    fields["KGSL_RT"] = ((data["kgsl_rt"] or "").strip()
                         if data["kgsl_rt_rc"] == 0 else None)
    fields["TAINTED"] = ((data["tainted"] or "").strip()
                         if data["tainted_rc"] == 0 else None)
    fields["CPU"] = ((data["cpu"] or "").strip()
                     if data["cpu_rc"] == 0 else None)
    read_status.update({
        "panic_rc": panic_rc,
        "tainted_rc": data["tainted_rc"],
        "kgsl_power_rc": kgsl_power_rc,
        "kgsl_rt_rc": data["kgsl_rt_rc"],
        "cpu_rc": data["cpu_rc"],
        "modules_rc": data["modules_read_rc"],
    })
    project_modules = set(cfg["project_modules"])
    project_module_count = None
    modules_read_rc = data["modules_read_rc"]
    modules_text = data["modules_text"]
    if modules_read_rc == 0 and isinstance(modules_text, str):
        count = 0
        for line in modules_text.splitlines():
            name = line.split(None, 1)[0] if line.strip() else ""
            if name in project_modules:
                count += 1
        project_module_count = count
        modules_rc = 0
    else:
        modules_rc = modules_read_rc
    fields["MODULES"] = (str(project_module_count)
                         if project_module_count is not None else "NA")
    read_status["modules_rc"] = modules_rc
    alarm_path = "/sys/class/rtc/rtc0/wakealarm"
    wakealarm_present = bool(system.exists(alarm_path))
    alarm_value, wakealarm_rc = (
        _read(system, alarm_path) if wakealarm_present else (None, 1))
    wake_bytes = (len((alarm_value or "").encode("utf-8"))
                  if wakealarm_rc == 0 else None)
    wake_empty = (wakealarm_present and wakealarm_rc == 0
                  and isinstance(alarm_value, str) and wake_bytes == 0)
    read_status["wakealarm_present"] = wakealarm_present
    read_status["wakealarm_rc"] = wakealarm_rc
    data.update({
        "project_module_count": project_module_count,
        "modules_rc": modules_rc,
        "wakealarm_present": wakealarm_present,
        "wakealarm_rc": wakealarm_rc,
        "wake_bytes": wake_bytes,
        "wake_empty": wake_empty,
    })
    return data


def _evaluate_preflight(system, data):
    fields = data["fields"]
    read_status = data["read_status"]
    cfg = data["cfg"]
    model = fields.get("MODEL", "")
    device = fields.get("DEVICE", "")
    model_upper = model.upper()
    device_upper = device.upper()
    expected_ids = ([str(x).upper() for x in cfg["expected_models"]]
                    + [str(x).upper() for x in cfg["expected_devices"]])
    intended_model = any(token in model_upper or token in device_upper
                         for token in expected_ids)
    route = system.root_route()
    boot_id = data["boot_id"]
    boot_rc = data["boot_rc"]
    boot_sha16 = data["boot_sha16"]
    boot_id_valid = bool(boot_id and BOOT_ID_RE.fullmatch(boot_id))
    bootsha16_valid = (len(boot_sha16) == 16 and boot_rc == 0
                       and boot_id_valid)
    kgsl_rt_value = fields.get("KGSL_RT")
    checks = {
        "su_route": route in tuple(cfg["root_routes"]),
        "uid_root": "uid=0(root)" in data["id_out"],
        "selinux_context": cfg["selinux_context"] in data["context_joined"],
        "intended_model": intended_model,
        "avb_green": fields.get("AVB") == "green",
        "locked_1": fields.get("LOCKED") == "1",
        "enforcing": (fields.get("SELINUX") or "") == "Enforcing",
        "boot_completed_1": fields.get("COMPLETE") == "1",
        "panic_on_oops_1": (fields.get("PANIC") == "1"
                            and data["panic_rc"] == 0),
        "bluetooth_on_0": (fields.get("BT") == "0"
                           and data["bt_rc"] == 0),
        "modules_0": (data["project_module_count"] == 0
                      and data["modules_rc"] in (0, 1)),
        "wakealarm_empty": data["wake_empty"],
        "cpus_expected": (fields.get("CPU") == cfg["expected_cpu_online"]
                          and data["cpu_rc"] == 0),
        "slot_expected": fields.get("SLOT") == cfg["expected_slot"],
        "bootsha16_valid": bootsha16_valid,
        "kgsl_present": (kgsl_rt_value not in (None, "ABSENT", "")
                         and data["kgsl_rt_rc"] == 0),
        "kgsl_runtime_allowed": (
            kgsl_rt_value in tuple(cfg["kgsl_runtime_allowed"])),
        "battery_level_ok": (
            data["battery_level"] is not None
            and cfg["battery_min_level"] <= data["battery_level"]
            <= cfg["battery_max_level"]
            and data["temp"] is not None
            and cfg["battery_temp_min_tenths"] <= data["temp"]
            < cfg["battery_temp_max_tenths"]),
        "tainted_expected": (
            fields.get("TAINTED") == cfg["expected_tainted"]
            and data["tainted_rc"] == 0),
    }
    required = list(cfg["required_checks"])
    missing = [key for key in required if not checks.get(key)]
    passed = sum(1 for key in required if checks.get(key))
    extra_ok = all(checks.get(key, False) for key in checks)
    ok = (passed == len(required)
          and passed == int(cfg["required_passed"])
          and not missing)
    data.update({
        "model": model, "device": device, "route": route,
        "checks": checks, "required": required, "missing": missing,
        "passed": passed, "extra_ok": extra_ok, "ok": ok,
    })
    return data


def _preflight_report(data):
    now_epoch = int(time.time())
    fields = data["fields"]
    return {
        "ok": data["ok"],
        "evidence_kind": "hardware",
        "captured_epoch": now_epoch,
        "captured_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                      time.gmtime(now_epoch)),
        "boot_sha16": data["boot_sha16"],
        "model": data["model"],
        "device": data["device"],
        "slot": fields.get("SLOT", ""),
        "bootreason": data["bootreason"],
        "uptime_s": data["uptime_s"],
        "root_route": data["route"],
        "kgsl_runtime": fields.get("KGSL_RT"),
        "kgsl_power_control": fields.get("KGSL_POWER"),
        "tainted": fields.get("TAINTED"),
        "wakefulness": data["wakefulness"],
        "temperature_tenths": data["temp"],
        "battery_level": data["battery_level"],
        "battery_status": data["battery_status"],
        "battery_voltage_mv": data["battery_voltage"],
        "wakealarm": {
            "present": data["wakealarm_present"],
            "read_rc": data["wakealarm_rc"],
            "bytes": data["wake_bytes"],
            "value_empty": data["wake_empty"],
        },
        "read_status": data["read_status"],
        "checks": data["checks"],
        "passed_required": data["passed"],
        "required_total": len(data["required"]),
        "missing": data["missing"],
        "extra_ok": data["extra_ok"],
    }


def run_preflight(system, profile):
    """Collect and evaluate every Stock baseline condition (read-only)."""
    if profile is None:
        raise PreflightError("device_profile_required")
    cfg = profile.require("orchestrator.preflight")
    data = _collect_preflight_basic(system, profile, cfg)
    data = _finalize_preflight_data(system, data)
    data = _evaluate_preflight(system, data)
    return _preflight_report(data)


def assert_preflight_ok(report, profile=None):
    if not isinstance(report, dict) or report.get("ok") is not True:
        missing = report.get("missing") if isinstance(report, dict) else None
        raise PreflightError(
            "stock_preflight_failed:" + ",".join(missing or ["unknown"]))
    expected_total = (int(profile.require(
        "orchestrator.preflight.required_passed"))
        if profile is not None else report.get("required_total"))
    if (report.get("passed_required") != expected_total
            or report.get("extra_ok") is not True):
        raise PreflightError("stock_preflight_incomplete")
    return report
