"""Read-only thermal-zone assessment for safety gates.

Zones are classified by ``type`` before ``temp`` is read.  PMIC-backed
BCL/VBAT/IBAT zones and hardware-trip descriptor zones are skipped without
touching their ``temp`` files.  Warning/critical hysteresis, three-scan
critical debounce and 82 C / 93 C / 55 C configurable defaults are preserved;
a DeviceProfile can override all thresholds via ``configure_from_profile``.
"""
import argparse
import json
import math
from pathlib import Path
import re
import time

MIN_VALID_C = -50.0
MAX_VALID_C = 200.0
DEFAULT_WARNING_C = 82.0
DEFAULT_CRITICAL_C = 93.0
DEFAULT_HYSTERESIS_C = 5.0
DEFAULT_BATTERY_LIMIT_C = 55.0
CRITICAL_DEBOUNCE_SCANS = 3
UNSAFE_THERMAL_MARKERS = ("bcl", "vbat", "ibat", "cpu-hw-trip", "hw-trip")
OFFLINE_TYPES = frozenset({"", "offline", "disabled", "none", "unknown", "n/a"})
UNSAFE_THERMAL_MARKERS = ("bcl", "vbat", "ibat", "cpu-hw-trip", "hw-trip")


def normalize_millidegrees(raw):
    """Convert kernel thermal sysfs millidegrees C to C; reject sentinels."""
    try:
        value = int(str(raw).strip(), 10) / 1000.0
    except (TypeError, ValueError):
        return None
    if value < MIN_VALID_C or value > MAX_VALID_C:
        return None
    return value


def configure_from_profile(profile):
    """Apply configurable thermal thresholds from a validated profile."""
    global DEFAULT_WARNING_C, DEFAULT_CRITICAL_C, DEFAULT_HYSTERESIS_C
    global DEFAULT_BATTERY_LIMIT_C, CRITICAL_DEBOUNCE_SCANS
    global UNSAFE_THERMAL_MARKERS
    section = profile.section("thermal")
    DEFAULT_WARNING_C = float(section["warning_c"])
    DEFAULT_CRITICAL_C = float(section["critical_c"])
    DEFAULT_HYSTERESIS_C = float(section["hysteresis_c"])
    DEFAULT_BATTERY_LIMIT_C = float(section["battery_limit_c"])
    CRITICAL_DEBOUNCE_SCANS = int(section["critical_debounce_scans"])
    UNSAFE_THERMAL_MARKERS = tuple(section["unsafe_markers"])


def configure_from_env(env=None):
    import os
    env = os.environ if env is None else env
    path = env.get("BML_PROFILE") or env.get("BML_DEVICE_PROFILE")
    if not path:
        return False
    try:
        from ..profile import load_profile
    except ImportError:
        from core.profile import load_profile
    configure_from_profile(load_profile(path))
    return True


def classify_thermal_zone(zone_type):
    """Classify a sysfs thermal zone type before deciding whether to read temp.

    BCL/VBAT/IBAT and hardware-trip zones are descriptors or PMIC-backed
    limit zones, never ordinary Celsius sensors.
    """
    lowered = str(zone_type or "").strip().casefold()
    if lowered in OFFLINE_TYPES:
        return "offline"
    if "cpu-hw-trip" in lowered or "hw-trip" in lowered:
        return "unsafe_hw_trip"
    if "bcl" in lowered:
        return "unsafe_bcl"
    if "vbat" in lowered or "ibat" in lowered:
        return "unsafe_battery_limit"
    if lowered == "cpu" or lowered.startswith("cpu-") or lowered.startswith("cpullc"):
        return "cpu"
    if lowered.startswith("gpuss"):
        return "gpu"
    if lowered.startswith("sys-therm"):
        return "sys"
    return "other"


def is_unsafe_thermal_type(zone_type):
    return classify_thermal_zone(zone_type).startswith("unsafe_")


def scan_thermal_snapshot(sysfs_root="/sys/class/thermal"):
    """Read each safe thermal zone once; never read unsafe descriptor temps."""
    zones = []
    skipped = []
    read_count = 0
    root = Path(sysfs_root)
    try:
        paths = sorted(root.glob("thermal_zone*"), key=lambda p: p.name)
    except OSError:
        paths = []
    for zone in paths:
        if not re.fullmatch(r"thermal_zone\d+", zone.name):
            continue
        try:
            zone_type = (zone / "type").read_text(encoding="ascii").strip()
        except OSError:
            zones.append({"zone": zone.name, "type": None, "class": "unreadable",
                          "raw_temp": None, "temp_mC": None, "temp_c": None,
                          "valid": False, "reason": "unreadable"})
            continue
        klass = classify_thermal_zone(zone_type)
        if klass.startswith("unsafe_"):
            skipped.append({"zone": zone.name, "type": zone_type,
                            "class": klass, "reason": klass,
                            "temp_read": False})
            continue
        if klass == "offline":
            zones.append({"zone": zone.name, "type": zone_type, "class": klass,
                          "raw_temp": None, "temp_mC": None, "temp_c": None,
                          "valid": False, "reason": "offline", "temp_read": False})
            continue
        try:
            raw = (zone / "temp").read_text(encoding="ascii").strip()
            read_count += 1
        except OSError:
            zones.append({"zone": zone.name, "type": zone_type, "class": klass,
                          "raw_temp": None, "temp_mC": None, "temp_c": None,
                          "valid": False, "reason": "unreadable", "temp_read": True})
            continue
        temp_c = normalize_millidegrees(raw)
        try:
            temp_mc = int(str(raw).strip(), 10)
        except (TypeError, ValueError):
            temp_mc = None
        valid = temp_c is not None
        zones.append({"zone": zone.name, "type": zone_type, "class": klass,
                      "raw_temp": raw, "temp_mC": temp_mc, "temp_c": temp_c,
                      "valid": valid, "temp_read": True,
                      "reason": None if valid else "invalid_temp"})
    return {"zones": zones, "skipped": skipped,
            "zone_count": len(zones) + len(skipped),
            "read_count": read_count,
            "timestamp_monotonic": round(time.monotonic(), 6),
            "classification": "single_pass_type_first"}


def scan_thermal_zones(sysfs_root="/sys/class/thermal"):
    """Return only safe, classified thermal zones (single pass)."""
    return scan_thermal_snapshot(sysfs_root).get("zones", [])


def assess_thermals(thermal_zones, prior_states=None, warning_c=None,
                    critical_c=None, hysteresis_c=None):
    warning_c = DEFAULT_WARNING_C if warning_c is None else warning_c
    critical_c = DEFAULT_CRITICAL_C if critical_c is None else critical_c
    hysteresis_c = (DEFAULT_HYSTERESIS_C if hysteresis_c is None
                    else hysteresis_c)
    """Classify valid zones with per-zone hysteresis; invalid zones never alarm."""
    if (not all(math.isfinite(float(v)) for v in (warning_c, critical_c, hysteresis_c)) or
            not (MIN_VALID_C < warning_c < critical_c < MAX_VALID_C) or hysteresis_c < 0):
        raise ValueError("thermal_thresholds")
    prior_states = prior_states or {}
    assessments = []
    for zone in thermal_zones or ():
        if not isinstance(zone, dict):
            continue
        name = str(zone.get("zone") or zone.get("type") or "unnamed")
        if zone.get("valid") is False:
            assessments.append({"zone": name, "level": "invalid", "valid": False,
                                "temp_c": None, "reason": zone.get("reason") or "invalid"})
            continue
        temp = zone.get("temp_c")
        try:
            temp = float(temp)
        except (TypeError, ValueError):
            temp = normalize_millidegrees(zone.get("temp_mC", zone.get("temp")))
        if temp is None or not math.isfinite(temp) or temp < MIN_VALID_C or temp > MAX_VALID_C:
            assessments.append({"zone": name, "level": "invalid", "valid": False,
                                "temp_c": None, "reason": "invalid_temp"})
            continue
        prior = prior_states.get(name, "normal")
        if prior == "critical":
            if temp >= critical_c - hysteresis_c:
                level = "critical"
            elif temp >= warning_c - hysteresis_c:
                level = "warning"
            else:
                level = "normal"
        elif prior == "warning":
            if temp >= critical_c:
                level = "critical"
            elif temp >= warning_c - hysteresis_c:
                level = "warning"
            else:
                level = "normal"
        elif temp >= critical_c:
            level = "critical"
        elif temp >= warning_c:
            level = "warning"
        else:
            level = "normal"
        assessments.append({"zone": name, "level": level, "valid": True,
                            "temp_c": temp, "reason": None if level == "normal" else "thermal_" + level})
    return {"zones": assessments,
            "valid_zone_count": sum(1 for z in assessments if z["valid"]),
            "warning_zones": [z["zone"] for z in assessments if z["level"] == "warning"],
            "critical_zones": [z["zone"] for z in assessments if z["level"] == "critical"],
            "next_states": {z["zone"]: z["level"] for z in assessments if z["valid"]}}


def safety_verdict(battery_temp_c, thermal_zones, prior_states=None, battery_limit_c=None,
                   warning_c=None, critical_c=None, hysteresis_c=None):
    battery_limit_c = (DEFAULT_BATTERY_LIMIT_C if battery_limit_c is None
                       else battery_limit_c)
    warning_c = DEFAULT_WARNING_C if warning_c is None else warning_c
    critical_c = DEFAULT_CRITICAL_C if critical_c is None else critical_c
    hysteresis_c = (DEFAULT_HYSTERESIS_C if hysteresis_c is None
                    else hysteresis_c)
    thermal = assess_thermals(thermal_zones, prior_states, warning_c, critical_c, hysteresis_c)
    reasons = []
    try:
        battery = float(battery_temp_c)
    except (TypeError, ValueError):
        battery = None
    if (battery is not None and math.isfinite(battery) and
            MIN_VALID_C <= battery <= MAX_VALID_C and battery >= battery_limit_c):
        reasons.append({"code": "battery_temp_high", "temp_c": battery, "threshold_c": battery_limit_c})
    reasons.extend({"code": "thermal_zone_critical", "zone": name}
                   for name in thermal["critical_zones"])
    reasons.extend({"code": "thermal_zone_warning", "zone": name}
                   for name in thermal["warning_zones"])
    must_return = any(r["code"] in ("battery_temp_high", "thermal_zone_critical") for r in reasons)
    return {"safe_to_continue": not must_return, "return_required": must_return,
            "reasons": reasons, "thermal": thermal}


class ThermalGuard:
    """Stateful thermal consumer with 3-scan critical debounce.

    Warning/critical hysteresis is applied per zone.  A critical assessment
    requires ``critical_debounce_scans`` consecutive critical scans before it
    latches ``return_required``; invalid telemetry never clears or triggers a
    latch by itself.
    """

    def __init__(self, profile=None):
        if profile is not None:
            configure_from_profile(profile)
        self.prior_states = {}
        self.critical_streak = 0
        self.critical_latched = False
        self.warning_c = DEFAULT_WARNING_C
        self.critical_c = DEFAULT_CRITICAL_C
        self.hysteresis_c = DEFAULT_HYSTERESIS_C
        self.battery_limit_c = DEFAULT_BATTERY_LIMIT_C
        self.debounce_scans = CRITICAL_DEBOUNCE_SCANS

    def sample(self, thermal_zones, battery_temp_c=None):
        verdict = safety_verdict(
            battery_temp_c, thermal_zones, self.prior_states,
            battery_limit_c=self.battery_limit_c,
            warning_c=self.warning_c, critical_c=self.critical_c,
            hysteresis_c=self.hysteresis_c)
        self.prior_states = dict(verdict["thermal"]["next_states"])
        reasons = list(verdict["reasons"])
        thermal_critical = bool(verdict["thermal"]["critical_zones"])
        battery_high = any(r["code"] == "battery_temp_high"
                           for r in reasons)
        if thermal_critical:
            self.critical_streak += 1
        else:
            self.critical_streak = 0
        if self.critical_streak >= self.debounce_scans:
            self.critical_latched = True
        if battery_high:
            self.critical_latched = True
        must_return = self.critical_latched or battery_high
        if (thermal_critical
                and self.critical_streak < self.debounce_scans
                and not battery_high):
            reasons = [r for r in reasons
                       if r["code"] != "thermal_zone_critical"]
            reasons.append({
                "code": "thermal_zone_critical_debounce",
                "scans": self.critical_streak,
                "required": self.debounce_scans,
            })
        return {
            "safe_to_continue": not must_return,
            "return_required": must_return,
            "reasons": reasons,
            "thermal": verdict["thermal"],
            "critical_streak": self.critical_streak,
            "critical_latched": self.critical_latched,
        }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sysfs-root", default="/sys/class/thermal")
    parser.add_argument("--battery-temp-c", type=float)
    parser.add_argument("--warning-c", type=float, default=None)
    parser.add_argument("--critical-c", type=float, default=None)
    parser.add_argument("--hysteresis-c", type=float, default=None)
    parser.add_argument("--battery-limit-c", type=float, default=None)
    parser.add_argument("--profile", default=None)
    args = parser.parse_args(argv)
    if args.profile:
        try:
            from ..profile import load_profile
        except ImportError:
            from core.profile import load_profile
        configure_from_profile(load_profile(args.profile))
    else:
        configure_from_env()
    zones = scan_thermal_zones(args.sysfs_root)
    result = safety_verdict(
        args.battery_temp_c, zones,
        battery_limit_c=args.battery_limit_c,
        warning_c=args.warning_c, critical_c=args.critical_c,
        hysteresis_c=args.hysteresis_c)
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
