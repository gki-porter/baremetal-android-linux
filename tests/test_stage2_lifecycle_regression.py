"""Host-only lifecycle regression tests for the public Stage 2 orchestrator.

The suite drives ``run_live()``, ``_safe_return()``, ``_unmount_owned()``,
late power-key re-arming, thermal freshness handling, the microphone bridge
peak-monitor filter and the deduplicated compatibility shims without touching
a device or the host mount table.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import importlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

STAGE2_PATH = ROOT / "core" / "stage2" / "native_local_stage2.py"
MIC_PATH = ROOT / "core" / "audio" / "pw_agm_mic_bridge.py"
LEDGER_PATH = ROOT / "devices" / "vivo-pad6-pro-sm8850" / "ledger_parser.py"
LEDGER_SHIM_PATH = (
    ROOT / "devices" / "vivo-pad6-pro-sm8850" / "runtime" / "ledger_parser.py")
AUX_CANONICAL = (
    ROOT / "devices" / "vivo-pad6-pro-sm8850" / "runtime"
    / "tools" / "stage_c" / "build_aux_content.py")
AUX_SHIM = ROOT / "kernel" / "stagec_payload" / "build_aux_content.py"
COMMON_KERNEL_DIR = ROOT / "kernel" / "common"
SHARED_KERNEL_NAMES = (
    "control_context.h", "custody.c", "custody.h", "stream.c", "stream.h")
MIC_SHA256 = (
    "7e8548c363da344a906a829f7a18af7c7c0bed4ec5cf076f7517d66190ea1f00")
BOOT_PIN = "a" * 16

PLASMA_METER_BLOCK = '''Source Output #55
\tDriver: PipeWire
\tOwner Module: n/a
\tClient: 54
\tSource: 40
\tSample Specification: float32le 1ch 25Hz
\tChannel Map: mono
\tCorked: no
\tProperties:
\t\tmedia.name = "PlasmaPA-VolumeMeter"
\t\tapplication.name = "plasmashell"
\t\tapplication.process.id = "18555"
\t\tapplication.process.binary = "plasmashell"
\t\tmodule-stream-restore.id = "source-output-by-media-role:peak_detect"

'''

CHROMIUM_RECORD_BLOCK = '''Source Output #56
\tDriver: PipeWire
\tOwner Module: n/a
\tClient: 60
\tSource: 40
\tSample Specification: s16le 2ch 48000Hz
\tCorked: no
\tProperties:
\t\tmedia.name = "Audio recording"
\t\tapplication.name = "Chromium"
\t\tapplication.process.id = "19999"
\t\tapplication.process.binary = "chromium"

'''

OTHER_SOURCE_BLOCK = '''Source Output #57
\tDriver: PipeWire
\tClient: 61
\tSource: 41
\tProperties:
\t\tmedia.name = "Peak detector for another device"
\t\tapplication.name = "some-recorder"
\t\tapplication.process.binary = "recorder"

'''


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def healthy_verdict(temp_c=60.0):
    return {
        "safe_to_continue": True,
        "return_required": False,
        "reasons": [],
        "thermal": {
            "zones": [{
                "zone": "thermal_zone0", "level": "normal", "valid": True,
                "temp_c": temp_c, "reason": None,
            }],
            "valid_zone_count": 1,
            "warning_zones": [],
            "critical_zones": [],
            "next_states": {"thermal_zone0": "normal"},
        },
        "critical_streak": 0,
        "critical_latched": False,
    }


def critical_verdict(temp_c=95.0):
    return {
        "safe_to_continue": False,
        "return_required": True,
        "reasons": [{"code": "thermal_zone_critical",
                     "zone": "thermal_zone0"}],
        "thermal": {
            "zones": [{
                "zone": "thermal_zone0", "level": "critical", "valid": True,
                "temp_c": temp_c, "reason": "thermal_critical",
            }],
            "valid_zone_count": 1,
            "warning_zones": [],
            "critical_zones": ["thermal_zone0"],
            "next_states": {"thermal_zone0": "critical"},
        },
        "critical_streak": 3,
        "critical_latched": True,
    }


class FakeGuard:
    def __init__(self, verdict=None, error=None):
        self.verdict = verdict if verdict is not None else healthy_verdict()
        self.error = error
        self.calls = []

    def sample(self, zones, battery_temp_c=None):
        self.calls.append((list(zones or []), battery_temp_c))
        if self.error is not None:
            raise self.error
        return json.loads(json.dumps(self.verdict))


class FakeThermalModule:
    def __init__(self, guard=None, init_error=None, scan_error=None):
        self.guard = guard if guard is not None else FakeGuard()
        self.init_error = init_error
        self.scan_error = scan_error
        self.scan_calls = 0
        self.guard_profiles = []

    def ThermalGuard(self, profile):
        self.guard_profiles.append(profile)
        if self.init_error is not None:
            raise self.init_error
        return self.guard

    def scan_thermal_zones(self, *args, **kwargs):
        self.scan_calls += 1
        if self.scan_error is not None:
            raise self.scan_error
        return [{"zone": "thermal_zone0", "type": "cpu-0",
                 "class": "cpu", "valid": True, "temp_c": 60.0,
                 "reason": None}]


class FakePowerKeys:
    def __init__(self, keys, allow_empty=False, dpms=None):
        self.fds = [100] if keys else []
        self.armed_events = [
            row["event"] for row in (keys or [])
            if isinstance(row, dict) and row.get("event")]
        self.arm_calls = []
        self.arm_error = None
        self.closed = False
        self.activated = False
        self.seconds_calls = []

    def activate(self):
        self.activated = True

    def arm(self, keys):
        self.arm_calls.append([dict(row) for row in (keys or [])])
        for row in keys or []:
            event = row.get("event")
            if event and event not in self.armed_events:
                self.armed_events.append(event)
                self.fds.append(101)

    def seconds(self, now):
        self.seconds_calls.append(now)
        return 0.0

    def close(self):
        self.closed = True
        self.fds = []


class FakePowerkeyModule:
    def __init__(self, discover_fn, keys_cls=FakePowerKeys):
        self.discover_fn = discover_fn
        self.discover_calls = 0
        self.keys_cls = keys_cls
        self.instances = []

    def discover_power_keys(self, *args, **kwargs):
        self.discover_calls += 1
        return [dict(row) for row in self.discover_fn(self.discover_calls)]

    def DpmsControl(self, kde_root):
        return object()

    def PowerKeys(self, keys, allow_empty=False, dpms=None):
        instance = self.keys_cls(keys, allow_empty=allow_empty, dpms=dpms)
        self.instances.append(instance)
        return instance


class FakeTimeModule:
    def __init__(self, clock):
        self._clock = clock

    def monotonic(self):
        return self._clock["mono"]

    def sleep(self, _seconds):
        self._clock["mono"] += self._clock["mono_step"]
        self._clock["up"] += self._clock["up_step"]

    def time(self):
        return time.time()

    def strftime(self, *args):
        return time.strftime(*args)

    def gmtime(self, *args):
        return time.gmtime(*args)


def run_live_scenario(temp, **options):
    """Run run_live() with every device/mount/process side effect faked."""
    s2 = load_module("bml_stage2_live_under_test", STAGE2_PATH)
    lifecycle = importlib.import_module("core.stage2.lifecycle")
    clock = {
        "mono": 100.0,
        "up": options.get("start_up", 10.0),
        "mono_step": options.get("mono_step", 1.5),
        "up_step": options.get("up_step", 1500.0),
    }
    thermal = options.get("thermal") or FakeThermalModule()
    if options.get("powerkey") is None:
        powerkey = FakePowerkeyModule(
            lambda call: [{"event": "/dev/input/event0",
                           "name": "gpio-keys", "readable": True}])
    else:
        powerkey = options["powerkey"]
    captured = {"persist": [], "safe_return_calls": [],
                "return_intent": []}
    owned_mounts = options.get("owned_mounts", [])
    wall_clock_result = options.get(
        "wall_clock_result",
        {"schema": 1, "status": "applied", "reason": None,
         "method": "clock_settime"})

    def fake_persist(package_root, reason, boot_pin, run_marker,
                     safety_status=None):
        captured["persist"].append({
            "reason": reason, "boot_pin": boot_pin,
            "run_marker": run_marker, "safety_status": safety_status,
        })
        if options.get("persist_exc") is not None:
            raise options["persist_exc"]
        return {"ok": options.get("persist_ok", True), "record": {}}

    def fake_write_intent(reason, boot_pin, run_marker, detail):
        captured["return_intent"].append(reason)
        return True

    def fake_invoke(package_root, kde_root):
        captured["safe_return_calls"].append(True)
        if options.get("safe_return_exc") is not None:
            raise options["safe_return_exc"]
        return options.get("safe_return_result",
                           {"status": "invoked", "path": "/helper",
                            "returncode": 0})

    def fake_unmount(owned, run=None, mounts_reader=None):
        if options.get("unmount_exc") is not None:
            raise options["unmount_exc"]
        return options.get("unmount_results", [])

    args = types.SimpleNamespace(
        launch_json=None, manual_return=options.get("manual_return"),
        boot_sha16=None, run_marker=options.get("run_marker", "lifecycle1"))
    runtime_dir = Path(temp) / "run"
    kde_root = Path(temp) / "kde_root"
    kde_root.mkdir(parents=True, exist_ok=True)

    stack = contextlib.ExitStack()
    patches = [
        mock.patch.object(sys, "platform", "linux"),
        mock.patch.object(lifecycle.os, "geteuid", lambda: 0, create=True),
        mock.patch.object(
            lifecycle.os, "uname",
            lambda: types.SimpleNamespace(machine="aarch64"), create=True),
        mock.patch.object(lifecycle, "_boot_sha16", lambda *a, **k: BOOT_PIN),
        mock.patch.object(lifecycle, "_uptime", lambda: clock["up"]),
        mock.patch.object(lifecycle, "time", FakeTimeModule(clock)),
        mock.patch.object(lifecycle, "_return_requested",
                          options.get("return_requested", lambda: False)),
        mock.patch.object(lifecycle, "_read_battery_temp_c", lambda: 35.0),
        mock.patch.object(
            lifecycle, "repair_dev_nodes",
            lambda *a, **k: {"ok": True, "repaired": [], "failed": []}),
        mock.patch.object(lifecycle, "build_mount_plan", lambda *a, **k: {}),
        mock.patch.object(
            lifecycle, "apply_mount_plan",
            lambda *a, **k: {"ok": True, "operations": [],
                             "owned_mounts": owned_mounts}),
        mock.patch.object(
            lifecycle, "apply_wall_clock",
            lambda epoch, *a, **k: dict(wall_clock_result)),
        mock.patch.object(
            lifecycle, "stage_runtime_files",
            lambda root, *a, **k: {"ok": True, "staged": []}),
        mock.patch.object(
            lifecycle, "_load_helpers",
            lambda root: {
                "profile": options.get("profile", object()),
                "powerkey": powerkey,
                "touch": object(),
                "thermal": thermal,
            }),
        mock.patch.object(
            lifecycle, "_resolve_python_in_chroot",
            lambda root: "/usr/bin/python3"),
        mock.patch.object(lifecycle, "_select_preload", lambda root: None),
        mock.patch.object(lifecycle, "_start_audio", lambda *a, **k: []),
        mock.patch.object(lifecycle, "_start_connectivity",
                          lambda *a, **k: []),
        mock.patch.object(lifecycle, "_start_sensors", lambda *a, **k: []),
        mock.patch.object(lifecycle, "_start_dynfreq", lambda *a, **k: []),
        mock.patch.object(lifecycle, "_start_bridges", lambda *a, **k: []),
        mock.patch.object(lifecycle, "_start_session", lambda *a, **k: []),
        mock.patch.object(lifecycle, "_write_heartbeat", lambda *a, **k: None),
        mock.patch.object(lifecycle, "RUNTIME_DIR", runtime_dir),
        mock.patch.object(lifecycle, "KDE_ROOT", kde_root),
        mock.patch.object(lifecycle, "_persist_return_reason", fake_persist),
        mock.patch.object(lifecycle, "_write_return_intent",
                          fake_write_intent),
        mock.patch.object(lifecycle, "_invoke_safe_return", fake_invoke),
        mock.patch.object(lifecycle, "_unmount_owned", fake_unmount),
    ]
    if options.get("safe_return_override") is not None:
        patches.append(mock.patch.object(
            lifecycle, "_safe_return", options["safe_return_override"]))
    if options.get("powerkey_readable") is not None:
        patches.append(mock.patch.object(
            lifecycle, "_power_key_node_readable",
            options["powerkey_readable"]))
    try:
        for patcher in patches:
            stack.enter_context(patcher)
        teardown_mod = __import__(
            "core.handoff.teardown_return_fix", fromlist=["*"])
        stack.enter_context(mock.patch.object(
            teardown_mod, "release_return_mounts",
            lambda window: {"ok": True, "unmounted": [], "failed": []}))
        status = s2.run_live(args, ROOT)
    finally:
        stack.close()
    return status, captured, {
        "s2": s2, "thermal": thermal, "powerkey": powerkey, "clock": clock,
    }


class UnmountIdentityTest(unittest.TestCase):
    def setUp(self):
        self.s2 = load_module("bml_stage2_unmount_under_test", STAGE2_PATH)

    def test_unmount_owned_requires_fresh_mount_identity(self):
        target = "/mnt/kde_root"
        mounts = [{"target": target, "mount_id": "42"}]
        calls = []

        def runner(argv, timeout=10):
            calls.append(list(argv))
            if argv == ["umount", target]:
                mounts.clear()
                return subprocess.CompletedProcess(argv, 0, "", "")
            return subprocess.CompletedProcess(argv, 1, "", "busy")

        results = self.s2._unmount_owned(
            [{"id": "overlay_mount", "target": target, "mount_id": "42"}],
            run=runner, mounts_reader=lambda: list(mounts))
        self.assertEqual(calls, [["umount", target]])
        self.assertTrue(results[0]["ok"])
        self.assertEqual(results[0]["expected_mount_id"], "42")
        self.assertEqual(results[0]["attempts"], 1)

    def test_unmount_owned_refuses_replaced_or_foreign_mount(self):
        target = "/mnt/kde_root"
        calls = []
        results = self.s2._unmount_owned(
            [{"id": "overlay_mount", "target": target, "mount_id": "42"}],
            run=lambda argv, timeout=10: (
                calls.append(list(argv))
                or subprocess.CompletedProcess(argv, 0, "", "")),
            mounts_reader=lambda: [{"target": target, "mount_id": "99"}])
        self.assertEqual(calls, [])
        self.assertFalse(results[0]["ok"])
        self.assertEqual(results[0]["reason"], "owned_mount_changed")
        self.assertTrue(results[0]["mount_id_changed"])
        self.assertEqual(results[0]["current_mount_id"], "99")

    def test_unmount_owned_refuses_missing_identity_or_missing_mount(self):
        target = "/mnt/kde_root"
        calls = []
        runner = lambda argv, timeout=10: (
            calls.append(list(argv))
            or subprocess.CompletedProcess(argv, 0, "", ""))
        missing_id = self.s2._unmount_owned(
            [{"id": "overlay_mount", "target": target}],
            run=runner,
            mounts_reader=lambda: [{"target": target, "mount_id": "42"}])
        self.assertFalse(missing_id[0]["ok"])
        self.assertEqual(missing_id[0]["reason"], "mount_identity_missing")
        gone = self.s2._unmount_owned(
            [{"id": "overlay_mount", "target": target, "mount_id": "42"}],
            run=runner, mounts_reader=lambda: [])
        self.assertFalse(gone[0]["ok"])
        self.assertEqual(gone[0]["reason"], "owned_mount_changed")
        self.assertEqual(calls, [])

    def test_unmount_owned_rechecks_identity_before_lazy_fallback(self):
        target = "/mnt/kde_root"
        calls = []
        reads = iter([
            [{"target": target, "mount_id": "42"}],
            [{"target": target, "mount_id": "99"}],
        ])

        def runner(argv, timeout=10):
            calls.append(list(argv))
            return subprocess.CompletedProcess(argv, 1, "", "busy")

        results = self.s2._unmount_owned(
            [{"id": "overlay_mount", "target": target, "mount_id": "42"}],
            run=runner, mounts_reader=lambda: next(reads, []))
        self.assertEqual(calls, [["umount", target]])
        self.assertFalse(results[0]["ok"])
        self.assertEqual(results[0]["reason"], "owned_mount_changed")
        self.assertEqual(results[0]["current_mount_id"], "99")

    def test_unmount_owned_lazy_fallback_and_readback(self):
        target = "/mnt/kde_root"
        calls = []
        mounts = [{"target": target, "mount_id": "42"}]

        def runner(argv, timeout=10):
            calls.append(list(argv))
            if argv == ["umount", "-l", target]:
                mounts.clear()
                return subprocess.CompletedProcess(argv, 0, "", "")
            return subprocess.CompletedProcess(argv, 1, "", "busy")

        results = self.s2._unmount_owned(
            [{"id": "overlay_mount", "target": target, "mount_id": "42"}],
            run=runner, mounts_reader=lambda: list(mounts))
        self.assertEqual(calls, [["umount", target],
                                 ["umount", "-l", target]])
        self.assertTrue(results[0]["ok"])
        self.assertEqual(results[0]["attempts"], 2)

        # A successful umount command whose mount remains visible must fail.
        stuck = [{"target": target, "mount_id": "42"}]
        readback = self.s2._unmount_owned(
            [{"id": "overlay_mount", "target": target, "mount_id": "42"}],
            run=lambda argv, timeout=10: subprocess.CompletedProcess(
                argv, 0, "", ""),
            mounts_reader=lambda: list(stuck))
        self.assertFalse(readback[0]["ok"])
        self.assertEqual(readback[0]["reason"], "unmount_readback")

    def test_unmount_owned_refuses_stacked_mount_with_foreign_top(self):
        target = "/mnt/kde_root"
        calls = []
        mounts = [
            {"target": target, "mount_id": "11"},
            {"target": target, "mount_id": "12"},
        ]

        def runner(argv, timeout=10):
            calls.append(list(argv))
            # A real umount against this path would remove the topmost id=12.
            mounts.pop()
            return subprocess.CompletedProcess(argv, 0, "", "")

        results = self.s2._unmount_owned(
            [{"id": "overlay_mount", "target": target, "mount_id": "11"}],
            run=runner, mounts_reader=lambda: list(mounts))
        self.assertEqual(calls, [])
        self.assertFalse(results[0]["ok"])
        self.assertEqual(results[0]["reason"], "stacked_mount_conflict")
        self.assertEqual(results[0]["expected_mount_id"], "11")
        self.assertEqual(results[0]["current_mount_id"], "12")
        self.assertEqual(results[0]["stacked_mount_ids"], ["11", "12"])
        self.assertEqual(results[0]["attempts"], 0)
        self.assertEqual(mounts[-1]["mount_id"], "12")
        self.assertEqual(self.s2._mount_for(mounts, target)["mount_id"], "12")

        # Ambiguous ordering also fails closed without unmounting anything.
        ambiguous = [{"target": target, "mount_id": "12"},
                     {"target": target, "mount_id": "11"}]
        results = self.s2._unmount_owned(
            [{"id": "overlay_mount", "target": target, "mount_id": "11"}],
            run=runner, mounts_reader=lambda: list(ambiguous))
        self.assertEqual(calls, [])
        self.assertFalse(results[0]["ok"])
        self.assertEqual(results[0]["reason"], "stacked_mount_conflict")
        self.assertIsNone(self.s2._mount_for(ambiguous, target))

    def test_apply_mount_plan_records_fresh_mount_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = (Path(tmp) / "fake").as_posix()
            plan = {
                "kde_root": target,
                "home_target": target,
                "persistent_ext4": target,
                "operations": [{
                    "id": "persistent_ext4_mount",
                    "required": True,
                    "fstype": "ext4",
                    "source": "/dev/mapper/m3_data_rw",
                    "target": target,
                "options": "rw,noatime",
                "action": "mount",
                "verified_mapping": True,
                "identity_state": "verified",
            }],
        }
            mounts = [{"target": target, "mount_id": "7"}]
            result = self.s2.apply_mount_plan(
                plan,
                run=lambda argv, timeout=15: subprocess.CompletedProcess(
                    argv, 0, "", ""),
                mounts_reader=lambda: list(mounts))
            self.assertTrue(result["ok"])
            self.assertEqual(result["owned_mounts"][0]["mount_id"], "7")

            missing = self.s2.apply_mount_plan(
                plan,
                run=lambda argv, timeout=15: subprocess.CompletedProcess(
                    argv, 0, "", ""),
                mounts_reader=lambda: [])
            self.assertFalse(missing["ok"])
            self.assertEqual(missing["operations"][0]["reason"],
                             "mount_identity_missing")
            self.assertIsNone(missing["owned_mounts"][0]["mount_id"])

    def test_apply_mount_plan_refuses_stacked_capture_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = (Path(tmp) / "kde_root").as_posix()
            plan = {
                "kde_root": target,
                "home_target": target,
                "persistent_ext4": target,
                "operations": [{
                    "id": "overlay_mount",
                    "required": True,
                    "fstype": "overlay",
                    "source": "overlay",
                    "options": "lowerdir=/mnt/lower,upperdir=/mnt/upper,"
                               "workdir=/mnt/work",
                    "target": target,
                    "action": "mount",
                }],
            }
            # An already-owned id=11 is overmounted by a foreign id=12 before
            # apply_mount_plan captures the fresh ownership snapshot.
            mounts = [
                {"target": target, "mount_id": "11"},
                {"target": target, "mount_id": "12"},
            ]
            mount_calls = []
            umount_calls = []

            def runner(argv, timeout=15):
                if argv[0] == "mount":
                    mount_calls.append(list(argv))
                    return subprocess.CompletedProcess(argv, 0, "", "")
                if argv[0] == "umount":
                    umount_calls.append(list(argv))
                    # A real umount against this path would remove the topmost
                    # foreign mount id=12.
                    mounts.pop()
                    return subprocess.CompletedProcess(argv, 0, "", "")
                return subprocess.CompletedProcess(argv, 1, "", "unexpected")

            def reader():
                return [dict(item) for item in mounts]

            result = self.s2.apply_mount_plan(
                plan, run=runner, mounts_reader=reader)
            self.assertEqual(len(mount_calls), 1)
            self.assertFalse(result["ok"])
            self.assertEqual(result["operations"][0]["reason"],
                             "stacked_mount_conflict")
            self.assertEqual(result["operations"][0]["stacked_mount_ids"],
                             ["11", "12"])
            self.assertEqual(len(result["owned_mounts"]), 1)
            # Capture must never record the outer foreign id=12 as owned.
            self.assertIsNone(result["owned_mounts"][0]["mount_id"])

            unmount_results = self.s2._unmount_owned(
                result["owned_mounts"], run=runner, mounts_reader=reader)
            self.assertEqual(umount_calls, [])
            self.assertEqual(len(unmount_results), 1)
            self.assertFalse(unmount_results[0]["ok"])
            self.assertEqual(unmount_results[0]["reason"],
                             "stacked_mount_conflict")
            self.assertEqual([item["mount_id"] for item in mounts],
                             ["11", "12"])


class SafeReturnAndThermalTest(unittest.TestCase):
    def setUp(self):
        self.s2 = load_module("bml_stage2_return_under_test", STAGE2_PATH)
        self.lifecycle = importlib.import_module("core.stage2.lifecycle")
        self.teardown = __import__(
            "core.handoff.teardown_return_fix", fromlist=["*"])

    def _patched_safe_return(self, **overrides):
        calls = {"persist": [], "invoke": [], "intent": []}
        verdict = overrides.get("safety_status", healthy_verdict())

        def persist(package_root, reason, boot_pin, run_marker,
                    safety_status=None):
            calls["persist"].append(safety_status)
            return {"ok": overrides.get("persist_ok", True), "record": {}}

        def invoke(package_root, kde_root):
            calls["invoke"].append(True)
            if overrides.get("invoke_exc") is not None:
                raise overrides["invoke_exc"]
            return overrides.get("invoke_result", {"status": "not_present"})

        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch.object(
            self.lifecycle, "_persist_return_reason", persist))
        stack.enter_context(mock.patch.object(
            self.lifecycle, "_write_return_intent",
            lambda *a, **k: calls["intent"].append(True) or True))
        stack.enter_context(mock.patch.object(
            self.lifecycle, "_invoke_safe_return", invoke))
        stack.enter_context(mock.patch.object(
            self.teardown, "release_return_mounts",
            lambda window: overrides.get(
                "return_mounts", {"ok": True, "unmounted": [],
                                  "failed": []})))
        if overrides.get("unmount_exc") is not None:
            stack.enter_context(mock.patch.object(
                self.lifecycle, "_unmount_owned",
                side_effect=overrides["unmount_exc"]))
        else:
            stack.enter_context(mock.patch.object(
                self.lifecycle, "_unmount_owned",
                lambda owned, run=None, mounts_reader=None:
                overrides.get("unmount_results", [])))
        return stack, calls, verdict

    def test_safe_return_passes_thermal_verdict_unchanged(self):
        verdict = critical_verdict()
        stack, calls, _ = self._patched_safe_return(
            safety_status=verdict,
            invoke_result={"status": "invoked", "path": "/helper",
                           "returncode": 0})
        with stack:
            records = self.s2._safe_return(
                ROOT, ROOT, "thermal_zone_critical", BOOT_PIN, "run1",
                {}, None, [], verdict)
        self.assertTrue(records["ok"])
        self.assertEqual(records["failures"], [])
        self.assertIs(records["safety_status"], verdict)
        self.assertIs(calls["persist"][0], verdict)
        self.assertTrue(calls["invoke"])

    def test_persist_return_reason_compacts_real_thermal_verdict(self):
        from core.thermal import thermal_guard_fix as tg
        verdict = tg.safety_verdict(
            35.0, [{"zone": "cpu-0", "type": "cpu", "temp_c": 95.0,
                    "valid": True}])
        self.assertTrue(verdict["return_required"])
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            real_persist = self.teardown.persist_return_reason

            def wrapped(window, reason):
                window.persistent_home = temp
                window.pmsg_path = temp / "pmsg0"
                return real_persist(window, reason)

            with mock.patch.object(self.lifecycle, "RUNTIME_DIR",
                                   temp / "run"), \
                    mock.patch.object(
                        self.teardown, "persist_return_reason", wrapped):
                result = self.s2._persist_return_reason(
                    ROOT, "thermal_zone_critical", BOOT_PIN, "run1",
                    verdict)
            self.assertTrue(result["ok"])
            saved = json.loads(
                (temp / "run" / "return-reason.json").read_text(
                    encoding="utf-8"))
            safety = saved["safety"]
            self.assertFalse(safety["safe_to_continue"])
            self.assertTrue(safety["return_required"])
            self.assertEqual(safety["valid_zone_count"], 1)
            self.assertEqual(safety["critical_zone_count"], 1)
            self.assertIn("thermal_zone_critical", safety["reason_codes"])

    def test_safe_return_helper_nonzero_or_exception_fails(self):
        stack, _, verdict = self._patched_safe_return(
            invoke_result={"status": "invoked", "path": "/x",
                           "returncode": 3})
        with stack:
            records = self.s2._safe_return(
                ROOT, ROOT, "debug_cutoff", BOOT_PIN, "run1",
                {}, None, [], verdict)
        self.assertFalse(records["ok"])
        self.assertIn("safe_return_helper_rc:3", records["failures"])

        stack, _, verdict = self._patched_safe_return(
            invoke_exc=OSError("spawn"))
        with stack:
            records = self.s2._safe_return(
                ROOT, ROOT, "debug_cutoff", BOOT_PIN, "run1",
                {}, None, [], verdict)
        self.assertFalse(records["ok"])
        self.assertIn("safe_return_exception:OSError",
                      records["failures"])
        self.assertEqual(records["safe_return"]["status"], "error")

    def test_safe_return_helper_not_present_is_not_success(self):
        stack, calls, verdict = self._patched_safe_return(
            invoke_result={"status": "not_present"})
        with stack:
            records = self.s2._safe_return(
                ROOT, ROOT, "debug_cutoff", BOOT_PIN, "run1",
                {}, None, [], verdict)
        self.assertFalse(records["ok"])
        self.assertEqual(records["failures"],
                         ["safe_return_helper_not_present"])
        self.assertEqual(records["safe_return"]["status"], "not_present")
        self.assertTrue(calls["invoke"])

    def test_safe_return_phase_failures_still_attempt_helper(self):
        stack, calls, verdict = self._patched_safe_return(
            unmount_exc=RuntimeError("unmount boom"))
        with stack:
            records = self.s2._safe_return(
                ROOT, ROOT, "debug_cutoff", BOOT_PIN, "run1",
                {}, None, [], verdict)
        self.assertFalse(records["ok"])
        self.assertIn("unmounts:RuntimeError", records["failures"])
        self.assertTrue(calls["invoke"])

        stack, calls, verdict = self._patched_safe_return(persist_ok=False)
        with stack:
            records = self.s2._safe_return(
                ROOT, ROOT, "debug_cutoff", BOOT_PIN, "run1",
                {}, None, [], verdict)
        self.assertFalse(records["ok"])
        self.assertIn("persist_return_reason", records["failures"])
        self.assertTrue(calls["invoke"])

    def test_safe_return_flags_failed_unmount_and_return_mounts(self):
        stack, _, verdict = self._patched_safe_return(
            unmount_results=[{"id": "overlay_mount", "target": "/mnt/x",
                              "ok": False,
                              "reason": "owned_mount_changed"}],
            return_mounts={"ok": False, "failed": ["/mnt/x"]})
        with stack:
            records = self.s2._safe_return(
                ROOT, ROOT, "debug_cutoff", BOOT_PIN, "run1",
                {}, None, [], verdict)
        self.assertFalse(records["ok"])
        self.assertIn(
            "unmount:overlay_mount:owned_mount_changed",
            records["failures"])
        self.assertIn("return_mounts", records["failures"])


class RunLiveLifecycleTest(unittest.TestCase):
    def test_run_live_teardown_helper_nonzero_is_not_success(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            status, captured, _ = run_live_scenario(
                temp_dir,
                safe_return_result={"status": "invoked", "path": "/helper",
                                    "returncode": 7})
        self.assertFalse(status["ok"])
        self.assertEqual(status["reason"], "debug_cutoff")
        self.assertFalse(status["teardown_ok"])
        self.assertEqual(status["failure"], "teardown_failed")
        self.assertIn("safe_return_helper_rc:7",
                      status["teardown_failures"])
        self.assertFalse(status["detail"]["teardown"]["ok"])
        self.assertTrue(captured["safe_return_calls"])

    def test_run_live_teardown_exception_is_not_success(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            status, _, _ = run_live_scenario(
                temp_dir,
                safe_return_override=mock.Mock(
                    side_effect=RuntimeError("teardown boom")))
        self.assertFalse(status["ok"])
        self.assertFalse(status["teardown_ok"])
        self.assertEqual(status["failure"], "teardown_failed")
        self.assertIn("teardown_exception:RuntimeError",
                      status["teardown_failures"])
        self.assertFalse(status["detail"]["teardown"]["ok"])

    def test_run_live_passes_real_thermal_verdict_not_clock(self):
        verdict = healthy_verdict()
        thermal = FakeThermalModule(guard=FakeGuard(verdict=verdict))
        with tempfile.TemporaryDirectory() as temp_dir:
            status, captured, _ = run_live_scenario(
                temp_dir, thermal=thermal,
                wall_clock_result={"schema": 1, "status": "refused",
                                   "reason": "clock_set_not_observed",
                                   "method": "none"})
        self.assertTrue(status["ok"])
        self.assertEqual(status["reason"], "debug_cutoff")
        self.assertTrue(status["teardown_ok"])
        passed = captured["persist"][0]["safety_status"]
        self.assertTrue(passed["safe_to_continue"])
        self.assertFalse(passed["return_required"])
        self.assertEqual(passed["thermal"]["valid_zone_count"], 1)
        self.assertTrue(passed["fresh"])
        self.assertEqual(passed["status"], "ok")
        self.assertEqual(thermal.guard.calls[0][1], 35.0)

        critical = critical_verdict()
        thermal = FakeThermalModule(guard=FakeGuard(verdict=critical))
        with tempfile.TemporaryDirectory() as temp_dir:
            status, captured, _ = run_live_scenario(
                temp_dir, thermal=thermal,
                wall_clock_result={"schema": 1, "status": "applied",
                                   "reason": None,
                                   "method": "clock_settime"})
        self.assertFalse(status["ok"])
        self.assertEqual(status["reason"], "thermal_zone_critical")
        passed = captured["persist"][0]["safety_status"]
        self.assertFalse(passed["safe_to_continue"])
        self.assertTrue(passed["return_required"])
        self.assertEqual(passed["thermal"]["critical_zones"],
                         ["thermal_zone0"])
        self.assertIn("thermal_zone_critical",
                      [row["code"] for row in passed["reasons"]])

    def test_run_live_thermal_init_failure_is_marked_and_bounded(self):
        thermal = FakeThermalModule(init_error=ValueError("bad_profile"))
        with tempfile.TemporaryDirectory() as temp_dir:
            status, captured, _ = run_live_scenario(
                temp_dir, thermal=thermal)
        self.assertFalse(status["ok"])
        self.assertEqual(status["reason"], "thermal_guard_unavailable")
        self.assertEqual(status["detail"]["thermal"]["status"],
                         "init_failed")
        self.assertFalse(status["detail"]["thermal"]["fresh"])
        self.assertTrue(captured["safe_return_calls"])
        passed = captured["persist"][0]["safety_status"]
        self.assertFalse(passed["safe_to_continue"])
        self.assertTrue(passed["return_required"])
        self.assertFalse(passed["fresh"])
        self.assertEqual(passed["status"], "thermal_guard_unavailable")

    def test_run_live_thermal_sample_failure_is_bounded(self):
        guard = FakeGuard(error=OSError("thermal_bus"))
        thermal = FakeThermalModule(guard=guard)
        with tempfile.TemporaryDirectory() as temp_dir:
            status, captured, _ = run_live_scenario(
                temp_dir, thermal=thermal, up_step=1.0)
        self.assertFalse(status["ok"])
        self.assertEqual(status["reason"], "thermal_telemetry_missing")
        self.assertEqual(len(guard.calls), 2)
        self.assertEqual(status["detail"]["thermal"]["status"],
                         "sample_failed")
        self.assertEqual(status["detail"]["thermal"]["consecutive_failures"],
                         2)
        passed = captured["persist"][0]["safety_status"]
        self.assertFalse(passed["safe_to_continue"])
        self.assertTrue(passed["return_required"])
        self.assertFalse(passed["fresh"])
        self.assertEqual(passed["consecutive_failures"], 2)

        stale = healthy_verdict()
        stale["thermal"]["valid_zone_count"] = 0
        guard = FakeGuard(verdict=stale)
        thermal = FakeThermalModule(guard=guard)
        with tempfile.TemporaryDirectory() as temp_dir:
            status, captured, _ = run_live_scenario(
                temp_dir, thermal=thermal, up_step=1.0)
        self.assertFalse(status["ok"])
        self.assertEqual(status["reason"], "thermal_telemetry_missing")
        self.assertEqual(len(guard.calls), 2)
        self.assertEqual(
            captured["persist"][0]["safety_status"]["status"],
            "thermal_telemetry_missing")

    def test_run_live_battery_critical_without_valid_zones_returns_immediately(self):
        from core.thermal import thermal_guard_fix as tg
        verdict = tg.ThermalGuard().sample([], 60.0)
        self.assertTrue(verdict["return_required"])
        self.assertEqual(verdict["thermal"]["valid_zone_count"], 0)
        self.assertIn("battery_temp_high",
                      [row["code"] for row in verdict["reasons"]])
        guard = FakeGuard(verdict=verdict)
        thermal = FakeThermalModule(guard=guard)
        with tempfile.TemporaryDirectory() as temp_dir:
            status, captured, _ = run_live_scenario(
                temp_dir, thermal=thermal, up_step=1.0)
        self.assertFalse(status["ok"])
        self.assertEqual(status["reason"], "thermal_zone_critical")
        self.assertEqual(len(guard.calls), 1)
        passed = captured["persist"][0]["safety_status"]
        self.assertIs(passed["return_required"], True)
        self.assertIs(passed["safe_to_continue"], False)
        self.assertTrue(passed["fresh"])
        self.assertEqual(passed["status"], "ok")
        self.assertEqual(passed["thermal"]["valid_zone_count"], 0)
        self.assertIn("battery_temp_high",
                      [row["code"] for row in passed["reasons"]])

    def test_run_live_rearms_late_powerkey_node(self):
        def discover(call):
            rows = [{"event": "/dev/input/event0", "name": "gpio-keys",
                     "readable": True}]
            if call >= 2:
                rows.append({"event": "/dev/input/event6",
                             "name": "pmic_pwrkey", "readable": True})
            return rows

        powerkey = FakePowerkeyModule(discover)
        with tempfile.TemporaryDirectory() as temp_dir:
            status, _, _ = run_live_scenario(
                temp_dir, powerkey=powerkey,
                powerkey_readable=lambda row: True)
        self.assertTrue(status["ok"])
        self.assertGreaterEqual(powerkey.discover_calls, 2)
        instance = powerkey.instances[0]
        self.assertEqual(instance.arm_calls[0][0]["event"],
                         "/dev/input/event6")
        self.assertEqual(instance.arm_calls[0][0]["readable"], True)
        self.assertEqual(instance.armed_events,
                         ["/dev/input/event0", "/dev/input/event6"])
        self.assertIn("/dev/input/event6",
                      status["detail"]["powerkeys"]["armed_events"])
        self.assertTrue(status["detail"]["powerkeys"]["arm_attempted"])

    def test_late_powerkey_missing_device_node_is_unreadable(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            missing = str(Path(temp_dir) / "dev" / "input" / "event6")
            readable_file = Path(temp_dir) / "event0"
            readable_file.write_text("present\n", encoding="utf8")
            s2 = load_module("bml_stage2_power_missing_under_test",
                             STAGE2_PATH)
            self.assertFalse(s2._power_key_node_readable(
                {"event": missing}))
            self.assertTrue(s2._power_key_node_readable(
                {"event": str(readable_file)}))

            arm_calls = []

            class Keys:
                def __init__(self):
                    self.fds = [1]
                    self.armed_events = ["/dev/input/event0"]
                    self.arm_error = None

                def arm(self, rows):
                    arm_calls.append([dict(row) for row in rows])

            class Powerkey:
                def discover_power_keys(self):
                    return [
                        {"event": "/dev/input/event0",
                         "name": "gpio-keys"},
                        {"event": missing, "name": "pmic_pwrkey",
                         "readable": True},
                    ]

            state = {"rows": [], "next_scan": 0.0, "next_arm": 0.0,
                     "arm_attempted": False}
            rows = s2._power_key_snapshot(
                Powerkey(), Keys(), state, 10.0)
            self.assertIn(missing, [row["event"] for row in rows])
            self.assertEqual(len(arm_calls), 1)
            late = [row for row in arm_calls[0]
                    if row["event"] == missing]
            self.assertEqual(len(late), 1)
            self.assertIs(late[0]["readable"], False)

    def test_power_key_snapshot_rate_limits_scan_and_retries_arm(self):
        s2 = load_module("bml_stage2_power_under_test", STAGE2_PATH)
        discover_calls = []
        arm_calls = []

        class Keys:
            def __init__(self):
                self.fds = [1]
                self.armed_events = ["/dev/input/event0"]
                self.arm_error = None

            def arm(self, rows):
                arm_calls.append([dict(row) for row in rows])
                if len(arm_calls) == 1:
                    self.arm_error = "power_key_node_missing"
                    raise OSError("missing")
                for row in rows:
                    if row["event"] not in self.armed_events:
                        self.armed_events.append(row["event"])

        class Powerkey:
            def discover_power_keys(self):
                discover_calls.append(True)
                rows = [{"event": "/dev/input/event0", "name": "gpio-keys"}]
                rows.append({"event": "/dev/input/event6",
                             "name": "pmic_pwrkey"})
                return rows

        keys = Keys()
        state = {"rows": [{"event": "/dev/input/event0",
                           "name": "gpio-keys"}],
                 "next_scan": 0.0, "next_arm": 0.0, "arm_attempted": False}
        rows = s2._power_key_snapshot(Powerkey(), keys, state, 10.0)
        self.assertEqual(len(discover_calls), 1)
        self.assertEqual([row["event"] for row in rows],
                         ["/dev/input/event6", "/dev/input/event0"])
        self.assertEqual(len(arm_calls), 1)
        self.assertEqual(keys.arm_error, "power_key_arm_failed")
        # Within the retry interval no second scan or arm happens.
        s2._power_key_snapshot(Powerkey(), keys, state, 12.0)
        self.assertEqual(len(discover_calls), 1)
        self.assertEqual(len(arm_calls), 1)
        # At the retry deadline only the still-unarmed node is retried.
        s2._power_key_snapshot(Powerkey(), keys, state, 15.0)
        self.assertEqual(len(arm_calls), 2)
        self.assertEqual(arm_calls[1][0]["event"], "/dev/input/event6")
        self.assertIn("/dev/input/event6", keys.armed_events)
        self.assertEqual(keys.armed_events.count("/dev/input/event0"), 1)
        # No further arm attempt once every discovered node is armed.
        s2._power_key_snapshot(Powerkey(), keys, state, 25.0)
        self.assertEqual(len(arm_calls), 2)

        # A missing PMIC node rescans only on the 10 s cadence.
        class SlowPowerkey:
            def __init__(self):
                self.calls = 0

            def discover_power_keys(self):
                self.calls += 1
                return [{"event": "/dev/input/event0", "name": "gpio-keys"}]

        slow = SlowPowerkey()
        slow_keys = Keys()
        slow_keys.armed_events = ["/dev/input/event0"]
        slow_state = {
            "rows": [{"event": "/dev/input/event0", "name": "gpio-keys"}],
            "next_scan": 0.0, "next_arm": 0.0, "arm_attempted": False}
        s2._power_key_snapshot(slow, slow_keys, slow_state, 10.0)
        self.assertEqual(slow.calls, 1)
        s2._power_key_snapshot(slow, slow_keys, slow_state, 15.0)
        self.assertEqual(slow.calls, 1)
        s2._power_key_snapshot(slow, slow_keys, slow_state, 20.0)
        self.assertEqual(slow.calls, 2)


class MicrophoneBridgeFilterTest(unittest.TestCase):
    def setUp(self):
        self.mic = load_module("bml_mic_bridge_under_test", MIC_PATH)

    def test_synced_bridge_hash_and_defaults(self):
        raw = MIC_PATH.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), MIC_SHA256)
        self.assertEqual(len(self.mic.DOUBLE_MIC_CONTROLS), 18)
        self.assertEqual(len(self.mic.SPEAKER_GUARD_CONTROLS), 4)
        self.assertTrue(self.mic.is_peak_monitor_stream({
            "media.name": '"PlasmaPA-VolumeMeter"',
            "application.name": '"plasmashell"'}))
        self.assertFalse(self.mic.is_peak_monitor_stream({
            "media.name": '"Audio recording"',
            "application.name": '"Chromium"'},
            "s16le 2ch 48000Hz"))

    def test_plasma_volume_meter_filtered_real_recorder_kept(self):
        mic = self.mic
        active, ignored = mic.source_output_activity(
            PLASMA_METER_BLOCK, "40", "vivo_pad_mic")
        self.assertEqual((active, ignored), (False, 1))
        active, ignored = mic.source_output_activity(
            PLASMA_METER_BLOCK, "41", "vivo_pad_mic")
        self.assertEqual((active, ignored), (False, 0))
        active, ignored = mic.source_output_activity(
            CHROMIUM_RECORD_BLOCK, "40", "vivo_pad_mic")
        self.assertEqual((active, ignored), (True, 0))
        mixed = PLASMA_METER_BLOCK + CHROMIUM_RECORD_BLOCK
        active, ignored = mic.source_output_activity(
            mixed, "40", "vivo_pad_mic")
        self.assertEqual((active, ignored), (True, 1))
        active, ignored = mic.source_output_activity(
            OTHER_SOURCE_BLOCK, "40", "vivo_pad_mic")
        self.assertEqual((active, ignored), (False, 0))
        short_meter = (
            '55\t40\t54\tPipeWire\tfloat32le 1ch 25Hz\t'
            'media.name="PlasmaPA-VolumeMeter"\n')
        active, ignored = mic.source_output_activity(short_meter, "40")
        self.assertEqual((active, ignored), (True, 0))

    def test_mic_bridge_consumer_does_not_spawn_for_plasma_meter(self):
        mic = self.mic
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            args = argparse.Namespace(
                source_name="vivo_pad_mic",
                source_desc="vivo Pad6 Pro Microphones",
                fifo=str(temp / "mic.fifo"),
                run_dir=str(temp / "run"),
                log=str(temp / "mic.log"),
                status=str(temp / "mic-status.json"),
                producer=str(temp / "agm_mic_stream"),
                agm_lib="/opt/kde-agm/lib",
                pcm_shim="/opt/kde-agm/lib/libpcmopen_plugin.so",
                be_shim="/opt/kde-agm/lib/libagmbech2.so",
                card=100, device=101, rate=48000, channels=2,
                control_card="0",
                intf="CODEC_DMA-LPAIF_RXTX-TX-3",
                dkv="0xA3000001", skv="0xB1000001",
                backend_conf="/etc/backend_conf.xml",
                idle_stop=3.0, fifo_wait=5.0, sleep_lock=[])
            bridge = mic.MicBridge(args)
            bridge.source_index = 40
            bridge.source_valid = True
            outputs = {"text": PLASMA_METER_BLOCK}
            bridge.pulse = lambda argv, timeout=5: (0, outputs["text"])
            starts = []
            bridge.start_capture = lambda: starts.append("spawn")
            active = bridge.consumer_active()
            if active:
                bridge.start_capture()
            self.assertFalse(active)
            self.assertEqual(starts, [])
            log_text = (temp / "mic.log").read_text(encoding="utf-8")
            self.assertEqual(log_text.count("MIC_IGNORE_PEAK_MONITOR"), 1)
            self.assertIn("count=1", log_text)
            bridge.consumer_active()
            self.assertEqual(
                (temp / "mic.log").read_text(encoding="utf-8").count(
                    "MIC_IGNORE_PEAK_MONITOR"), 1)
            outputs["text"] = PLASMA_METER_BLOCK + CHROMIUM_RECORD_BLOCK
            active = bridge.consumer_active()
            if active:
                bridge.start_capture()
            self.assertTrue(active)
            self.assertEqual(starts, ["spawn"])


class DeduplicationTest(unittest.TestCase):
    def test_ledger_parser_single_canonical_module_and_shim(self):
        canonical = load_module("bml_ledger_canonical", LEDGER_PATH)
        shim = load_module("bml_ledger_shim", LEDGER_SHIM_PATH)
        report_text = (
            "# ram16g_ro_ledger v1.3.2\n"
            "end=1\n"
            "garbage-without-equals\n")
        self.assertEqual(canonical.parse_kv("a=1 b=two"),
                         shim.parse_kv("a=1 b=two"))
        left = canonical.build_bucket_report(
            canonical.parse_report(report_text))
        right = shim.build_bucket_report(shim.parse_report(report_text))
        self.assertEqual(left, right)
        canonical_text = LEDGER_PATH.read_text(encoding="utf-8")
        shim_text = LEDGER_SHIM_PATH.read_text(encoding="utf-8")
        self.assertNotIn("codex_exclude", canonical_text)
        self.assertNotIn("codex_exclude", shim_text)
        self.assertIn("profile_exclude", canonical_text)
        self.assertLess(len(shim_text), 1200)
        self.assertGreater(len(canonical_text), 10000)

        # Device flattened layout: controller/ledger_parser.py loads the
        # canonical copy under controller/devices/vivo-pad6-pro-sm8850/.
        with tempfile.TemporaryDirectory() as temp_dir:
            controller = Path(temp_dir) / "controller"
            device_dir = (controller / "devices" / "vivo-pad6-pro-sm8850")
            device_dir.mkdir(parents=True)
            (device_dir / "ledger_parser.py").write_bytes(
                LEDGER_PATH.read_bytes())
            flattened = controller / "ledger_parser.py"
            flattened.write_bytes(LEDGER_SHIM_PATH.read_bytes())
            loaded = load_module("bml_ledger_flattened", flattened)
            self.assertEqual(loaded.parse_kv("x=9"), {"x": "9"})

    def test_build_aux_content_single_canonical_module_and_shim(self):
        canonical_text = AUX_CANONICAL.read_text(encoding="utf-8")
        shim_text = AUX_SHIM.read_text(encoding="utf-8")
        self.assertIn("def main()", canonical_text)
        self.assertNotIn("def main()", shim_text)
        self.assertLess(len(shim_text), 900)
        self.assertIn("SPDX-License-Identifier: GPL-2.0", shim_text)
        self.assertIn("build_aux_content.py", shim_text)
        self.assertIn("parents[2]", shim_text)
        result = subprocess.run(
            [sys.executable, "-B", str(AUX_SHIM), "--help"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            encoding="utf-8", errors="replace", timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--kernel", result.stdout)

    def test_shared_kernel_sources_are_single_copy_with_wrappers(self):
        self.assertTrue(COMMON_KERNEL_DIR.is_dir())
        for name in SHARED_KERNEL_NAMES:
            common = COMMON_KERNEL_DIR / name
            self.assertTrue(common.is_file(), name)
            self.assertGreater(common.stat().st_size, 400)
            for module_dir in ("stagec_joint", "stagec_payload"):
                wrapper = ROOT / "kernel" / module_dir / name
                self.assertTrue(wrapper.is_file(), wrapper)
                text = wrapper.read_text(encoding="utf-8")
                self.assertLess(len(text), 200)
                self.assertIn("../common/" + name, text)
                self.assertIn("SPDX-License-Identifier: GPL-2.0", text)
                self.assertNotIn("struct sc_context", text)


if __name__ == "__main__":
    unittest.main()
