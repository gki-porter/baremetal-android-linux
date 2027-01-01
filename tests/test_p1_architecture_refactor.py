"""P1 architecture refactor regressions: split modules, shared steps and diagnostics."""
from __future__ import annotations

import ast
import contextlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
STAGE2_PATH = ROOT / "core" / "stage2" / "native_local_stage2.py"
STAGE2_DIR = ROOT / "core" / "stage2"
BOOT_PIN = "b" * 16


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Stage2SplitAndSharedStepsTest(unittest.TestCase):
    def test_split_modules_exist_and_facade_reexports_symbols(self):
        for name in ("common.py", "mounts.py", "services.py", "staging.py",
                     "lifecycle.py"):
            path = STAGE2_DIR / name
            with self.subTest(module=name):
                self.assertTrue(path.is_file(), path)
                self.assertLess(len(path.read_text(encoding="utf-8").splitlines()),
                                4000)
        s2 = load_module("bml_stage2_p1_split", STAGE2_PATH)
        for symbol in (
                "build_mount_plan", "apply_mount_plan", "probe_dev_nodes",
                "repair_dev_nodes", "build_clock_plan", "apply_wall_clock",
                "stage_runtime_files", "_service_plan", "_session_plan",
                "_start_connectivity", "_safe_return", "run_live", "main",
                "build_bluetooth_steps"):
            self.assertTrue(hasattr(s2, symbol), symbol)
        # The implementation functions live in the split modules.
        self.assertEqual(s2._service_plan.__module__, "core.stage2.services")
        self.assertEqual(s2.build_mount_plan.__module__, "core.stage2.mounts")
        self.assertEqual(s2.run_live.__module__, "core.stage2.lifecycle")

    def test_bluetooth_plan_and_execute_share_exact_step_definitions(self):
        s2 = load_module("bml_stage2_p1_bt", STAGE2_PATH)
        plan = s2._service_plan(ROOT)
        bt_plan = next(entry for entry in plan if entry["role"] == "bt_8m")
        planned_steps = bt_plan["steps"]
        self.assertEqual([step["name"] for step in planned_steps],
                         ["attach", "bluetoothd", "power_on"])
        self.assertIn(["/usr/bin/bluetoothctl", "power", "on"],
                      [step["argv"] for step in planned_steps])

        spawn_calls = []
        commands = []

        def fake_spawn(kde_root, role, argv, env, log_path, children,
                       expected_binary=None):
            spawn_calls.append((role, list(argv), log_path))
            return {"role": role, "status": "started", "pid": 4242,
                    "argv": list(argv)}

        def fake_run(argv, timeout=10, env=None, cwd=None):
            commands.append(list(argv))
            return subprocess.CompletedProcess(argv, 0, "", "")

        with mock.patch.object(s2, "_binary_in_chroot",
                               lambda root, path: True), \
                mock.patch.object(s2, "_spawn_chroot", fake_spawn), \
                mock.patch.object(s2, "_run_command", fake_run):
            result = s2._start_connectivity(
                "/fake-chroot", {"PATH": "/usr/bin"}, {})
        bt_exec = result["bt_8m"]
        self.assertEqual(bt_exec["steps"], planned_steps)
        records = bt_exec["records"]
        self.assertEqual(len(records), len(planned_steps))
        for record, step in zip(records, planned_steps):
            self.assertEqual(record["step"], step["name"])
            self.assertEqual(record["role"], step["role"])
            self.assertEqual(record["argv"], step["argv"])
        # The planned power-on command is actually executed in live mode.
        power_record = records[2]
        self.assertEqual(power_record["status"], "ok")
        self.assertEqual(power_record["argv"],
                         ["/usr/bin/bluetoothctl", "power", "on"])
        self.assertIn(
            ["chroot", "/fake-chroot", "/usr/bin/bluetoothctl", "power",
             "on"], commands)

    def test_diagnostics_schema_and_secret_redaction(self):
        from core.diagnostics import exception_diagnostic
        entry = exception_diagnostic(
            "stage2", "op", RuntimeError("token=supersecret\nline2"),
            detail="password=hunter2 serial=ABC123")
        self.assertEqual(set(entry), {"stage", "op", "exc_type", "detail"})
        self.assertEqual(entry["stage"], "stage2")
        self.assertEqual(entry["op"], "op")
        self.assertEqual(entry["exc_type"], "RuntimeError")
        self.assertNotIn("hunter2", entry["detail"])
        self.assertNotIn("ABC123", entry["detail"])
        self.assertNotIn("\n", entry["detail"])
        self.assertIn("password=<redacted>", entry["detail"])
        self.assertIn("serial=<redacted>", entry["detail"])

    def test_run_live_unknown_exception_keeps_phase_and_type(self):
        s2 = load_module("bml_stage2_p1_live_error", STAGE2_PATH)

        class FakePowerKeys:
            fds = []
            armed_events = []
            arm_error = None

            def activate(self):
                pass

            def arm(self, rows):
                pass

            def seconds(self, now):
                return 0.0

            def close(self):
                pass

        class FakeThermalModule:
            def ThermalGuard(self, profile):
                return object()

        class FakePowerkeyModule:
            def discover_power_keys(self):
                return []

            def DpmsControl(self, kde_root):
                return object()

            def PowerKeys(self, keys, allow_empty=False, dpms=None):
                return FakePowerKeys()

        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            kde_root = temp / "kde_root"
            kde_root.mkdir()
            args = types.SimpleNamespace(
                launch_json=None, manual_return=None, boot_sha16=None,
                run_marker="p1err1")
            patches = [
                mock.patch.object(sys, "platform", "linux"),
                mock.patch.object(s2.os, "geteuid", lambda: 0, create=True),
                mock.patch.object(
                    s2.os, "uname",
                    lambda: types.SimpleNamespace(machine="aarch64"),
                    create=True),
                mock.patch.object(s2, "_boot_sha16",
                                  lambda *a, **k: BOOT_PIN),
                mock.patch.object(s2, "_uptime", lambda: 10.0),
                mock.patch.object(s2, "repair_dev_nodes",
                                  lambda *a, **k: {"ok": True,
                                                   "repaired": [],
                                                   "failed": []}),
                mock.patch.object(s2, "build_mount_plan",
                                  lambda *a, **k: {}),
                mock.patch.object(s2, "apply_mount_plan",
                                  lambda *a, **k: {"ok": True,
                                                   "operations": [],
                                                   "owned_mounts": []}),
                mock.patch.object(s2, "apply_wall_clock",
                                  lambda *a, **k: {"status": "applied"}),
                mock.patch.object(s2, "stage_runtime_files",
                                  lambda *a, **k: {"ok": True,
                                                   "staged": []}),
                mock.patch.object(
                    s2, "_load_helpers",
                    lambda root: {
                        "profile": object(),
                        "powerkey": FakePowerkeyModule(),
                        "touch": object(),
                        "thermal": FakeThermalModule(),
                    }),
                mock.patch.object(s2, "_resolve_python_in_chroot",
                                  lambda root: "/usr/bin/python3"),
                mock.patch.object(s2, "_select_preload", lambda root: None),
                mock.patch.object(s2, "_start_audio", lambda *a, **k: []),
                mock.patch.object(s2, "_start_connectivity",
                                  lambda *a, **k: []),
                mock.patch.object(s2, "_start_sensors", lambda *a, **k: []),
                mock.patch.object(s2, "_start_dynfreq", lambda *a, **k: []),
                mock.patch.object(s2, "_start_bridges", lambda *a, **k: []),
                mock.patch.object(
                    s2, "_start_session",
                    mock.Mock(side_effect=RuntimeError(
                        "token=supersecret boom"))),
                mock.patch.object(
                    s2, "_safe_return",
                    lambda *a, **k: {"ok": True, "failures": []}),
                mock.patch.object(s2, "RUNTIME_DIR", temp / "run"),
                mock.patch.object(s2, "KDE_ROOT", kde_root),
            ]
            with contextlib.ExitStack() as stack:
                for patcher in patches:
                    stack.enter_context(patcher)
                status = s2.run_live(args, ROOT)
        self.assertFalse(status["ok"])
        self.assertEqual(status["reason"], "stage2_failure")
        detail = status["detail"]
        self.assertEqual(detail["phase"], "start_session")
        self.assertEqual(detail["exception_type"], "RuntimeError")
        self.assertIn("start_session", detail["error"])
        self.assertIn("RuntimeError", detail["error"])
        diag = detail["diagnostics"][0]
        self.assertEqual(diag["stage"], "start_session")
        self.assertEqual(diag["op"], "run_live")
        self.assertEqual(diag["exc_type"], "RuntimeError")
        self.assertNotIn("supersecret", diag["detail"])

    def test_teardown_release_mounts_records_structured_diagnostic(self):
        handoff = load_module(
            "bml_handoff_p1_diag",
            ROOT / "core" / "handoff" / "teardown_return_fix.py")
        window = types.SimpleNamespace(kde="/mnt/kde_root")

        calls = {"n": 0}

        def bad_reader():
            calls["n"] += 1
            if calls["n"] == 1:
                raise ValueError("token=supersecret failed")
            return []

        result = handoff.release_return_mounts(
            window, mounts_reader=bad_reader, umount=lambda p: True,
            dm_remove=lambda: {"ok": True})
        self.assertEqual(len(result["diagnostics"]), 1)
        diag = result["diagnostics"][0]
        self.assertEqual(diag["stage"], "handoff")
        self.assertEqual(diag["op"], "release_return_mounts.read")
        self.assertEqual(diag["exc_type"], "ValueError")
        self.assertNotIn("supersecret", diag["detail"])
        self.assertIn("token=<redacted>", diag["detail"])

    def test_all_original_oversized_functions_are_under_100_lines(self):
        targets = {
            "devices/vivo-pad6-pro-sm8850/ledger_parser.py": (
                "parse_report", "report_complete"),
            "core/profile.py": ("validate_profile",),
            "core/handoff/teardown_return_fix.py": ("teardown",),
            "core/stage2/lifecycle.py": ("run_live",),
            "core/stage2/mounts.py": ("build_mount_plan", "apply_mount_plan"),
            "devices/vivo-pad6-pro-sm8850/runtime/backend.py": (
                "_prepare_cycle",),
            "devices/vivo-pad6-pro-sm8850/runtime/main.py": ("_run_boot",),
            "devices/vivo-pad6-pro-sm8850/deploy-from-pc.py": (
                "execute_deploy",),
            "core/orchestrator/preflight.py": ("run_preflight",),
            "core/thermal/dynfreq.py": ("run_experiment", "run_daemon"),
            "devices/vivo-pad6-pro-sm8850/runtime/tools/stage_c/"
            "build_aux_content.py": ("main",),
            "kernel/stagec_payload/make_payload_with_content.py": ("main",),
            "devices/vivo-pad6-pro-sm8850/runtime/tools/kgsl/"
            "gen_kgsl_dynamic_dtb.py": ("build_tier2_minimal_envelope",),
        }
        for rel, names in targets.items():
            tree = ast.parse((ROOT / rel).read_text(encoding="utf-8"))
            found = {
                node.name: node.end_lineno - node.lineno + 1
                for node in ast.walk(tree)
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                and node.name in names
            }
            for name in names:
                with self.subTest(file=rel, function=name):
                    self.assertIn(name, found)
                    self.assertLessEqual(found[name], 100)

    def test_ci_workflow_keeps_matrix_and_adds_new_gates(self):
        ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8")
        for token in (
                "unittest:", '["3.10", "3.11", "3.12"]',
                "c-cross-compile:", "gcc-aarch64-linux-gnu",
                "-Werror=misleading-indentation",
                "shell-lint:", "shellcheck -S error", "bash -n", "sh -n"):
            self.assertIn(token, ci)


if __name__ == "__main__":
    unittest.main()
