"""Offline tests for the v0.5.0 beginner one-click installer.

Every test mocks ADB and the deployer subprocess in memory; no real
``adb``, USB device or network access is used.  Serial values used in
these tests are synthetic placeholders and must never leak into output
or redacted JSON reports.
"""
from __future__ import annotations

import builtins
import contextlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
INSTALL_PATH = ROOT / "install.py"
SERIAL_ONE = "TESTSERIAL0001"
SERIAL_TWO = "TESTSERIAL0002"


def load_install_module():
    spec = importlib.util.spec_from_file_location(
        "bml_install_under_test", str(INSTALL_PATH))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FakeAdb:
    """Read-only mock ADB device implementing the doctor query subset."""

    def __init__(self):
        self.adb_available = True
        self.devices = [{"serial": SERIAL_ONE, "state": "device"}]
        self.model = "PA2671"
        self.device = "PA2671"
        self.kernel = ("6.12.58-android16-6-g0a092cc0037a-"
                       "abogki521987229-4k")
        self.vboot = "green"
        self.locked = "1"
        self.selinux = "Enforcing"
        self.panic_on_oops = "1"
        self.uid = "0"
        self.root_rc = 0
        self.root_err = ""
        self.calls = []
        self.root_call_serials = []

    def run(self, args, serial=None, timeout=30):
        self.calls.append((list(args), serial, timeout))
        if not self.adb_available:
            return 127, "", "adb: not found"
        if args and args[0] == "version":
            return 0, "Android Debug Bridge version 1.0.41\n", ""
        if args[:2] == ["devices", "-l"]:
            lines = ["List of devices attached"]
            for item in self.devices:
                lines.append(f"{item['serial']}\t{item['state']}")
            return 0, "\n".join(lines) + "\n", ""
        if args and args[0] == "shell" and "su -W -c" in args[1]:
            self.root_call_serials.append(serial)
            if self.root_rc != 0:
                return self.root_rc, "", self.root_err
            output = (
                f"MODEL={self.model}\n"
                f"DEVICE={self.device}\n"
                f"KERNEL={self.kernel}\n"
                f"VBOOT={self.vboot}\n"
                f"LOCKED={self.locked}\n"
                f"SELINUX={self.selinux}\n"
                f"OOPS={self.panic_on_oops}\n"
                f"UID={self.uid}\n"
            )
            return 0, output, ""
        return 1, "", "mock adb: unsupported command\n"


class BeginnerInstallerTest(unittest.TestCase):
    def setUp(self):
        self.install = load_install_module()
        self.fake = FakeAdb()
        self._orig_adb_runner = self.install.run_adb_command
        self._orig_deployer = self.install.run_deployer
        self._orig_input = builtins.input
        self.install.run_adb_command = self.fake.run
        self.old_cwd = Path.cwd()
        self.temp = tempfile.TemporaryDirectory()
        self.temp_path = Path(self.temp.name)
        os.chdir(self.temp_path)

    def tearDown(self):
        self.install.run_adb_command = self._orig_adb_runner
        self.install.run_deployer = self._orig_deployer
        builtins.input = self._orig_input
        os.chdir(self.old_cwd)
        self.temp.cleanup()

    def run_cli(self, argv):
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = self.install.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def make_artifacts(self):
        out_dir = self.temp_path / "out"
        out_dir.mkdir(exist_ok=True)
        (out_dir / "release.tar").write_bytes(b"bml-release-fixture")
        (out_dir / "kde-rootfs.img").write_bytes(b"bml-rootfs-fixture")
        (out_dir / "python-runtime.tar.gz").write_bytes(
            b"bml-runtime-fixture")
        return out_dir

    def fake_deployer(self, calls, apply_rc=0):
        out_dir = self.temp_path / "out"

        def runner(deploy_args, timeout=3600):
            calls.append(list(deploy_args))
            if "--dry-run" in deploy_args:
                plan = {
                    "device_profile": "vivo-pad6-pro-sm8850",
                    "soc": "SM8850",
                    "model_ids": ["PA2671", "DPD2540"],
                    "dry_run": True,
                    "device_actions": 0,
                    "steps": [
                        "verify_adb_and_device_invariants",
                        "deploy_controller_tree",
                        "install_kde_rootfs_image",
                    ],
                    "package": str(out_dir / "release.tar"),
                    "package_sha256": "a" * 64,
                    "rootfs": str(out_dir / "kde-rootfs.img"),
                    "rootfs_sha256": "b" * 64,
                    "rootfs_bytes": 19,
                    "python_runtime": {
                        "enabled": True,
                        "source": str(out_dir / "python-runtime.tar.gz"),
                    },
                }
                return 0, json.dumps(plan), ""
            if apply_rc == 0:
                return 0, "deploy ok\n", ""
            return apply_rc, "", "deploy failed\n"

        return runner

    def failed_check(self, data, check_id):
        for item in data["checks"]:
            if item["id"] == check_id:
                return item
        self.fail("missing check " + check_id)

    # -- doctor ---------------------------------------------------------
    def test_doctor_all_green_json_has_no_serial(self):
        report_path = self.temp_path / "report.json"
        rc, out, err = self.run_cli(
            ["--doctor", "--lang", "en", "--json",
             "--report", str(report_path)])
        self.assertEqual(rc, 0, err)
        data = json.loads(out)
        self.assertTrue(data["ok"])
        self.assertEqual(data["mode"], "doctor")
        self.assertEqual(data["blockers"], [])
        ids = {item["id"] for item in data["checks"]}
        for expected in (
                "python_version", "adb_available", "adb_devices", "su_root",
                "device_model", "kernel_version", "stock_verified_boot",
                "stock_bootloader_locked", "stock_selinux",
                "stock_panic_on_oops", "local_artifacts"):
            self.assertIn(expected, ids)
        for item in data["checks"]:
            if item["id"] == "local_artifacts":
                self.assertEqual(item["status"], "warn")
            else:
                self.assertEqual(item["status"], "pass")
        self.assertNotIn(SERIAL_ONE, out)
        self.assertNotIn(SERIAL_ONE, err)
        report_text = report_path.read_text(encoding="utf-8")
        self.assertNotIn(SERIAL_ONE, report_text)
        self.assertTrue(json.loads(report_text)["ok"])
        self.assertTrue(data["redaction"]["serials_redacted"])

    def test_doctor_language_zh_and_en_human(self):
        rc, out_zh, err_zh = self.run_cli(["--doctor", "--lang", "zh"])
        self.assertEqual(rc, 0, err_zh)
        self.assertIn("Python 版本", out_zh)
        self.assertIn("体检结果: 通过", out_zh)
        self.assertNotIn(SERIAL_ONE, out_zh)
        rc, out_en, err_en = self.run_cli(["--doctor", "--lang", "en"])
        self.assertEqual(rc, 0, err_en)
        self.assertIn("Python version", out_en)
        self.assertIn("Doctor result: PASS", out_en)
        self.assertNotIn(SERIAL_ONE, out_en)

    def test_doctor_missing_adb(self):
        self.fake.adb_available = False
        rc, out, err = self.run_cli(["--doctor", "--lang", "en", "--json"])
        self.assertNotEqual(rc, 0)
        data = json.loads(out)
        self.assertFalse(data["ok"])
        self.assertIn("adb_available", data["blockers"])
        check = self.failed_check(data, "adb_available")
        self.assertIn("adb", check["detail"].lower())
        self.assertIn("Platform Tools", check["hint"])
        self.assertNotIn("Traceback", out + err)

    def test_doctor_zero_devices(self):
        self.fake.devices = []
        rc, out, err = self.run_cli(["--doctor", "--lang", "en", "--json"])
        self.assertNotEqual(rc, 0)
        data = json.loads(out)
        self.assertIn("adb_devices", data["blockers"])
        check = self.failed_check(data, "adb_devices")
        self.assertIn("0 devices", check["detail"])
        self.assertIn("USB debugging", check["hint"])
        self.assertNotIn("Traceback", out + err)

    def test_doctor_multiple_devices_requires_serial_and_redacts(self):
        self.fake.devices = [
            {"serial": SERIAL_ONE, "state": "device"},
            {"serial": SERIAL_TWO, "state": "device"},
        ]
        rc, out, _err = self.run_cli(["--doctor", "--lang", "en", "--json"])
        self.assertNotEqual(rc, 0)
        data = json.loads(out)
        self.assertIn("adb_devices", data["blockers"])
        check = self.failed_check(data, "adb_devices")
        self.assertIn("--serial", check["hint"])
        self.assertIn("2", check["detail"])
        self.assertNotIn(SERIAL_ONE, out)
        self.assertNotIn(SERIAL_TWO, out)
        rc2, out2, err2 = self.run_cli(
            ["--doctor", "--lang", "en", "--json", "--serial", SERIAL_TWO])
        self.assertEqual(rc2, 0, err2)
        data2 = json.loads(out2)
        self.assertTrue(data2["ok"])
        self.assertEqual(self.fake.root_call_serials, [SERIAL_TWO])
        self.assertNotIn(SERIAL_TWO, out2)

    def test_doctor_unauthorized_device(self):
        self.fake.devices = [{"serial": SERIAL_ONE, "state": "unauthorized"}]
        rc, out, _err = self.run_cli(["--doctor", "--lang", "en", "--json"])
        self.assertNotEqual(rc, 0)
        data = json.loads(out)
        self.assertIn("adb_devices", data["blockers"])
        check = self.failed_check(data, "adb_devices")
        self.assertIn("unauthorized", check["detail"])
        self.assertIn("Allow USB debugging", check["hint"])
        self.assertEqual(self.fake.root_call_serials, [])

    def test_doctor_missing_su(self):
        self.fake.root_rc = 127
        self.fake.root_err = "su: inaccessible or not found\n"
        rc, out, _err = self.run_cli(["--doctor", "--lang", "zh", "--json"])
        self.assertNotEqual(rc, 0)
        data = json.loads(out)
        self.assertIn("su_root", data["blockers"])
        check = self.failed_check(data, "su_root")
        self.assertIn("su", check["detail"].lower())
        self.assertIn("su/root", check["hint"])
        self.assertEqual(
            self.failed_check(data, "device_model")["status"], "skip")
        self.assertNotIn("Traceback", out)

    def test_doctor_stock_invariant_failures(self):
        cases = (
            ("vboot", "orange", "stock_verified_boot"),
            ("locked", "0", "stock_bootloader_locked"),
            ("selinux", "Permissive", "stock_selinux"),
            ("panic_on_oops", "0", "stock_panic_on_oops"),
            ("model", "SM8750", "device_model"),
        )
        for attr, value, check_id in cases:
            with self.subTest(case=attr):
                fake = FakeAdb()
                setattr(fake, attr, value)
                self.install.run_adb_command = fake.run
                rc, out, _err = self.run_cli(
                    ["--doctor", "--lang", "en", "--json"])
                self.assertNotEqual(rc, 0)
                data = json.loads(out)
                self.assertIn(check_id, data["blockers"])
                check = self.failed_check(data, check_id)
                self.assertEqual(check["status"], "fail")
                self.assertTrue(check["hint"])

    def test_doctor_ota_kernel_mismatch(self):
        self.fake.kernel = "6.12.99-android16-gki"
        rc, out, _err = self.run_cli(["--doctor", "--lang", "en", "--json"])
        self.assertNotEqual(rc, 0)
        data = json.loads(out)
        self.assertIn("kernel_version", data["blockers"])
        check = self.failed_check(data, "kernel_version")
        self.assertIn("6.12.58", check["detail"])
        self.assertIn("OTA", check["hint"])
        self.assertIn("calibrate_ota.py", check["hint"])

    # -- artifact discovery and dry-run ---------------------------------
    def test_discover_artifacts_out_directory(self):
        out_dir = self.make_artifacts()
        artifacts = self.install.discover_artifacts(self.temp_path)
        self.assertTrue(artifacts["package"]["found"])
        self.assertTrue(artifacts["rootfs"]["found"])
        self.assertTrue(artifacts["python_runtime"]["found"])
        self.assertEqual(artifacts["package"]["path"], "out/release.tar")
        self.assertEqual(artifacts["rootfs"]["path"], "out/kde-rootfs.img")
        self.assertEqual(
            artifacts["python_runtime"]["path"],
            "out/python-runtime.tar.gz")
        self.assertEqual(artifacts["package"]["bytes"], 19)
        (out_dir / "python-runtime.tar.gz").unlink()
        artifacts2 = self.install.discover_artifacts(self.temp_path)
        self.assertFalse(artifacts2["python_runtime"]["found"])
        self.assertTrue(artifacts2["package"]["found"])
        (out_dir / "release.tar").unlink()
        (self.temp_path / "release.tar").write_bytes(b"root-release-fixture")
        artifacts3 = self.install.discover_artifacts(self.temp_path)
        self.assertEqual(artifacts3["package"]["path"], "release.tar")

    def test_default_dry_run_discovers_artifacts_and_never_applies(self):
        self.make_artifacts()
        calls = []
        self.install.run_deployer = self.fake_deployer(calls)
        report_path = self.temp_path / "dryrun-report.json"
        rc, out, err = self.run_cli(["--lang", "en", "--report",
                                     str(report_path)])
        self.assertEqual(rc, 0, err)
        self.assertEqual(len(calls), 1)
        deploy_args = calls[0]
        self.assertIn("--dry-run", deploy_args)
        self.assertNotIn("--yes", deploy_args)
        for flag, name in (
                ("--package", "release.tar"),
                ("--rootfs", "kde-rootfs.img"),
                ("--python-runtime", "python-runtime.tar.gz")):
            index = deploy_args.index(flag)
            self.assertTrue(deploy_args[index + 1].endswith(name))
        self.assertIn("Read-only dry-run plan", out)
        self.assertIn("verify_adb_and_device_invariants", out)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertTrue(report["ok"])
        self.assertEqual(report["device_actions"], 0)
        self.assertTrue(report["plan_summary"]["dry_run"])
        self.assertEqual(report["deploy"], None)
        self.assertNotIn(SERIAL_ONE, out)

    def test_explicit_dry_run_json_contains_plan_summary(self):
        calls = []
        self.install.run_deployer = self.fake_deployer(calls)
        rc, out, err = self.run_cli(["--dry-run", "--lang", "en", "--json"])
        self.assertEqual(rc, 0, err)
        data = json.loads(out)
        self.assertTrue(data["ok"])
        self.assertEqual(data["mode"], "dry_run")
        self.assertEqual(data["device_actions"], 0)
        self.assertEqual(data["plan_summary"]["device_actions"], 0)
        self.assertIn("verify_adb_and_device_invariants",
                      data["plan_summary"]["steps"])

    def test_real_deployer_dry_run_integration_offline(self):
        rc, out, err = self.run_cli(
            ["--dry-run", "--lang", "en", "--json"])
        self.assertEqual(rc, 0, err)
        data = json.loads(out)
        self.assertTrue(data["ok"])
        self.assertEqual(data["mode"], "dry_run")
        self.assertEqual(data["plan_summary"]["device_actions"], 0)
        self.assertEqual(data["plan_summary"]["device_profile"],
                         "vivo-pad6-pro-sm8850")
        self.assertIn("verify_adb_and_device_invariants",
                      data["plan_summary"]["steps"])
        self.assertEqual(data["deploy"], None)
        self.assertNotIn(SERIAL_ONE, out)

    # -- apply fail-closed and delegation -------------------------------
    def test_apply_blocked_when_doctor_fails_with_numbered_advice(self):
        self.make_artifacts()
        self.fake.selinux = "Permissive"
        calls = []
        self.install.run_deployer = self.fake_deployer(calls)
        rc, out, err = self.run_cli(["--apply", "--lang", "en"])
        self.assertNotEqual(rc, 0)
        self.assertEqual(calls, [])
        self.assertIn("1. ", out)
        self.assertIn("Fix:", out)
        self.assertIn("Aborted safely", out)
        self.assertNotIn("Traceback", out + err)

    def test_apply_blocked_when_artifacts_missing(self):
        calls = []
        self.install.run_deployer = self.fake_deployer(calls)
        rc, out, err = self.run_cli(["--apply", "--lang", "zh"])
        self.assertNotEqual(rc, 0)
        self.assertEqual(calls, [])
        self.assertIn("1. ", out)
        self.assertIn("缺少", out)
        self.assertIn("release.tar", out)
        self.assertIn("已安全中止", out)
        self.assertNotIn("Traceback", out + err)

    def test_apply_delegates_to_deployer_with_all_artifacts(self):
        self.make_artifacts()
        calls = []
        self.install.run_deployer = self.fake_deployer(calls)
        report_path = self.temp_path / "apply-report.json"
        rc, out, err = self.run_cli(
            ["--apply", "--lang", "en", "--yes",
             "--report", str(report_path)])
        self.assertEqual(rc, 0, err)
        self.assertEqual(len(calls), 1)
        deploy_args = calls[0]
        self.assertNotIn("--dry-run", deploy_args)
        self.assertIn("--yes", deploy_args)
        self.assertIn("--package", deploy_args)
        self.assertIn("--rootfs", deploy_args)
        self.assertIn("--python-runtime", deploy_args)
        self.assertIn("Deployment complete", out)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertTrue(report["ok"])
        self.assertTrue(report["deploy"]["invoked"])
        self.assertTrue(report["deploy"]["ok"])
        self.assertEqual(report["deploy"]["returncode"], 0)
        self.assertNotIn(SERIAL_ONE, out)
        self.assertNotIn(SERIAL_ONE, report_path.read_text(encoding="utf-8"))

    def test_apply_passes_serial_and_redacts_report(self):
        self.make_artifacts()
        self.fake.devices = [
            {"serial": SERIAL_ONE, "state": "device"},
            {"serial": SERIAL_TWO, "state": "device"},
        ]
        calls = []
        self.install.run_deployer = self.fake_deployer(calls)
        report_path = self.temp_path / "serial-report.json"
        rc, out, err = self.run_cli(
            ["--apply", "--serial", SERIAL_TWO, "--lang", "en", "--json",
             "--report", str(report_path)])
        self.assertEqual(rc, 0, err)
        self.assertEqual(len(calls), 1)
        index = calls[0].index("--serial")
        self.assertEqual(calls[0][index + 1], SERIAL_TWO)
        self.assertNotIn("--dry-run", calls[0])
        self.assertNotIn(SERIAL_TWO, out)
        report_text = report_path.read_text(encoding="utf-8")
        self.assertNotIn(SERIAL_TWO, report_text)
        data = json.loads(report_text)
        self.assertTrue(data["ok"])
        self.assertTrue(data["deploy"]["ok"])

    def test_apply_deployer_failure_is_friendly_and_no_traceback(self):
        self.make_artifacts()
        calls = []
        self.install.run_deployer = self.fake_deployer(calls, apply_rc=2)
        rc, out, err = self.run_cli(["--apply", "--lang", "en"])
        self.assertEqual(rc, 2)
        self.assertEqual(len(calls), 1)
        self.assertIn("Deployment failed", out)
        self.assertNotIn("Traceback", out + err)

    def test_reject_abbreviated_app_flag(self):
        calls = []
        self.install.run_deployer = self.fake_deployer(calls)
        rc, _out, err = self.run_cli(["--app"])
        self.assertEqual(rc, 2)
        self.assertEqual(calls, [])
        self.assertIn("usage:", err.lower())
        self.assertIn("--app", err)
        self.assertNotIn("Traceback", err)

    # -- interactive wizard ---------------------------------------------
    def test_interactive_non_yes_aborts_safely_without_apply(self):
        self.make_artifacts()
        calls = []
        self.install.run_deployer = self.fake_deployer(calls)
        builtins.input = lambda _prompt="": "no"
        report_path = self.temp_path / "interactive-cancel.json"
        rc, out, err = self.run_cli(
            ["--interactive", "--lang", "en", "--report", str(report_path)])
        self.assertEqual(rc, 0, err)
        self.assertEqual(len(calls), 1)
        self.assertIn("--dry-run", calls[0])
        self.assertIn("Cancelled safely", out)
        self.assertNotIn("YES received", out)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertFalse(report["interactive"]["confirmed"])
        self.assertTrue(report["interactive"]["cancelled"])
        self.assertIsNone(report["deploy"])

    def test_interactive_yes_triggers_apply(self):
        self.make_artifacts()
        calls = []
        self.install.run_deployer = self.fake_deployer(calls)
        builtins.input = lambda _prompt="": "YES"
        report_path = self.temp_path / "interactive-yes.json"
        rc, out, err = self.run_cli(
            ["--interactive", "--lang", "zh", "--report", str(report_path)])
        self.assertEqual(rc, 0, err)
        self.assertEqual(len(calls), 2)
        self.assertIn("--dry-run", calls[0])
        self.assertNotIn("--dry-run", calls[1])
        self.assertIn("已收到 YES", out)
        self.assertIn("部署完成", out)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertTrue(report["interactive"]["confirmed"])
        self.assertTrue(report["deploy"]["ok"])

    def test_interactive_doctor_failure_never_prompts(self):
        self.make_artifacts()
        self.fake.uid = "2000"
        calls = []
        self.install.run_deployer = self.fake_deployer(calls)

        def forbidden_prompt(_prompt=""):
            raise AssertionError("interactive prompt must not be reached")

        builtins.input = forbidden_prompt
        rc, out, _err = self.run_cli(["--interactive", "--lang", "en"])
        self.assertNotEqual(rc, 0)
        self.assertEqual(calls, [])
        self.assertIn("1. ", out)
        self.assertIn("Aborted safely", out)

    # -- reports and entry scripts --------------------------------------
    def test_report_redacts_serial_and_is_valid_json(self):
        self.make_artifacts()
        calls = []
        self.install.run_deployer = self.fake_deployer(calls)
        report_path = self.temp_path / "nested" / "redacted.json"
        rc, out, err = self.run_cli(
            ["--dry-run", "--lang", "en", "--json",
             "--report", str(report_path)])
        self.assertEqual(rc, 0, err)
        self.assertTrue(report_path.is_file())
        report_text = report_path.read_text(encoding="utf-8")
        self.assertNotIn(SERIAL_ONE, report_text)
        self.assertNotIn(SERIAL_ONE, out)
        data = json.loads(report_text)
        self.assertEqual(data["tool"], "install.py")
        self.assertEqual(data["version"], "0.5.0")
        self.assertEqual(data["checks"], json.loads(out)["checks"])
        self.assertTrue(data["redaction"]["serials_redacted"])
        self.assertGreaterEqual(data["redaction"]["secret_count"], 1)

    def test_install_sh_structure_and_syntax(self):
        script = (ROOT / "install.sh").read_bytes()
        self.assertNotIn(b"\r", script)
        self.assertTrue(script.startswith(b"#!/bin/sh\n"))
        self.assertTrue(script.endswith(b"\n"))
        text = script.decode("utf-8")
        self.assertIn("set -eu", text)
        self.assertIn("command -v python3", text)
        self.assertIn("install.py", text)
        self.assertIn("--interactive", text)
        self.assertIn('"$@"', text)
        self.assertIn('exec python3 "$SCRIPT_DIR/install.py" --interactive',
                      text)
        if os.name != "nt":
            self.assertTrue(os.access(ROOT / "install.sh", os.X_OK))
        shell = shutil.which("sh") or shutil.which("bash")
        if os.name != "nt" and shell:
            proc = subprocess.run(
                [shell, "-n", str(ROOT / "install.sh")],
                capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_install_bat_structure(self):
        text = (ROOT / "install.bat").read_bytes().decode("utf-8")
        self.assertIn("@echo off", text)
        self.assertIn('cd /d "%~dp0"', text)
        self.assertIn("where python", text)
        self.assertIn("py -3", text)
        self.assertIn("install.py --interactive", text)
        self.assertIn("%*", text)
        self.assertIn("pause", text)
        self.assertIn("python.org", text)
        self.assertIn("Python 3.10", text)

    def test_auto_init_m3_when_package_present_and_opt_out(self):
        mod = load_install_module()
        artifacts_with_pkg = {
            "package": {"found": True, "abs_path": "/tmp/release.tar"},
            "rootfs": {"found": False, "abs_path": None},
            "python_runtime": {"found": False, "abs_path": None},
        }
        artifacts_no_pkg = {
            "package": {"found": False, "abs_path": None},
            "rootfs": {"found": False, "abs_path": None},
            "python_runtime": {"found": False, "abs_path": None},
        }
        args_default = mod.parse_args(["--apply"])
        self.assertIn(
            "--init-m3",
            mod.build_deployer_args(args_default, artifacts_with_pkg, False))
        self.assertNotIn(
            "--init-m3",
            mod.build_deployer_args(args_default, artifacts_no_pkg, False))
        args_opt_out = mod.parse_args(["--apply", "--no-init-m3"])
        self.assertNotIn(
            "--init-m3",
            mod.build_deployer_args(args_opt_out, artifacts_with_pkg, False))


if __name__ == "__main__":
    unittest.main()
