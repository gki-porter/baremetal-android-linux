"""Offline tests for v0.5.1 prebuilt bundles, FIX744b and P1 hardening.

Covers:
* ``baremetal-sleep.sh`` hung-task guard (exact 3-byte ``off`` write,
  call ordering, already-off/absent/fail-soft behavior);
* ``core/stage2/mounts.py`` zero-side-effect phase ordering and single
  mountinfo snapshot reuse;
* ``install.py`` doctor-to-apply serial binding and redaction;
* ``pack_prebuilt_bundle.py`` deterministic builds, vendor-firmware
  rejection and ``install.py --prebuilt`` verify/build/tamper handling.

All serials are synthetic placeholders. No real ADB or device access is
used anywhere in this test module.
"""
from __future__ import annotations

import contextlib
import hashlib
import importlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
SLEEP_SCRIPT = ROOT / "core" / "power" / "baremetal-sleep.sh"
PACKER = ROOT / "tools" / "release_builder" / "pack_prebuilt_bundle.py"
BUILDER = ROOT / "tools" / "release_builder" / "build_release_tar.py"
INSTALL_PATH = ROOT / "install.py"
STAGE2_PATH = ROOT / "core" / "stage2" / "native_local_stage2.py"
MAPPERS = "/dev/mapper/m3_data_rw"
SERIAL_ONE = "TESTSERIAL0510"
SERIAL_TWO = "TESTSERIAL0511"
FAKE_PROBE = {
    "ok": True,
    "status": "block_device",
    "path": MAPPERS,
    "resolved": MAPPERS,
    "dm_name": "m3_data_rw",
    "dm_state": "dm",
    "identity_state": "verified",
}


def load_path_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def find_sh() -> str | None:
    candidates = []
    if os.name == "nt":
        candidates.extend([
            r"C:\Program Files\Git\bin\sh.exe",
            r"C:\Program Files\Git\usr\bin\sh.exe",
        ])
    candidates.extend([shutil.which("sh"), shutil.which("bash")])
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return candidate
    return None


def shell_tool_path(sh: str) -> str:
    try:
        proc = subprocess.run(
            [sh, "-c", 'printf "%s" "$PATH"'],
            capture_output=True, text=True, timeout=15)
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except OSError:
        pass
    return "/usr/bin:/bin"


def extract_bundle_files(bundle: Path, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(str(bundle), "r:gz") as archive:
        for member in archive.getmembers():
            if not member.isfile():
                continue
            target = dest / member.name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(archive.extractfile(member).read())


class SleepHungTaskGuardTest(unittest.TestCase):
    def test_static_guard_write_and_call_order(self):
        text = SLEEP_SCRIPT.read_text(encoding="utf-8")
        self.assertIn(
            'HUNG_TASK_ENABLE_PATH="${HUNG_TASK_ENABLE_PATH:-'
            '/sys/kernel/hung_ctl/hung_task_enable}"', text)
        self.assertIn("disable_hung_task_guard() {", text)
        self.assertIn(
            'printf \'off\' > "$HUNG_TASK_ENABLE_PATH" 2>/dev/null', text)
        self.assertNotIn("printf 'off\\n'", text)
        run_start = text.index("run_sleep() {")
        run_end = text.index("run_wake_fix() {", run_start)
        body = text[run_start:run_end]
        self.assertEqual(body.count("disable_hung_task_guard"), 1)
        wifi = body.index("do_wifi_down")
        guard = body.index("disable_hung_task_guard")
        sync_pos = body.index("sync 2>/dev/null || true")
        freeze = body.index("FREEZE_WRITE")
        self.assertLess(wifi, guard)
        self.assertLess(guard, sync_pos)
        self.assertLess(sync_pos, freeze)

    def test_behavioral_absent_already_off_disabled_and_fail_soft(self):
        sh = find_sh()
        if sh is None:
            self.skipTest("POSIX shell not available")
        text = SLEEP_SCRIPT.read_text(encoding="utf-8")
        marker = "# ---------- argument parsing"
        self.assertIn(marker, text)
        prefix = text.split(marker, 1)[0]
        with tempfile.TemporaryDirectory() as temp_name:
            root = Path(temp_name) / "sleeproot"
            (root / "sys").mkdir(parents=True)
            (root / "proc").mkdir()
            (root / "dev").mkdir()
            (root / "tmp").mkdir()
            (root / ".baremetal-sleep-test-root").write_text(
                "ok\n", encoding="utf-8")
            prefix_file = root / "prefix.sh"
            prefix_file.write_bytes(prefix.encode("utf-8"))
            env = os.environ.copy()
            env.update({
                "BML_SLEEP_TEST_ROOT": root.as_posix(),
                "BML_SLEEP_TEST_PATH": shell_tool_path(sh),
                "BML_SLEEP_TEST_CONTEXT": "host",
                "PYTHONDONTWRITEBYTECODE": "1",
            })
            driver = (
                '. "$1"; HUNG_TASK_ENABLE_PATH="$2"; '
                'disable_hung_task_guard; printf "CASE_RC=%s\\n" "$?"')

            def run_case(case_path: Path):
                return subprocess.run(
                    [sh, "-c", driver, "sh", prefix_file.as_posix(),
                     case_path.as_posix()],
                    capture_output=True, text=True, env=env, timeout=30)

            absent_path = root / "sys" / "kernel" / "hung_ctl" / \
                "hung_task_enable"
            result = run_case(absent_path)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("HUNG_TASK status=absent path=",
                          result.stdout)
            self.assertIn("CASE_RC=0", result.stdout)

            off_path = root / "already_off"
            off_bytes = b"  off \n"
            off_path.write_bytes(off_bytes)
            result = run_case(off_path)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(
                "HUNG_TASK status=already_off before=off after=off rc=0",
                result.stdout)
            self.assertIn("CASE_RC=0", result.stdout)
            self.assertEqual(off_path.read_bytes(), off_bytes)

            on_path = root / "hung_task_enable"
            on_path.write_bytes(b"on\n")
            result = run_case(on_path)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(
                "HUNG_TASK status=disabled before=on after=off rc=0",
                result.stdout)
            self.assertIn("CASE_RC=0", result.stdout)
            self.assertEqual(on_path.read_bytes(), b"off")
            self.assertEqual(len(on_path.read_bytes()), 3)

            dir_path = root / "hung_dir"
            dir_path.mkdir()
            result = run_case(dir_path)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("HUNG_TASK status=mismatch", result.stdout)
            self.assertIn("CASE_RC=0", result.stdout)


class MountsPhaseHardeningTest(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location(
            "bml_stage2_v051_mounts_under_test", str(STAGE2_PATH))
        self.stage2 = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.stage2)
        self.mounts = importlib.import_module("core.stage2.mounts")
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.lower = self.root / "kde_lower"
        (self.lower / "usr" / "bin").mkdir(parents=True)
        (self.lower / "usr" / "bin" / "kwin_wayland").write_bytes(b"kwin")
        self.kde_root = self.root / "kde_root"
        self.persist_root = self.root / "m3-persist"
        self.overlay_upper = self.persist_root / "overlay" / "upper"
        self.overlay_work = self.persist_root / "overlay" / "work"
        self.persist_home = self.persist_root / "home" / "root"

    def tearDown(self):
        self.temp.cleanup()

    def build_plan(self, mounts):
        with mock.patch.object(
                self.mounts, "_read_mountinfo",
                lambda: [dict(item) for item in mounts]), \
                mock.patch.object(
                    self.mounts, "_probe_persist_mapping",
                    lambda candidate, **kw: dict(FAKE_PROBE)):
            return self.stage2.build_mount_plan(
                kde_root=self.kde_root,
                lower=self.lower,
                persist_root=self.persist_root,
                persist_devices=(MAPPERS,),
                overlay_upper=self.overlay_upper,
                overlay_work=self.overlay_work,
                persist_home=self.persist_home,
                kde_rootfs_candidates=())

    def apply_plan(self, plan, runner, reader):
        with mock.patch.object(
                self.mounts, "_probe_persist_mapping",
                lambda candidate, **kw: dict(FAKE_PROBE)):
            return self.stage2.apply_mount_plan(
                plan, run=runner, mounts_reader=reader)

    @staticmethod
    def make_runner(calls, table, counter, on_mount=None):
        def runner(argv, timeout=15):
            calls.append(list(argv))
            if argv and argv[0] == "mount":
                if on_mount is not None:
                    on_mount(argv)
                target = Path(argv[-1]).as_posix()
                fstype = "ext4"
                source = argv[-2] if len(argv) >= 2 else ""
                if argv[:2] == ["mount", "--bind"]:
                    fstype = "bind"
                    source = argv[2]
                elif "-t" in argv:
                    fstype = argv[argv.index("-t") + 1]
                    if fstype == "overlay":
                        source = "overlay"
                table[target] = {
                    "target": target,
                    "mount_id": str(next(counter)),
                    "fstype": fstype,
                    "source": source,
                }
            return subprocess.CompletedProcess(argv, 0, "", "")
        return runner

    def test_plan_keeps_stack_directories_in_rootfs_phase(self):
        plan = self.build_plan(mounts=[])
        persist_ops = [op for op in plan["operations"]
                       if op.get("phase") == "persist"]
        self.assertEqual(
            [op["id"] for op in persist_ops],
            ["persistent_ext4_mount"])
        stack_ops = [op for op in plan["operations"]
                     if op["id"].startswith("stack_directory_")]
        self.assertEqual(len(stack_ops), 4)
        for operation in stack_ops:
            self.assertEqual(operation["phase"], "rootfs")
        for operation in plan["operations"]:
            if operation["id"] in (
                    "kde_lower_loop_mount", "overlay_mount",
                    "home_bind_mount"):
                self.assertEqual(operation["phase"], "rootfs")

    def test_missing_persist_never_creates_dirs_and_reads_one_snapshot(self):
        persist_entry = {
            "target": self.persist_root.as_posix(),
            "mount_id": "11",
            "fstype": "ext4",
            "source": MAPPERS,
        }
        skip_plan = self.build_plan(mounts=[persist_entry])
        self.assertEqual(
            skip_plan["operations"][0]["action"], "skip")
        reads = []
        calls = []
        table = {}

        def reader():
            reads.append(True)
            return [dict(item) for item in table.values()]

        result = self.apply_plan(
            skip_plan,
            self.make_runner(calls, table, iter(range(10, 40))),
            reader)
        self.assertFalse(result["ok"])
        self.assertIn(
            "persist_mount_missing_before_rootfs",
            [op.get("reason") for op in result["operations"]])
        self.assertEqual(len(reads), 1)
        self.assertEqual(calls, [])
        self.assertFalse(self.overlay_upper.exists())
        self.assertFalse(self.overlay_work.exists())
        self.assertFalse(self.persist_home.exists())

    def test_mount_success_without_mountinfo_has_zero_persist_side_effects(self):
        plan = self.build_plan(mounts=[])
        self.assertEqual(plan["operations"][0]["action"], "mount")
        reads = []
        calls = []
        table = {}
        result = self.apply_plan(
            plan,
            self.make_runner(calls, table, iter(range(10, 40))),
            lambda: (reads.append(True), [])[1])
        self.assertFalse(result["ok"])
        self.assertEqual(
            result["operations"][-1]["reason"], "mount_identity_missing")
        self.assertEqual(len(reads), 1)
        self.assertEqual(len(calls), 1)
        self.assertIn(MAPPERS, calls[0])
        self.assertFalse(self.overlay_upper.exists())
        self.assertFalse(self.overlay_work.exists())
        self.assertFalse(self.persist_home.exists())

    def test_phase2_reuses_verified_single_mountinfo_snapshot(self):
        persist_entry = {
            "target": self.persist_root.as_posix(),
            "mount_id": "11",
            "fstype": "ext4",
            "source": MAPPERS,
        }
        kde_entry = {
            "target": self.kde_root.as_posix(),
            "mount_id": "12",
            "fstype": "overlay",
            "source": "overlay",
        }
        home_target = self.kde_root / "root"
        home_entry = {
            "target": home_target.as_posix(),
            "mount_id": "13",
            "fstype": "bind",
            "source": self.persist_home.as_posix(),
        }
        mounts = [persist_entry, kde_entry, home_entry]
        plan = self.build_plan(mounts=mounts)
        by_id = {op["id"]: op for op in plan["operations"]}
        self.assertEqual(by_id["persistent_ext4_mount"]["action"], "skip")
        self.assertEqual(by_id["overlay_mount"]["action"], "skip")
        self.assertEqual(by_id["home_bind_mount"]["action"], "skip")
        reads = []
        calls = []

        def reader():
            reads.append(True)
            return [dict(item) for item in mounts]

        result = self.apply_plan(
            plan,
            self.make_runner(calls, {}, iter(range(10, 40))),
            reader)
        self.assertTrue(result["ok"], result)
        self.assertEqual(calls, [])
        # One verification snapshot + one final required-targets snapshot;
        # the phase 2 rootfs resolution reused the verified snapshot.
        self.assertEqual(len(reads), 2)
        self.assertTrue(self.overlay_upper.is_dir())
        self.assertTrue(self.overlay_work.is_dir())
        self.assertTrue(self.persist_home.is_dir())


class FakeAdb:
    def __init__(self):
        self.devices = [{"serial": SERIAL_ONE, "state": "device"}]
        self.add_device_after_root = None
        self.root_call_serials = []

    def run(self, args, serial=None, timeout=30):
        if args and args[0] == "version":
            return 0, "Android Debug Bridge version 1.0.41\n", ""
        if args[:2] == ["devices", "-l"]:
            lines = ["List of devices attached"]
            for item in self.devices:
                lines.append(f"{item['serial']}\t{item['state']}")
            return 0, "\n".join(lines) + "\n", ""
        if args and args[0] == "shell" and "su -W -c" in args[1]:
            self.root_call_serials.append(serial)
            output = (
                "MODEL=PA2671\nDEVICE=PA2671\n"
                "KERNEL=6.12.58-android16-6-g0a092cc0037a\n"
                "VBOOT=green\nLOCKED=1\nSELINUX=Enforcing\n"
                "OOPS=1\nUID=0\n")
            if self.add_device_after_root is not None:
                self.devices.append({
                    "serial": self.add_device_after_root,
                    "state": "device",
                })
                self.add_device_after_root = None
            return 0, output, ""
        return 1, "", "mock adb: unsupported command\n"


class InstallerPrebuiltAndBindingTest(unittest.TestCase):
    def setUp(self):
        self.install = load_path_module(
            "bml_install_v051_under_test", INSTALL_PATH)
        self.fake = FakeAdb()
        self._orig_adb = self.install.run_adb_command
        self._orig_deployer = self.install.run_deployer
        self.install.run_adb_command = self.fake.run
        self.old_cwd = Path.cwd()
        self.temp = tempfile.TemporaryDirectory()
        self.temp_path = Path(self.temp.name)
        os.chdir(self.temp_path)

    def tearDown(self):
        self.install.run_adb_command = self._orig_adb
        self.install.run_deployer = self._orig_deployer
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

    def fake_deployer(self, calls):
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
                    ],
                    "package": str(out_dir / "release.tar"),
                    "package_sha256": "a" * 64,
                    "rootfs": str(out_dir / "kde-rootfs.img"),
                    "rootfs_sha256": "b" * 64,
                    "rootfs_bytes": 19,
                    "python_runtime": {"enabled": True, "source": "prebuilt"},
                }
                return 0, json.dumps(plan), ""
            return 0, "deploy ok\n", ""

        return runner

    def make_prebuilt_inputs(self, base: Path):
        bridges = base / "bridges"
        bridges.mkdir(parents=True)
        (bridges / "vts_thp_uinput").write_bytes(
            b"\x7fELFopen-source-bridge")
        kernel_assets = base / "kernel-assets"
        kernel_assets.mkdir()
        (kernel_assets / "sample-asset.dat").write_bytes(b"kernel-asset")
        runtime = base / "python-runtime"
        (runtime / "bin").mkdir(parents=True)
        (runtime / "bin" / "python3").write_bytes(
            b"#!/bin/sh\necho runtime\n")
        return {
            "bridges": bridges,
            "kernel_assets": kernel_assets,
            "python_runtime": runtime,
        }

    def run_packer(self, inputs, output: Path, extra=None):
        cmd = [
            sys.executable, "-B", str(PACKER),
            "--bridges-dir", str(inputs["bridges"]),
            "--kernel-assets-dir", str(inputs["kernel_assets"]),
            "--python-runtime-dir", str(inputs["python_runtime"]),
            "--out", str(output),
        ]
        if extra:
            cmd.extend(extra)
        return subprocess.run(
            cmd, capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=120)

    def test_doctor_auto_selected_device_binds_serial_for_apply(self):
        self.make_artifacts()
        self.fake.add_device_after_root = SERIAL_TWO
        calls = []
        self.install.run_deployer = self.fake_deployer(calls)
        report_path = self.temp_path / "bound-report.json"
        rc, out, err = self.run_cli(
            ["--apply", "--lang", "en", "--json",
             "--report", str(report_path)])
        self.assertEqual(rc, 0, err)
        self.assertEqual(len(calls), 1)
        deploy_args = calls[0]
        self.assertIn("--serial", deploy_args)
        self.assertEqual(
            deploy_args[deploy_args.index("--serial") + 1], SERIAL_ONE)
        self.assertEqual(self.fake.root_call_serials, [SERIAL_ONE])
        self.assertNotIn(SERIAL_ONE, out)
        self.assertNotIn(SERIAL_TWO, out)
        self.assertNotIn(SERIAL_ONE, err)
        report_text = report_path.read_text(encoding="utf-8")
        self.assertNotIn(SERIAL_ONE, report_text)
        self.assertNotIn(SERIAL_TWO, report_text)
        data = json.loads(out)
        self.assertTrue(data["ok"])
        self.assertTrue(data["deploy"]["ok"])

    def test_doctor_auto_selected_device_binds_serial_for_dry_run(self):
        self.make_artifacts()
        calls = []
        self.install.run_deployer = self.fake_deployer(calls)
        report_path = self.temp_path / "bound-dryrun-report.json"
        rc, out, err = self.run_cli(
            ["--dry-run", "--lang", "en", "--json",
             "--report", str(report_path)])
        self.assertEqual(rc, 0, err)
        self.assertEqual(len(calls), 1)
        deploy_args = calls[0]
        self.assertIn("--dry-run", deploy_args)
        self.assertIn("--serial", deploy_args)
        self.assertEqual(
            deploy_args[deploy_args.index("--serial") + 1], SERIAL_ONE)
        self.assertNotIn(SERIAL_ONE, out)
        self.assertNotIn(SERIAL_ONE, report_path.read_text(encoding="utf-8"))

    def test_pack_prebuilt_bundle_deterministic_and_compliant(self):
        base = self.temp_path / "pack-positive"
        inputs = self.make_prebuilt_inputs(base)
        out_one = base / "bundle1.tar.gz"
        out_two = base / "bundle2.tar.gz"
        first = self.run_packer(inputs, out_one)
        self.assertEqual(first.returncode, 0, first.stderr)
        second = self.run_packer(inputs, out_two)
        self.assertEqual(second.returncode, 0, second.stderr)
        summary_one = json.loads(first.stdout)
        self.assertTrue(summary_one["ok"])
        self.assertTrue(summary_one["double_build_verified"])
        self.assertEqual(out_one.read_bytes(), out_two.read_bytes())
        self.assertEqual(summary_one["sha256"],
                         hashlib.sha256(out_one.read_bytes()).hexdigest())
        self.assertEqual(out_one.read_bytes()[4:8], b"\x00\x00\x00\x00")
        with tarfile.open(str(out_one), "r:gz") as archive:
            members = archive.getmembers()
            names = [m.name for m in members]
            self.assertIn("bml-prebuilt/prebuilt-manifest.json", names)
            for member in members:
                self.assertTrue(
                    member.name.startswith("bml-prebuilt/"), member.name)
                self.assertEqual(member.mtime, 0)
                self.assertEqual(member.uid, 0)
                self.assertEqual(member.gid, 0)
            manifest = json.loads(archive.extractfile(
                "bml-prebuilt/prebuilt-manifest.json").read().decode(
                    "utf-8"))
            self.assertEqual(manifest["kind"], "bml-prebuilt-bundle")
            actual = {}
            for member in members:
                if member.name == "bml-prebuilt/prebuilt-manifest.json":
                    continue
                rel = member.name[len("bml-prebuilt/"):]
                data = archive.extractfile(member).read()
                actual[rel] = data
                self.assertEqual(
                    manifest["files"][rel],
                    hashlib.sha256(data).hexdigest())
                self.assertEqual(manifest["sizes"][rel], len(data))
            self.assertEqual(
                sorted(actual), sorted(manifest["files"]))

    def test_pack_prebuilt_bundle_rejects_vendor_firmware(self):
        cases = (
            ("bridges", "modem.mbn"),
            ("bridges", "modem.mdt"),
            ("kernel_assets", "part.b07"),
            ("kernel_assets", "vendor/firmware/baseband.dat"),
            ("python_runtime", "firmware_manifest.json"),
        )
        for component, rel in cases:
            with self.subTest(rel=rel):
                base = self.temp_path / ("bad-" + rel.replace("/", "_"))
                inputs = self.make_prebuilt_inputs(base)
                target = inputs[component] / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(b"proprietary")
                output = base / "rejected.tar.gz"
                result = self.run_packer(inputs, output)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(output.exists())
                self.assertIn("ERROR", result.stderr)
                self.assertIn("vendor firmware", result.stderr)
        base = self.temp_path / "bad-abbrev"
        inputs = self.make_prebuilt_inputs(base)
        result = subprocess.run(
            [sys.executable, "-B", str(PACKER),
             "--bridges-dir", str(inputs["bridges"]),
             "--kernel-assets-dir", str(inputs["kernel_assets"]),
             "--python-runtime-dir", str(inputs["python_runtime"]),
             "--out", str(base / "abbrev.tar.gz"),
             "--bridg", str(inputs["bridges"])],
            capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=60)
        self.assertEqual(result.returncode, 2)
        self.assertIn("unrecognized", result.stderr)

    def test_install_auto_scan_prebuilt_assembles_release_tar(self):
        out_dir = self.temp_path / "out"
        out_dir.mkdir()
        (out_dir / "kde-rootfs.img").write_bytes(b"rootfs-fixture")
        inputs = self.make_prebuilt_inputs(self.temp_path / "inputs")
        bundle = out_dir / "bml-prebuilt-demo.tar.gz"
        pack = self.run_packer(inputs, bundle)
        self.assertEqual(pack.returncode, 0, pack.stderr)
        calls = []
        self.install.run_deployer = self.fake_deployer(calls)
        report_path = self.temp_path / "prebuilt-report.json"
        rc, out, err = self.run_cli(
            ["--dry-run", "--lang", "en", "--json",
             "--report", str(report_path)])
        self.assertEqual(rc, 0, err)
        data = json.loads(out)
        self.assertTrue(data["ok"])
        self.assertTrue(data["prebuilt"]["verified"])
        self.assertTrue(data["prebuilt"]["assembled"])
        self.assertTrue((out_dir / "release.tar").is_file())
        self.assertTrue((out_dir / "release-manifest.json").is_file())
        self.assertTrue(data["artifacts"]["package"]["found"])
        self.assertTrue(data["artifacts"]["python_runtime"]["found"])
        builder = load_path_module("bml_builder_v051_under_test", BUILDER)
        release_bytes = (out_dir / "release.tar").read_bytes()
        check = builder.verify_release_bytes(
            release_bytes, require_original_init=True)
        self.assertTrue(check["ok"], check)
        with tarfile.open(str(out_dir / "release.tar"), "r:") as archive:
            names = archive.getnames()
            self.assertIn("bml-package/bridges/vts_thp_uinput", names)
            self.assertIn("bml-package/python", names)
        manifest_doc = json.loads(
            (out_dir / "release-manifest.json").read_text(encoding="utf-8"))
        self.assertIn("sample-asset.dat", manifest_doc["assets"])
        self.assertEqual(len(calls), 1)
        deploy_args = calls[0]
        self.assertIn("--dry-run", deploy_args)
        package_idx = deploy_args.index("--package")
        self.assertTrue(
            deploy_args[package_idx + 1].endswith("release.tar"))
        runtime_idx = deploy_args.index("--python-runtime")
        self.assertIn("python-runtime", deploy_args[runtime_idx + 1])
        self.assertIn("--serial", deploy_args)
        self.assertNotIn(SERIAL_ONE, out)
        self.assertNotIn(SERIAL_ONE, report_path.read_text(encoding="utf-8"))

    def test_install_explicit_prebuilt_directory_assembles_release_tar(self):
        out_dir = self.temp_path / "out"
        out_dir.mkdir()
        (out_dir / "kde-rootfs.img").write_bytes(b"rootfs-fixture")
        inputs = self.make_prebuilt_inputs(self.temp_path / "inputs")
        bundle = self.temp_path / "explicit-bundle.tar.gz"
        pack = self.run_packer(inputs, bundle)
        self.assertEqual(pack.returncode, 0, pack.stderr)
        unpacked = self.temp_path / "unpacked"
        extract_bundle_files(bundle, unpacked)
        calls = []
        self.install.run_deployer = self.fake_deployer(calls)
        rc, out, err = self.run_cli(
            ["--dry-run", "--prebuilt",
             str(unpacked / "bml-prebuilt"), "--lang", "en", "--json"])
        self.assertEqual(rc, 0, err)
        data = json.loads(out)
        self.assertTrue(data["ok"])
        self.assertTrue(data["prebuilt"]["assembled"])
        self.assertTrue((out_dir / "release.tar").is_file())
        self.assertTrue((out_dir / "release-manifest.json").is_file())
        self.assertEqual(len(calls), 1)

    def assert_tamper_fails_closed(self, prebuilt_arg, extra=None):
        out_dir = self.temp_path / "out"
        out_dir.mkdir(exist_ok=True)
        if not (out_dir / "kde-rootfs.img").exists():
            (out_dir / "kde-rootfs.img").write_bytes(b"rootfs-fixture")
        calls = []
        self.install.run_deployer = self.fake_deployer(calls)

        def forbidden_runner(_argv):
            raise AssertionError("installer must stop before doctor/deploy")

        self.install.run_doctor = forbidden_runner
        report_path = self.temp_path / "tamper-report.json"
        argv = ["--dry-run", "--lang", "zh", "--json",
                "--report", str(report_path)]
        if prebuilt_arg is not None:
            argv.extend(["--prebuilt", str(prebuilt_arg)])
        if extra:
            argv.extend(extra)
        rc, out, err = self.run_cli(argv)
        self.assertNotEqual(rc, 0)
        self.assertEqual(calls, [])
        self.assertIn("SHA-256", out + err)
        self.assertIn("tampered", out + err)
        self.assertNotIn("Traceback", out + err)
        self.assertFalse((out_dir / "release.tar").exists())
        self.assertFalse((out_dir / "release-manifest.json").exists())
        data = json.loads(out)
        self.assertFalse(data["ok"])
        self.assertFalse(data["prebuilt"]["verified"])
        self.assertEqual(data["prebuilt"]["error"], "hash_mismatch")
        self.assertNotIn(SERIAL_ONE, out)
        self.assertNotIn(SERIAL_ONE,
                         report_path.read_text(encoding="utf-8"))

    def test_install_rejects_tampered_prebuilt_directory(self):
        out_dir = self.temp_path / "out"
        out_dir.mkdir()
        inputs = self.make_prebuilt_inputs(self.temp_path / "inputs")
        bundle = self.temp_path / "bundle.tar.gz"
        pack = self.run_packer(inputs, bundle)
        self.assertEqual(pack.returncode, 0, pack.stderr)
        prebuilt_dir = out_dir / "prebuilt"
        extract_bundle_files(bundle, prebuilt_dir)
        tampered = (prebuilt_dir / "bml-prebuilt" / "bridges"
                    / "vts_thp_uinput")
        tampered.write_bytes(tampered.read_bytes() + b"TAMPER")
        self.assert_tamper_fails_closed(None)

    def test_install_rejects_tampered_prebuilt_archive(self):
        out_dir = self.temp_path / "out"
        out_dir.mkdir()
        inputs = self.make_prebuilt_inputs(self.temp_path / "inputs")
        good = self.temp_path / "good.tar.gz"
        pack = self.run_packer(inputs, good)
        self.assertEqual(pack.returncode, 0, pack.stderr)
        bad = out_dir / "bml-prebuilt-tampered.tar.gz"
        with tarfile.open(str(good), "r:gz") as source:
            entries = [
                (member.name, source.extractfile(member).read(),
                 member.mode)
                for member in source.getmembers() if member.isfile()
            ]
        with tarfile.open(str(bad), "w:gz") as target:
            for name, data, mode in entries:
                if name.endswith("bridges/vts_thp_uinput"):
                    data = data + b"TAMPER"
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mode = mode
                target.addfile(info, io.BytesIO(data))
        self.assert_tamper_fails_closed(bad)


if __name__ == "__main__":
    unittest.main()
