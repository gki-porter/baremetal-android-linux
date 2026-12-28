"""Offline end-to-end tests for the one-click PC deployer.

A complete in-memory mock ADB device simulates a 100% blank, fresh
``PA2671`` / ``DPD2540`` tablet (green / locked=1 / Enforcing /
panic_on_oops=1, no pre-existing files under /data/adb/vivo-native).
Every deployer action goes through the mocked ``run_adb`` / ``adb_shell``
functions, so the tests exercise the real plan, shell commands, file pushes,
wrapper installation, SHA-256 verification and gate invocations with zero
contact with real hardware or a real adb binary.
"""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import posixpath
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
DEPLOY_PATH = ROOT / "devices" / "vivo-pad6-pro-sm8850" / "deploy-from-pc.py"
DEVICE_ROOT = "/data/adb/vivo-native"
CONTROLLER_DIR = DEVICE_ROOT + "/controller"
BML_BOOT = DEVICE_ROOT + "/bin/bml-boot"
LOCAL_RUNTIME = DEVICE_ROOT + "/bin/vivo-nopc-boot"
DEV_PYTHON = DEVICE_ROOT + "/bin/python"
SYS_PYTHON = "/usr/bin/python3"
PROFILE_REMOTE = (CONTROLLER_DIR
                  + "/devices/vivo-pad6-pro-sm8850/device.yaml")
PACKAGE_DIR = DEVICE_ROOT + "/releases/current/package"
PREPARE_REPORT = DEVICE_ROOT + "/releases/current/prepare-report.json"
ROOTFS_TARGET = "/data/gsi/baremetal-linux/kde-rootfs.img"
RUNTIME_DIR = ROOT / "devices" / "vivo-pad6-pro-sm8850" / "runtime"


def load_deploy_module():
    spec = importlib.util.spec_from_file_location(
        "bml_deploy_from_pc_under_test", str(DEPLOY_PATH))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FakeDevice:
    """Small virtual Android device implementing the deployer's shell subset."""

    def __init__(self):
        self.adb_available = True
        self.model = "PA2671"
        self.device = "PA2671"
        self.kernel = ("6.12.58-android16-6-g0a092cc0037a-"
                       "abogki521987229-4k")
        self.vboot = "green"
        self.locked = "1"
        self.selinux = "Enforcing"
        self.panic_on_oops = "1"
        self.uid = "0"
        self.tamper_package_sha = False
        self.files = {}
        self.modes = {}
        self.dirs = {
            "/", "/data", "/data/local", "/data/local/tmp", "/sdcard",
            "/system", "/system/bin", "/proc", "/proc/sys",
            "/proc/sys/kernel", "/proc/sys/kernel/random",
            "/data/media", "/data/media/0",
        }
        self.files["/proc/sys/kernel/random/boot_id"] = (
            "11111111-2222-3333-4444-555555555555\n".encode("ascii"))
        self.adb_calls = []
        self.shell_calls = []
        self.root_calls = []
        self.invocations = []

    # -- virtual filesystem helpers -------------------------------------
    def _parents(self, path):
        parts = [part for part in path.split("/") if part]
        current = ""
        for part in parts:
            current += "/" + part
            self.dirs.add(current)

    def mkdir_p(self, path):
        self._parents(path)

    def exists(self, path):
        return path in self.files or path in self.dirs

    def is_executable(self, path):
        return (path in self.files
                and bool(self.modes.get(path, 0o644) & 0o111))

    def install_tool(self, path, body=b"#!/system/bin/sh\nexit 0\n"):
        self.mkdir_p(posixpath.dirname(path))
        self.files[path] = body
        self.modes[path] = 0o755

    def snapshot(self):
        return (
            {path: bytes(data) for path, data in self.files.items()},
            set(self.dirs),
            dict(self.modes),
        )

    # -- mock ADB --------------------------------------------------------
    def run_adb(self, args, serial=None, timeout=120):
        self.adb_calls.append((list(args), serial, timeout))
        if not self.adb_available:
            raise FileNotFoundError("adb")
        if args and args[0] == "version":
            return 0, "Android Debug Bridge version 1.0.41\n", ""
        if len(args) >= 3 and args[0] == "push":
            local_path = Path(args[1])
            remote_path = args[2]
            if remote_path.startswith("/data/adb/"):
                return (1, "", "adb: error: failed to copy: remote "
                        "couldn't create file: Permission denied\n")
            parent = posixpath.dirname(remote_path)
            if parent not in self.dirs:
                return 1, "", "adb: error: failed to copy: No such file or directory\n"
            if not local_path.is_file():
                return 1, "", f"adb: error: cannot stat '{local_path}'\n"
            self.files[remote_path] = local_path.read_bytes()
            self.modes[remote_path] = 0o644
            return 0, f"{local_path}: 1 file pushed.\n", ""
        return 1, "", f"mock adb: unsupported command {args!r}\n"

    def _invariants_output(self):
        return (
            f"MODEL={self.model}\n"
            f"DEVICE={self.device}\n"
            f"KERNEL={self.kernel}\n"
            f"VBOOT={self.vboot}\n"
            f"LOCKED={self.locked}\n"
            f"SELINUX={self.selinux}\n"
            f"OOPS={self.panic_on_oops}\n"
            f"UID={self.uid}\n"
        )

    def _run_bml_boot(self, command):
        if not self.is_executable(BML_BOOT):
            return 3, "", "bml-boot: missing executable\n"
        wrapper = self.files[BML_BOOT].decode("utf-8", "replace")
        if "--provision-carrier" in command:
            if not self.is_executable(LOCAL_RUNTIME):
                return (3, "", "bml-boot: --provision-carrier requires the "
                        "complete local backend\n")
            if LOCAL_RUNTIME not in wrapper:
                return 3, "", "bml-boot: wrapper does not reference runtime\n"
            carrier_dir = "/data/gsi/baremetal-linux"
            self.mkdir_p(carrier_dir)
            self.files[carrier_dir + "/nopc-live.img"] = b"BML-CARRIER"
            self.files[carrier_dir + "/carrier.json"] = (
                b'{"kind": "baremetal-nopc-live"}\n')
            self.invocations.append(("provision", command))
            return 0, "provisioned carrier ok\n", ""
        if "--stage-only" in command:
            py = next((path for path in (DEV_PYTHON, SYS_PYTHON)
                       if self.is_executable(path)), None)
            if py is None and not self.is_executable(LOCAL_RUNTIME):
                return 3, "", "bml-boot: no executable Python runtime\n"
            if py is not None:
                if "-m core.orchestrator.runner" not in wrapper:
                    return 3, "", "bml-boot: runner entry missing\n"
                self.invocations.append(("python_runner", command))
            else:
                self.invocations.append(("local_runtime", command))
            return (0, "BML_STAGE stage-only "
                    "device=vivo-pad6-pro-sm8850 actions=0\n", "")
        py = next((path for path in (DEV_PYTHON, SYS_PYTHON)
                   if self.is_executable(path)), None)
        if py is not None:
            if "-m core.orchestrator.runner" not in wrapper:
                return 3, "", "bml-boot: runner entry missing\n"
            self.invocations.append(("python_runner", command))
            return 0, "BML_STAGE dry-run device=vivo-pad6-pro-sm8850 actions=0\n", ""
        if self.is_executable(LOCAL_RUNTIME):
            self.invocations.append(("local_runtime", command))
            return 0, "local runtime handled request\n", ""
        return 3, "", "bml-boot: no executable Python runtime\n"

    def _run_segment(self, segment):
        tokens = segment.split()
        if not tokens:
            return 0, ""
        if tokens[0] == "mkdir" and len(tokens) >= 2 and tokens[1] == "-p":
            for path in tokens[2:]:
                self.mkdir_p(path)
            return 0, ""
        if tokens[0] == "cp" and len(tokens) == 3:
            src, dst = tokens[1], tokens[2]
            if src not in self.files:
                return 1, ""
            parent = posixpath.dirname(dst)
            if parent not in self.dirs:
                return 1, ""
            self.files[dst] = bytes(self.files[src])
            self.modes[dst] = self.modes.get(src, 0o644)
            return 0, ""
        if tokens[0] == "mv" and len(tokens) == 4 and tokens[1] == "-f":
            src, dst = tokens[2], tokens[3]
            if src not in self.files:
                return 1, ""
            parent = posixpath.dirname(dst)
            if parent not in self.dirs:
                return 1, ""
            self.files[dst] = self.files.pop(src)
            self.modes[dst] = self.modes.pop(src, 0o644)
            return 0, ""
        if tokens[0] == "chmod" and len(tokens) >= 3:
            try:
                mode = int(tokens[1], 8)
            except ValueError:
                return 1, ""
            for path in tokens[2:]:
                if path not in self.files:
                    return 1, ""
                self.modes[path] = mode
            return 0, ""
        if tokens[0] == "rm" and len(tokens) >= 3 \
                and tokens[1] in ("-f", "-rf", "-fr"):
            recursive = "r" in tokens[1]
            for path in tokens[2:]:
                prefix = path.rstrip("/") + "/"
                for name in list(self.files):
                    if name == path or (recursive and name.startswith(prefix)):
                        self.files.pop(name, None)
                        self.modes.pop(name, None)
                if recursive:
                    for name in list(self.dirs):
                        if name == path or name.startswith(prefix):
                            self.dirs.discard(name)
            return 0, ""
        if tokens[0] == "/system/bin/sh" and len(tokens) == 3 \
                and tokens[1] == "-n":
            path = tokens[2]
            if path not in self.files:
                return 1, ""
            if not self.files[path].startswith(b"#!"):
                return 1, ""
            return 0, ""
        if tokens[0] == "sh" and len(tokens) >= 2:
            script = tokens[1]
            if script not in self.files:
                return 1, ""
            out_dir = tokens[2] if len(tokens) > 2 else "/data/local/tmp/bml-blobs"
            self.mkdir_p(out_dir + "/topology")
            self.files[out_dir + "/MANIFEST.sha256"] = (
                ("0" * 64 + "  topology/getprop.txt\n").encode("ascii"))
            self.files[out_dir + "/topology/getprop.txt"] = (
                f"ro.product.model={self.model}\n"
                f"ro.product.device={self.device}\n".encode("utf-8"))
            self.files[out_dir + "/topology/uname.txt"] = (
                f"uname_r={self.kernel}\n".encode("utf-8"))
            self.invocations.append(("extract_blobs", out_dir))
            return 0, (f"BML_BLOB_EXTRACT output={out_dir} read_only=1\n"
                       f"DONE output={out_dir}\n")
        if tokens[0] == "sha256sum" and len(tokens) == 2:
            path = tokens[1]
            if path not in self.files:
                return 1, ""
            if self.tamper_package_sha and path.startswith(PACKAGE_DIR + "/"):
                digest = "0" * 64
            else:
                digest = hashlib.sha256(self.files[path]).hexdigest()
            return 0, f"{digest}  {path}\n"
        return 1, ""

    def adb_shell(self, command, serial=None, timeout=120, root=True):
        self.shell_calls.append(command)
        if not self.adb_available:
            raise FileNotFoundError("adb")
        if "echo MODEL=$(getprop ro.product.model);" in command:
            return 0, self._invariants_output(), ""
        match = re.fullmatch(
            r"test -x (\S+) && echo 1 \|\| echo 0", command.strip())
        if match:
            path = match.group(1)
            return 0, ("1\n" if self.is_executable(path) else "0\n"), ""
        if command.startswith(BML_BOOT + " "):
            return self._run_bml_boot(command)
        segments = [part.strip() for part in command.split(" && ")
                    if part.strip()]
        output = []
        for segment in segments:
            tc = self._run_segment(segment)
            rc, text = tc[0], tc[1]
            if rc != 0:
                return rc, "".join(output), ""
            output.append(text)
        return 0, "".join(output), ""

    def adb_root(self, command, serial=None, timeout=120):
        self.root_calls.append(command)
        return self.adb_shell(command, serial=serial, timeout=timeout,
                              root=True)


class DeployOneClickTest(unittest.TestCase):
    def setUp(self):
        self.deploy = load_deploy_module()
        self.device = FakeDevice()
        self._orig_run_adb = self.deploy.run_adb
        self._orig_adb_shell = self.deploy.adb_shell
        self._orig_adb_root = self.deploy.adb_root
        self.deploy.run_adb = self.device.run_adb
        self.deploy.adb_shell = self.device.adb_shell
        self.deploy.adb_root = self.device.adb_root

    def tearDown(self):
        self.deploy.run_adb = self._orig_run_adb
        self.deploy.adb_shell = self._orig_adb_shell
        self.deploy.adb_root = self._orig_adb_root

    def assert_all_pushes_staged_and_cleaned(self):
        pushes = [args[2] for args, _serial, _timeout
                  in self.device.adb_calls
                  if args and args[0] == "push"]
        self.assertTrue(pushes, "expected at least one adb push")
        for remote in pushes:
            self.assertTrue(
                remote.startswith("/data/local/tmp/bml-stage-"), remote)
            self.assertFalse(remote.startswith("/data/adb/"), remote)
        leftover_files = [path for path in self.device.files
                          if path.startswith("/data/local/tmp/bml-stage-")]
        leftover_dirs = [path for path in self.device.dirs
                         if path.startswith("/data/local/tmp/bml-stage-")]
        self.assertEqual(leftover_files, [])
        self.assertEqual(leftover_dirs, [])
        self.assertTrue(any("cp " in cmd and "rm -rf" not in cmd
                            for cmd in self.device.root_calls))

    def run_deploy(self, argv):
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = self.deploy.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def make_package(self, directory):
        path = Path(directory) / "release.tar"
        path.write_bytes(b"bml-release-fixture-" + b"x" * 1024)
        return path

    # -- dry-run --------------------------------------------------------
    def test_dry_run_outputs_complete_json_with_zero_device_operations(self):
        calls = []

        def forbidden(*args, **kwargs):
            calls.append((args, kwargs))
            raise AssertionError("dry-run must not touch adb")

        self.deploy.run_adb = forbidden
        self.deploy.adb_shell = forbidden
        rc, out, err = self.run_deploy(["--dry-run"])
        self.assertEqual(rc, 0, err)
        self.assertEqual(calls, [])
        plan = json.loads(out)
        self.assertTrue(plan["dry_run"])
        self.assertEqual(plan["device_actions"], 0)
        self.assertEqual(plan["device_profile"], "vivo-pad6-pro-sm8850")
        self.assertEqual(plan["soc"], "SM8850")
        self.assertEqual(plan["model_ids"], ["PA2671", "DPD2540"])
        self.assertEqual(plan["kernel_prefix"], "6.12.58")
        self.assertEqual(plan["controller_dir"], CONTROLLER_DIR)
        self.assertEqual(plan["bml_boot"], BML_BOOT)
        self.assertEqual(plan["local_runtime"], LOCAL_RUNTIME)
        self.assertEqual(
            plan["device_python_candidates"], [DEV_PYTHON, SYS_PYTHON])
        self.assertEqual(
            plan["boot_script_paths"],
            ["/sdcard/boot-linux.sh", DEVICE_ROOT + "/boot-linux.sh"])
        self.assertIn("verify_adb_and_device_invariants", plan["steps"])
        self.assertIn("extract_readonly_device_blobs", plan["steps"])
        self.assertIn("deploy_controller_tree", plan["steps"])
        self.assertIn("deploy_local_nopc_runtime", plan["steps"])
        self.assertIn("generate_and_install_bml_boot", plan["steps"])
        self.assertIn("install_and_syntax_check_boot_linux_sh",
                      plan["steps"])
        remote_files = {row["remote"] for row in plan["controller_files"]}
        self.assertIn(CONTROLLER_DIR + "/core/profile.py", remote_files)
        self.assertIn(CONTROLLER_DIR + "/core/orchestrator/runner.py",
                      remote_files)
        self.assertIn(CONTROLLER_DIR + "/devices/vivo-pad6-pro-sm8850/"
                      "device.yaml", remote_files)
        self.assertIn(CONTROLLER_DIR + "/devices/vivo-pad6-pro-sm8850/"
                      "kgsl_dtb.py", remote_files)
        self.assertIn(CONTROLLER_DIR + "/devices/vivo-pad6-pro-sm8850/"
                      "ledger_parser.py", remote_files)
        self.assertIn("core.orchestrator.runner", plan["bml_boot_script"])
        self.assertIn(DEV_PYTHON, plan["bml_boot_script"])
        self.assertIn(SYS_PYTHON, plan["bml_boot_script"])
        self.assertIn(LOCAL_RUNTIME, plan["bml_boot_script"])
        self.assertEqual(plan["runtime_dir"],
                         "devices/vivo-pad6-pro-sm8850/runtime")
        runtime_remotes = {row["remote"] for row in plan["runtime_files"]}
        self.assertIn(LOCAL_RUNTIME, runtime_remotes)
        self.assertIn(CONTROLLER_DIR + "/main.py", runtime_remotes)
        self.assertIn(CONTROLLER_DIR + "/backend.py", runtime_remotes)
        self.assertIn(CONTROLLER_DIR + "/runtime_check.py", runtime_remotes)
        self.assertIn(CONTROLLER_DIR + "/tools/kgsl/fdt_step2a.py",
                      runtime_remotes)
        self.assertIn(CONTROLLER_DIR + "/tools/stage_c/build_aux_content.py",
                      runtime_remotes)
        self.assertIsNone(plan["rootfs"])
        self.assertIsNone(plan["rootfs_target"])
        self.assertIn("/sys/power/wake_lock",
                      (ROOT / "devices" / "vivo-pad6-pro-sm8850"
                       / "boot-linux.sh").read_text(encoding="utf-8"))

        with tempfile.TemporaryDirectory() as temp_dir:
            package = self.make_package(temp_dir)
            expected_sha = hashlib.sha256(package.read_bytes()).hexdigest()
            rc2, out2, err2 = self.run_deploy(
                ["--dry-run", "--package", str(package)])
        self.assertEqual(rc2, 0, err2)
        self.assertEqual(calls, [])
        plan2 = json.loads(out2)
        self.assertEqual(plan2["package"], str(package.resolve()))
        self.assertEqual(plan2["package_sha256"], expected_sha)
        self.assertIn("push_and_verify_release_package", plan2["steps"])
        self.assertIn("provision_carrier", plan2["steps"])
        self.assertIn("run_four_gate_stage_only", plan2["steps"])
        self.assertEqual(plan2["prepare_report"], PREPARE_REPORT)
        self.assertEqual(plan2["device_profile_path"], PROFILE_REMOTE)

    def test_boot_sha16_helper_strips_and_matches_preflight(self):
        from core.orchestrator import preflight as core_preflight
        raw = "11111111-2222-3333-4444-555555555555"
        expected = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
        for candidate in (raw, raw + "\n", "  " + raw + "\r\n"):
            self.assertEqual(self.deploy.boot_sha16_from_id(candidate),
                             expected)
            self.assertEqual(core_preflight.boot_sha16_from_id(candidate),
                             expected)
        self.assertEqual(self.deploy.boot_sha16_from_id("   \n"), "")
        self.assertEqual(core_preflight.boot_sha16_from_id("   \n"), "")

    def test_adb_root_wraps_command_with_su_W(self):
        calls = []
        original = self.deploy.run_adb
        self.deploy.adb_root = self._orig_adb_root

        def fake_run_adb(args, serial=None, timeout=120):
            calls.append((list(args), serial, timeout))
            return 0, "ok", ""

        self.deploy.run_adb = fake_run_adb
        try:
            rc, out, _err = self.deploy.adb_root(
                "echo 'x y'", serial="SER", timeout=7)
        finally:
            self.deploy.run_adb = original
        self.assertEqual((rc, out), (0, "ok"))
        self.assertEqual(len(calls), 1)
        args, serial, timeout = calls[0]
        self.assertEqual(args[0], "shell")
        self.assertTrue(args[1].startswith("su -W -c '"), args[1])
        self.assertTrue(args[1].endswith("'"), args[1])
        self.assertIn("echo", args[1])
        self.assertIn("x y", args[1])
        self.assertEqual(serial, "SER")
        self.assertEqual(timeout, 7)

    # -- fail-closed preconditions -------------------------------------
    def test_fail_closed_on_model_invariants_and_kernel_mismatch(self):
        cases = (
            ("model", {"model": "SM8750"}, "unexpected_model"),
            ("device", {"device": "OTHER"}, "unexpected_model"),
            ("kernel", {"kernel": "6.6.30-android15"}, "kernel_mismatch"),
            ("vboot", {"vboot": "orange"}, "verified_boot_not_green"),
            ("locked", {"locked": "0"}, "bootloader_not_locked"),
            ("selinux", {"selinux": "Permissive"}, "selinux_not_enforcing"),
            ("panic", {"panic_on_oops": "0"}, "panic_on_oops_not_1"),
            ("root", {"uid": "1000"}, "uid_not_root"),
        )
        for name, changes, expected_error in cases:
            with self.subTest(case=name):
                device = FakeDevice()
                for key, value in changes.items():
                    setattr(device, key, value)
                before = device.snapshot()
                self.deploy.run_adb = device.run_adb
                self.deploy.adb_shell = device.adb_shell
                rc, _out, err = self.run_deploy([])
                self.assertNotEqual(rc, 0)
                self.assertIn(expected_error, err)
                self.assertEqual(device.snapshot(), before)
                self.assertEqual(device.invocations, [])

    def test_fail_closed_when_adb_missing(self):
        self.device.adb_available = False
        before = self.device.snapshot()
        rc, _out, err = self.run_deploy([])
        self.assertNotEqual(rc, 0)
        self.assertIn("ADB", err)
        self.assertEqual(self.device.snapshot(), before)

    def test_allow_kernel_mismatch_continues_only_for_kernel_error(self):
        self.device.kernel = "6.12.99-android16-gki"
        rc, out, err = self.run_deploy(
            ["--skip-blobs", "--allow-kernel-mismatch"])
        self.assertEqual(rc, 0, err)
        self.assertIn("WARN: continuing despite kernel mismatch", err)
        self.assertIn("Staging complete", out)
        # A model mismatch is still rejected even with the flag.
        bad = FakeDevice()
        bad.model = "OTHER"
        self.deploy.run_adb = bad.run_adb
        self.deploy.adb_shell = bad.adb_shell
        rc2, _out2, err2 = self.run_deploy(
            ["--skip-blobs", "--allow-kernel-mismatch"])
        self.assertNotEqual(rc2, 0)
        self.assertIn("unexpected_model", err2)

    # -- full no-package chain -----------------------------------------
    def test_fresh_blank_device_full_push_chain_without_package(self):
        self.assertFalse(any(path.startswith(DEVICE_ROOT)
                             for path in self.device.files))
        self.assertFalse(any(path.startswith(DEVICE_ROOT)
                             for path in self.device.dirs))
        rc, out, err = self.run_deploy([])
        self.assertEqual(rc, 0, err)
        self.assertIn("Staging complete", out)
        # Read-only blob extractor was pushed, executed, and cleaned up.
        extract_entries = [row for row in self.device.invocations
                           if row[0] == "extract_blobs"]
        self.assertEqual(len(extract_entries), 1)
        self.assertEqual(extract_entries[0][1],
                         DEVICE_ROOT + "/device-blobs")
        self.assertIn(DEVICE_ROOT + "/device-blobs/MANIFEST.sha256",
                      self.device.files)
        self.assertIn(DEVICE_ROOT + "/device-blobs/topology/getprop.txt",
                      self.device.files)
        self.assertNotIn("/data/local/tmp/extract_device_blobs.sh",
                         self.device.files)
        # Complete controller tree matches the repository byte-for-byte.
        for local_path, rel in self.deploy.controller_source_files():
            remote = CONTROLLER_DIR + "/" + rel
            self.assertIn(remote, self.device.files)
            self.assertEqual(self.device.files[remote],
                             local_path.read_bytes(), rel)
        # Generated bml-boot wrapper is installed and executable.
        self.assertIn(BML_BOOT, self.device.files)
        self.assertTrue(self.device.is_executable(BML_BOOT))
        wrapper = self.device.files[BML_BOOT].decode("utf-8")
        self.assertIn("#!/system/bin/sh", wrapper)
        self.assertIn(DEV_PYTHON, wrapper)
        self.assertIn(SYS_PYTHON, wrapper)
        self.assertIn("core.orchestrator.runner", wrapper)
        self.assertIn(LOCAL_RUNTIME, wrapper)
        self.assertIn("--provision-carrier", wrapper)
        self.assertNotIn("\r", wrapper)
        # Both boot-linux.sh targets are installed, executable, syntax-checked.
        boot_bytes = (ROOT / "devices" / "vivo-pad6-pro-sm8850"
                      / "boot-linux.sh").read_bytes()
        for path in ("/sdcard/boot-linux.sh",
                     DEVICE_ROOT + "/boot-linux.sh"):
            self.assertIn(path, self.device.files)
            self.assertEqual(self.device.files[path], boot_bytes)
            self.assertTrue(self.device.is_executable(path))
        boot_text = boot_bytes.decode("utf-8")
        self.assertIn("/sys/power/wake_lock", boot_text)
        self.assertIn("setsid", boot_text)
        self.assertTrue(any("/system/bin/sh -n /sdcard/boot-linux.sh" in cmd
                            for cmd in self.device.shell_calls))
        self.assertTrue(any(
            "/system/bin/sh -n " + DEVICE_ROOT + "/boot-linux.sh" in cmd
            for cmd in self.device.shell_calls))
        # No package means no provisioning / stage-only calls.
        self.assertEqual(
            [row for row in self.device.invocations
             if row[0] in ("provision", "python_runner", "local_runtime")],
            [])
        # Blank device had no python/runtime requirement without --package.
        self.assertNotIn(DEV_PYTHON, self.device.files)
        # Complete local No-PC runtime is auto-deployed on a blank device.
        self.assertTrue(self.device.is_executable(LOCAL_RUNTIME))
        entry_bytes = (RUNTIME_DIR / "vivo-nopc-boot").read_bytes()
        self.assertEqual(self.device.files[LOCAL_RUNTIME], entry_bytes)
        self.assertTrue(entry_bytes.startswith(b"#!"))
        self.assertNotIn(b"\r", entry_bytes)
        self.assertTrue(entry_bytes.endswith(b"\n"))
        self.assertNotIn(CONTROLLER_DIR + "/vivo-nopc-boot",
                         self.device.files)
        for local_path, rel in self.deploy.runtime_source_files():
            remote = CONTROLLER_DIR + "/" + rel
            self.assertIn(remote, self.device.files)
            self.assertEqual(self.device.files[remote],
                             local_path.read_bytes(), rel)
        self.assert_all_pushes_staged_and_cleaned()
        self.assertTrue(any(
            "mkdir -p " + CONTROLLER_DIR in cmd and "cp " in cmd
            and "chmod 0644" in cmd
            for cmd in self.device.root_calls))

    def test_dpd2540_model_id_is_accepted(self):
        self.device.model = "DPD2540"
        self.device.device = "DPD2540"
        rc, _out, err = self.run_deploy(["--skip-blobs"])
        self.assertEqual(rc, 0, err)
        self.assertIn(BML_BOOT, self.device.files)

    # -- package flow ---------------------------------------------------
    def test_package_flow_verifies_sha_provisions_and_runs_stage_only(self):
        self.device.install_tool(DEV_PYTHON)
        self.device.install_tool(LOCAL_RUNTIME)
        with tempfile.TemporaryDirectory() as temp_dir:
            package = self.make_package(temp_dir)
            package_bytes = package.read_bytes()
            rc, out, err = self.run_deploy(["--package", str(package)])
        self.assertEqual(rc, 0, err)
        self.assertIn("package SHA-256 verified", out)
        remote_pkg = PACKAGE_DIR + "/release.tar"
        self.assertEqual(self.device.files[remote_pkg], package_bytes)
        self.assertNotIn("/data/local/tmp/release.tar", self.device.files)
        kinds = [row[0] for row in self.device.invocations]
        self.assertEqual(kinds.count("provision"), 1)
        self.assertIn("python_runner", kinds)
        provision_index = kinds.index("provision")
        stage_index = next(
            index for index, row in enumerate(self.device.invocations)
            if row[0] == "python_runner" and "--stage-only" in row[1])
        self.assertLess(provision_index, stage_index)
        provision_cmd = self.device.invocations[provision_index][1]
        self.assertIn("--provision-carrier " + remote_pkg, provision_cmd)
        self.assertIn("--profile " + PROFILE_REMOTE, provision_cmd)
        self.assertTrue(self.device.files.get(
            "/data/gsi/baremetal-linux/nopc-live.img"))
        self.assertIn(b"baremetal-nopc-live", self.device.files.get(
            "/data/gsi/baremetal-linux/carrier.json", b""))
        stage_cmd = self.device.invocations[stage_index][1]
        self.assertIn("--stage-only", stage_cmd)
        self.assertIn("--prepare-report " + PREPARE_REPORT, stage_cmd)
        self.assertIn("--profile " + PROFILE_REMOTE, stage_cmd)
        self.assertIn("--boot-sha16", stage_cmd)
        self.assertIn("cat /proc/sys/kernel/random/boot_id", stage_cmd)
        self.assertIn("sed 's/^[[:space:]]*//;s/[[:space:]]*$//'", stage_cmd)
        self.assertIn("sha256sum", stage_cmd)
        self.assertIn("cut -c1-16", stage_cmd)
        self.assertRegex(stage_cmd, re.escape("--boot-sha16 \"$("))
        self.assert_all_pushes_staged_and_cleaned()
        self.assertTrue(any(
            "mv -f /data/local/tmp/bml-stage-" in cmd
            and "sha256sum " + remote_pkg in cmd
            for cmd in self.device.root_calls))

    def test_package_flow_never_direct_pushes_to_data_adb(self):
        # Even though the fake device rejects /data/adb pushes with
        # Permission denied (like normal adbd), staging must still succeed.
        self.assertFalse(any(
            remote.startswith("/data/adb/")
            for remote in (args[2] for args, _s, _t in self.device.adb_calls
                           if args and args[0] == "push")))
        self.device.install_tool(DEV_PYTHON)
        self.device.install_tool(LOCAL_RUNTIME)
        with tempfile.TemporaryDirectory() as temp_dir:
            package = self.make_package(temp_dir)
            rc, _out, err = self.run_deploy(["--package", str(package)])
        self.assertEqual(rc, 0, err)
        self.assert_all_pushes_staged_and_cleaned()

    def test_boot_script_defaults_to_local_runtime_and_preflight_flags(self):
        text = (ROOT / "devices" / "vivo-pad6-pro-sm8850"
                / "boot-linux.sh").read_text(encoding="utf-8")
        self.assertIn("LOCAL_RUNTIME=\"${BML_LOCAL_RUNTIME:-$PKG_DIR/bin/"
                      "vivo-nopc-boot}\"", text)
        self.assertIn("vivo-nopc-boot", text)
        self.assertIn("--boot --diag-obs --countdown-seconds 2", text)
        self.assertIn("--stage-only", text)
        self.assertIn("--dry-run", text)
        self.assertIn("bml-boot", text)
        self.assertIn("refusing to fall back", text)
        self.assertIn("install the complete local runtime", text)
        self.assertIn("BML_LOCAL_RUNTIME", text)
        self.assertIn("setsid", text)
        self.assertIn("/sys/power/wake_lock", text)
        self.assertIn("/tmp/baremetal-s2idle.lock", text)
        self.assertIn("cleanup_stale_locks", text)
        # Default launch path must not fall back to the Python dry-run runner.
        launch_section = text.split("if [ \"$MODE\" = \"stage-only\" ]; then",
                                   1)[1]
        self.assertNotIn("core.orchestrator.runner", launch_section)

    def test_package_flow_rejects_sha256_mismatch(self):
        self.device.install_tool(DEV_PYTHON)
        self.device.install_tool(LOCAL_RUNTIME)
        self.device.tamper_package_sha = True
        with tempfile.TemporaryDirectory() as temp_dir:
            package = self.make_package(temp_dir)
            rc, _out, err = self.run_deploy(["--package", str(package)])
        self.assertNotEqual(rc, 0)
        self.assertIn("SHA-256 mismatch", err)
        self.assertNotIn("provision",
                         [row[0] for row in self.device.invocations])

    def test_runtime_backend_error_message_is_actionable(self):
        message = self.deploy.runtime_error_message({
            "python": "/usr/bin/python3",
            "local_runtime": False,
            "local_runtime_path": LOCAL_RUNTIME,
        })
        self.assertIn("MISSING complete local backend", message)
        self.assertIn(LOCAL_RUNTIME, message)
        self.assertIn("chmod 0755", message)
        self.assertIn("ACTION:", message)
        self.assertNotIn("MISSING Python runtime", message)

    def test_package_flow_auto_installs_runtime_on_blank_device(self):
        # Only a Python runtime is preinstalled; the deployer must install the
        # complete No-PC runtime and vivo-nopc-boot itself.
        self.device.install_tool(DEV_PYTHON)
        with tempfile.TemporaryDirectory() as temp_dir:
            package = self.make_package(temp_dir)
            rc, _out, err = self.run_deploy(
                ["--skip-blobs", "--package", str(package)])
        self.assertEqual(rc, 0, err)
        self.assertTrue(self.device.is_executable(LOCAL_RUNTIME))
        self.assertEqual(
            self.device.files[LOCAL_RUNTIME],
            (RUNTIME_DIR / "vivo-nopc-boot").read_bytes())
        self.assertEqual(
            self.device.files[CONTROLLER_DIR + "/main.py"],
            (RUNTIME_DIR / "main.py").read_bytes())
        self.assertEqual(
            self.device.files[CONTROLLER_DIR + "/tools/kgsl/"
                             "gen_kgsl_dynamic_dtb.py"],
            (RUNTIME_DIR / "tools" / "kgsl" /
             "gen_kgsl_dynamic_dtb.py").read_bytes())
        self.assertIn("python_runner",
                      [row[0] for row in self.device.invocations])
        self.assert_all_pushes_staged_and_cleaned()

    # -- optional --rootfs image ---------------------------------------
    def test_rootfs_dry_run_reports_plan_with_zero_device_operations(self):
        calls = []

        def forbidden(*args, **kwargs):
            calls.append((args, kwargs))
            raise AssertionError("dry-run must not touch adb")

        self.deploy.run_adb = forbidden
        self.deploy.adb_shell = forbidden
        with tempfile.TemporaryDirectory() as temp_dir:
            image = Path(temp_dir) / "kde-rootfs.img"
            image.write_bytes(b"BML-KDE-EXT4-FIXTURE" + b"\x00" * 8192)
            expected_sha = hashlib.sha256(image.read_bytes()).hexdigest()
            expected_size = image.stat().st_size
            rc, out, err = self.run_deploy(
                ["--dry-run", "--skip-blobs", "--rootfs", str(image)])
        self.assertEqual(rc, 0, err)
        self.assertEqual(calls, [])
        plan = json.loads(out)
        self.assertEqual(plan["device_actions"], 0)
        self.assertEqual(plan["rootfs"], str(image.resolve()))
        self.assertEqual(plan["rootfs_sha256"], expected_sha)
        self.assertEqual(plan["rootfs_bytes"], expected_size)
        self.assertEqual(plan["rootfs_target"], ROOTFS_TARGET)
        self.assertIn("install_kde_rootfs_image", plan["steps"])
        self.assertIsNone(plan["package"])

    def test_rootfs_image_is_staged_installed_and_sha_verified(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            image = Path(temp_dir) / "kde-rootfs.img"
            image.write_bytes(b"BML-KDE-EXT4-FIXTURE" + b"\x55" * 4096)
            image_bytes = image.read_bytes()
            expected_sha = hashlib.sha256(image.read_bytes()).hexdigest()
            rc, out, err = self.run_deploy(
                ["--skip-blobs", "--rootfs", str(image)])
        self.assertEqual(rc, 0, err)
        self.assertIn("rootfs image SHA-256 verified", out)
        self.assertEqual(self.device.files[ROOTFS_TARGET], image_bytes)
        self.assertFalse(any(
            remote.startswith("/data/adb/")
            for remote in (args[2] for args, _s, _t in self.device.adb_calls
                           if args and args[0] == "push")))
        self.assertTrue(any(
            "sha256sum " + ROOTFS_TARGET in cmd
            and "chmod 0644 " + ROOTFS_TARGET in cmd
            and "mv -f /data/local/tmp/bml-stage-" in cmd
            for cmd in self.device.root_calls))
        self.assertTrue(any(
            args and args[0] == "push" and args[2].startswith(
                "/data/local/tmp/bml-stage-")
            for args, _s, _t in self.device.adb_calls))
        self.assert_all_pushes_staged_and_cleaned()

    def test_rootfs_and_package_flow_together(self):
        self.device.install_tool(DEV_PYTHON)
        with tempfile.TemporaryDirectory() as temp_dir:
            image = Path(temp_dir) / "kde-rootfs.img"
            image.write_bytes(b"BML-KDE-ROOTFS-IMAGE" + b"\x11" * 2048)
            image_bytes = image.read_bytes()
            package = self.make_package(temp_dir)
            rc, out, err = self.run_deploy(
                ["--skip-blobs", "--rootfs", str(image),
                 "--package", str(package)])
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.device.files[ROOTFS_TARGET], image_bytes)
        self.assertTrue(self.device.is_executable(LOCAL_RUNTIME))
        self.assertIn("package SHA-256 verified", out)
        self.assertEqual(
            [row[0] for row in self.device.invocations].count("provision"), 1)
        self.assert_all_pushes_staged_and_cleaned()

    def test_rootfs_missing_local_file_returns_2(self):
        rc, _out, err = self.run_deploy(
            ["--dry-run", "--rootfs", "/definitely/missing/kde-rootfs.img"])
        self.assertEqual(rc, 2)
        self.assertIn("rootfs image not found", err)

    def test_package_flow_missing_python_runtime_is_actionable(self):
        self.device.install_tool(LOCAL_RUNTIME)
        with tempfile.TemporaryDirectory() as temp_dir:
            package = self.make_package(temp_dir)
            rc, _out, err = self.run_deploy(
                ["--skip-blobs", "--package", str(package)])
        self.assertNotEqual(rc, 0)
        self.assertIn("MISSING Python runtime", err)
        self.assertIn(DEV_PYTHON, err)
        self.assertIn(SYS_PYTHON, err)
        self.assertIn("ACTION:", err)
        self.assertNotIn("provision",
                         [row[0] for row in self.device.invocations])
        self.assertNotIn("python_runner",
                         [row[0] for row in self.device.invocations])

    def test_package_missing_local_file_returns_2(self):
        rc, _out, err = self.run_deploy(
            ["--dry-run", "--package", "/definitely/missing/release.tar"])
        self.assertEqual(rc, 2)
        self.assertIn("package not found", err)


if __name__ == "__main__":
    unittest.main()
