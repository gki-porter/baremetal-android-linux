"""Host-only tests for blank-device Python runtime, M3 init and initrd builds.

All tests stay offline: no adb binary, no device, no network and no writes
outside temporary directories.  Synthetic binaries and archives are created
inside ``tempfile`` trees only.
"""
from __future__ import annotations

import contextlib
import gzip
import hashlib
import importlib.util
import io
import json
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
DEPLOY_PATH = ROOT / "devices" / "vivo-pad6-pro-sm8850" / "deploy-from-pc.py"
RUNTIME_DIR = ROOT / "devices" / "vivo-pad6-pro-sm8850" / "runtime"
BUILD_INITRD = ROOT / "tools" / "initrd_builder" / "build_initrd_templates.py"
LEGACY_TEST = ROOT / "tests" / "test_deploy_one_click.py"
DEVICE_ROOT = "/data/adb/vivo-native"
DEV_PYTHON = DEVICE_ROOT + "/bin/python"
M3_DIR = DEVICE_ROOT + "/releases/current/assets"
PACKAGE_DIR = DEVICE_ROOT + "/releases/current/package"

if str(RUNTIME_DIR) not in sys.path:
    sys.path.insert(0, str(RUNTIME_DIR))


def clean_env():
    env = dict(__import__("os").environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def run_cmd(argv, cwd=None):
    return subprocess.run(
        argv, cwd=str(cwd) if cwd else None, env=clean_env(),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        encoding="utf-8", errors="replace", timeout=180)


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_deploy():
    return load_module("bml_blank_device_deploy_under_test", DEPLOY_PATH)


def load_legacy_fake_device_class():
    module = load_module("bml_legacy_deploy_test_fixture", LEGACY_TEST)
    return module.FakeDevice


def make_elf_aarch64(size=128, machine=183, class_bits=64,
                     little_endian=True, with_interp=False, magic=b"\x7fELF"):
    """Build a minimal valid ELF header (optionally with PT_INTERP)."""
    header = bytearray(64)
    header[0:4] = magic
    header[4] = 2 if class_bits == 64 else 1
    header[5] = 1 if little_endian else 2
    header[6] = 1
    header[7] = 0
    endian = "little" if little_endian else "big"
    header[16:18] = (2).to_bytes(2, endian)
    header[18:20] = int(machine).to_bytes(2, endian)
    header[20:24] = (1).to_bytes(4, endian)
    header[24:32] = (0x10000).to_bytes(8, endian)
    header[32:40] = ((64) if with_interp else 0).to_bytes(8, endian)
    header[40:48] = (0).to_bytes(8, endian)
    header[48:52] = (0).to_bytes(4, endian)
    header[52:54] = (64).to_bytes(2, endian)
    header[54:56] = (56).to_bytes(2, endian)
    header[56:58] = ((1 if with_interp else 0)).to_bytes(2, endian)
    header[58:60] = (0).to_bytes(2, endian)
    header[60:62] = (0).to_bytes(2, endian)
    header[62:64] = (0).to_bytes(2, endian)
    body = bytearray(header)
    if with_interp:
        phdr = bytearray(56)
        phdr[0:4] = (3).to_bytes(4, endian)
        phdr[4:8] = (5).to_bytes(4, endian)
        phdr[8:16] = (88).to_bytes(8, endian)
        phdr[16:24] = (0).to_bytes(8, endian)
        phdr[24:32] = (0).to_bytes(8, endian)
        phdr[32:40] = (28).to_bytes(8, endian)
        phdr[40:48] = (0).to_bytes(8, endian)
        phdr[48:56] = (0).to_bytes(8, endian)
        body.extend(phdr)
        body.extend(b"/lib/ld-musl-aarch64.so.1\x00")
    payload = b"BML-SYNTHETIC-AARCH64-ELF\n"
    if len(body) + len(payload) < size:
        body.extend(b"\x00" * (size - len(body) - len(payload)))
    body.extend(payload)
    return bytes(body)


def make_runtime_dir(base, layout="bin", with_loader=False,
                     with_interp=True):
    runtime = Path(base) / "runtime-src"
    runtime.mkdir(parents=True)
    interpreter = runtime / layout / "python3"
    interpreter.parent.mkdir(parents=True, exist_ok=True)
    interpreter.write_bytes(make_elf_aarch64(with_interp=with_interp))
    (runtime / "lib").mkdir(exist_ok=True)
    if with_loader:
        (runtime / "lib" / "ld-musl-aarch64.so.1").write_bytes(
            make_elf_aarch64(size=96, with_interp=False))
    (runtime / "lib" / "python3.12.zip").write_bytes(b"PK\x05\x06" + b"\x00" * 18)
    return runtime


def make_runtime_tar(path, layout="bin", top_dir=None, with_loader=False):
    data = make_runtime_dir(Path(path).parent / "src", layout=layout,
                            with_loader=with_loader)
    with tarfile.open(str(path), "w:gz") as archive:
        for item in sorted(data.rglob("*")):
            if not item.is_file():
                continue
            rel = item.relative_to(data).as_posix()
            if top_dir:
                rel = top_dir + "/" + rel
            info = tarfile.TarInfo(rel)
            payload = item.read_bytes()
            info.size = len(payload)
            info.mode = 0o755 if rel.endswith("python3") else 0o644
            archive.addfile(info, io.BytesIO(payload))
    return path


def make_package_tar(path, runtime_layout=None):
    with tarfile.open(str(path), "w") as archive:
        info = tarfile.TarInfo("bml-package/README.txt")
        payload = b"release fixture\n"
        info.size = len(payload)
        archive.addfile(info, io.BytesIO(payload))
        if runtime_layout:
            runtime = make_runtime_dir(
                Path(path).parent / "pkg-runtime", layout="bin")
            for item in sorted(runtime.rglob("*")):
                if not item.is_file():
                    continue
                rel = item.relative_to(runtime).as_posix()
                if runtime_layout == "usr":
                    rel = rel.replace("bin/", "usr/bin/", 1) \
                        if rel.startswith("bin/") else rel
                member = "runtime/" + rel
                if rel.endswith("python3") and runtime_layout == "usr":
                    member = "runtime/usr/bin/python3"
                data = item.read_bytes()
                entry = tarfile.TarInfo(member)
                entry.size = len(data)
                entry.mode = 0o755 if member.endswith("python3") else 0o644
                archive.addfile(entry, io.BytesIO(data))
    return path


class BlankDevice(load_legacy_fake_device_class()):
    """Existing fake device extended for runtime, M3 and cat commands."""

    def __init__(self):
        super().__init__()
        self.m3_device_calls = []
        self.m3_metadata_source = "device-readonly"
        self.m3_bad_json = False

    def _run_segment(self, segment):
        tokens = segment.split()
        if tokens and tokens[0] == "cat" and len(tokens) == 2:
            path = tokens[1]
            if path in self.files:
                return 0, self.files[path].decode("utf-8", "replace")
            return 1, ""
        return super()._run_segment(segment)

    def _emulate_m3_device(self, command):
        match_out = re.search(r"--output-dir\s+(\S+)", command)
        match_size = re.search(r"--image-size\s+(\d+)", command)
        if not match_out or not match_size:
            return 1, "", "invalid m3 invocation"
        out_dir = match_out.group(1)
        image_size = int(match_size.group(1))
        self.m3_device_calls.append((command, out_dir, image_size))
        deploy = load_deploy()
        module = deploy.load_m3_tool()
        with tempfile.TemporaryDirectory() as temp:
            result = module.generate_metadata(
                Path(temp), dry_run=False, image_size=image_size)
            for name in ("manifest.json", "bounded-view.json",
                         "m3-verify.json"):
                doc = json.loads((Path(temp) / name).read_text(encoding="utf-8"))
                doc["metadata_source"] = self.m3_metadata_source
                if name == "bounded-view.json" and isinstance(doc.get("view"), dict):
                    doc["view"]["metadata_source"] = self.m3_metadata_source
                if name == "manifest.json" and self.m3_metadata_source == "device-readonly":
                    doc["device_identity"] = {
                        "inode": doc.get("inode", 1),
                        "partition": "/dev/block/by-name/userdata",
                        "pin_verified": True,
                    }
                self.files[out_dir + "/" + name] = (
                    json.dumps(doc, indent=2, sort_keys=True) + "\n"
                ).encode("utf-8")
                self.modes[out_dir + "/" + name] = 0o644
        if self.m3_bad_json:
            return 0, "NOT_VALID_JSON_SUMMARY\n", ""
        summary = {
            "ok": True,
            "dry_run": False,
            "mode": self.m3_metadata_source,
            "metadata_source": self.m3_metadata_source,
            "output_dir": out_dir,
            "files": {name: out_dir + "/" + name for name in (
                "manifest.json", "bounded-view.json", "m3-verify.json")},
            "validation": result["validation"],
        }
        return 0, json.dumps(summary, sort_keys=True) + "\n", ""

    def adb_shell(self, command, serial=None, timeout=120, root=True):
        tokens = command.strip().split()
        if tokens and tokens[-1] == "--version":
            self.shell_calls.append(command)
            path = tokens[0]
            if self.is_executable(path):
                return 0, "Python 3.12.4\n", ""
            return 127, "", "not executable\n"
        if "init_m3_storage.py" in command and "--device" in command:
            self.shell_calls.append(command)
            return self._emulate_m3_device(command)
        return super().adb_shell(
            command, serial=serial, timeout=timeout, root=root)


class InitrdBuilderTest(unittest.TestCase):
    def _run(self, argv):
        return run_cmd([sys.executable, "-B", str(BUILD_INITRD)] + argv)

    def _make_inputs(self, temp):
        busybox = temp / "busybox"
        busybox.write_bytes(make_elf_aarch64(size=192))
        loader = temp / "ld-musl-aarch64.so.1"
        loader.write_bytes(make_elf_aarch64(size=160))
        e2fsck = temp / "e2fsck"
        e2fsck.write_bytes(make_elf_aarch64(size=144))
        modules = temp / "modules"
        modules.mkdir()
        (modules / "sample.ko").write_bytes(b"module-fixture")
        (modules / "sub").mkdir()
        (modules / "sub" / "nested.ko").write_bytes(b"nested-fixture")
        manifest = temp / "manifest.json"
        manifest.write_text(
            json.dumps({"pinned": True, "file": "/data/example.img"}) + "\n",
            encoding="utf-8")
        return busybox, loader, e2fsck, modules, manifest

    def test_dry_run_zero_writes_full_member_list_and_paths(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            out = temp / "not-created"
            result = self._run([
                "--dry-run", "--allow-stub", "--out-dir", str(out)])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(out.exists())
            summary = json.loads(result.stdout)
            self.assertTrue(summary["dry_run"])
            self.assertEqual(summary["targets"], ["daily", "m3-ext4"])
            for name in (
                    "daily-initrd-template.cpio.gz",
                    "initrd-m3-ext4.cpio.gz"):
                entry = summary["templates"][name]
                self.assertEqual(entry["path"], str((out / name).resolve()))
                self.assertEqual(entry["member_count"],
                                 len(entry["members"]))
                member_paths = {row["path"] for row in entry["members"]}
                self.assertIn("init", member_paths)
                self.assertIn("bin/sh", member_paths)
                self.assertIn("lib/modules", member_paths)
            self.assertEqual(
                summary["manifest"]["path"],
                str((out / "initrd-templates-manifest.json").resolve()))

    def test_build_is_reproducible_and_parseable_by_runtime_initrd(self):
        runtime_initrd = load_module(
            "bml_runtime_initrd_for_builder_test",
            RUNTIME_DIR / "initrd.py")
        initrd_format = load_module(
            "bml_stagec_initrd_format_for_builder_test",
            RUNTIME_DIR / "tools" / "stage_c" / "initrd_format.py")
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            busybox, loader, e2fsck, modules, manifest = self._make_inputs(temp)
            out1 = temp / "out1"
            out2 = temp / "out2"
            options = [
                "--busybox", str(busybox),
                "--musl-loader", str(loader),
                "--modules-dir", str(modules),
                "--e2fsck", str(e2fsck),
                "--m3-manifest", str(manifest),
            ]
            first = self._run(options + ["--out-dir", str(out1)])
            second = self._run(options + ["--out-dir", str(out2)])
            self.assertEqual(first.returncode, 0, first.stderr)
            self.assertEqual(second.returncode, 0, second.stderr)
            manifest1 = (out1 / "initrd-templates-manifest.json")
            manifest2 = (out2 / "initrd-templates-manifest.json")
            self.assertEqual(manifest1.read_bytes(), manifest2.read_bytes())
            summary = json.loads(manifest1.read_text(encoding="utf-8"))
            self.assertEqual(summary["schema"], 1)
            self.assertEqual(set(summary["targets"]),
                             {"daily", "m3-ext4"})
            for name in ("daily-initrd-template.cpio.gz",
                         "initrd-m3-ext4.cpio.gz"):
                blob1 = (out1 / name).read_bytes()
                blob2 = (out2 / name).read_bytes()
                self.assertEqual(blob1, blob2)
                self.assertEqual(blob1[:2], b"\x1f\x8b")
                self.assertEqual(blob1[4:8], b"\x00\x00\x00\x00")
                raw = gzip.decompress(blob1)
                rows, parsed_raw = runtime_initrd.unpack_newc_gzip(
                    out1 / name)
                self.assertEqual(parsed_raw, raw)
                rebuilt = runtime_initrd.pack_newc_rows(rows)
                self.assertEqual(rebuilt, raw)
                decoded, info = initrd_format.decode_initrd_blob(blob1)
                self.assertEqual(decoded, raw)
                self.assertEqual(info["entries"], len(rows))
                entry = summary["targets"]["daily" if name.startswith(
                    "daily") else "m3-ext4"]
                self.assertEqual(entry["sha256"],
                                 hashlib.sha256(blob1).hexdigest())
                self.assertEqual(entry["size"], len(blob1))
                self.assertEqual(entry["member_count"], len(rows))
                names = {row[0] for row in rows}
                self.assertIn("init", names)
                init_bytes = next(row[1] for row in rows if row[0] == "init")
                orig_init = (ROOT / "core" / "initrd" / "original-init").read_bytes()
                self.assertIn(b"/nopc/local-bootstrap.sh", init_bytes)
                self.assertIn(orig_init.split(b"\n", 1)[1], init_bytes)
                self.assertIn("bin/busybox", names)
                self.assertIn("bin/sh", names)
                self.assertIn("lib/ld-musl-aarch64.so.1", names)
                self.assertIn("lib/modules/sample.ko", names)
                self.assertIn("lib/modules/sub/nested.ko", names)
                for row_name, _data, fields in rows:
                    self.assertEqual(fields[2], 0)  # uid
                    self.assertEqual(fields[3], 0)  # gid
                    self.assertEqual(fields[5], 0)  # mtime
                self.assertEqual([row[0] for row in rows],
                                 sorted([row[0] for row in rows]))
                self.assertTrue(rows[-1][0] == "TRAILER!!!"
                                or b"TRAILER!!!" in raw)
                self.assertIn(b"TRAILER!!!\x00", raw)
            m3_rows, _raw = runtime_initrd.unpack_newc_gzip(
                out1 / "initrd-m3-ext4.cpio.gz")
            m3_map = {row[0]: row for row in m3_rows}
            self.assertEqual(m3_map["m3-manifest.json"][1],
                             manifest.read_bytes())
            self.assertEqual(m3_map["sbin/e2fsck"][1], e2fsck.read_bytes())
            self.assertTrue(stat.S_ISLNK(m3_map["bin/sh"][2][1]))
            self.assertIn("bin/busybox", m3_map)

    def test_fail_closed_without_busybox_and_rejects_wrong_elf(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            out = temp / "out"
            missing = self._run(["--out-dir", str(out), "--target", "daily"])
            self.assertNotEqual(missing.returncode, 0)
            self.assertIn("--busybox", missing.stderr)
            self.assertFalse(out.exists())
            bad = temp / "busybox-x86"
            bad.write_bytes(make_elf_aarch64(machine=62))
            result = self._run([
                "--target", "daily", "--out-dir", str(out),
                "--busybox", str(bad)])
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("AArch64", result.stderr)
            bad_loader = temp / "loader-bad"
            bad_loader.write_bytes(make_elf_aarch64(class_bits=32))
            result2 = self._run([
                "--target", "m3-ext4", "--out-dir", str(out),
                "--allow-stub", "--musl-loader", str(bad_loader)])
            self.assertNotEqual(result2.returncode, 0)
            self.assertIn("64-bit", result2.stderr)
            self.assertFalse(out.exists())

    def test_allow_stub_posix_sh_placeholder_and_target_selection(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            out = Path(temp_dir) / "out"
            result = self._run([
                "--target", "m3-ext4", "--allow-stub",
                "--out-dir", str(out)])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(
                (out / "daily-initrd-template.cpio.gz").exists())
            runtime_initrd = load_module(
                "bml_runtime_initrd_for_stub_test",
                RUNTIME_DIR / "initrd.py")
            rows, _raw = runtime_initrd.unpack_newc_gzip(
                out / "initrd-m3-ext4.cpio.gz")
            member_map = {row[0]: row for row in rows}
            sh_data = member_map["bin/sh"][1]
            self.assertTrue(sh_data.startswith(b"#!/bin/sh\n"))
            self.assertIn(b"exit 127\n", sh_data)
            self.assertIn(b"placeholder", sh_data)
            placeholder = json.loads(
                member_map["m3-manifest.json"][1].decode("utf-8"))
            self.assertTrue(placeholder["placeholder"])


class DeployPythonRuntimeTest(unittest.TestCase):
    def setUp(self):
        self.deploy = load_deploy()
        self.device = BlankDevice()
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

    def run_deploy(self, argv):
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = self.deploy.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def assert_staged_and_cleaned(self):
        pushes = [args[2] for args, _s, _t in self.device.adb_calls
                  if args and args[0] == "push"]
        self.assertTrue(pushes)
        for remote in pushes:
            self.assertTrue(
                remote.startswith("/data/local/tmp/bml-stage-"), remote)
        leftover = [path for path in self.device.files
                    if path.startswith("/data/local/tmp/bml-stage-")]
        self.assertEqual(leftover, [])

    def test_dry_run_plan_validates_runtime_without_device_access(self):
        calls = []

        def forbidden(*args, **kwargs):
            calls.append((args, kwargs))
            raise AssertionError("dry-run must not touch adb")

        self.deploy.run_adb = forbidden
        self.deploy.adb_shell = forbidden
        self.deploy.adb_root = forbidden
        with tempfile.TemporaryDirectory() as temp_dir:
            runtime = make_runtime_dir(Path(temp_dir),
                                       layout="usr/bin", with_loader=True)
            rc, out, err = self.run_deploy([
                "--dry-run", "--skip-blobs",
                "--python-runtime", str(runtime)])
        self.assertEqual(rc, 0, err)
        self.assertEqual(calls, [])
        plan = json.loads(out)
        self.assertTrue(plan["python_runtime"]["enabled"])
        self.assertEqual(plan["python_runtime"]["interpreter_rel"],
                         "usr/bin/python3")
        self.assertIn("provision_python_runtime", plan["steps"])
        wrapper = plan["python_runtime"]["wrapper_script"]
        self.assertIn("PYTHONHOME", wrapper)
        self.assertIn("LD_LIBRARY_PATH", wrapper)
        self.assertIn("ld-musl-aarch64.so.1", wrapper)
        self.assertIn("#!/system/bin/sh", wrapper)
        self.assertEqual(plan["python_runtime"]["wrapper_remote"],
                         DEV_PYTHON)

    def test_local_runtime_install_stages_wrapper_and_smoke_checks(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            runtime = make_runtime_dir(Path(temp_dir), layout="usr/bin",
                                       with_loader=True, with_interp=True)
            runtime_bytes = (runtime / "usr/bin/python3").read_bytes()
            rc, out, err = self.run_deploy([
                "--skip-blobs", "--python-runtime", str(runtime)])
            self.assertEqual(rc, 0, err)
            self.assertIn("Python 3.12.4", out)
            self.assertTrue(self.device.is_executable(DEV_PYTHON))
            wrapper = self.device.files[DEV_PYTHON].decode("utf-8")
            self.assertTrue(wrapper.startswith("#!/system/bin/sh\n"))
            self.assertIn("PYTHONHOME", wrapper)
            self.assertIn("LD_LIBRARY_PATH", wrapper)
            self.assertNotIn("\r", wrapper)
            self.assertIn(
                DEVICE_ROOT + "/runtime/usr/bin/python3", self.device.files)
            self.assertEqual(
                self.device.files[DEVICE_ROOT + "/runtime/usr/bin/python3"],
                runtime_bytes)
            self.assertTrue(self.device.is_executable(
                DEVICE_ROOT + "/runtime/usr/bin/python3"))
            self.assertTrue(self.device.is_executable(
                DEVICE_ROOT + "/runtime/lib/ld-musl-aarch64.so.1"))
            self.assertIn("runtime/usr/bin/python3", wrapper)
            self.assertTrue(any(
                cmd.endswith(DEV_PYTHON + " --version")
                for cmd in self.device.shell_calls))
            self.assert_staged_and_cleaned()

    def test_archive_sha256_validation_accepts_and_rejects(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            archive = make_runtime_tar(
                temp / "python-runtime.tar.gz", layout="bin",
                top_dir="python-runtime")
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            rc, out, err = self.run_deploy([
                "--dry-run", "--skip-blobs",
                "--python-runtime", str(archive),
                "--python-runtime-sha256", digest])
            self.assertEqual(rc, 0, err)
            plan = json.loads(out)
            self.assertEqual(
                plan["python_runtime"]["source_sha256"], digest)
            bad = self.run_deploy([
                "--dry-run", "--skip-blobs",
                "--python-runtime", str(archive),
                "--python-runtime-sha256", "0" * 64])
            self.assertNotEqual(bad[0], 0)
            self.assertIn("SHA-256 mismatch", bad[2])
            directory_runtime = make_runtime_dir(temp / "dirsrc",
                                                 layout="bin")
            directory_sha = self.run_deploy([
                "--dry-run", "--skip-blobs",
                "--python-runtime", str(directory_runtime),
                "--python-runtime-sha256", digest])
            self.assertNotEqual(directory_sha[0], 0)
            self.assertIn("archive file", directory_sha[2])
            bad_hex = self.run_deploy([
                "--dry-run", "--python-runtime", str(archive),
                "--python-runtime-sha256", "xyz"])
            self.assertEqual(bad_hex[0], 2)
            self.assertIn("64 hex", bad_hex[2])

    def test_wrong_architecture_and_unsupported_input_rejected(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            runtime = temp / "bad-runtime"
            runtime.mkdir()
            (runtime / "bin").mkdir()
            (runtime / "bin" / "python3").write_bytes(
                make_elf_aarch64(machine=62))
            result = self.run_deploy([
                "--dry-run", "--skip-blobs",
                "--python-runtime", str(runtime)])
            self.assertEqual(result[0], 2)
            self.assertIn("AArch64", result[2])
            not_elf = temp / "not-elf"
            not_elf.mkdir()
            (not_elf / "bin").mkdir()
            (not_elf / "bin" / "python3").write_bytes(b"#!/bin/sh\n")
            result2 = self.run_deploy([
                "--dry-run", "--skip-blobs",
                "--python-runtime", str(not_elf)])
            self.assertEqual(result2[0], 2)
            self.assertIn("ELF", result2[2])
            missing = self.run_deploy([
                "--dry-run", "--python-runtime", str(temp / "missing")])
            self.assertEqual(missing[0], 2)
            self.assertIn("not found", missing[2])

    def test_package_embedded_runtime_fallback_installs_and_runs(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            package = make_package_tar(
                temp / "release.tar", runtime_layout="bin")
            rc, out, err = self.run_deploy([
                "--skip-blobs", "--package", str(package)])
            self.assertEqual(rc, 0, err)
            self.assertIn("embedded open-source ARM64 Python 3", out)
            self.assertTrue(self.device.is_executable(DEV_PYTHON))
            self.assertIn(
                DEVICE_ROOT + "/runtime/bin/python3", self.device.files)
            kinds = [row[0] for row in self.device.invocations]
            self.assertIn("provision", kinds)
            self.assertIn("python_runner", kinds)
            self.assertEqual(
                self.device.files[PACKAGE_DIR + "/release.tar"],
                package.read_bytes())
            self.assert_staged_and_cleaned()

    def test_package_embedded_usr_layout_dry_run_plan_detects_runtime(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            package = make_package_tar(
                Path(temp_dir) / "release-usr.tar", runtime_layout="usr")
            rc, out, err = self.run_deploy([
                "--dry-run", "--skip-blobs", "--package", str(package)])
            self.assertEqual(rc, 0, err)
            plan = json.loads(out)
            self.assertTrue(plan["python_runtime"]["enabled"])
            self.assertEqual(plan["python_runtime"]["interpreter_rel"],
                             "usr/bin/python3")
            self.assertIn(
                "provision_embedded_package_python_runtime",
                plan["steps"])


class DeployM3MetadataTest(unittest.TestCase):
    def setUp(self):
        self.deploy = load_deploy()
        self.device = BlankDevice()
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

    def run_deploy(self, argv):
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = self.deploy.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def make_carrier(self, temp, size=4 * 1024 * 1024):
        path = temp / "kde-rootfs.img"
        with path.open("wb") as handle:
            handle.write(b"P" * 4096)
            handle.truncate(size - 4096)
            handle.seek(0)
            handle.write(b"BML-M3-CARRIER-FIXTURE\n")
        # Fill the suffix guard with deterministic non-zero bytes.
        with path.open("r+b") as handle:
            handle.seek(size - 4096)
            handle.write(b"S" * 4096)
        self.assertEqual(path.stat().st_size, size)
        return path

    def test_dry_run_m3_local_carrier_validates_three_files_zero_writes(self):
        calls = []

        def forbidden(*args, **kwargs):
            calls.append((args, kwargs))
            raise AssertionError("dry-run must not touch adb")

        self.deploy.run_adb = forbidden
        self.deploy.adb_shell = forbidden
        self.deploy.adb_root = forbidden
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            carrier = self.make_carrier(temp)
            out_dir = temp / "m3-out"
            carrier_size = carrier.stat().st_size
            rc, out, err = self.run_deploy([
                "--dry-run", "--skip-blobs", "--init-m3",
                "--m3-carrier-file", str(carrier),
                "--m3-image-size", str(carrier_size),
                "--m3-out-dir", str(out_dir)])
            self.assertFalse(out_dir.exists())
            self.assertEqual(rc, 0, err)
            self.assertEqual(calls, [])
            plan = json.loads(out)
            m3 = plan["m3_metadata"]
            self.assertTrue(m3["enabled"])
            self.assertEqual(m3["mode"], "dry-run-local-carrier")
            self.assertEqual(set(m3["files"]),
                             {"manifest.json", "bounded-view.json",
                              "m3-verify.json"})
            for name, entry in m3["files"].items():
                self.assertRegex(entry["sha256"], r"^[0-9a-f]{64}$")
                self.assertEqual(entry["remote"], M3_DIR + "/" + name)
            self.assertTrue(m3["validation"]["ok"])
            self.assertEqual(m3["manifest"]["image_size"], carrier_size)
            self.assertIn("initialize_and_install_m3_metadata",
                          plan["steps"])

    def test_dry_run_m3_without_carrier_uses_validated_simulation(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            out_dir = Path(temp_dir) / "m3-out"
            rc, out, err = self.run_deploy([
                "--dry-run", "--skip-blobs", "--init-m3",
                "--m3-out-dir", str(out_dir)])
            self.assertEqual(rc, 0, err)
            self.assertFalse(out_dir.exists())
        plan = json.loads(out)
        m3 = plan["m3_metadata"]
        self.assertEqual(m3["mode"], "dry-run-local-simulated")
        self.assertTrue(m3["validation"]["ok"])
        self.assertEqual(m3["image_size"], 16 * 1024 ** 3)
        self.assertIn("expected", m3)

    def test_m3_local_carrier_rejected_for_formal_install_allowed_dry_run(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            carrier = self.make_carrier(temp)
            out_dir = temp / "m3-out"
            rc, _out, err = self.run_deploy([
                "--skip-blobs", "--init-m3",
                "--m3-carrier-file", str(carrier),
                "--m3-image-size", str(carrier.stat().st_size),
                "--m3-out-dir", str(out_dir)])
            self.assertEqual(rc, 2)
            self.assertIn("local host simulation only", err)
            self.assertNotIn(M3_DIR + "/manifest.json", self.device.files)

            rc_dry, out_dry, err_dry = self.run_deploy([
                "--dry-run", "--skip-blobs", "--init-m3",
                "--m3-carrier-file", str(carrier),
                "--m3-image-size", str(carrier.stat().st_size),
                "--m3-out-dir", str(out_dir)])
            self.assertEqual(rc_dry, 0, err_dry)
            plan = json.loads(out_dry)
            self.assertTrue(plan["m3_metadata"]["validation"]["ok"])
            self.assertFalse(out_dir.exists())

    def test_m3_device_readonly_probe_with_device_python(self):
        self.device.install_tool(DEV_PYTHON)
        size = 16 * 1024 ** 3
        with tempfile.TemporaryDirectory() as temp_dir:
            out_dir = Path(temp_dir) / "m3-out"
            rc_bad, _out_bad, err_bad = self.run_deploy([
                "--skip-blobs", "--init-m3",
                "--m3-image-size", str(4 * 1024 * 1024),
                "--m3-out-dir", str(out_dir)])
            self.assertEqual(rc_bad, 2)
            self.assertIn("storage.M3_IMAGE_SIZE", err_bad)

            rc, out, err = self.run_deploy([
                "--skip-blobs", "--init-m3",
                "--m3-image-size", str(size),
                "--m3-out-dir", str(out_dir)])
            self.assertEqual(rc, 0, err)
            self.assertEqual(len(self.device.m3_device_calls), 1)
            command, _remote_out, requested_size = \
                self.device.m3_device_calls[0]
            self.assertIn("--device", command)
            self.assertIn(str(size), command)
            self.assertEqual(requested_size, size)
            self.assertEqual(len(list(out_dir.iterdir())), 3)
            self.assertIn("device-readonly", out)
            for name in ("manifest.json", "bounded-view.json",
                         "m3-verify.json"):
                self.assertEqual(
                    self.device.files[M3_DIR + "/" + name],
                    (out_dir / name).read_bytes())

    def test_m3_device_probe_requires_device_python_or_local_carrier(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            rc, out, err = self.run_deploy([
                "--skip-blobs", "--init-m3",
                "--m3-out-dir", str(Path(temp_dir) / "m3-out")])
        self.assertNotEqual(rc, 0)
        self.assertIn("device Python 3", err)
        self.assertEqual(self.device.m3_device_calls, [])
        self.assertNotIn("provision",
                         [row[0] for row in self.device.invocations])

    def test_m3_cli_input_errors_return_2(self):
        missing = self.run_deploy([
            "--dry-run", "--m3-carrier-file", "/definitely/missing/carrier.img"])
        self.assertEqual(missing[0], 2)
        self.assertIn("M3 carrier file not found", missing[2])
        bad_size = self.run_deploy([
            "--dry-run", "--init-m3", "--m3-image-size", "1000"])
        self.assertEqual(bad_size[0], 2)
        self.assertIn("4 KiB aligned", bad_size[2])


if __name__ == "__main__":
    unittest.main()
