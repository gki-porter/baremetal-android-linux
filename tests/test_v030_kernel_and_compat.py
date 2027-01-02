"""v0.3.0-preview kernel handoff, M3 init, manifest and Python 3.10 tests.

Host-only: no device, adb, ssh or WSL access is performed.  All generated
files stay inside temporary directories.
"""
from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
KERNEL_DIR = ROOT / "kernel"
INITRD_DIR = ROOT / "core" / "initrd"
RUNTIME_DIR = ROOT / "devices" / "vivo-pad6-pro-sm8850" / "runtime"
STAGE_C_DIR = RUNTIME_DIR / "tools" / "stage_c"
BUILDER = ROOT / "tools" / "release_builder" / "build_release_tar.py"
M3_TOOL = ROOT / "tools" / "m3_init" / "init_m3_storage.py"

if str(RUNTIME_DIR) not in sys.path:
    sys.path.insert(0, str(RUNTIME_DIR))


def clean_env():
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def find_posix_sh():
    candidates = []
    found = shutil.which("sh")
    if found:
        candidates.append(found)
    candidates.extend([
        r"C:\Program Files\Git\bin\sh.exe",
        r"C:\Program Files\Git\usr\bin\sh.exe",
        "/bin/sh",
        "/usr/bin/sh",
    ])
    for candidate in candidates:
        path = Path(candidate)
        if not path.is_file():
            continue
        if "windowsapps" in str(path).lower():
            continue
        return str(path)
    return None


def run_cmd(argv, cwd=None):
    return subprocess.run(
        argv, cwd=str(cwd) if cwd else None, env=clean_env(),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        encoding="utf-8", errors="replace", timeout=180)


def sensitive_fragments():
    return (
        "296" + "14",
        "Co" + "dex" + "Pay" + "load" + "Archive",
        "400" + "G3EF",
        "root" + "_restore",
        "kron" + "os",
        "shizu" + "ku",
        "sense" + "time",
        "sense" + "auto",
        "acero" + "botics",
        "sense" + "bot",
        "vivo-pad6-pro-" + "sm" + "8750",
        "SM" + "8750",
        "p1-local" + "3-v2",
        "r315" + "p1d",
        "union" + "2a7",
        "C:" + "\\Users\\",
        "D:" + "\\Codex",
        "192.168." + "18.188",
    )


def forbidden_patterns():
    return (
        re.compile(r"\bround\s*[- ]?\d+", re.I),
        re.compile(r"\bwave\b", re.I),
        re.compile(r"\bFIX\d+", re.I),
    )


def assert_clean_text(case, path):
    raw = path.read_bytes()
    case.assertNotIn(b"\x00", raw, path)
    case.assertNotIn(b"\r", raw, path)
    text = raw.decode("utf-8")
    case.assertTrue(text.endswith("\n"), path)
    lowered = text.casefold()
    for token in sensitive_fragments():
        case.assertNotIn(token.casefold(), lowered,
                         "%s: sensitive token %r" % (path, token))
    for pattern in forbidden_patterns():
        case.assertIsNone(pattern.search(text),
                          "%s: forbidden pattern %s" % (path, pattern.pattern))
    return text


def load_m3_module():
    spec = importlib.util.spec_from_file_location(
        "bml_m3_init_under_test", str(M3_TOOL))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class KernelHandoffSourcesTest(unittest.TestCase):
    REQUIRED = (
        "README.md",
        "README_zh.md",
        "stagec_joint/stagec_joint.c",
        "stagec_joint/Makefile",
        "ram16g_ro_ledger/ram16g_ro_ledger.c",
        "ram16g_ro_ledger/Makefile",
        "vhp/vhp.c",
        "vhp/Makefile",
        "stagec_payload/Makefile",
        "stagec_payload/make_payload.py",
        "stagec_payload/make_payload_with_content.py",
        "stagec_payload/build_aux_content.py",
        "stagec_payload/native_control_progress.S",
        "stagec_payload/build_control_page.py",
        "stagec_payload/stagec_payload.c",
    )

    def test_required_kernel_sources_exist_and_are_gpl_text(self):
        for rel in self.REQUIRED:
            with self.subTest(rel=rel):
                path = KERNEL_DIR / rel
                self.assertTrue(path.is_file(), path)
                self.assertGreater(path.stat().st_size, 50)
                self.assertNotIn(path.suffix.lower(),
                                 (".bin", ".ko", ".o", ".a", ".so"))
                text = assert_clean_text(self, path)
                if path.suffix in (".c", ".h", ".S", ".py") \
                        or path.name in ("Makefile",) \
                        or path.name.endswith(".inc"):
                    self.assertIn("SPDX-License-Identifier: GPL-2.0", text,
                                  rel)
        for path in KERNEL_DIR.rglob("*"):
            if path.is_file():
                with self.subTest(all_file=path.name):
                    self.assertNotIn(path.suffix.lower(),
                                     (".bin", ".ko", ".o", ".a", ".so", ".pyc"))
                    assert_clean_text(self, path)
        for name in ("README.md", "README_zh.md"):
            text = (KERNEL_DIR / name).read_text(encoding="utf-8")
            for token in ("GPL-2.0", "6.12.58", "Kbuild", "Clang",
                          "aarch64", "release-manifest.json",
                          "build_release_tar.py", "LLVM=1"):
                self.assertIn(token, text, "%s missing %s" % (name, token))

    def test_makefiles_and_generators_basic_cli(self):
        for rel in ("stagec_joint/Makefile", "ram16g_ro_ledger/Makefile",
                    "vhp/Makefile", "stagec_payload/Makefile"):
            text = (KERNEL_DIR / rel).read_text(encoding="utf-8")
            self.assertIn("obj-m", text, rel)
            self.assertIn("KDIR", text, rel)
            if rel != "ram16g_ro_ledger/Makefile" and rel != "vhp/Makefile":
                self.assertIn("LLVM", text, rel)
                self.assertIn("CROSS_COMPILE", text, rel)
        for rel in ("stagec_payload/make_payload.py",
                    "stagec_payload/build_control_page.py"):
            result = run_cmd([sys.executable, "-B", str(KERNEL_DIR / rel),
                              "--help"])
            self.assertEqual(result.returncode, 0, result.stderr)
        with tempfile.TemporaryDirectory() as temp_dir:
            out = Path(temp_dir) / "control.bin"
            result = run_cmd([
                sys.executable, "-B",
                str(KERNEL_DIR / "stagec_payload" / "build_control_page.py"),
                "--source",
                str(KERNEL_DIR / "stagec_payload" /
                    "native_control_progress.S"),
                "--output", str(out), "--dry-run"])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(out.exists())

    def test_sources_contain_expected_module_identity_and_no_binary_incbin(self):
        joint = (KERNEL_DIR / "stagec_joint" / "stagec_joint.c").read_text(
            encoding="utf-8")
        self.assertIn("stagec_joint", joint)
        self.assertIn('MODULE_LICENSE("GPL")', joint)
        ledger = (KERNEL_DIR / "ram16g_ro_ledger" /
                  "ram16g_ro_ledger.c").read_text(encoding="utf-8")
        self.assertIn("ram16g_ro_ledger", ledger)
        self.assertIn('MODULE_LICENSE("GPL")', ledger)
        vhp = (KERNEL_DIR / "vhp" / "vhp.c").read_text(encoding="utf-8")
        self.assertIn("add_memory", vhp)
        self.assertIn('MODULE_LICENSE("GPL")', vhp)
        incbin = [p for p in KERNEL_DIR.rglob("*.S")
                  if ".incbin" in p.read_text(encoding="utf-8")]
        self.assertEqual(incbin, [])


class InitrdScriptsTest(unittest.TestCase):
    def test_initrd_scripts_lf_and_sh_n_and_clean(self):
        for name in ("original-init", "local-bootstrap.sh"):
            with self.subTest(name=name):
                path = INITRD_DIR / name
                self.assertTrue(path.is_file(), path)
                raw = path.read_bytes()
                self.assertTrue(raw.startswith(b"#!/bin/sh\n"))
                self.assertNotIn(b"\r", raw)
                self.assertTrue(raw.endswith(b"\n"))
                assert_clean_text(self, path)
        shell = find_posix_sh()
        self.assertIsNotNone(shell, "no POSIX sh available")
        for name in ("original-init", "local-bootstrap.sh"):
            result = run_cmd([shell, "-n", str(INITRD_DIR / name)])
            self.assertEqual(result.returncode, 0,
                             "%s: %s" % (name, result.stderr))
        bootstrap = (INITRD_DIR / "local-bootstrap.sh").read_text(
            encoding="utf-8")
        self.assertIn("NOPC_FAILURE", bootstrap)
        self.assertIn("nopc_mark", bootstrap)


class M3StorageInitTest(unittest.TestCase):
    class _Reader:
        def __init__(self, prefix, suffix, extents, image_size, guard_bytes):
            self.prefix = prefix
            self.suffix = suffix
            self.extents = extents
            self.image_size = image_size
            self.guard_bytes = guard_bytes
            self.closed = False

        def pread(self, offset, length):
            extent = self.extents[0]
            logical = int(extent["logical"]) + (
                int(offset) - int(extent["physical"]))
            if 0 <= logical < self.guard_bytes:
                return self.prefix[logical:logical + length]
            end_start = self.image_size - self.guard_bytes
            if end_start <= logical < self.image_size:
                rel = logical - end_start
                return self.suffix[rel:rel + length]
            return bytes(length)

        def close(self):
            self.closed = True

    class _System:
        def __init__(self, manifest, prefix, suffix, guard_bytes):
            self.manifest = manifest
            self.prefix = prefix
            self.suffix = suffix
            self.guard_bytes = guard_bytes

        def read_text(self, path):
            text = str(path).replace("\\", "/")
            if text.endswith("/start"):
                return str(self.manifest["partition_start_sector"])
            if text.endswith("/size"):
                return str(self.manifest["partition_size"] // 512)
            if text.endswith("/uevent"):
                return "DEVNAME=sda29\nPARTNAME=userdata\n"
            if (text.startswith("/sys/") or text.startswith("/proc/")
                    or text.startswith("/dev/")):
                raise OSError(path)
            candidate = Path(path)
            if candidate.is_file():
                return candidate.read_text(encoding="utf-8")
            raise OSError(path)

        def run(self, argv, timeout=120):
            if argv[0] == "stat":
                return (0, "file_size=%d inode=%d\n" % (
                    self.manifest["image_size"], self.manifest["inode"]), "")
            if argv[0] == "f2fs_io" and argv[1] == "pinfile":
                return 0, "pinned with 0 blocks moved\n", ""
            if argv[0] == "f2fs_io" and argv[1] == "fiemap":
                lines = []
                for index, extent in enumerate(self.manifest["extents"]):
                    lines.append("%d %016x %016x %016x %08x" % (
                        index, extent["logical"], extent["physical"],
                        extent["length"], extent.get("flags", 0)))
                return 0, "\n".join(lines) + "\n", ""
            return 1, "", "unsupported"

        def open_reader(self, path):
            return M3StorageInitTest._Reader(
                self.prefix, self.suffix, self.manifest["extents"],
                self.manifest["image_size"], self.guard_bytes)

    def test_cli_dry_run_and_generate_metadata_passes_storage_validator(self):
        import storage
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            out = temp / "m3"
            dry = run_cmd([
                sys.executable, "-B", str(M3_TOOL), "--simulate", "--dry-run",
                "--output-dir", str(out)])
            self.assertEqual(dry.returncode, 0, dry.stderr)
            summary = json.loads(dry.stdout)
            self.assertTrue(summary["ok"])
            self.assertTrue(summary["dry_run"])
            self.assertFalse(out.exists())
            generated = run_cmd([
                sys.executable, "-B", str(M3_TOOL), "--simulate",
                "--output-dir", str(out)])
            self.assertEqual(generated.returncode, 0, generated.stderr)
            for name in ("manifest.json", "bounded-view.json",
                         "m3-verify.json"):
                self.assertTrue((out / name).is_file(), name)
            manifest = json.loads(
                (out / "manifest.json").read_text(encoding="utf-8"))
            view = json.loads(
                (out / "bounded-view.json").read_text(encoding="utf-8"))
            expected = json.loads(
                (out / "m3-verify.json").read_text(encoding="utf-8"))
            self.assertTrue(manifest["pinned"])
            self.assertEqual(manifest["file"], storage.M3_CARRIER)
            self.assertEqual(manifest["image_size"], storage.M3_IMAGE_SIZE)
            self.assertEqual(view["parent_bytes"], storage.M3_IMAGE_SIZE)
            self.assertEqual(view["prefix_guard_bytes"],
                             storage.M3_GUARD_BYTES)
            self.assertEqual(view["suffix_guard_bytes"],
                             storage.M3_GUARD_BYTES)
            self.assertEqual(view["view"]["image_size"],
                             storage.M3_IMAGE_SIZE - 2 * storage.M3_GUARD_BYTES)
            prefix = storage.build_guard("prefix", storage.M3_GUARD_BYTES)
            suffix = storage.build_guard("suffix", storage.M3_GUARD_BYTES)
            self.assertEqual(expected["prefix_sha256"],
                             hashlib.sha256(prefix).hexdigest())
            self.assertEqual(expected["suffix_sha256"],
                             hashlib.sha256(suffix).hexdigest())
            system = self._System(manifest, prefix, suffix,
                                  storage.M3_GUARD_BYTES)
            report = storage.verify_m3_carrier(
                system, str(out / "manifest.json"),
                str(out / "m3-verify.json"), str(out / "bounded-view.json"),
                verify_raw=False)
            self.assertTrue(report["ok"])
            self.assertEqual(report["prefix_sha256"],
                             expected["prefix_sha256"])
            self.assertEqual(report["suffix_sha256"],
                             expected["suffix_sha256"])
            bad_expected = dict(expected)
            bad_expected["suffix_sha256"] = "0" * 64
            with self.assertRaises(storage.StorageError):
                storage._m3_manifest_validate(
                    manifest, bad_expected, view,
                    "file_size=%d inode=%d" % (
                        manifest["image_size"], manifest["inode"]),
                    "pinned with 0 blocks moved",
                    "\n".join(
                        "%d %016x %016x %016x %08x" % (
                            i, e["logical"], e["physical"], e["length"],
                            e.get("flags", 0))
                        for i, e in enumerate(manifest["extents"])) + "\n",
                    lambda offset, length: M3StorageInitTest._Reader(
                        prefix, suffix, manifest["extents"],
                        manifest["image_size"],
                        storage.M3_GUARD_BYTES).pread(offset, length),
                    image_size=manifest["image_size"],
                    guard_bytes=storage.M3_GUARD_BYTES,
                    carrier=manifest["file"])

    def test_mock_system_reads_only_mock_geometry_not_host_sysfs(self):
        """Storage simulation must never consult host sysfs or partitions."""
        manifest = {
            "partition_start_sector": 123456,
            "partition_size": 64 * 1024 ** 3,
            "image_size": 16 * 1024 ** 3,
            "inode": 7,
            "extents": [],
        }
        system = self._System(manifest, b"", b"", 4096)
        with tempfile.TemporaryDirectory() as temp_dir:
            host_like = Path(temp_dir) / "host-start"
            host_like.write_text("999999\n", encoding="utf-8")
            # Explicit mock sysfs paths always return fixture geometry even if
            # a same-suffix path exists on the host filesystem.
            self.assertEqual(
                system.read_text("/sys/class/block/sda29/start"),
                "123456")
            self.assertEqual(
                system.read_text("/sys/class/block/sda29/size"),
                str((64 * 1024 ** 3) // 512))
            self.assertIn("PARTNAME=userdata",
                          system.read_text("/sys/class/block/sda29/uevent"))
            with self.assertRaises(OSError):
                system.read_text("/proc/partitions")
            with self.assertRaises(OSError):
                system.read_text("/dev/block/by-name/userdata")


class ManifestIntegrationTest(unittest.TestCase):
    ASSET_NAMES = (
        "stagec_joint.ko",
        "ram16g_ro_ledger.ko",
        "payload.bin",
        "control-progress-linked-page.bin",
    )

    def _make_release(self, temp):
        release = temp / "release"
        assets = release / "assets"
        assets.mkdir(parents=True)
        for index, name in enumerate(self.ASSET_NAMES):
            (assets / name).write_bytes(
                ("local-build-asset-%d-%s\n" % (index, name)).encode("utf-8"))
        manifest = release / "release-manifest.json"
        result = run_cmd([
            sys.executable, "-B", str(BUILDER),
            "--generate-manifest", str(manifest),
            "--assets-dir", str(assets)], cwd=temp)
        self.assertEqual(result.returncode, 0, result.stderr)
        return release, assets, manifest

    def test_release_builder_generate_manifest_and_cli_manifest(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            release, assets, manifest = self._make_release(temp)
            doc = json.loads(manifest.read_text(encoding="utf-8"))
            self.assertEqual(doc["schema"], 1)
            self.assertEqual(set(doc["assets"]), set(self.ASSET_NAMES))
            for name in self.ASSET_NAMES:
                self.assertEqual(
                    doc["assets"][name],
                    hashlib.sha256((assets / name).read_bytes()).hexdigest(),
                    name)
            # Explicit tar output plus manifest generation also works.
            out_tar = temp / "release.tar"
            combined = run_cmd([
                sys.executable, "-B", str(BUILDER),
                "--output", str(out_tar),
                "--generate-manifest", str(manifest),
                "--assets-dir", str(assets)], cwd=ROOT)
            self.assertEqual(combined.returncode, 0, combined.stderr)
            self.assertTrue(out_tar.is_file())
            combined_summary = json.loads(combined.stdout)
            self.assertEqual(combined_summary["manifest_assets_count"],
                             len(self.ASSET_NAMES))

            import main
            env = main.Environment(root=temp / "root",
                                   release_dir=release)
            self.assertEqual(env.get_release_manifest_path(), manifest)
            self.assertEqual(
                env.get_release_manifest_sha256(),
                hashlib.sha256(manifest.read_bytes()).hexdigest())
            self.assertEqual(env.load_release_manifest()["assets"],
                             doc["assets"])
            for name in self.ASSET_NAMES:
                self.assertEqual(env.asset_sha256(name), doc["assets"][name])
            args = main.build_parser().parse_args([
                "--dry-run", "--manifest", str(manifest),
                "--release-dir", str(release)])
            env2 = main.build_env_from_args(args)
            self.assertEqual(env2.manifest_path, manifest)
            self.assertEqual(env2.get_release_manifest_sha256(),
                             env.get_release_manifest_sha256())

    def test_backend_manifest_match_tamper_and_missing_key_fail_closed(self):
        import backend
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            release_info = self._make_release(temp)
            assets, manifest = release_info[1], release_info[2]
            doc = json.loads(manifest.read_text(encoding="utf-8"))
            dtb = temp / "test.dtb"
            dtb.write_bytes(b"\xd0\x0d\xfe\xed" + b"\x00" * 60)
            initrd = temp / "initrd.cpio.gz"
            initrd.write_bytes(b"\x1f\x8b" + b"\x00" * 60)
            inputs = {
                "run_id": "test",
                "stock_boot_sha16": "a" * 16,
                "run_dir": str(temp / "run"),
                "stagec_dir": str(temp / "run" / "stagec-work"),
                "module_path": str(assets / "stagec_joint.ko"),
                "base_payload_path": str(assets / "payload.bin"),
                "control_page_path": str(
                    assets / "control-progress-linked-page.bin"),
                "manifest_path": str(manifest),
                "dtb_path": str(dtb),
                "initrd_path": str(initrd),
            }

            class SleepSystem:
                def sleep(self, seconds):
                    pass

            be = backend.LocalStageCBackend(
                SleepSystem(), tools_stage_c_dir=STAGE_C_DIR,
                manifest_path=manifest)
            pins = be._resolve_asset_hashes(
                inputs, inputs["module_path"], inputs["base_payload_path"],
                inputs["control_page_path"])
            self.assertEqual(pins["source"], "release-manifest")
            self.assertEqual(pins["module_sha256"],
                             doc["assets"]["stagec_joint.ko"])
            self.assertEqual(pins["payload_sha256"],
                             doc["assets"]["payload.bin"])
            self.assertEqual(pins["control_sha256"],
                             doc["assets"][
                                 "control-progress-linked-page.bin"])

            # Tampering with a locally built asset must be rejected.
            tampered = temp / "tampered-payload.bin"
            tampered.write_bytes((assets / "payload.bin").read_bytes() + b"x")
            tampered_inputs = dict(inputs)
            tampered_inputs["base_payload_path"] = str(tampered)
            report = be._new_report(tampered_inputs, "a" * 16)
            with self.assertRaises(backend.BackendError) as ctx:
                be._prepare_cycle(tampered_inputs, report)
            self.assertIn("stagec_base_payload_sha256_mismatch",
                          str(ctx.exception))

            # A manifest missing one pinned asset fails closed.
            bad_release = temp / "bad-release"
            bad_assets = bad_release / "assets"
            shutil.copytree(assets, bad_assets)
            bad_doc = json.loads(json.dumps(doc))
            bad_doc["assets"].pop("payload.bin")
            bad_manifest = bad_release / "release-manifest.json"
            bad_manifest.write_text(
                json.dumps(bad_doc, indent=2) + "\n", encoding="utf-8")
            bad_inputs = dict(inputs)
            bad_inputs["manifest_path"] = str(bad_manifest)
            be_bad = backend.LocalStageCBackend(
                SleepSystem(), tools_stage_c_dir=STAGE_C_DIR,
                release_dir=bad_release)
            with self.assertRaises(backend.BackendError) as ctx2:
                be_bad._prepare_cycle(bad_inputs,
                                      be_bad._new_report(bad_inputs, "a" * 16))
            self.assertIn("manifest_asset_missing:payload.bin",
                          str(ctx2.exception))

            # Legacy fallback remains available only when no manifest exists.
            legacy_release = temp / "legacy-release"
            legacy_release.mkdir()
            legacy_assets = temp / "legacy-assets"
            legacy_assets.mkdir()
            be_legacy = backend.LocalStageCBackend(
                SleepSystem(), tools_stage_c_dir=STAGE_C_DIR,
                release_dir=legacy_release)
            legacy = be_legacy._resolve_asset_hashes(
                {"run_dir": str(temp / "run2")},
                legacy_assets / "stagec_joint.ko",
                legacy_assets / "payload.bin",
                legacy_assets / "control-progress-linked-page.bin")
            self.assertEqual(legacy["source"], "legacy-pinned")
            self.assertEqual(legacy["module_sha256"],
                             backend.STAGEC_MODULE_SHA256)

            import main
            bad_env = main.Environment(root=temp / "root2",
                                       release_dir=bad_release)
            with self.assertRaises(main.RunAbort) as ctx3:
                bad_env.asset_sha256("payload.bin")
            self.assertIn("manifest_asset_missing", str(ctx3.exception))


class Python310CompatibilityTest(unittest.TestCase):
    def test_all_python_sources_parse_with_python_310_grammar(self):
        python_files = sorted(
            p for p in ROOT.rglob("*.py")
            if ".git" not in p.parts and "__pycache__" not in p.parts)
        self.assertGreater(len(python_files), 15)
        for path in python_files:
            with self.subTest(path=path.relative_to(ROOT).as_posix()):
                text = path.read_text(encoding="utf-8")
                ast.parse(text, filename=str(path), feature_version=(3, 10))

    def test_runtime_check_zipfile_falls_back_when_metadata_encoding_absent(self):
        import runtime_check
        with tempfile.TemporaryDirectory() as temp_dir:
            zip_path = Path(temp_dir) / "runtime.zip"
            with zipfile.ZipFile(zip_path, "w") as archive:
                archive.writestr("zlib.py", "value = 1\n")
                archive.writestr("json.py", "value = 1\n")
            real_zip = zipfile.ZipFile

            def python310_zip(*args, **kwargs):
                if "metadata_encoding" in kwargs:
                    raise TypeError(
                        "ZipFile.__init__() got an unexpected keyword "
                        "argument 'metadata_encoding'")
                return real_zip(*args, **kwargs)

            runtime_check.zipfile.ZipFile = python310_zip
            try:
                modules = runtime_check.runtime_inventory(str(zip_path))
            finally:
                runtime_check.zipfile.ZipFile = real_zip
            self.assertIn("zlib", modules)
            self.assertIn("json", modules)

    def test_all_python_files_compile_to_temporary_cfiles(self):
        import py_compile
        python_files = sorted(
            p for p in ROOT.rglob("*.py")
            if ".git" not in p.parts and "__pycache__" not in p.parts)
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            for index, path in enumerate(python_files):
                cfile = temp / ("compiled_%d.pyc" % index)
                try:
                    py_compile.compile(str(path), cfile=str(cfile),
                                       doraise=True)
                except py_compile.PyCompileError as exc:
                    self.fail("%s: %s" % (path, exc))


if __name__ == "__main__":
    unittest.main()
