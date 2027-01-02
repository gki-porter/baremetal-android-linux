"""P0 regressions: distributable storage helpers and safe-return delivery."""
from __future__ import annotations

import contextlib
import gzip
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
STAGE2_PATH = ROOT / "core" / "stage2" / "native_local_stage2.py"
BUILDER_PATH = ROOT / "tools" / "initrd_builder" / "build_initrd_templates.py"
RELEASE_BUILDER_PATH = ROOT / "tools" / "release_builder" / "build_release_tar.py"
RUNTIME_INITRD_PATH = (
    ROOT / "devices" / "vivo-pad6-pro-sm8850" / "runtime" / "initrd.py")
HELPERS_DIR = ROOT / "core" / "initrd" / "storage-helpers"
HELPER_NAMES = (
    "m3-mount-existing.py",
    "dm_linear_helper.py",
    "verify_readback.py",
)
LOCAL_BOOTSTRAP = ROOT / "core" / "initrd" / "local-bootstrap.sh"
SAFE_RETURN_SOURCE = ROOT / "core" / "initrd" / "original-safe-return-android"


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def make_elf64(size=128):
    header = bytearray(64)
    header[0:4] = b"\x7fELF"
    header[4] = 2
    header[5] = 1
    header[6] = 1
    header[16:18] = (2).to_bytes(2, "little")
    header[18:20] = (183).to_bytes(2, "little")
    header[20:24] = (1).to_bytes(4, "little")
    header[52:54] = (64).to_bytes(2, "little")
    header[54:56] = (56).to_bytes(2, "little")
    return bytes(header) + b"\x00" * max(0, size - 64)


def run_cmd(argv, cwd=None):
    return subprocess.run(
        argv, cwd=str(cwd) if cwd else None,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        encoding="utf-8", errors="replace", timeout=180)


def write_prepared_dir(directory):
    directory.mkdir(parents=True)
    documents = {
        "manifest.json": {"schema": 1, "kind": "m3-manifest-e2e"},
        "bounded-view.json": {"schema": 1, "kind": "m3-view-e2e"},
        "m3-verify.json": {"schema": 1, "kind": "m3-verify-e2e"},
    }
    for name, document in documents.items():
        (directory / name).write_bytes(
            (json.dumps(document, sort_keys=True) + "\n").encode("utf-8"))


class StorageHelpersDistributionTest(unittest.TestCase):
    def setUp(self):
        self.builder = load_module(
            "bml_p0_initrd_builder_dist", BUILDER_PATH)
        self.runtime = load_module(
            "bml_p0_runtime_initrd_dist", RUNTIME_INITRD_PATH)

    def test_helpers_are_real_self_contained_sources(self):
        for name in HELPER_NAMES:
            path = HELPERS_DIR / name
            with self.subTest(helper=name):
                self.assertTrue(path.is_file(), path)
                raw = path.read_bytes()
                self.assertGreater(len(raw), 1500)
                self.assertNotIn(b"\r", raw)
                text = raw.decode("utf-8")
                self.assertTrue(text.startswith("#!/usr/bin/env python3\n"))
                self.assertIn("SPDX-License-Identifier: Apache-2.0", text)
                for token in ("offline stub", "minimal valid", "exit 127",
                              "C:\\Users\\", "D:\\Codex"):
                    self.assertNotIn(token, text)
                ast_ok = load_module(
                    "bml_helper_" + name.replace("-", "_").replace(".", "_"),
                    path)
                self.assertTrue(ast_ok is not None)

    def test_builder_default_clean_build_packs_real_helpers(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            busybox = temp / "busybox"
            busybox.write_bytes(make_elf64())
            out_dir = temp / "out"
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                rc = self.builder.main([
                    "--target", "both", "--out-dir", str(out_dir),
                    "--busybox", str(busybox),
                ])
            self.assertEqual(rc, 0)
            expected = {
                name: (HELPERS_DIR / name).read_bytes()
                for name in HELPER_NAMES
            }
            for filename in ("daily-initrd-template.cpio.gz",
                             "initrd-m3-ext4.cpio.gz"):
                rows, _raw = self.runtime.unpack_newc_gzip(
                    out_dir / filename)
                row_map = {name: data for name, data, _fields in rows}
                modes = {name: fields[1] & 0o777
                         for name, _data, fields in rows}
                for name in HELPER_NAMES:
                    self.assertEqual(row_map[name], expected[name], name)
                    self.assertEqual(modes[name], 0o755, name)

    def test_clean_directory_assembly_falls_back_to_repo_helpers_and_reads_back(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            busybox = temp / "busybox"
            busybox.write_bytes(make_elf64())
            out_dir = temp / "out"
            with contextlib.redirect_stdout(io.StringIO()):
                rc = self.builder.main([
                    "--target", "daily", "--out-dir", str(out_dir),
                    "--busybox", str(busybox),
                ])
            self.assertEqual(rc, 0)
            template = out_dir / "daily-initrd-template.cpio.gz"
            rows, _raw = self.runtime.unpack_newc_gzip(template)
            stripped = [
                row for row in rows if row[0] not in HELPER_NAMES
            ]
            stripped_template = temp / "stripped-template.cpio.gz"
            stripped_raw = self.runtime.pack_newc_rows(stripped)
            stripped_template.write_bytes(
                gzip.compress(stripped_raw, compresslevel=9, mtime=0))
            init_data = next(data for name, data, _fields in rows
                             if name == "init")

            prepared_dir = temp / "prepared"
            write_prepared_dir(prepared_dir)
            carrier_bytes = 64 * 1024 ** 2
            extents = [{
                "device": "/dev/block/sda29",
                "carrier_offset": 0,
                "length": carrier_bytes,
                "physical_offset": 0x100000000,
            }]
            init_sha = hashlib.sha256(init_data).hexdigest()
            safe_sha = hashlib.sha256(
                SAFE_RETURN_SOURCE.read_bytes()).hexdigest()
            pins_bytes = (json.dumps({
                "original-init": init_sha,
                "original-safe-return-android": safe_sha,
            }, sort_keys=True, separators=(",", ":")).encode() + b"\n")
            descriptor = {
                "schema": 1,
                "kind": "vivo-nopc-live",
                "run_marker": "clean-assembly-1",
                "carrier_bytes": carrier_bytes,
                "payload_offset": 1024 ** 2,
                "payload_bytes": 4096,
                "payload_sha256": hashlib.sha256(b"payload").hexdigest(),
                "package_pins_sha256":
                    hashlib.sha256(pins_bytes).hexdigest(),
                "partition_geometry_sha256":
                    hashlib.sha256(b"geometry").hexdigest(),
                "extent_manifest_sha256":
                    self.runtime.fix736_extent_manifest_sha256(extents),
                "prefix_sha256": hashlib.sha256(b"prefix").hexdigest(),
                "suffix_sha256": hashlib.sha256(b"suffix").hexdigest(),
                "extents": extents,
                "manual_return": True,
                "debug_ncm": False,
            }
            guard_report = {
                "ok": True, "device_actions": 0,
                "gates": ["kernel_first", "tables", "published",
                          "entry_checks"],
            }
            prepared_sha = self.runtime.build_prepared_sha256(
                prepared_dir, stripped_template, guard_report)
            seed = self.runtime.generate_launch_seed(
                descriptor, 1765000000, prepared_sha, guard_report,
                pins_bytes, init_sha)
            output = temp / "clean-assembled.cpio.gz"
            summary = self.runtime.build_daily_initrd(
                stripped_template, descriptor, seed, output,
                local_bootstrap_sh=LOCAL_BOOTSTRAP.read_bytes(),
                manual_return=True, prepared_dir=prepared_dir,
                prepared_initrd=None, fixed_tar=None,
                init_override=init_data)
            self.assertTrue(summary["ok"])
            read_rows = self.runtime.unpack_newc_gzip(output)[0]
            read_map = {name: data for name, data, _fields in read_rows}
            for name in HELPER_NAMES:
                self.assertEqual(
                    read_map[name], (HELPERS_DIR / name).read_bytes(), name)
            readback = self.runtime.verify_nopc_readback(
                read_map, descriptor, seed,
                LOCAL_BOOTSTRAP.read_bytes(),
                compressed_bytes=summary["compressed_bytes"],
                uncompressed_bytes=summary["uncompressed_bytes"])
            self.assertTrue(readback["ok"])
            self.assertIn("m3-manifest.json", read_map)
            self.assertIn("m3-view.json", read_map)
            self.assertIn("m3-expected.json", read_map)

    def test_helper_clis_cover_readback_dm_table_and_mounted_ext4(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            data = b"BM" + b"readback-fixture-" * 100
            sample = temp / "sample.bin"
            sample.write_bytes(data)
            digest = hashlib.sha256(data).hexdigest()
            result = run_cmd([
                sys.executable, "-B",
                str(HELPERS_DIR / "verify_readback.py"),
                "--path", str(sample), "--expected-sha256", digest,
                "--json"])
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads(result.stdout)
            self.assertTrue(report["ok"])
            self.assertEqual(report["bytes"], len(data))
            self.assertEqual(report["sha256"], digest)
            bad = run_cmd([
                sys.executable, "-B",
                str(HELPERS_DIR / "verify_readback.py"),
                "--path", str(sample),
                "--expected-sha256", "0" * 64, "--json"])
            self.assertEqual(bad.returncode, 1)
            self.assertFalse(json.loads(bad.stdout)["ok"])

            dm = run_cmd([
                sys.executable, "-B",
                str(HELPERS_DIR / "dm_linear_helper.py"),
                "--device", "/dev/loop0", "--sectors", "16", "--json"])
            self.assertEqual(dm.returncode, 0, dm.stderr)
            plan = json.loads(dm.stdout)
            self.assertEqual(plan["name"], "m3_data_rw")
            self.assertEqual(plan["table"], "0 16 linear /dev/loop0 0\n")
            self.assertTrue(plan["dry_run"])

            ext4 = bytearray(4096)
            ext4[1024 + 0x38:1024 + 0x3a] = b"\x53\xef"
            fake_device = temp / "m3_data_rw"
            fake_device.write_bytes(bytes(ext4))
            mount_point = temp / "mnt"
            mount_point.mkdir()
            mount_dry = run_cmd([
                sys.executable, "-B",
                str(HELPERS_DIR / "m3-mount-existing.py"),
                "--device", str(fake_device),
                "--mount-point", str(mount_point),
                "--dry-run", "--json"])
            self.assertEqual(mount_dry.returncode, 0, mount_dry.stderr)
            mount_plan = json.loads(mount_dry.stdout)
            self.assertTrue(mount_plan["ok"])
            self.assertEqual(mount_plan["action"], "mount")
            forbidden = run_cmd([
                sys.executable, "-B",
                str(HELPERS_DIR / "m3-mount-existing.py"),
                "--device", "/dev/block/by-name/userdata",
                "--mount-point", str(mount_point),
                "--dry-run", "--json"])
            self.assertNotEqual(forbidden.returncode, 0)
            self.assertIn("forbidden", forbidden.stderr.lower())

    def test_mount_helper_defaults_to_dry_run_and_requires_apply(self):
        helper_path = HELPERS_DIR / "m3-mount-existing.py"
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            ext4 = bytearray(4096)
            ext4[1024 + 0x38:1024 + 0x3a] = b"\x53\xef"
            fake_device = temp / "m3_data_rw"
            fake_device.write_bytes(bytes(ext4))
            mount_point = temp / "mnt"
            mount_point.mkdir()
            for extra in ((), ("--dry-run",)):
                with self.subTest(extra=extra):
                    result = run_cmd([
                        sys.executable, "-B", str(helper_path),
                        "--device", str(fake_device),
                        "--mount-point", str(mount_point),
                        *extra, "--json"])
                    self.assertEqual(result.returncode, 0, result.stderr)
                    plan = json.loads(result.stdout)
                    self.assertTrue(plan["ok"])
                    self.assertTrue(plan["dry_run"])
                    self.assertEqual(plan["action"], "mount")
            # Explicit --apply is fail-closed on a regular-file fixture: it
            # never treats a non-block node as an applicable mount source.
            apply_regular = run_cmd([
                sys.executable, "-B", str(helper_path),
                "--device", str(fake_device),
                "--mount-point", str(mount_point),
                "--apply", "--json"])
            self.assertNotEqual(apply_regular.returncode, 0)
            self.assertIn("device_node_not_block", apply_regular.stderr)

            helper = load_module("bml_m3_mount_existing_dry_run", helper_path)
            apply_calls = []
            build_calls = []

            def fake_build(**kwargs):
                build_calls.append(dict(kwargs))
                return {
                    "ok": True, "action": "mount",
                    "device": kwargs["device"],
                    "mount_point": kwargs["mount_point"],
                    "fstype": kwargs["fstype"],
                    "options": kwargs["options"],
                    "dry_run": kwargs["dry_run"],
                }

            def fake_apply(plan):
                apply_calls.append(dict(plan))
                return dict(plan, applied=True)

            with mock.patch.object(
                    helper, "build_mount_plan", fake_build), \
                    mock.patch.object(
                        helper, "apply_mount_plan", fake_apply), \
                    contextlib.redirect_stdout(io.StringIO()):
                rc_default = helper.main([
                    "--device", "/dev/mapper/m3_data_rw",
                    "--mount-point", "/mnt/m3-persist", "--json"])
                rc_dry = helper.main([
                    "--device", "/dev/mapper/m3_data_rw",
                    "--mount-point", "/mnt/m3-persist",
                    "--dry-run", "--json"])
                self.assertEqual(rc_default, 0)
                self.assertEqual(rc_dry, 0)
                self.assertTrue(build_calls[0]["dry_run"])
                self.assertTrue(build_calls[1]["dry_run"])
                self.assertEqual(apply_calls, [])
                rc_apply = helper.main([
                    "--device", "/dev/mapper/m3_data_rw",
                    "--mount-point", "/mnt/m3-persist",
                    "--apply", "--json"])
                self.assertEqual(rc_apply, 0)
                self.assertFalse(build_calls[2]["dry_run"])
                self.assertEqual(len(apply_calls), 1)
                self.assertFalse(apply_calls[0]["dry_run"])


class SafeReturnPackagingRuntimeTest(unittest.TestCase):
    def setUp(self):
        self.s2 = load_module("bml_stage2_p0_safe_return", STAGE2_PATH)
        self.lifecycle = importlib.import_module("core.stage2.lifecycle")
        self.release_builder = load_module(
            "bml_p0_release_builder_safe_return", RELEASE_BUILDER_PATH)
        if str(ROOT) not in sys.path:
            sys.path.insert(0, str(ROOT))

    def _make_package(self, temp):
        tar_bytes, pins, _names = self.release_builder.build_release_bytes(
            ROOT, original_init=ROOT / "core" / "initrd" / "original-init")
        tar_path = temp / "release.tar"
        tar_path.write_bytes(tar_bytes)
        package = temp / "bml-package"
        with tarfile.open(tar_path, "r:") as archive:
            for member in archive.getmembers():
                if not member.name.startswith("bml-package/"):
                    continue
                relative = member.name[len("bml-package/"):]
                target = package / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(archive.extractfile(member).read())
        return package, pins, tar_bytes

    def test_pack_unpack_stage_lookup_and_invoke_full_chain(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            package, pins, _tar = self._make_package(temp)
            safe_source = SAFE_RETURN_SOURCE.read_bytes()
            package_script = package / "original-safe-return-android"
            self.assertTrue(package_script.is_file())
            self.assertEqual(package_script.read_bytes(), safe_source)
            self.assertEqual(
                pins["original-safe-return-android"],
                hashlib.sha256(safe_source).hexdigest())

            plan = self.s2.stage_runtime_plan(package)
            self.assertTrue(plan["safe_return"]["source_present"])
            self.assertEqual(plan["safe_return"]["target"],
                             self.s2.SAFE_RETURN_STAGED_IN)
            kde_root = temp / "kde_root"
            staged = self.s2.stage_runtime_files(package, kde_root=kde_root)
            self.assertTrue(staged["ok"])
            staged_path = (
                kde_root / "opt" / "baremetal-linux" / "bin"
                / "safe-return-android")
            self.assertTrue(staged_path.is_file())
            self.assertEqual(staged_path.read_bytes(), safe_source)
            self.assertIn(
                "bin/safe-return-android",
                [row["path"] for row in staged["staged"]])

            with mock.patch.object(
                    self.lifecycle, "_run_command",
                    return_value=subprocess.CompletedProcess(
                        [], 0, "", "")) as runner:
                invoked = self.s2._invoke_safe_return(package, kde_root)
            self.assertEqual(invoked["status"], "invoked")
            self.assertEqual(invoked["returncode"], 0)
            self.assertEqual(invoked["path"], str(staged_path))
            self.assertEqual(runner.call_args[0][0], [str(staged_path)])

            # Package-directory lookup works even before deployment copy.
            staged_path.unlink()
            with mock.patch.object(
                    self.lifecycle, "_run_command",
                    return_value=subprocess.CompletedProcess(
                        [], 0, "", "")) as runner:
                invoked_pkg = self.s2._invoke_safe_return(package, kde_root)
            self.assertEqual(invoked_pkg["status"], "invoked")
            self.assertEqual(invoked_pkg["path"], str(package_script))
            self.assertEqual(runner.call_args[0][0], [str(package_script)])

    def _safe_return_call(self, package, kde_root, runner):
        with mock.patch.object(
                self.lifecycle, "_persist_return_reason",
                lambda *a, **k: {"ok": True, "record": {}}), \
                mock.patch.object(
                    self.lifecycle, "_write_return_intent",
                    lambda *a, **k: True), \
                mock.patch.object(
                    self.lifecycle, "_unmount_owned",
                    lambda *a, **k: []), \
                mock.patch.object(
                    self.lifecycle, "_run_command", runner), \
                mock.patch.object(
                    self.s2.teardown if hasattr(self.s2, "teardown")
                    else __import__(
                        "core.handoff.teardown_return_fix",
                        fromlist=["*"]),
                    "release_return_mounts",
                    lambda window: {"ok": True, "unmounted": [],
                                    "failed": []}):
            return self.s2._safe_return(
                package, kde_root, "debug_cutoff", "a" * 16, "safe1",
                {}, None, [], {"safe_to_continue": True,
                               "return_required": False})

    def test_safe_return_error_receipts_for_missing_and_nonzero_helper(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            package, _pins, _tar = self._make_package(temp)
            kde_root = temp / "kde_root"
            self.s2.stage_runtime_files(package, kde_root=kde_root)
            records = self._safe_return_call(
                package, kde_root,
                lambda argv, timeout=10: subprocess.CompletedProcess(
                    argv, 7, "", "fail"))
            self.assertFalse(records["ok"])
            self.assertIn("safe_return_helper_rc:7", records["failures"])

            empty_pkg = temp / "empty-package"
            empty_pkg.mkdir()
            empty_kde = temp / "empty-kde"
            empty_kde.mkdir()
            missing = self.s2._invoke_safe_return(empty_pkg, empty_kde)
            self.assertEqual(missing["status"], "not_present")
            records = self._safe_return_call(
                empty_pkg, empty_kde,
                lambda argv, timeout=10: subprocess.CompletedProcess(
                    argv, 0, "", ""))
            self.assertFalse(records["ok"])
            self.assertIn("safe_return_helper_not_present",
                          records["failures"])

    def test_safe_return_pin_mismatch_is_rejected_with_receipt(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            package, _pins, _tar = self._make_package(temp)
            kde_root = temp / "kde_root"
            self.s2.stage_runtime_files(package, kde_root=kde_root)
            for path in (
                    package / "original-safe-return-android",
                    kde_root / "opt" / "baremetal-linux" / "bin"
                    / "safe-return-android"):
                path.write_bytes(path.read_bytes() + b"\n# tampered\n")
            with mock.patch.object(
                    self.lifecycle, "_run_command",
                    return_value=subprocess.CompletedProcess([], 0, "", "")):
                invoked = self.s2._invoke_safe_return(package, kde_root)
            self.assertEqual(invoked["status"], "error")
            self.assertEqual(invoked["reason"],
                             "safe_return_pin_mismatch")
            records = self._safe_return_call(
                package, kde_root,
                lambda argv, timeout=10: subprocess.CompletedProcess(
                    argv, 0, "", ""))
            self.assertFalse(records["ok"])
            self.assertIn(
                "safe_return_status:safe_return_pin_mismatch",
                records["failures"])


if __name__ == "__main__":
    unittest.main()
