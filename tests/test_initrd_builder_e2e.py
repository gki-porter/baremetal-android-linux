"""No-mock host-only end-to-end tests for tools/initrd_builder.

All work stays offline inside temporary directories.  The integration test
feeds the real templates produced by build_daily_members()/build_m3_members()
through the real device runtime initrd.py assembly and readback checks.
"""
from __future__ import annotations

import gzip
import hashlib
import importlib.util
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
BUILDER_PATH = ROOT / "tools" / "initrd_builder" / "build_initrd_templates.py"
RUNTIME_DIR = ROOT / "devices" / "vivo-pad6-pro-sm8850" / "runtime"
RUNTIME_INITRD = RUNTIME_DIR / "initrd.py"
LOCAL_BOOTSTRAP = ROOT / "core" / "initrd" / "local-bootstrap.sh"

if str(RUNTIME_DIR) not in sys.path:
    sys.path.insert(0, str(RUNTIME_DIR))


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def make_elf64(e_type=2, ehsize=64, ei_class=2, ei_data=1, machine=183,
               magic=b"\x7fELF", size=64):
    header = bytearray(64)
    header[0:4] = magic
    header[4] = ei_class
    header[5] = ei_data
    header[6] = 1
    header[16:18] = int(e_type).to_bytes(2, "little")
    header[18:20] = int(machine).to_bytes(2, "little")
    header[20:24] = (1).to_bytes(4, "little")
    header[52:54] = int(ehsize).to_bytes(2, "little")
    header[54:56] = (56).to_bytes(2, "little")
    data = bytes(header)
    if size < len(data):
        return data[:size]
    if size > len(data):
        data += b"\x00" * (size - len(data))
    return data


def parse_newc_entries(raw):
    entries = []
    pos = 0
    while pos < len(raw):
        head = raw[pos:pos + 110]
        if len(head) != 110 or head[:6] != b"070701":
            raise AssertionError("bad newc header at %d" % pos)
        fields = [int(head[6 + index * 8:14 + index * 8], 16)
                  for index in range(13)]
        size, namesize = fields[6], fields[11]
        pos += 110
        name = raw[pos:pos + namesize - 1].decode("utf-8")
        pos = (pos + namesize + 3) & ~3
        pos = (pos + size + 3) & ~3
        entries.append((name, fields))
        if name == "TRAILER!!!":
            break
    return entries


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


class InitrdBuilderElfValidationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.builder = load_module(
            "bml_initrd_builder_e2e_builder_elf", BUILDER_PATH)

    def test_rejects_short_elf_and_accepts_full_64_byte_elf64(self):
        validate = self.builder._validate_elf_aarch64
        bad_inputs = {
            "20 bytes": make_elf64(size=20),
            "63 bytes": make_elf64(size=63),
            "ET_REL": make_elf64(e_type=1),
            "wrong e_ehsize": make_elf64(ehsize=56),
        }
        for label, data in bad_inputs.items():
            with self.subTest(label=label):
                with self.assertRaises(self.builder.TemplateError):
                    validate(data, label)
        validate(make_elf64(size=64, e_type=2), "ET_EXEC")
        validate(make_elf64(size=64, e_type=3), "ET_DYN")
        validate(make_elf64(size=128, e_type=2), "padded ET_EXEC")

    def test_builder_cli_rejects_63_byte_and_et_rel_busybox(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            for label, data in (
                    ("short63", make_elf64(size=63)),
                    ("etrel", make_elf64(e_type=1))):
                busybox = temp / (label + "-busybox")
                busybox.write_bytes(data)
                out = temp / ("out-" + label)
                result = self.builder.main([
                    "--target", "daily", "--out-dir", str(out),
                    "--busybox", str(busybox)])
                self.assertEqual(result, 2)
                self.assertFalse(out.exists())


class InitrdBuilderInodeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.builder = load_module(
            "bml_initrd_builder_e2e_builder_inode", BUILDER_PATH)
        cls.runtime = load_module(
            "bml_initrd_builder_e2e_runtime_inode", RUNTIME_INITRD)

    def test_daily_and_m3_members_use_unique_positive_inodes(self):
        args = self.builder.build_parser().parse_args(["--allow-stub"])
        for target, builder_fn in (
                ("daily", self.builder.build_daily_members),
                ("m3", self.builder.build_m3_members)):
            with self.subTest(target=target):
                members = builder_fn(args)
                raw = self.builder.pack_newc(members)
                entries = parse_newc_entries(raw)
                self.assertEqual(entries[-1][0], "TRAILER!!!")
                self.assertEqual(entries[-1][1][0], 0)
                body = entries[:-1]
                self.assertEqual(len(body), len(members.members))
                inodes = [fields[0] for _name, fields in body]
                self.assertTrue(all(inode > 0 for inode in inodes))
                self.assertEqual(len(set(inodes)), len(inodes))
                self.assertEqual(inodes, list(range(1, len(inodes) + 1)))
                blob = self.builder.gzip_deterministic(raw)
                rows, parsed_raw = self.runtime.unpack_newc_gzip_bytes(blob)
                self.assertEqual(parsed_raw, raw)
                self.assertEqual(
                    [row[2][0] for row in rows],
                    list(range(1, len(rows) + 1)))


class InitrdBuilderRuntimeAssemblyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.builder = load_module(
            "bml_initrd_builder_e2e_builder_assembly", BUILDER_PATH)
        cls.runtime = load_module(
            "bml_initrd_builder_e2e_runtime_assembly", RUNTIME_INITRD)
        cls.bootstrap = LOCAL_BOOTSTRAP.read_bytes()

    def _build_template(self, target, path):
        args = self.builder.build_parser().parse_args(["--allow-stub"])
        if target == "daily":
            members = self.builder.build_daily_members(args)
        else:
            members = self.builder.build_m3_members(args)
        raw = self.builder.pack_newc(members)
        path.write_bytes(self.builder.gzip_deterministic(raw))
        return path

    def _write_prepared_assets(self, prepared_dir):
        prepared_dir.mkdir()
        documents = {
            "manifest.json": {"schema": 1, "kind": "m3-manifest-e2e"},
            "bounded-view.json": {"schema": 1, "kind": "m3-view-e2e"},
            "m3-verify.json": {"schema": 1, "kind": "m3-verify-e2e"},
        }
        for name, document in documents.items():
            (prepared_dir / name).write_bytes(
                (json.dumps(document, sort_keys=True) + "\n").encode("utf-8"))

    def _descriptor(self, package_pins_sha256):
        carrier_bytes = 64 * 1024 ** 2
        extents = [{
            "device": "/dev/block/sda29",
            "carrier_offset": 0,
            "length": carrier_bytes,
            "physical_offset": 0x100000000,
        }]
        return {
            "schema": 1,
            "kind": "vivo-nopc-live",
            "run_marker": "initrd-e2e-1",
            "carrier_bytes": carrier_bytes,
            "payload_offset": 1024 ** 2,
            "payload_bytes": 4096,
            "payload_sha256": sha256_hex(b"e2e-payload"),
            "package_pins_sha256": package_pins_sha256,
            "partition_geometry_sha256": sha256_hex(b"e2e-geometry"),
            "extent_manifest_sha256":
                self.runtime.fix736_extent_manifest_sha256(extents),
            "prefix_sha256": sha256_hex(b"e2e-prefix"),
            "suffix_sha256": sha256_hex(b"e2e-suffix"),
            "extents": extents,
            "manual_return": True,
            "debug_ncm": False,
        }

    def _assemble_and_verify(self, template_path, output_path, prepared_dir,
                             prepared_initrd, guard_report, prepared_sha):
        rows, _raw = self.runtime.unpack_newc_gzip(template_path)
        init_data = next(data for name, data, _fields in rows
                         if name == "init")
        self.assertIn(b"/nopc/local-bootstrap.sh", init_data)
        init_sha = sha256_hex(init_data)
        safe_return_sha = sha256_hex(b"e2e-original-safe-return-android")
        pins_bytes = (json.dumps({
            "original-init": init_sha,
            "original-safe-return-android": safe_return_sha,
        }, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n")
        descriptor = self._descriptor(sha256_hex(pins_bytes))
        launch_seed = self.runtime.generate_launch_seed(
            descriptor, 1765000000, prepared_sha, guard_report,
            pins_bytes, init_sha)
        summary = self.runtime.build_daily_initrd(
            template_path, descriptor, launch_seed, output_path,
            local_bootstrap_sh=self.bootstrap, manual_return=True,
            prepared_dir=prepared_dir, prepared_initrd=prepared_initrd,
            fixed_tar=None, init_override=init_data, diag_obs=False)
        self.assertTrue(summary["ok"])
        self.assertTrue(output_path.is_file())
        read_rows, read_raw = self.runtime.unpack_newc_gzip(output_path)
        read_map = {name: data for name, data, _fields in read_rows}
        self.assertEqual(read_map["init"], init_data)
        self.assertEqual(init_sha, summary["init_sha256"])
        readback = self.runtime.verify_nopc_readback(
            read_map, descriptor, launch_seed, self.bootstrap,
            compressed_bytes=summary["compressed_bytes"],
            uncompressed_bytes=summary["uncompressed_bytes"],
            diag_obs=False)
        self.assertTrue(readback["ok"])
        self.assertEqual(readback["init_sha256"], init_sha)
        return summary, read_map, read_rows, read_raw

    def test_daily_and_m3_templates_assemble_through_real_runtime(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            daily_template = self._build_template(
                "daily", temp / "daily-initrd-template.cpio.gz")
            m3_template = self._build_template(
                "m3-ext4", temp / "initrd-m3-ext4.cpio.gz")
            self.assertEqual(daily_template.read_bytes()[:2], b"\x1f\x8b")
            self.assertEqual(m3_template.read_bytes()[:2], b"\x1f\x8b")

            prepared_dir = temp / "prepared"
            self._write_prepared_assets(prepared_dir)
            guard_report = {
                "ok": True,
                "device_actions": 0,
                "gates": ["kernel_first", "tables", "published",
                          "entry_checks"],
            }
            prepared_sha = self.runtime.build_prepared_sha256(
                prepared_dir, m3_template, guard_report)
            self.assertEqual(
                set(prepared_sha), set(self.runtime.FIX736_PREPARED_KEYS))

            daily_summary, daily_map, _rows, _raw = (
                self._assemble_and_verify(
                    daily_template, temp / "daily-prepared.cpio.gz",
                    None, None, guard_report, prepared_sha))
            self.assertIn("nopc/local-bootstrap.sh", daily_map)
            self.assertIn("nopc/carrier.json", daily_map)

            m3_summary, m3_map, _rows, _raw = self._assemble_and_verify(
                m3_template, temp / "m3-prepared.cpio.gz",
                prepared_dir, m3_template, guard_report, prepared_sha)
            for helper in self.builder.STORAGE_HELPER_NAMES:
                self.assertIn(helper, m3_map)
            for source, member in (
                    ("manifest.json", "m3-manifest.json"),
                    ("bounded-view.json", "m3-view.json"),
                    ("m3-verify.json", "m3-expected.json")):
                self.assertEqual(
                    m3_map[member], (prepared_dir / source).read_bytes())
            self.assertEqual(
                m3_map["m3-manifest.json"],
                (prepared_dir / "manifest.json").read_bytes())
            self.assertIn("nopc/local-bootstrap.sh", m3_map)
            self.assertNotEqual(daily_summary["candidate_sha256"],
                                m3_summary["candidate_sha256"])

    def test_daily_and_m3_non_stub_templates_assemble_through_real_runtime(self):
        """Non-stub builds with ELF64 busybox and --storage-helpers-dir pass real assembly."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            busybox = temp / "busybox"
            busybox.write_bytes(
                struct.pack(
                    "<16sHHIQQQIHHHHHH",
                    b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
                    3, 183, 1, 0, 0, 0, 0, 64, 0, 0, 0, 0, 0))
            helpers_dir = temp / "helpers"
            helpers_dir.mkdir()
            for name in self.builder.STORAGE_HELPER_NAMES:
                (helpers_dir / name).write_bytes(
                    f"#!/bin/sh\n# helper {name}\nexit 0\n".encode("utf-8"))

            args = self.builder.build_parser().parse_args([
                "--busybox", str(busybox),
                "--storage-helpers-dir", str(helpers_dir),
            ])
            daily_template = temp / "daily-nonstub.cpio.gz"
            m3_template = temp / "m3-nonstub.cpio.gz"
            daily_template.write_bytes(self.builder.gzip_deterministic(
                self.builder.pack_newc(self.builder.build_daily_members(args))))
            m3_template.write_bytes(self.builder.gzip_deterministic(
                self.builder.pack_newc(self.builder.build_m3_members(args))))

            prepared_dir = temp / "prepared"
            self._write_prepared_assets(prepared_dir)
            guard_report = {
                "ok": True,
                "device_actions": 0,
                "gates": ["kernel_first", "tables", "published", "entry_checks"],
            }
            prepared_sha = self.runtime.build_prepared_sha256(
                prepared_dir, m3_template, guard_report)
            daily_summary, _dmap, _r1, _raw1 = self._assemble_and_verify(
                daily_template, temp / "daily-nonstub-out.cpio.gz",
                None, None, guard_report, prepared_sha)
            m3_summary, m3_map, _r2, _raw2 = self._assemble_and_verify(
                m3_template, temp / "m3-nonstub-out.cpio.gz",
                prepared_dir, m3_template, guard_report, prepared_sha)
            self.assertTrue(daily_summary["ok"])
            self.assertTrue(m3_summary["ok"])
            for helper in self.builder.STORAGE_HELPER_NAMES:
                self.assertIn(helper, m3_map)

    def test_release_builder_to_runtime_initrd_pipeline(self):
        """Official build_release_bytes() -> build_initrd_templates -> runtime assembly."""
        import tarfile
        release_builder = load_module(
            "bml_release_builder_e2e",
            ROOT / "tools" / "release_builder" / "build_release_tar.py")
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            tar_bytes, pins, _meta = release_builder.build_release_bytes(
                ROOT, original_init=ROOT / "core" / "initrd" / "original-init")
            tar_path = temp / "release.tar"
            tar_path.write_bytes(tar_bytes)
            with tarfile.open(tar_path, "r") as tf:
                pkg_init = tf.extractfile("bml-package/original-init").read()
                pins_bytes = tf.extractfile("bml-package/PACKAGE-PINS.json").read()
            self.assertIn(b"/nopc/local-bootstrap.sh", pkg_init)
            self.assertEqual(sha256_hex(pkg_init), pins["original-init"])
            nopc_pos = pkg_init.index(b"/nopc/local-bootstrap.sh")
            for required_mount in (
                    b"mount -t proc proc /proc",
                    b"mount -t sysfs sysfs /sys",
                    b"mount -t tmpfs -o mode=0755 tmpfs /dev"):
                self.assertIn(required_mount, pkg_init)
                self.assertLess(pkg_init.index(required_mount), nopc_pos)

            busybox = temp / "busybox"
            busybox.write_bytes(
                struct.pack(
                    "<16sHHIQQQIHHHHHH",
                    b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
                    3, 183, 1, 0, 0, 0, 0, 64, 0, 0, 0, 0, 0))
            helpers_dir = temp / "helpers"
            helpers_dir.mkdir()
            for name in self.builder.STORAGE_HELPER_NAMES:
                (helpers_dir / name).write_bytes(
                    f"#!/bin/sh\n# helper {name}\nexit 0\n".encode("utf-8"))

            args = self.builder.build_parser().parse_args([
                "--busybox", str(busybox),
                "--storage-helpers-dir", str(helpers_dir),
            ])
            daily_tpl = temp / "daily.cpio.gz"
            m3_tpl = temp / "m3.cpio.gz"
            daily_tpl.write_bytes(self.builder.gzip_deterministic(
                self.builder.pack_newc(self.builder.build_daily_members(args))))
            m3_tpl.write_bytes(self.builder.gzip_deterministic(
                self.builder.pack_newc(self.builder.build_m3_members(args))))

            prepared_dir = temp / "prepared"
            self._write_prepared_assets(prepared_dir)
            guard_report = {
                "ok": True,
                "device_actions": 0,
                "gates": ["kernel_first", "tables", "published", "entry_checks"],
            }
            prepared_sha = self.runtime.build_prepared_sha256(
                prepared_dir, m3_tpl, guard_report)
            descriptor = self._descriptor(sha256_hex(pins_bytes))
            launch_seed = self.runtime.generate_launch_seed(
                descriptor, 1765000000, prepared_sha, guard_report,
                pins_bytes, pins["original-init"])
            for label, tpl in (("daily", daily_tpl), ("m3", m3_tpl)):
                out_path = temp / f"out-{label}.cpio.gz"
                summary = self.runtime.build_daily_initrd(
                    tpl, descriptor, launch_seed, out_path,
                    local_bootstrap_sh=self.bootstrap, manual_return=True,
                    prepared_dir=prepared_dir, prepared_initrd=m3_tpl,
                    fixed_tar=None, init_override=pkg_init, diag_obs=False)
                self.assertTrue(summary["ok"])
                self.assertEqual(summary["init_sha256"], pins["original-init"])


if __name__ == "__main__":
    unittest.main()
