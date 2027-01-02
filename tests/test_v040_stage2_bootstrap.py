"""v0.4.0-preview Stage 2 bootstrap and default packaging tests.

All tests are host-only: no adb, ssh, device or WSL access is performed.
Every generated package and temporary file stays inside a temporary
directory.
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
STAGE2_DIR = ROOT / "core" / "stage2"
BOOTSTRAP = STAGE2_DIR / "bml_bootstrap.py"
STAGE2 = STAGE2_DIR / "native_local_stage2.py"
INIT_FILE = STAGE2_DIR / "__init__.py"
BUILDER = ROOT / "tools" / "release_builder" / "build_release_tar.py"
ORIGINAL_INIT = ROOT / "core" / "initrd" / "original-init"
BOOT_ID_FIXTURE = "11111111-2222-3333-4444-555555555555"
PUBLIC_TIMERS = {
    "cutoff": 1400, "session": 1450, "stable": 600,
    "soft": 2280, "hard": 2400, "manual_hard": 86400,
}


def clean_env():
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def run_cmd(argv, cwd=None):
    return subprocess.run(
        argv, cwd=str(cwd) if cwd else None, env=clean_env(),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        encoding="utf-8", errors="replace", timeout=180)


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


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
        "192.168." + "18.188",
        "wa" + "ve",
        "C:" + "\\Users\\",
        "D:" + "\\Codex",
    )


def forbidden_patterns():
    return (
        re.compile(r"\bround\s*[- ]?\d+", re.I),
        re.compile(r"\bFIX\d+", re.I),
    )


def assert_clean(case, path):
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


def make_package_fixture(temp):
    package = temp / "bml-package"
    files = {
        "bml_bootstrap.py": BOOTSTRAP.read_bytes(),
        "core/stage2/native_local_stage2.py": STAGE2.read_bytes(),
        "original-init": b"#!/bin/sh\nexec /init.real\n",
        "core/power/powerkey_screen_fix.py": b"# fixture helper\n",
        "devices/vivo-pad6-pro-sm8850/device.yaml": b"schema: 1\n",
    }
    pins = {}
    for relative, data in files.items():
        target = package / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        pins[relative] = sha256_bytes(data)
    pins_bytes = (json.dumps(pins, sort_keys=True, indent=2,
                             ensure_ascii=False) + "\n").encode("utf-8")
    (package / "PACKAGE-PINS.json").write_bytes(pins_bytes)
    return package, pins, pins_bytes


def make_seed_fixture(temp, package_pins_bytes, original_init_sha):
    extents = [{
        "device": "/dev/block/by-name/userdata",
        "carrier_offset": 0,
        "length": 65536,
        "physical_offset": 0x100000,
    }]
    extent_manifest_sha = sha256_bytes(
        json.dumps(extents, sort_keys=True, separators=(",", ":")).encode())
    carrier_bytes = 65536
    payload_offset = 4096
    payload_bytes = 8192
    payload_sha = sha256_bytes(b"payload-fixture")
    package_pins_sha = sha256_bytes(package_pins_bytes)
    prefix_sha = sha256_bytes(b"prefix-fixture")
    suffix_sha = sha256_bytes(b"suffix-fixture")
    partition_geometry_sha = sha256_bytes(b"geometry-fixture")
    descriptor = {
        "schema": 1,
        "kind": "vivo-nopc-live",
        "run_marker": "stage2-test",
        "carrier_bytes": carrier_bytes,
        "payload_offset": payload_offset,
        "payload_bytes": payload_bytes,
        "payload_sha256": payload_sha,
        "package_pins_sha256": package_pins_sha,
        "partition_geometry_sha256": partition_geometry_sha,
        "extent_manifest_sha256": extent_manifest_sha,
        "prefix_sha256": prefix_sha,
        "suffix_sha256": suffix_sha,
        "extents": extents,
        "manual_return": True,
        "debug_ncm": False,
    }
    descriptor_path = temp / "carrier.json"
    descriptor_path.write_text(
        json.dumps(descriptor, sort_keys=True, indent=2,
                   ensure_ascii=False) + "\n", encoding="utf-8")
    canonical = (json.dumps(
        descriptor, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False) + "\n").encode("utf-8")
    prepared = {
        key: sha256_bytes(key.encode())
        for key in ("initrd", "manifest", "view", "expected", "guard_report")
    }
    pins_map = json.loads(package_pins_bytes.decode("utf-8"))
    safe_return_sha = pins_map.get(
        "original-safe-return-android",
        sha256_bytes(b"safe-return-fixture"),
    )
    seed = {
        "schema": 1,
        "kind": "baremetal-nopc-launch-seed",
        "run_marker": "stage2-test",
        "host_epoch_utc": 1700000000,
        "manual_return": True,
        "session_trace": False,
        "debug_ncm": False,
        "timers": dict(PUBLIC_TIMERS),
        "prepared_sha256": prepared,
        "guard_report": {"ok": True},
        "original_init_sha256": original_init_sha,
        "original_safe_return_sha256": safe_return_sha,
        "descriptor_sha256": sha256_bytes(canonical),
        "carrier_bytes": carrier_bytes,
        "payload_offset": payload_offset,
        "payload_bytes": payload_bytes,
        "payload_sha256": payload_sha,
        "package_pins_sha256": package_pins_sha,
        "extent_manifest_sha256": extent_manifest_sha,
        "prefix_sha256": prefix_sha,
        "suffix_sha256": suffix_sha,
    }
    seed_path = temp / "launch-seed.json"
    seed_path.write_text(
        json.dumps(seed, sort_keys=True, separators=(",", ":"),
                   ensure_ascii=False) + "\n", encoding="utf-8")
    boot_path = temp / "boot_id"
    boot_path.write_text(BOOT_ID_FIXTURE + "\n", encoding="ascii")
    return seed_path, descriptor_path, boot_path, seed


class Stage2SourceTest(unittest.TestCase):
    def test_sources_exist_apache_header_lf_ast_and_clean(self):
        for path in (INIT_FILE, BOOTSTRAP, STAGE2):
            with self.subTest(path=path.name):
                self.assertTrue(path.is_file(), path)
                text = assert_clean(self, path)
                self.assertIn("Apache License", text)
                self.assertIn("Version 2.0", text)
                self.assertIn("http://www.apache.org/licenses/LICENSE-2.0", text)
                ast.parse(text, filename=str(path),
                          feature_version=(3, 10))
                self.assertGreater(len(text), 500)
        for name in ("README.md", "README_zh.md"):
            path = STAGE2_DIR / name
            with self.subTest(path=name):
                self.assertTrue(path.is_file(), path)
                text = assert_clean(self, path)
                self.assertIn("bml_bootstrap.py", text)
                self.assertIn("native_local_stage2.py", text)

    def test_stage2_plan_mentions_full_desktop_and_hardware_chain(self):
        text = STAGE2.read_text(encoding="utf-8")
        for token in (
                "/dev/urandom", "/dev/random", "/dev/shm",
                "libdrm_duallm_kde.so", "vts_thp_uinput",
                "pw_agm_mic_bridge.py", "WCN7750", "8M",
                "hexagonrpcd", "powerkey_screen_fix.py",
                "touch_inhibit_fix.py", "thermal_guard_fix.py",
                "dynfreq.py", "kwin_wayland", "plasmashell",
                "maliit-keyboard", "fcitx5",
                "teardown_return_fix.py", "Asia/Shanghai"):
            self.assertIn(token, text, token)


class BootstrapTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.temp_path = Path(self.temp.name)
        self.package, self.pins, self.pins_bytes = make_package_fixture(
            self.temp_path)
        (self.seed_path, self.carrier_path, self.boot_path,
         self.seed) = make_seed_fixture(
            self.temp_path, self.pins_bytes,
            self.pins["original-init"])

    def tearDown(self):
        self.temp.cleanup()

    def _run(self, extra=(), seed_path=None):
        argv = [
            sys.executable, "-B", str(BOOTSTRAP),
            "--package-root", str(self.package),
            "--local-seed", str(seed_path or self.seed_path),
            "--carrier-json", str(self.carrier_path),
            "--boot-id-file", str(self.boot_path),
            *extra,
        ]
        return run_cmd(argv, cwd=ROOT)

    def test_check_plan_and_dry_run_validate_package_and_seed(self):
        for flag, mode in (("--check-plan", "check_plan"),
                           ("--dry-run", "dry_run")):
            with self.subTest(mode=mode):
                result = self._run((flag,))
                self.assertEqual(result.returncode, 0, result.stderr)
                doc = json.loads(result.stdout)
                self.assertTrue(doc["ok"])
                self.assertEqual(doc["mode"], mode)
                self.assertTrue(doc["host_only"])
                self.assertEqual(doc["device_actions"], 0)
                self.assertFalse(doc["live_test_passed"])
                self.assertFalse(doc["activation_released"])
                self.assertTrue(doc["package"]["verified"])
                self.assertEqual(doc["package"]["pins_count"],
                                 len(self.pins))
                self.assertTrue(doc["package"]["has_bml_bootstrap"])
                self.assertTrue(doc["package"]["has_native_stage2"])
                self.assertTrue(doc["package"]["has_original_init"])
                self.assertFalse(doc["package"]["has_python_bin"])
                self.assertTrue(doc["seed"]["verified"])
                self.assertEqual(doc["seed"]["run_marker"], "stage2-test")
                self.assertEqual(doc["seed"]["host_epoch_utc"], 1700000000)
                self.assertEqual(doc["seed"]["timezone"], "Asia/Shanghai")
                self.assertTrue(doc["boot"]["verified"])
                expected_boot = sha256_bytes(
                    BOOT_ID_FIXTURE.encode("ascii"))[:16]
                self.assertEqual(doc["boot"]["boot_sha16"], expected_boot)
                self.assertTrue(doc["carrier"]["verified"])
                self.assertEqual(
                    doc["carrier"]["persistent_ext4"]["mount"],
                    "/mnt/m3-persist")
                record = doc["launch"]["record"]
                self.assertEqual(record["boot_sha16"], expected_boot)
                self.assertEqual(record["run_marker"], "stage2-test")
                self.assertEqual(record["timers"], PUBLIC_TIMERS)
                stage2_argv = doc["stage2"]["argv"]
                self.assertIn(flag, stage2_argv)
                self.assertTrue(
                    doc["lock"]["path"].endswith(
                        "stage2-test-" + expected_boot))
                # Read-only planning must not create launch.json or lock and
                # must leave PACKAGE-PINS.json byte-identical.
                self.assertFalse((self.package / "launch.json").exists())
                self.assertEqual(
                    (self.package / "PACKAGE-PINS.json").read_bytes(),
                    self.pins_bytes)
                declared = [
                    "verify_package_pins", "parse_launch_seed",
                    "validate_seed_binding", "verify_carrier_descriptor",
                    "bind_boot_id", "resolve_persistent_ext4",
                    "seed_clock_timezone", "acquire_reentry_lock",
                    "write_bound_launch_record",
                    "launch_native_local_stage2",
                ]
                self.assertEqual(doc["steps"], declared)

    def test_check_plan_without_optional_carrier_descriptor(self):
        argv = [
            sys.executable, "-B", str(BOOTSTRAP),
            "--package-root", str(self.package),
            "--local-seed", str(self.seed_path),
            "--boot-id-file", str(self.boot_path),
            "--check-plan",
        ]
        result = run_cmd(argv, cwd=ROOT)
        self.assertEqual(result.returncode, 0, result.stderr)
        doc = json.loads(result.stdout)
        self.assertTrue(doc["ok"])
        self.assertFalse(doc["carrier"]["present"])
        self.assertEqual(doc["device_actions"], 0)

    def test_tampered_package_pin_and_boot_id_fail_closed(self):
        # A changed package member must not match its pin.
        member = self.package / "core" / "power" / "powerkey_screen_fix.py"
        original = member.read_bytes()
        member.write_bytes(original + b"# tampered\n")
        result = self._run(("--check-plan",))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("REFUSED", result.stderr)
        member.write_bytes(original)
        # A changed pin digest in PACKAGE-PINS.json must fail too.
        pins_doc = dict(self.pins)
        pins_doc["original-init"] = "0" * 64
        pins_path = self.package / "PACKAGE-PINS.json"
        pins_path.write_text(
            json.dumps(pins_doc, sort_keys=True, indent=2) + "\n",
            encoding="utf-8")
        result = self._run(("--check-plan",))
        self.assertNotEqual(result.returncode, 0)
        pins_path.write_bytes(self.pins_bytes)
        # Missing pinned member.
        target = self.package / "original-init"
        original_init = target.read_bytes()
        target.unlink()
        result = self._run(("--check-plan",))
        self.assertNotEqual(result.returncode, 0)
        target.write_bytes(original_init)
        # Malformed and all-zero boot id files.
        zero_boot_id = ("0" * 8 + "-0000-0000-0000-" + "0" * 12 + "\n")
        for value in ("not-a-boot-id\n", zero_boot_id):
            self.boot_path.write_text(value, encoding="ascii")
            result = self._run(("--check-plan",))
            self.assertNotEqual(result.returncode, 0, value)
        self.boot_path.write_text(BOOT_ID_FIXTURE + "\n", encoding="ascii")
        # Tampered carrier descriptor geometry.
        carrier_doc = json.loads(
            self.carrier_path.read_text(encoding="utf-8"))
        carrier_doc["payload_bytes"] += 1
        tampered_carrier = self.temp_path / "bad-carrier.json"
        tampered_carrier.write_text(
            json.dumps(carrier_doc, sort_keys=True) + "\n",
            encoding="utf-8")
        result = run_cmd([
            sys.executable, "-B", str(BOOTSTRAP),
            "--package-root", str(self.package),
            "--local-seed", str(self.seed_path),
            "--carrier-json", str(tampered_carrier),
            "--boot-id-file", str(self.boot_path),
            "--check-plan",
        ], cwd=ROOT)
        self.assertNotEqual(result.returncode, 0)

    def test_every_seed_field_tamper_fails_closed(self):
        mutations = {
            "schema": 2,
            "kind": "unknown-seed-kind",
            "run_marker": "",
            "host_epoch_utc": 0,
            "manual_return": False,
            "session_trace": True,
            "debug_ncm": "false",
            "timers": {"cutoff": 0},
            "prepared_sha256": {},
            "guard_report": [],
            "original_init_sha256": "0" * 64,
            "original_safe_return_sha256": "0" * 64,
            "descriptor_sha256": "0" * 64,
            "carrier_bytes": 0,
            "payload_offset": 0,
            "payload_bytes": 0,
            "payload_sha256": "0" * 64,
            "package_pins_sha256": "0" * 64,
            "extent_manifest_sha256": "0" * 64,
            "prefix_sha256": "0" * 64,
            "suffix_sha256": "0" * 64,
        }
        self.assertEqual(set(mutations), set(self.seed))
        for field, value in sorted(mutations.items()):
            with self.subTest(field=field):
                tampered = dict(self.seed)
                tampered[field] = value
                path = self.temp_path / ("bad-seed-%s.json" % field)
                path.write_text(
                    json.dumps(tampered, sort_keys=True,
                               separators=(",", ":")) + "\n",
                    encoding="utf-8")
                result = self._run(("--check-plan",), seed_path=path)
                self.assertNotEqual(result.returncode, 0, field)
                self.assertIn("REFUSED", result.stderr)
        # Missing and extra fields are also refused.
        missing = dict(self.seed)
        missing.pop("descriptor_sha256")
        extra = dict(self.seed)
        extra["unexpected"] = True
        for index, document in enumerate((missing, extra)):
            path = self.temp_path / ("bad-shape-%d.json" % index)
            path.write_text(json.dumps(document, sort_keys=True) + "\n",
                            encoding="utf-8")
            result = self._run(("--check-plan",), seed_path=path)
            self.assertNotEqual(result.returncode, 0)


class NativeStage2Test(unittest.TestCase):
    def test_check_plan_and_dry_run_output_complete_plan(self):
        for flag, mode in (("--check-plan", "check_plan"),
                           ("--dry-run", "dry_run")):
            with self.subTest(mode=mode):
                result = run_cmd(
                    [sys.executable, "-B", str(STAGE2), flag], cwd=ROOT)
                self.assertEqual(result.returncode, 0, result.stderr)
                doc = json.loads(result.stdout)
                self.assertTrue(doc["ok"])
                self.assertEqual(doc["mode"], mode)
                self.assertTrue(doc["host_only"])
                self.assertEqual(doc["device_actions"], 0)
                self.assertFalse(doc["live_test_passed"])
                self.assertFalse(doc["activation_released"])
                self.assertEqual(doc["timers"]["cutoff"], 1400)
                self.assertEqual(doc["timers"]["session"], 1450)
                self.assertEqual(doc["timers"]["stable"], 600)
                self.assertEqual(doc["timers"]["soft"], 2280)
                self.assertEqual(doc["timers"]["hard"], 2400)
                names = [node["name"]
                         for node in doc["dev_nodes"]["nodes"]]
                self.assertIn("urandom", names)
                self.assertIn("random", names)
                self.assertIn("shm", doc["dev_nodes"])
                ops = [op["id"] for op in doc["mounts"]["operations"]]
                self.assertIn("persistent_ext4_mount", ops)
                self.assertIn("overlay_mount", ops)
                self.assertIn("home_bind_mount", ops)
                roles = {entry["role"] for entry in doc["services"]}
                for expected in (
                        "display_preload", "touch_bridge", "audio_pipewire",
                        "audio_mic_bridge", "wifi_wcn7750", "bt_8m",
                        "sensor_hexagonrpcd", "powerkey_screen_fix",
                        "touch_inhibit_fix", "thermal_guard_fix", "dynfreq"):
                    self.assertIn(expected, roles)
                components = {entry["role"]
                              for entry in doc["session"]["components"]}
                for expected in ("kwin_wayland", "plasmashell",
                                 "maliit-keyboard", "fcitx5"):
                    self.assertIn(expected, components)
                env = doc["session"]["environment"]
                self.assertIn("libdrm_duallm_kde.so",
                              env["LD_PRELOAD"])
                self.assertEqual(env["TZ"], "Asia/Shanghai")
                self.assertIn("teardown_return_fix.py",
                              doc["teardown"]["helper"])
                text = result.stdout
                for token in (
                        "/dev/urandom", "/dev/shm", "overlay",
                        "vts_thp_uinput", "pw_agm_mic_bridge.py",
                        "WCN7750", "8M", "hexagonrpcd",
                        "powerkey_screen_fix.py",
                        "touch_inhibit_fix.py",
                        "thermal_guard_fix.py", "dynfreq.py",
                        "kwin_wayland", "plasmashell",
                        "maliit-keyboard", "fcitx5", "Asia/Shanghai"):
                    self.assertIn(token, text, token)


class ReleaseBuilderStage2Test(unittest.TestCase):
    def _build(self, output, extra=()):
        return run_cmd([
            sys.executable, "-B", str(BUILDER),
            "--output", str(output), *extra,
        ], cwd=ROOT)

    def _read_tar(self, path):
        with tarfile.open(str(path), "r:") as archive:
            data = {
                member.name: archive.extractfile(member).read()
                for member in archive.getmembers()
            }
        pins = json.loads(
            data["bml-package/PACKAGE-PINS.json"].decode("utf-8"))
        return data, pins

    def test_default_release_packages_bootstrap_and_native_stage2(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            out = temp / "release.tar"
            result = self._build(out, ("--verify-double-build",))
            self.assertEqual(result.returncode, 0, result.stderr)
            summary = json.loads(result.stdout)
            self.assertTrue(summary["ok"])
            self.assertTrue(summary["has_bml_bootstrap"])
            self.assertFalse(summary["has_python_bin"])
            self.assertTrue(summary["double_build_identical"])
            self.assertEqual(summary["unpinned"], 0)
            self.assertEqual(summary["missing"], 0)
            self.assertEqual(summary["mismatched"], 0)
            data, pins = self._read_tar(out)
            self.assertIn("bml-package/bml_bootstrap.py", data)
            self.assertIn(
                "bml-package/core/stage2/native_local_stage2.py", data)
            self.assertNotIn("bml-package/python", data)
            self.assertIn("bml_bootstrap.py", pins)
            self.assertIn("core/stage2/native_local_stage2.py", pins)
            self.assertNotIn("python", pins)
            self.assertEqual(data["bml-package/bml_bootstrap.py"],
                             BOOTSTRAP.read_bytes())
            self.assertEqual(
                data["bml-package/core/stage2/native_local_stage2.py"],
                STAGE2.read_bytes())
            self.assertEqual(
                pins["bml_bootstrap.py"],
                sha256_bytes(BOOTSTRAP.read_bytes()))
            self.assertEqual(
                pins["core/stage2/native_local_stage2.py"],
                sha256_bytes(STAGE2.read_bytes()))
            for relative, digest in pins.items():
                self.assertEqual(
                    digest,
                    sha256_bytes(data["bml-package/" + relative]),
                    relative)

    def test_bootstrap_override_and_python_bin_summary(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            custom = temp / "custom_bootstrap.py"
            custom_bytes = b"#!/usr/bin/env python3\nprint('override')\n"
            custom.write_bytes(custom_bytes)
            python_bin = temp / "python"
            python_bin.write_bytes(b"#!/bin/sh\nexit 0\n")
            out = temp / "release-custom.tar"
            result = self._build(out, (
                "--bootstrap-py", str(custom),
                "--python-bin", str(python_bin),
                "--verify-double-build",
            ))
            self.assertEqual(result.returncode, 0, result.stderr)
            summary = json.loads(result.stdout)
            self.assertTrue(summary["has_bml_bootstrap"])
            self.assertTrue(summary["has_python_bin"])
            self.assertTrue(summary["double_build_identical"])
            data, pins = self._read_tar(out)
            self.assertEqual(data["bml-package/bml_bootstrap.py"],
                             custom_bytes)
            self.assertEqual(pins["bml_bootstrap.py"],
                             sha256_bytes(custom_bytes))
            self.assertIn("python", pins)
            self.assertEqual(data["bml-package/python"], python_bin.read_bytes())

    def test_default_release_package_closes_stage1_to_stage2_chain(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            out = temp / "release.tar"
            result = self._build(out, (
                "--original-init", str(ORIGINAL_INIT),
            ))
            self.assertEqual(result.returncode, 0, result.stderr)
            summary = json.loads(result.stdout)
            self.assertTrue(summary["has_bml_bootstrap"])
            self.assertTrue(summary["has_original_init"])
            package = temp / "bml-package"
            with tarfile.open(str(out), "r:") as archive:
                for member in archive.getmembers():
                    self.assertTrue(member.name.startswith("bml-package/"))
                    relative = member.name[len("bml-package/"):]
                    target = package / relative
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(
                        archive.extractfile(member).read())
            pins = json.loads(
                (package / "PACKAGE-PINS.json").read_text(encoding="utf-8"))
            self.assertIn("bml_bootstrap.py", pins)
            self.assertIn("core/stage2/native_local_stage2.py", pins)
            self.assertIn("original-init", pins)
            seed_path, carrier_path, boot_path, seed = make_seed_fixture(
                temp, (package / "PACKAGE-PINS.json").read_bytes(),
                pins["original-init"])
            self.assertEqual(seed["original_init_sha256"],
                             pins["original-init"])
            check = run_cmd([
                sys.executable, "-B", str(BOOTSTRAP),
                "--package-root", str(package),
                "--local-seed", str(seed_path),
                "--carrier-json", str(carrier_path),
                "--boot-id-file", str(boot_path),
                "--check-plan",
            ], cwd=ROOT)
            self.assertEqual(check.returncode, 0, check.stderr)
            doc = json.loads(check.stdout)
            self.assertTrue(doc["ok"])
            self.assertTrue(doc["package"]["has_bml_bootstrap"])
            self.assertTrue(doc["package"]["has_native_stage2"])
            self.assertTrue(doc["package"]["has_original_init"])
            self.assertEqual(doc["package"]["pins_count"], len(pins))
            self.assertEqual(doc["device_actions"], 0)
            self.assertFalse((package / "launch.json").exists())

    def test_release_tar_feeds_real_runtime_initrd_generate_launch_seed(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            out = temp / "release-e2e.tar"
            build = run_cmd([
                sys.executable, "-B", str(BUILDER),
                "--output", str(out),
                "--original-init", str(ROOT / "core" / "initrd" / "original-init"),
                "--require-original-init",
                "--verify-double-build",
            ], cwd=ROOT)
            self.assertEqual(build.returncode, 0, build.stderr)
            package = temp / "bml-package"
            with tarfile.open(str(out), "r:") as archive:
                for member in archive.getmembers():
                    rel = member.name[len("bml-package/"):]
                    target = package / rel
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(archive.extractfile(member).read())
            pins_bytes = (package / "PACKAGE-PINS.json").read_bytes()
            pins = json.loads(pins_bytes.decode("utf-8"))
            self.assertIn("original-safe-return-android", pins)
            # Call the REAL devices/vivo-pad6-pro-sm8850/runtime/initrd.py
            # generate_launch_seed() directly with the built PACKAGE-PINS.json!
            runtime_dir = ROOT / "devices" / "vivo-pad6-pro-sm8850" / "runtime"
            probe = r"""
import hashlib, json, pathlib, sys
sys.path.insert(0, sys.argv[1])
import initrd
pins_bytes = pathlib.Path(sys.argv[2]).read_bytes()
tar_bytes = pathlib.Path(sys.argv[3]).read_bytes()
pins = json.loads(pins_bytes.decode("utf-8"))
hex_a = hashlib.sha256(b"e2e-fixture").hexdigest()
extents = [{
    "device": "/dev/block/by-name/userdata",
    "carrier_offset": 0,
    "length": initrd.FIX736_CARRIER_BYTES,
    "physical_offset": 0x100000,
}]
native_desc = {
    "schema": 1,
    "kind": "vivo-nopc-live",
    "run_marker": "e2e-test",
    "carrier_bytes": initrd.FIX736_CARRIER_BYTES,
    "payload_offset": initrd.FIX736_PAYLOAD_OFFSET,
    "payload_bytes": len(tar_bytes),
    "payload_sha256": hashlib.sha256(tar_bytes).hexdigest(),
    "package_pins_sha256": hashlib.sha256(pins_bytes).hexdigest(),
    "partition_geometry_sha256": hex_a,
    "extent_manifest_sha256": initrd.fix736_extent_manifest_sha256(extents),
    "prefix_sha256": hex_a,
    "suffix_sha256": hex_a,
    "extents": extents,
    "manual_return": True,
    "debug_ncm": False,
}
prepared = {k: hex_a for k in initrd.FIX736_PREPARED_KEYS}
guard = {"ok": True, "read_only": True}
seed = initrd.generate_launch_seed(
    native_desc, 1700000000, prepared, guard, pins_bytes,
    init_override_sha256=pins["original-init"],
)
assert seed["original_safe_return_sha256"] == pins["original-safe-return-android"]
print(json.dumps(seed, sort_keys=True))
"""
            res = run_cmd([
                sys.executable, "-B", "-c", probe,
                str(runtime_dir), str(package / "PACKAGE-PINS.json"), str(out),
            ], cwd=ROOT)
            self.assertEqual(res.returncode, 0, res.stderr)
            seed_doc = json.loads(res.stdout)
            self.assertEqual(
                seed_doc["original_safe_return_sha256"],
                pins["original-safe-return-android"],
            )

    def test_stage2_mount_plan_loop_mounts_kde_rootfs_image_to_kde_lower(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            fake_img = temp / "kde-rootfs.img"
            fake_img.write_bytes(b"EXT4-IMAGE-PLACEHOLDER")
            missing_lower = temp / "mnt" / "kde_lower"
            probe = r"""
import json, pathlib, sys
sys.path.insert(0, sys.argv[1])
import native_local_stage2 as s2
import core.stage2.mounts as mounts_mod
persist = pathlib.Path(sys.argv[2]) / "m3"
mounts_mod._read_mountinfo = lambda: [{
    "target": persist.as_posix(),
    "mount_id": "1",
    "fstype": "ext4",
    "source": "/dev/mapper/m3_data_rw",
}]
mounts_mod._probe_persist_mapping = lambda candidate, **kw: {
    "ok": True,
    "status": "block_device",
    "path": candidate,
    "resolved": candidate,
    "dm_name": "m3_data_rw",
    "dm_state": "dm",
    "identity_state": "verified",
}
plan = s2.build_mount_plan(
    kde_root=pathlib.Path(sys.argv[2]) / "kde_root",
    lower=pathlib.Path(sys.argv[3]),
    persist_root=persist,
    overlay_upper=pathlib.Path(sys.argv[2]) / "upper",
    overlay_work=pathlib.Path(sys.argv[2]) / "work",
    persist_home=pathlib.Path(sys.argv[2]) / "home",
    kde_rootfs_candidates=(sys.argv[4],),
)
by_id = {op["id"]: op for op in plan["operations"]}
assert by_id["kde_lower_loop_mount"]["action"] == "mount", by_id["kde_lower_loop_mount"]
assert by_id["kde_lower_loop_mount"]["options"] == "loop,ro"
assert by_id["overlay_mount"]["action"] == "mount", by_id["overlay_mount"]
print("OK")
"""
            res = run_cmd([
                sys.executable, "-B", "-c", probe,
                str(ROOT / "core" / "stage2"), str(temp),
                str(missing_lower), str(fake_img),
            ], cwd=ROOT)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(res.stdout.strip(), "OK")


if __name__ == "__main__":
    unittest.main()
