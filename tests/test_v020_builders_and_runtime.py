"""v0.2.0-preview build, runtime, release-builder and rootfs-builder tests.

All tests are host-only: no adb, no device access and no shell execution
outside local syntax checks / dry-run output.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
BRIDGES_DIR = ROOT / "bridges"
RUNTIME_DIR = (ROOT / "devices" / "vivo-pad6-pro-sm8850" / "runtime")
RELEASE_BUILDER = ROOT / "tools" / "release_builder" / "build_release_tar.py"
ROOTFS_BUILDER = ROOT / "tools" / "rootfs_builder" / "build_kde_rootfs.sh"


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
        lowered = str(path).lower()
        if "windowsapps" in lowered:
            # Never invoke the Windows WSL/Store shim from host-only tests.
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
        "p1-local" + "3-v2",
        "r315" + "p1d",
        "union" + "2a7",
        "C:" + "\\Users\\",
        "D:" + "\\Codex",
    )


class BridgesTest(unittest.TestCase):
    def test_three_c_sources_exist_with_apache_headers_and_no_sensitive_words(self):
        expected = {
            BRIDGES_DIR / "touch" / "vts_thp_uinput.c": "vts_thp_uinput",
            BRIDGES_DIR / "touch" / "nvt_diff_uinput.c": "nvt_diff_uinput",
            BRIDGES_DIR / "display" / "libdrm_duallm_kde.c": "libdrm_duallm_kde",
        }
        for path, marker in expected.items():
            with self.subTest(path=path.name):
                self.assertTrue(path.is_file(), path)
                raw = path.read_bytes()
                self.assertGreater(len(raw), 1000)
                self.assertNotIn(b"\x00", raw)
                self.assertNotIn(b"\r", raw)
                text = raw.decode("utf-8")
                self.assertIn("Apache License", text)
                self.assertIn("Version 2.0", text)
                self.assertIn("http://www.apache.org/licenses/LICENSE-2.0", text)
                self.assertIn(marker, text)
                lowered = text.casefold()
                for token in sensitive_fragments():
                    self.assertNotIn(token.casefold(), lowered,
                                     f"{path.name}: forbidden token {token!r}")
                for bad in ("SM8750", "sm8750", "r307", "R307", "wave"):
                    self.assertNotIn(bad, text, path.name)

    def test_makefile_has_all_three_targets_and_cross_compile(self):
        makefile = (BRIDGES_DIR / "Makefile").read_text(encoding="utf-8")
        self.assertIn("CROSS_COMPILE", makefile)
        self.assertIn("aarch64-linux-gnu-", makefile)
        self.assertIn("CC = $(CROSS_COMPILE)gcc", makefile)
        self.assertNotIn("CC ?= $(CROSS_COMPILE)gcc", makefile)
        self.assertIn("OUT_DIR ?= build", makefile)
        self.assertIn("all:", makefile)
        self.assertIn("clean:", makefile)
        for target in ("vts_thp_uinput", "nvt_diff_uinput",
                       "libdrm_duallm_kde.so"):
            self.assertIn(target, makefile)
        for source in ("touch/vts_thp_uinput.c", "touch/nvt_diff_uinput.c",
                       "display/libdrm_duallm_kde.c"):
            self.assertIn(source, makefile)

    def test_bridges_bilingual_readmes_exist(self):
        for name in ("README.md", "README_zh.md"):
            path = BRIDGES_DIR / name
            text = path.read_text(encoding="utf-8")
            self.assertGreater(len(text), 200)
            for part in ("vts_thp_uinput", "nvt_diff_uinput",
                         "libdrm_duallm_kde.so", "CROSS_COMPILE"):
                self.assertIn(part, text)


class RuntimeTest(unittest.TestCase):
    EXPECTED = (
        "backend.py",
        "main.py",
        "runtime_check.py",
        "gates.py",
        "initrd.py",
        "kgsl.py",
        "ledger_parser.py",
        "preflight.py",
        "receipts.py",
        "storage.py",
        "sysio.py",
        "vivo-nopc-boot",
        "tools/kgsl/fdt_step2a.py",
        "tools/kgsl/gen_kgsl_dynamic_dtb.py",
        "tools/stage_c/build_aux_content.py",
        "tools/stage_c/emulate_control_validation.py",
        "tools/stage_c/emulate_entry_validation.py",
        "tools/stage_c/initrd_format.py",
        "tools/stage_c/make_payload_with_content.py",
    )

    def test_runtime_files_are_clean_lf_text_without_binaries(self):
        for rel in self.EXPECTED:
            path = RUNTIME_DIR / rel
            with self.subTest(rel=rel):
                self.assertTrue(path.is_file(), path)
                raw = path.read_bytes()
                self.assertGreater(len(raw), 0)
                self.assertNotIn(b"\x00", raw)
                self.assertNotIn(b"\r", raw)
                raw.decode("utf-8")
        for path in RUNTIME_DIR.rglob("*"):
            rel = path.relative_to(RUNTIME_DIR).as_posix()
            self.assertNotIn("__pycache__", path.parts)
            if path.is_file():
                self.assertNotIn(path.suffix.lower(), (".pyc", ".pyo", ".so",
                                                       ".ko", ".bin", ".img"))
                text = path.read_text(encoding="utf-8")
                lowered = text.casefold()
                for token in sensitive_fragments():
                    self.assertNotIn(token.casefold(), lowered,
                                     f"{rel}: forbidden token {token!r}")
                self.assertNotIn("sm8750", lowered, rel)

    def test_vivo_nopc_boot_is_lf_shebang_and_passes_sh_n(self):
        entry = RUNTIME_DIR / "vivo-nopc-boot"
        raw = entry.read_bytes()
        self.assertTrue(raw.startswith(b"#!/system/bin/sh\n"))
        self.assertTrue(raw.endswith(b"\n"))
        self.assertNotIn(b"\r", raw)
        self.assertIn(b"controller/main.py", raw)
        self.assertIn(b"exec \"$PY\" -B \"$CONTROLLER\" \"$@\"", raw)
        shell = find_posix_sh()
        self.assertIsNotNone(shell, "no POSIX sh available for syntax check")
        result = run_cmd([shell, "-n", str(entry)])
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_all_runtime_modules_import_cleanly_and_runtime_check_passes(self):
        script = r"""
import importlib
import json
import pathlib
import sys
import tempfile
import zipfile

runtime = pathlib.Path(sys.argv[1])
sys.path.insert(0, str(runtime))
sys.path.insert(0, str(runtime / "tools" / "kgsl"))
sys.path.insert(0, str(runtime / "tools" / "stage_c"))
modules = [
    "backend", "main", "runtime_check", "gates", "initrd", "kgsl",
    "ledger_parser", "preflight", "receipts", "storage", "sysio",
    "fdt_step2a", "gen_kgsl_dynamic_dtb", "build_aux_content",
    "emulate_control_validation", "emulate_entry_validation",
    "initrd_format", "make_payload_with_content",
]
for name in modules:
    importlib.import_module(name)
main = importlib.import_module("main")
args = main.build_parser().parse_args(["--dry-run"])
assert args.dry_run is True and args.profile is None
backend = importlib.import_module("backend")
assert isinstance(backend.default_golden_report(), dict)
rc = importlib.import_module("runtime_check")
imports, local_modules = rc.scan_imports(runtime)
expected_local = {
    "backend", "main", "runtime_check", "gates", "initrd", "kgsl",
    "ledger_parser", "preflight", "receipts", "storage", "sysio",
    "fdt_step2a", "gen_kgsl_dynamic_dtb", "build_aux_content",
    "emulate_control_validation", "emulate_entry_validation",
    "initrd_format", "make_payload_with_content",
}
assert local_modules == expected_local, (local_modules, expected_local)
transport_hits = rc.find_transport_tokens(runtime)
assert transport_hits == [], transport_hits
external = sorted({name for names in imports.values() for name in names}
                  - local_modules)
with tempfile.TemporaryDirectory() as temp_dir:
    zip_path = pathlib.Path(temp_dir) / "python314.zip"
    with zipfile.ZipFile(zip_path, "w") as archive:
        for name in external:
            archive.writestr(name + ".py", "")
    result = rc.check_import_closure(runtime, zip_path)
assert result["ok"] is True, result
assert result["missing_from_runtime"] == []
assert result["forbidden_imported"] == []
assert result["runtime_forbidden_present"] == []
print(json.dumps({"ok": True, "files_imported": len(modules),
                  "checked": result["files_checked"]}))
"""
        result = run_cmd([sys.executable, "-B", "-c", script, str(RUNTIME_DIR)])
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout.strip().splitlines()[-1])
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["files_imported"], 18)
        # runtime_check.py is also importable/runnable as a standalone file.
        result2 = run_cmd([sys.executable, "-B", str(RUNTIME_DIR /
                                                    "runtime_check.py")])
        self.assertEqual(result2.returncode, 0, result2.stderr)
        # Importing must not create bytecode caches inside the repository.
        caches = [p for p in RUNTIME_DIR.rglob("__pycache__")]
        self.assertEqual(caches, [])
        pyc = [p for p in RUNTIME_DIR.rglob("*.pyc")]
        self.assertEqual(pyc, [])

    def test_runtime_provision_cli_and_controller_stage_c_fallback(self):
        script = r"""
import pathlib, sys, tempfile
runtime = pathlib.Path(sys.argv[1])
sys.path.insert(0, str(runtime))
import main

parsed = main.build_parser().parse_args([
    "--provision-carrier", "/data/adb/vivo-native/packages/release.tar",
    "--profile", "/data/adb/vivo-native/device.yaml",
])
assert parsed.provision_carrier == "/data/adb/vivo-native/packages/release.tar"
assert parsed.profile == "/data/adb/vivo-native/device.yaml"

with tempfile.TemporaryDirectory() as td:
    env = main.Environment(root=td)
    backend = env.get_backend()
    expected = (runtime / "tools" / "stage_c").resolve()
    actual = pathlib.Path(backend.tools_stage_c_dir).resolve()
    assert actual == expected, (actual, expected)
    assert (actual / "make_payload_with_content.py").is_file()
print("OK")
"""
        result = run_cmd([sys.executable, "-B", "-c", script, str(RUNTIME_DIR)])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "OK")


class ReleaseBuilderTest(unittest.TestCase):
    REQUIRED_MEMBERS = (
        "core/power/powerkey_screen_fix.py",
        "core/power/touch_inhibit_fix.py",
        "core/power/baremetal-sleep.sh",
        "core/thermal/thermal_guard_fix.py",
        "core/thermal/dynfreq.py",
        "core/audio/pw_agm_mic_bridge.py",
        "core/handoff/teardown_return_fix.py",
        "core/desktop/baremetal-health-check.py",
        "core/desktop/pen_res_fix.py",
        "core/desktop/autobright_toggle.sh",
        "devices/vivo-pad6-pro-sm8850/device.yaml",
    )

    def _build(self, output, extra=()):
        argv = [sys.executable, "-B", str(RELEASE_BUILDER),
                "--output", str(output), *extra]
        return run_cmd(argv, cwd=ROOT)

    def _verify_tar(self, tar_path):
        pins_name = "bml-package/PACKAGE-PINS.json"
        with tarfile.open(str(tar_path), "r:") as archive:
            members = archive.getmembers()
            names = [member.name for member in members]
            self.assertEqual(len(names), len(set(names)))
            self.assertTrue(all(member.name.startswith("bml-package/")
                                for member in members))
            self.assertTrue(all(member.isfile() for member in members))
            self.assertTrue(all(member.mtime == 0 for member in members))
            self.assertTrue(all(member.uid == 0 and member.gid == 0
                                for member in members))
            self.assertTrue(all(member.uname == "" and member.gname == ""
                                for member in members))
            self.assertIn(pins_name, names)
            data = {}
            for member in members:
                data[member.name] = archive.extractfile(member).read()
        pins = json.loads(data[pins_name].decode("utf-8"))
        rel_members = {
            name[len("bml-package/"):]: content
            for name, content in data.items() if name != pins_name
        }
        self.assertEqual(set(pins), set(rel_members))
        for rel, content in rel_members.items():
            self.assertEqual(pins[rel], hashlib.sha256(content).hexdigest(),
                             rel)
        for required in self.REQUIRED_MEMBERS:
            self.assertIn(required, rel_members)
            self.assertEqual(rel_members[required],
                             (ROOT / required).read_bytes(), required)
        return pins, rel_members

    def test_release_builder_double_build_is_byte_identical_and_pins_clean(self):
        self.assertTrue(RELEASE_BUILDER.is_file())
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            out_a = temp / "release-a.tar"
            out_b = temp / "release-b.tar"
            result = self._build(out_a, ("--verify-double-build",))
            self.assertEqual(result.returncode, 0, result.stderr)
            summary = json.loads(result.stdout)
            self.assertTrue(summary["ok"])
            self.assertTrue(summary["double_build_identical"])
            self.assertEqual(summary["unpinned"], 0)
            self.assertEqual(summary["missing"], 0)
            self.assertEqual(summary["mismatched"], 0)
            raw_a = out_a.read_bytes()
            self.assertEqual(summary["bytes"], len(raw_a))
            self.assertEqual(summary["sha256"],
                             hashlib.sha256(raw_a).hexdigest())
            pins, rel_members = self._verify_tar(out_a)
            self.assertEqual(summary["pins_count"], len(pins))
            self.assertEqual(summary["members"], len(rel_members) + 1)
            result2 = self._build(out_b)
            self.assertEqual(result2.returncode, 0, result2.stderr)
            raw_b = out_b.read_bytes()
            self.assertEqual(raw_a, raw_b)
            self.assertEqual(hashlib.sha256(raw_a).hexdigest(),
                             hashlib.sha256(raw_b).hexdigest())
            # The No-PC runtime recognizes the generated package/pins layout.
            probe = (
                "import json, sys; "
                "sys.path.insert(0, sys.argv[1]); "
                "import storage; "
                "print(json.dumps(storage.package_identity(sys.argv[2])))"
            )
            ident = run_cmd([sys.executable, "-B", "-c", probe,
                             str(RUNTIME_DIR), str(out_a)])
            self.assertEqual(ident.returncode, 0, ident.stderr)
            identity = json.loads(ident.stdout)
            self.assertEqual(identity["pins_count"], len(pins))
            self.assertEqual(identity["sha256"],
                             hashlib.sha256(raw_a).hexdigest())

    def test_release_builder_includes_optional_blobs_and_bridges(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            blobs = temp / "blobs"
            (blobs / "topology").mkdir(parents=True)
            (blobs / "topology" / "getprop.txt").write_text(
                "ro.product.model=PA2671\n", encoding="utf-8")
            (blobs / "MANIFEST.sha256").write_text(
                "0" * 64 + "  topology/getprop.txt\n", encoding="utf-8")
            (blobs / "__pycache__").mkdir()
            (blobs / "__pycache__" / "ignored.pyc").write_bytes(b"ignore")
            bridges = temp / "bridges-out"
            bridges.mkdir()
            (bridges / "vts_thp_uinput").write_bytes(b"\x7fELFfixture")
            (bridges / "libdrm_duallm_kde.so").write_bytes(b"\x7fELFfixture2")
            out = temp / "release-with-optional.tar"
            result = self._build(out, (
                "--blobs-dir", str(blobs),
                "--bridges-dir", str(bridges),
                "--verify-double-build",
            ))
            self.assertEqual(result.returncode, 0, result.stderr)
            summary = json.loads(result.stdout)
            self.assertTrue(summary["double_build_identical"])
            self.assertEqual(summary["unpinned"], 0)
            self.assertEqual(summary["missing"], 0)
            self.assertEqual(summary["mismatched"], 0)
            _pins, rel_members = self._verify_tar(out)
            self.assertIn("device-blobs/topology/getprop.txt", rel_members)
            self.assertIn("device-blobs/MANIFEST.sha256", rel_members)
            self.assertIn("bridges/vts_thp_uinput", rel_members)
            self.assertIn("bridges/libdrm_duallm_kde.so", rel_members)
            self.assertFalse(any("__pycache__" in name
                                 for name in rel_members))

    def test_release_builder_original_init_and_require_gate(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            out_fail = temp / "missing-init.tar"
            res_fail = self._build(out_fail, ("--require-original-init",))
            self.assertNotEqual(res_fail.returncode, 0)
            self.assertFalse(out_fail.exists())

            init_file = temp / "original-init"
            init_bytes = b"#!/bin/sh\nexec /init.real\n"
            init_file.write_bytes(init_bytes)
            out_ok = temp / "with-init.tar"
            res_ok = self._build(out_ok, (
                "--original-init", str(init_file),
                "--require-original-init",
                "--verify-double-build",
            ))
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
            summary = json.loads(res_ok.stdout)
            self.assertTrue(summary["has_original_init"])
            self.assertTrue(summary["double_build_identical"])
            pins, rel_members = self._verify_tar(out_ok)
            self.assertEqual(rel_members["original-init"], init_bytes)
            self.assertEqual(
                pins["original-init"],
                hashlib.sha256(init_bytes).hexdigest(),
            )
            # Runtime storage helper extracts bml-package/original-init cleanly.
            probe = (
                "import hashlib, sys; "
                "sys.path.insert(0, sys.argv[1]); "
                "import storage; "
                "data = storage._tar_member_bytes(sys.argv[2], 'bml-package/original-init'); "
                "print(hashlib.sha256(data).hexdigest())"
            )
            res_probe = run_cmd([sys.executable, "-B", "-c", probe,
                                 str(RUNTIME_DIR), str(out_ok)])
            self.assertEqual(res_probe.returncode, 0, res_probe.stderr)
            self.assertEqual(res_probe.stdout.strip(),
                             hashlib.sha256(init_bytes).hexdigest())

    def test_release_builder_rejects_missing_optional_directory(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            out = Path(temp_dir) / "release.tar"
            result = self._build(out, (
                "--blobs-dir", str(Path(temp_dir) / "missing"),))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("not found", result.stderr)
            self.assertFalse(out.exists())


class RootfsBuilderTest(unittest.TestCase):
    REQUIRED_TOKENS = (
        "Alpine", "ARM64", "16 GiB", "ext4", "kwin_wayland", "plasmashell",
        "maliit-keyboard", "fcitx5", "fcitx5-rime", "pipewire",
        "wireplumber", "bluez", "networkmanager", "mesa-vulkan-freedreno",
        "mpv", "desktop-templates", "zero personal",
    )

    def test_rootfs_builder_is_lf_and_passes_sh_n_and_dry_run(self):
        self.assertTrue(ROOTFS_BUILDER.is_file())
        raw = ROOTFS_BUILDER.read_bytes()
        self.assertTrue(raw.startswith(b"#!/bin/sh\n"))
        self.assertTrue(raw.endswith(b"\n"))
        self.assertNotIn(b"\r", raw)
        text = raw.decode("utf-8")
        for token in self.REQUIRED_TOKENS:
            self.assertIn(token, text)
        shell = find_posix_sh()
        self.assertIsNotNone(shell, "no POSIX sh available for syntax check")
        syntax = run_cmd([shell, "-n", str(ROOTFS_BUILDER)])
        self.assertEqual(syntax.returncode, 0, syntax.stderr)
        dry = run_cmd([shell, str(ROOTFS_BUILDER), "--dry-run"], cwd=ROOT)
        self.assertEqual(dry.returncode, 0, dry.stderr)
        for token in self.REQUIRED_TOKENS:
            self.assertIn(token, dry.stdout)
        self.assertIn("Build steps:", dry.stdout)
        self.assertIn("Alpine package set:", dry.stdout)
        self.assertIn("Debian package set:", dry.stdout)
        # A dry run must not create an image or stage1 archive in the repo.
        self.assertFalse((ROOT / "kde-rootfs.img").exists())
        self.assertFalse((ROOT / "alpine-stage1-arm64.tar.gz").exists())
        # Cleanup must refuse rm -rf on unmount failure, and e2fsck >= 2 must fail.
        self.assertIn("refusing to remove", text)
        self.assertIn('fsck_rc" -ge 2', text)
        self.assertNotIn("e2fsck -fy \"$OUTPUT\" >/dev/null 2>&1 || true", text)

    def test_rootfs_builder_bilingual_readmes_exist(self):
        for name in ("README.md", "README_zh.md"):
            path = ROOT / "tools" / "rootfs_builder" / name
            text = path.read_text(encoding="utf-8")
            self.assertGreater(len(text), 300)
            self.assertIn("--dry-run", text)
            self.assertIn("mesa-vulkan-freedreno", text)
            self.assertIn("kwin_wayland", text)


if __name__ == "__main__":
    unittest.main()
