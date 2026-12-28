"""Hard release-hygiene gate scanned across the complete repository tree.

The scanner intentionally builds every sensitive literal from fragments so
this test file never contains the strings it forbids.
"""
from __future__ import annotations

import py_compile
import re
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

FORBIDDEN_FILE_SUFFIXES = {
    ".ko", ".bin", ".mbn", ".tlv", ".so", ".tar", ".img", ".dtb", ".elf",
    ".exe", ".deb", ".apk", ".zip", ".pyc", ".pyo", ".o", ".a",
}
HF = chr(64)  # at-sign, built dynamically to avoid self-matching emails
EMAIL_RE = re.compile(
    r"[A-Za-z0-9._%+-]+" + HF + r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
MAC_RE = re.compile(r"(?i)\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b")
PRIVATE_IP_RE = re.compile(
    r"\b(?:192\.168|10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01]))"
    r"\.\d{1,3}\.\d{1,3}\b")
UUID_RE = re.compile(
    r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
ALLOWED_PLACEHOLDER_UUIDS = {
    "11111111-2222-3333-4444-555555555555",
}
LEGACY_DEVICE_SLUG = "vivo-pad6-pro-" + "sm" + "8750"
REFERENCE_DEVICE_SLUG = "vivo-pad6-pro-sm8850"
MAIN_AGENT_OWNED_ROOT_FILES = {
    "README.md", "README_zh.md", "CONTRIBUTING.md", "CONTRIBUTING_zh.md",
}


def forbidden_fragments():
    """Return lowercase literal tokens forbidden in repository text."""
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
        "192.168." + "18.188",
    )


ALLOWED_IMAGE_ASSETS = {
    ".png": (b"\x89PNG\r\n\x1a\n",),
    ".jpg": (b"\xff\xd8\xff",),
    ".jpeg": (b"\xff\xd8\xff",),
    ".gif": (b"GIF87a", b"GIF89a"),
    ".webp": (b"RIFF",),
}
MAX_IMAGE_ASSET_BYTES = 2 * 1024 * 1024
PUBLIC_REPO_URL_FILES = {"README.md", "README_zh.md"}
PUBLIC_REPO_URL = (
    "https://github.com/" + ("296" + "14" + "59794")
    + "/baremetal-android-linux"
)


def _is_allowed_doc_image(rel, suffix, raw):
    if not rel.startswith("docs/assets/"):
        return False
    magics = ALLOWED_IMAGE_ASSETS.get(suffix)
    if not magics:
        return False
    if not raw or len(raw) > MAX_IMAGE_ASSET_BYTES:
        return False
    return any(raw.startswith(m) for m in magics)


def scan_tree(root):
    """Return a list of hygiene violation strings for every file under root."""
    root = Path(root)
    violations = []
    fragments = forbidden_fragments()
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        if rel == ".git" or rel.startswith(".git/"):
            continue
        suffix = path.suffix.lower()
        if suffix in FORBIDDEN_FILE_SUFFIXES:
            violations.append("forbidden_extension:%s:%s" % (rel, suffix))
        try:
            raw = path.read_bytes()
        except OSError as exc:
            violations.append("unreadable:%s:%s" % (rel, type(exc).__name__))
            continue
        if _is_allowed_doc_image(rel, suffix, raw):
            continue
        if b"\x00" in raw:
            violations.append("binary_nul:%s" % rel)
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            violations.append("non_utf8_file:%s" % rel)
            continue
        token_scan_text = text
        if rel in PUBLIC_REPO_URL_FILES:
            token_scan_text = token_scan_text.replace(PUBLIC_REPO_URL, "")
        lowered = token_scan_text.casefold()
        for token in fragments:
            if token.casefold() in lowered:
                violations.append("forbidden_token:%s:%s" % (rel, token))
        for match in EMAIL_RE.finditer(text):
            violations.append("email:%s:%s" % (rel, match.group(0)[:80]))
        for match in MAC_RE.finditer(text):
            violations.append("mac:%s:%s" % (rel, match.group(0)))
        for match in PRIVATE_IP_RE.finditer(text):
            violations.append("private_ip:%s:%s" % (rel, match.group(0)))
        for match in UUID_RE.finditer(text):
            value = match.group(0).lower()
            if value not in ALLOWED_PLACEHOLDER_UUIDS:
                violations.append("uuid:%s:%s" % (rel, value))
        # Hard path forms for personal locations.
        normalized = text.replace("\\", "/")
        for marker in ("/users/" + ("296" + "14") + "/",
                       "c:/users/" + ("296" + "14")):
            if marker in normalized.casefold():
                violations.append("personal_path:%s:%s" % (rel, marker))
        if path.suffix.lower() == ".sh":
            if b"\r" in raw:
                violations.append("shell_crlf:%s" % rel)
            if not raw.startswith(b"#!"):
                violations.append("shell_missing_shebang:%s" % rel)
    return violations


class ReleaseHygieneTest(unittest.TestCase):
    def test_zero_violations_in_repository(self):
        violations = scan_tree(ROOT)
        self.assertEqual(violations, [], "\n".join(violations[:80]))

    def test_no_forbidden_binary_files_anywhere(self):
        bad = []
        for path in ROOT.rglob("*"):
            if path.is_file():
                rel = path.relative_to(ROOT).as_posix()
                if rel.startswith(".git/"):
                    continue
                if path.suffix.lower() in FORBIDDEN_FILE_SUFFIXES:
                    bad.append(rel)
        self.assertEqual(bad, [])

    def test_required_release_files_exist(self):
        required = (
            "LICENSE", "NOTICE", "SECURITY.md", ".gitignore", "pyproject.toml",
            ".github/workflows/ci.yml",
            "core/profile.py",
            "core/orchestrator/gates.py",
            "core/orchestrator/receipts.py",
            "core/orchestrator/preflight.py",
            "core/orchestrator/storage.py",
            "core/orchestrator/initrd.py",
            "core/orchestrator/sysio.py",
            "core/orchestrator/runner.py",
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
            "devices/vivo-pad6-pro-sm8850/kgsl_dtb.py",
            "devices/vivo-pad6-pro-sm8850/ledger_parser.py",
            "devices/vivo-pad6-pro-sm8850/boot-linux.sh",
            "devices/vivo-pad6-pro-sm8850/deploy-from-pc.py",
            "devices/vivo-pad6-pro-sm8850/README.md",
            "devices/vivo-pad6-pro-sm8850/README_zh.md",
            "devices/_template-qcom-gki/device.yaml",
            "devices/_template-qcom-gki/README.md",
            "devices/_template-qcom-gki/README_zh.md",
            "tools/blob_extractor/extract_device_blobs.sh",
            "tools/ota_calibrate/calibrate_ota.py",
            "tools/diagnostics/decode_pstore.py",
            "tests/test_deploy_one_click.py",
        )
        missing = [rel for rel in required if not (ROOT / rel).is_file()]
        self.assertEqual(missing, [])

    def test_reference_device_renamed_to_sm8850_with_no_legacy_slug(self):
        self.assertTrue(
            (ROOT / "devices" / REFERENCE_DEVICE_SLUG / "device.yaml").is_file())
        self.assertFalse((ROOT / "devices" / LEGACY_DEVICE_SLUG).exists())
        # docs/ and root README*/CONTRIBUTING* are synchronized by the main
        # agent; every code/config/test file we own must be free of the old
        # device slug and the old SoC label for the reference tablet.
        legacy_hits = []
        for path in sorted(ROOT.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(ROOT).as_posix()
            if rel.startswith(".git/"):
                continue
            if rel.startswith("docs/") or rel in MAIN_AGENT_OWNED_ROOT_FILES:
                continue
            try:
                text = path.read_bytes().decode("utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            if LEGACY_DEVICE_SLUG in text:
                legacy_hits.append(rel)
        self.assertEqual(legacy_hits, [])
        device_dir = ROOT / "devices" / REFERENCE_DEVICE_SLUG
        for path in sorted(device_dir.rglob("*")):
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("SM8750", text, path.name)
            self.assertNotIn("sm8750", text, path.name)
        profile_text = (device_dir / "device.yaml").read_text(encoding="utf-8")
        for expected in (
                "id: " + REFERENCE_DEVICE_SLUG,
                "soc: SM8850",
                "soc_family: qualcomm-sm8850",
                "warning_c: 82.0",
                "critical_c: 93.0",
                "battery_limit_c: 55.0",
                "thermal_step_down_cpu_c: 75.0",
                "thermal_step_down_gpu_c: 65.0",
                "thermal_recover_cpu_c: 68.0",
                "thermal_recover_gpu_c: 58.0"):
            self.assertIn(expected, profile_text)
        readme = (device_dir / "README.md").read_text(encoding="utf-8")
        readme_zh = (device_dir / "README_zh.md").read_text(encoding="utf-8")
        self.assertIn("SM8850", readme)
        self.assertIn("Snapdragon 8 Elite Gen 5", readme)
        self.assertIn("SM8850", readme_zh)
        self.assertIn("Snapdragon 8 Elite Gen 5", readme_zh)
        template_notes = (
            (ROOT / "devices" / "_template-qcom-gki" / "device.yaml")
            .read_text(encoding="utf-8"),
            (ROOT / "devices" / "_template-qcom-gki" / "README.md")
            .read_text(encoding="utf-8"),
            (ROOT / "devices" / "_template-qcom-gki" / "README_zh.md")
            .read_text(encoding="utf-8"),
        )
        for text in template_notes:
            for soc in ("SM8750", "SM8650", "SM8550"):
                self.assertIn(soc, text)

    def test_no_bytecode_cache_artifacts(self):
        caches = []
        bytecode = []
        for path in ROOT.rglob("*"):
            if ".git" in path.parts:
                continue
            rel = path.relative_to(ROOT).as_posix()
            if path.is_dir() and path.name == "__pycache__":
                caches.append(rel)
            if path.is_file() and path.suffix.lower() in (".pyc", ".pyo"):
                bytecode.append(rel)
        self.assertEqual(caches, [])
        self.assertEqual(bytecode, [])

    def test_license_notice_pyproject_and_ci_content(self):
        license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
        self.assertIn("Apache License", license_text)
        self.assertIn("Version 2.0, January 2004", license_text)
        self.assertIn("END OF TERMS AND CONDITIONS", license_text)
        self.assertGreater(len(license_text), 10000)
        notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
        self.assertIn("GPL-2.0", notice)
        self.assertIn("Apache License", notice)
        security = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
        self.assertIn("Reporting a Vulnerability", security)
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('name = "baremetal-android-linux"', pyproject)
        self.assertIn('requires-python = ">=3.10"', pyproject)
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8")
        self.assertIn('"3.11"', workflow)
        self.assertIn('"3.12"', workflow)
        self.assertIn('unittest discover -s tests -p "test_*.py"', workflow)

    def test_all_python_files_compile_via_py_compile(self):
        python_files = sorted(
            p for p in ROOT.rglob("*.py")
            if "__pycache__" not in p.parts)
        self.assertGreater(len(python_files), 15)
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            for index, path in enumerate(python_files):
                cfile = temp / ("compiled_%d.pyc" % index)
                try:
                    py_compile.compile(str(path), cfile=str(cfile),
                                       doraise=True)
                except py_compile.PyCompileError as exc:
                    self.fail("py_compile failed for %s: %s" % (path, exc))
            self.assertTrue(any(temp.iterdir()))

    def test_all_shell_files_use_lf(self):
        shell_files = sorted(ROOT.rglob("*.sh"))
        self.assertGreaterEqual(len(shell_files), 4)
        for path in shell_files:
            raw = path.read_bytes()
            self.assertNotIn(b"\r", raw, path)
            self.assertTrue(raw.startswith(b"#!"), path)
            self.assertTrue(raw.endswith(b"\n"), path)

    def test_scanner_detects_seeded_violations(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            (temp / "binary.ko").write_bytes(b"\x7fELF\x00\x00")
            (temp / "leak.txt").write_text(
                "owner=" + ("296" + "14") + "\n"
                "serial=" + ("400" + "G3EF") + "\n"
                "token=" + ("shizu" + "ku") + "\n", encoding="utf-8")
            (temp / "bad.sh").write_bytes(b"#!/bin/sh\r\necho hi\r\n")
            violations = scan_tree(temp)
            joined = "\n".join(violations)
            self.assertIn("forbidden_extension:binary.ko", joined)
            self.assertIn("forbidden_token:leak.txt:", joined)
            self.assertIn("shell_crlf:bad.sh", joined)


if __name__ == "__main__":
    unittest.main()
