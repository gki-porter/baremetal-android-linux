# SPDX-License-Identifier: Apache-2.0
"""Targeted gate tests for deploy-from-pc.py P0-02 and P0-04 closure."""
from __future__ import annotations

import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tests.test_blank_device_automation import (
    BlankDevice,
    DEV_PYTHON,
    M3_DIR,
    load_deploy,
)
from core.orchestrator import runner as orchestrator_runner


class DeployP02P04GateTests(unittest.TestCase):
    def setUp(self):
        self.deploy = load_deploy()
        self.device = BlankDevice()
        self.device.install_tool(DEV_PYTHON)

    def _run_deploy(self, argv):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch.object(self.deploy, "run_adb", self.device.run_adb), \
                mock.patch.object(self.deploy, "adb_shell",
                                  self.device.adb_shell), \
                mock.patch.object(self.deploy, "adb_root",
                                  self.device.adb_root), \
                contextlib.redirect_stdout(stdout), \
                contextlib.redirect_stderr(stderr):
            rc = self.deploy.main(argv)
        return rc, stdout.getvalue(), stderr.getvalue()

    def test_p02_formal_m3_rejects_local_simulated_from_device_probe(self):
        """Device probe emitting local-simulated metadata must fail closed."""
        self.device.m3_metadata_source = "local-simulated"
        with tempfile.TemporaryDirectory() as temp_dir:
            out_dir = Path(temp_dir) / "m3-out"
            rc, _out, err = self._run_deploy([
                "--skip-blobs", "--init-m3",
                "--m3-image-size", str(16 * 1024 ** 3),
                "--m3-out-dir", str(out_dir),
            ])
        self.assertNotEqual(rc, 0)
        self.assertIn("non-device metadata_source", err)
        self.assertNotIn(M3_DIR + "/manifest.json", self.device.files)

    def test_p02_formal_m3_rejects_malformed_json_summary(self):
        """Non-JSON device summary must fail closed and never install to assets/."""
        self.device.m3_bad_json = True
        with tempfile.TemporaryDirectory() as temp_dir:
            out_dir = Path(temp_dir) / "m3-out"
            rc, _out, err = self._run_deploy([
                "--skip-blobs", "--init-m3",
                "--m3-image-size", str(16 * 1024 ** 3),
                "--m3-out-dir", str(out_dir),
            ])
        self.assertNotEqual(rc, 0)
        self.assertIn("valid JSON summary", err)
        self.assertNotIn(M3_DIR + "/manifest.json", self.device.files)

    def test_p02_formal_m3_rejects_nested_view_local_simulated(self):
        """Nested bounded-view.view.metadata_source=local-simulated must fail closed."""
        orig_emulate = self.device._emulate_m3_device

        def mixed_view(command):
            rc, out, err = orig_emulate(command)
            import json as _json
            for path, raw in list(self.device.files.items()):
                if path.endswith("/bounded-view.json"):
                    doc = _json.loads(raw.decode("utf-8"))
                    doc["view"]["metadata_source"] = "local-simulated"
                    self.device.files[path] = (
                        _json.dumps(doc, indent=2, sort_keys=True) + "\n"
                    ).encode("utf-8")
            return rc, out, err

        self.device._emulate_m3_device = mixed_view
        with tempfile.TemporaryDirectory() as temp_dir:
            rc, _out, err = self._run_deploy([
                "--skip-blobs", "--init-m3",
                "--m3-image-size", str(16 * 1024 ** 3),
                "--m3-out-dir", str(Path(temp_dir) / "m3-out"),
            ])
        self.assertNotEqual(rc, 0)
        self.assertIn("nested view has non-device metadata_source", err)
        self.assertNotIn(M3_DIR + "/manifest.json", self.device.files)

    def test_p02_formal_m3_rejects_device_identity_inode_mismatch(self):
        """device_identity.inode != manifest.inode must fail closed."""
        orig_emulate = self.device._emulate_m3_device

        def bad_inode(command):
            rc, out, err = orig_emulate(command)
            import json as _json
            for path, raw in list(self.device.files.items()):
                if path.endswith("/manifest.json"):
                    doc = _json.loads(raw.decode("utf-8"))
                    doc["device_identity"]["inode"] = 999999
                    self.device.files[path] = (
                        _json.dumps(doc, indent=2, sort_keys=True) + "\n"
                    ).encode("utf-8")
            return rc, out, err

        self.device._emulate_m3_device = bad_inode
        with tempfile.TemporaryDirectory() as temp_dir:
            rc, _out, err = self._run_deploy([
                "--skip-blobs", "--init-m3",
                "--m3-image-size", str(16 * 1024 ** 3),
                "--m3-out-dir", str(Path(temp_dir) / "m3-out"),
            ])
        self.assertNotEqual(rc, 0)
        self.assertIn("device_identity.inode", err)
        self.assertNotIn(M3_DIR + "/manifest.json", self.device.files)

    def test_p02_formal_m3_rejects_mixed_summary_mode(self):
        """Summary with metadata_source=device-readonly but mode=local-simulated must fail."""
        orig_emulate = self.device._emulate_m3_device

        def mixed_summary(command):
            rc, out, err = orig_emulate(command)
            import json as _json
            doc = _json.loads(out)
            doc["mode"] = "local-simulated"
            return rc, _json.dumps(doc, sort_keys=True) + "\n", err

        self.device._emulate_m3_device = mixed_summary
        with tempfile.TemporaryDirectory() as temp_dir:
            rc, _out, err = self._run_deploy([
                "--skip-blobs", "--init-m3",
                "--m3-image-size", str(16 * 1024 ** 3),
                "--m3-out-dir", str(Path(temp_dir) / "m3-out"),
            ])
        self.assertNotEqual(rc, 0)
        self.assertIn("non-device mode", err)
        self.assertNotIn(M3_DIR + "/manifest.json", self.device.files)

    def test_p04_bml_boot_wrapper_routes_stage_only_to_local_runtime(self):
        """Generated bml-boot prefers LOCAL_RUNTIME for --stage-only when report is absent."""
        script = self.deploy.build_bml_boot_script()
        self.assertIn("MODE_STAGE_ONLY=1", script)
        self.assertIn("PREPARE_REPORT_ARG=", script)
        self.assertIn('exec "$LOCAL_RUNTIME" --stage-only', script)

    def test_p04_fallback_runner_fails_closed_when_prepare_report_absent(self):
        """Real core.orchestrator.runner must fail closed when prepare-report.json is absent."""
        with tempfile.TemporaryDirectory() as temp_dir:
            missing_report = Path(temp_dir) / "prepare-report.json"
            profile = REPO_ROOT / "devices" / "vivo-pad6-pro-sm8850" / "device.yaml"
            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), \
                    contextlib.redirect_stderr(stderr):
                rc = orchestrator_runner.main([
                    "--profile", str(profile),
                    "--stage-only",
                    "--prepare-report", str(missing_report),
                    "--boot-sha16", "0123456789abcdef",
                ])
        self.assertNotEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
