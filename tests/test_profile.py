"""Tests for the declarative device profile loader and schema validator."""
from __future__ import annotations

import copy
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.profile import (  # noqa: E402
    DeviceProfile, ProfileError, load_profile, parse_yaml_subset,
    validate_profile,
)

REFERENCE = ROOT / "devices" / "vivo-pad6-pro-sm8850" / "device.yaml"
TEMPLATE = ROOT / "devices" / "_template-qcom-gki" / "device.yaml"


class YamlSubsetTest(unittest.TestCase):
    def test_mapping_sequence_comments_and_types(self):
        text = """
# top comment
schema: 1
name: "quoted # not comment"   # trailing comment
flags: [one, "two, three", 3, 0x10, true, false]
inline: {a: 1, b: "x"}
list:
  - name: "first"
    value: "on"
  - name: second
    value: "off"
  - plain scalar
nested:
  child:
    number: -2.5
    none: null
"""
        doc = parse_yaml_subset(text, source="<test>")
        self.assertEqual(doc["schema"], 1)
        self.assertEqual(doc["name"], "quoted # not comment")
        self.assertEqual(doc["flags"], ["one", "two, three", 3, 16, True, False])
        self.assertEqual(doc["inline"], {"a": 1, "b": "x"})
        self.assertEqual(doc["list"][0], {"name": "first", "value": "on"})
        self.assertEqual(doc["list"][1], {"name": "second", "value": "off"})
        self.assertEqual(doc["list"][2], "plain scalar")
        self.assertEqual(doc["nested"]["child"]["number"], -2.5)
        self.assertIsNone(doc["nested"]["child"]["none"])

    def test_parse_errors_include_source_location(self):
        with self.assertRaises(ProfileError) as caught:
            parse_yaml_subset("a: 1\na: 2\n", source="bad.yaml")
        self.assertIn("duplicate_key", caught.exception.reason)
        self.assertEqual(caught.exception.line, 2)
        with self.assertRaises(ProfileError):
            parse_yaml_subset("a: [1, 2\n", source="bad.yaml")
        with self.assertRaises(ProfileError):
            parse_yaml_subset("a:\n\tb: 1\n", source="bad.yaml")


class ReferenceProfileTest(unittest.TestCase):
    def setUp(self):
        self.profile = load_profile(REFERENCE)

    def test_reference_identity_and_hardware_sections(self):
        p = self.profile
        self.assertEqual(p.device_id, "vivo-pad6-pro-sm8850")
        self.assertEqual(set(p.model_ids), {"PA2671", "DPD2540"})
        self.assertEqual(p.require("device.soc"), "SM8850")
        self.assertEqual(p.require("device.soc_family"),
                         "qualcomm-sm8850")
        self.assertEqual(p.require("device.gpu"), "Adreno 840")
        self.assertEqual(p.require("dtb.patch_policy"), "kgsl_ledger")
        self.assertEqual(p.require("dtb.kgsl_mode"), "tier2_8c")
        self.assertEqual(p.require("dtb.dtb_filename"), "safe_kgsl_tier2_8c.dtb")
        memory = p.section("memory")
        self.assertLess(memory["kernel_span_addr"], memory["initrd_span_addr"])
        self.assertLess(memory["initrd_expected_end"],
                        memory["dtb_span_addr"])
        self.assertEqual(memory["dtb_span_bytes"], 929792)
        self.assertEqual(memory["initrd_capacity_limit"], 2131 * 4096)

    def test_audio_controls_and_thermal_power_values(self):
        p = self.profile
        controls = p.audio_controls
        self.assertEqual(len(controls), 18)
        self.assertEqual(controls[0], ("TX_AIF1_CAP Mixer DEC1", "on"))
        self.assertEqual(controls[-1], ("ADC4 Volume", "8"))
        self.assertEqual(len(set(name for name, _ in controls)), 18)
        self.assertEqual(p.require("thermal.warning_c"), 82.0)
        self.assertEqual(p.require("thermal.critical_c"), 93.0)
        self.assertEqual(p.require("thermal.battery_limit_c"), 55.0)
        self.assertEqual(p.require("thermal.hysteresis_c"), 5.0)
        limits = p.require("thermal.dynfreq.limits")
        self.assertEqual(limits["thermal_step_down_cpu_c"], 75.0)
        self.assertEqual(limits["thermal_step_down_gpu_c"], 65.0)
        self.assertEqual(limits["thermal_recover_cpu_c"], 68.0)
        self.assertEqual(limits["thermal_recover_gpu_c"], 58.0)
        self.assertIn("THERMAL_COOL",
                      p.require("thermal.dynfreq.tiers"))
        self.assertEqual(p.require("thermal.dynfreq.safe_tier"),
                         "SAFE_DYNAMIC")
        self.assertEqual(p.require("input.pen_resolution"), 139)
        self.assertEqual(p.require("input.clock_domain"), "CLOCK_MONOTONIC")
        self.assertEqual(p.require("input.power_key_code"), 116)
        self.assertIn("pmic_pwrkey",
                      p.require("input.power_primary_names"))
        self.assertEqual(p.require("power.screen_off_mode"), "brightness")
        self.assertEqual(p.require("orchestrator.preflight.expected_slot"),
                         "_b")

    def test_bt8m_catalog_and_timers(self):
        p = self.profile
        files = p.require("bt8m.firmware_files")
        self.assertEqual(len(files), 30)
        self.assertEqual(len(set(files)), 30)
        self.assertEqual(p.require("bt8m.expected_count"), 30)
        self.assertEqual(p.require("bt8m.expected_bytes"), 1026143)
        self.assertEqual(p.require("bt8m.gate_baud"), 115200)
        timers = p.timers
        self.assertEqual(
            (timers["cutoff"], timers["session"], timers["stable"],
             timers["soft"], timers["hard"], timers["manual_hard"]),
            (1400, 1450, 600, 2280, 2400, 86400))

    def test_template_profile_is_also_schema_valid(self):
        template = load_profile(TEMPLATE)
        self.assertEqual(template.device_id, "template-qcom-gki")
        self.assertEqual(template.require("dtb.patch_policy"), "none")
        self.assertTrue(template.require("device.gki"))
        self.assertGreaterEqual(len(template.audio_controls), 1)
        self.assertEqual(template.require("orchestrator.preflight.required_passed"),
                         len(template.require(
                             "orchestrator.preflight.required_checks")))
        self.assertEqual(template.require("thermal.warning_c"), 82.0)
        # Both profiles load through the same public API and flatten env.
        env = template.env_context()
        self.assertEqual(env["BML_DEVICE_ID"], "template-qcom-gki")
        self.assertIn("BML_RUNTIME_DIR", env)

    def test_to_dict_roundtrip(self):
        doc = self.profile.to_dict()
        again = DeviceProfile.from_dict(doc)
        self.assertEqual(again.device_id, self.profile.device_id)
        self.assertEqual(again.timers, self.profile.timers)
        self.assertEqual(again.to_dict(), doc)


class InvalidProfileTest(unittest.TestCase):
    def setUp(self):
        self.base = load_profile(REFERENCE).to_dict()

    def mutate(self, path, value):
        doc = copy.deepcopy(self.base)
        node = doc
        parts = path.split(".")
        for part in parts[:-1]:
            node = node[part]
        node[parts[-1]] = value
        return doc

    def assert_invalid(self, doc, fragment):
        with self.assertRaises(ProfileError) as caught:
            validate_profile(doc)
        self.assertIn(fragment, caught.exception.reason)

    def test_missing_sections_and_schema(self):
        doc = copy.deepcopy(self.base)
        del doc["audio"]
        self.assert_invalid(doc, "missing_section:audio")
        self.assert_invalid(self.mutate("schema", 99), "unsupported_schema")
        self.assert_invalid(self.mutate("device.id", "Bad ID"), "bad_format:device.id")
        self.assert_invalid(self.mutate("device.model_ids", []),
                            "empty_list:device.model_ids")

    def test_memory_and_dtb_validation(self):
        self.assert_invalid(
            self.mutate("memory.kernel_span_addr", 0xE6000000),
            "memory_order")
        self.assert_invalid(
            self.mutate("memory.dtb_span_bytes", 0),
            "range_min:memory.dtb_span_bytes")
        self.assert_invalid(
            self.mutate("dtb.patch_policy", "magic"),
            "bad_option:dtb.patch_policy")
        self.assert_invalid(
            self.mutate("dtb.dtb_filename", "safe.img"),
            "bad_format:dtb.dtb_filename")
        self.assert_invalid(
            self.mutate("dtb.dtb_magic", "0xdeadbeef"),
            "bad_format:dtb.dtb_magic")
        self.assert_invalid(
            self.mutate("dtb.require_bootargs_cpu_limit", "yes"),
            "type_bool:dtb.require_bootargs_cpu_limit")

    def test_input_and_power_validation(self):
        self.assert_invalid(
            self.mutate("input.touch_device_names", ["gpio-keys"]),
            "input_conflict")
        self.assert_invalid(
            self.mutate("input.clock_domain", "CLOCK_REALTIME"),
            "bad_option:input.clock_domain")
        self.assert_invalid(
            self.mutate("input.pen_axes", ["ABS_Z"]),
            "bad_option:input.pen_axes")
        self.assert_invalid(
            self.mutate("power.screen_off_mode", "dpms-old"),
            "default_not_in_modes:power")
        self.assert_invalid(
            self.mutate("power.powerkey_log", "relative/path"),
            "bad_format:power.powerkey_log")
        self.assert_invalid(
            self.mutate("power.s2idle.helper", "no-slash"),
            "bad_format:power.s2idle.helper")

    def test_audio_thermal_and_timer_validation(self):
        self.assert_invalid(
            self.mutate("audio.controls",
                        [{"name": "A", "value": "on"},
                         {"name": "A", "value": "off"}]),
            "duplicate_audio_control:A")
        self.assert_invalid(
            self.mutate("audio.rate", 0), "range_min:audio.rate")
        self.assert_invalid(
            self.mutate("thermal.critical_c", 80.0),
            "thermal_threshold_order")
        doc = copy.deepcopy(self.base)
        doc["thermal"]["warning_c"] = 20.0
        doc["thermal"]["hysteresis_c"] = 25.0
        self.assert_invalid(doc, "thermal_hysteresis_range")
        doc = copy.deepcopy(self.base)
        doc["orchestrator"]["timers"]["cutoff"] = 2000
        self.assert_invalid(doc, "timer_order:orchestrator.timers")
        self.assert_invalid(
            self.mutate("orchestrator.preflight.required_passed", 3),
            "required_passed_mismatch")
        self.assert_invalid(
            self.mutate("orchestrator.preflight.required_checks", ["bogus"]),
            "unknown_check:orchestrator.preflight.required_checks")

    def test_storage_and_bt8m_validation(self):
        self.assert_invalid(
            self.mutate("orchestrator.storage.carrier_bytes", 4096),
            "carrier_geometry")
        self.assert_invalid(
            self.mutate("orchestrator.kgsl.ledger_ko_sha256", "not-hex"),
            "bad_format:orchestrator.kgsl.ledger_ko_sha256")
        self.assert_invalid(
            self.mutate("bt8m.expected_count", 0),
            "range_min:bt8m.expected_count")


class ProfileCliTest(unittest.TestCase):
    def test_module_cli_valid_and_invalid(self):
        proc = subprocess.run(
            [sys.executable, "-B", "-m", "core.profile", str(REFERENCE)],
            cwd=str(ROOT), capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["device_id"], "vivo-pad6-pro-sm8850")
        bad = subprocess.run(
            [sys.executable, "-B", "-m", "core.profile",
             str(ROOT / "devices" / "missing.yaml")],
            cwd=str(ROOT), capture_output=True, text=True, timeout=30)
        self.assertEqual(bad.returncode, 2)
        self.assertIn("profile invalid", bad.stderr)


if __name__ == "__main__":
    unittest.main()
