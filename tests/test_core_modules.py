"""Offline unit tests for the device-agnostic core, tools and device helpers."""
from __future__ import annotations

import contextlib
import copy
import gzip
import hashlib
import importlib.util
import io
import json
import os
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import types
import unittest
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.profile import DeviceProfile, load_profile  # noqa: E402
from core.orchestrator import (  # noqa: E402
    gates, initrd, preflight, receipts, runner, storage, sysio,
)
from core.power import (  # noqa: E402
    input_events, powerkey_screen_fix as pk, touch_inhibit_fix as ti,
)
from core.thermal import (  # noqa: E402
    dynfreq, thermal_guard_fix as tg,
)
from core.audio import pw_agm_mic_bridge as audio  # noqa: E402
from core.handoff import teardown_return_fix as handoff  # noqa: E402
from core.desktop import pen_res_fix  # noqa: E402

REF_PATH = ROOT / "devices" / "vivo-pad6-pro-sm8850" / "device.yaml"
TPL_PATH = ROOT / "devices" / "_template-qcom-gki" / "device.yaml"
HEALTH_PATH = ROOT / "core" / "desktop" / "baremetal-health-check.py"
KGSL_PATH = ROOT / "devices" / "vivo-pad6-pro-sm8850" / "kgsl_dtb.py"
LEDGER_PATH = ROOT / "devices" / "vivo-pad6-pro-sm8850" / "ledger_parser.py"
DECODE_PATH = ROOT / "tools" / "diagnostics" / "decode_pstore.py"
OTA_PATH = ROOT / "tools" / "ota_calibrate" / "calibrate_ota.py"

BOOT_ID = "11111111-2222-3333-4444-555555555555"
INIT_BYTES = b"#!/bin/sh\necho baremetal-init\n"
BOOTSTRAP_BYTES = b"#!/bin/sh\necho local-bootstrap\n"


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def small_profile():
    ref = load_profile(REF_PATH)
    doc = copy.deepcopy(ref.to_dict())
    store = doc["orchestrator"]["storage"]
    store.update({
        "carrier_bytes": 65536,
        "guard_bytes": 4096,
        "payload_offset": 4096,
        "image_size": 16384,
        "sector_bytes": 4096,
        "max_fiemap_extents": 64,
        "package_member_prefix": "bml-package",
    })
    return DeviceProfile.from_dict(doc, source="<small-profile>")


def make_package(directory):
    pins = {
        "original-init": hashlib.sha256(INIT_BYTES).hexdigest(),
        "original-safe-return-android":
            hashlib.sha256(b"safe-return-payload").hexdigest(),
    }
    pins_bytes = (json.dumps(pins, sort_keys=True, indent=2) + "\n").encode()
    path = Path(directory) / "release.tar"
    with tarfile.open(str(path), "w") as archive:
        info = tarfile.TarInfo("bml-package/PACKAGE-PINS.json")
        info.size = len(pins_bytes)
        archive.addfile(info, io.BytesIO(pins_bytes))
        other = b"text payload\n"
        info2 = tarfile.TarInfo("bml-package/README.txt")
        info2.size = len(other)
        archive.addfile(info2, io.BytesIO(other))
    return path, pins_bytes


def make_descriptor(profile, package_path, run_marker="run1"):
    config = storage.storage_config(profile)
    identity = storage.package_identity(package_path, config)
    extents = [{
        "logical": 0, "physical": 0x100000,
        "length": config["carrier_bytes"], "flags": 0,
    }]
    prefix = hashlib.sha256(
        storage.build_guard("prefix", config["guard_bytes"],
                            config["guard_prefix"])).hexdigest()
    suffix = hashlib.sha256(
        storage.build_guard("suffix", config["guard_bytes"],
                            config["guard_prefix"])).hexdigest()
    geometry_sha = hashlib.sha256(b"geometry").hexdigest()
    descriptor = storage.build_carrier_descriptor(
        run_marker, identity["bytes"], identity["sha256"],
        identity["pins_sha256"], geometry_sha, extents, prefix, suffix,
        config)
    return descriptor, identity


def pad4(data):
    return data + b"\x00" * ((4 - (len(data) % 4)) % 4)


def build_fdt(initrd_start, initrd_end, bootargs=b"console=ttyMSM0 maxcpus=6"):
    strings = b""
    offsets = {}
    for name in ("linux,initrd-start", "linux,initrd-end", "bootargs"):
        offsets[name] = len(strings)
        strings += name.encode("ascii") + b"\x00"

    def begin(name):
        return struct.pack(">I", 1) + pad4(name.encode("ascii") + b"\x00")

    def end_node():
        return struct.pack(">I", 2)

    def prop(name, data):
        return (struct.pack(">III", 3, len(data), offsets[name])
                + pad4(data))

    struct_block = b"".join([
        begin(""),
        begin("chosen"),
        prop("linux,initrd-start", initrd_start.to_bytes(4, "big")),
        prop("linux,initrd-end", initrd_end.to_bytes(4, "big")),
        prop("bootargs", bootargs + b"\x00"),
        end_node(),
        end_node(),
        struct.pack(">I", 9),
    ])
    off_rsvmap = 40
    off_struct = off_rsvmap + 16
    off_strings = off_struct + len(struct_block)
    total = off_strings + len(strings)
    header = struct.pack(
        ">10I", 0xD00DFEED, total, off_struct, off_strings, off_rsvmap,
        17, 16, 0, len(strings), len(struct_block))
    return header + b"\x00" * 16 + struct_block + strings


def raw_deflate(data):
    obj = zlib.compressobj(9, zlib.DEFLATED, -15)
    return obj.compress(data) + obj.flush()


def stock_commands(profile, overrides):
    cfg = profile.require("orchestrator.preflight")
    model = overrides.get("model", cfg["expected_models"][0])
    device = overrides.get("device", cfg["expected_devices"][0])
    route = overrides.get("route", cfg["root_routes"][0])
    attr = overrides.get("attr", cfg["selinux_context"] + "\n")
    boot_id = overrides.get("boot_id", BOOT_ID)
    files = {
        "/proc/self/attr/current": attr,
        "/proc/sys/kernel/panic_on_oops":
            overrides.get("panic", "1") + "\n",
        "/proc/sys/kernel/tainted":
            overrides.get("tainted", cfg["expected_tainted"]) + "\n",
        cfg["kgsl_runtime_path"]:
            overrides.get("kgsl_rt", cfg["kgsl_runtime_allowed"][1]) + "\n",
        cfg.get("kgsl_power_control_path",
                "/sys/class/kgsl/kgsl-3d0/power/control"): "auto\n",
        "/sys/devices/system/cpu/online":
            overrides.get("cpu", cfg["expected_cpu_online"]) + "\n",
        "/proc/modules": overrides.get("modules", ""),
        "/proc/sys/kernel/random/boot_id": boot_id + "\n",
        "/proc/uptime": "215.92 700.00\n",
        "/sys/class/rtc/rtc0/wakealarm": overrides.get("wakealarm", ""),
    }
    commands = {
        ("getprop", "ro.product.model"): model,
        ("getprop", "ro.product.device"): device,
        ("getprop", "ro.boot.flash.locked"): overrides.get("locked", "1"),
        ("getprop", "ro.boot.slot_suffix"):
            overrides.get("slot", cfg["expected_slot"]),
        ("getprop", "ro.boot.verifiedbootstate"):
            overrides.get("avb", "green"),
        ("getprop", "sys.boot_completed"): "1",
        ("getprop", "ro.boot.bootreason"): "reboot",
        ("getenforce",): overrides.get("enforcing", "Enforcing"),
        ("id",): ("uid=0(root) gid=0(root) groups=0(root) "
                  "context=" + overrides.get(
                      "id_context", cfg["selinux_context"])),
        ("settings", "get", "global", "bluetooth_on"):
            overrides.get("bt", "0"),
        ("dumpsys", "power"): "mWakefulness=Asleep\n",
        ("dumpsys", "battery"): (
            "level: %s\ntemperature: %s\nstatus: 2\nvoltage: 4125\n" % (
                overrides.get("level", 72), overrides.get("temp", 141))),
    }
    return sysio.FakeSystem(files=files, commands=commands, root_route=route)


class GatesTest(unittest.TestCase):
    def setUp(self):
        self.profile = load_profile(REF_PATH)
        self.boot_sha = "a" * 16
        self.report = {
            "spans": {
                "kernel": "0xe2400000", "initrd": "0xe4c20000",
                "dtb": "0xe5473000", "aux": "0xe5556000",
            },
            "tables": {"used": "5", "blocks": "24", "leaves": "939"},
            "published": "448", "entry_checks_pass": True,
            "entry_checks_rc": 23130, "result": "prep-checks-ok",
            "install_rc": "23130", "native_jump_attempted": False,
            "module_present_after": "ABSENT",
            "post_boot_sha16": self.boot_sha,
        }

    def test_golden_report_passes_with_profile_policy(self):
        checks = gates.validate_prepare_report(
            copy.deepcopy(self.report), expected_boot_sha16=self.boot_sha,
            profile=self.profile)
        self.assertTrue(all(checks.values()))
        result = gates.evaluate_prepare_report(
            copy.deepcopy(self.report), expected_boot_sha16=self.boot_sha,
            profile=self.profile)
        self.assertEqual((result["ok"], result["failed"]), (True, []))

    def test_each_gate_and_cleanup_fails_closed(self):
        cases = (
            ("kernel_first",
             lambda d: d["spans"].__setitem__("kernel", "0xe5473000")),
            ("initrd_layout",
             lambda d: d["spans"].__setitem__("initrd", "0xe5473001")),
            ("tables", lambda d: d["tables"].__setitem__("used", "4")),
            ("published", lambda d: d.__setitem__("published", "447")),
            ("entry_checks",
             lambda d: d.__setitem__("entry_checks_pass", False)),
            ("result", lambda d: d.__setitem__("result", "hung")),
            ("install_rc", lambda d: d.__setitem__("install_rc", "0")),
            ("prior_jump",
             lambda d: d.__setitem__("native_jump_attempted", True)),
            ("cleanup",
             lambda d: d.__setitem__("module_present_after", "PRESENT")),
            ("same_boot",
             lambda d: d.__setitem__("post_boot_sha16", "0" * 16)),
        )
        for name, mutate in cases:
            with self.subTest(gate=name):
                doc = copy.deepcopy(self.report)
                mutate(doc)
                result = gates.evaluate_prepare_report(
                    doc, expected_boot_sha16=self.boot_sha,
                    profile=self.profile)
                self.assertFalse(result["ok"])
                self.assertIn(name, result["failed"])
                with self.assertRaises(gates.GateError) as caught:
                    gates.validate_prepare_report(
                        doc, expected_boot_sha16=self.boot_sha,
                        profile=self.profile)
                self.assertEqual(caught.exception.reason, name)

    def test_malformed_reports_never_raise(self):
        self.assertEqual(gates.evaluate_prepare_report(None)["failed"],
                         ["report_not_object"])
        doc = copy.deepcopy(self.report)
        del doc["spans"]["dtb"]
        result = gates.evaluate_prepare_report(doc, profile=self.profile)
        self.assertFalse(result["ok"])
        self.assertIn("missing_span:dtb", result["failed"])
        bad = copy.deepcopy(self.report)
        bad["spans"]["kernel"] = True
        self.assertIn("malformed_span:kernel",
                      gates.evaluate_prepare_report(bad)["failed"])
        bad = copy.deepcopy(self.report)
        bad["tables"] = []
        self.assertIn("missing_tables_used",
                      gates.evaluate_prepare_report(bad)["failed"])


class ReceiptsTest(unittest.TestCase):
    def setUp(self):
        self.profile = load_profile(REF_PATH)
        self.inputs = {key: hashlib.sha256(key.encode()).hexdigest()
                       for key in receipts.INPUT_KEYS}

    def test_approval_binding_expiry_and_redaction(self):
        approval = receipts.make_approval(
            "run1", "a" * 16, self.inputs, 1000.0, 50.0, lifetime=60.0,
            timers=self.profile.timers)
        ok = receipts.verify_approval(
            approval, "a" * 16, self.inputs, 1020.0, 70.0,
            timers=self.profile.timers)
        self.assertEqual((ok["age_s"], ok["remaining_s"]), (20.0, 40.0))
        changed = dict(self.inputs)
        changed["prepare_report_sha256"] = "b" * 64
        cases = (
            ("approval_expired",
             (approval, "a" * 16, self.inputs, 1061.0, 111.0)),
            ("approval_boot_changed",
             (approval, "0" * 16, self.inputs, 1020.0, 70.0)),
            ("approval_input_changed:",
             (approval, "a" * 16, changed, 1020.0, 70.0)),
            ("approval_clock_reversed",
             (approval, "a" * 16, self.inputs, 1000.0, 49.0)),
        )
        for reason, args in cases:
            with self.subTest(reason=reason):
                with self.assertRaises(receipts.ApprovalError) as caught:
                    receipts.verify_approval(
                        *args, timers=self.profile.timers)
                self.assertTrue(caught.exception.reason.startswith(reason))
        synthetic_mac = ":".join(["aa", "bb", "cc", "dd", "ee", "ff"])
        synthetic_key = "sk-" + "A" * 20
        clean = receipts.redact_value({
            "boot_id": BOOT_ID,
            "serial": "DEMO",
            "note": "mac=" + synthetic_mac + " key=" + synthetic_key,
            "sha256": "c" * 64,
        })
        self.assertEqual(clean["boot_id"], "[REDACTED]")
        self.assertEqual(clean["serial"], "[REDACTED]")
        self.assertIn("[MAC-REDACTED]", clean["note"])
        self.assertIn("[KEY-REDACTED]", clean["note"])
        self.assertEqual(clean["sha256"], "c" * 64)

    def test_owner_lock_and_sanitized_receipt_store(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            lock = receipts.OwnerLock(temp / "owner.lock")
            lock.acquire()
            with self.assertRaises(receipts.LockHeldError):
                receipts.OwnerLock(temp / "owner.lock").acquire()
            lock.release()
            store = receipts.ReceiptStore(temp / "run")
            written = store.write_json("state.json",
                                       {"boot_id": BOOT_ID, "ok": True})
            self.assertEqual(written["boot_id"], "[REDACTED]")
            read_back = store.read_json("state.json")
            self.assertEqual(read_back["boot_id"], "[REDACTED]")
            store.append_event("event", {"serial": "DEMO", "value": 3})
            events = store.read_events()
            self.assertEqual(events[0]["serial"], "[REDACTED]")
            self.assertIsNone(store.read_json("missing.json", required=False))
            with self.assertRaises(receipts.ReceiptError):
                store.read_json("missing.json")


class PreflightTest(unittest.TestCase):
    def test_positive_reference_and_template(self):
        for path in (REF_PATH, TPL_PATH):
            profile = load_profile(path)
            system = stock_commands(profile, {})
            report = preflight.run_preflight(system, profile)
            self.assertTrue(report["ok"], report.get("missing"))
            self.assertEqual(report["missing"], [])
            self.assertEqual(report["passed_required"],
                             report["required_total"])
            self.assertIs(preflight.assert_preflight_ok(report, profile),
                          report)
            self.assertEqual(
                report["boot_sha16"],
                preflight.boot_sha16_from_id(BOOT_ID))
            expected_sha16 = hashlib.sha256(
                BOOT_ID.encode("utf-8")).hexdigest()[:16]
            self.assertEqual(report["boot_sha16"], expected_sha16)
            for raw_boot_id in (BOOT_ID, BOOT_ID + "\n",
                                "  " + BOOT_ID + "\r\n"):
                self.assertEqual(
                    preflight.boot_sha16_from_id(raw_boot_id),
                    expected_sha16)
            self.assertEqual(preflight.boot_sha16_from_id("   \n"), "")

    def test_each_stock_invariant_fails_closed(self):
        profile = load_profile(REF_PATH)
        cases = (
            ("wrong_model", {"model": "OTHER", "device": "OTHER"},
             "intended_model"),
            ("permissive", {"enforcing": "Permissive"}, "enforcing"),
            ("panic_zero", {"panic": "0"}, "panic_on_oops_1"),
            ("bt_on", {"bt": "1"}, "bluetooth_on_0"),
            ("low_battery", {"level": 10}, "battery_level_ok"),
            ("bad_temp", {"temp": 500}, "battery_level_ok"),
            ("project_module", {"modules": "stagec 1 0 - Live 0x0\n"},
             "modules_0"),
            ("locked_off", {"locked": "0"}, "locked_1"),
            ("avb_orange", {"avb": "orange"}, "avb_green"),
            ("not_root", {"route": "none"}, "su_route"),
            ("wrong_context", {"attr": "u:r:shell:s0\n",
                               "id_context": "u:r:shell:s0"},
             "selinux_context"),
            ("slot_other", {"slot": "_a"}, "slot_expected"),
            ("cpu_other", {"cpu": "0-5"}, "cpus_expected"),
            ("tainted_other", {"tainted": "0"}, "tainted_expected"),
            ("kgsl_absent", {"kgsl_rt": "ABSENT"}, "kgsl_present"),
            ("kgsl_bad_runtime", {"kgsl_rt": "suspending"},
             "kgsl_runtime_allowed"),
            ("wakealarm_set", {"wakealarm": "12345"}, "wakealarm_empty"),
        )
        for name, overrides, check in cases:
            with self.subTest(case=name):
                system = stock_commands(profile, overrides)
                report = preflight.run_preflight(system, profile)
                self.assertFalse(report["ok"])
                self.assertFalse(report["checks"][check])
                with self.assertRaises(preflight.PreflightError):
                    preflight.assert_preflight_ok(report, profile)
        with self.assertRaises(preflight.PreflightError):
            preflight.run_preflight(stock_commands(profile, {}), None)


class StorageTest(unittest.TestCase):
    def setUp(self):
        self.profile = small_profile()
        self.config = storage.storage_config(self.profile)

    def test_guard_fiemap_extent_and_overlap_checks(self):
        guard = storage.build_guard("prefix", 4096, "BML-NOPC-GUARD-")
        self.assertEqual(len(guard), 4096)
        self.assertTrue(guard.startswith(b"BML-NOPC-GUARD-PREFIX-v1\n"))
        self.assertEqual(guard, storage.build_guard(
            "prefix", 4096, "BML-NOPC-GUARD-"))
        with self.assertRaises(storage.StorageError):
            storage.build_guard("middle", 4096)
        text = ("0 0000000000000000 0000000000100000 "
                "0000000000001000 00000000\n")
        rows = storage.parse_fiemap(text)
        self.assertEqual(rows[0]["physical"], 0x100000)
        self.assertEqual(rows[0]["length"], 0x1000)
        self.assertEqual(storage.validate_extents(
            rows, 0x1000, 0x200000)["ok"], True)
        with self.assertRaises(storage.StorageError):
            storage.parse_fiemap("")
        with self.assertRaises(storage.StorageError):
            storage.validate_extents(rows, 0x2000, 0x200000)
        with self.assertRaises(storage.StorageError):
            storage.validate_extents(
                [{"logical": 0, "physical": 0x100000,
                  "length": 0x1000, "flags": 0x8}], 0x1000, 0x200000)
        with self.assertRaises(storage.StorageError):
            storage.validate_extents(
                [{"logical": 0, "physical": 1, "length": 0x1000,
                  "flags": 0}], 0x1000, 0x200000)
        other = [{"logical": 0, "physical": 0x100800, "length": 0x1000,
                  "flags": 0}]
        overlap = storage.physical_overlap_bytes(rows, other)
        self.assertEqual(overlap, 0x800)
        with self.assertRaises(storage.StorageError):
            storage.assert_no_physical_overlap(rows, other)
        self.assertEqual(storage.assert_no_physical_overlap(rows, [])[
            "overlap_bytes"], 0)
        split = [
            {"logical": 0, "physical": 0x1000, "length": 4, "flags": 0},
            {"logical": 4, "physical": 0x2000, "length": 4, "flags": 0},
        ]
        memory = bytearray(0x2010)
        memory[0x1000:0x1004] = b"ABCD"
        memory[0x2000:0x2004] = b"EFGH"
        reader = lambda off, n: bytes(memory[off:off + n])
        self.assertEqual(storage.read_logical_range(
            split, 2, 4, reader, 8), b"CDEF")
        self.assertEqual(storage.hash_logical_range(
            split, 0, 8, reader, 8),
            hashlib.sha256(b"ABCDEFGH").hexdigest())

    def test_carrier_build_provision_and_verify(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            package, _pins = make_package(temp)
            identity = storage.package_identity(package, self.config)
            built = storage.build_carrier_bytes(package, self.config)
            self.assertEqual(len(built["blob"]),
                             self.config["carrier_bytes"])
            descriptor, _identity = make_descriptor(
                self.profile, package)
            carrier_file = temp / "carrier.img"
            carrier_file.write_bytes(built["blob"])
            verified = storage.verify_carrier_file(
                descriptor, carrier_file, self.profile)
            self.assertTrue(verified["ok"])
            self.assertEqual(verified["payload_sha256"],
                             identity["sha256"])
            tampered = bytearray(built["blob"])
            tampered[self.config["payload_offset"]] ^= 0xFF
            bad_file = temp / "tampered.img"
            bad_file.write_bytes(bytes(tampered))
            with self.assertRaises(storage.StorageError):
                storage.verify_carrier_file(
                    descriptor, bad_file, self.profile)
            bad_descriptor = dict(descriptor)
            bad_descriptor["kind"] = "wrong-kind"
            with self.assertRaises(storage.StorageError):
                storage.validate_carrier_descriptor(
                    bad_descriptor, self.config)
            fake = sysio.FakeSystem()
            system_carrier = "/data/test/carrier.img"
            system_descriptor = "/data/test/carrier.json"
            extents = [{
                "logical": 0, "physical": 0x200000,
                "length": self.config["carrier_bytes"], "flags": 0,
            }]
            provisioned = storage.provision_carrier(
                package, system_carrier, system_descriptor, fake,
                self.profile, extents, "run2",
                partition_size=0x4000000)
            self.assertTrue(provisioned["ok"])
            self.assertIn(system_carrier, fake.writes)
            self.assertIn(system_descriptor, fake.writes)
            saved_descriptor = json.loads(
                fake.files[system_descriptor].decode("utf-8"))
            self.assertTrue(storage.validate_carrier_descriptor(
                saved_descriptor, self.config)["ok"])


class InitrdTest(unittest.TestCase):
    def setUp(self):
        self.profile = small_profile()
        self.temp = tempfile.TemporaryDirectory()
        self.temp_path = Path(self.temp.name)
        self.package, self.pins_bytes = make_package(self.temp_path)
        self.descriptor, self.identity = make_descriptor(
            self.profile, self.package)
        self.init_sha = hashlib.sha256(INIT_BYTES).hexdigest()
        prepared = {key: hashlib.sha256(key.encode()).hexdigest()
                    for key in initrd.PREPARED_KEYS}
        self.seed = initrd.generate_launch_seed(
            self.descriptor, 1700000000, prepared, {"ok": True},
            self.pins_bytes, self.init_sha, self.profile)
        self.template = self.temp_path / "template.cpio.gz"
        rows = [("init", INIT_BYTES, initrd._file_fields(0o755))]
        raw = initrd.pack_newc_rows(rows)
        self.template.write_bytes(
            gzip.compress(raw, compresslevel=9, mtime=0))

    def tearDown(self):
        self.temp.cleanup()

    def test_newc_gzip_roundtrip_and_forbidden_member(self):
        rows, _raw = initrd.unpack_newc_gzip(
            self.template, profile=self.profile)
        self.assertEqual([row[0] for row in rows], ["init"])
        self.assertEqual(rows[0][1], INIT_BYTES)
        rebuilt = initrd.pack_newc_rows(rows)
        again, _ = initrd.unpack_newc(rebuilt)
        self.assertEqual(again[0][1], INIT_BYTES)
        bad_rows = rows + [
            ("usr/bin/python3.14", b"x", initrd._file_fields(0o644))]
        with self.assertRaises(initrd.InitrdError) as caught:
            initrd.validate_forbidden_members(bad_rows, self.profile)
        self.assertIn("forbidden_member_present", caught.exception.reason)
        with self.assertRaises(initrd.InitrdError):
            initrd.unpack_newc_gzip_bytes(b"not gzip", profile=self.profile)

    def test_launch_seed_and_daily_initrd_readback(self):
        initrd.validate_launch_seed(
            self.seed, self.profile, self.descriptor)
        bad = copy.deepcopy(self.seed)
        bad["manual_return"] = False
        with self.assertRaises(initrd.InitrdError):
            initrd.validate_launch_seed(bad, self.profile)
        output = self.temp_path / "daily.cpio.gz"
        summary = initrd.build_daily_initrd(
            self.template, self.descriptor, self.seed, output,
            self.profile, local_bootstrap_sh=BOOTSTRAP_BYTES,
            init_override=INIT_BYTES)
        self.assertTrue(summary["ok"])
        self.assertIn("nopc/local-bootstrap.sh", summary["nopc_members"])
        self.assertIn("nopc/launch-seed.json", summary["nopc_members"])
        rows, _raw = initrd.unpack_newc_gzip(
            output, profile=self.profile)
        names = {name for name, _data, _fields in rows}
        self.assertIn("nopc/carrier.json", names)
        self.assertIn("nopc/READY", names)
        self.assertNotIn(self.profile.require("orchestrator.initrd.diag_obs_member"),
                         names)
        diag_output = self.temp_path / "daily-diag.cpio.gz"
        diag_summary = initrd.build_daily_initrd(
            self.template, self.descriptor, self.seed, diag_output,
            self.profile, local_bootstrap_sh=BOOTSTRAP_BYTES,
            init_override=INIT_BYTES, diag_obs=True)
        self.assertTrue(diag_summary["ok"])
        with self.assertRaises(initrd.InitrdError):
            initrd.build_daily_initrd(
                self.template, self.descriptor, self.seed,
                self.temp_path / "bad.cpio.gz", self.profile,
                local_bootstrap_sh=BOOTSTRAP_BYTES,
                init_override=INIT_BYTES + b"extra\n")


class RunnerTest(unittest.TestCase):
    def setUp(self):
        self.profile = load_profile(REF_PATH)
        self.system = stock_commands(self.profile, {})
        self.boot_sha = preflight.current_boot_sha16(self.system)
        self.report = {
            "spans": {
                "kernel": "0xe2400000", "initrd": "0xe4c20000",
                "dtb": "0xe5473000",
            },
            "tables": {"used": "5"},
            "published": "448", "entry_checks_pass": True,
            "result": "prep-checks-ok", "install_rc": "23130",
            "native_jump_attempted": False,
            "module_present_after": "ABSENT",
            "post_boot_sha16": self.boot_sha,
        }

    def real_digests(self, overrides=None):
        extra = {
            key: hashlib.sha256(("real-" + key).encode()).hexdigest()
            for key in receipts.INPUT_KEYS
            if key != "prepare_report_sha256"
        }
        if overrides:
            extra.update(overrides)
        return runner.compute_input_digests(
            self.profile, self.report, extra)

    def test_dry_run_plan_has_zero_device_actions(self):
        plan = runner.dry_run(self.profile, run_id="run-x")
        self.assertTrue(plan["ok"])
        self.assertEqual(plan["device_actions"], 0)
        self.assertEqual(plan["mode"], "dry-run")
        self.assertEqual(plan["gates"]["expected_tables_used"], 5)
        with tempfile.TemporaryDirectory() as temp_dir:
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = runner.main(["--profile", str(REF_PATH), "--dry-run",
                                    "--json"])
            self.assertEqual(code, 0)
            self.assertTrue(json.loads(output.getvalue())["ok"])

    def test_stage_only_writes_sanitized_receipts(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            result = runner.stage_only(
                self.system, self.profile, self.report, self.boot_sha,
                temp_dir, run_id="run-ok", now_wall=1000.0,
                now_mono=2000.0)
            self.assertTrue(result["ok"])
            self.assertEqual(result["device_actions"], 0)
            self.assertFalse(result["execution_ready"])
            expected_missing = [
                k for k in receipts.INPUT_KEYS if k != "prepare_report_sha256"
            ]
            self.assertEqual(result["missing_real_digests"], expected_missing)
            self.assertTrue((Path(temp_dir) / "runs" / "run-ok"
                             / "preflight.json").is_file())
            report_path = (Path(temp_dir) / "runs" / "run-ok"
                           / "stage-report.json")
            self.assertTrue(report_path.is_file())
            saved_report = json.loads(
                report_path.read_text(encoding="utf-8"))
            self.assertFalse(saved_report["execution_ready"])
            self.assertEqual(
                saved_report["missing_real_digests"], expected_missing)
            active = receipts.read_active_run(temp_dir)
            self.assertEqual(active["run_id"], "run-ok")
            self.assertEqual(active["device_actions"], 0)
            self.assertFalse(active["execution_ready"])
            self.assertEqual(
                active["missing_real_digests"], expected_missing)
            self.assertEqual(self.system.writes, [])

    def test_stage_only_real_digests_are_execution_ready(self):
        digests = self.real_digests()
        self.assertEqual(digests["prepare_report_sha256"],
                         runner._canonical_report_sha(self.report))
        placeholder = runner.compute_input_digests(
            self.profile, self.report)
        for key in ("carrier_sha256", "dtb_sha256", "initrd_sha256"):
            self.assertNotEqual(digests[key], placeholder[key])
        with tempfile.TemporaryDirectory() as temp_dir:
            result = runner.stage_only(
                self.system, self.profile, self.report, self.boot_sha,
                temp_dir, run_id="run-ready", now_wall=1000.0,
                now_mono=2000.0, input_digests=digests)
            self.assertTrue(result["ok"])
            self.assertTrue(result["execution_ready"])
            self.assertEqual(result["missing_real_digests"], [])
            active = receipts.read_active_run(temp_dir)
            self.assertTrue(active["execution_ready"])
            self.assertEqual(active["missing_real_digests"], [])
            saved_report = json.loads(
                (Path(temp_dir) / "runs" / "run-ready"
                 / "stage-report.json").read_text(encoding="utf-8"))
            self.assertTrue(saved_report["execution_ready"])
            self.assertEqual(saved_report["missing_real_digests"], [])

    def test_stage_only_rejects_placeholder_or_invalid_real_digests(self):
        placeholder = runner.compute_input_digests(
            self.profile, self.report)
        cases = (
            ("carrier_missing", "carrier_sha256", None),
            ("carrier_empty", "carrier_sha256", ""),
            ("carrier_malformed", "carrier_sha256", "abc"),
            ("carrier_placeholder", "carrier_sha256",
             placeholder["carrier_sha256"]),
            ("carrier_all_zeros", "carrier_sha256", "0" * 64),
            ("dtb_placeholder", "dtb_sha256", placeholder["dtb_sha256"]),
            ("dtb_all_f", "dtb_sha256", "f" * 64),
            ("dtb_short", "dtb_sha256", "a" * 63),
            ("initrd_non_hex", "initrd_sha256", "g" * 64),
            ("prepare_mismatch", "prepare_report_sha256", "f" * 64),
        )
        for index, (name, key, bad_value) in enumerate(cases):
            with self.subTest(case=name):
                digests = self.real_digests()
                if bad_value is None:
                    digests.pop(key)
                else:
                    digests[key] = bad_value
                with tempfile.TemporaryDirectory() as temp_dir:
                    result = runner.stage_only(
                        self.system, self.profile, self.report,
                        self.boot_sha, temp_dir,
                        run_id="run-bad-digest-%d" % index,
                        now_wall=1000.0, now_mono=2000.0,
                        input_digests=digests)
                    self.assertTrue(result["ok"])
                    self.assertFalse(result["execution_ready"])
                    self.assertIn(key, result["missing_real_digests"])
                    active = receipts.read_active_run(temp_dir)
                    self.assertFalse(active["execution_ready"])
                    self.assertIn(key, active["missing_real_digests"])

    def test_stage_only_accepts_computed_with_extra_bytes_and_rejects_bad_input(self):
        extra = {
            key: ("real-bytes-" + key).encode()
            for key in receipts.INPUT_KEYS
            if key != "prepare_report_sha256"
        }
        extra["prepare_report_sha256"] = "0" * 64
        extra["unknown_key"] = "1" * 64
        digests = runner.compute_input_digests(
            self.profile, self.report, extra)
        self.assertEqual(digests["prepare_report_sha256"],
                         runner._canonical_report_sha(self.report))
        self.assertNotIn("unknown_key", digests)
        self.assertEqual(set(digests), set(receipts.INPUT_KEYS))
        with tempfile.TemporaryDirectory() as temp_dir:
            result = runner.stage_only(
                self.system, self.profile, self.report, self.boot_sha,
                temp_dir, run_id="run-ready-2", now_wall=1000.0,
                now_mono=2000.0, input_digests=digests)
            self.assertTrue(result["ok"])
            self.assertTrue(result["execution_ready"])
            self.assertEqual(result["missing_real_digests"], [])

    def test_stage_only_refuses_bad_gate_and_bad_preflight(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            bad_report = copy.deepcopy(self.report)
            bad_report["tables"]["used"] = "4"
            with self.assertRaises(runner.RunnerError) as caught:
                runner.stage_only(
                    self.system, self.profile, bad_report, self.boot_sha,
                    temp_dir, run_id="run-bad")
            self.assertEqual(caught.exception.reason, "four_gate_failed")
            bad_system = stock_commands(
                self.profile, {"enforcing": "Permissive"})
            with self.assertRaises(runner.RunnerError) as caught:
                runner.stage_only(
                    bad_system, self.profile, self.report, self.boot_sha,
                    temp_dir, run_id="run-bad2")
            self.assertEqual(caught.exception.reason, "preflight_failed")


class PowerTest(unittest.TestCase):
    def setUp(self):
        self.profile = load_profile(REF_PATH)
        pk.configure_from_profile(self.profile)
        ti.configure_from_profile(self.profile)

    def test_touch_device_discovery_and_inhibitor_lifecycle(self):
        proc_text = (
            'I: Bus=0019 Vendor=0000\n'
            'N: Name="vivo_ts"\n'
            'H: Handlers=event3 evdev\n\n'
            'I: Bus=0019 Vendor=0000\n'
            'N: Name="gpio-keys"\n'
            'H: Handlers=event0 evdev\n\n'
            'I: Bus=0019 Vendor=0000\n'
            'N: Name="vivo_ts_pen"\n'
            'H: Handlers=event7 evdev\n')
        nodes = ti.parse_input_devices(proc_text)
        self.assertEqual(nodes,
                         ["/dev/input/event3", "/dev/input/event7"])
        self.assertEqual(ti.parse_input_devices(proc_text, allowlist=[]), [])
        self.assertEqual([], ti.discover_touch_nodes(
            proc_devices=Path("missing"), dev_root="/dev/input"))
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            proc_file = temp / "devices"
            proc_file.write_text(proc_text, encoding="utf-8")
            self.assertEqual(len(ti.discover_touch_nodes(
                str(proc_file), "/dev/input")), 2)
            handles = []
            ioctl_calls = []

            def opener(path, flags):
                fd = os.open(str(temp / Path(path).name),
                             os.O_RDWR | os.O_CREAT)
                handles.append(fd)
                return fd

            def ioctl(fd, request, arg):
                ioctl_calls.append((fd, request, arg))
                return 0

            owner = ti.TouchInhibitor(opener=opener, ioctl=ioctl)
            status = owner.inhibit(["/dev/input/event3",
                                    "/dev/input/event7"])
            self.assertEqual(status["grabbed"], 2)
            self.assertEqual(owner.grabbed_count, 2)
            self.assertTrue(owner.inhibit(["/dev/input/event3"])[
                "already_active"])
            released = owner.release()
            self.assertTrue(released["ok"])
            self.assertEqual(owner.grabbed_count, 0)
            self.assertEqual(len([c for c in ioctl_calls if c[2] == 1]), 2)
            self.assertEqual(len([c for c in ioctl_calls if c[2] == 0]), 2)
            failing_calls = []

            def failing_ioctl(fd, request, arg):
                failing_calls.append(arg)
                if arg == 1 and len(failing_calls) == 2:
                    raise OSError("grab denied")
                return 0

            failing = ti.TouchInhibitor(opener=opener,
                                        ioctl=failing_ioctl)
            with self.assertRaises(OSError):
                failing.inhibit(["/dev/input/event3", "/dev/input/event7"])
            self.assertEqual(failing.grabbed_count, 0)
            self.assertEqual(failing.last_error, "grab_failed")

    def test_monotonic_power_state_machine_and_cross_source_dedup(self):
        state = pk.PowerState()
        self.assertEqual(state.threshold, 3.0)
        state.feed(1, 1, 116, 1, 10.0)
        self.assertEqual(state.feed(1, 1, 116, 0, 10.1), "toggle")
        # Bounce inside debounce window is suppressed.
        state.feed(1, 1, 116, 1, 10.12)
        self.assertIsNone(state.feed(1, 1, 116, 0, 10.15))
        # Cross-source duplicate cycle inside dedup window is suppressed.
        state2 = pk.PowerState()
        state2.feed(1, 1, 116, 1, 20.0)
        self.assertEqual(state2.feed(1, 1, 116, 0, 20.1), "toggle")
        state2.feed(2, 1, 116, 1, 20.15)
        self.assertIsNone(state2.feed(2, 1, 116, 0, 20.2))
        # Long hold latches safe return and never toggles.
        state3 = pk.PowerState()
        state3.feed(1, 1, 116, 1, 30.0)
        self.assertEqual(state3.feed(1, 1, 116, 0, 33.2),
                         "power_long_press")
        self.assertTrue(state3.long)
        with self.assertRaises(ValueError):
            state3.feed(1, 1, 116, 1, 33.0)
        # SYN_DROPPED drops the interrupted cycle and resyncs with held state.
        state4 = pk.PowerState()
        state4._key_held_probe = lambda fd: True
        state4.feed(1, 1, 116, 1, 40.0)
        self.assertIsNone(state4.feed(1, 0, 3, 0, 40.1))
        self.assertFalse(state4.synchronized)
        self.assertIsNone(state4.feed(1, 0, 0, 0, 40.2))
        self.assertTrue(state4.synchronized)
        self.assertIn(1, state4.down)
        self.assertIsNone(state4.feed(1, 1, 116, 0, 40.3))
        state5 = pk.PowerState()
        state5.feed(1, 1, 116, 1, 50.03)
        with self.assertRaises(ValueError):
            state5.feed(1, 1, 116, 0, 50.0)

    def test_brightness_screen_dpms_and_charger_precheck(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            panel = temp / "panel"
            panel.mkdir()
            (panel / "max_brightness").write_text("4095\n", encoding="ascii")
            (panel / "brightness").write_text("1200\n", encoding="ascii")
            run = temp / "run"
            run.mkdir()
            dpms = temp / "dpms"
            dpms.write_text("Off\n", encoding="ascii")
            screen = pk.BrightnessScreen(panel, run, dpms_path=dpms)
            self.assertEqual(screen.toggle(), 0)
            self.assertEqual((panel / "brightness").read_text().strip(), "0")
            self.assertEqual((run / "saved_brightness").read_text().strip(),
                             "1200")
            self.assertTrue((run / "screen_off").exists())
            self.assertEqual(screen.toggle(), 1200)
            self.assertEqual((panel / "brightness").read_text().strip(),
                             "1200")
            self.assertEqual(dpms.read_text().strip(), "On")
            self.assertFalse((run / "screen_off").exists())
            (run / "saved_brightness").unlink()
            (panel / "brightness").write_text("0\n", encoding="ascii")
            (run / "screen_off").write_text("", encoding="ascii")
            target = screen.wake()
            self.assertEqual(target, min(1800, 4095))
            self.assertEqual(pk.normalize_screen_off_mode(None), "brightness")
            with self.assertRaises(ValueError):
                pk.normalize_screen_off_mode("invalid")
            note_path = temp / "powerkey.log"
            pk._pkey_note("unit_test", path=note_path, target=0,
                          screen_off_mode="brightness",
                          dpms_off_active=False)
            self.assertIn("BML_POWERKEY",
                          note_path.read_text(encoding="ascii"))
            udc = temp / "udc"
            udc.write_text("not attached\n", encoding="ascii")
            online = temp / "online"
            online.write_text("0\n", encoding="ascii")
            self.assertTrue(pk.charger_clearly_unplugged(
                udc_path=udc, online_path=online))
            online.write_text("1\n", encoding="ascii")
            self.assertFalse(pk.charger_clearly_unplugged(
                udc_path=udc, online_path=online))
            online.unlink()
            self.assertTrue(pk.charger_clearly_unplugged(
                udc_path=udc, online_path=online))
            udc.write_text("attached\n", encoding="ascii")
            self.assertFalse(pk.charger_clearly_unplugged(
                udc_path=udc, online_path=online))

    def test_power_key_discovery_and_s2idle_result_missing(self):
        key_words = "%x %x" % (1 << (116 - 64), 0)
        proc_text = (
            'I: Bus=0019 Vendor=0000\n'
            'N: Name="pmic_pwrkey"\n'
            'H: Handlers=event6 evdev\n'
            'B: KEY=%s\n\n'
            'I: Bus=0019 Vendor=0000\n'
            'N: Name="gpio-keys"\n'
            'H: Handlers=event0 evdev\n'
            'B: KEY=%s\n') % (key_words, key_words)
        rows = input_events.discover_key_events(proc_text, (116,))
        self.assertEqual(len(rows), 2)
        with tempfile.TemporaryDirectory() as temp_dir:
            proc_file = Path(temp_dir) / "devices"
            proc_file.write_text(proc_text, encoding="utf-8")
            found = pk.discover_power_keys(proc_file)
            self.assertTrue(found)
            self.assertEqual(found[0]["name"], "pmic_pwrkey")
            self.assertEqual(found[0]["key_code"], 116)
        control = pk.S2IdleControl(
            helper=Path(tempfile.gettempdir()) / "missing-helper",
            lock_dir=Path(tempfile.gettempdir()) / "missing-lock",
            udc_path=Path(tempfile.gettempdir()) / "missing-udc",
            online_path=Path(tempfile.gettempdir()) / "missing-online")
        self.assertEqual(control.should_sleep(),
                         (False, "helper_missing"))
        self.assertFalse(control.is_busy())


class ThermalTest(unittest.TestCase):
    def setUp(self):
        self.profile = load_profile(REF_PATH)
        tg.configure_from_profile(self.profile)
        dynfreq.configure_from_profile(self.profile)

    def test_defaults_and_threshold_configuration(self):
        self.assertEqual(tg.DEFAULT_WARNING_C, 82.0)
        self.assertEqual(tg.DEFAULT_CRITICAL_C, 93.0)
        self.assertEqual(tg.DEFAULT_BATTERY_LIMIT_C, 55.0)
        doc = copy.deepcopy(self.profile.to_dict())
        doc["thermal"].update({
            "warning_c": 70.0, "critical_c": 80.0,
            "battery_limit_c": 50.0, "hysteresis_c": 4.0,
            "critical_debounce_scans": 2,
        })
        custom = DeviceProfile.from_dict(doc)
        tg.configure_from_profile(custom)
        self.assertEqual((tg.DEFAULT_WARNING_C, tg.DEFAULT_CRITICAL_C,
                          tg.DEFAULT_BATTERY_LIMIT_C), (70.0, 80.0, 50.0))
        tg.configure_from_profile(self.profile)

    def test_scan_skips_unsafe_zones_and_debounces_critical(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir)
            safe = base / "thermal_zone0"
            safe.mkdir()
            (safe / "type").write_text("gpuss-0\n", encoding="ascii")
            (safe / "temp").write_text("95000\n", encoding="ascii")
            bcl = base / "thermal_zone1"
            bcl.mkdir()
            (bcl / "type").write_text("bcl-lvl0\n", encoding="ascii")
            (bcl / "temp").write_text("999999\n", encoding="ascii")
            offline = base / "thermal_zone2"
            offline.mkdir()
            (offline / "type").write_text("offline\n", encoding="ascii")
            bad = base / "thermal_zone3"
            bad.mkdir()
            (bad / "type").write_text("cpu-0\n", encoding="ascii")
            (bad / "temp").write_text("999999\n", encoding="ascii")
            snapshot = tg.scan_thermal_snapshot(str(base))
            self.assertEqual(snapshot["read_count"], 2)
            self.assertEqual(len(snapshot["skipped"]), 1)
            self.assertEqual(snapshot["skipped"][0]["zone"],
                             "thermal_zone1")
            zones = snapshot["zones"]
            guard = tg.ThermalGuard()
            first = guard.sample(zones, 40.0)
            second = guard.sample(zones, 40.0)
            third = guard.sample(zones, 40.0)
            self.assertFalse(first["return_required"])
            self.assertFalse(second["return_required"])
            self.assertTrue(third["return_required"])
            self.assertTrue(third["critical_latched"])
            battery = tg.safety_verdict(56.0, zones)
            self.assertTrue(battery["return_required"])
            self.assertIn("battery_temp_high",
                          [r["code"] for r in battery["reasons"]])
            invalid_only = [{
                "zone": "thermal_zone3", "valid": False,
                "reason": "invalid_temp",
            }]
            self.assertFalse(tg.assess_thermals(invalid_only)[
                "critical_zones"])
        with tempfile.TemporaryDirectory() as temp_dir:
            zone = Path(temp_dir) / "thermal_zone0"
            zone.mkdir()
            (zone / "type").write_text("cpu-0\n", encoding="ascii")
            (zone / "temp").write_text("82000\n", encoding="ascii")
            assessment = tg.assess_thermals(
                tg.scan_thermal_zones(temp_dir))
            self.assertEqual(assessment["zones"][0]["level"], "warning")
            hysteresis = tg.assess_thermals(
                [{"zone": "cpu", "temp_c": 78.0}],
                {"cpu": "warning"})
            self.assertEqual(hysteresis["zones"][0]["level"], "warning")

    def test_dynfreq_profile_parsing_and_thermal_latch(self):
        self.assertEqual(dynfreq.SAFE_CONFIG["cpu"]["policy0"], 2496000)
        self.assertEqual(dynfreq.SAFE_CONFIG["gpu"]["freq_hz"], 726000000)
        self.assertEqual(dynfreq._validate_tier(dynfreq.TIER_SAFE), [])
        bad_cfg = copy.deepcopy(dynfreq.SAFE_CONFIG)
        bad_cfg["gpu"]["level"] = 999
        self.assertIn("gpu_level_forbidden",
                      dynfreq._validate_config(bad_cfg, "bad"))
        self.assertEqual(dynfreq.parse_gpufaults("1 2 3 4 5 6 7 8"),
                         ((1, 2, 3, 4, 5, 6, 7, 8), 36, None))
        self.assertEqual(dynfreq.parse_gpufaults("1 2")[2],
                         "gpufaults_count_2")
        self.assertEqual(dynfreq.parse_gpufaults("1 2 x 4 5 6 7 8")[2],
                         "gpufaults_format")
        interrupts = (
            "12:  1 2 0 0 bcl-lvl0\n"
            "13:  3 0 0 0 bcl-lvl1\n"
            "14:  0 0 0 0 bcl-lvl2\n")
        counts, names, error = dynfreq.parse_bcl_interrupts(interrupts)
        self.assertIsNone(error)
        self.assertEqual(counts,
                         {"bcl-lvl0": 3, "bcl-lvl1": 3, "bcl-lvl2": 0})
        self.assertEqual(len(names), 3)
        delta = dynfreq.bcl_irq_delta(
            {"bcl-lvl0": 1, "bcl-lvl1": 1, "bcl-lvl2": 0}, counts)
        self.assertEqual(delta[0], 4)
        self.assertTrue(delta[2])
        self.assertEqual(
            dynfreq.thermal_step_decision(
                False, {"thermal_ok": True, "cpu_temp_c": 76.0,
                        "gpu_temp_c": 40.0}),
            (True, "THERMAL_STEP_DOWN"))
        self.assertEqual(
            dynfreq.thermal_step_decision(
                True, {"thermal_ok": True, "cpu_temp_c": 60.0,
                       "gpu_temp_c": 50.0}),
            (False, "THERMAL_RECOVER_SAFE"))
        self.assertEqual(
            dynfreq.thermal_step_decision(
                True, {"thermal_ok": False}),
            (True, "THERMAL_TELEMETRY_INVALID"))
        self.assertEqual(
            dynfreq._scmi_readback_poll_config(3, 0.01), (3, 0.01))
        self.assertEqual(
            dynfreq._scmi_readback_poll_config(0, -1), (0, 0.0))
        template = load_profile(TPL_PATH)
        dynfreq.configure_from_profile(template)
        self.assertEqual(dynfreq.SAFE_CONFIG["cpu"]["policy0"], 2000000)
        self.assertEqual(dynfreq.THERMAL_CONFIG, dynfreq.SAFE_CONFIG)
        dynfreq.configure_from_profile(self.profile)


class AudioTest(unittest.TestCase):
    def setUp(self):
        self.profile = load_profile(REF_PATH)
        audio.configure_from_profile(self.profile)

    def test_controls_event_filter_and_parsers(self):
        self.assertEqual(len(audio.DOUBLE_MIC_CONTROLS), 18)
        self.assertEqual(audio.DOUBLE_MIC_CONTROLS[0],
                         ("TX_AIF1_CAP Mixer DEC1", "on"))
        self.assertEqual(len(audio.SPEAKER_GUARD_CONTROLS), 4)
        self.assertTrue(audio.subscriber_event_hit(
            "event 'on source-output #12'"))
        self.assertTrue(audio.subscriber_event_hit("event 'on source #2'"))
        self.assertTrue(audio.subscriber_event_hit("event 'on server #1'"))
        self.assertFalse(audio.subscriber_event_hit(
            "event 'on source-output-volume'"))
        self.assertFalse(audio.subscriber_event_hit("event 'off source-output'"))
        self.assertFalse(audio.subscriber_event_hit(""))
        info = audio.parse_amixer_cget(
            "numid=1,iface=MIXER,name='TX DEC1 MUX'\n"
            "  ; type=ENUMERATED,access=rw------,values=1,items=2\n"
            "  ; Item #0 'OFF'\n"
            "  ; Item #1 'SWR_MIC'\n"
            "  : values=1\n")
        self.assertEqual(info["type"], "ENUMERATED")
        self.assertEqual(audio.restore_token(info), "SWR_MIC")
        self.assertTrue(audio.same_token(info, audio.parse_amixer_cget(
            "  ; type=ENUMERATED,values=1,items=2\n  : values=1\n")))
        sources = "0\tbaremetal_mic\tmodule-1\n1\tother\tmodule-2\n"
        self.assertEqual(audio.find_source_index(
            sources, "baremetal_mic"), "0")
        self.assertIsNone(audio.find_source_index(sources, "missing"))
        outputs = "20\t0\t7\tmodule-1\tfloat32le 2ch 48000Hz\n"
        self.assertTrue(audio.source_output_active(outputs, "0"))
        self.assertFalse(audio.source_output_active(outputs, "1"))
        self.assertFalse(audio.source_output_active(outputs, None))
        self.assertEqual(audio.AUDIO_DEFAULTS["source_name"],
                         "vivo_pad_mic")
        template = load_profile(TPL_PATH)
        audio.configure_from_profile(template)
        self.assertEqual(len(audio.DOUBLE_MIC_CONTROLS), 1)
        audio.configure_from_profile(self.profile)


class HandoffTest(unittest.TestCase):
    def setUp(self):
        self.profile = load_profile(REF_PATH)
        handoff.configure_from_profile(self.profile)

    def test_manual_relative_deadline_and_receipt_helpers(self):
        class Ops:
            def __init__(self, manual):
                self.clock = lambda: 3000.0
                self.timers = types.SimpleNamespace(manual_return=manual)

        timed = Ops(False)
        manual = Ops(True)
        self.assertEqual(handoff.receipt_uptime_limit(timed), 2280.0)
        self.assertEqual(handoff.receipt_uptime_limit(manual), float("inf"))
        self.assertEqual(handoff.teardown_deadline(manual, 30.0, 2280.0),
                         3030.0)
        self.assertEqual(handoff.teardown_deadline(timed, 30.0, 2280.0),
                         2280.0)
        self.assertTrue(handoff.zram_state_clean(
            {"ok": True, "owned": False}))
        self.assertTrue(handoff.zram_state_clean(
            {"ok": True, "owned": True, "active": False, "reset": True}))
        self.assertFalse(handoff.zram_state_clean(
            {"ok": True, "owned": True, "active": True}))
        self.assertEqual(handoff.error_summary(ValueError("owned_mount_changed")),
                         {"error": "owned_mount_changed"})
        window = types.SimpleNamespace(marker="run1", boot_pin="a" * 16)
        directory = handoff.handoff_dir(types.SimpleNamespace(
            marker="run1", boot_pin="a" * 16, pid1_root="/proc/1/root"))
        self.assertEqual(directory.as_posix(),
                         "/proc/1/root/run/bml-return-run1-" + "a" * 16)
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            w = types.SimpleNamespace(
                ops=timed, boot_pin="a" * 16, marker="run1",
                return_evidence=True, return_reason_dir=str(temp),
                persistent_home=str(temp),
                pmsg_path=temp / "pmsg0")
            written = handoff.persist_return_reason(
                w, "local_return_request")
            self.assertTrue(written["written"]["json"])
            self.assertTrue(written["written"]["jsonl"])
            saved = json.loads((temp / "return-reason.json").read_text(
                encoding="utf-8"))
            self.assertEqual(saved["reason"], "local_return_request")
            self.assertEqual(saved["boot_sha16"], "a" * 16)
            self.assertNotIn("boot_id", saved)
            pmsg = temp / "pmsg0"
            pmsg.write_text("", encoding="utf-8")
            written2 = handoff.persist_return_reason(
                w, "local_return_request")
            self.assertTrue(written2["written"]["pmsg"])
            self.assertIn("BML_RETURN_REASON",
                          pmsg.read_text(encoding="utf-8"))
            request_dir = temp / "request"
            request_dir.mkdir()
            self.assertTrue(handoff.request_return(request_dir))
            self.assertFalse(handoff.request_return(request_dir))
            self.assertTrue((request_dir / "return.request").is_file())


class DesktopTest(unittest.TestCase):
    def test_health_check_bounded_reads_and_collect(self):
        hc = load_module("bml_health_check", HEALTH_PATH)
        profile = load_profile(REF_PATH)
        cfg = hc.configure_from_profile(profile)
        self.assertEqual(cfg["pen_name"], "vivo_ts_pen")
        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir)
            (base / "proc" / "sys" / "kernel").mkdir(parents=True)
            (base / "proc" / "uptime").write_text("123.5 456.0\n",
                                                  encoding="utf-8")
            (base / "proc" / "sys" / "kernel" / "osrelease").write_text(
                "6.12.58-test\n", encoding="utf-8")
            (base / "proc" / "meminfo").write_text(
                "MemTotal:       16384000 kB\n"
                "MemAvailable:    8192000 kB\n"
                "SwapFree:        4194304 kB\n"
                "Shmem:            100000 kB\n", encoding="utf-8")
            run_dir = base / "run" / "baremetal-linux"
            run_dir.mkdir(parents=True)
            (run_dir / "dynfreq-status.json").write_text(
                '{"tier": "SAFE_DYNAMIC"}\n', encoding="utf-8")
            (run_dir / "vhp-online.json").write_text(
                '{"x": "' + "a" * 70000 + '"}', encoding="utf-8")
            proc_dir = base / "proc" / "123"
            proc_dir.mkdir()
            (proc_dir / "comm").write_text("kwin_wayland\n", encoding="utf-8")
            pen_sys = base / "sys" / "class" / "input" / "event7" / "device"
            pen_sys.mkdir(parents=True)
            (pen_sys / "name").write_text("vivo_ts_pen\n", encoding="utf-8")
            snapshot = hc.collect(base)
            self.assertEqual(snapshot["tool"], "baremetal-health-check")
            self.assertEqual(snapshot["kernel"]["release"], "6.12.58-test")
            self.assertEqual(snapshot["memory"]["MemTotal_kB"], 16384000)
            self.assertEqual(snapshot["dynfreq"]["status"], "ok")
            self.assertEqual(snapshot["vhp_online"]["status"], "too_large")
            self.assertTrue(snapshot["processes"]["kwin_wayland"]["running"])
            self.assertEqual(snapshot["pen"]["status"], "node_missing")
            (run_dir / "dynfreq-status.json").write_text(
                '{"x": "' + "a" * 1100000 + '"}', encoding="utf-8")
            oversized = hc.collect(base)
            self.assertEqual(oversized["dynfreq"]["status"], "too_large")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = hc.main(["--root", str(base), "--json"])
            self.assertEqual(code, 0)
            payload = json.loads(output.getvalue())
            self.assertEqual(payload["tool"], "baremetal-health-check")
            human = hc.format_human(snapshot)
            self.assertTrue(human)
            self.assertIn("系统体检", human)

    def test_pen_resolution_fix_dry_run_and_apply(self):
        profile = load_profile(REF_PATH)
        self.assertIsNone(pen_res_fix.configure_from_profile(profile))
        self.assertEqual(pen_res_fix.TARGET_NAME, "vivo_ts_pen")
        self.assertEqual(pen_res_fix.TARGET_RESOLUTION, 139)
        self.assertEqual(pen_res_fix.eviocgabs(0), 0x80184540)
        self.assertEqual(pen_res_fix.eviocsabs(1), 0x40184541)
        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir)
            sys_dir = base / "sys" / "class" / "input" / "event7" / "device"
            sys_dir.mkdir(parents=True)
            (sys_dir / "name").write_text("vivo_ts_pen\n", encoding="utf-8")
            dev_input = base / "dev" / "input"
            dev_input.mkdir(parents=True)
            node = dev_input / "event7"
            node.write_bytes(b"")
            self.assertEqual(pen_res_fix.find_pen_node(base), node)
            dry = pen_res_fix._apply(base, True)
            self.assertEqual(dry["status"], "dry_run")
            self.assertTrue(dry["ok"])
            state = {
                0: [100, 0, 25119, 0, 0, 0],
                1: [200, 0, 38399, 0, 0, 0],
            }
            original_read = pen_res_fix._read_abs
            original_write = pen_res_fix._write_abs

            def fake_read(fd, axis):
                return list(state[axis])

            def fake_write(fd, axis, fields):
                state[axis] = list(fields)

            pen_res_fix._read_abs = fake_read
            pen_res_fix._write_abs = fake_write
            try:
                applied = pen_res_fix._apply(base, False)
                again = pen_res_fix._apply(base, False)
            finally:
                pen_res_fix._read_abs = original_read
                pen_res_fix._write_abs = original_write
            self.assertEqual(applied["status"], "applied")
            self.assertEqual(applied["changed"], 2)
            self.assertEqual(state[0], [100, 0, 25119, 0, 0, 139])
            self.assertEqual(state[1], [200, 0, 38399, 0, 0, 139])
            self.assertEqual(again["status"], "skipped")
            self.assertEqual(again["changed"], 0)
            empty = Path(temp_dir) / "empty"
            empty.mkdir()
            self.assertEqual(pen_res_fix._apply(empty, True)["status"],
                             "absent")

    def test_autobright_shell_content(self):
        text = (ROOT / "core" / "desktop"
                / "autobright_toggle.sh").read_text(encoding="utf-8")
        self.assertIn("BML_SENSORS_CTL", text)
        self.assertIn("autobright-on", text)
        self.assertIn("autobright-off", text)
        self.assertNotIn("\r", text)


class DiagnosticsAndOtaTest(unittest.TestCase):
    def test_pstore_decode_raw_deflate_plain_and_failures(self):
        decode = load_module("bml_decode_pstore", DECODE_PATH)
        log_text = (
            "[   12.500000] Booting Linux\n"
            "[   12.750000] Kernel panic - not syncing: test panic\n")
        payload = (b"====12.500000-C\n"
                   + raw_deflate(log_text.encode("utf-8")))
        result = decode.decode_record(payload)
        self.assertEqual(result["kind"], "dmesg-C")
        self.assertTrue(result["compressed"])
        self.assertEqual(result["decode_status"], "ok")
        self.assertTrue(result["fault"]["panic"])
        self.assertEqual(result["fault"]["panic_uptime_s"], 12.75)
        self.assertEqual(result["header"], "12.500000")
        plain = b"====1.000000-D\n" + b"[ 1.1] Internal error: boom\n"
        plain_result = decode.decode_record(plain)
        self.assertEqual(plain_result["kind"], "dmesg-D")
        self.assertFalse(plain_result["compressed"])
        self.assertTrue(plain_result["fault"]["internal_error"])
        pmsg = decode.decode_record(b"plain pmsg line\n")
        self.assertEqual(pmsg["kind"], "pmsg")
        self.assertEqual(pmsg["decode_status"], "ok")
        truncated = decode.decode_record(
            b"====1.0-C\n" + raw_deflate(log_text.encode())[:-2])
        self.assertEqual(truncated["decode_status"], "failed")
        self.assertEqual(truncated["decode_error"], "decompress_truncated")
        trailing = decode.decode_record(
            b"====1.0-C\n" + raw_deflate(log_text.encode()) + b"JUNK")
        self.assertEqual(trailing["decode_error"],
                         "decompress_trailing_data")
        too_small = decode.decode_record(
            b"====1.0-C\n" + raw_deflate(log_text.encode()),
            max_output=10)
        self.assertEqual(too_small["decode_error"],
                         "decode_output_too_large")
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "pstore.bin"
            path.write_bytes(payload)
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = decode.main(["--json", str(path)])
            self.assertEqual(code, 0)
            parsed = json.loads(output.getvalue())
            self.assertTrue(parsed["fault"]["panic"])
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = decode.main(["--text", str(path)])
            self.assertEqual(code, 0)
            self.assertIn("Kernel panic", output.getvalue())

    def test_ota_calibrate_read_only_profile_generation(self):
        calibrate = load_module("bml_calibrate_ota", OTA_PATH)
        profile = load_profile(REF_PATH)
        dtb = build_fdt(int(profile.require("memory.initrd_span_addr")),
                        int(profile.require("memory.initrd_expected_end")))
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir) / "root"
            (root / "proc" / "sys" / "kernel").mkdir(parents=True)
            (root / "proc" / "sys" / "kernel" / "osrelease").write_text(
                "6.12.99-android16-gki\n", encoding="utf-8")
            (root / "proc" / "iomem").write_text(
                "80000000-bfffffff : System RAM\n"
                "e2400000-e5600000 : Kernel reserved\n", encoding="utf-8")
            dtb_dir = root / "sys" / "firmware"
            dtb_dir.mkdir(parents=True)
            (dtb_dir / "fdt").write_bytes(dtb)
            document = calibrate.calibrate(profile, root=root,
                                           now_epoch=1700000000)
            self.assertEqual(document["kind"], "baremetal-ota-profile")
            self.assertEqual(document["profile_id"],
                             "vivo-pad6-pro-sm8850")
            self.assertEqual(document["kernel"]["release"],
                             "6.12.99-android16-gki")
            self.assertTrue(document["kernel"]["changed"])
            self.assertEqual(document["dtb"]["status"], "ok")
            self.assertEqual(document["dtb"]["initrd_start"],
                             int(profile.require("memory.initrd_span_addr")))
            self.assertTrue(document["gates"]["ok"],
                            document["gates"]["failed"])
            self.assertTrue(document["read_only"])
            out_path = Path(temp_dir) / "ota-profile.json"
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = calibrate.main([
                    "--profile", str(REF_PATH), "--root", str(root),
                    "--out", str(out_path)])
            self.assertEqual(code, 0)
            saved = out_path.read_text(encoding="utf-8")
            self.assertNotIn(str(root), saved)
            parsed = json.loads(saved)
            self.assertEqual(parsed["suggested_profile_updates"][
                "device.kernel_release"], "6.12.99-android16-gki")
            # Invalid DTB and malformed iomem fail closed.
            with self.assertRaises(calibrate.CalibrationError):
                calibrate.parse_fdt(b"\x00" * 40)
            with self.assertRaises(calibrate.CalibrationError):
                calibrate.parse_iomem("0-0 : redacted\n")
            with self.assertRaises(calibrate.CalibrationError):
                calibrate.parse_iomem("not an iomem line\n")
            (dtb_dir / "fdt").write_bytes(b"\x00" * 40)
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                bad_code = calibrate.main([
                    "--profile", str(REF_PATH), "--root", str(root),
                    "--out", str(Path(temp_dir) / "bad.json"), "--dry-run"])
            self.assertEqual(bad_code, 1)


class DeviceHelperTest(unittest.TestCase):
    def test_kgsl_dtb_fdt_bounds_iomem_and_snapshot(self):
        kgsl = load_module("bml_kgsl_dtb", KGSL_PATH)
        profile = load_profile(REF_PATH)
        cfg = kgsl.configure_from_profile(profile)
        self.assertEqual(cfg["mode"], "tier2_8c")
        self.assertEqual(cfg["filename"], "safe_kgsl_tier2_8c.dtb")
        dtb = build_fdt(int(profile.require("memory.initrd_span_addr")),
                        int(profile.require("memory.initrd_expected_end")))
        start, end = kgsl.read_fdt_initrd_bounds(dtb)
        self.assertEqual(start, int(profile.require("memory.initrd_span_addr")))
        self.assertEqual(end, int(profile.require("memory.initrd_expected_end")))
        bounds = kgsl.validate_candidate_dtb_bounds(dtb)
        self.assertTrue(bounds["ok"])
        self.assertEqual(bounds["initrd_start"], start)
        with self.assertRaises(kgsl.KgslError):
            kgsl.validate_candidate_dtb_bounds(dtb, compressed_initrd_bytes=0)
        self.assertEqual(
            kgsl.validate_boot_six_cpus_bootargs(dtb)["maxcpus"], "6")
        bad_dtb = build_fdt(start, end, b"console=ttyMSM0")
        with self.assertRaises(kgsl.KgslError):
            kgsl.validate_boot_six_cpus_bootargs(bad_dtb)
        with self.assertRaises(kgsl.KgslError):
            kgsl.read_fdt_initrd_bounds(b"\x00" * 40)
        iomem_text = ("80000000-bfffffff : System RAM\n"
                      "e2400000-e5600000 : Kernel reserved\n")
        system = sysio.FakeSystem(files={"/proc/iomem": iomem_text})
        with tempfile.TemporaryDirectory() as temp_dir:
            out = Path(temp_dir) / "iomem.txt"
            info = kgsl.snapshot_iomem(system, out)
            self.assertTrue(info["ok"])
            self.assertEqual(info["line_count"], 2)
            self.assertTrue(out.is_file())
            redacted = sysio.FakeSystem(
                files={"/proc/iomem": "00000000-00000000 : System RAM\n"})
            with self.assertRaises(kgsl.KgslError):
                kgsl.snapshot_iomem(redacted, out)
        expected = profile.require("orchestrator.kgsl.expected_kernel")
        snap_system = sysio.FakeSystem(
            files={
                "/proc/sys/kernel/panic_on_oops": "1\n",
                "/proc/uptime": "100.0 200.0\n",
                "/proc/modules": ("mem_buf_dev 1 0 - Live 0x0\n"
                                  "qcom_iommu_util 1 0 - Live 0x0\n"),
                "/proc/sys/kernel/random/boot_id": BOOT_ID + "\n",
            },
            commands={
                ("getprop", "ro.boot.verifiedbootstate"): "green",
                ("getprop", "ro.boot.flash.locked"): "1",
                ("getenforce",): "Enforcing",
                ("cat", "/proc/sys/kernel/panic_on_oops"): "1\n",
                ("uname", "-r"): expected,
                ("dmesg",): "",
            })
        snap = kgsl.stock_snapshot(snap_system, expected)
        ok, bad = kgsl.snapshot_ok(snap, expected)
        self.assertTrue(ok, bad)
        self.assertTrue(snap["BOOT_SHA16"])

    def test_ledger_parser_minimal_report(self):
        ledger = load_module("bml_ledger_parser", LEDGER_PATH)
        self.assertEqual(ledger.parse_kv("a=1 b=two"), {"a": "1", "b": "two"})
        report = ledger.parse_report(
            "# ram16g_ro_ledger v1.3.2\n"
            "end=1\n"
            "not_a_known_line=bogus\n"
            "garbage-without-equals\n")
        self.assertTrue(report["header_ok"])
        self.assertTrue(report["end_seen"])
        self.assertTrue(report["unknown_lines"])
        complete = ledger.report_complete(report)
        self.assertIsInstance(complete, tuple)
        self.assertFalse(complete[0])
        bucket = ledger.build_bucket_report(report)
        self.assertIn("buckets", bucket)


class ShellHelperTest(unittest.TestCase):
    @staticmethod
    def find_sh():
        found = shutil.which("sh")
        if found:
            return found
        for candidate in (r"C:\Program Files\Git\bin\sh.exe",
                          r"C:\Program Files\Git\usr\bin\sh.exe"):
            if Path(candidate).is_file():
                return candidate
        return None

    def test_shell_scripts_syntax_and_dry_run(self):
        sh = self.find_sh()
        scripts = [
            ROOT / "core" / "power" / "baremetal-sleep.sh",
            ROOT / "core" / "desktop" / "autobright_toggle.sh",
            ROOT / "tools" / "blob_extractor" / "extract_device_blobs.sh",
            ROOT / "devices" / "vivo-pad6-pro-sm8850" / "boot-linux.sh",
        ]
        for script in scripts:
            self.assertNotIn(b"\r", script.read_bytes())
        if sh is None:
            return
        for script in scripts:
            proc = subprocess.run([sh, "-n", str(script)],
                                  capture_output=True, text=True, timeout=30)
            self.assertEqual(proc.returncode, 0,
                             "%s: %s" % (script, proc.stderr))
        boot = subprocess.run(
            [sh, str(ROOT / "devices" / "vivo-pad6-pro-sm8850"
                     / "boot-linux.sh"), "--dry-run"],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(boot.returncode, 0, boot.stderr)
        self.assertIn("BML_LAUNCH_DRY_RUN", boot.stdout)
        self.assertIn("setsid=yes", boot.stdout)
        extractor = subprocess.run(
            [sh, str(ROOT / "tools" / "blob_extractor"
                     / "extract_device_blobs.sh"), "--dry-run",
             "/tmp/bml-dry-run-test"],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(extractor.returncode, 0, extractor.stderr)
        self.assertIn("dry_run=1", extractor.stdout)
        sleep_help = subprocess.run(
            [sh, str(ROOT / "core" / "power" / "baremetal-sleep.sh"),
             "--help"],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(sleep_help.returncode, 0, sleep_help.stderr)
        self.assertIn("--sleep", sleep_help.stdout)

    def test_boot_script_default_runtime_and_preflight_modes(self):
        script = (ROOT / "devices" / "vivo-pad6-pro-sm8850"
                  / "boot-linux.sh")
        text = script.read_text(encoding="utf-8")
        self.assertIn("--boot --diag-obs --countdown-seconds 2", text)
        self.assertIn("vivo-nopc-boot", text)
        self.assertIn("--stage-only", text)
        self.assertIn("/tmp/baremetal-s2idle.lock", text)
        sh = self.find_sh()
        if sh is None:
            return
        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir)
            pkg = base / "pkg"
            bin_dir = pkg / "bin"
            bin_dir.mkdir(parents=True)
            profile = base / "device.yaml"
            profile.write_text("schema: 1\n", encoding="utf-8")
            args_file = base / "runtime-args.txt"
            preflight_file = base / "preflight-args.txt"
            runtime = bin_dir / "vivo-nopc-boot"
            runtime.write_text(
                "#!/bin/sh\n"
                "printf '%s\\n' \"$@\" > \"$BML_TEST_ARGS\"\n"
                "sleep 3\n", encoding="utf-8")
            runtime.chmod(0o755)
            bml_boot = bin_dir / "bml-boot"
            bml_boot.write_text(
                "#!/bin/sh\n"
                "printf '%s\\n' \"$@\" > \"$BML_TEST_PREFLIGHT\"\n"
                "exit 0\n", encoding="utf-8")
            bml_boot.chmod(0o755)
            env = os.environ.copy()
            env.update({
                "BML_PKG_DIR": str(pkg),
                "BML_PROFILE": str(profile),
                "BML_TEST_ARGS": str(args_file),
                "BML_TEST_PREFLIGHT": str(preflight_file),
                "BML_LOG": str(base / "launch.log"),
            })
            proc = subprocess.run(
                [sh, str(script)], env=env, capture_output=True,
                text=True, timeout=15)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("BML_LAUNCH detached=yes", proc.stdout)
            deadline = time.time() + 5
            while time.time() < deadline and not args_file.is_file():
                time.sleep(0.05)
            self.assertTrue(args_file.is_file())
            runtime_args = args_file.read_text(encoding="utf-8").split()
            self.assertEqual(
                runtime_args[:4],
                ["--boot", "--diag-obs", "--countdown-seconds", "2"])
            stage = subprocess.run(
                [sh, str(script), "--stage-only", "--boot-sha16",
                 "abcdef0123456789"],
                env=env, capture_output=True, text=True, timeout=15)
            self.assertEqual(stage.returncode, 0, stage.stderr)
            preflight_args = preflight_file.read_text(
                encoding="utf-8").split()
            self.assertIn("--profile", preflight_args)
            self.assertIn("--stage-only", preflight_args)
            self.assertIn("--boot-sha16", preflight_args)
            dry = subprocess.run(
                [sh, str(script), "--dry-run"],
                env=env, capture_output=True, text=True, timeout=15)
            self.assertEqual(dry.returncode, 0, dry.stderr)
            self.assertIn("BML_LAUNCH_DRY_RUN", dry.stdout)
            preflight_file.unlink()
            runtime.unlink()
            missing = subprocess.run(
                [sh, str(script)], env=env, capture_output=True,
                text=True, timeout=15)
            self.assertNotEqual(missing.returncode, 0)
            self.assertIn("complete local runtime", missing.stderr)
            self.assertIn("vivo-nopc-boot", missing.stderr)
            self.assertFalse(preflight_file.exists())


if __name__ == "__main__":
    unittest.main()
