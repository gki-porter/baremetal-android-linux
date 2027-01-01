"""P0 regressions: persistent mount candidate isolation and KDE lower checks."""
from __future__ import annotations

import contextlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
STAGE2_PATH = ROOT / "core" / "stage2" / "native_local_stage2.py"
RAW_USERDATA = "/dev/block/by-name/userdata"
MAPPERS = "/dev/mapper/m3_data_rw"


def load_stage2(name):
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    spec = importlib.util.spec_from_file_location(name, str(STAGE2_PATH))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def make_block_stat(major, minor):
    rdev = (major << 8) | minor
    return types.SimpleNamespace(
        st_mode=stat.S_IFBLK | 0o660,
        st_rdev=rdev,
        st_size=0,
        st_ino=1,
        st_dev=1,
        st_nlink=1,
    )


class PathStatPatcher:
    """Patch os.stat only for specific fake device paths."""

    def __init__(self, mapping):
        self.mapping = {
            key.replace("\\", "/"): value
            for key, value in mapping.items()
        }
        self.real_stat = os.stat

    def __call__(self, path, *args, **kwargs):
        key = str(path).replace("\\", "/")
        if key in self.mapping:
            value = self.mapping[key]
            if isinstance(value, BaseException):
                raise value
            return value
        return self.real_stat(path, *args, **kwargs)

    def __enter__(self):
        self.patcher = mock.patch.object(os, "stat", self)
        self.patcher.__enter__()
        return self

    def __exit__(self, exc_type, exc, tb):
        return self.patcher.__exit__(exc_type, exc, tb)


def planned_mount_runner(calls, mount_table, counter):
    def runner(argv, timeout=15):
        calls.append(list(argv))
        if not argv or argv[0] != "mount":
            return subprocess.CompletedProcess(argv, 0, "", "")
        target_key = Path(argv[-1]).as_posix()
        fstype = "ext4"
        source = argv[-2] if len(argv) >= 2 else ""
        if argv[:2] == ["mount", "--bind"]:
            fstype = "bind"
            source = argv[2]
        elif "-t" in argv:
            fstype = argv[argv.index("-t") + 1]
            if fstype == "overlay":
                source = "overlay"
        mount_table[target_key] = {
            "target": target_key,
            "mount_id": str(next(counter)),
            "fstype": fstype,
            "source": source,
        }
        return subprocess.CompletedProcess(argv, 0, "", "")
    return runner


class PersistentMountSafetyTest(unittest.TestCase):
    def setUp(self):
        self.s2 = load_stage2("bml_stage2_p0_mount_under_test")
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.lower = self.root / "kde_lower"
        (self.lower / "usr" / "bin").mkdir(parents=True)
        (self.lower / "usr" / "bin" / "kwin_wayland").write_bytes(b"kwin")
        self.kde_root = self.root / "kde_root"
        self.persist_root = self.root / "m3-persist"
        self.paths = {
            "kde_root": self.kde_root,
            "lower": self.lower,
            "persist_root": self.persist_root,
            "overlay_upper": self.root / "upper",
            "overlay_work": self.root / "work",
            "persist_home": self.persist_root / "home" / "root",
        }

    def tearDown(self):
        self.temp.cleanup()

    def _build(self, persist_devices=None, mounts=None):
        kwargs = dict(
            kde_root=self.paths["kde_root"],
            lower=self.paths["lower"],
            persist_root=self.paths["persist_root"],
            overlay_upper=self.paths["overlay_upper"],
            overlay_work=self.paths["overlay_work"],
            persist_home=self.paths["persist_home"],
            kde_rootfs_candidates=(),
        )
        if persist_devices is not None:
            kwargs["persist_devices"] = persist_devices
        with mock.patch.object(
                self.s2, "_read_mountinfo", lambda: list(mounts or [])):
            return self.s2.build_mount_plan(**kwargs)

    def _apply(self, plan, mounts=None):
        calls = []
        table = {}
        counter = iter(range(100, 200))
        runner = planned_mount_runner(calls, table, counter)
        result = self.s2.apply_mount_plan(
            plan, run=runner,
            mounts_reader=lambda: list(table.values()))
        return result, calls, table

    def test_default_candidates_never_include_raw_userdata(self):
        self.assertNotIn(RAW_USERDATA, self.s2.PERSIST_DEVICE_CANDIDATES)
        self.assertEqual(self.s2.PERSIST_DEVICE_CANDIDATES,
                         (MAPPERS,))

    def test_dual_device_plan_and_execution_select_mapper_only(self):
        stats = {
            RAW_USERDATA: make_block_stat(8, 1),
            MAPPERS: make_block_stat(253, 0),
        }
        with PathStatPatcher(stats):
            plan = self._build()
        op = plan["operations"][0]
        self.assertEqual(op["action"], "mount")
        self.assertEqual(op["source"], MAPPERS)
        self.assertTrue(op["verified_mapping"])
        self.assertNotIn(RAW_USERDATA, json.dumps(plan))
        self.assertEqual(op["candidates"], [MAPPERS])

        result, calls, _table = self._apply(plan)
        self.assertTrue(result["ok"], result)
        self.assertTrue(calls)
        for argv in calls:
            self.assertNotIn(RAW_USERDATA, argv)
        persist_mounts = [argv for argv in calls
                          if argv[:4] == ["mount", "-t", "ext4", "-o"]]
        self.assertEqual(len(persist_mounts), 1)
        self.assertIn(MAPPERS, persist_mounts[0])
        self.assertNotIn(RAW_USERDATA, persist_mounts[0])

    def test_only_userdata_present_never_selected(self):
        stats = {
            RAW_USERDATA: make_block_stat(8, 1),
            MAPPERS: FileNotFoundError(MAPPERS),
        }
        with PathStatPatcher(stats):
            default_plan = self._build()
            legacy_plan = self._build(
                persist_devices=(RAW_USERDATA, MAPPERS))
        for plan in (default_plan, legacy_plan):
            op = plan["operations"][0]
            self.assertEqual(op["action"], "blocked")
            self.assertIsNone(op["source"])
            self.assertNotIn(RAW_USERDATA, json.dumps(plan))
        self.assertEqual(default_plan["operations"][0]["current"],
                         "device_missing")
        self.assertEqual(legacy_plan["operations"][0]["current"],
                         "device_missing")
        result, calls, _table = self._apply(legacy_plan)
        self.assertFalse(result["ok"])
        self.assertEqual(calls, [])
        self.assertEqual(result["operations"][0]["reason"],
                         "device_missing")

    def test_missing_mapping_blocks_plan_and_execution(self):
        stats = {MAPPERS: FileNotFoundError(MAPPERS)}
        with PathStatPatcher(stats):
            plan = self._build()
        op = plan["operations"][0]
        self.assertEqual(op["action"], "blocked")
        self.assertEqual(op["current"], "device_missing")
        self.assertIsNone(op["source"])
        result, calls, _table = self._apply(plan)
        self.assertFalse(result["ok"])
        self.assertEqual(calls, [])
        self.assertEqual(result["operations"][0]["reason"],
                         "device_missing")

    def test_identity_mismatch_blocks_plan_and_execution(self):
        stats = {
            RAW_USERDATA: make_block_stat(8, 1),
            MAPPERS: make_block_stat(8, 1),
        }
        with PathStatPatcher(stats):
            plan = self._build()
        op = plan["operations"][0]
        self.assertEqual(op["action"], "blocked")
        self.assertEqual(op["current"], "device_identity_mismatch")
        self.assertIsNone(op["source"])
        self.assertEqual(op["device_probe"][0]["status"],
                         "identity_mismatch")
        result, calls, _table = self._apply(plan)
        self.assertFalse(result["ok"])
        self.assertEqual(calls, [])

        # A device-mapper name mismatch is rejected as well.
        with PathStatPatcher({MAPPERS: make_block_stat(253, 0)}), \
                mock.patch.object(
                    self.s2, "_dm_mapping_name",
                    lambda *a, **k: ("other_map", "dm")):
            probe = self.s2._probe_persist_mapping(
                MAPPERS,
                raw_userdata=self.root / "absent-userdata",
                sys_dev_root=self.root / "no-sys-dev",
                sys_class_block=self.root / "no-sys-class")
        self.assertFalse(probe["ok"])
        self.assertEqual(probe["status"], "identity_mismatch")
        self.assertEqual(probe["reason"], "dm_name_mismatch")

    def test_existing_mount_with_unknown_or_raw_source_fails_closed(self):
        stats = {MAPPERS: make_block_stat(253, 0)}
        target = self.paths["persist_root"].as_posix()
        for source, expected in (
                (RAW_USERDATA, "mounted_raw_userdata"),
                ("/dev/other", "mounted_unknown_source")):
            with self.subTest(source=source):
                mounts = [{"target": target, "mount_id": "11",
                           "fstype": "ext4", "source": source}]
                with PathStatPatcher(stats):
                    plan = self._build(mounts=mounts)
                op = plan["operations"][0]
                self.assertEqual(op["action"], "blocked")
                self.assertEqual(op["current"], expected)
                result, calls, _table = self._apply(plan)
                self.assertFalse(result["ok"])
                self.assertEqual(calls, [])

    def test_forged_plan_with_raw_userdata_is_refused_at_execution(self):
        plan = {
            "kde_root": self.kde_root.as_posix(),
            "home_target": (self.kde_root / "root").as_posix(),
            "persistent_ext4": self.persist_root.as_posix(),
            "operations": [{
                "id": "persistent_ext4_mount",
                "required": True,
                "fstype": "ext4",
                "source": RAW_USERDATA,
                "options": "rw,noatime",
                "target": self.persist_root.as_posix(),
                "action": "mount",
                "verified_mapping": True,
            }],
        }
        result, calls, _table = self._apply(plan)
        self.assertFalse(result["ok"])
        self.assertEqual(calls, [])
        self.assertEqual(result["operations"][0]["reason"],
                         "persistent_device_forbidden")


class KdeLowerValidationTest(unittest.TestCase):
    def setUp(self):
        self.s2 = load_stage2("bml_stage2_p0_lower_under_test")
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.kde_root = self.root / "kde_root"
        self.persist_root = self.root / "m3-persist"
        self.upper = self.root / "upper"
        self.work = self.root / "work"
        self.home = self.persist_root / "home" / "root"

    def tearDown(self):
        self.temp.cleanup()

    def _plan(self, lower, images=(), mounts=None):
        mounts = list(mounts or [])
        kwargs = dict(
            kde_root=self.kde_root,
            lower=lower,
            persist_root=self.persist_root,
            persist_devices=(MAPPERS,),
            overlay_upper=self.upper,
            overlay_work=self.work,
            persist_home=self.home,
            kde_rootfs_candidates=images,
        )
        fake_probe = {
            "ok": True, "status": "block_device", "path": MAPPERS,
            "resolved": MAPPERS, "dm_name": "m3_data_rw",
            "dm_state": "dm",
        }
        with mock.patch.object(
                self.s2, "_probe_persist_mapping",
                lambda candidate, **kw: dict(fake_probe)), \
                mock.patch.object(
                    self.s2, "_read_mountinfo",
                    lambda: list(mounts)):
            return self.s2.build_mount_plan(**kwargs)

    def _assert_blocked_before_mount(self, plan, expected_reason):
        by_id = {op["id"]: op for op in plan["operations"]}
        self.assertEqual(by_id["kde_lower_loop_mount"]["action"], "blocked",
                         by_id["kde_lower_loop_mount"])
        self.assertIn(expected_reason,
                      by_id["kde_lower_loop_mount"]["current"])
        self.assertEqual(by_id["overlay_mount"]["action"], "blocked")
        self.assertIn(expected_reason, by_id["overlay_mount"]["current"])

        # Execution stops on the blocked lower operation with zero mount calls.
        persist_entry = {
            "target": self.persist_root.as_posix(),
            "mount_id": "1",
            "fstype": "ext4",
            "source": MAPPERS,
        }
        calls = []
        table = {self.persist_root.as_posix(): persist_entry}
        counter = iter(range(10, 40))
        runner = planned_mount_runner(calls, table, counter)
        result = self.s2.apply_mount_plan(
            plan, run=runner, mounts_reader=lambda: list(table.values()))
        self.assertFalse(result["ok"])
        self.assertEqual(calls, [])
        reasons = [op.get("reason") or op.get("current")
                   for op in result["operations"] if op.get("ok") is False]
        self.assertTrue(any(expected_reason in str(item)
                            for item in reasons), reasons)
        return result

    def test_missing_lower_fails_closed_before_services(self):
        lower = self.root / "missing-lower"
        plan = self._plan(lower)
        self._assert_blocked_before_mount(plan, "lower_missing")

    def test_empty_lower_directory_is_not_accepted_as_base_layer(self):
        lower = self.root / "empty-lower"
        lower.mkdir()
        plan = self._plan(lower)
        self._assert_blocked_before_mount(plan, "lower_empty")

        # With a real image candidate an empty directory must be mounted over,
        # not skipped.
        image = self.root / "kde-rootfs.img"
        image.write_bytes(b"EXT4-IMAGE-FIXTURE")
        plan_with_image = self._plan(lower, images=(str(image),))
        by_id = {op["id"]: op for op in plan_with_image["operations"]}
        self.assertEqual(by_id["kde_lower_loop_mount"]["action"], "mount")
        self.assertEqual(by_id["kde_lower_loop_mount"]["source"],
                         str(image))
        self.assertEqual(by_id["overlay_mount"]["action"], "mount")

    def test_lower_directory_missing_required_files_fails_closed(self):
        lower = self.root / "bad-lower"
        (lower / "usr" / "bin").mkdir(parents=True)
        (lower / "usr" / "bin" / "not_kde").write_bytes(b"junk")
        plan = self._plan(lower)
        self._assert_blocked_before_mount(plan, "lower_incomplete")
        by_id = {op["id"]: op for op in plan["operations"]}
        self.assertIn("usr/bin/kwin_wayland",
                      by_id["kde_lower_loop_mount"]["current"])

    def test_valid_image_or_complete_directory_is_accepted(self):
        image = self.root / "kde-rootfs.img"
        image.write_bytes(b"EXT4-IMAGE-FIXTURE")
        lower_missing = self.root / "new-lower"
        plan_image = self._plan(lower_missing, images=(str(image),))
        by_id = {op["id"]: op for op in plan_image["operations"]}
        self.assertEqual(by_id["kde_lower_loop_mount"]["action"], "mount")
        self.assertEqual(by_id["kde_lower_loop_mount"]["options"], "loop,ro")
        self.assertEqual(by_id["overlay_mount"]["action"], "mount")

        # Execution mounts the verified image and later the overlay.
        calls = []
        table = {
            self.persist_root.as_posix(): {
                "target": self.persist_root.as_posix(),
                "mount_id": "1", "fstype": "ext4", "source": MAPPERS,
            }
        }
        runner = planned_mount_runner(calls, table, iter(range(100, 140)))
        result = self.s2.apply_mount_plan(
            plan_image, run=runner, mounts_reader=lambda: list(table.values()))
        self.assertTrue(result["ok"], result)
        self.assertTrue(any("-t" in argv and "loop,ro" in argv
                            and str(image) in argv for argv in calls))

        complete = self.root / "complete-lower"
        (complete / "usr" / "bin").mkdir(parents=True)
        (complete / "usr" / "bin" / "kwin_wayland").write_bytes(b"kwin")
        plan_dir = self._plan(complete)
        by_id = {op["id"]: op for op in plan_dir["operations"]}
        self.assertEqual(by_id["kde_lower_loop_mount"]["action"], "skip")
        self.assertEqual(by_id["kde_lower_loop_mount"]["current"],
                         "present_dir")
        self.assertEqual(by_id["overlay_mount"]["action"], "mount")

    def test_mounted_lower_with_unknown_source_is_rejected(self):
        complete = self.root / "mounted-lower"
        (complete / "usr" / "bin").mkdir(parents=True)
        (complete / "usr" / "bin" / "kwin_wayland").write_bytes(b"kwin")
        mounts = [
            {
                "target": self.persist_root.as_posix(),
                "mount_id": "1", "fstype": "ext4", "source": MAPPERS,
            },
            {
                "target": complete.as_posix(),
                "mount_id": "2", "fstype": "ext4",
                "source": RAW_USERDATA,
            },
        ]
        plan = self._plan(complete, mounts=mounts)
        by_id = {op["id"]: op for op in plan["operations"]}
        self.assertEqual(by_id["kde_lower_loop_mount"]["action"], "blocked")
        self.assertIn("forbidden",
                      by_id["kde_lower_loop_mount"]["current"])

    def test_run_live_reports_lower_failure_before_starting_services(self):
        lower = self.root / "empty-live-lower"
        lower.mkdir()
        plan = self._plan(lower)
        started = []
        runtime_dir = self.root / "run"
        with mock.patch.object(sys, "platform", "linux"), \
                mock.patch.object(self.s2.os, "geteuid",
                                  lambda: 0, create=True), \
                mock.patch.object(
                    self.s2.os, "uname",
                    lambda: types.SimpleNamespace(machine="aarch64"),
                    create=True), \
                mock.patch.object(
                    self.s2, "_boot_sha16", lambda *a, **k: "a" * 16), \
                mock.patch.object(self.s2, "_uptime", lambda: 10.0), \
                mock.patch.object(
                    self.s2, "repair_dev_nodes",
                    lambda *a, **k: {"ok": True, "repaired": [],
                                     "failed": []}), \
                mock.patch.object(
                    self.s2, "build_mount_plan", lambda *a, **k: plan), \
                mock.patch.object(
                    self.s2, "apply_mount_plan",
                    lambda *a, **k: {
                        "ok": False, "owned_mounts": [],
                        "operations": [{
                            "id": "kde_lower_loop_mount",
                            "action": "blocked", "ok": False,
                            "reason": "lower_empty",
                        }],
                    }), \
                mock.patch.object(
                    self.s2, "_start_session",
                    lambda *a, **k: started.append(True) or []), \
                mock.patch.object(
                    self.s2, "_safe_return",
                    lambda *a, **k: {"ok": True, "failures": []}), \
                mock.patch.object(self.s2, "RUNTIME_DIR", runtime_dir), \
                mock.patch.object(self.s2, "KDE_ROOT", self.kde_root):
            args = types.SimpleNamespace(
                launch_json=None, manual_return=None,
                boot_sha16=None, run_marker="lower1")
            status = self.s2.run_live(args, ROOT)
        self.assertFalse(status["ok"])
        self.assertEqual(started, [])
        self.assertEqual(status["reason"], "mount_plan_failed")
        self.assertIn("lower_empty", status["detail"]["mount_failures"])
        self.assertEqual(status["detail"]["mount_failure"], "lower_empty")


if __name__ == "__main__":
    unittest.main()
