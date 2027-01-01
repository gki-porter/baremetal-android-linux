#!/usr/bin/env python3
# Copyright (c) 2026 BareMetal-Linux contributors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Stage 2 native session and desktop hardware orchestrator.

The default mode is a read-only plan (``--check-plan`` / ``--dry-run``) that
performs zero device writes and prints a complete JSON plan.  ``--live``
executes on the native device only and performs, in order:

1. idempotent repair of ``/dev/urandom``, ``/dev/random``, ``/dev/uhid`` and
   the ``/dev/shm`` tmpfs;
2. persistent ext4 mount, OverlayFS upper/work/merged layout and the ext4
   home bind mount under ``/mnt/kde_root/root``;
3. wall-clock and ``Asia/Shanghai`` timezone seeding (fail-soft);
4. runtime staging of the public helper modules from the package;
5. display/touch stack: Quad-LM ``LD_PRELOAD=libdrm_duallm_kde.so`` and the
   ``vts_thp_uinput`` touch bridge;
6. audio stack: PipeWire, WirePlumber, PipeWire-Pulse and the
   ``pw_agm_mic_bridge.py`` microphone bridge;
7. connectivity: WCN7750 Wi-Fi and the 8M Bluetooth UART/BlueZ stack;
8. ``hexagonrpcd`` sensors;
9. supervisor-owned ``powerkey_screen_fix.py``, ``touch_inhibit_fix.py``,
   ``thermal_guard_fix.py`` and the ``dynfreq.py`` daemon;
10. ``kwin_wayland`` + ``plasmashell`` + ``maliit-keyboard`` / ``fcitx5``
    session supervision, bounded safety timers and the
    ``teardown_return_fix.py`` safe-return handoff.
"""
from __future__ import annotations
import functools
import os
from pathlib import Path
import sys
import time

sys.dont_write_bytecode = True

_PACKAGE_ROOT = str(Path(__file__).resolve().parents[2])
if _PACKAGE_ROOT not in sys.path:
    sys.path.insert(0, _PACKAGE_ROOT)

from core.stage2 import common as _common
from core.stage2 import lifecycle as _lifecycle
from core.stage2 import mounts as _mounts
from core.stage2 import services as _services
from core.stage2 import staging as _staging


def _restore_originals():
    for module in (_common, _mounts, _staging, _services, _lifecycle):
        originals = getattr(module, "_ORIGINAL_FUNCTIONS", {})
        for name, value in originals.items():
            setattr(module, name, value)


_restore_originals()

# Exported facade names and their implementation modules.
_FACADE_MODULES = {}
_SYNC_NAMES = [
    "os", "sys", "time",
    "Stage2Error",
    "_require",
    "_sha256_bytes",
    "_sha256_file",
    "_is_int",
    "_p",
    "_read_json_bounded",
    "_atomic_json",
    "_uptime",
    "_boot_sha16",
    "_parse_epoch",
    "_validate_timers",
    "_parse_bool_like",
    "_load_launch",
    "_effective_timers",
    "_mount_unescape",
    "_read_mountinfo",
    "_mount_for",
    "_mount_entries_for",
    "_top_mount_entry",
    "_dev_node_state",
    "_uhid_minor",
    "probe_dev_nodes",
    "repair_dev_nodes",
    "_device_text",
    "_is_forbidden_persist_path",
    "_dev_major_minor",
    "_dm_mapping_name",
    "_probe_persist_mapping",
    "_persist_mount_source_matches",
    "_kde_lower_content_state",
    "_verify_kde_lower_mount",
    "build_mount_plan",
    "_run_command",
    "apply_mount_plan",
    "_set_wall_clock_ctypes",
    "_install_localtime",
    "build_clock_plan",
    "apply_wall_clock",
    "stage_runtime_plan",
    "stage_runtime_files",
    "_service_plan",
    "_session_plan",
    "_teardown_plan",
    "build_plan",
    "_resolve_python_in_chroot",
    "_select_preload",
    "_select_ime",
    "_session_env",
    "_Child",
    "_open_log",
    "_spawn_chroot",
    "_wait_socket",
    "_binary_in_chroot",
    "_start_audio",
    "_run_steps_best_effort",
    "_start_connectivity",
    "_start_sensors",
    "_start_dynfreq",
    "_start_bridges",
    "_start_session",
    "_load_helpers",
    "_read_battery_temp_c",
    "_write_heartbeat",
    "_return_requested",
    "_stop_children",
    "_unmount_owned",
    "_persist_return_reason",
    "_write_return_intent",
    "_safe_return_pin",
    "_safe_return_candidates",
    "_invoke_safe_return",
    "_ordered_power_rows",
    "_power_key_node_readable",
    "_power_key_snapshot",
    "_thermal_unavailable_verdict",
    "_thermal_verdict_fresh",
    "_safe_return",
    "run_live",
    "_build_parser",
    "_default_package_root",
    "main",
]

def _sync_module(module):
    """Project current facade overrides onto one implementation module."""
    namespace = globals()
    for name in _SYNC_NAMES:
        if name in namespace:
            setattr(module, name, namespace[name])

def _unwrap_impl(impl):
    seen = set()
    while hasattr(impl, "__facade_impl__") and id(impl) not in seen:
        seen.add(id(impl))
        impl = impl.__facade_impl__
    return impl


def _make_wrapper(name, module, impl):
    originals = getattr(module, "_ORIGINAL_FUNCTIONS", {})
    if name in originals:
        impl = originals[name]
    impl = _unwrap_impl(impl)
    @functools.wraps(impl)
    def wrapper(*args, **kwargs):
        _sync_module(module)
        return impl(*args, **kwargs)
    wrapper.__facade_impl__ = impl
    return wrapper


SCHEMA = _common.SCHEMA
TIMEZONE = _common.TIMEZONE
ZONEINFO_PATH = _common.ZONEINFO_PATH
DEV_ROOT = _common.DEV_ROOT
KDE_ROOT = _common.KDE_ROOT
KDE_LOWER = _common.KDE_LOWER
PERSIST_ROOT = _common.PERSIST_ROOT
PERSIST_DEVICE_NAME = _common.PERSIST_DEVICE_NAME
PERSIST_DEVICE_PATH = _common.PERSIST_DEVICE_PATH
PERSIST_DEVICE_CANDIDATES = _common.PERSIST_DEVICE_CANDIDATES
RAW_USERDATA_PARTITION = _common.RAW_USERDATA_PARTITION
OVERLAY_UPPER = _common.OVERLAY_UPPER
OVERLAY_WORK = _common.OVERLAY_WORK
PERSIST_HOME = _common.PERSIST_HOME
RUNTIME_DIR = _common.RUNTIME_DIR
XDG_RUNTIME_REL = _common.XDG_RUNTIME_REL
XDG_RUNTIME_IN = _common.XDG_RUNTIME_IN
HELPER_ROOT_IN = _common.HELPER_ROOT_IN
PROFILE_REL = _common.PROFILE_REL
PROFILE_IN = _common.PROFILE_IN
BRIDGE_PRELOAD_IN = _common.BRIDGE_PRELOAD_IN
BRIDGE_PRELOAD_ALT_IN = _common.BRIDGE_PRELOAD_ALT_IN
TOUCH_BRIDGE_IN = _common.TOUCH_BRIDGE_IN
SAFE_RETURN_MEMBER = _common.SAFE_RETURN_MEMBER
SAFE_RETURN_STAGED_REL = _common.SAFE_RETURN_STAGED_REL
SAFE_RETURN_STAGED_IN = _common.SAFE_RETURN_STAGED_IN
KDE_LOWER_REQUIRED_FILES = _common.KDE_LOWER_REQUIRED_FILES
DEV_NODE_SPECS = _common.DEV_NODE_SPECS
OPTIONAL_DEV_NODE_SPECS = _common.OPTIONAL_DEV_NODE_SPECS
TIMERS_PUBLIC = _common.TIMERS_PUBLIC
TIMERS_RUNTIME = _common.TIMERS_RUNTIME
RUN_MARKER_RE = _common.RUN_MARKER_RE
BOOT_SHA_RE = _common.BOOT_SHA_RE
HEX64_RE = _common.HEX64_RE
HOST_EPOCH_MIN = _common.HOST_EPOCH_MIN
HOST_EPOCH_MAX = _common.HOST_EPOCH_MAX
REQUIRED_SESSION_ROLES = _common.REQUIRED_SESSION_ROLES
OPTIONAL_SESSION_ROLES = _common.OPTIONAL_SESSION_ROLES
PMIC_POWER_MARKERS = _common.PMIC_POWER_MARKERS
POWER_KEY_SCAN_INTERVAL = _common.POWER_KEY_SCAN_INTERVAL
POWER_KEY_ARM_RETRY_INTERVAL = _common.POWER_KEY_ARM_RETRY_INTERVAL
THERMAL_SAMPLE_INTERVAL = _common.THERMAL_SAMPLE_INTERVAL
THERMAL_INVALID_LIMIT = _common.THERMAL_INVALID_LIMIT
RUNTIME_FILES = _common.RUNTIME_FILES
BRIDGE_FILES = _common.BRIDGE_FILES
BRIDGE_BINARIES = _common.BRIDGE_BINARIES
MAX_LOG_LINES = _common.MAX_LOG_LINES
KDE_ROOTFS_IMAGE_CANDIDATES = _mounts.KDE_ROOTFS_IMAGE_CANDIDATES
Stage2Error = _common.Stage2Error
_Child = _services._Child

# Function wrappers keep all historical monkeypatching points on the
# facade effective inside the split implementation modules.
_require = _make_wrapper("_require", _common, _common._require)
_sha256_bytes = _make_wrapper("_sha256_bytes", _common, _common._sha256_bytes)
_sha256_file = _make_wrapper("_sha256_file", _common, _common._sha256_file)
_is_int = _make_wrapper("_is_int", _common, _common._is_int)
_p = _make_wrapper("_p", _common, _common._p)
_read_json_bounded = _make_wrapper("_read_json_bounded", _common, _common._read_json_bounded)
_atomic_json = _make_wrapper("_atomic_json", _common, _common._atomic_json)
_uptime = _make_wrapper("_uptime", _common, _common._uptime)
_boot_sha16 = _make_wrapper("_boot_sha16", _common, _common._boot_sha16)
_parse_epoch = _make_wrapper("_parse_epoch", _common, _common._parse_epoch)
_validate_timers = _make_wrapper("_validate_timers", _common, _common._validate_timers)
_parse_bool_like = _make_wrapper("_parse_bool_like", _common, _common._parse_bool_like)
_load_launch = _make_wrapper("_load_launch", _common, _common._load_launch)
_effective_timers = _make_wrapper("_effective_timers", _common, _common._effective_timers)
_mount_unescape = _make_wrapper("_mount_unescape", _common, _common._mount_unescape)
_read_mountinfo = _make_wrapper("_read_mountinfo", _common, _common._read_mountinfo)
_mount_for = _make_wrapper("_mount_for", _common, _common._mount_for)
_mount_entries_for = _make_wrapper("_mount_entries_for", _common, _common._mount_entries_for)
_top_mount_entry = _make_wrapper("_top_mount_entry", _common, _common._top_mount_entry)
_dev_node_state = _make_wrapper("_dev_node_state", _mounts, _mounts._dev_node_state)
_uhid_minor = _make_wrapper("_uhid_minor", _mounts, _mounts._uhid_minor)
probe_dev_nodes = _make_wrapper("probe_dev_nodes", _mounts, _mounts.probe_dev_nodes)
repair_dev_nodes = _make_wrapper("repair_dev_nodes", _mounts, _mounts.repair_dev_nodes)
_device_text = _make_wrapper("_device_text", _mounts, _mounts._device_text)
_is_forbidden_persist_path = _make_wrapper("_is_forbidden_persist_path", _mounts, _mounts._is_forbidden_persist_path)
_dev_major_minor = _make_wrapper("_dev_major_minor", _mounts, _mounts._dev_major_minor)
_dm_mapping_name = _make_wrapper("_dm_mapping_name", _mounts, _mounts._dm_mapping_name)
_probe_persist_mapping = _make_wrapper("_probe_persist_mapping", _mounts, _mounts._probe_persist_mapping)
_persist_mount_source_matches = _make_wrapper("_persist_mount_source_matches", _mounts, _mounts._persist_mount_source_matches)
_kde_lower_content_state = _make_wrapper("_kde_lower_content_state", _mounts, _mounts._kde_lower_content_state)
_verify_kde_lower_mount = _make_wrapper("_verify_kde_lower_mount", _mounts, _mounts._verify_kde_lower_mount)
build_mount_plan = _make_wrapper("build_mount_plan", _mounts, _mounts.build_mount_plan)
_run_command = _make_wrapper("_run_command", _common, _common._run_command)
apply_mount_plan = _make_wrapper("apply_mount_plan", _mounts, _mounts.apply_mount_plan)
_set_wall_clock_ctypes = _make_wrapper("_set_wall_clock_ctypes", _staging, _staging._set_wall_clock_ctypes)
_install_localtime = _make_wrapper("_install_localtime", _staging, _staging._install_localtime)
build_clock_plan = _make_wrapper("build_clock_plan", _staging, _staging.build_clock_plan)
apply_wall_clock = _make_wrapper("apply_wall_clock", _staging, _staging.apply_wall_clock)
stage_runtime_plan = _make_wrapper("stage_runtime_plan", _staging, _staging.stage_runtime_plan)
stage_runtime_files = _make_wrapper("stage_runtime_files", _staging, _staging.stage_runtime_files)
_service_plan = _make_wrapper("_service_plan", _services, _services._service_plan)
_session_plan = _make_wrapper("_session_plan", _services, _services._session_plan)
_teardown_plan = _make_wrapper("_teardown_plan", _services, _services._teardown_plan)
build_plan = _make_wrapper("build_plan", _lifecycle, _lifecycle.build_plan)
_resolve_python_in_chroot = _make_wrapper("_resolve_python_in_chroot", _services, _services._resolve_python_in_chroot)
_select_preload = _make_wrapper("_select_preload", _services, _services._select_preload)
_select_ime = _make_wrapper("_select_ime", _services, _services._select_ime)
_session_env = _make_wrapper("_session_env", _services, _services._session_env)
_open_log = _make_wrapper("_open_log", _services, _services._open_log)
_spawn_chroot = _make_wrapper("_spawn_chroot", _services, _services._spawn_chroot)
_wait_socket = _make_wrapper("_wait_socket", _services, _services._wait_socket)
_binary_in_chroot = _make_wrapper("_binary_in_chroot", _services, _services._binary_in_chroot)
_start_audio = _make_wrapper("_start_audio", _services, _services._start_audio)
_run_steps_best_effort = _make_wrapper("_run_steps_best_effort", _services, _services._run_steps_best_effort)
_start_connectivity = _make_wrapper("_start_connectivity", _services, _services._start_connectivity)
_start_sensors = _make_wrapper("_start_sensors", _services, _services._start_sensors)
_start_dynfreq = _make_wrapper("_start_dynfreq", _services, _services._start_dynfreq)
_start_bridges = _make_wrapper("_start_bridges", _services, _services._start_bridges)
_start_session = _make_wrapper("_start_session", _services, _services._start_session)
_load_helpers = _make_wrapper("_load_helpers", _lifecycle, _lifecycle._load_helpers)
_read_battery_temp_c = _make_wrapper("_read_battery_temp_c", _lifecycle, _lifecycle._read_battery_temp_c)
_write_heartbeat = _make_wrapper("_write_heartbeat", _lifecycle, _lifecycle._write_heartbeat)
_return_requested = _make_wrapper("_return_requested", _lifecycle, _lifecycle._return_requested)
_stop_children = _make_wrapper("_stop_children", _lifecycle, _lifecycle._stop_children)
_unmount_owned = _make_wrapper("_unmount_owned", _mounts, _mounts._unmount_owned)
_persist_return_reason = _make_wrapper("_persist_return_reason", _lifecycle, _lifecycle._persist_return_reason)
_write_return_intent = _make_wrapper("_write_return_intent", _lifecycle, _lifecycle._write_return_intent)
_safe_return_pin = _make_wrapper("_safe_return_pin", _lifecycle, _lifecycle._safe_return_pin)
_safe_return_candidates = _make_wrapper("_safe_return_candidates", _lifecycle, _lifecycle._safe_return_candidates)
_invoke_safe_return = _make_wrapper("_invoke_safe_return", _lifecycle, _lifecycle._invoke_safe_return)
_ordered_power_rows = _make_wrapper("_ordered_power_rows", _lifecycle, _lifecycle._ordered_power_rows)
_power_key_node_readable = _make_wrapper("_power_key_node_readable", _lifecycle, _lifecycle._power_key_node_readable)
_power_key_snapshot = _make_wrapper("_power_key_snapshot", _lifecycle, _lifecycle._power_key_snapshot)
_thermal_unavailable_verdict = _make_wrapper("_thermal_unavailable_verdict", _lifecycle, _lifecycle._thermal_unavailable_verdict)
_thermal_verdict_fresh = _make_wrapper("_thermal_verdict_fresh", _lifecycle, _lifecycle._thermal_verdict_fresh)
_safe_return = _make_wrapper("_safe_return", _lifecycle, _lifecycle._safe_return)
run_live = _make_wrapper("run_live", _lifecycle, _lifecycle.run_live)
_build_parser = _make_wrapper("_build_parser", _lifecycle, _lifecycle._build_parser)
_default_package_root = _make_wrapper("_default_package_root", _lifecycle, _lifecycle._default_package_root)
main = _make_wrapper("main", _lifecycle, _lifecycle.main)

build_bluetooth_steps = _unwrap_impl(_services.build_bluetooth_steps)
_SYNC_NAMES.extend([
    "SCHEMA", "TIMEZONE", "ZONEINFO_PATH", "DEV_ROOT", "KDE_ROOT",
    "KDE_LOWER", "PERSIST_ROOT", "PERSIST_DEVICE_NAME",
    "PERSIST_DEVICE_PATH", "PERSIST_DEVICE_CANDIDATES",
    "RAW_USERDATA_PARTITION", "OVERLAY_UPPER", "OVERLAY_WORK",
    "PERSIST_HOME", "RUNTIME_DIR", "XDG_RUNTIME_REL", "XDG_RUNTIME_IN",
    "HELPER_ROOT_IN", "PROFILE_REL", "PROFILE_IN", "BRIDGE_PRELOAD_IN",
    "BRIDGE_PRELOAD_ALT_IN", "TOUCH_BRIDGE_IN", "SAFE_RETURN_MEMBER",
    "SAFE_RETURN_STAGED_REL", "SAFE_RETURN_STAGED_IN",
    "KDE_LOWER_REQUIRED_FILES", "DEV_NODE_SPECS",
    "OPTIONAL_DEV_NODE_SPECS", "TIMERS_PUBLIC", "TIMERS_RUNTIME",
    "RUN_MARKER_RE", "BOOT_SHA_RE", "HEX64_RE", "HOST_EPOCH_MIN",
    "HOST_EPOCH_MAX", "REQUIRED_SESSION_ROLES", "OPTIONAL_SESSION_ROLES",
    "PMIC_POWER_MARKERS", "POWER_KEY_SCAN_INTERVAL",
    "POWER_KEY_ARM_RETRY_INTERVAL", "THERMAL_SAMPLE_INTERVAL",
    "THERMAL_INVALID_LIMIT", "RUNTIME_FILES", "BRIDGE_FILES",
    "BRIDGE_BINARIES", "MAX_LOG_LINES", "KDE_ROOTFS_IMAGE_CANDIDATES",
    "build_bluetooth_steps",
])

if __name__ == "__main__":
    raise SystemExit(main())
