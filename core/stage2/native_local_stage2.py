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

This module is the public facade.  It uses ordinary explicit imports from the
split implementation modules; live execution receives optional dependency
overrides via ``run_live(..., deps=...)`` instead of dynamic global syncing.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.dont_write_bytecode = True

_PACKAGE_ROOT = str(Path(__file__).resolve().parents[2])
if _PACKAGE_ROOT not in sys.path:
    sys.path.insert(0, _PACKAGE_ROOT)

from core.stage2.common import (
    BOOT_SHA_RE, BRIDGE_BINARIES, BRIDGE_FILES, BRIDGE_PRELOAD_ALT_IN,
    BRIDGE_PRELOAD_IN, DEV_NODE_SPECS, DEV_ROOT, HELPER_ROOT_IN, HEX64_RE,
    HOST_EPOCH_MAX, HOST_EPOCH_MIN, KDE_LOWER, KDE_LOWER_REQUIRED_FILES,
    KDE_ROOT, MAX_LOG_LINES, OPTIONAL_DEV_NODE_SPECS, OPTIONAL_SESSION_ROLES,
    OVERLAY_UPPER, OVERLAY_WORK, PERSIST_DEVICE_CANDIDATES,
    PERSIST_DEVICE_NAME, PERSIST_DEVICE_PATH, PERSIST_HOME, PERSIST_ROOT,
    PMIC_POWER_MARKERS, POWER_KEY_ARM_RETRY_INTERVAL,
    POWER_KEY_SCAN_INTERVAL, PROFILE_IN, PROFILE_REL, RAW_USERDATA_PARTITION,
    REQUIRED_SESSION_ROLES, RUN_MARKER_RE, RUNTIME_DIR, RUNTIME_FILES,
    SAFE_RETURN_MEMBER, SAFE_RETURN_STAGED_IN, SAFE_RETURN_STAGED_REL,
    SCHEMA, THERMAL_INVALID_LIMIT, THERMAL_SAMPLE_INTERVAL, TIMEZONE,
    TIMERS_PUBLIC, TIMERS_RUNTIME, TOUCH_BRIDGE_IN, XDG_RUNTIME_IN,
    XDG_RUNTIME_REL, ZONEINFO_PATH, Stage2Error, _atomic_json, _boot_sha16,
    _effective_timers, _is_int, _load_launch, _mount_entries_for, _mount_for,
    _mount_unescape, _p, _parse_bool_like, _parse_epoch, _read_json_bounded,
    _read_mountinfo, _require, _run_command, _sha256_bytes, _sha256_file,
    _top_mount_entry, _uptime, _validate_timers,
)
from core.stage2.lifecycle import (
    _build_parser, _default_package_root, _invoke_safe_return, _load_helpers,
    _ordered_power_rows, _persist_return_reason, _power_key_node_readable,
    _power_key_snapshot, _read_battery_temp_c, _return_requested,
    _safe_return, _safe_return_candidates, _safe_return_pin, _stop_children,
    _thermal_unavailable_verdict, _thermal_verdict_fresh, _write_heartbeat,
    _write_return_intent, build_plan, main, run_live,
)
from core.stage2.mounts import (
    KDE_ROOTFS_IMAGE_CANDIDATES, _dev_major_minor, _dev_node_state,
    _device_text, _dm_mapping_name, _is_forbidden_persist_path,
    _kde_lower_content_state, _persist_mount_source_matches,
    _probe_persist_mapping, _uhid_minor, _unmount_owned,
    _verify_kde_lower_mount, apply_mount_plan, build_mount_plan,
    probe_dev_nodes, repair_dev_nodes,
)
from core.stage2.services import (
    _Child, _binary_in_chroot, _open_log, _resolve_python_in_chroot,
    _run_steps_best_effort, _select_ime, _select_preload, _service_plan,
    _session_env, _session_plan, _spawn_chroot, _start_audio, _start_bridges,
    _start_connectivity, _start_dynfreq, _start_sensors, _start_session,
    _teardown_plan, _wait_socket, build_bluetooth_steps,
)
from core.stage2.staging import (
    _install_localtime, _set_wall_clock_ctypes, apply_wall_clock,
    build_clock_plan, stage_runtime_files, stage_runtime_plan,
)

__all__ = [
    "BOOT_SHA_RE", "BRIDGE_BINARIES", "BRIDGE_FILES", "BRIDGE_PRELOAD_ALT_IN",
    "BRIDGE_PRELOAD_IN", "DEV_NODE_SPECS", "DEV_ROOT", "HELPER_ROOT_IN",
    "HEX64_RE", "HOST_EPOCH_MAX", "HOST_EPOCH_MIN", "KDE_LOWER",
    "KDE_LOWER_REQUIRED_FILES", "KDE_ROOT", "KDE_ROOTFS_IMAGE_CANDIDATES",
    "MAX_LOG_LINES", "OPTIONAL_DEV_NODE_SPECS", "OPTIONAL_SESSION_ROLES",
    "OVERLAY_UPPER", "OVERLAY_WORK", "PERSIST_DEVICE_CANDIDATES",
    "PERSIST_DEVICE_NAME", "PERSIST_DEVICE_PATH", "PERSIST_HOME",
    "PERSIST_ROOT", "PMIC_POWER_MARKERS", "POWER_KEY_ARM_RETRY_INTERVAL",
    "POWER_KEY_SCAN_INTERVAL", "PROFILE_IN", "PROFILE_REL",
    "RAW_USERDATA_PARTITION", "REQUIRED_SESSION_ROLES", "RUN_MARKER_RE",
    "RUNTIME_DIR", "RUNTIME_FILES", "SAFE_RETURN_MEMBER",
    "SAFE_RETURN_STAGED_IN", "SAFE_RETURN_STAGED_REL", "SCHEMA",
    "THERMAL_INVALID_LIMIT", "THERMAL_SAMPLE_INTERVAL", "TIMEZONE",
    "TIMERS_PUBLIC", "TIMERS_RUNTIME", "TOUCH_BRIDGE_IN", "XDG_RUNTIME_IN",
    "XDG_RUNTIME_REL", "ZONEINFO_PATH", "Stage2Error", "_Child",
    "_atomic_json", "_binary_in_chroot", "_boot_sha16", "_build_parser",
    "_default_package_root", "_dev_major_minor", "_dev_node_state",
    "_device_text", "_dm_mapping_name", "_effective_timers",
    "_install_localtime", "_invoke_safe_return", "_is_forbidden_persist_path",
    "_is_int", "_kde_lower_content_state", "_load_helpers", "_load_launch",
    "_mount_entries_for", "_mount_for", "_mount_unescape", "_open_log",
    "_ordered_power_rows", "_p", "_parse_bool_like", "_parse_epoch",
    "_persist_mount_source_matches", "_persist_return_reason",
    "_power_key_node_readable", "_power_key_snapshot", "_probe_persist_mapping",
    "_read_battery_temp_c", "_read_json_bounded", "_read_mountinfo",
    "_require", "_resolve_python_in_chroot", "_return_requested",
    "_run_command", "_run_steps_best_effort", "_safe_return",
    "_safe_return_candidates", "_safe_return_pin", "_select_ime",
    "_select_preload", "_service_plan", "_session_env", "_session_plan",
    "_set_wall_clock_ctypes", "_sha256_bytes", "_sha256_file",
    "_spawn_chroot", "_start_audio", "_start_bridges", "_start_connectivity",
    "_start_dynfreq", "_start_sensors", "_start_session", "_stop_children",
    "_teardown_plan", "_thermal_unavailable_verdict", "_thermal_verdict_fresh",
    "_top_mount_entry", "_uhid_minor", "_unmount_owned", "_uptime",
    "_validate_timers", "_verify_kde_lower_mount", "_wait_socket",
    "_write_heartbeat", "_write_return_intent", "apply_mount_plan",
    "apply_wall_clock", "build_bluetooth_steps", "build_clock_plan",
    "build_mount_plan", "build_plan", "main", "probe_dev_nodes",
    "repair_dev_nodes", "run_live", "stage_runtime_files",
    "stage_runtime_plan",
]

if __name__ == "__main__":
    raise SystemExit(main())
