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
"""Stage 2 service, session and hardware bridge planning and start-up."""
from __future__ import annotations

import os
from pathlib import Path
import stat
import subprocess
import time

from .common import (
    BRIDGE_PRELOAD_ALT_IN,
    BRIDGE_PRELOAD_IN,
    HELPER_ROOT_IN,
    KDE_ROOT,
    PROFILE_IN,
    REQUIRED_SESSION_ROLES,
    OPTIONAL_SESSION_ROLES,
    TIMEZONE,
    TOUCH_BRIDGE_IN,
    XDG_RUNTIME_IN,
    XDG_RUNTIME_REL,
    Stage2Error,
    _p,
    _run_command,
)

# The single source of truth for both --check-plan/--dry-run output and the
# live Bluetooth bring-up.  Every step in the plan is executed in order.
BLUETOOTH_STEP_DEFINITIONS = (
    {
        "name": "attach",
        "role": "bt_8m_attach",
        "argv": ["/usr/bin/btattach", "-B", "/dev/ttyHS0", "-P", "qca"],
        "mode": "spawn",
        "log": "/run/baremetal-linux/bt8m.log",
        "requires_uart": "/dev/ttyHS0",
        "missing_status": "missing_binary_or_uart",
    },
    {
        "name": "bluetoothd",
        "role": "bluetoothd",
        "argv": ["/usr/lib/bluetooth/bluetoothd"],
        "mode": "spawn",
        "log": "/run/baremetal-linux/bluetoothd.log",
        "missing_status": "missing_binary",
    },
    {
        "name": "power_on",
        "role": "bt_8m_power_on",
        "argv": ["/usr/bin/bluetoothctl", "power", "on"],
        "mode": "command",
        "missing_status": "missing_binary",
    },
)
_BLUETOOTH_STEP_RUNTIME = {
    step["name"]: step for step in BLUETOOTH_STEP_DEFINITIONS
}


def build_bluetooth_steps():
    """Return the shared public Bluetooth step list for plan and execute."""
    return [
        {
            "name": step["name"],
            "role": step["role"],
            "argv": list(step["argv"]),
            "mode": step["mode"],
        }
        for step in BLUETOOTH_STEP_DEFINITIONS
    ]


def _resolve_python_in_chroot(kde_root):
    candidates = ("/usr/bin/python3", "/usr/bin/python3.14",
                  "/usr/bin/python3.11")
    for candidate in candidates:
        if (Path(kde_root) / candidate.lstrip("/")).is_file():
            return candidate
    return None


def _select_preload(kde_root):
    if (Path(kde_root) / BRIDGE_PRELOAD_IN.lstrip("/")).is_file():
        return BRIDGE_PRELOAD_IN
    if (Path(kde_root) / BRIDGE_PRELOAD_ALT_IN.lstrip("/")).is_file():
        return BRIDGE_PRELOAD_ALT_IN
    return None


def _select_ime(kde_root):
    selector = Path(kde_root) / "root" / ".config" / "m5-ime"
    try:
        value = selector.read_text(encoding="utf-8",
                                   errors="replace").strip().lower()
    except OSError:
        value = ""
    return "fcitx5" if value == "fcitx5" else "maliit-keyboard"


def _session_env(kde_root, preload):
    env = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": "/root",
        "USER": "root",
        "LOGNAME": "root",
        "TZ": TIMEZONE,
        "XDG_RUNTIME_DIR": XDG_RUNTIME_IN,
        "XDG_CONFIG_HOME": "/root/.config",
        "XDG_CACHE_HOME": "/root/.cache",
        "XDG_DATA_HOME": "/root/.local/share",
        "XDG_SESSION_TYPE": "wayland",
        "WAYLAND_DISPLAY": "wayland-0",
        "QT_QPA_PLATFORM": "wayland",
        "DBUS_SESSION_BUS_ADDRESS":
            "unix:path=" + XDG_RUNTIME_IN + "/bus",
        "BML_PROFILE": PROFILE_IN,
        "PYTHONPATH": HELPER_ROOT_IN,
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    if preload:
        env["LD_PRELOAD"] = preload
    return env


class _Child:
    def __init__(self, role, process, log_path):
        self.role = role
        self.process = process
        self.log_path = log_path

    def alive(self):
        return self.process.poll() is None

    def returncode(self):
        return self.process.poll()


def _open_log(path):
    path = Path(path)
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags, 0o644)
    return os.fdopen(descriptor, "ab", buffering=0)


def _spawn_chroot(kde_root, role, argv, env, log_path, children,
                  expected_binary=None):
    full_argv = ["chroot", str(kde_root)] + list(argv)
    log_handle = _open_log(log_path)
    try:
        process = subprocess.Popen(
            full_argv, stdin=subprocess.DEVNULL, stdout=log_handle,
            stderr=subprocess.STDOUT, env=env, close_fds=True,
            start_new_session=True)
    except OSError as exc:
        log_handle.close()
        return {"role": role, "status": "spawn_failed",
                "error": type(exc).__name__}
    finally:
        try:
            log_handle.close()
        except OSError:
            pass
    child = _Child(role, process, log_path)
    children[role] = child
    return {"role": role, "status": "started", "pid": process.pid,
            "argv": list(argv)}


def _wait_socket(kde_root, relative, process, timeout=10.0):
    target = Path(kde_root) / relative
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process is not None and process.poll() is not None:
            return False
        try:
            info = os.lstat(target)
            if stat.S_ISSOCK(info.st_mode):
                return True
        except OSError:
            pass
        time.sleep(0.1)
    return False


def _binary_in_chroot(kde_root, path):
    return (Path(kde_root) / path.lstrip("/")).is_file()


def _prepare_runtime_dir(kde_root):
    runtime = Path(kde_root) / XDG_RUNTIME_REL
    runtime.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        os.chmod(runtime, 0o700)
    except OSError:
        pass


def _start_audio_daemon(kde_root, role, argv, audio_env, log_path,
                        children, socket_relative):
    if not _binary_in_chroot(kde_root, argv[0]):
        return [{"role": role, "status": "missing_binary"}]
    result = _spawn_chroot(
        kde_root, role, argv, audio_env, log_path, children)
    records = [result]
    if result["status"] == "started" and socket_relative is not None:
        child = children.get(role)
        if not _wait_socket(
                kde_root, socket_relative,
                child.process if child else None, 10.0):
            records.append({"role": role, "status": "socket_timeout"})
    return records


def _start_audio(kde_root, python_bin, env, children):
    records = []
    _prepare_runtime_dir(kde_root)
    audio_env = dict(env)
    audio_env.pop("LD_PRELOAD", None)
    audio_env["PULSE_RUNTIME_PATH"] = XDG_RUNTIME_IN + "/pulse"
    audio_env["PULSE_SERVER"] = "unix:" + XDG_RUNTIME_IN + "/pulse/native"
    audio_env["PIPEWIRE_RUNTIME_DIR"] = XDG_RUNTIME_IN
    records.extend(_start_audio_daemon(
        kde_root, "pipewire", ["/usr/bin/pipewire"], audio_env,
        "/run/baremetal-linux/pipewire.log", children,
        XDG_RUNTIME_REL + "/pipewire-0"))
    records.extend(_start_audio_daemon(
        kde_root, "wireplumber", ["/usr/bin/wireplumber"], audio_env,
        "/run/baremetal-linux/wireplumber.log", children, None))
    records.extend(_start_audio_daemon(
        kde_root, "pipewire-pulse", ["/usr/bin/pipewire-pulse"], audio_env,
        "/run/baremetal-linux/pipewire-pulse.log", children,
        XDG_RUNTIME_REL + "/pulse/native"))
    if python_bin and _binary_in_chroot(
            kde_root, HELPER_ROOT_IN + "/core/audio/pw_agm_mic_bridge.py"):
        records.append(_spawn_chroot(
            kde_root, "pw_agm_mic_bridge",
            [python_bin, "-B",
             HELPER_ROOT_IN + "/core/audio/pw_agm_mic_bridge.py",
             "--log", "/run/baremetal-linux/mic-bridge.log",
             "--status", "/run/baremetal-linux/mic-bridge.json"],
            audio_env, "/run/baremetal-linux/mic-bridge.out.log",
            children))
    else:
        records.append({"role": "pw_agm_mic_bridge",
                        "status": "missing_binary"})
    return records


def _run_steps_best_effort(kde_root, role, steps, env, log_name, timeout=8):
    records = []
    for step in steps:
        argv = step["argv"]
        if not _binary_in_chroot(kde_root, argv[0]):
            records.append({"role": role, "step": step.get("name"),
                            "status": "missing_binary"})
            continue
        done = _run_command(["chroot", str(kde_root)] + list(argv),
                            timeout=timeout, env=env)
        records.append({"role": role, "step": step.get("name"),
                        "status": "ok" if done.returncode == 0
                        else "failed",
                        "returncode": done.returncode})
    return {"role": role, "log": "/run/baremetal-linux/" + log_name,
            "records": records}


def _execute_bluetooth_step(kde_root, step, env, children):
    meta = _BLUETOOTH_STEP_RUNTIME[step["name"]]
    argv = list(step["argv"])
    base = {
        "role": step["role"],
        "step": step["name"],
        "argv": argv,
        "mode": step["mode"],
    }
    requires_uart = meta.get("requires_uart")
    if requires_uart and not Path(requires_uart).exists():
        return dict(base, status=meta["missing_status"])
    if not _binary_in_chroot(kde_root, argv[0]):
        return dict(base, status=meta["missing_status"])
    if step["mode"] == "spawn":
        result = _spawn_chroot(
            kde_root, step["role"], argv, env, meta["log"], children)
        result.update(base)
        return result
    done = _run_command(["chroot", str(kde_root)] + argv,
                        timeout=8, env=env)
    return dict(base, status="ok" if done.returncode == 0 else "failed",
                returncode=done.returncode)


def _start_connectivity(kde_root, env, children):
    wlan_env = dict(env)
    wlan_env.pop("LD_PRELOAD", None)
    wifi_steps = [
        {"name": "link_up",
         "argv": ["/sbin/ip", "link", "set", "wlan0", "up"]},
        {"name": "supplicant",
         "argv": ["/sbin/wpa_supplicant", "-B", "-D", "nl80211",
                  "-i", "wlan0", "-c",
                  "/etc/wpa_supplicant/wpa_supplicant.conf"]},
    ]
    wifi = _run_steps_best_effort(
        kde_root, "wifi_wcn7750", wifi_steps, wlan_env, "wifi.log")
    bt_steps = build_bluetooth_steps()
    bt_records = [
        _execute_bluetooth_step(kde_root, step, wlan_env, children)
        for step in bt_steps
    ]
    return {
        "wifi_wcn7750": wifi,
        "bt_8m": {"records": bt_records, "steps": bt_steps},
    }


def _start_sensors(kde_root, env, children):
    sensor_env = dict(env)
    sensor_env.pop("LD_PRELOAD", None)
    for candidate in (
            HELPER_ROOT_IN + "/bin/hexagonrpcd",
            "/usr/bin/hexagonrpcd",
            "/usr/bin/hexagonrpcd_v2"):
        if _binary_in_chroot(kde_root, candidate):
            return _spawn_chroot(
                kde_root, "hexagonrpcd", [candidate], sensor_env,
                "/run/baremetal-linux/hexagonrpcd.log", children)
    return {"role": "hexagonrpcd", "status": "missing_binary"}


def _start_dynfreq(kde_root, python_bin, env, children):
    if not python_bin or not _binary_in_chroot(
            kde_root, HELPER_ROOT_IN + "/core/thermal/dynfreq.py"):
        return {"role": "dynfreq", "status": "missing_binary"}
    dyn_env = dict(env)
    dyn_env.pop("LD_PRELOAD", None)
    dyn_env["PYTHONPATH"] = HELPER_ROOT_IN
    dyn_env["BML_PROFILE"] = PROFILE_IN
    return _spawn_chroot(
        kde_root, "dynfreq",
        [python_bin, "-B",
         HELPER_ROOT_IN + "/core/thermal/dynfreq.py",
         "--profile", PROFILE_IN, "--daemon"],
        dyn_env, "/run/baremetal-linux/dynfreq.log", children)


def _start_bridges(kde_root, env, children):
    preload = _select_preload(kde_root)
    records = {"preload": preload or "missing", "children": []}
    if _binary_in_chroot(kde_root, TOUCH_BRIDGE_IN):
        bridge_env = dict(env)
        bridge_env.pop("LD_PRELOAD", None)
        records["children"].append(_spawn_chroot(
            kde_root, "vts_thp_uinput", [TOUCH_BRIDGE_IN], bridge_env,
            "/run/baremetal-linux/touch-bridge.log", children))
    else:
        records["children"].append({"role": "vts_thp_uinput",
                                    "status": "missing_binary"})
    return records


def _start_dbus_session(kde_root, session_env, records):
    if not _binary_in_chroot(kde_root, "/usr/bin/dbus-daemon"):
        records.append({"role": "dbus_daemon", "status": "missing_binary"})
        raise Stage2Error("dbus_daemon_missing")
    done = _run_command(
        ["chroot", str(kde_root), "/usr/bin/dbus-daemon", "--session",
         "--address=unix:path=" + XDG_RUNTIME_IN + "/bus", "--fork"],
        timeout=5, env=session_env)
    records.append({"role": "dbus_daemon",
                    "status": "ok" if done.returncode == 0 else "failed",
                    "returncode": done.returncode})
    if done.returncode != 0:
        raise Stage2Error("dbus_session_start_failed")


def _start_kwin(kde_root, session_env, children, records):
    if not _binary_in_chroot(kde_root, "/usr/bin/kwin_wayland"):
        raise Stage2Error("kwin_wayland_missing")
    kwin = _spawn_chroot(
        kde_root, "kwin_wayland", ["/usr/bin/kwin_wayland", "--no-lockscreen"],
        session_env, "/run/baremetal-linux/kwin_wayland.log", children)
    records.append(kwin)
    if kwin["status"] != "started":
        raise Stage2Error("kwin_wayland_spawn_failed")
    if not _wait_socket(kde_root, XDG_RUNTIME_REL + "/wayland-0",
                        children["kwin_wayland"].process, 30.0):
        raise Stage2Error("kwin_wayland_not_ready")


def _start_shell_and_ime(kde_root, session_env, children, records):
    if _binary_in_chroot(kde_root, "/usr/bin/plasmashell"):
        records.append(_spawn_chroot(
            kde_root, "plasmashell",
            ["/usr/bin/plasmashell", "--no-respawn"], session_env,
            "/run/baremetal-linux/plasmashell.log", children))
    else:
        raise Stage2Error("plasmashell_missing")
    ime = _select_ime(kde_root)
    if ime == "fcitx5" and _binary_in_chroot(
            kde_root, "/usr/bin/fcitx5"):
        records.append(_spawn_chroot(
            kde_root, "fcitx5", ["/usr/bin/fcitx5", "-d"], session_env,
            "/run/baremetal-linux/fcitx5.log", children))
    elif _binary_in_chroot(kde_root, "/usr/bin/maliit-keyboard"):
        records.append(_spawn_chroot(
            kde_root, "maliit-keyboard", ["/usr/bin/maliit-keyboard"],
            session_env, "/run/baremetal-linux/maliit-keyboard.log",
            children))
    else:
        records.append({"role": ime, "status": "missing_binary"})


def _start_session(kde_root, python_bin, env, children):
    records = []
    preload = _select_preload(kde_root)
    session_env = _session_env(kde_root, preload)
    session_env["PATH"] = env.get("PATH", session_env["PATH"])
    _prepare_runtime_dir(kde_root)
    _start_dbus_session(kde_root, session_env, records)
    _start_kwin(kde_root, session_env, children, records)
    _start_shell_and_ime(kde_root, session_env, children, records)
    return records


def _service_display_entry():
    return {
        "role": "display_preload",
        "description": "Quad-LM display preload for KWin/Plasma",
        "source": "bridges/display/libdrm_duallm_kde.c",
        "library": "libdrm_duallm_kde.so",
        "preload_candidates": [BRIDGE_PRELOAD_IN, BRIDGE_PRELOAD_ALT_IN],
        "env": {"LD_PRELOAD": BRIDGE_PRELOAD_IN},
        "required": False,
        "idempotence": "shared object presence check; fail-soft if absent",
    }


def _service_touch_entry():
    return {
        "role": "touch_bridge",
        "description": "THP2 touch bridge vts_thp_uinput",
        "binary": TOUCH_BRIDGE_IN,
        "source": "bridges/touch/vts_thp_uinput.c",
        "argv": [TOUCH_BRIDGE_IN],
        "required": False,
        "fail_policy": "fail_soft_logged",
        "note": "KWin owns the resulting input event node; never grabbed",
    }


def _service_audio_entries():
    audio_pipewire = {
        "role": "audio_pipewire",
        "description": "PipeWire / WirePlumber / PipeWire-Pulse stack",
        "components": ["pipewire", "wireplumber", "pipewire-pulse"],
        "env": {
            "XDG_RUNTIME_DIR": XDG_RUNTIME_IN,
            "PULSE_RUNTIME_PATH": XDG_RUNTIME_IN + "/pulse",
            "PULSE_SERVER": "unix:" + XDG_RUNTIME_IN + "/pulse/native",
            "TZ": TIMEZONE,
        },
        "sockets": [
            _p(KDE_ROOT / XDG_RUNTIME_REL / "pipewire-0"),
            _p(KDE_ROOT / XDG_RUNTIME_REL / "pulse" / "native"),
        ],
        "required": False,
        "fail_policy": "fail_soft_desktop_continues",
        "start_order": "before_plasmashell",
    }
    audio_mic = {
        "role": "audio_mic_bridge",
        "description": "On-demand WCD939x microphone bridge",
        "script": HELPER_ROOT_IN + "/core/audio/pw_agm_mic_bridge.py",
        "argv": [
            "python3", "-B",
            HELPER_ROOT_IN + "/core/audio/pw_agm_mic_bridge.py",
            "--log", "/run/baremetal-linux/mic-bridge.log",
            "--status", "/run/baremetal-linux/mic-bridge.json",
        ],
        "env": {
            "PYTHONPATH": HELPER_ROOT_IN,
            "BML_PROFILE": PROFILE_IN,
            "XDG_RUNTIME_DIR": XDG_RUNTIME_IN,
            "PULSE_SERVER": "unix:" + XDG_RUNTIME_IN + "/pulse/native",
            "TZ": TIMEZONE,
        },
        "depends_on": ["audio_pipewire"],
        "required": False,
        "fail_policy": "fail_soft_logged",
    }
    return [audio_pipewire, audio_mic]


def _service_connectivity_entries():
    return [
        {
            "role": "wifi_wcn7750",
            "description": "WCN7750 Wi-Fi bring-up and supplicant service",
            "required": False,
            "fail_policy": "fail_soft_logged",
            "steps": [
                {"name": "link_up", "argv": ["/sbin/ip", "link", "set",
                                              "wlan0", "up"]},
                {"name": "supplicant",
                 "argv": ["/sbin/wpa_supplicant", "-B", "-D", "nl80211",
                          "-i", "wlan0", "-c",
                          "/etc/wpa_supplicant/wpa_supplicant.conf"]},
            ],
            "firmware_note":
                "WCN7750 firmware is supplied by the local rootfs; no binary "
                "blob is bundled in this source repository",
        },
        {
            "role": "bt_8m",
            "description": "8M UART H4 Bluetooth attach and BlueZ daemon",
            "required": False,
            "fail_policy": "fail_soft_logged",
            "steps": build_bluetooth_steps(),
            "firmware_note":
                "8M Bluetooth firmware is supplied by the local rootfs; "
                "no binary blob is bundled in this source repository",
        },
    ]


def _service_sensor_and_governor_entries():
    return [
        {
            "role": "sensor_hexagonrpcd",
            "description": "hexagonrpcd sensor daemon",
            "binary_candidates": [
                HELPER_ROOT_IN + "/bin/hexagonrpcd",
                "/usr/bin/hexagonrpcd",
                "/usr/bin/hexagonrpcd_v2",
            ],
            "argv": ["/usr/bin/hexagonrpcd"],
            "required": False,
            "fail_policy": "fail_soft_logged",
        },
        {
            "role": "powerkey_screen_fix",
            "description": "Supervisor-owned KEY_POWER arm and screen toggle",
            "source": "core/power/powerkey_screen_fix.py",
            "mode": "supervisor_inprocess",
            "actions": [
                "discover_power_keys",
                "arm_all_available_key_nodes",
                "poll_evdev_power_key",
                "brightness_only_screen_off",
                "dpms_ensure_on_wake",
                "touch_inhibit_after_blank",
                "long_press_safe_return",
            ],
            "required": True,
        },
        {
            "role": "touch_inhibit_fix",
            "description": "Touch inhibit owner for screen-off blanking",
            "source": "core/power/touch_inhibit_fix.py",
            "mode": "supervisor_inprocess",
            "actions": [
                "discover_touch_nodes",
                "grab_allowlisted_touch_nodes_on_blank",
                "release_touch_on_wake_and_teardown",
            ],
            "required": True,
        },
        {
            "role": "thermal_guard_fix",
            "description": "Thermal and battery safety scanner",
            "source": "core/thermal/thermal_guard_fix.py",
            "mode": "supervisor_inprocess",
            "actions": [
                "scan_thermal_zones",
                "debounce_critical_scans",
                "battery_temperature_limit",
                "thermal_critical_safe_return",
            ],
            "required": True,
        },
        {
            "role": "dynfreq",
            "description": "Shadow-by-default CPU/GPU frequency governor daemon",
            "source": "core/thermal/dynfreq.py",
            "mode": "background_daemon",
            "argv": [
                "python3", "-B",
                HELPER_ROOT_IN + "/core/thermal/dynfreq.py",
                "--profile", PROFILE_IN, "--daemon",
            ],
            "env": {
                "PYTHONPATH": HELPER_ROOT_IN,
                "BML_PROFILE": PROFILE_IN,
                "TZ": TIMEZONE,
            },
            "required": False,
            "fail_policy": "fail_soft_logged",
        },
    ]


def _service_plan(package_root):
    return (
        [_service_display_entry(), _service_touch_entry()]
        + _service_audio_entries()
        + _service_connectivity_entries()
        + _service_sensor_and_governor_entries()
    )


def _session_plan(package_root):
    return {
        "launcher": "chroot",
        "kde_root": _p(KDE_ROOT),
        "runtime_dir": XDG_RUNTIME_IN,
        "bus": "unix:path=" + XDG_RUNTIME_IN + "/bus",
        "wayland_display": "wayland-0",
        "ime_selection": {
            "default": "maliit-keyboard",
            "optional": "fcitx5",
            "selector": _p(KDE_ROOT / "root" / ".config" / "m5-ime"),
        },
        "environment": {
            "HOME": "/root",
            "USER": "root",
            "TZ": TIMEZONE,
            "XDG_RUNTIME_DIR": XDG_RUNTIME_IN,
            "XDG_CONFIG_HOME": "/root/.config",
            "XDG_CACHE_HOME": "/root/.cache",
            "XDG_DATA_HOME": "/root/.local/share",
            "XDG_SESSION_TYPE": "wayland",
            "WAYLAND_DISPLAY": "wayland-0",
            "QT_QPA_PLATFORM": "wayland",
            "DBUS_SESSION_BUS_ADDRESS":
                "unix:path=" + XDG_RUNTIME_IN + "/bus",
            "LD_PRELOAD": BRIDGE_PRELOAD_IN,
            "BML_PROFILE": PROFILE_IN,
            "PYTHONPATH": HELPER_ROOT_IN,
        },
        "components": [
            {
                "role": "dbus_daemon",
                "argv": [
                    "/usr/bin/dbus-daemon", "--session",
                    "--address=unix:path=" + XDG_RUNTIME_IN + "/bus",
                    "--fork",
                ],
                "required": True,
            },
            {
                "role": "kwin_wayland",
                "argv": ["/usr/bin/kwin_wayland", "--no-lockscreen"],
                "env_overrides": {"LD_PRELOAD": BRIDGE_PRELOAD_IN},
                "required": True,
                "readiness": _p(KDE_ROOT / XDG_RUNTIME_REL / "wayland-0"),
            },
            {
                "role": "plasmashell",
                "argv": ["/usr/bin/plasmashell", "--no-respawn"],
                "env_overrides": {"LD_PRELOAD": BRIDGE_PRELOAD_IN},
                "required": True,
            },
            {
                "role": "maliit-keyboard",
                "argv": ["/usr/bin/maliit-keyboard"],
                "required": False,
                "default_ime": True,
            },
            {
                "role": "fcitx5",
                "argv": ["/usr/bin/fcitx5", "-d"],
                "required": False,
                "optional_ime": True,
            },
        ],
        "supervision": {
            "tick_seconds": 0.5,
            "required_roles": list(REQUIRED_SESSION_ROLES),
            "optional_roles": list(OPTIONAL_SESSION_ROLES),
            "heartbeat": "/run/baremetal-linux/stage2-heartbeat.json",
            "status": "/run/baremetal-linux/stage2-status.json",
            "return_request_files": [
                "/run/baremetal-linux/return-requested",
                _p(KDE_ROOT / "run" / "baremetal-linux"
                   / "return-requested"),
            ],
            "safety_reasons": [
                "debug_cutoff", "local_return_request", "power_long_press",
                "thermal_zone_critical", "thermal_telemetry_missing",
                "thermal_guard_unavailable", "stage2_failure",
            ],
            "manual_return": "uses manual_hard bound; explicit request only",
        },
    }


def _teardown_plan():
    return {
        "helper": "core/handoff/teardown_return_fix.py",
        "interface": [
            "persist_return_reason", "release_return_mounts",
            "request_return_checked",
        ],
        "order": [
            "persist_return_reason",
            "stop_session_components",
            "stop_auxiliary_services",
            "close_power_keys_and_release_touch",
            "unmount_home_bind",
            "unmount_overlay",
            "unmount_owned_persistent_mount",
            "release_return_mounts",
            "write_return_intent",
            "invoke_safe_return_helper_if_present",
        ],
        "proofs": [
            "loop_detached", "home_restored", "owned_mounts_gone",
            "persistent_storage_clean", "same_boot", "services_stopped",
            "zram_clean",
        ],
        "safety": {
            "never_unmount_foreign_mounts": True,
            "bounded_command_timeouts": True,
            "fail_soft_cleanup_always_attempts_safe_return": True,
        },
    }


_ORIGINAL_FUNCTIONS = {
    name: value for name, value in list(globals().items())
    if not name.startswith("__")
}
