# Hardware Support Matrix

[English](HARDWARE_MATRIX.md) | [简体中文](HARDWARE_MATRIX_zh.md)

We strictly distinguish between **L4** (human end-to-end confirmed), **L3** (real hardware data chain logged), **L2** (live daemon/node/config verified), and **L1** (offline unit-tested / simulated) so every claim is verifiable.

## Reference Device #1: vivo Pad6 Pro (`PA2671` / `DPD2540` / Snapdragon 8 Elite Gen 5 `SM8850` / Adreno 840v2)

| Subsystem | Status | Demonstrated Engineering Details | Evidence |
|---|---|---|---|
| **Bare-Metal Linux `6.12.58` GKI** | Verified | Independent native kernel boot on locked BL (`locked=1`, `Verified Boot: green`), zero boot-partition flashing, no `CONFIG_KEXEC` required | L3 / L4 |
| **Standalone No-PC Local Boot** | Verified | On-device controller + 64 MiB verified carrier + UFS anti-hibern8 + ARMv8 `libcrypto` SHA-2 preflight (fastest `KDE_READY`: **272.17 s**); unplugged launch verified with `--diag-obs` | L4 |
| **3.8K @ 120 Hz Native Display** | Verified | Native **3840×2512 @ 120 Hz** MSM DRM/DSI Atomic KMS via 4×960 **Quad Layer Mixer** (`libdrm_duallm_kde.so`, 2,620/0 underruns) + 4-orientation rotation with aligned touch | L4 |
| **Adreno 840 GPU & HW Video** | Verified | Stock `KGSL/GMU` → **Mesa Turnip (Vulkan 1.4)** → **Zink OpenGL/EGL** hardware acceleration (tested up to 86% WebGL load, 0 faults) + **1080p hardware-decoded video playback** in native Wayland (`mpv`) | L3 / L4 |
| **Memory & ZRAM** | Verified | Reclaimed from 8.11 GiB baseline to **~13.67 GiB Linux-managed RAM** via dynamic `/proc/iomem`-checked KGSL release (`tier2_8c`) + `vhp.ko` (+640 MiB Movable hotplug) + **4 GiB ZRAM** (9.43 GiB live residency, 0 errors) | L3 |
| **Persistent UFS Storage** | Verified | Native 7-LUN UFS + EROFS/APEX access; **16 GiB persistent ext4 home** + verified **128 GiB independent data volume** (`/root/data`, ~125.4 GiB usable); zero Android FBE mounting | L3 |
| **THP2 Touchscreen (Single-Finger 120 FPS)** | Verified (Single-Finger) | Zero-dependency freestanding AArch64 bridge (`vts_thp_uinput`) mmapping Novatek NT36536 **60×40 raw capacitive matrix** at **120 FPS** (5×5 sub-pixel centroid) + post-modeset TDDI SRAM reload; current open-source implementation reports single-finger touch on `ABS_MT_SLOT 0` (5-slot MT Type-B uinput interface; multi-finger blob tracking & pinch-zoom on roadmap) | L4 (Single-Finger) |
| **Active Stylus (`vivo_ts_pen`)** | Ready | `EVIOCSABS` writes `ABS_X`/`ABS_Y` `resolution=139 units/mm` so `libinput` accepts the stylus cleanly (physical pen pressure/tilt awaits L4 hardware test) | L2 |
| **6-Speaker Stereo Audio** | Verified | Stock `ADSP` + `pd-mapper` + `SPF/APM` + `AGM` + **6× NXP TFA986x SmartPA** bridged to PipeWire/WirePlumber | L4 |
| **Dual-Channel Microphone** | Verified | Stock **WCD939x** 18-control double-mic capture via on-demand PipeWire FIFO/AGM bridge; zero-idle-CPU event filter verified live (`0.0%` CPU) & permanently integrated in `FIX738` | L3 |
| **Wi-Fi (`WCN7750`)** | Verified | Native Wi-Fi networking for browser, IDE, chat, proxy, and LAN transfer | L4 |
| **Bluetooth (8 Mbaud UART)** | Verified | `bt_8m_linux_attach` + BlueZ: Bluetooth keyboard & mouse HID + A2DP headphones verified | L4 |
| **Sensors (Hexagon FastRPC D3)** | Verified | Cold-boot `hexagonrpcd` ambient light (`lux`, `accuracy=3`) + accelerometer powering 4-way auto-rotation and one-click auto-brightness toggle | L3 / L4 |
| **Thermal & Dynamic Freq Guard** | Verified | **35 cooling devices / 82 thermal zones / 6 BCL IRQs / 8 KGSL fault counters**; `SAFE_DYNAMIC` (`2.496/3.1296 GHz`, `726 MHz GPU`) ↔ active `THERMAL_COOL` (`>=75°C CPU` or `>=65°C GPU` down-step to `1.90/1.98 GHz` + `422 MHz GPU`, `<=68°C/<=58°C` hysteresis recovery), `82°C` warn, `93°C` critical safe-return, `55°C` battery guard | L3 / L4 |
| **Virtual Keyboard & CJK IME** | Partial | `Maliit` virtual keyboard + `Fcitx5` + `Rime` Chinese input work; rapid consecutive IME switching & post-switch touch popup edge cases remain | L4 |
| **Multi-App Desktop Productivity** | Verified | Chromium, Antigravity IDE, Codex, WeChat, Feishu, FlClash verified; **604 s 5-app staged concurrency test** reached **35 processes** (held ~464 s) with 0 reboots, 0 SSH drops, 0 OOM, stable KWin RSS (`78.7 MiB`) | L3 / L4 |
| **Power Key / `s2idle` / Safe Return** | Hardening | `s2idle` wake (244 ms PMIC wake, 133.8 ms touch re-init) & 4–5 consecutive plugged screen-off/wake cycles verified; `FIX738` unified `CLOCK_MONOTONIC` power-key + relative teardown deadline + verified No-PC clean unmount/reboot unit-tested (35/35) and pending live soak | Historic: L4<br>`FIX738`: L1 |

---

## Community Porting Targets

`SM8850` (Snapdragon 8 Elite Gen 5) is our first verified reference platform. **SM8750, SM8650, SM8550, and other Android 14–16 GKI 6.x devices** are open community porting targets — start from [`devices/_template-qcom-gki/`](../devices/_template-qcom-gki/) and see the **[Porting Guide](PORTING_GUIDE.md)**.
