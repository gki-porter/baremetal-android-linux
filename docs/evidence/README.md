# Sanitized Live-Hardware Evidence Logs (`vivo Pad6 Pro / PA2671 / SM8850`)

This directory contains **real, sanitized diagnostic outputs** captured directly on our locked-bootloader **vivo Pad6 Pro (`PA2671` / `DPD2540`, `SM8850`, Android 16 `DPD2540_A_16.0.13.3.W10`)** across normal native Linux sessions, post-return Stock Android invariant checks, and fail-closed error recovery.

All personal identifiers, device serials, private IPs, and internal run IDs have been redacted (`<redacted>`).

## Included Evidence Files

1. **Normal Native KDE Plasma 6 Session (26/26 Auto-Checks PASS)** — [`auto-checks-pass-sample.json`](auto-checks-pass-sample.json)
   - Captured at `uptime 846.56 s` inside a live native KDE Plasma 6 session (`ok: true`, `26/26 PASS`, `failed: []`, `unverified: []`).
   - Shows `kwin_wayland`, `plasmashell`, `maliit`, `vts_thp_uinput` (`/dev/uinput` + `/dev/vts_thp0`), KWin holding `event5 (vivo_nvt_diff_touchscreen)`, `hci0_powered: true`, active `powerkey_screen_fix` / `thermal_guard_fix` / `touch_inhibit_fix` / `volkey_fix`, and healthy `supervisor_heartbeat` (`kwin_miss: 0`, `telemetry_failures: 0`).
2. **Normal Native Linux Telemetry (`vivo-health-check`)** — [`vivo-health-check-sample.txt`](vivo-health-check-sample.txt)
   - Captured at `uptime 939.1 s` inside native KDE Plasma 6 (`Linux 6.12.58-android16-6-g0a092cc0037a-abogki521987229-4k`): `13.67 GiB` RAM + `4.00 GiB` ZRAM, `SAFE_DYNAMIC`, KGSL `gpufaults_total=0`, `35` cooling devices / `82` thermal bindings, `kwin_wayland` / `plasmashell` / `fcitx5` / `hexagonrpcd`, and stylus resolution `139 units/mm`.
3. **Post-Return Stock Android Invariant Verification** — [`stock-return-invariants-sample.json`](stock-return-invariants-sample.json)
   - Read-only verification captured in Stock Android after returning from a native Linux session: `locked_1: true`, `avb_green: true`, `enforcing: true`, `cpus_0_7: true`, `project_modules_0: true`, `panic_on_oops: "1"`, `all_shell_readable_invariants_ok: true`.
4. **Fail-Closed Error-Recovery Teardown Receipt** — [`native-return-sample.json`](native-return-sample.json)
   - Demonstrates the **fail-closed recovery path** during a `stage2_failure` test (`clean: true`, `owned_mounts_gone: true`, `original_home_restored: true`, `services_stopped: true`, `zram_clean: true`, `persistent_ext4: true` before returning safely to Stock Android).
5. **Visual Framebuffer Evidence** — [`../assets/`](../assets/kde-chromium-gpu.png)
   - `kde-chromium-gpu.png`: Chromium `chrome://gpu` showing `Operating system: Linux 6.12.58-android16-6-g0a092cc0037a-abogki521987229-4k`, `--ozone-platform=wayland`, and hardware-accelerated Canvas, Compositing, OpenGL, Rasterization, Video Decode, WebGL, and WebGPU.
   - `kde-desktop.png` & `kde-touch-ime.png`: Native KDE Plasma 6 Wayland desktop and touch virtual keyboard / Pinyin IME.
