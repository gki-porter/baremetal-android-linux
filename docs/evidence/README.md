# Sanitized Live-Hardware Evidence Logs (`vivo Pad6 Pro / PA2671 / SM8850`)

This directory contains **real, sanitized diagnostic outputs** captured directly inside native bare-metal Linux `6.12.58` sessions on our locked-bootloader **vivo Pad6 Pro (`PA2671` / `DPD2540`, `SM8850`, Android 16 `DPD2540_A_16.0.13.3.W10`)**.

All personal identifiers, device serials, private IPs, and internal run IDs have been redacted (`<redacted>`).

## Included Evidence Files

1. [`vivo-health-check-sample.txt`](vivo-health-check-sample.txt) — Read-only `vivo-health-check` telemetry captured at `uptime 939.1 s` inside native KDE Plasma 6 Wayland (`Linux 6.12.58-android16-6-g0a092cc0037a-abogki521987229-4k`), showing:
   - `13.67 GiB` (`14329428 kB`) total Linux-managed RAM + `4.00 GiB` ZRAM
   - Dynamic frequency scaling (`SAFE_DYNAMIC`, `policy0 max=2496000`, `policy6 max=3129600`, KGSL `gpuclk=222000000 max=726000000`, `gpufaults_total=0`)
   - `35` cooling devices, `82` thermal bindings / `80` thermal zones, `0` BCL IRQs
   - Live desktop daemons (`kwin_wayland`, `plasmashell`, `fcitx5`, `hexagonrpcd`) and active stylus resolution (`ABS_X res=139`, `ABS_Y res=139`)
2. [`native-return-sample.json`](native-return-sample.json) — Sanitized `return.json` receipt written by the safe-return teardown path prior to returning to Stock Android (`owned_mounts_gone: true`, `original_home_restored: true`, `services_stopped: true`, `zram_clean: true`, `persistent_ext4: true`).
3. Visual framebuffer evidence in [`../assets/`](../assets/kde-chromium-gpu.png):
   - `kde-chromium-gpu.png`: Chromium `chrome://gpu` showing `Operating system: Linux 6.12.58-android16-6-g0a092cc0037a-abogki521987229-4k`, `--ozone-platform=wayland`, and hardware-accelerated Canvas, Compositing, OpenGL, Rasterization, Video Decode, WebGL, and WebGPU.
   - `kde-desktop.png` & `kde-touch-ime.png`: Native KDE Plasma 6 Wayland desktop and touch virtual keyboard / Pinyin IME.
