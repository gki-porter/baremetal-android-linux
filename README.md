# BareMetal Android Linux

> **Turn modern Android hardware into a real native Linux computer — NO VM, NO Termux, NO Bootloader Unlock, NO Boot-Partition Flashing. Reuse the stock flagship hardware stack and run full KDE Plasma 6 directly on bare metal!**

**Independent Linux 6.12 Kernel · Reuses Stock Vendor Drivers (GPU / 3.8K 120Hz / 6-Speaker Audio / Wi-Fi / BT / Sensors) · Bootloader Stays Locked (`Verified Boot: green`) · Requires Temporary/Runtime Root (`su`) Without Unlocking Bootloader · Unplugged On-Device Launch & Safe Return to Android**

[English](README.md) | [简体中文](README_zh.md)

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Kernel: Linux 6.12.58 GKI](https://img.shields.io/badge/Kernel-Linux%206.12.58%20GKI-brightgreen.svg)](docs/ARCHITECTURE.md)
[![Desktop: KDE Plasma 6 Wayland](https://img.shields.io/badge/Desktop-KDE%20Plasma%206%20Wayland-1D99F3.svg)](docs/HARDWARE_MATRIX.md)
[![Bootloader: Locked](https://img.shields.io/badge/Bootloader-Locked%20%2F%20No%20Boot%20Flash-orange.svg)](SECURITY.md)

> **Why people star this repo**: Imagine unlocking the full desktop power of a Snapdragon 8 Elite Gen 5 flagship tablet — **3.8K @ 120 Hz Wayland**, **Adreno 840 Vulkan 1.4**, **13.67 GiB native Linux RAM**, **6-speaker stereo**, **120 FPS raw-matrix touch**, **Chromium + IDEs + WeChat + Feishu running side-by-side** — **without unlocking the bootloader, without flashing boot partitions, and without waiting years for mainline Linux drivers**. Reboot, and you're right back in Stock Android.

### Real-Hardware Screenshots (Captured Directly on Locked-Bootloader vivo Pad6 Pro / `SM8850`)

![Chromium chrome://gpu on native Linux 6.12.58 Wayland showing all-green hardware acceleration](docs/assets/kde-chromium-gpu.png)
*Chromium `chrome://gpu` running natively on KDE Plasma 6 Wayland (`Linux 6.12.58-android16-6-g0a092cc0037a-abogki521987229-4k`): Canvas, Compositing, OpenGL, Rasterization, Video Decode, WebGL, and WebGPU all **Hardware accelerated**.*

| Native KDE Plasma 6 Desktop (`3.8K @ 120 Hz`) | Native Wayland Touch Virtual Keyboard + Pinyin IME |
|---|---|
| ![KDE Plasma 6 Desktop on vivo Pad6 Pro](docs/assets/kde-desktop.png) | ![Touch Virtual Keyboard and Chinese Pinyin IME](docs/assets/kde-touch-ime.png) |
| *Native battery, Wi-Fi, Bluetooth, 6-speaker audio, brightness, desktop apps & one-tap Return to Android* | *Adreno 840 / Zink GPU-accelerated Chromium with native touch virtual keyboard & Chinese Pinyin candidates* |

---

## Verified Reference Hardware & Exact Tested Version

| Field | Exact Verified Specification |
|---|---|
| **Device** | **vivo Pad6 Pro** (`PA2671` / `DPD2540`, 16 GB RAM model) |
| **SoC / GPU** | **Qualcomm Snapdragon 8 Elite Gen 5 (`SM8850`)** / **Adreno 840v2** |
| **Android OS Build** | **Android 16** — `DPD2540_A_16.0.13.3.W10` (`BP2A.250605.031.A3`) |
| **Stock Kernel** | `6.12.58-android16-6-g0a092cc0037a-abogki521987229-4k` (GKI, 4 KiB pages) |
| **Bootloader State** | **Locked — NO Bootloader Unlock** (`flash.locked=1`, `Verified Boot: green`, `SELinux: Enforcing`, zero boot-partition flashing) |
| **Root Prerequisite** | **Temporary / existing runtime root (`su`) on Stock Android** — works **without unlocking the bootloader** (no root exploit or unlock tool is included; see [SECURITY.md](SECURITY.md)) |
| **Other Versions / Devices** | Different OTA on vivo Pad6 Pro → re-calibrate with `tools/ota_calibrate/`; other Qualcomm GKI 6.x devices (`SM8850`/`SM8750`/`SM8650`/`SM8550`) → port via `devices/_template-qcom-gki/` & [Porting Guide](docs/PORTING_GUIDE.md) |

---

## Verified Hard Numbers (Reference Device: vivo Pad6 Pro / Snapdragon 8 Elite Gen 5 `SM8850`)

| **3.8K @ 120 Hz** | **Vulkan 1.4** | **13.67 GiB** | **120 FPS** |
|---|---|---|---|
| Native Quad-LM (`4×960`) Panel | Adreno 840 (KGSL + Turnip + Zink) | Linux-Managed RAM (+ 4 GiB ZRAM) | `60×40` THP2 Capacitive Touch Bridge |

| **6 Speakers + Dual Mic** | **8 Mbaud BT** | **35 / 82 / 6 / 8** | **604 s / 35 Procs** |
|---|---|---|---|
| Stock ADSP + SmartPA + PipeWire | UART Bluetooth HID & A2DP + Wi-Fi | Cooling / Thermal / BCL / GPU Telemetry | 5-App Staged Concurrency Test (0 OOM) |

---

## What Is This? (And Why It Is **NOT** a VM, Termux, or Container)

**BareMetal Android Linux** is an open-source **native Linux boot and hardware enablement framework** for modern locked-bootloader Android GKI devices.

Through a controlled, fail-closed **in-memory kernel handoff**, an independent native Linux kernel takes direct ownership of the physical CPU, RAM, GPU, display controller, touch digitizer, audio DSP, wireless chips, and UFS storage to run **KDE Plasma 6 directly on Wayland** — **with no Android host OS running underneath, no guest virtual machine, and no Android display forwarding**.

Because **zero boot partitions (`boot`, `init_boot`, `vendor_boot`, `dtbo`) are flashed**, exiting cleanly or rebooting returns the device to **Stock Android with its locked bootloader (`Verified Boot: green`, `SELinux: Enforcing`) intact**.

### Architectural Comparison

| Capability | Termux / `proot` | QEMU / KVM | Mainline Linux / postmarketOS | Traditional Unlock + Flash | **BareMetal Android Linux** |
|---|---|---|---|---|---|
| **Independent native Linux kernel** | No | Guest VM only | Yes | Yes | **Yes — Bare Metal** |
| **Direct Linux control of physical hardware** | Restricted by Android | Depends on passthrough | Yes | Yes | **Yes** |
| **Bootloader stays LOCKED (`Verified Boot Green`)** | Usually yes | Usually yes | Boot-method dependent | No | **Verified on Reference Device** |
| **Zero boot-partition flashing** | Yes | Yes | Boot-method dependent | No | **Verified on Reference Device** |
| **Reuses stock GKI kernel & vendor drivers** | Indirect Android API | Limited | Downstream/mainline split | Possible | **Core Design Advantage** |
| **Native panel DRM/KMS Wayland** | Host-dependent | Depends on passthrough | Port-dependent | Port-dependent | **3.8K @ 120 Hz Verified** |
| **Standalone on-device launch (after setup)** | Yes | Yes | Yes | Yes | **Verified on Reference Device** |
| **Android & Linux run simultaneously** | Yes | Yes | Usually no | Usually no | No (exclusive bare-metal takeover) |
| **Upstream mainline kernel longevity** | N/A | Optional | **Strongest** | Port-dependent | Tied to compatible GKI/vendor ABI |

---

## Why Reusing the Stock Hardware Stack Changes Everything

Flagship mobile SoCs (like **Snapdragon 8 Elite Gen 5 `SM8850` / Adreno 840**) ship with deeply specialized display mixers (`Quad-LM`), GPU firmware (`GMU/KGSL`), Wi-Fi (`WCN7750`), audio DSP (`ADSP/SPF/AGM/SmartPA`), sensor hubs (`Hexagon FastRPC`), and TDDI touch controllers (`THP2`). Writing open-source mainline drivers for every single one from scratch takes years.

**BareMetal Android Linux takes a pragmatic systems-engineering shortcut**: it boots a compatible native Android GKI Linux kernel (`6.12.58`) and **reuses the device's own stock vendor drivers and firmware** (extracted legally and locally on the user's own device — **zero proprietary blobs in this repository**), bridging them cleanly to standard Linux desktop interfaces (Wayland/KMS, Mesa Turnip/Zink/Vulkan, `uinput`/`libinput`, PipeWire, BlueZ, NetworkManager, KDE Plasma 6).

---

## Full-Stack Engineering Achievements on Reference Hardware (`vivo Pad6 Pro / PA2671 / SM8850`)

> Strictly graded by evidence level: **L4** = human end-to-end confirmed, **L3** = real hardware data chain logged, **L2** = live daemon/node/config verified, **L1** = offline unit-tested.

| Subsystem | Demonstrated Engineering Achievement | Evidence |
|---|---|---|
| **Bare-Metal Boot & Handoff** | Independent Linux `6.12.58` GKI boot on locked BL (`locked=1`, `green`), zero boot-partition flashing, no `CONFIG_KEXEC` required; 4-gate fail-closed preflight (`kernel_first`, `tables.used=5`, `published=448`, `entry_checks_pass=true`) | L3 / L4 |
| **Standalone No-PC Self-Boot** | On-device controller + 64 MiB verified carrier (`nopc-live.img`, 0 B overlap) + UFS anti-hibern8 + ARMv8 `libcrypto` SHA-2 preflight (~272 s `KDE_READY` record) → unplugged boot straight into KDE Plasma 6 | L4 |
| **Display & Quad-LM KMS** | Native **3840×2512 @ 120 Hz** MSM DRM/DSI Atomic KMS via 4×960 **Quad Layer Mixer** (`libdrm_duallm_kde.so`, 2,620/0 underruns), 4-orientation rotation with aligned touch | L4 |
| **Adreno 840 GPU & Video** | Stock `KGSL/GMU` → **Mesa Turnip (Vulkan 1.4)** → **Zink OpenGL/EGL** hardware acceleration for KWin, Chromium, and desktop apps + **1080p hardware-decoded video playback** in native Wayland (`mpv`) | L3 / L4 |
| **Memory Reclamation** | Reclaimed from 8.11 GiB baseline to **~13.67 GiB Linux-managed RAM** via dynamic `/proc/iomem`-checked KGSL reservation (`tier2_8c`) + `vhp.ko` (+640 MiB Movable hotplug) + **4 GiB ZRAM** (9.43 GiB live residency verified, 0 errors) | L3 |
| **Persistent UFS Storage** | Native 7-LUN UFS + EROFS/APEX access; **16 GiB persistent ext4 home** (survives Linux→Android→Linux reboots) + verified **128 GiB independent data volume** (`/root/data`, ~125.4 GiB usable); zero Android FBE mounting | L3 |
| **THP2 Touch & Active Stylus** | Zero-dependency freestanding AArch64 bridge (`vts_thp_uinput`) mmapping Novatek NT36536 **60×40 raw capacitive matrix** at **120 FPS** with 5×5 sub-pixel centroids + post-modeset TDDI SRAM firmware reload (current open-source C bridge reports single-finger touch on `ABS_MT_SLOT 0`, multi-finger tracking on roadmap); `EVIOCSABS` stylus resolution fix (`139 units/mm`) | Touch: L4 (Single-Finger)<br>Stylus: L2 |
| **6-Speaker & Dual-Mic Audio** | Stock `ADSP` + `pd-mapper` + `SPF/APM` + `AGM` + **6× NXP TFA986x SmartPA** speakers + **WCD939x dual-mic** capture bridged to **PipeWire / WirePlumber** with on-demand zero-idle-CPU event filtering | Speakers: L4<br>Dual-Mic: L3 |
| **Wireless & Peripherals** | Stock **WCN7750 Wi-Fi**, **8 Mbaud Bluetooth UART** (`bt_8m_linux_attach`), Bluetooth keyboard & mouse HID, A2DP Bluetooth headphones | L4 |
| **Sensors, Thermal & Power** | **Hexagon FastRPC (`hexagonrpcd`)** D3 ambient light (`lux`) & accelerometer (4-way auto-rotation); **35 cooling devices / 82 thermal zones / 6 BCL IRQs / 8 KGSL fault counters**; active `SAFE_DYNAMIC` (`2.496/3.13 GHz`, `726 MHz GPU`) ↔ `THERMAL_COOL` (`75°C CPU / 65°C GPU` trigger, `82°C` warn, `93°C` critical, `55°C` battery); tested `s2idle` wake (244 ms PMIC wake) & unified `CLOCK_MONOTONIC` power-key state machine | Thermal/Sensors: L3/L4<br>`FIX738` Power/Return: L1 |
| **Real Desktop Productivity** | **KDE Plasma 6.8.3**, `Maliit` virtual keyboard + `Fcitx5` + `Rime` Chinese input; ran **Chromium, Antigravity IDE, Codex, WeChat, Feishu, FlClash**; **604 s 5-app staged concurrency test** reached **35 processes** (held ~464 s) with **0 reboots, 0 SSH drops, 0 OOM, stable KWin RSS (`78.7 MiB`)** | L3 / L4 |

---

## Project Engineering Journey (From Zero to Standalone Desktop)

| Date | Milestone |
|---|---|
| **Nov 14** | Hardware/ABI baseline & virtualization comparison (`crosvm`/`Gunyah`), establishing why bare-metal native takeover is needed |
| **Nov 15–17** | Physical memory ownership, page tables, cache/TLB coherency, and fail-closed handoff safety contracts |
| **Nov 19–21** | First live bare-metal kernel handoffs, `pstore`/`ramoops` forensics, and freestanding `initramfs` PID 1 bring-up |
| **Nov 23–25** | 7-LUN UFS, SMMU, USB, EROFS/APEX dynamic execution, Alpine ARM64 rootfs, OverlayFS, SSH, stock `.ko` module loading |
| **Nov 26–29** | DSI/MDSS, SCMI, WCN7750, KGSL/Turnip, ADSP, **3.8K @ 120 Hz Quad-LM**, **THP2 touch bridge**, Weston 14 → **KDE Plasma 6** |
| **Dec 01–14** | 16 GiB persistent M3 ext4 + 128 GiB data volume, Wi-Fi, 8M Bluetooth HID/A2DP, Chromium, Maliit, manual safe return |
| **Dec 15–23** | 6-speaker SmartPA + dual-mic capture, 1080p HW video decode, `s2idle`, **13.67 GiB** memory reclamation, Hexagon D3 sensors, 4-way auto-rotation, Rime IME |
| **Dec 24–28** | `vhp.ko` hotplug, ARMv8 SHA-2 boot acceleration (`272 s` KDE_READY), dynamic CPU/GPU scaling A/B, 604 s 5-app 35-proc test, **No-PC standalone unplugged boot** + active `THERMAL_COOL` |

---

## Eight Core Competitive Advantages

1. **True Independent Native Linux Kernel**: Full physical control over scheduling, RAM, DRM/KMS, input, UFS, and vendor drivers — zero Android host OS or VM overhead.
2. **Stock Android GKI & Vendor Driver Reuse**: Reuses complex flagship drivers (`KGSL`, `MDSS`, `WCN7750`, `ADSP`, `FastRPC`, `SmartPA`, `TDDI`) so flagship hardware works today instead of waiting years for mainline ports.
3. **Locked Bootloader & Zero Boot-Partition Flashing**: Preserves `Verified Boot: green` and `flash.locked=1`, never mounts/modifies Android FBE userdata, and returns cleanly to Stock Android.
4. **Reusable Mobile-Hardware Bridges**: Clean, inspectable userland bridges for Quad-LM high-DPI KMS, THP2 raw capacitive matrices → `uinput`, ADSP/AGM → PipeWire, and Hexagon sensors → KDE.
5. **Engineering-Grade Fail-Closed Safety & Forensics**: Four-gate entry verification, SHA-256 package pins, extent overlap checks, 35/82/6/8 thermal/BCL/GPU telemetry, and `pstore` crash-dump decoding.
6. **High Hardware Resource Utilization**: ~13.67 GiB usable RAM + 4 GiB ZRAM, Adreno 840 Vulkan 1.4 / Zink acceleration, 1080p hardware decode, and active thermal/frequency scaling.
7. **Standalone On-Device Persistent Workflow**: After initial provisioning, boots unplugged via one-tap `boot-linux.sh` into a persistent desktop with saved apps, configs, Wi-Fi, and Bluetooth pairings.
8. **Transferable Android GKI Porting Framework**: Clean separation between `core/` (device-agnostic orchestrator, gates, power, thermal, audio, desktop) and `devices/<vendor-model>/device.yaml`, with `devices/_template-qcom-gki/` and `tools/ota_calibrate/` ready to port to other **SM8850 / SM8750 / SM8650 / SM8550 / Android GKI 6.x** devices.

---

## Clear Scope & Reproduction Boundaries

To keep expectations 100% transparent for open-source users and contributors:

1. **Demonstrated on Reference Hardware**: The **L4 / L3 / L2** items in the table above have been demonstrated on a locked-bootloader **vivo Pad6 Pro (`PA2671` / `DPD2540` / `SM8850` / Linux `6.12.58` GKI)**. Items explicitly marked **L1** (specifically the latest `FIX738` unified-`CLOCK_MONOTONIC` power-key and manual safe-return teardown improvements) are offline unit-tested and pending live soak verification.
2. **Included in This Repository (`v0.4.1-preview` — End-to-End Boot-Chain Source Alignment)**:
   - **Core kernel handoff & memory modules (`kernel/`, GPL-2.0)**: `stagec_joint/` (Stage C memory-handoff module), `ram16g_ro_ledger/` (physical memory read-only ledger & 4-gate reporter), `vhp/` (Movable-zone physical memory hotplug module), and `stagec_payload/` (C/ARM64 assembly/Python generators for `payload.bin` & `control-progress-linked-page.bin`) with `Makefile`s and bilingual build docs (`kernel/README.md`, `kernel/README_zh.md`).
   - **Device-agnostic core, Stage 1 initrd & Stage 2 bootstrap (`core/`)**: declarative `device.yaml` validator, 4-gate preflight/storage/initrd/receipts orchestrator, sanitized Stage 1 `core/initrd/original-init` & `core/initrd/local-bootstrap.sh`, complete **Stage 2 Bootstrap & desktop session orchestrator (`core/stage2/bml_bootstrap.py` & `core/stage2/native_local_stage2.py`, packed and pinned by default in every `release.tar`)**, unified-`CLOCK_MONOTONIC` power-key manager, touch inhibitor, active thermal guard & dynamic frequency daemon, zero-idle-CPU PipeWire mic bridge, verified safe-return teardown, read-only health check, and stylus resolution fix.
   - **Open-source hardware bridge C sources (`bridges/`)**: `touch/vts_thp_uinput.c`, `touch/nvt_diff_uinput.c`, `display/libdrm_duallm_kde.c`, plus cross-compile `Makefile` (`CROSS_COMPILE=aarch64-linux-gnu-`).
   - **Complete reference device profile & No-PC runtime (`devices/vivo-pad6-pro-sm8850/`)**: `device.yaml`, full sanitized No-PC Stage C / KGSL local runtime (`runtime/backend.py`, `runtime/main.py`, `runtime/vivo-nopc-boot`, `runtime/tools/kgsl/`, `runtime/tools/stage_c/`) with **dynamic `release-manifest.json` SHA-256 verification** (allowing third-party locally compiled `.ko`/payloads to pass fail-closed checks), `boot-linux.sh`, and PC deployer (`deploy-from-pc.py`), plus starter template (`devices/_template-qcom-gki/`).
   - **Reproducible local builders, M3 initializer & live evidence (`tools/`, `docs/evidence/`)**: deterministic `release.tar` & `release-manifest.json` builder (`tools/release_builder/build_release_tar.py`, automatically including `bml-package/bml_bootstrap.py`), M3 persistent storage metadata generator (`tools/m3_init/init_m3_storage.py`), zero-PII Alpine/Debian ARM64 KDE Plasma 6 rootfs builder (`tools/rootfs_builder/build_kde_rootfs.sh`), read-only stock blob extractor (`tools/blob_extractor/`), OTA calibrator (`tools/ota_calibrate/`), `pstore` decoder (`tools/diagnostics/decode_pstore.py`), sanitized live logs (`docs/evidence/`: 26/26 normal KDE checks PASS, `vivo-health-check`, post-return Stock invariants, and fail-closed recovery receipt), and **110/110 unit + hygiene tests across Python 3.10 / 3.11 / 3.12**.
3. **User-Supplied Device-Local Prerequisites (Not Shipped in Git)**:
   - User-owned **temporary / existing runtime root (`su`) on Stock Android** — **NO bootloader unlock required** (`flash.locked=1`, `Verified Boot: green` stays intact; **no exploit or unlock tool is included**; see [SECURITY.md](SECURITY.md)).
   - An on-device Android Python 3 runtime (e.g., `/data/adb/vivo-native/bin/python` or `/usr/bin/python3`) for executing `--provision-carrier`, `--stage-only`, and `--boot` on the tablet.
   - Locally compiled `kernel/` modules/payloads (built against Android 16 GKI `6.12.58` headers with your own `release-manifest.json`), locally compiled `bridges/`, locally extracted stock vendor blobs (`tools/blob_extractor/extract_device_blobs.sh`), locally initialized M3 metadata (`tools/m3_init/init_m3_storage.py`), and locally built KDE Plasma 6 rootfs (`tools/rootfs_builder/build_kde_rootfs.sh`).

---

## Quick Start

### 1. Run Offline Unit Tests & Hygiene Gate
```bash
git clone https://github.com/2961459794/baremetal-android-linux.git
cd baremetal-android-linux
python3 -m unittest discover -s tests -p "test_*.py"
```

### 2. Local Self-Build & PC Deployment (Same Device & Version: vivo Pad6 Pro `PA2671` / `SM8850` / `DPD2540_A_16.0.13.3.W10` / `6.12.58`)
```bash
# Step A: Cross-compile the open-source hardware bridges into bridges/build/ (Linux/ARM64 host):
make -C bridges CROSS_COMPILE=aarch64-linux-gnu-

# Step B: Build a clean, zero-PII ARM64 KDE Plasma 6 rootfs image (preview first, then build on Linux):
sh tools/rootfs_builder/build_kde_rootfs.sh --dry-run
sudo sh tools/rootfs_builder/build_kde_rootfs.sh --output ./out/kde-rootfs.img

# Step C: Assemble a deterministic, pinned local release.tar + dynamic release-manifest.json:
python3 tools/release_builder/build_release_tar.py \
  --out ./out/release.tar \
  --original-init ./core/initrd/original-init \
  --require-original-init \
  --python-bin /path/to/your-aarch64-python3 \
  --bridges-dir ./bridges/build \
  --assets-dir ./out/kernel-assets \
  --generate-manifest ./out/release-manifest.json \
  --verify-double-build

# Step D: Preview deployment plan (zero device writes), then deploy to a matching prepared tablet:
python3 devices/vivo-pad6-pro-sm8850/deploy-from-pc.py --dry-run
python3 devices/vivo-pad6-pro-sm8850/deploy-from-pc.py \
  --package ./out/release.tar --rootfs ./out/kde-rootfs.img
```
> `deploy-from-pc.py` verifies Stock invariants (`locked=1`, `Verified Boot: green`, `SELinux: Enforcing`, `panic_on_oops=1`), extracts read-only device blobs locally, installs the full `runtime/` + `vivo-nopc-boot` + `/sdcard/boot-linux.sh` safely via `/data/local/tmp` staging, pushes your `release.tar` and `kde-rootfs.img`, and — once your on-device Python 3 runtime and local Stage C / M3 assets are in place — provisions the carrier and runs `--stage-only` 4-gate verification.

### 3. Port to Another Qualcomm / GKI Device or Android OTA Version
```bash
# Re-calibrate after an Android OTA update:
python3 tools/ota_calibrate/calibrate_ota.py \
  --profile devices/vivo-pad6-pro-sm8850/device.yaml --out ota-profile.json

# Or start a brand-new device port:
cp -r devices/_template-qcom-gki devices/<vendor>-<model>-<soc>
```
See the full **[Device & OTA Porting Guide](docs/PORTING_GUIDE.md)**.

---

## Documentation Index

| Document | English | 简体中文 |
|---|---|---|
| Architecture & Safety Design | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | [docs/ARCHITECTURE_zh.md](docs/ARCHITECTURE_zh.md) |
| **Device & OTA Porting Guide** | [docs/PORTING_GUIDE.md](docs/PORTING_GUIDE.md) | [docs/PORTING_GUIDE_zh.md](docs/PORTING_GUIDE_zh.md) |
| Hardware Support Matrix | [docs/HARDWARE_MATRIX.md](docs/HARDWARE_MATRIX.md) | [docs/HARDWARE_MATRIX_zh.md](docs/HARDWARE_MATRIX_zh.md) |
| Core Kernel Modules & Stage C (GPL-2.0) | [kernel/README.md](kernel/README.md) | [kernel/README_zh.md](kernel/README_zh.md) |
| Stage 2 Bootstrap & Session Orchestrator | [core/stage2/README.md](core/stage2/README.md) | [core/stage2/README_zh.md](core/stage2/README_zh.md) |
| Hardware Bridges (THP2 & Quad-LM) | [bridges/README.md](bridges/README.md) | [bridges/README_zh.md](bridges/README_zh.md) |
| Clean KDE Rootfs Builder | [tools/rootfs_builder/README.md](tools/rootfs_builder/README.md) | [tools/rootfs_builder/README_zh.md](tools/rootfs_builder/README_zh.md) |
| Sanitized Live Evidence Logs | [docs/evidence/README.md](docs/evidence/README.md) | [docs/evidence/README.md](docs/evidence/README.md) |
| Troubleshooting & Known Limits | [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) | [docs/TROUBLESHOOTING_zh.md](docs/TROUBLESHOOTING_zh.md) |
| Roadmap (Boot Splash, Fast Switch) | [docs/ROADMAP.md](docs/ROADMAP.md) | [docs/ROADMAP_zh.md](docs/ROADMAP_zh.md) |
| Contributing | [CONTRIBUTING.md](CONTRIBUTING.md) | [CONTRIBUTING_zh.md](CONTRIBUTING_zh.md) |

---

## License & Notice

- Userland framework, orchestrator, device profiles, tools, and docs: **[Apache License 2.0](LICENSE)**.
- Standalone Linux kernel-side interfaces/modules remain subject to **GPL-2.0** (see [NOTICE](NOTICE)).
- **Zero proprietary vendor firmware, binaries, personal identifiers, or root-exploit tools** are included in this repository.
