# BareMetal Android Linux

[English](README.md) | [简体中文](README_zh.md)

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Kernel: Linux 6.12.58 GKI](https://img.shields.io/badge/Kernel-Linux%206.12.58%20GKI-brightgreen.svg)](docs/ARCHITECTURE.md)
[![Desktop: KDE Plasma 6 Wayland](https://img.shields.io/badge/Desktop-KDE%20Plasma%206%20Wayland-1D99F3.svg)](docs/HARDWARE_MATRIX.md)
[![Bootloader: Locked](https://img.shields.io/badge/Bootloader-Locked%20%2F%20No%20Boot%20Flash-orange.svg)](SECURITY.md)

BareMetal Android Linux is an in-memory kernel handoff and hardware-bridging framework for running an independent Linux 6.12 desktop (KDE Plasma 6 on Wayland) directly on locked-bootloader Android GKI hardware. Instead of waiting for mainline drivers, it boots a compatible GKI kernel and reuses the device's stock vendor modules and firmware (extracted locally from the user's own device). No boot partitions are flashed, and rebooting returns the device to stock Android with `Verified Boot: green` intact.

Requires existing temporary or runtime root (`su`) on stock Android; bootloader unlock is not required. No root exploit or unlock tool is included in this repository (see [SECURITY.md](SECURITY.md)).

> Note: Parts of the codebase and tooling were written with AI assistance. All kernel handoff experiments, driver bridges, and end-to-end debugging were performed on the author's own vivo Pad6 Pro (`PA2671` / `SM8850`) hardware.

## Real-Hardware Screenshots

Captured on a locked-bootloader vivo Pad6 Pro (`PA2671` / `SM8850`, `Linux 6.12.58` GKI):

![Chromium chrome://gpu on native Linux 6.12.58 Wayland showing hardware acceleration](docs/assets/kde-chromium-gpu.png)
*Chromium `chrome://gpu` on KDE Plasma 6 Wayland (`Linux 6.12.58-android16-6-g0a092cc0037a-abogki521987229-4k`): Canvas, Compositing, OpenGL, Rasterization, Video Decode, WebGL, and WebGPU hardware-accelerated via KGSL + Turnip + Zink.*

| KDE Plasma 6 Desktop (`3840×2512 @ 120 Hz`) | Wayland Touch Virtual Keyboard + Pinyin IME |
|---|---|
| ![KDE Plasma 6 Desktop on vivo Pad6 Pro](docs/assets/kde-desktop.png) | ![Touch Virtual Keyboard and Chinese Pinyin IME](docs/assets/kde-touch-ime.png) |
| *Battery, Wi-Fi, Bluetooth, 6-speaker audio, brightness, desktop apps, and return-to-Android script* | *GPU-accelerated Chromium with Maliit virtual keyboard and Fcitx5/Rime Pinyin candidates* |

## Reference Hardware & Tested Version

| Field | Tested Specification |
|---|---|
| Device | vivo Pad6 Pro (`PA2671` / `DPD2540`, 16 GB RAM) |
| SoC / GPU | Qualcomm Snapdragon 8 Elite Gen 5 (`SM8850`) / Adreno 840v2 |
| Stock Android Build | Android 16, `DPD2540_A_16.0.13.3.W10` (`BP2A.250605.031.A3`) |
| Stock Kernel | `6.12.58-android16-6-g0a092cc0037a-abogki521987229-4k` (GKI, 4 KiB pages) |
| Bootloader State | Locked (`flash.locked=1`, `Verified Boot: green`, `SELinux: Enforcing`), zero boot-partition flashing |
| Root Prerequisite | Existing temporary or runtime root (`su`) on stock Android (no bootloader unlock) |
| Other Builds / Devices | Other OTAs on the same device need re-calibration (`tools/ota_calibrate/`); other Qualcomm GKI 6.x devices (`SM8850`/`SM8750`/`SM8650`/`SM8550`) can start from `devices/_template-qcom-gki/` and [docs/PORTING_GUIDE.md](docs/PORTING_GUIDE.md) |

## How It Works

During a launch, a fail-closed preflight checks four gates (`kernel_first`, `tables.used=5`, `published=448`, `entry_checks_pass=true`) and hands off physical CPU, RAM, GPU, display, input, audio, wireless, and UFS storage to an independent Linux kernel in memory. Android is not running underneath, and there is no VM or Android display forwarding.

Flagship mobile SoCs rely on vendor-specific components (`Quad-LM` display mixers, `KGSL/GMU`, `WCN7750`, `ADSP/SPF/AGM/SmartPA`, `Hexagon FastRPC`, `THP2` touch). Reusing the stock GKI kernel and locally extracted vendor modules avoids rewriting these drivers from scratch, at the trade-off of being tied to a compatible GKI/vendor ABI.

| Aspect | Termux / `proot` | QEMU / KVM | Mainline / postmarketOS | BareMetal Android Linux |
|---|---|---|---|---|
| Independent Linux kernel | No | Guest VM | Yes | Yes (bare metal) |
| Direct hardware control | Limited by Android | Needs passthrough | Yes | Yes |
| Keeps bootloader locked | Usually | Usually | Boot-method dependent | Verified on reference device |
| Flashes boot partitions | No | No | Boot-method dependent | No |
| Reuses stock vendor drivers | Indirectly via Android | Limited | Downstream/mainline split | Yes |
| Android & Linux simultaneously | Yes | Yes | No | No (exclusive takeover) |
| Upstream kernel longevity | N/A | Optional | Strongest | Tied to GKI / vendor ABI |

## Hardware Status on Reference Device (`PA2671` / `SM8850`)

Evidence levels: **L4** = human end-to-end verified on hardware, **L3** = hardware data chain logged, **L2** = live daemon/node/config checked, **L1** = offline unit-tested only.

| Subsystem | Observed Behavior | Evidence |
|---|---|---|
| Bare-metal boot & handoff | Independent Linux `6.12.58` GKI boot on locked BL (`locked=1`, `green`), no `CONFIG_KEXEC`, zero boot-partition flashing, 4-gate fail-closed preflight | L3 / L4 |
| Unplugged on-device launch | On-device controller + 64 MiB verified carrier (`nopc-live.img`, 0 B overlap) + UFS anti-hibern8 + ARMv8 `libcrypto` SHA-2 preflight (~272 s to `KDE_READY`) | L4 |
| Display (`Quad-LM` KMS) | 3840×2512 @ 120 Hz MSM DRM/DSI Atomic KMS via 4×960 Quad Layer Mixer (`libdrm_duallm_kde.so`, 2,620/0 underruns), 4-way rotation | L4 |
| GPU & video decode | Stock `KGSL/GMU` -> Mesa Turnip (Vulkan 1.4) -> Zink OpenGL/EGL for KWin, Chromium, and desktop apps; 1080p HW video decode in `mpv` | L3 / L4 |
| Memory | Reclaimed from 8.11 GiB baseline to ~13.67 GiB Linux-managed RAM (`tier2_8c` KGSL reservation checked against `/proc/iomem` + `vhp.ko` +640 MiB Movable hotplug) + 4 GiB ZRAM (9.43 GiB live residency logged, 0 errors) | L3 |
| UFS persistent storage | 7-LUN UFS + EROFS/APEX access; 16 GiB persistent ext4 home across reboots + 128 GiB data volume (`/root/data`, ~125.4 GiB usable); Android FBE userdata is never mounted | L3 |
| Touch & stylus | Freestanding AArch64 bridge (`vts_thp_uinput`) mmapping Novatek NT36536 60×40 raw capacitive matrix at 120 FPS with 5×5 sub-pixel centroids and post-modeset TDDI SRAM reload; stylus `EVIOCSABS` resolution fix (`139 units/mm`). Note: current public C bridge reports single-finger touch on `ABS_MT_SLOT 0`; multi-finger tracking is on the roadmap | Touch: L4 (single-finger)<br>Stylus: L2 |
| Audio | Stock `ADSP` + `pd-mapper` + `SPF/APM` + `AGM` + 6x NXP TFA986x SmartPA speakers + WCD939x dual-mic capture bridged to PipeWire / WirePlumber | Speakers: L4<br>Dual-mic: L3 |
| Wi-Fi & Bluetooth | Stock WCN7750 Wi-Fi; 8 Mbaud Bluetooth UART (`bt_8m_linux_attach`), Bluetooth keyboard/mouse HID, A2DP headphones | L4 |
| Sensors, thermal & power | Hexagon FastRPC (`hexagonrpcd`) D3 ambient light and accelerometer; 35 cooling devices, 82 thermal zones, 6 BCL IRQs, 8 KGSL fault counters; `SAFE_DYNAMIC` (2.496/3.13 GHz, 726 MHz GPU) <-> `THERMAL_COOL` (75°C CPU / 65°C GPU step-down, 82°C warn, 93°C critical return, 55°C battery limit); `s2idle` suspend/wake including long-duration wake tested (244 ms PMIC wake); `FIX738` unified `CLOCK_MONOTONIC` power-key and manual return teardown pending live soak | Thermal/sensors: L3/L4<br>`FIX738` power/return: L1 |
| Desktop workload | KDE Plasma 6.8.3, Maliit + Fcitx5 + Rime; ran Chromium, Antigravity IDE, Codex, WeChat, Feishu, FlClash; 604 s 5-app staged concurrency run reached 35 processes (~464 s hold) with 0 reboots, 0 SSH drops, 0 OOM, KWin RSS ~78.7 MiB | L3 / L4 |

## Known Limits & Reproduction Boundaries

1. **No third-party end-to-end reproduction yet**: Everything marked L2–L4 above was verified on the author's single vivo Pad6 Pro (`DPD2540_A_16.0.13.3.W10`). Items marked L1 (`FIX738` power-key / teardown changes) are not yet live-soak verified. The `v0.5.0` beginner installer (`install.py` / `install.bat` / `install.sh`) is host-side L1 (offline unit-tested with mocked ADB); it delegates all device operations to `deploy-from-pc.py` and does not bypass any Stock invariant.
2. **User-supplied prerequisites not in this repo**:
   - Existing temporary or runtime `su` on stock Android (no exploit or BL unlock tool is provided).
   - Stock vendor blobs extracted locally from the user's own device (`tools/blob_extractor/extract_device_blobs.sh`).
   - Locally compiled `kernel/` modules/payloads built against Android 16 GKI `6.12.58` headers (with a locally generated `release-manifest.json` so fail-closed SHA-256 verification accepts local builds).
   - Locally cross-compiled `bridges/` binaries, an ARM64 Python 3 runtime on the device, initialized M3 metadata (`tools/m3_init/init_m3_storage.py`), and a locally built KDE rootfs image (`tools/rootfs_builder/build_kde_rootfs.sh`).
3. **Known gaps**:
   - `bridges/touch/vts_thp_uinput.c` currently tracks a single touch point (`ABS_MT_SLOT 0`); multi-finger / pinch-to-zoom is not implemented yet.
   - Cold switch to KDE currently takes ~272 s (fast-boot optimization and DRM splash are on the roadmap).
   - Rapid `Fcitx5` <-> `Maliit` switching and occasional delayed screen-off / early-boot stability edge cases are still being worked on.

## Repository Layout

- `kernel/` (GPL-2.0): `stagec_joint/`, `ram16g_ro_ledger/`, `vhp/`, and `stagec_payload/` sources, `Makefile`s, and build notes.
- `core/`: Device-agnostic profile validator, 4-gate preflight/storage/initrd/receipts orchestrator, Stage 1 initrd scripts (`core/initrd/original-init`, `local-bootstrap.sh`, `original-safe-return-android`), Stage 2 bootstrap & session orchestrator (`core/stage2/bml_bootstrap.py`, `native_local_stage2.py`), power/thermal/audio/teardown/health helpers.
- `bridges/`: C sources for `vts_thp_uinput.c`, `nvt_diff_uinput.c`, and `libdrm_duallm_kde.c`, plus cross-compile `Makefile`.
- `devices/vivo-pad6-pro-sm8850/`: Reference `device.yaml`, sanitized No-PC runtime (`runtime/`), `boot-linux.sh`, and `deploy-from-pc.py`.
- `devices/_template-qcom-gki/`: Starter template for porting to other Qualcomm GKI 6.x devices.
- `tools/`: Local `release.tar` + `release-manifest.json` builder, M3 metadata initializer, KDE rootfs builder, read-only blob extractor, OTA calibrator, and `pstore` decoder.
- `install.py` / `install.bat` / `install.sh`: `v0.5.0` cross-platform one-click beginner installer (`--doctor`, read-only default dry-run, fail-closed `--apply`, guided `--interactive` wizard, `--json` / redacted `--report`).
- `docs/BEGINNER_GUIDE.md` / `docs/BEGINNER_GUIDE_zh.md`: 5-minute beginner guides.
- `docs/AI_AGENT_DEPLOY_PROMPT.md` / `docs/AI_AGENT_DEPLOY_PROMPT_zh.md`: copy-paste AI Agent one-click deployment prompt with built-in error diagnosis and fix playbook.
- `docs/evidence/`: Sanitized live logs (`vivo-health-check`, 26/26 KDE auto-checks, post-return stock invariants, and fail-closed recovery receipt).
- `docs/releases/`: Release notes (`v0.1.0-preview` through `v0.5.0`).

## Quick Start

### 1. One-Click Beginner Install (`v0.5.0`, Recommended)

> **New in `v0.5.0`**: a cross-platform one-click installer with a read-only health check, zero-write dry-run plan, fail-closed deployment and redacted JSON report. Read the [5-Minute Beginner Guide](docs/BEGINNER_GUIDE.md) (also available in [简体中文](docs/BEGINNER_GUIDE_zh.md)).

- **Windows**: double-click `install.bat` (or run `python install.py --interactive`).
- **Linux / macOS**: run `./install.sh`.
- **AI Agent One-Click Assist**: prefer an AI coding agent to run checks and fix errors for you? Copy and paste the [AI Agent Deployment Prompt](docs/AI_AGENT_DEPLOY_PROMPT.md) (also in [简体中文](docs/AI_AGENT_DEPLOY_PROMPT_zh.md)).
- **Read-only doctor**: `python3 install.py --doctor` (`--lang zh|en`, `--json`, `--report report.json`).
- **Read-only plan**: `python3 install.py --dry-run` (the default mode; never writes to the device).
- **Deploy after checks pass**: `python3 install.py --apply` (auto-discovers `out/release.tar`, `out/kde-rootfs.img`, `out/python-runtime*.tar.*`).

The installer reuses your existing legitimate ADB + `su`, never unlocks or flashes, and requires an explicit `--apply` or typing `YES` in the wizard before writing anything to the tablet.

### 2. Clone and run offline checks

```bash
git clone https://github.com/gki-porter/baremetal-android-linux.git
cd baremetal-android-linux
python3 -m unittest discover -s tests -p "test_*.py"
```

### 3. Build locally and deploy (vivo Pad6 Pro `PA2671` / `SM8850` / `DPD2540_A_16.0.13.3.W10` / `6.12.58`)

```bash
# 1. Cross-compile hardware bridges into bridges/build/ (Linux/ARM64 host)
make -C bridges CROSS_COMPILE=aarch64-linux-gnu-

# 2. Build a clean ARM64 KDE Plasma 6 rootfs image (preview first, then build on Linux)
sh tools/rootfs_builder/build_kde_rootfs.sh --dry-run
sudo sh tools/rootfs_builder/build_kde_rootfs.sh --output ./out/kde-rootfs.img

# 3. Assemble release.tar + dynamic release-manifest.json
python3 tools/release_builder/build_release_tar.py \
  --out ./out/release.tar \
  --original-init ./core/initrd/original-init \
  --require-original-init \
  --python-bin /path/to/your-aarch64-python3 \
  --bridges-dir ./bridges/build \
  --assets-dir ./out/kernel-assets \
  --generate-manifest ./out/release-manifest.json \
  --verify-double-build

# 4. Dry-run first (zero device writes), then deploy to a matching prepared device
python3 devices/vivo-pad6-pro-sm8850/deploy-from-pc.py --dry-run
python3 devices/vivo-pad6-pro-sm8850/deploy-from-pc.py \
  --package ./out/release.tar --rootfs ./out/kde-rootfs.img
```

`deploy-from-pc.py` checks stock invariants (`locked=1`, `Verified Boot: green`, `SELinux: Enforcing`, `panic_on_oops=1`), extracts read-only blobs locally, stages `runtime/` + `vivo-nopc-boot` + `/sdcard/boot-linux.sh` via `/data/local/tmp`, pushes `release.tar` and `kde-rootfs.img`, and runs carrier provisioning plus `--stage-only` 4-gate verification once the on-device Python 3 runtime and local Stage C / M3 assets are present.

### 4. OTA re-calibration or porting to another GKI device

```bash
# Re-calibrate after an Android OTA update
python3 tools/ota_calibrate/calibrate_ota.py \
  --profile devices/vivo-pad6-pro-sm8850/device.yaml --out ota-profile.json

# Start a new Qualcomm GKI device port
cp -r devices/_template-qcom-gki devices/<vendor>-<model>-<soc>
```

See [docs/PORTING_GUIDE.md](docs/PORTING_GUIDE.md) for details.

## Documentation Index

| Topic | English | 简体中文 |
|---|---|---|
| 5-Minute Beginner Guide (`v0.5.0`) | [docs/BEGINNER_GUIDE.md](docs/BEGINNER_GUIDE.md) | [docs/BEGINNER_GUIDE_zh.md](docs/BEGINNER_GUIDE_zh.md) |
| AI Agent One-Click Deploy Prompt (with Fix Playbook) | [docs/AI_AGENT_DEPLOY_PROMPT.md](docs/AI_AGENT_DEPLOY_PROMPT.md) | [docs/AI_AGENT_DEPLOY_PROMPT_zh.md](docs/AI_AGENT_DEPLOY_PROMPT_zh.md) |
| Architecture & Safety | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | [docs/ARCHITECTURE_zh.md](docs/ARCHITECTURE_zh.md) |
| Device & OTA Porting Guide | [docs/PORTING_GUIDE.md](docs/PORTING_GUIDE.md) | [docs/PORTING_GUIDE_zh.md](docs/PORTING_GUIDE_zh.md) |
| Hardware Support Matrix | [docs/HARDWARE_MATRIX.md](docs/HARDWARE_MATRIX.md) | [docs/HARDWARE_MATRIX_zh.md](docs/HARDWARE_MATRIX_zh.md) |
| Kernel Modules & Stage C (GPL-2.0) | [kernel/README.md](kernel/README.md) | [kernel/README_zh.md](kernel/README_zh.md) |
| Stage 2 Bootstrap & Session Orchestrator | [core/stage2/README.md](core/stage2/README.md) | [core/stage2/README_zh.md](core/stage2/README_zh.md) |
| Hardware Bridges (THP2 & Quad-LM) | [bridges/README.md](bridges/README.md) | [bridges/README_zh.md](bridges/README_zh.md) |
| KDE Rootfs Builder | [tools/rootfs_builder/README.md](tools/rootfs_builder/README.md) | [tools/rootfs_builder/README_zh.md](tools/rootfs_builder/README_zh.md) |
| Sanitized Live Evidence Logs | [docs/evidence/README.md](docs/evidence/README.md) | [docs/evidence/README.md](docs/evidence/README.md) |
| Release Notes (v0.1.0 – v0.5.0) | [docs/releases/RELEASE_NOTES_v0.5.0.md](docs/releases/RELEASE_NOTES_v0.5.0.md) | [docs/releases/RELEASE_NOTES_v0.5.0.md](docs/releases/RELEASE_NOTES_v0.5.0.md) |
| Troubleshooting & Known Limits | [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) | [docs/TROUBLESHOOTING_zh.md](docs/TROUBLESHOOTING_zh.md) |
| Roadmap | [docs/ROADMAP.md](docs/ROADMAP.md) | [docs/ROADMAP_zh.md](docs/ROADMAP_zh.md) |
| Contributing | [CONTRIBUTING.md](CONTRIBUTING.md) | [CONTRIBUTING_zh.md](CONTRIBUTING_zh.md) |

## License & Notice

- Userland framework, orchestrator, device profiles, tools, and docs: [Apache License 2.0](LICENSE).
- Standalone Linux kernel modules and interfaces (`kernel/`): GPL-2.0 (see [NOTICE](NOTICE)).
- No proprietary vendor firmware, binaries, personal identifiers, or root exploits are included in this repository.
