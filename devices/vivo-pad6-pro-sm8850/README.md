# vivo Pad6 Pro (`PA2671` / `DPD2540` / SM8850) Reference Profile

This directory is the first complete **Reference Device Profile** for
BareMetal-Linux. Everything hardware-specific is declared in
[`device.yaml`](device.yaml); the `core/` tree stays device-agnostic.

## Hardware Supported by This Profile

| Subsystem | Reference implementation |
|---|---|
| SoC / GPU | Qualcomm Snapdragon 8 Elite Gen 5 `SM8850`, Adreno 840 |
| Kernel | Android GKI `6.12.58` arm64 (`kernel_release` in `device.yaml`) |
| Memory | 16 GiB SKU: ~13.67 GiB usable after safe KGSL release + 4 GiB ZRAM |
| Display | Native DSI KMS/DRM + backlight, brightness-only short-press blanking |
| Touch / Stylus | THP2 raw matrix + `vivo_nvt_diff_touchscreen` bridge; active stylus `vivo_ts_pen` with `EVIOCSABS` 139 units/mm resolution fix |
| Power key | PMIC `pmic_pwrkey` + fallback nodes, unified `CLOCK_MONOTONIC` state machine, long-press safe return |
| Audio | WCD939x dual-mic on-demand PipeWire/AGM bridge with 18 capture controls, zero idle CPU while unused; speaker guard controls preserved |
| Thermal | Warning 82 °C / critical safe-return 93 °C / independent battery protection 55 °C; three-scan critical debounce |
| Dynamic frequency | CPU >= 75 °C or GPU >= 65 °C actively enters `THERMAL_COOL`; CPU <= 68 °C and GPU <= 58 °C hysteresis-recovers to `SAFE_DYNAMIC`; shadow safe tier + bounded experiment lease |
| Bluetooth | 8M companion firmware catalog (30 files, 1,026,143 bytes expected locally, never stored in this repo) |
| DTB / KGSL | Ledger-driven `tier2_8c` DTB patch policy via [`kgsl_dtb.py`](kgsl_dtb.py) and [`ledger_parser.py`](ledger_parser.py) |

## Repository Contents

- `device.yaml` — declarative profile loaded by `core/profile.py`.
- `kgsl_dtb.py` — KGSL ledger collection, `/proc/iomem` snapshot, FDT
  initrd-bound parsing/validation and DTB generator invocation.
- `ledger_parser.py` — pure-Python parser for the `ram16g_ro_ledger`
  `/proc` report; computes per-256-MiB bucket cleanliness and coverage gaps.
- `boot-linux.sh` — MT Manager / terminal local launch template with wake
  lock and `setsid` detachment (no flashing, no escalation).
- `deploy-from-pc.py` — one-click PC staging helper for a fresh matching
  device: verifies ADB/model/kernel/root/Stock invariants, extracts read-only
  blobs, deploys the complete controller tree under
  `/data/adb/vivo-native/controller/`, generates `/data/adb/vivo-native/bin/bml-boot`,
  installs `/sdcard/boot-linux.sh` and `/data/adb/vivo-native/boot-linux.sh`,
  and with `--package` verifies SHA-256, provisions the carrier and runs the
  fail-closed four-gate `--stage-only` check when the device runtime is ready.
- Automated blank-device finalization in `deploy-from-pc.py`:
  - `--python-runtime <dir|tar|tar.gz|tar.xz>` with optional
    `--python-runtime-sha256 <64-hex>` validates an open-source AArch64 ELF
    Python 3 runtime, stages it to `/data/adb/vivo-native/runtime/`, generates
    the executable `/data/adb/vivo-native/bin/python` wrapper and runs a
    `python --version` smoke check. When a device has no executable Python and
    no explicit runtime was supplied, `--package` is also scanned for an
    embedded `runtime/bin/python3` or `runtime/usr/bin/python3` runtime.
  - `--init-m3` (with `--m3-image-size <bytes>` locked to `16 GiB` for formal
    deployment, optional `--m3-out-dir <dir>`, and `--m3-carrier-file <path>`
    restricted to `--dry-run` offline planning only) invokes
    `tools/m3_init/init_m3_storage.py --device` through the device Python
    runtime to read real on-device carrier geometry/identity, validates the
    `device-readonly` `manifest.json` / `bounded-view.json` / `m3-verify.json`
    documents, and installs them through `/data/local/tmp` staging with remote
    SHA-256 verification to `/data/adb/vivo-native/releases/current/assets/`.
    `--dry-run` prints the validated plan with zero device writes. (These
    blank-device automation paths are verified via offline unit/integration
    tests; clean-device hardware validation is still pending.)
- `../../tools/initrd_builder/build_initrd_templates.py` — pure-stdlib
  reproducible builder for `daily-initrd-template.cpio.gz` and
  `initrd-m3-ext4.cpio.gz` (SVR4 newc + deterministic gzip, optional
  `--busybox`, `--musl-loader`, `--modules-dir`, `--e2fsck`, `--m3-manifest`,
  `--dry-run` and `--allow-stub`); see
  [`../../tools/initrd_builder/README.md`](../../tools/initrd_builder/README.md).
- `README_zh.md` — Chinese documentation.

## Measured Baseline (Reference Hardware, Honest Summary)

The reference flow has been exercised on physical hardware with a
user-owned legitimate root environment inside Stock Android:

- Four fail-closed preparation gates pass (`kernel_first`, `tables.used`,
  `published`, `entry_checks_pass`) and the Stock preflight shows
  `Verified Boot: green`, `flash.locked=1`, `SELinux: Enforcing`,
  `panic_on_oops=1`, Bluetooth off, battery in range and no project modules.
- Native KDE Plasma 6 Wayland desktop reaches ready in roughly 7–9 minutes
  depending on boot path (`~434–541 s` observed), with Adreno acceleration,
  PipeWire on-demand audio (0% idle CPU), Wi-Fi, BT HID input, touch/stylus,
  thermal down-stepping and clean return to Stock Android.
- Auto-checks after a live handoff cover 26 items including KWin/Plasma
  liveness, input FDs, audio defaults, firmware pin integrity, thermal state,
  screenshots and zero partition writes.
- **Still being hardened**: true production boot without diagnostic
  observations, early-boot big-core mitigation, long-duration `s2idle`
  validation, and boot-time reduction. The `boot-linux.sh` template is a
  local launch orchestrator, not a magic firmware replacement.

## Using `tools/blob_extractor`

This repository contains **zero proprietary firmware or binary blobs**.
Collect the files your own device needs, read-only, into a local directory:

```sh
# On the device (adb shell / terminal with normal permissions):
sh tools/blob_extractor/extract_device_blobs.sh /data/local/tmp/bml-blobs
```

The extractor copies read-only snapshots from `/vendor/firmware`,
`/vendor/lib64`, `/proc/bus/input/devices`, `/proc/iomem`,
`/proc/device-tree` and sysfs topology, writing a SHA-256 manifest under
`/data/local/tmp/bml-blobs/`. It never writes to `/vendor`, `/system`,
partitions or bootloader state. Keep the extracted directory local; do not
commit it to Git.

For the reference device, point the staged runtime at the extracted 8M
firmware directory (the profile expects the 30 files listed in `bt8m` with
`expected_count: 30` and `expected_bytes: 1026143`), and stage the local
rootfs/carrier artifacts outside this repository.

## Launch Template

```sh
# Dry-run plan (no device writes):
sh devices/vivo-pad6-pro-sm8850/boot-linux.sh --dry-run

# Detached launch with wake lock:
BML_PKG_DIR=/path/to/staged/bml \
sh devices/vivo-pad6-pro-sm8850/boot-linux.sh --launch --stage-only \
  --prepare-report /path/to/prepare-report.json --boot-sha16 <16-hex>
```

`boot-linux.sh` is a template: set `BML_PKG_DIR`, `BML_PROFILE` and the
optional `BML_LOCAL_ENTRY`/`BML_CONTROLLER` variables for your staged
layout. Never run it from an untrusted shell, and keep the four gates enabled.

For the on-demand sleep helper, export the runtime values declared in
`device.yaml` (or generate them from it in your stage): `BML_SLEEP_BACKLIGHT`,
`BML_SLEEP_DPMS`, `BML_SLEEP_TOUCH_CLASS` (`vivo_ts`),
`BML_SLEEP_TOUCH_DRIVER` (`vivo,ts-spi`), `BML_SLEEP_FW_NAME`,
`BML_SLEEP_FW_SHA256`, `BML_SLEEP_TOUCH_IRQ` (`vivo_ts`),
`BML_SLEEP_TOUCH_EVENT` (`event5`), `BML_SLEEP_TOUCH_BRIDGE`
(`vts_thp_uinput`) and `BML_SLEEP_UDC` (`a600000.dwc3`). The helper still
fails closed when firmware metadata or the lock state is missing.

## Safety Boundaries

- No root exploit, privilege escalation, bootloader bypass or partition
  flashing is included.
- No closed-source firmware, `.ko`, `.dtb`, `.img`, `.tar` or other binary
  artifact is shipped in this repository.
- Return to Stock Android must remain verified through the safe-return
  cleanup proofs in `core/handoff/teardown_return_fix.py`.
