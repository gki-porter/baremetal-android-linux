# Device & Android OTA Porting Guide

[English](PORTING_GUIDE.md) | [简体中文](PORTING_GUIDE_zh.md)

> **Why this guide matters**: BareMetal Android Linux was first brought up on the **vivo Pad6 Pro (`SM8850` / Snapdragon 8 Elite Gen 5)**, which is a niche tablet. However, **its orchestration, safety gates, hardware-bridge patterns, and desktop runtime are designed to be transferable to other Qualcomm Snapdragon (`SM8850` / `SM8750` / `SM8650` / `SM8550`) and Android 14–16 GKI 6.x devices** (with independent per-device validation). This guide shows you how to port BareMetal Android Linux to a **new device** OR re-calibrate it after an **Android OTA update**.

---

## Part A: Re-Calibrating After an Android OTA Update (Same Device, Newer Kernel)

### What Breaks vs. What Keeps Working?
- **Keeps working unchanged (~90%)**: Your entire KDE Plasma 6 rootfs, Mesa/Adreno userland, Wayland/KWin, Maliit/Fcitx5, PipeWire audio bridge, thermal guard, power-key daemon, and `core/orchestrator/` logic — because Native Linux boots its own self-contained kernel + modules!
- **Needs re-calibration (~10%)**:
  1. **User-owned root**: Verify your root provider (`su` / KernelSU / Magisk) works on the new OTA build.
  2. **Android-side kernel layout & `/proc/iomem`**: Run `tools/ota_calibrate/calibrate_ota.py` to capture the new kernel release, `/proc/iomem` reserved spans, and verify DTB bounds.
  3. **Hardware quiesce sysfs paths**: Confirm `mdss`, `remoteproc` (ADSP), `ufshc`, and `wdt` sysfs paths still match your `device.yaml`.

### Step-by-Step OTA Re-Calibration
```bash
# 1. On the updated Android build (with root), capture a fresh read-only OTA baseline
python3 tools/ota_calibrate/calibrate_ota.py \
  --profile devices/vivo-pad6-pro-sm8850/device.yaml \
  --out ota-profile-new.json

# 2. Review diff against previous baseline (check reserved memory & sysfs paths)
# 3. Re-run --stage-only dry-check (zero jump) until all 4 gates report ok=true
```

---

## Part B: Porting to a Brand-New Qualcomm / Android GKI Device

### Minimum Hardware & Software Requirements
1. **Architecture**: ARM64 (`aarch64`), Android GKI kernel (Linux `6.1` / `6.6` / `6.12`).
2. **Qualcomm SoC (Recommended)**: `SM8850` (Snapdragon 8 Elite Gen 5 — reference platform), or porting targets `SM8750` (8 Elite), `SM8650` (8 Gen 3), `SM8550` (8 Gen 2), and other GKI-based SoCs with DRM/MSM or KGSL support.
3. **Root Access**: User-owned legitimate `su` / KernelSU / Magisk on Stock Android (bootloader may remain locked).
4. **Storage**: ~12–16 GiB free space for the persistent ext4 Linux rootfs image + 64 MiB for the No-PC local boot carrier image.

### 6-Step Bring-Up Checklist

#### Step 1: Copy the Generic Device Template
```bash
cp -r devices/_template-qcom-gki devices/<vendor>-<model>-<soc>
```

#### Step 2: Extract Read-Only Hardware Topology & Vendor Blobs (On Your Device)
Never commit proprietary blobs to Git! Extract them locally on your device:
```sh
sh tools/blob_extractor/extract_device_blobs.sh /data/local/tmp/my-device-blobs
```
This collects read-only snapshots of:
- `/proc/iomem` & `/proc/cmdline`
- `/sys/class/remoteproc/*` (ADSP/CDSP/MPSS names & paths)
- `/sys/bus/platform/devices/*` (`ufshc`, `ssusb`, `wdt`, `mdss`)
- `/proc/bus/input/devices` (power key, volume keys, touchscreen, stylus)
- `/sys/class/thermal/thermal_zone*` (CPU/GPU/battery thermal zone types)
- Vendor firmware list (GPU/Wi-Fi/BT/ADSP/touch firmware paths on `/vendor/firmware`)

#### Step 3: Fill Out `devices/<vendor>-<model>-<soc>/device.yaml`
Update each section of `device.yaml` (matching the exact schema enforced by `core/profile.py` and `devices/_template-qcom-gki/device.yaml`):
- **`device`**: `id`, `vendor`, `model`, `model_ids`, `codename`, `soc`, `soc_family`, `gpu`, `kernel_release`
- **`memory` & `dtb`**: Safe physical windows (`kernel_span_addr`, `initrd_span_addr`, `dtb_span_addr`, `initrd_expected_end`, `initrd_capacity_limit`, `usable_ram_gib`, `zram_gib`) and `dtb.patch_policy` / `kgsl_mode` (never release active hypervisor/TZ/IOMMU/ramoops regions!)
- **`power` & `handoff`**: `backlight_path`, `dpms_path`, `screen_off_mode`, `s2idle` (`udc_path`, `usb_online_path`), and safe-return `timers` / `proof_steps`
- **`input`**: `touch_device_names`, `never_grab`, `power_primary_names`, `power_fallback_names`, `clock_domain: CLOCK_MONOTONIC`, and `pen_name` / `pen_resolution` (required by schema; set a placeholder string/integer if your device has no stylus)
- **`thermal`**: `warning_c`, `critical_c`, `battery_limit_c`, `hysteresis_c`, `unsafe_markers`, and `dynfreq` tiers/limits (`thermal_step_down_cpu_c`, `thermal_step_down_gpu_c`, `thermal_recover_cpu_c`, `thermal_recover_gpu_c`)
- **`audio`**: `profile`, `source_name`, `controls`, `card`, `device`, `intf` (or start with empty `controls: []` until display + touch work!)

Validate your new profile offline:
```bash
python3 -m core.profile devices/<vendor>-<model>-<soc>/device.yaml
```

#### Step 4: Verify Safe Memory Map & DTB Bounds Offline
Before ever attempting a live jump:
- Confirm `iomem_reserved_intersection_bytes == 0`
- Confirm `release_outside_system_ram_bytes == 0`
- Confirm your `ramoops` / `pstore` region is preserved so any early kernel panic is captured and decodable with:
  ```bash
  python3 tools/diagnostics/decode_pstore.py /path/to/pmsg-ramoops-0
  ```

#### Step 5: Staged Bring-Up Order (Do NOT Turn Everything On at Once!)
Follow the proven incremental bring-up order:
1. **Stage 1 Only (`--stage-only`)**: Pass all 4 gates with zero jump and clean recovery.
2. **Minimal Native Kernel + `pstore` / USB Serial (`COM` / ACM)**: Confirm `/init` runs and mounts storage cleanly.
3. **Display + Touch (`kwin_wayland` + `plasmashell`)**: Bring up DRM/KMS and touchscreen first.
4. **Wi-Fi + Bluetooth + Dynamic Thermal Guard**: Add networking and `core/thermal` protection.
5. **Audio + Sensors + Stylus + Sleep**: Wire `core/audio` (PipeWire on-demand) and `core/power` (`CLOCK_MONOTONIC` power key + touch inhibit).

#### Step 6: Submit Your Device Profile PR!
Once verified, open a Pull Request adding `devices/<vendor>-<model>-<soc>/` (text configs, scripts, and docs ONLY — zero binary blobs!) and run `python3 -m unittest discover -s tests -p "test_*.py"` to pass the automated hygiene gate.
