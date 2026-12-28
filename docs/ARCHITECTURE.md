# Architecture & Safety Design

[English](ARCHITECTURE.md) | [简体中文](ARCHITECTURE_zh.md)

## 1. Why Bare-Metal Hot-Switch Instead of Virtualization or Unlocking?

Running desktop Linux on modern Android tablets traditionally forced a painful trade-off:
1. **Containers (`proot` / `chroot` / Termux)**: Safe, but constrained by Android's kernel, memory manager, SurfaceFlinger display stack, and lack of native KMS/DRM Wayland or full desktop hardware control.
2. **Virtual Machines (QEMU / KVM)**: High overhead, often blocked by protected KVM / hypervisor policies on locked retail firmware, and poor native GPU/display ergonomics.
3. **Bootloader Unlock + Flashing**: Destructive (wipes user data), permanently trips verified boot / attestation / banking & DRM keys, and impossible on devices with locked/non-unlockable bootloaders.

**BareMetal-Linux** takes a fourth path: **RAM-Only Bare-Metal Kernel Hot-Switch**.
- Zero flash partitions are ever written (`boot`, `init_boot`, `vendor_boot`, `dtbo`, `userdata` remain untouched).
- Android's FBE (File-Based Encryption) userdata is **never mounted or decrypted** by Native Linux.
- A self-contained carrier image and persistent ext4 Linux rootfs live cleanly as regular data containers, verified by SHA-256 before every boot.
- On return or reboot, the SoC cold/warm-boots straight back into **100% untouched Stock Android** (`Verified Boot: green`, `Bootloader: locked`, `SELinux: Enforcing`).

---

## 2. Two-Layer Decoupled Architecture

```text
+-------------------------------------------------------------------------+
|  Layer 1: Device-Agnostic Core (core/)                                  |
|  - core/profile.py       Declarative device.yaml schema & validation    |
|  - core/orchestrator/    4-Gate Preflight, Carrier, Initrd, State Machine|
|  - core/handoff/         Safe-Return Teardown & Verified Cleanup Proofs |
|  - core/power/           Monotonic Power Key, Touch Inhibit, Sleep Prep |
|  - core/thermal/         Dynamic CPU/GPU Scaling + Active Thermal Guard |
|  - core/audio/           Zero-Idle-CPU PipeWire/WirePlumber On-Demand   |
|  - core/desktop/         Health Check, Stylus EVIOCSABS, Auto-Brightness|
+------------------------------------+------------------------------------+
                                     | DeviceProfile interface
                                     v
+-------------------------------------------------------------------------+
|  Layer 2: Pluggable Device Profiles (devices/<vendor-model>/)           |
|  - device.yaml           Memory spans, DTB rules, input/audio/thermal   |
|  - kgsl_dtb.py           Device-specific reserved-memory DTB generator  |
|  - boot-linux.sh         On-device wakelock + setsid launcher wrapper   |
+-------------------------------------------------------------------------+
```

Because **90%+ of the Linux userland & core daemon stack runs inside the native Linux side**, Android OTA updates only affect the Android-side preflight/handoff calibration (`tools/ota_calibrate/`), NOT KDE Plasma 6, audio, thermal guard, or desktop apps.

---

## 3. Fail-Closed Four-Gate Boot Pipeline

Every single transition from Android to Native Linux must pass a strict, fail-closed pipeline inside `core/orchestrator/`:

1. **Preflight & Security Invariants**:
   - Verifies `Verified Boot: green`, `flash.locked == 1`, `SELinux: Enforcing`, `panic_on_oops == 1`.
   - Verifies single-owner lease lock (`owner.lock`) to prevent concurrent launches.
2. **Carrier & Storage Verification**:
   - Validates the 64 MiB carrier image extents and SHA-256 (`file_full_sha256 == physical_full_sha256`, **zero overlap** with persistent Linux rootfs).
   - Verifies every package member against `PACKAGE-PINS.json` (0 missing, 0 unpinned, 0 mismatch).
3. **DTB & Initrd Assembly**:
   - Generates a safe DTB respecting `/proc/iomem` boundaries (`iomem_reserved_intersection_bytes == 0`, `release_outside_system_ram_bytes == 0`).
   - Builds and readback-verifies `daily-initrd.cpio.gz` byte-for-byte.
4. **Hardware Quiesce & Four-Gate Approval**:
   - Turns screen off (`Asleep`), confirms MDSS display suspended, takes ADSP cleanly offline (recovery disabled), drains UFS inflight queues to `0 0`, and calls `sync`.
   - Enforces all four handoff gates (`kernel_first`, `tables.used`, `published`, `entry_checks_pass`) before issuing a single non-retried transition.

---

## 4. Native Linux Runtime & Reliability Engineering

Once Native Linux boots:
- **Stage 1 (`initramfs`)**: Brings up UFS with anti-hibern8 protection, reads the verified carrier extents directly from block storage, verifies SHA-256 (hardware SHA-2 accelerated via `libcrypto`), mounts the persistent ext4 rootfs, and hands off to Stage 2.
- **Stage 2 (Supervisor & Desktop)**:
  - Launches `kwin_wayland` + `plasmashell` + `maliit-keyboard` + `fcitx5` + `hexagonrpcd` (sensors).
  - **Unified Clock Domain (`core/power`)**: All power-key evdev timestamps and hold-duration calculations use `CLOCK_MONOTONIC` exclusively (never mixed with `/proc/uptime` which advances during suspend), eliminating false >3 s long-press returns after sleep.
  - **Zero-Idle-CPU Audio (`core/audio`)**: On-demand PipeWire FIFO/AGM bridge filters non-`source-output` Pulse events so idle CPU stays at **0.0%** while recording/playback activates automatically when an app attaches.
  - **Active Thermal & Dynamic Frequency Guard (`core/thermal`)**: Smoothly steps CPU/GPU caps (`SAFE_DYNAMIC` → `THERMAL_COOL` at 75°C CPU / 65°C GPU with 68°C/58°C hysteresis recovery, 82°C warning, emergency safe-return only at 93°C sustained, 55°C battery limit) so heavy desktop workloads stay cool without sudden shutdowns.
  - **Verified Safe-Return (`core/handoff`)**: On user `request-return` (or genuine 3 s PMIC long press), terminates KDE with proper relative deadlines (never stale absolute timers), verifies all owned mounts/loop devices/persistent storage are cleanly unmounted and flushed (`sync`), and only then triggers `reboot -f` back to Stock Android.
