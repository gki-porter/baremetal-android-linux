# Release Notes — `v0.4.1-preview`

> **End-to-End Package-to-Initrd-to-Stage2 Integration Fixes: `original-safe-return-android` Default Pinning & `/mnt/kde_lower` Loop Mount Wiring**
>
> **修复本地端到端构建到启动链的两处真实对接问题：`original-safe-return-android` 默认打包与动态校验 + `kde-rootfs.img` 到 `/mnt/kde_lower` 自动只读循环挂载**

---

## What's Fixed in `v0.4.1-preview`

1. **Fixed `KeyError: 'original-safe-return-android'` & Hardcoded Safe-Return SHA-256**:
   - Added [`core/initrd/original-safe-return-android`](../../core/initrd/original-safe-return-android) (Apache-2.0, LF, `sh -n` clean) and wired `tools/release_builder/build_release_tar.py` to pack and pin `bml-package/original-safe-return-android` by default (overrideable via `--safe-return-script`).
   - Updated `devices/vivo-pad6-pro-sm8850/runtime/initrd.py` (`validate_launch_seed`) to validate `original_safe_return_sha256` dynamically from `PACKAGE-PINS.json` instead of rejecting non-legacy hashes.
2. **Connected `kde-rootfs.img` to `/mnt/kde_lower` in Stage 2 Mount Plan**:
   - Updated `core/stage2/native_local_stage2.py` (`build_mount_plan`) with a `kde_lower_loop_mount` (`ext4`, `loop,ro`) step targeting `/mnt/kde_lower` from `/data/gsi/baremetal-linux/kde-rootfs.img` (or `/mnt/m3-persist/kde-rootfs.img`), unblocking `overlay_mount` cleanly without manual pre-mounting.
3. **Real End-to-End Integration Tests (`112 / 112 PASS` across Python 3.10–3.12)**:
   - Added an unmocked builder → `runtime/initrd.py::generate_launch_seed()` → `bml_bootstrap.py --check-plan` integration test and a `kde-rootfs.img` → `/mnt/kde_lower` loop-mount plan test in `tests/test_v040_stage2_bootstrap.py`.
