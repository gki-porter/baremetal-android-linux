# BareMetal-Linux Hardware Bridges (Apache-2.0)

Small, inspectable userland bridges that expose the reference device's stock
kernel interfaces to standard Linux desktop stacks. All three sources use only
raw Linux syscalls on AArch64 (no libc dependency) and are licensed under
Apache-2.0.

| Bridge | Source | Target | Purpose |
|---|---|---|---|
| THP2 ring touch | `touch/vts_thp_uinput.c` | `vts_thp_uinput` | Reads the stock `/dev/vts_thp0` mmap ring buffer at 120 Hz, calibrates the 60x40 mutual-cap matrix, and emits Linux MT Type-B `BTN_TOUCH` events through `/dev/uinput` as `vivo_nvt_diff_touchscreen`. |
| NVT diff touch | `touch/nvt_diff_uinput.c` | `nvt_diff_uinput` | Reads the 60x40 signed diff matrix from `/proc/nvt_diff` (~100 Hz), computes a 5x5 weighted centroid, and injects Linux MT Type-B touch events through `/dev/uinput`. |
| Quad-LM DRM shim | `display/libdrm_duallm_kde.c` | `libdrm_duallm_kde.so` | `LD_PRELOAD` shim that intercepts `DRM_IOCTL_MODE_ATOMIC` and splits the reference 3840x2512 panel into four 960-wide layer-mixer slices for KDE/KWin and Weston compositors on SM8850. |

## Cross-compiling

Install an AArch64 Linux cross toolchain (for Debian/Ubuntu:
`gcc-aarch64-linux-gnu`) and run:

```sh
make -C bridges CROSS_COMPILE=aarch64-linux-gnu-
```

The build writes `vts_thp_uinput`, `nvt_diff_uinput` and `libdrm_duallm_kde.so`
into `bridges/build/` (configurable via `OUT_DIR=...`; individual targets are
also available: `make -C bridges CROSS_COMPILE=aarch64-linux-gnu- vts_thp_uinput`
and so on).

You can use a different toolchain by overriding `CC` / `CROSS_COMPILE`, or remove
the build outputs with `make -C bridges clean`. The compiled artifacts are not
committed to the repository; build them locally and include them with
`tools/release_builder/build_release_tar.py --bridges-dir ./bridges/build` if
you want to ship them inside your own local `release.tar`.

## Runtime use (on your own device)

* Touch bridges: run the appropriate bridge as root inside your native Linux
  boot so it creates the virtual input device. Only one bridge should publish
  `vivo_nvt_diff_touchscreen` at a time. The bridge never grabs the stock input
  node (`EVIOCGRAB` is not used).
* Display shim: make the shared object available in the target rootfs (for
  example `/usr/lib/libdrm_duallm_kde.so`) and start the Wayland compositor with
  `LD_PRELOAD=/usr/lib/libdrm_duallm_kde.so`. The shim preserves the native
  preferred mode and only intercepts atomic KMS ioctls.

These are clean-room interface bridges: they contain no vendor firmware, no
device serials, no credentials and no privilege-escalation logic. Hardware
support still depends on the matching stock kernel, DTB and user-supplied
device blobs for your exact device build.
