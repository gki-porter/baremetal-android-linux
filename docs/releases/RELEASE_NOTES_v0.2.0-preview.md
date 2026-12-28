# Release Notes — `v0.2.0-preview`

> **Clean-Room Open-Source Hardware Bridges, Full No-PC Local Runtime, Deterministic Release Builder & Clean KDE Plasma 6 Rootfs Builder**
>
> **完整洁净开源硬件桥接源码、No-PC 本地运行时、确定性发布包组装器与纯净 KDE Plasma 6 根文件系统构建工具链**

---

## Verified Reference Hardware & Exact Tested Version / 明确适用机型与实测版本

| Field / 项目 | Exact Verified Specification / 精确规格 |
|---|---|
| **Device / 参考机型** | **vivo Pad6 Pro** (`PA2671` / `DPD2540`, 16 GB RAM) |
| **SoC / GPU** | **Qualcomm Snapdragon 8 Elite Gen 5 (`SM8850`)** / **Adreno 840v2** |
| **Android OS Build / 实测版本** | **Android 16** — `DPD2540_A_16.0.13.3.W10` (`BP2A.250605.031.A3`) |
| **Stock Kernel / 原厂内核** | `6.12.58-android16-6-g0a092cc0037a-abogki521987229-4k` (GKI, 4 KiB pages) |

---

## What's New in `v0.2.0-preview` (English)

1. **Open-Source Hardware Bridge C Sources (`bridges/`)**:
   - `bridges/touch/vts_thp_uinput.c` — zero-dependency freestanding AArch64 bridge mmapping Novatek NT36536 `60×40` raw capacitive diff matrices at 120 FPS with 5×5 sub-pixel centroids into `/dev/uinput`.
   - `bridges/touch/nvt_diff_uinput.c` — standalone capacitive diff matrix touch bridge.
   - `bridges/display/libdrm_duallm_kde.c` — Quad-LM (`4×960` = `3840×2512 @ 120 Hz`) Atomic KMS libdrm preload bridge for KDE/KWin Wayland.
   - Cross-compile `bridges/Makefile` (`CROSS_COMPILE=aarch64-linux-gnu-`) + bilingual docs (`bridges/README.md`, `bridges/README_zh.md`).
2. **Complete Sanitized No-PC Local Runtime (`devices/vivo-pad6-pro-sm8850/runtime/`)**:
   - Full self-contained Stage C / KGSL on-device runtime (`backend.py`, `main.py`, `runtime_check.py`, `vivo-nopc-boot`, `gates.py`, `initrd.py`, `kgsl.py`, `preflight.py`, `receipts.py`, `storage.py`, `tools/kgsl/`, `tools/stage_c/`).
   - **Upgraded `deploy-from-pc.py`**: automatically stages and installs the entire `runtime/` + `vivo-nopc-boot` (`chmod 0755`, `sh -n`) via `/data/local/tmp/bml-stage-*` → `su -W -c`, fixes `--provision-carrier <tar>` CLI wiring, and adds `--rootfs <kde-rootfs.img>` with SHA-256 verification. (Note: live carrier provisioning and hot-switch still require a user-supplied on-device Android Python 3 runtime plus build-matched local M3 metadata, `original-init`/initrd/bootstrap, and pinned Stage C assets under `/data/adb/vivo-native/releases/current/`.)
3. **Deterministic Local Release TAR Assembler (`tools/release_builder/build_release_tar.py`)**:
   - Pure Python stdlib builder assembling `core/` daemons, `device.yaml`, device-local `--original-init` (packed as `bml-package/original-init` with `--require-original-init` enforcement), and optional `--blobs-dir` / `--bridges-dir` into a byte-identical USTAR `release.tar` with complete `bml-package/PACKAGE-PINS.json` and `--verify-double-build`.
4. **Clean, Zero-PII KDE Plasma 6 Rootfs Builder (`tools/rootfs_builder/build_kde_rootfs.sh`)**:
   - Reproducible Alpine/Debian ARM64 KDE Plasma 6 ext4 builder (`--dry-run` + `--stage1-only` supported) including `kwin_wayland`, `plasmashell`, `maliit-keyboard`, `fcitx5`, `fcitx5-rime`, `pipewire`, `wireplumber`, `bluez`, `networkmanager`, `mesa-vulkan-freedreno`, and `mpv` — with zero personal accounts or data.
5. **Expanded Offline Test & Hygiene Gate**:
   - **90 / 90 unit + hygiene tests PASS** (0 fail, 0 error, 0 skip, 0 proprietary binaries, 0 PII leaks, 0 `.pyc` artifacts).

---

## `v0.2.0-preview` 更新亮点（简体中文）

1. **核心硬件桥接 C 源码完整开源（`bridges/`）**：
   - `bridges/touch/vts_thp_uinput.c`（THP2 `60×40` 原始电容矩阵 120 FPS 触控桥）、`bridges/touch/nvt_diff_uinput.c`、`bridges/display/libdrm_duallm_kde.c`（3.8K 120Hz Quad-LM 显示桥）及 `CROSS_COMPILE=aarch64-linux-gnu-` 一键交叉编译 `Makefile` 与双语文档。
2. **完整脱敏 No-PC 本地运行时与一键空机部署升级（`devices/vivo-pad6-pro-sm8850/runtime/`）**：
   - 完整释放 19 个自洽本地运行时文件（`backend.py`、`main.py`、`vivo-nopc-boot`、`tools/kgsl/`、`tools/stage_c/` 等）；
   - **`deploy-from-pc.py` 升级**：自动经 `/data/local/tmp` 暂存安全安装完整 `runtime/` 与 `/data/adb/vivo-native/bin/vivo-nopc-boot`，对齐 `--provision-carrier <tar>` 调用参数，并新增 `--rootfs <kde-rootfs.img>` SHA-256 校验推送。（注：实机灌装与热切仍需用户本机具备平板端 Android Python 3 运行时及 `/data/adb/vivo-native/releases/current/` 下与目标版本匹配的 M3 元数据、`original-init`/initrd/bootstrap 与 Stage C 资产。）
3. **本地可复现发布包组装器（`tools/release_builder/build_release_tar.py`）**：
   - 纯 Python 标准库组装 `core/` + `device.yaml` + 本机 `--original-init`（支持 `--require-original-init` 强制校验）+ 可选 `--blobs-dir` 与自编译 `--bridges-dir`，生成内置完整 `PACKAGE-PINS.json` 且双构建逐字节一致（`--verify-double-build`）的本地 `release.tar`。
4. **纯净零隐私 KDE Plasma 6 根文件系统构建脚本（`tools/rootfs_builder/build_kde_rootfs.sh`）**：
   - 支持 Alpine ARM64 Stage 1 与 16 GiB Debian/Alpine ARM64 KDE Plasma 6 ext4 镜像从零构建（支持 `--dry-run` 预览），零个人账号与私密数据。
5. **明确机型/版本边界与全绿门禁**：
   - 仓库首页顶部明确标注实测参考机型与精确 Android 16 / Linux `6.12.58` 内核版本；
   - **90 / 90 项离线单测与隐私/闭源合规扫描全绿**（零二进制、零隐私、零提权代码）。
