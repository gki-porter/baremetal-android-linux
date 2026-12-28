# Release Notes — `v0.3.0-preview`

> **Full Core Kernel Handoff Sources (GPL-2.0), Stage 1 Initrd, M3 Storage Initializer, Dynamic `release-manifest.json` Verification, Python 3.10–3.12 CI & Sanitized Live Evidence Logs**
>
> **完整开源核心 Stage C 内核交接源码（GPL-2.0）、Stage 1 引导脚本、M3 持久盘初始化工具、动态 Manifest 校验、Python 3.10–3.12 全兼容与脱敏实机运行日志**

---

## Verified Reference Hardware & Exact Tested Version / 明确适用机型与实测版本

| Field / 项目 | Exact Verified Specification / 精确规格 |
|---|---|
| **Device / 参考机型** | **vivo Pad6 Pro** (`PA2671` / `DPD2540`, 16 GB RAM) |
| **SoC / GPU** | **Qualcomm Snapdragon 8 Elite Gen 5 (`SM8850`)** / **Adreno 840v2** |
| **Android OS Build / 实测版本** | **Android 16** — `DPD2540_A_16.0.13.3.W10` (`BP2A.250605.031.A3`) |
| **Stock Kernel / 原厂内核** | `6.12.58-android16-6-g0a092cc0037a-abogki521987229-4k` (GKI, 4 KiB pages) |
| **Bootloader & Root / 锁与前置** | **NO Bootloader Unlock** (`flash.locked=1`, `Verified Boot: green`) · **Requires temporary/runtime root (`su`) on Stock Android** (no exploit or unlock tool included) |

---

## What's New in `v0.3.0-preview` (English)

1. **Core Kernel Handoff & Memory Modules Open-Sourced (`kernel/`, GPL-2.0)**:
   - `kernel/stagec_joint/` — Stage C memory-handoff kernel module (`stagec_joint.c`, `custody.c/h`, `stream.c/h`, ARM64 entry assembly & `Makefile`).
   - `kernel/ram16g_ro_ledger/` — physical memory read-only ledger & 4-gate reporter kernel module (`ram16g_ro_ledger.c` & `Makefile`).
   - `kernel/vhp/` — clean-room Movable-zone physical memory hotplug module (`vhp.c` & `Makefile`).
   - `kernel/stagec_payload/` — C, ARM64 assembly, and Python generators for `payload.bin` and `control-progress-linked-page.bin` (`Makefile` included).
   - Bilingual build guides: `kernel/README.md` & `kernel/README_zh.md`.
2. **Stage 1 Initrd Scripts & M3 Storage Initializer (`core/initrd/`, `tools/m3_init/`)**:
   - Open-sourced sanitized `core/initrd/original-init` and `core/initrd/local-bootstrap.sh` (LF, `sh -n` clean).
   - Added `tools/m3_init/init_m3_storage.py` (`--dry-run` and local directory simulation) to generate `manifest.json`, `bounded-view.json`, and `m3-verify.json` compatible with `runtime/storage.py`.
3. **Dynamic `release-manifest.json` Verification (Unlocks Third-Party Local Builds)**:
   - Updated `runtime/backend.py`, `runtime/main.py`, and `runtime/kgsl.py` to load expected SHA-256 digests from local `release_dir/release-manifest.json` (or `--manifest`) instead of only accepting hardcoded author-build digests, while remaining strictly fail-closed on missing or mismatched digests.
   - Added `--assets-dir` and `--generate-manifest <path>` to `tools/release_builder/build_release_tar.py`.
4. **Honest Documentation, Touch Accuracy & Live Evidence (`docs/evidence/`)**:
   - Explicitly highlighted **temporary/runtime root (`su`) with NO bootloader unlock** on the very first screen of `README.md` / `README_zh.md`.
   - Aligned `docs/HARDWARE_MATRIX*.md` and `README*.md` accurately with `bridges/touch/vts_thp_uinput.c` (120 FPS single-finger touch on `ABS_MT_SLOT 0`; multi-finger tracking on roadmap).
   - Added `docs/evidence/` with real, sanitized `vivo-health-check` output (`uptime 939.1 s`, `Linux 6.12.58`, `13.67 GiB` RAM, `35` cooling / `82` thermal bindings, `kwin_wayland`/`plasmashell`/`fcitx5`/`hexagonrpcd`) and `return.json`.
5. **Python 3.10 Compatibility Fix & 3-Version CI Matrix (`100 / 100 PASS`)**:
   - Fixed Python 3.10 `TypeError` in `runtime/runtime_check.py` (`zipfile.ZipFile` `metadata_encoding` keyword argument was added in Python 3.11) and added AST syntax verification for Python 3.10 across the repository.
   - Expanded `.github/workflows/ci.yml` to run all **100 / 100 tests** across **Python 3.10, 3.11, and 3.12**.

---

## `v0.3.0-preview` 更新亮点（简体中文）

1. **核心内核交接与内存模块源码完整开源（`kernel/`，GPL-2.0）**：
   - 完整释放 `kernel/stagec_joint/`、`kernel/ram16g_ro_ledger/`、`kernel/vhp/` 与 `kernel/stagec_payload/` 的全部 C / ARM64 汇编 / Python 生成器源码、`Makefile` 与双语构建说明（`kernel/README_zh.md`）。
2. **Stage 1 引导脚本与 M3 持久盘初始化工具（`core/initrd/`、`tools/m3_init/`）**：
   - 开源脱敏版 `core/initrd/original-init` 与 `core/initrd/local-bootstrap.sh`；
   - 新增 `tools/m3_init/init_m3_storage.py`，支持生成与运行时 `storage.py` 完全兼容的 `manifest.json`、`bounded-view.json`、`m3-verify.json`。
3. **解绑硬编码 SHA-256：支持本地动态 `release-manifest.json` 校验**：
   - `runtime/backend.py`、`runtime/main.py`、`runtime/kgsl.py` 优先读取本地 `release-manifest.json`（或 `--manifest`），允许第三方自行编译的 `.ko` 与 payload 通过强校验（缺失或篡改仍严格 fail-closed 拒绝）；
   - `tools/release_builder/build_release_tar.py` 新增 `--assets-dir` 与 `--generate-manifest <path>`。
4. **首屏明确“临时 Root、无需解 BL 锁”+ 触控表述校准 + 实机脱敏日志（`docs/evidence/`）**：
   - 在双语 `README` 第一屏显著标明「**仅需临时 / 运行时 Root（`su`），全程无需解除 Bootloader 锁**」；
   - 将硬件支持矩阵触控描述精确校准为与公开 `vts_thp_uinput.c` 一致（单指 120 FPS、`ABS_MT_SLOT 0`）；
   - 新增 `docs/evidence/` 公开脱敏后的真实 `vivo-health-check` 与 `return.json` 原始输出。
5. **修复 Python 3.10 兼容性并开启三版本 CI 矩阵（`100 / 100` 全绿）**：
   - 修复 `runtime/runtime_check.py` 在 Python 3.10 下因 `zipfile.ZipFile(metadata_encoding=...)` 触发的 `TypeError`；
   - `.github/workflows/ci.yml` 扩充至 **Python 3.10 / 3.11 / 3.12** 三版本矩阵，全部 **100 / 100** 通过且零隐私/零闭源违规。
