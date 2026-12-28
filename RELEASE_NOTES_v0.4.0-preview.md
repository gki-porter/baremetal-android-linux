# Release Notes — `v0.4.0-preview`

> **Closing the Final Open-Source Boot-Chain Link: Stage 2 Bootstrap (`core/stage2/`), Default `bml_bootstrap.py` Packaging & Normal-Run Live Evidence (`110 / 110 PASS` across Python 3.10–3.12)**
>
> **补齐整条启动链最后一块源码拼图：开源 Stage 2 Bootstrap（`core/stage2/`）、发布包默认内置打包 `bml_bootstrap.py` 与正常全绿运行/返航实机证据（Python 3.10–3.12 110/110 全绿）**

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

## What's New in `v0.4.0-preview` (English)

1. **Complete Stage 2 Bootstrap & Session Orchestrator Open-Sourced (`core/stage2/`, Apache-2.0)**:
   - `core/stage2/bml_bootstrap.py` — closes the exact `Stage 1 -> Stage 2` handoff invoked by `core/initrd/local-bootstrap.sh` (`$PKG_DIR/python -B $PKG_DIR/bml_bootstrap.py --local-seed $SEED_JSON`). Supports `--local-seed`, `--package-root`, `--check-plan`, `--dry-run`, and `--manual-return`; verifies every `PACKAGE-PINS.json` member SHA-256, validates the 21-field `launch-seed.json` & `boot_id` binding, enforces one-shot anti-reentry locking, and launches `native_local_stage2.py` (strictly fail-closed on any pin or seed drift).
   - `core/stage2/native_local_stage2.py` — clean, modular Stage 2 hardware & desktop session orchestrator covering `/dev/urandom|random|uhid` & `/dev/shm` idempotent repair, persistent ext4 + OverlayFS mount planning, clock/timezone seeding, Quad-LM `LD_PRELOAD=libdrm_duallm_kde.so`, `vts_thp_uinput` touch bridge, PipeWire/WirePlumber + `pw_agm_mic_bridge.py`, WCN7750 Wi-Fi / 8 Mbaud Bluetooth, `hexagonrpcd`, power/thermal/dynfreq daemons, KDE Plasma 6 Wayland supervision, and safe-return teardown wiring.
   - Bilingual docs: `core/stage2/README.md` & `core/stage2/README_zh.md`.
2. **Default `bml_bootstrap.py` Packaging in `tools/release_builder/build_release_tar.py`**:
   - Every locally built `release.tar` now **automatically packs and pins** `bml-package/bml_bootstrap.py` (overrideable via `--bootstrap-py`) and `bml-package/core/stage2/native_local_stage2.py`, reports `has_bml_bootstrap` / `has_python_bin` in the build summary, and preserves byte-identical `--verify-double-build`.
3. **Expanded Normal-Run & Post-Return Live Evidence (`docs/evidence/`)**:
   - Added [`docs/evidence/auto-checks-pass-sample.json`](docs/evidence/auto-checks-pass-sample.json) (26/26 live KDE Plasma 6 auto-checks PASS at `uptime 846.56 s`).
   - Added [`docs/evidence/stock-return-invariants-sample.json`](docs/evidence/stock-return-invariants-sample.json) (post-return Stock Android invariants: `locked_1: true`, `avb_green: true`, `enforcing: true`, `panic_on_oops: "1"`).
   - Clarified [`docs/evidence/native-return-sample.json`](docs/evidence/native-return-sample.json) as the fail-closed `stage2_failure` error-recovery teardown proof.
4. **Expanded Automated Verification (`110 / 110 PASS` across Python 3.10, 3.11 & 3.12)**:
   - Added `tests/test_v040_stage2_bootstrap.py` (10 new tests covering Stage 2 bootstrap pin/seed verification, fail-closed tamper rejection, `--check-plan`/`--dry-run`, default `release.tar` packaging, and Python 3.10 AST compatibility).

---

## `v0.4.0-preview` 更新亮点（简体中文）

1. **完整开源 Stage 2 Bootstrap 与桌面会话编排器（`core/stage2/`，Apache-2.0）**：
   - `core/stage2/bml_bootstrap.py` 严格对接 `core/initrd/local-bootstrap.sh` 的真实启动入口（`--local-seed`），负责全员 `PACKAGE-PINS.json` 校验、21 字段 `launch-seed.json` 与 `boot_id` 绑定校验、一次性防重入锁并拉起 Stage 2（任何漂移均 fail-closed 拒绝）；
   - `core/stage2/native_local_stage2.py` 洁净模块化覆盖设备节点修复、持久 ext4 + OverlayFS 挂载计划、时钟/时区播种、Quad-LM 显示与触控桥、PipeWire 音频、Wi-Fi/8M 蓝牙、传感器、电源/温控守护、KDE Plasma 6 监督与安全返航衔接；
   - 配套中英文档 `core/stage2/README.md` / `core/stage2/README_zh.md`。
2. **`build_release_tar.py` 默认自动打包并锁定 `bml-package/bml_bootstrap.py`**：
   - 现在即使用户运行最基础的本地构建命令，生成的 `release.tar` 也默认包含 `bml-package/bml_bootstrap.py` 与 `core/stage2/native_local_stage2.py`（仍支持 `--bootstrap-py` 覆盖与 `--verify-double-build` 逐字节一致校验）。
3. **补齐正常全绿运行与绿锁返航实机证据（`docs/evidence/`）**：
   - 新增 26/26 全绿实时检查样本（`auto-checks-pass-sample.json`）与返航后原厂绿锁不变量核验样本（`stock-return-invariants-sample.json`），并与 `stage2_failure` 异常兜底清理样本清晰区分。
4. **Python 3.10 / 3.11 / 3.12 三版本 CI `110 / 110` 全绿**：
   - 新增 `tests/test_v040_stage2_bootstrap.py` 10 项测试，全仓零隐私、零闭源二进制、零断链。
