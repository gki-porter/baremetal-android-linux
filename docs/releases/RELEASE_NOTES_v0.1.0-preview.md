# Release Notes — `v0.1.0-preview`

> **Turn modern Android hardware into a real native Linux computer — NO VM, NO Termux, NO Bootloader Unlock, NO Boot-Partition Flashing.**
>
> **把现代锁 Bootloader 安卓旗舰变成一台真正的裸机原生 Linux 电脑——非虚拟机、非 Termux、不解 BL、不刷启动分区，直接复用原厂驱动跑满血 KDE Plasma 6！**

---

## English Highlights

- **Independent Bare-Metal Linux `6.12.58` GKI Framework**: Clean two-layer architecture separating device-agnostic core (`core/`) from pluggable device profiles (`devices/<vendor-model>/device.yaml`).
- **First Reference Device Profile (`devices/vivo-pad6-pro-sm8850/`)**:
  - **Snapdragon 8 Elite Gen 5 (`SM8850`) / Adreno 840v2 / vivo Pad6 Pro (`PA2671` / `DPD2540`)**
  - **3.8K (`3840×2512`) @ 120 Hz Quad-LM** native Wayland/KDE Plasma 6, **Vulkan 1.4** (Turnip + Zink + KGSL), **1080p hardware video decode**, **~13.67 GiB Linux-managed RAM + 4 GiB ZRAM**, **16 GiB persistent ext4 home + 128 GiB data volume**, **120 FPS THP2 raw-matrix touch bridge**, **6-speaker SmartPA + dual-mic PipeWire audio**, **WCN7750 Wi-Fi + 8 Mbaud Bluetooth HID/A2DP**, **Hexagon FastRPC sensors (auto-rotation & brightness)**, and **604 s 5-app 35-process staged concurrency stability**.
  - Includes **`deploy-from-pc.py`** (fresh-device staged deployer via `/data/local/tmp` → `su`) and **`boot-linux.sh`** (`wakelock` + `setsid` on-device launcher).
- **Built for Community Porting & OTA Survival**:
  - Starter template `devices/_template-qcom-gki/` targeting `SM8750` / `SM8650` / `SM8550` / Android GKI 6.x devices.
  - Read-only `tools/blob_extractor/extract_device_blobs.sh` (zero proprietary blobs shipped in Git), `tools/ota_calibrate/calibrate_ota.py`, and `tools/diagnostics/decode_pstore.py`.
- **Automated Quality & Hygiene Gate**:
  - **72/72 offline unit tests PASS** (`test_profile`, `test_core_modules`, `test_deploy_one_click`, `test_release_hygiene`), zero proprietary binaries, zero personal identifiers, zero root-exploit code.

---

## 简体中文发布说明

- **设备无关裸机原生 Linux 6.12 GKI 框架**：清晰拆分为通用核心层（`core/`）与插件化设备配置层（`devices/<vendor-model>/device.yaml`）。
- **首个完整参考机型（`devices/vivo-pad6-pro-sm8850/`）**：
  - **vivo Pad6 Pro（`PA2671` / `DPD2540` / 骁龙 8 至尊版 Gen 5 `SM8850` / Adreno 840v2）**
  - 实机攻克 **3.8K @ 120 Hz Quad-LM** 原生显示、**Vulkan 1.4** 硬件加速、**1080p 硬解视频**、**~13.67 GiB 物理内存 + 4 GiB ZRAM**、**16 GiB 持久 Home + 128 GiB 独立数据盘**、**120 FPS THP2 自研电容触控桥**、**六扬声器 + 双麦 PipeWire 音频**、**WCN7750 Wi-Fi + 8M 蓝牙键鼠与耳机**、**Hexagon FastRPC 传感器（四方向自动旋转/自动亮度）**，以及 **604 秒五应用 35 进程阶梯并发稳定性测试**。
  - 附带面向全新同款机型的电脑端一键部署脚本 **`deploy-from-pc.py`** 与本机拔线启动模板 **`boot-linux.sh`**。
- **面向跨机型与跨 OTA 社区协作**：
  - 提供通用新机型脚手架 `devices/_template-qcom-gki/`（目标覆盖 `SM8750` / `SM8650` / `SM8550` 及其他 Android GKI 6.x 设备）；
  - 配套只读固件提取脚本 `tools/blob_extractor/`（仓库零闭源入库）、OTA 基线校准工具 `tools/ota_calibrate/` 与 `pstore` 崩溃解码工具 `tools/diagnostics/decode_pstore.py`。
- **自动化测试与合规门禁**：
  - **72 / 72 离线单测与合规卫生扫描全绿**（零闭源二进制、零个人隐私标识、零提权漏洞代码）。
