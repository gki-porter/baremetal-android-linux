# BareMetal Android Linux

[English](README.md) | [简体中文](README_zh.md)

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Kernel: Linux 6.12.58 GKI](https://img.shields.io/badge/Kernel-Linux%206.12.58%20GKI-brightgreen.svg)](docs/ARCHITECTURE_zh.md)
[![Desktop: KDE Plasma 6 Wayland](https://img.shields.io/badge/Desktop-KDE%20Plasma%206%20Wayland-1D99F3.svg)](docs/HARDWARE_MATRIX_zh.md)
[![Bootloader: Locked](https://img.shields.io/badge/Bootloader-Locked%20%2F%20No%20Boot%20Flash-orange.svg)](SECURITY.md)

BareMetal Android Linux 是一个面向锁 Bootloader Android GKI 设备的内存热切内核启动与硬件桥接框架，用于在物理硬件上直接运行独立的 Linux 6.12 内核和 KDE Plasma 6 Wayland 桌面。项目不从零重写主线驱动，而是复用设备原厂 GKI 内核与本机提取的专有驱动模块/固件；全程不刷写任何启动分区，重启即可回到原厂绿锁 Android。

运行前提是在原厂 Android 下已有临时或运行时 Root 权限（`su`），不需要解除 Bootloader 锁。本仓库不包含任何提权或解锁工具（见 [SECURITY.md](SECURITY.md)）。

> 说明：本项目的部分代码与工具在编写过程中使用了 AI 辅助，所有内核接管、驱动桥接与端到端调试验证均在作者本人的 vivo Pad6 Pro（`PA2671` / `SM8850`）真机上完成。

## 真机实测截图

以下截图均采自锁 Bootloader 的 vivo Pad6 Pro（`PA2671` / `SM8850`，`Linux 6.12.58` GKI）：

![原生 Linux 6.12.58 Wayland 下 Chromium chrome://gpu 硬件加速截图](docs/assets/kde-chromium-gpu.png)
*原生 KDE Plasma 6 Wayland（`Linux 6.12.58-android16-6-g0a092cc0037a-abogki521987229-4k`）下 Chromium `chrome://gpu` 截图：Canvas、Compositing、OpenGL、Rasterization、Video Decode、WebGL 与 WebGPU 均通过 KGSL + Turnip + Zink 走硬件加速。*

| 原生 KDE Plasma 6 桌面（`3840×2512 @ 120 Hz`） | 原生 Wayland 触控虚拟键盘与中文拼音输入法 |
|---|---|
| ![vivo Pad6 Pro 原生 KDE Plasma 6 桌面](docs/assets/kde-desktop.png) | ![触控虚拟键盘与中文拼音候选栏](docs/assets/kde-touch-ime.png) |
| *电量、Wi-Fi、蓝牙、六扬声器音频、亮度控制、桌面应用与返回安卓脚本* | *GPU 加速 Chromium 下使用 Maliit 虚拟键盘与 Fcitx5/Rime 拼音候选栏* |

## 参考机型与已测系统版本

| 项目 | 已测规格 |
|---|---|
| 参考机型 | vivo Pad6 Pro（`PA2671` / `DPD2540`，16 GB 内存版） |
| 芯片 / GPU | 高通骁龙 8 至尊版 Gen 5（`SM8850`）/ Adreno 840v2 |
| 原厂安卓版本 | Android 16，`DPD2540_A_16.0.13.3.W10`（`BP2A.250605.031.A3`） |
| 原厂内核 | `6.12.58-android16-6-g0a092cc0037a-abogki521987229-4k`（GKI，4 KiB 页） |
| Bootloader 状态 | 锁定（`flash.locked=1`、`Verified Boot: green`、`SELinux: Enforcing`），零启动分区刷写 |
| Root 前置 | 原厂安卓下已有临时或运行时 Root（`su`），无需解除 BL 锁 |
| 其他版本 / 机型 | 同机型不同 OTA 版本需使用 `tools/ota_calibrate/` 重新校准；其他高通 GKI 6.x 设备（`SM8850`/`SM8750`/`SM8650`/`SM8550`）可从 `devices/_template-qcom-gki/` 与 [移植指南](docs/PORTING_GUIDE_zh.md) 开始适配 |

## 实现原理

启动前先执行 Fail-Closed 四门禁校验（`kernel_first`、`tables.used=5`、`published=448`、`entry_checks_pass=true`），通过后在内存中将物理 CPU、内存、GPU、显示控制器、触控、音频、无线模块和 UFS 存储交接给独立的原生 Linux 内核。运行期间不存在 Android 宿主，也没有虚拟机或图形转发层。

现代旗舰 SoC 依赖大量专有模块（`Quad-LM` 显示混合器、`KGSL/GMU`、`WCN7750`、`ADSP/SPF/AGM/SmartPA`、`Hexagon FastRPC`、`THP2` 触控）。直接复用原厂 GKI 内核与本机提取的驱动模块可以避免多年等待主线适配，代价是受原厂 GKI/驱动 ABI 版本约束。

| 维度 | Termux / `proot` | QEMU / KVM | 主线 Linux / postmarketOS | BareMetal Android Linux |
|---|---|---|---|---|
| 独立原生 Linux 内核 | 否 | 虚拟机客体 | 是 | 是（裸机独占） |
| 直接控制物理硬件 | 受 Android 限制 | 依赖直通 | 是 | 是 |
| 保持 Bootloader 锁定 | 通常可以 | 通常可以 | 视启动方式 | 参考机已验证 |
| 刷写启动分区 | 否 | 否 | 视方案 | 否 |
| 复用原厂专有驱动 | 间接走 Android API | 有限 | 下游/主线分离 | 是 |
| 与 Android 同时运行 | 是 | 是 | 否 | 否（独占接管） |
| 上游主线内核长期维护 | 不适用 | 可选 | 最好 | 受 GKI / 驱动 ABI 约束 |

## 参考机硬件适配状态（`PA2671` / `SM8850`）

实证等级说明：**L4** = 真人端到端验证，**L3** = 实机数据链日志验证，**L2** = 实机进程/节点/配置检查，**L1** = 仅离线单元测试。

| 子系统 | 实测情况 | 证据等级 |
|---|---|---|
| 裸机启动与交接 | 锁 BL（`locked=1`、`green`）下无 `CONFIG_KEXEC` 独立启动 Linux `6.12.58` GKI，零启动分区刷写，四门禁 Fail-Closed 预检 | L3 / L4 |
| 拔线本地自举 | 设备端控制器 + 64 MiB 校验引导载体（`nopc-live.img`，0 B 重叠）+ UFS 防休眠 + ARMv8 `libcrypto` SHA-2 校验（约 272 s 到达 `KDE_READY`） | L4 |
| 显示（`Quad-LM` KMS） | 原生 3840×2512 @ 120 Hz MSM DRM/DSI Atomic KMS，4×960 四路 Layer Mixer（`libdrm_duallm_kde.so`，2,620/0 欠载），支持四方向旋转 | L4 |
| GPU 与视频解码 | 原厂 `KGSL/GMU` -> Mesa Turnip（Vulkan 1.4）-> Zink OpenGL/EGL，支撑 KWin、Chromium 与桌面应用；`mpv` 实测 1080p 硬件视频解码 | L3 / L4 |
| 内存 | 从 8.11 GiB 保守基线回收至约 13.67 GiB Linux 可管理内存（`/proc/iomem` 校验的 `tier2_8c` KGSL 释放 + `vhp.ko` +640 MiB Movable 热插拔）+ 4 GiB ZRAM（实测 9.43 GiB 驻留 0 错误） | L3 |
| UFS 持久化存储 | 原生 7-LUN UFS 与 EROFS/APEX 访问；16 GiB 持久 ext4 Home（跨重启保留）+ 128 GiB 独立数据盘（`/root/data`，可用约 125.4 GiB）；绝不挂载安卓 FBE 加密区 | L3 |
| 触控与主动笔 | 独立 AArch64 桥接程序（`vts_thp_uinput`）mmap Novatek NT36536 60×40 原始电容矩阵，5×5 亚像素质心 120 FPS 注入 `/dev/uinput`，含 modeset 后 TDDI SRAM 重载；主动笔 `EVIOCSABS` 分辨率修复（`139 units/mm`）。注：当前公开 C 源码仅通过 `ABS_MT_SLOT 0` 上报单指触控，多指跟踪列入路线图 | 触控：L4（单指）<br>主动笔：L2 |
| 音频 | 原厂 `ADSP` + `pd-mapper` + `SPF/APM` + `AGM` + 6 颗 NXP TFA986x SmartPA 扬声器 + WCD939x 双麦采集，桥接至 PipeWire / WirePlumber | 扬声器：L4<br>双麦：L3 |
| Wi-Fi 与蓝牙 | 原厂 WCN7750 Wi-Fi；8 Mbaud 蓝牙 UART（`bt_8m_linux_attach`），已测蓝牙键鼠 HID 与 A2DP 耳机 | L4 |
| 传感器、温控与电源 | Hexagon FastRPC（`hexagonrpcd`）D3 光感与加速度计；35 冷却设备 / 82 热区 / 6 路 BCL 中断 / 8 路 GPU fault 遥测；`SAFE_DYNAMIC`（2.496/3.13 GHz，726 MHz GPU）<-> `THERMAL_COOL`（CPU 75°C / GPU 65°C 降档，82°C 预警，93°C 临界返航，电池 55°C 保护）；实测 `s2idle` 休眠唤醒与长时唤醒（244 ms PMIC 唤醒）；`FIX738` 统一 `CLOCK_MONOTONIC` 电源键与手动返航清理待实机长测 | 温控/传感：L3/L4<br>`FIX738` 电源/返航：L1 |
| 桌面并发实战 | KDE Plasma 6.8.3，Maliit + Fcitx5 + Rime；运行过 Chromium、Antigravity IDE、Codex、微信、飞书、FlClash；604 秒五应用阶梯并发测试达 35 进程（保持约 464 秒），0 重启、0 SSH 掉线、0 OOM，KWin RSS 稳定在约 78.7 MiB | L3 / L4 |

## 已知限制与复现边界

1. **尚无第三方独立复现**：上述 L2–L4 结果均仅在作者本人的单台 vivo Pad6 Pro（`DPD2540_A_16.0.13.3.W10`）上验证；标注为 L1 的 `FIX738` 电源键/返航改动尚未完成实机长测。`v0.5.0` 小白一键安装器（`install.py` / `install.bat` / `install.sh`）属于宿主侧 L1（离线 mock ADB 单测），实际设备操作仍委托给 `deploy-from-pc.py`，不绕过任何原厂安全不变量。
2. **需要用户本地准备的前置资产（仓库不分发）**：
   - 原厂安卓下已有的临时或运行时 `su` 权限（不提供提权或解锁工具）。
   - 从用户自己设备本机只读提取的原厂固件与模块（`tools/blob_extractor/extract_device_blobs.sh`）。
   - 基于 Android 16 GKI `6.12.58` 头文件在本地编译出的 `kernel/` 模块与载荷（配合本地生成的 `release-manifest.json` 通过 Fail-Closed SHA-256 校验）。
   - 本地交叉编译的 `bridges/` 二进制、设备端 ARM64 Python 3 运行时、初始化的 M3 元数据（`tools/m3_init/init_m3_storage.py`）以及本地构建的 KDE 根文件系统镜像（`tools/rootfs_builder/build_kde_rootfs.sh`）。
3. **当前未闭环问题**：
   - `bridges/touch/vts_thp_uinput.c` 目前仅跟踪单指（`ABS_MT_SLOT 0`），双指缩放与多指手势尚未实现。
   - 冷切进入 KDE 耗时约 272 秒（开机提速与 DRM 过渡画面在路线图中）。
   - `Fcitx5` 与 `Maliit` 快速切换冲突、偶发延迟息屏及早期启动稳定性边角问题仍在排查修复中。

## 仓库目录结构

- `kernel/`（GPL-2.0）：`stagec_joint/`、`ram16g_ro_ledger/`、`vhp/` 与 `stagec_payload/` 源码、`Makefile` 及编译说明。
- `core/`：设备无关配置校验器、四门禁/存储/initrd/回执编排器、Stage 1 脚本（`core/initrd/original-init`、`local-bootstrap.sh`、`original-safe-return-android`）、Stage 2 Bootstrap 与桌面会话编排（`core/stage2/bml_bootstrap.py`、`native_local_stage2.py`）以及电源/温控/音频/返航/体检脚本。
- `bridges/`：`vts_thp_uinput.c`、`nvt_diff_uinput.c`、`libdrm_duallm_kde.c` C 源码与交叉编译 `Makefile`。
- `devices/vivo-pad6-pro-sm8850/`：参考机型 `device.yaml`、脱敏 No-PC 运行时（`runtime/`）、`boot-linux.sh` 与 `deploy-from-pc.py`。
- `devices/_template-qcom-gki/`：面向其他高通 GKI 6.x 设备的移植模板。
- `tools/`：本地 `release.tar` + `release-manifest.json` 打包器、M3 元数据初始化工具、KDE 根文件系统构建脚本、只读固件提取脚本、OTA 校准器与 `pstore` 解码器。
- `install.py` / `install.bat` / `install.sh`：`v0.5.0` 跨平台小白一键安装器（`--doctor` 体检、默认零写入演练、Fail-Closed `--apply`、`--interactive` 向导、`--json` / 脱敏 `--report`）。
- `docs/BEGINNER_GUIDE.md` / `docs/BEGINNER_GUIDE_zh.md`：小白 5 分钟图文文字指南。
- `docs/AI_AGENT_DEPLOY_PROMPT.md` / `docs/AI_AGENT_DEPLOY_PROMPT_zh.md`：直接复制发给 AI Agent（Antigravity / Claude Code / Codex / Cursor 等）的一键部署与自动排错提示词。
- `docs/evidence/`：脱敏实机运行日志（`vivo-health-check`、26/26 KDE 自动检查、返航后原厂绿锁不变量与异常兜底回执）。
- `docs/releases/`：版本发布记录（`v0.1.0-preview` 至 `v0.5.0`）。

## 快速上手

### 1. 小白一键安装（`v0.5.0` 推荐）

> **`v0.5.0` 新增**：跨平台一键安装器，内置只读体检、零写入演练计划、Fail-Closed 部署与脱敏 JSON 报告。详见 [小白 5 分钟上手指南](docs/BEGINNER_GUIDE_zh.md)（另见 [English](docs/BEGINNER_GUIDE.md)）。

- **Windows**：直接双击 `install.bat`（或运行 `python install.py --interactive`）。
- **Linux / macOS**：运行 `./install.sh`。
- **AI Agent 全自动代办**：不想自己敲命令？直接复制 [AI Agent 小白一键部署提示词](docs/AI_AGENT_DEPLOY_PROMPT_zh.md) 发给你的 AI（内含自动体检与常见报错修复手册）。
- **只读体检**：`python3 install.py --doctor`（支持 `--lang zh|en`、`--json`、`--report report.json`）。
- **只读演练**：`python3 install.py --dry-run`（默认模式，绝不写入设备）。
- **体检通过后部署**：`python3 install.py --apply`（自动发现 `out/release.tar`、`out/kde-rootfs.img`、`out/python-runtime*.tar.*`）。

安装器只复用你已有的合法 ADB 与 `su`，不解锁、不刷写；在显式 `--apply` 或在向导中输入 `YES` 之前不会向平板写入任何文件。

### 2. 克隆并运行离线检查

```bash
git clone https://github.com/gki-porter/baremetal-android-linux.git
cd baremetal-android-linux
python3 -m unittest discover -s tests -p "test_*.py"
```

### 3. 本地构建与部署（vivo Pad6 Pro `PA2671` / `SM8850` / `DPD2540_A_16.0.13.3.W10` / `6.12.58`）

```bash
# 1. 交叉编译硬件桥接程序到 bridges/build/（Linux / ARM64 环境）
make -C bridges CROSS_COMPILE=aarch64-linux-gnu-

# 2. 构建纯净 ARM64 KDE Plasma 6 根文件系统镜像（先 --dry-run 预览，再在 Linux 下构建）
sh tools/rootfs_builder/build_kde_rootfs.sh --dry-run
sudo sh tools/rootfs_builder/build_kde_rootfs.sh --output ./out/kde-rootfs.img

# 3. 组装 release.tar 与动态 release-manifest.json
python3 tools/release_builder/build_release_tar.py \
  --out ./out/release.tar \
  --original-init ./core/initrd/original-init \
  --require-original-init \
  --python-bin /path/to/your-aarch64-python3 \
  --bridges-dir ./bridges/build \
  --assets-dir ./out/kernel-assets \
  --generate-manifest ./out/release-manifest.json \
  --verify-double-build

# 4. 先演练（零设备写入），再部署至匹配的已准备设备
python3 devices/vivo-pad6-pro-sm8850/deploy-from-pc.py --dry-run
python3 devices/vivo-pad6-pro-sm8850/deploy-from-pc.py \
  --package ./out/release.tar --rootfs ./out/kde-rootfs.img
```

`deploy-from-pc.py` 会先校验原厂不变量（`locked=1`、`Verified Boot: green`、`SELinux: Enforcing`、`panic_on_oops=1`），本机提取只读固件，通过 `/data/local/tmp` 暂存安装 `runtime/`、`vivo-nopc-boot` 与 `/sdcard/boot-linux.sh`，推送 `release.tar` 和 `kde-rootfs.img`，并在设备端 Python 3 运行时与本机 Stage C / M3 资产就绪后执行载体灌装与 `--stage-only` 四门禁校验。

### 4. 安卓 OTA 校准或移植到其他 GKI 设备

```bash
# 安卓系统 OTA 升级后重新校准
python3 tools/ota_calibrate/calibrate_ota.py \
  --profile devices/vivo-pad6-pro-sm8850/device.yaml --out ota-profile.json

# 从通用模板新建高通 GKI 设备适配
cp -r devices/_template-qcom-gki devices/<vendor>-<model>-<soc>
```

详见 [docs/PORTING_GUIDE_zh.md](docs/PORTING_GUIDE_zh.md)。

## 文档导航

| 主题 | English | 简体中文 |
|---|---|---|
| 小白 5 分钟上手指南（`v0.5.0`） | [docs/BEGINNER_GUIDE.md](docs/BEGINNER_GUIDE.md) | [docs/BEGINNER_GUIDE_zh.md](docs/BEGINNER_GUIDE_zh.md) |
| AI Agent 一键部署提示词（含报错修复） | [docs/AI_AGENT_DEPLOY_PROMPT.md](docs/AI_AGENT_DEPLOY_PROMPT.md) | [docs/AI_AGENT_DEPLOY_PROMPT_zh.md](docs/AI_AGENT_DEPLOY_PROMPT_zh.md) |
| 架构与安全设计 | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | [docs/ARCHITECTURE_zh.md](docs/ARCHITECTURE_zh.md) |
| 跨设备与 OTA 移植指南 | [docs/PORTING_GUIDE.md](docs/PORTING_GUIDE.md) | [docs/PORTING_GUIDE_zh.md](docs/PORTING_GUIDE_zh.md) |
| 硬件支持矩阵 | [docs/HARDWARE_MATRIX.md](docs/HARDWARE_MATRIX.md) | [docs/HARDWARE_MATRIX_zh.md](docs/HARDWARE_MATRIX_zh.md) |
| 内核模块与 Stage C（GPL-2.0） | [kernel/README.md](kernel/README.md) | [kernel/README_zh.md](kernel/README_zh.md) |
| Stage 2 Bootstrap 与桌面编排 | [core/stage2/README.md](core/stage2/README.md) | [core/stage2/README_zh.md](core/stage2/README_zh.md) |
| 硬件桥接源码（THP2 与 Quad-LM） | [bridges/README.md](bridges/README.md) | [bridges/README_zh.md](bridges/README_zh.md) |
| KDE 根文件系统构建指南 | [tools/rootfs_builder/README.md](tools/rootfs_builder/README.md) | [tools/rootfs_builder/README_zh.md](tools/rootfs_builder/README_zh.md) |
| 实机脱敏日志证据 | [docs/evidence/README.md](docs/evidence/README.md) | [docs/evidence/README.md](docs/evidence/README.md) |
| 版本发布记录（v0.1.0 – v0.5.0） | [docs/releases/RELEASE_NOTES_v0.5.0.md](docs/releases/RELEASE_NOTES_v0.5.0.md) | [docs/releases/RELEASE_NOTES_v0.5.0.md](docs/releases/RELEASE_NOTES_v0.5.0.md) |
| 常见问题与已知限制 | [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) | [docs/TROUBLESHOOTING_zh.md](docs/TROUBLESHOOTING_zh.md) |
| 开发路线图 | [docs/ROADMAP.md](docs/ROADMAP.md) | [docs/ROADMAP_zh.md](docs/ROADMAP_zh.md) |
| 贡献指南 | [CONTRIBUTING.md](CONTRIBUTING.md) | [CONTRIBUTING_zh.md](CONTRIBUTING_zh.md) |

## 协议与声明

- 用户态框架、编排器、设备配置、工具与文档：[Apache License 2.0](LICENSE)。
- 独立 Linux 内核模块与接口（`kernel/`）：GPL-2.0（见 [NOTICE](NOTICE)）。
- 本仓库不包含任何原厂闭源固件、二进制镜像、个人标识或提权利用代码。
