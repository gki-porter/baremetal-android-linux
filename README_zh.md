# BareMetal Android Linux

> **把现代锁 Bootloader 安卓旗舰变成一台真正的裸机原生 Linux 电脑——非虚拟机、非 Termux、不解 BL、不刷启动分区，直接复用原厂驱动跑满血 KDE Plasma 6！**

**独立原生 Linux 6.12 内核 · 复用原厂驱动（3.8K 120Hz / Adreno 840 / 六扬声器 / Wi-Fi / 8M 蓝牙 / 传感器） · 全程无需解除 Bootloader 锁（保持绿锁） · 仅需临时 / 运行时 Root（`su`） · 拔线一键本地起跳与安全返航**

[English](README.md) | [简体中文](README_zh.md)

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Kernel: Linux 6.12.58 GKI](https://img.shields.io/badge/Kernel-Linux%206.12.58%20GKI-brightgreen.svg)](docs/ARCHITECTURE_zh.md)
[![Desktop: KDE Plasma 6 Wayland](https://img.shields.io/badge/Desktop-KDE%20Plasma%206%20Wayland-1D99F3.svg)](docs/HARDWARE_MATRIX_zh.md)
[![Bootloader: Locked](https://img.shields.io/badge/Bootloader-Locked%20%2F%20No%20Boot%20Flash-orange.svg)](SECURITY.md)

> **为什么值得点个 ⭐ Star？** 想象一下：不解锁 Bootloader、不刷启动分区、不等多年主线内核驱动，直接在一台骁龙 8 至尊版 Gen 5 旗舰平板上裸机跑起 **3.8K @ 120 Hz Wayland**、**Adreno 840 Vulkan 1.4 硬件加速**、**13.67 GiB 原生 Linux 内存**、**六扬声器立体声**、**120 FPS 自研原始电容触控桥**，同时流畅运行 **Chromium、IDE、微信、飞书、代理工具**——用完重启直接回到原厂绿锁安卓！而且架构已解耦为通用框架，欢迎一起移植到更多高通 / Android GKI 设备！

### 真机实拍与原生帧缓冲实测截图（锁 BL vivo Pad6 Pro / `SM8850` 直出）

![原生 Linux 6.12.58 Wayland 下 Chromium chrome://gpu 全绿硬件加速截图](docs/assets/kde-chromium-gpu.png)
*原生 KDE Plasma 6 Wayland（`Linux 6.12.58-android16-6-g0a092cc0037a-abogki521987229-4k`）下 Chromium `chrome://gpu` 实测截图：Canvas、Compositing、OpenGL、Rasterization、Video Decode、WebGL、WebGPU **全绿硬件加速**。*

| 原生 KDE Plasma 6 桌面（3.8K @ 120 Hz） | 原生 Wayland 触控虚拟键盘与中文拼音输入法 |
|---|---|
| ![vivo Pad6 Pro 原生 KDE Plasma 6 桌面](docs/assets/kde-desktop.png) | ![触控虚拟键盘与中文拼音候选栏](docs/assets/kde-touch-ime.png) |
| *原生电量、Wi-Fi、蓝牙、六扬声器音频、亮度控制、桌面应用与一键返回安卓* | *Adreno 840 / Zink 硬件加速 Chromium 下原生触控虚拟键盘与中文拼音候选词* |

---

## 明确适用机型与已实测系统版本

| 项目 | 已实测验证的精确规格 |
|---|---|
| **参考机型** | **vivo Pad6 Pro**（型号 `PA2671` / 代号 `DPD2540`，16 GB 内存版） |
| **芯片 / GPU** | **高通骁龙 8 至尊版 Gen 5（`SM8850`）** / **Adreno 840v2** |
| **实测安卓版本** | **Android 16** — `DPD2540_A_16.0.13.3.W10`（`BP2A.250605.031.A3`） |
| **实测原厂内核** | `6.12.58-android16-6-g0a092cc0037a-abogki521987229-4k`（Android 16 GKI，4 KiB 页） |
| **Bootloader 状态** | **全程保持锁定，无需解除 BL 锁**（`flash.locked=1`、`Verified Boot: green`、`SELinux: Enforcing`，零启动分区刷写） |
| **Root 前置说明** | **仅需原厂安卓下的临时 / 运行时 Root 权限（`su`）——无需解锁 Bootloader**（本仓库不含任何提权或解锁工具，详见 [SECURITY.md](SECURITY.md)） |
| **其他版本 / 其他机型** | 同机型不同 OTA 版本 → 用 `tools/ota_calibrate/` 重校准即可（原生 Linux 侧 90%+ 复用）；其他高通 GKI 6.x 设备（`SM8850`/`SM8750`/`SM8650`/`SM8550`）→ 参照 `devices/_template-qcom-gki/` 与 [移植指南](docs/PORTING_GUIDE_zh.md) |

---

## 真机实测硬核数据（首个参考机型：vivo Pad6 Pro / 骁龙 8 至尊版 Gen 5 `SM8850`）

| **3.8K @ 120 Hz** | **Vulkan 1.4** | **13.67 GiB** | **120 FPS** |
|---|---|---|---|
| 原生 Quad-LM（`4×960`）面板 | Adreno 840（KGSL + Turnip + Zink） | Linux 可管理物理内存（+ 4 GiB ZRAM） | `60×40` THP2 原始电容触控桥 |

| **6 扬声器 + 双麦** | **8 Mbaud 蓝牙** | **35 / 82 / 6 / 8** | **604 秒 / 35 进程** |
|---|---|---|---|
| 原厂 ADSP + SmartPA + PipeWire | UART 蓝牙键鼠与 A2DP + Wi-Fi | 冷却设备 / 热区 / BCL / GPU 遥测 | 五应用阶梯并发稳定性实测（0 OOM） |

---

## 这是什么？（为什么它**绝不是**虚拟机、Termux 或容器）

**BareMetal Android Linux** 是一个面向现代锁 Bootloader Android GKI 设备的**原生 Linux 启动与硬件复用框架**。

通过受控的、Fail-Closed 四门禁保护的**内存热切换**，一个独立的原生 Linux 内核直接接管物理 CPU、物理内存、Adreno GPU、显示控制器、触控屏、音频 DSP、无线模块与 UFS 存储，直接运行 **KDE Plasma 6 Wayland 桌面**——**运行期间不存在 Android 宿主系统、不存在虚拟机，也不存在 Android 图形转发服务**。

由于全程**无需刷写 `boot`、`init_boot`、`vendor_boot`、`dtbo` 等任何启动分区**，正常退出或重启即可回到原厂 Android 系统，保持 Bootloader 锁定状态（`Verified Boot: green`、`SELinux: Enforcing`）。

### 与主流技术路线的客观对比

| 核心能力 | Termux / `proot` | QEMU / KVM | 主线 Linux / postmarketOS | 传统解锁刷机 | **BareMetal Android Linux** |
|---|---|---|---|---|---|
| **运行独立原生 Linux 内核** | 否 | 仅虚拟机客体 | 是 | 是 | **是 — 裸机独占硬件** |
| **Linux 直接管理物理硬件** | 受 Android 限制 | 取决于直通 | 是 | 是 | **是** |
| **保持 Bootloader 锁定（绿锁）** | 通常可以 | 通常可以 | 视启动方式而定 | 否 | **参考机已验证** |
| **无需刷写启动分区** | 是 | 是 | 视方案而定 | 否 | **参考机已验证** |
| **复用原厂 GKI 内核与专有驱动** | 间接走 Android API | 通常有限 | 视移植路线 | 可以 | **核心设计优势** |
| **物理面板原生 DRM/KMS Wayland** | 依赖宿主 | 取决于直通 | 取决于驱动适配 | 取决于适配 | **3.8K @ 120 Hz 已实测** |
| **部署后脱离 PC 本地独立启动** | 是 | 是 | 是 | 是 | **参考机已验证** |
| **Android 与 Linux 同时运行** | 是 | 是 | 通常不可以 | 通常不可以 | 否（裸机独占接管） |
| **上游主线内核长期维护优势** | 不适用 | 可选 | **优势明显** | 视路线 | 受原厂 GKI / 驱动 ABI 约束 |

---

## 为什么「复用原厂硬件栈」是最大的破局点？

现代旗舰移动平台（例如 **骁龙 8 至尊版 Gen 5 `SM8850` / Adreno 840**）集成了高度定制的多路显示混合器（`Quad-LM`）、GPU 固件（`GMU/KGSL`）、无线芯片（`WCN7750`）、音频 DSP（`ADSP/SPF/AGM/SmartPA`）、传感器中枢（`Hexagon FastRPC`）以及 TDDI 触控屏（`THP2`）。在主线 Linux 里从零重写这一整套驱动往往旷日持久，且多年难以补齐。

**BareMetal Android Linux 走了一条务实的系统工程捷径**：直接基于设备匹配的原生 Android GKI 内核（`6.12.58`）启动，**复用原厂已经调通的底层硬件驱动与固件**（由用户在自己设备上本地合法提取，**本仓库零闭源固件**），并通过专门构建的轻量级桥接层把这些硬件能力暴露给标准 Linux 桌面生态（Wayland/KMS、Mesa Turnip/Zink/Vulkan、`uinput`/`libinput`、PipeWire、BlueZ、NetworkManager、KDE Plasma 6）。

---

## 参考机全栈工程成果全景（vivo Pad6 Pro / `PA2671` / `SM8850`）

> 严格按实证等级标注：**L4** = 真人端到端确认，**L3** = 实机真实数据链日志实证，**L2** = 实机进程/节点/配置验证，**L1** = 离线单测与模拟验证。

| 子系统 | 已攻克的完整工程成果 | 证据等级 |
|---|---|---|
| **裸机启动与热切交接** | 在 `locked=1`、`Verified Boot: green` 参考机上无 `CONFIG_KEXEC` 独立启动 Linux `6.12.58` GKI，零启动分区刷写；每轮强制通过四门禁（`kernel_first`、`tables.used=5`、`published=448`、`entry_checks_pass=true`） | L3 / L4 |
| **脱离 PC 本地自举（No-PC）** | 设备端控制器 + 64 MiB 校验引导载体（`nopc-live.img`，0 B 重叠）+ Stage 1 UFS 防休眠 + ARMv8 `libcrypto` SHA-2 启动加速（实测 `KDE_READY` 最快 **272.17 秒**）→ 拔线一键直进 KDE Plasma 6 | L4 |
| **3.8K 120 Hz 显示与 Quad-LM** | 攻克高分屏 4×960 **四路 Layer Mixer** Atomic KMS 适配（`libdrm_duallm_kde.so`，阶段验证 2,620/0 欠载），点亮原生 **3840×2512 @ 120 Hz** 与四方向自动旋转及触控坐标跟随 | L4 |
| **Adreno 840 GPU 与硬解视频** | 打通原厂 `KGSL/GMU` → **Mesa Turnip（Vulkan 1.4）** → **Zink OpenGL/EGL** 全链路硬件加速；实测本机 Wayland 窗口 **1080p 硬件视频解码播放**（`mpv`） | L3 / L4 |
| **物理内存深度回收** | 从 8.11 GiB 保守基线通过 `/proc/iomem` 严格校验的 KGSL 动态释放（`tier2_8c`）+ `vhp.ko`（+640 MiB Movable 热插拔）提升至 **~13.67 GiB Linux 可管理物理内存** + **4 GiB ZRAM**（实测 9.43 GiB 并发驻留 0 错误） | L3 |
| **UFS 持久化与独立数据盘** | 原生 7-LUN UFS 与 EROFS/APEX 动态库执行；**16 GiB 持久 ext4 Home**（跨 Linux→Android→Linux 哈希一致）+ 已验证 **128 GiB 独立数据盘**（`/root/data`，可用 ~125.4 GiB）；绝不挂载安卓 FBE 加密区 | L3 |
| **THP2 触控与主动笔** | 零依赖独立 AArch64 桥接程序（`vts_thp_uinput`），mmap Novatek NT36536 **60×40 原始电容差分矩阵**，5×5 亚像素质心 **120 FPS** 注入 `/dev/uinput`，并解决 modeset 后 TDDI SRAM 重载顺序（当前公开 C 源码通过 `ABS_MT_SLOT 0` 上报单指触控，多指连通域列入路线图）；主动笔 `EVIOCSABS` 分辨率修复（`139 units/mm`） | 触控：L4（单指）<br>主动笔：L2 |
| **六扬声器与双麦音频** | 复用原厂 `ADSP` + `pd-mapper` + `SPF/APM` + `AGM` + **6 颗 NXP TFA986x SmartPA** 立体声外放与 **WCD939x 双麦**采集，接入 **PipeWire / WirePlumber** 并实现事件过滤按需零空载 CPU 桥接 | 扬声器：L4<br>双麦采集：L3 |
| **无线网络与蓝牙外设** | 复用原厂 **WCN7750 Wi-Fi** 与 **8 Mbaud 蓝牙 UART**（`bt_8m_linux_attach`），实机验证蓝牙键盘、蓝牙鼠标 HID 与 A2DP 蓝牙耳机 | L4 |
| **传感器、温控与电源管理** | **Hexagon FastRPC（`hexagonrpcd`）** D3 光感（`lux`）与加速度计（自动旋转/自动亮度）；**35 冷却设备 / 82 热区 / 6 路 BCL 中断 / 8 路 GPU fault** 全量遥测；`SAFE_DYNAMIC`（`2.496/3.13 GHz`、`GPU 726 MHz`）↔ `THERMAL_COOL` 主动降频（CPU ≥75°C / GPU ≥65°C 主动降档、82°C 预警、93°C 临界返航、电池 55°C 保护）；实测 `s2idle` 唤醒（244 ms PMIC 唤醒）与统一 `CLOCK_MONOTONIC` 电源键状态机 | 温控/传感：L3/L4<br>`FIX738` 电源/返航：L1 |
| **真实桌面生产力实战** | **KDE Plasma 6.8.3**、`Maliit` 触控键盘 + `Fcitx5` + `Rime` 雾凇拼音；实机运行 **Chromium、Antigravity IDE、Codex、微信、飞书、FlClash**；**604 秒五应用阶梯并发稳定性实测**达到 **35 个并发应用进程**（保持约 464 秒），全程 **0 重启、0 SSH 掉线、0 OOM，KWin 后半程匿名内存恒定（`78.7 MiB`）** | L3 / L4 |

---

## 从零到完整桌面的项目工程历程

| 阶段 | 关键工程里程碑 |
|---|---|
| **11 月 14 日** | 硬件/ABI 摸底与虚拟化路线（`crosvm`/`Gunyah`）对照，明确裸机原生接管的必要性 |
| **11 月 15–17 日** | 物理内存所有权、页表、缓存/TLB 一致性与 Fail-Closed 交接安全合同落地 |
| **11 月 19–21 日** | 首次裸机原生内核热切跳转、`pstore`/`ramoops` 故障取证与自有 `initramfs` PID 1 跑通 |
| **11 月 23–25 日** | 7-LUN UFS、SMMU、USB、EROFS/APEX 动态执行、Alpine ARM64、OverlayFS、SSH 与原厂 `.ko` 加载 |
| **11 月 26–29 日** | DSI/MDSS、SCMI、WCN7750、KGSL/Turnip、ADSP、**3.8K @ 120 Hz Quad-LM**、**THP2 触控桥**、Weston 14 → **KDE Plasma 6** |
| **12 月 01–14 日** | 16 GiB 持久 M3 ext4 + 128 GiB 数据盘、Wi-Fi、8M 蓝牙键鼠与耳机、浏览器、Maliit、手动安全返航 |
| **12 月 15–23 日** | 六扬声器 + 双麦录音、1080p 硬件视频解码、`s2idle`、**13.67 GiB** 内存回收、Hexagon D3 传感器、四方向旋转、Rime 输入法 |
| **12 月 24–28 日** | `vhp.ko` 内存热插拔、ARMv8 SHA-2 开机加速（`272 s` 就绪）、四阶段动态调频 A/B、604 秒五应用压测、**脱离 PC 本地自举** + 主动 `THERMAL_COOL` |

---

## 整个项目的八大不可替代核心优势

1. **独立原生 Linux 内核直接接管物理硬件**：Linux 自主掌控调度器、物理内存、DRM/KMS、输入子系统与 UFS，摆脱安卓宿主与虚拟化层开销。
2. **原厂 GKI 内核与专有驱动栈复用**：直接利用设备出厂自带的 `KGSL`、`MDSS`、`WCN7750`、`ADSP`、`FastRPC`、`SmartPA`、`TDDI` 驱动能力，让最新旗舰硬件不必苦等主线适配。
3. **保持锁 BL、零启动分区刷写、可干净返航**：不破坏原厂绿锁、不挂载安卓加密用户区，正常退出或重启即可回到原厂 Android。
4. **极具独立研究价值的移动端硬件桥接层**：沉淀了 Quad-LM 高分屏 Atomic KMS、THP2 原始电容矩阵转 `uinput`、ADSP/AGM 转 PipeWire、Hexagon 传感器转 KDE 自动旋转/亮度的完整实现。
5. **工程级 Fail-Closed 安全门禁与可观测性**：四门禁预检、SHA-256 成员锁定、存储防重叠护栏、35/82/6/8 全栈遥测与 `pstore` 崩溃解码，让底层交接可检查、可拒绝、可追溯。
6. **极高的移动硬件资源利用率**：~13.67 GiB 可用物理内存 + 4 GiB ZRAM、Vulkan 1.4 / Zink 硬件加速、1080p 硬件解码与主动温控调频，支撑真正的多应用桌面生产力。
7. **部署后脱离 PC 本地自举与持久化体验**：拔线一键启动，应用、配置、Wi-Fi 与蓝牙配对全部持久化保留，真正贴近日常生产力工具形态。
8. **可迁移的 Android GKI 通用适配框架**：清晰拆分设备无关核心层 `core/` 与声明式设备配置层 `devices/<vendor-model>/device.yaml`，并附带通用模板 `devices/_template-qcom-gki/` 与 `tools/ota_calibrate/`，为拓展到其它 **SM8850 / SM8750 / SM8650 / SM8550 / Android GKI 6.x** 设备提供现成脚手架与验收方法论。

---

## 透明的交付范围与复现边界

为了对开源社区完全诚实、可追溯，明确区分以下三层范围：

1. **参考机实机已验证成果**：上表中标注为 **L4 / L3 / L2** 的各项能力均已在锁 Bootloader 的 **vivo Pad6 Pro（`PA2671` / `DPD2540` / `SM8850` / Linux `6.12.58` GKI）** 上实机验证；标注为 **L1** 的最新 `FIX738` 电源键统一时钟域与手动返航清理改进已完成离线单测，正待实机长测闭环。
2. **本开源仓库直接交付的完整端到端源码与工具链（`v0.4.0-preview` — 全启动链源码 100% 闭环）**：
   - **核心内核交接与内存模块源码（`kernel/`，GPL-2.0）**：`stagec_joint/`（Stage C 内存热切内核模块）、`ram16g_ro_ledger/`（物理内存只读账本与四门禁报告模块）、`vhp/`（Movable 物理内存热插拔回收模块）及 `stagec_payload/`（`payload.bin` 与 `control-progress-linked-page.bin` 的 C/ARM64 汇编/Python 生成器源码），均附 `Makefile` 与双语编译文档（[kernel/README_zh.md](kernel/README_zh.md)）。
   - **设备无关核心层、Stage 1 引导与 Stage 2 Bootstrap（`core/`）**：零依赖 `device.yaml` 校验器、四门禁/存储/initrd/回执编排器、脱敏后的 `core/initrd/original-init` 与 `core/initrd/local-bootstrap.sh`、完整开源的 **Stage 2 Bootstrap 与桌面会话编排器（`core/stage2/bml_bootstrap.py` 与 `core/stage2/native_local_stage2.py`，已默认打包并锁定进每份 `release.tar`）**、统一 `CLOCK_MONOTONIC` 电源键管理、触摸防误触、主动温控与动态调频守护、零空载 CPU PipeWire 麦克风桥接、安全返航清理引擎、只读系统体检与主动笔分辨率修复。
   - **开源硬件桥接 C 源码（`bridges/`）**：`touch/vts_thp_uinput.c`、`touch/nvt_diff_uinput.c`、`display/libdrm_duallm_kde.c` 及交叉编译 `Makefile`（支持 `CROSS_COMPILE=aarch64-linux-gnu-` 一键编译）。
   - **完整参考机型与动态校验 No-PC 运行时（`devices/vivo-pad6-pro-sm8850/`）**：`device.yaml`、完整脱敏的 No-PC Stage C / KGSL 本地运行时（支持通过本地 `release-manifest.json` / `--manifest` 动态校验第三方自编译 `.ko`/payload，不再写死个人哈希）、`boot-linux.sh` 与电脑端部署脚本 `deploy-from-pc.py`，并附通用新机型模板（`devices/_template-qcom-gki/`）。
   - **可复现本地构建、M3 初始化与实机证据（`tools/`、`docs/evidence/`）**：确定性 `release.tar` + `release-manifest.json` 组装器（`tools/release_builder/build_release_tar.py`，默认自动打包 `bml-package/bml_bootstrap.py`）、M3 持久盘元数据初始化工具（`tools/m3_init/init_m3_storage.py`）、纯净零隐私 KDE Plasma 6 根文件系统构建脚本（`tools/rootfs_builder/build_kde_rootfs.sh`）、只读固件提取脚本、OTA 校准工具、`pstore` 崩溃解码器、脱敏实机运行证据日志（`docs/evidence/`：含正常 26/26 全绿检查、`vivo-health-check`、返航后原厂绿锁不变量检查与异常兜底清理回执），以及 **Python 3.10 / 3.11 / 3.12 全覆盖 110/110 单测与合规门禁**。
3. **实机热切前所需的用户侧本机前置条件（不随仓库分发）**：
   - 用户自主拥有的**原厂安卓临时 / 现有运行时 Root 权限（`su`）——全程无需解除 Bootloader 锁**（保持 `flash.locked=1` 绿锁；**本仓库不含任何提权或解锁工具**，详见 [SECURITY.md](SECURITY.md)）；
   - 平板端可用的 Android Python 3 运行时（例如 `/data/adb/vivo-native/bin/python` 或 `/usr/bin/python3`），用于在设备本地执行 `--provision-carrier`、`--stage-only` 与 `--boot`；
   - 在用户自己电脑上基于 Android 16 GKI `6.12.58` 头文件编译出的 `kernel/` 模块与载荷（配合生成的 `release-manifest.json`）、交叉编译的 `bridges/`、本机只读提取的原厂固件（`tools/blob_extractor/extract_device_blobs.sh`）、本地初始化的 M3 元数据（`tools/m3_init/init_m3_storage.py`）与纯净 KDE 根文件系统镜像（`tools/rootfs_builder/build_kde_rootfs.sh`）。

---

## 快速上手

### 1. 运行离线单元测试与合规卫生扫描
```bash
git clone https://github.com/2961459794/baremetal-android-linux.git
cd baremetal-android-linux
python3 -m unittest discover -s tests -p "test_*.py"
```

### 2. 同设备同版本本地自构建与部署（vivo Pad6 Pro `PA2671` / `SM8850` / `DPD2540_A_16.0.13.3.W10` / `6.12.58`）
```bash
# 第 1 步：交叉编译开源硬件桥接程序到 bridges/build/（Linux / ARM64 环境）：
make -C bridges CROSS_COMPILE=aarch64-linux-gnu-

# 第 2 步：构建纯净零隐私 ARM64 KDE Plasma 6 根文件系统镜像（先 --dry-run 预览，再在 Linux 下构建）：
sh tools/rootfs_builder/build_kde_rootfs.sh --dry-run
sudo sh tools/rootfs_builder/build_kde_rootfs.sh --output ./out/kde-rootfs.img

# 第 3 步：在本地组装确定性、全员 SHA-256 锁定的 release.tar + 动态 release-manifest.json：
python3 tools/release_builder/build_release_tar.py \
  --out ./out/release.tar \
  --original-init ./core/initrd/original-init \
  --require-original-init \
  --python-bin /path/to/your-aarch64-python3 \
  --bridges-dir ./bridges/build \
  --assets-dir ./out/kernel-assets \
  --generate-manifest ./out/release-manifest.json \
  --verify-double-build

# 第 4 步：预览部署计划（零设备写入），就绪前置后部署至同款同版本平板：
python3 devices/vivo-pad6-pro-sm8850/deploy-from-pc.py --dry-run
python3 devices/vivo-pad6-pro-sm8850/deploy-from-pc.py \
  --package ./out/release.tar --rootfs ./out/kde-rootfs.img
```
> `deploy-from-pc.py` 会自动校验原厂不变量（`locked=1`、`Verified Boot: green`、`SELinux: Enforcing`、`panic_on_oops=1`）、本机提取只读固件、经 `/data/local/tmp` 暂存安全安装完整 `runtime/` + `vivo-nopc-boot` + `/sdcard/boot-linux.sh`，并推送 `release.tar` 与 `kde-rootfs.img`；在设备端 Python 3 运行时与本机 M3/Stage C 资产就位后，自动完成载体灌装与 `--stage-only` 四门禁自检。

### 3. 移植到其它高通 / GKI 设备或适配新安卓 OTA 版本
```bash
# 安卓系统 OTA 升级后重新校准基线：
python3 tools/ota_calibrate/calibrate_ota.py \
  --profile devices/vivo-pad6-pro-sm8850/device.yaml --out ota-profile.json

# 或从通用模板开启全新机型适配：
cp -r devices/_template-qcom-gki devices/<vendor>-<model>-<soc>
```
详细步骤见 **[跨设备与安卓 OTA 移植指南](docs/PORTING_GUIDE_zh.md)**。

---

## 文档导航

| 文档 | English | 简体中文 |
|---|---|---|
| 架构与安全设计 | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | [docs/ARCHITECTURE_zh.md](docs/ARCHITECTURE_zh.md) |
| **跨设备与安卓 OTA 移植指南** | [docs/PORTING_GUIDE.md](docs/PORTING_GUIDE.md) | [docs/PORTING_GUIDE_zh.md](docs/PORTING_GUIDE_zh.md) |
| 硬件支持矩阵 | [docs/HARDWARE_MATRIX.md](docs/HARDWARE_MATRIX.md) | [docs/HARDWARE_MATRIX_zh.md](docs/HARDWARE_MATRIX_zh.md) |
| 核心内核交接与内存模块源码（GPL-2.0） | [kernel/README.md](kernel/README.md) | [kernel/README_zh.md](kernel/README_zh.md) |
| Stage 2 Bootstrap 与桌面会话编排器 | [core/stage2/README.md](core/stage2/README.md) | [core/stage2/README_zh.md](core/stage2/README_zh.md) |
| 开源硬件桥接源码（THP2 与 Quad-LM） | [bridges/README.md](bridges/README.md) | [bridges/README_zh.md](bridges/README_zh.md) |
| 纯净 KDE 根文件系统构建指南 | [tools/rootfs_builder/README.md](tools/rootfs_builder/README.md) | [tools/rootfs_builder/README_zh.md](tools/rootfs_builder/README_zh.md) |
| 实机脱敏原始运行日志证据 | [docs/evidence/README.md](docs/evidence/README.md) | [docs/evidence/README.md](docs/evidence/README.md) |
| 常见问题与已知限制 | [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) | [docs/TROUBLESHOOTING_zh.md](docs/TROUBLESHOOTING_zh.md) |
| 开发路线图（开机动画、极速切换等） | [docs/ROADMAP.md](docs/ROADMAP.md) | [docs/ROADMAP_zh.md](docs/ROADMAP_zh.md) |
| 贡献指南 | [CONTRIBUTING.md](CONTRIBUTING.md) | [CONTRIBUTING_zh.md](CONTRIBUTING_zh.md) |

---

## 开源协议与声明

- 用户态框架、编排器、设备配置、工具与文档采用 **[Apache License 2.0](LICENSE)** 协议开源；
- 独立 Linux 内核侧接口或模块遵循 **GPL-2.0** 协议（详见 [NOTICE](NOTICE)）；
- **本仓库零闭源固件、零二进制镜像、零个人隐私标识、零提权漏洞利用代码**。
