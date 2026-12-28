# 硬件支持矩阵

[English](HARDWARE_MATRIX.md) | [简体中文](HARDWARE_MATRIX_zh.md)

我们严格按证据等级标注：**L4**（真人端到端实测确认）、**L3**（实机真实数据链日志实证）、**L2**（实机守护/节点/配置验证）、**L1**（离线单测与模拟验证），确保每一项宣传都有据可查、绝不夸大。

## 首个完整参考机型：vivo Pad6 Pro（`PA2671` / `DPD2540` / 骁龙 8 至尊版 Gen 5 `SM8850` / Adreno 840v2）

| 子系统 | 状态 | 已验证的工程细节 | 证据等级 |
|---|---|---|---|
| **裸机原生 Linux `6.12.58` GKI** | 已验证 | 锁 Bootloader（`locked=1`、`Verified Boot: green`）、零启动分区刷写、无 `CONFIG_KEXEC` 独立内存热切启动 | L3 / L4 |
| **脱离 PC 本地自举（No-PC）** | 已验证 | 设备端控制器 + 64 MiB 校验载体 + UFS 防休眠 + ARMv8 `libcrypto` SHA-2 加速（实测 `KDE_READY` 最快 **272.17 秒**）；`--diag-obs` 拔线一键直进 KDE 已验证 | L4 |
| **3.8K @ 120 Hz 原生显示** | 已验证 | 原生 **3840×2512 @ 120 Hz** MSM DRM/DSI Atomic KMS，4×960 **四路 Layer Mixer**（`libdrm_duallm_kde.so`，阶段验证 2,620/0 欠载）+ 四方向自动旋转与触控坐标跟随 | L4 |
| **Adreno 840 GPU 与硬解视频** | 已验证 | 原厂 `KGSL/GMU` → **Mesa Turnip（Vulkan 1.4）** → **Zink OpenGL/EGL** 硬件加速（实测 WebGL 86% 负载 0 故障）+ 原生 Wayland **1080p 硬件视频解码播放**（`mpv`） | L3 / L4 |
| **物理内存与 ZRAM** | 已验证 | 从 8.11 GiB 基线通过 `/proc/iomem` 严格校验的 KGSL 动态释放（`tier2_8c`）+ `vhp.ko`（+640 MiB Movable 热插拔）提升至 **~13.67 GiB Linux 可管理物理内存** + **4 GiB ZRAM**（实测 9.43 GiB 并发驻留 0 错误） | L3 |
| **UFS 持久化与独立数据盘** | 已验证 | 原生 7-LUN UFS 与 EROFS/APEX 动态库执行；**16 GiB 持久 ext4 Home** + 已验证 **128 GiB 独立数据盘**（`/root/data`，约 125.4 GiB 可用）；绝不挂载安卓 FBE 加密区 | L3 |
| **THP2 触控（单指 120 FPS）** | 已验证（单指） | 零依赖独立 AArch64 桥接（`vts_thp_uinput`），mmap Novatek NT36536 **60×40 原始电容矩阵**，5×5 亚像素质心 **120 FPS** 注入 `/dev/uinput` + modeset 后 TDDI SRAM 重载；当前公开实现通过 5 槽位 MT Type-B 接口上报单指（`ABS_MT_SLOT 0`），多指连通域/双指缩放列入路线图 | L4（单指） |
| **主动笔（`vivo_ts_pen`）** | 就绪 | `EVIOCSABS` 写入 `ABS_X`/`ABS_Y` `resolution=139 units/mm` 解除 `libinput` 丢弃（压感/倾斜待实体笔 L4 实测） | L2 |
| **六扬声器立体声外放** | 已验证 | 原厂 `ADSP` + `pd-mapper` + `SPF/APM` + `AGM` + **6 颗 NXP TFA986x SmartPA** 接入 PipeWire/WirePlumber | L4 |
| **双通道麦克风采集** | 已验证 | 原厂 **WCD939x** 18 项混音控制按需 PipeWire FIFO/AGM 桥接；零空载 CPU 事件过滤已实机热修验证（`0.0%` CPU）并永久合入 `FIX738` | L3 |
| **Wi-Fi（`WCN7750`）** | 已验证 | 完整网络栈，支撑浏览器、IDE、聊天、代理与局域网互传 | L4 |
| **蓝牙（8 Mbaud UART）** | 已验证 | `bt_8m_linux_attach` + BlueZ：蓝牙键盘、蓝牙鼠标 HID 与 A2DP 蓝牙耳机已验证 | L4 |
| **传感器（Hexagon FastRPC D3）** | 已验证 | 冷启动自启 `hexagonrpcd` 光感（`lux`、`accuracy=3`）与加速度计，支撑四方向自动旋转与桌面一键自动亮度开关 | L3 / L4 |
| **温控与动态调频守卫** | 已验证 | **35 冷却设备 / 82 热区 / 6 路 BCL 中断 / 8 路 GPU fault 遥测**；`SAFE_DYNAMIC`（`2.496/3.1296 GHz`、`GPU 726 MHz`）↔ 主动 `THERMAL_COOL`（CPU ≥75°C 或 GPU ≥65°C 主动降档至 `1.90/1.98 GHz` + `422 MHz GPU`，≤68°C/≤58°C 迟滞恢复），82°C 预警、93°C 临界返航、电池 55°C 独立保护 | L3 / L4 |
| **虚拟键盘与中文输入法** | 部分完善 | `Maliit` 触控键盘 + `Fcitx5` + `Rime` 雾凇拼音可用；连续快速切换及切后触屏弹键盘边界待继续打磨 | L4 |
| **多应用真实桌面生产力** | 已验证 | 实机运行 Chromium、Antigravity IDE、Codex、微信、飞书、FlClash；**604 秒五应用阶梯并发稳定性实测**达到 **35 进程**（保持约 464 秒），0 重启、0 SSH 断连、0 OOM，KWin 匿名内存恒定（`78.7 MiB`） | L3 / L4 |
| **电源键 / `s2idle` / 安全返航** | 加固中 | 历史实测通过 `s2idle` 唤醒（244 ms PMIC 唤醒、133.8 ms 触控重初始化）与连续 4–5 次插线息屏唤醒；`FIX738` 统一 `CLOCK_MONOTONIC` 电源键 + 手动返航相对超时与卸载证明已通过 35/35 离线单测，待实机长测闭环 | 历史：L4<br>`FIX738`：L1 |

---

## 社区移植目标平台

**`SM8850`（骁龙 8 至尊版 Gen 5）**是当前首个完成深度实机验证的参考平台；**`SM8750`、`SM8650`、`SM8550` 及其他 Android 14–16 GKI 6.x 设备**为社区后续移植目标——请从 [`devices/_template-qcom-gki/`](../devices/_template-qcom-gki/) 起步并参考 **[移植指南](PORTING_GUIDE_zh.md)**。
