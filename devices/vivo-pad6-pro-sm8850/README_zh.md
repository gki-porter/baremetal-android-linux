# vivo Pad6 Pro（`PA2671` / `DPD2540` / SM8850）参考设备配置

本目录是 BareMetal-Linux 的首个完整 **Reference Device Profile**。所有与具体
硬件相关的参数都声明在 [`device.yaml`](device.yaml) 中，`core/` 保持设备无关。

## 硬件支持详情

| 子系统 | 参考实现 |
|---|---|
| SoC / GPU | 高通骁龙 8 至尊版 Gen 5 `SM8850`（Snapdragon 8 Elite Gen 5），Adreno 840 |
| 内核 | Android GKI `6.12.58` arm64（见 `device.yaml` 的 `kernel_release`） |
| 内存 | 16 GiB SKU：KGSL 安全释放后约 13.67 GiB 可用，另有 4 GiB ZRAM |
| 显示 | 原生 DSI KMS/DRM + 背光；短按电源键采用纯背光熄屏 |
| 触控 / 主动笔 | THP2 原始矩阵 + `vivo_nvt_diff_touchscreen` 桥接；主动笔 `vivo_ts_pen` 通过 `EVIOCSABS` 设置 139 units/mm 分辨率 |
| 电源键 | PMIC `pmic_pwrkey` 及回退节点；统一 `CLOCK_MONOTONIC` 时钟域；长按触发安全返航 |
| 音频 | WCD939x 双麦按需 PipeWire/AGM 桥接，18 项采集控制，空闲 0% CPU；保留扬声器只读保护控制 |
| 温控 | 82 °C 预警 / 93 °C 临界安全返航 / 55 °C 独立电池保护，临界阈值 3 次采样去抖 |
| 动态调频 | CPU >= 75 °C 或 GPU >= 65 °C 主动进入 `THERMAL_COOL`；CPU <= 68 °C 且 GPU <= 58 °C 迟滞恢复 `SAFE_DYNAMIC`；另有 shadow 安全档与有界实验租约 |
| 蓝牙 | 8M 配套固件清单（30 个文件、期望本地字节数 1,026,143，仓库不保存任何固件） |
| DTB / KGSL | 基于 ledger 的 `tier2_8c` DTB 补丁策略，见 [`kgsl_dtb.py`](kgsl_dtb.py) 与 [`ledger_parser.py`](ledger_parser.py) |

## 目录文件

- `device.yaml` —— 由 `core/profile.py` 加载并校验的声明式配置。
- `kgsl_dtb.py` —— KGSL ledger 采集、`/proc/iomem` 快照、FDT initrd 边界解析与 DTB 生成调用。
- `ledger_parser.py` —— 纯 Python 的 `ram16g_ro_ledger` `/proc` 报告解析器，计算 256 MiB 桶洁净度与覆盖缺口。
- `boot-linux.sh` —— MT Manager / 终端一键本地起跳模板（含 wake lock 与 `setsid` 后台脱离，不刷写、不提权）。
- `deploy-from-pc.py` —— 面向全新同款机器的一键部署脚本：校验 ADB/机型/内核/root/Stock 不变量，只读提取本机硬件与固件，部署完整控制器到 `/data/adb/vivo-native/controller/`，生成 `/data/adb/vivo-native/bin/bml-boot`，安装 `/sdcard/boot-linux.sh` 与 `/data/adb/vivo-native/boot-linux.sh`；传入 `--package` 时核验 SHA-256、写入载体并在设备运行时就绪后执行 fail-closed 四门禁 `--stage-only` 校验。
- `README.md` —— 英文说明。

## 实测基线（参考硬件，诚实摘要）

以下流程已在实机、用户合法已有的 root 环境内验证：

- 四门禁 fail-closed 准备校验全部通过（`kernel_first`、`tables.used`、
  `published`、`entry_checks_pass`）；Stock 预检满足
  `Verified Boot: green`、`flash.locked=1`、`SELinux: Enforcing`、
  `panic_on_oops=1`、蓝牙关闭、电量正常、无项目内核模块。
- 原生 KDE Plasma 6 Wayland 桌面进入就绪约 7–9 分钟（实测约 `434–541 s`），
  支持 Adreno 加速、按需 PipeWire 音频（空闲 0% CPU）、Wi-Fi、蓝牙 HID、
  触控/主动笔、温控降频以及安全返回 Stock Android。
- 实机交接后的 26 项自动检查覆盖 KWin/Plasma 存活、输入 FD、音频默认值、
  固件 pin 完整性、温控、截图与零分区写入。
- **仍在加固**：去诊断化生产启动、早期大核缓解、长时间 `s2idle` 与启动耗时
  缩短。`boot-linux.sh` 是本地启动编排模板，不包含任何闭源固件或越权机制。

## 配合 `blob_extractor` 使用

本仓库**不包含任何闭源固件或二进制文件**。请在你自己的设备上只读提取：

```sh
# 在设备终端 / adb shell 中执行（普通已有权限即可）：
sh tools/blob_extractor/extract_device_blobs.sh /data/local/tmp/bml-blobs
```

脚本只读采集 `/vendor/firmware`、`/vendor/lib64`、`/proc/bus/input/devices`、
`/proc/iomem`、`/proc/device-tree` 与 sysfs 拓扑快照，并在输出目录生成
SHA-256 清单；不会写入 `/vendor`、`/system`、任何分区或 Bootloader 状态。
请把提取结果保存在本机，不要提交到 Git。

参考设备的 8M 固件目录应包含 `device.yaml` 中 `bt8m.firmware_files` 列出的
30 个文件（`expected_count: 30`、`expected_bytes: 1026143`）。rootfs、carrier
等本地起跳产物也需在仓库外自行准备。

## 启动模板

```sh
# 仅打印计划，不写设备：
sh devices/vivo-pad6-pro-sm8850/boot-linux.sh --dry-run

# 持有 wake lock 并 setsid 后台启动：
BML_PKG_DIR=/path/to/staged/bml \
sh devices/vivo-pad6-pro-sm8850/boot-linux.sh --launch --stage-only \
  --prepare-report /path/to/prepare-report.json --boot-sha16 <16-hex>
```

请通过 `BML_PKG_DIR`、`BML_PROFILE` 及可选的 `BML_LOCAL_ENTRY` /
`BML_CONTROLLER` 指向你的本地暂存布局；不要绕过四门禁。

按需待机辅助脚本运行前，请从 `device.yaml` 导出以下环境变量（或由你的本地
暂存脚本生成）：`BML_SLEEP_BACKLIGHT`、`BML_SLEEP_DPMS`、
`BML_SLEEP_TOUCH_CLASS`（`vivo_ts`）、`BML_SLEEP_TOUCH_DRIVER`
（`vivo,ts-spi`）、`BML_SLEEP_FW_NAME`、`BML_SLEEP_FW_SHA256`、
`BML_SLEEP_TOUCH_IRQ`（`vivo_ts`）、`BML_SLEEP_TOUCH_EVENT`（`event5`）、
`BML_SLEEP_TOUCH_BRIDGE`（`vts_thp_uinput`）与 `BML_SLEEP_UDC`
（`a600000.dwc3`）。固件元数据缺失或锁状态异常时脚本仍 fail-closed。

## 安全边界

- 不包含任何 root 提权、漏洞利用、Bootloader 绕过或分区刷写代码。
- 不提交任何闭源固件、`.ko`、`.dtb`、`.img`、`.tar` 等二进制文件。
- 返回 Stock Android 必须通过 `core/handoff/teardown_return_fix.py` 的清理证明。
