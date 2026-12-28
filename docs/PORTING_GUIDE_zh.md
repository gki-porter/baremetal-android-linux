# 跨设备与安卓 OTA 升级移植指南

[English](PORTING_GUIDE.md) | [简体中文](PORTING_GUIDE_zh.md)

> **为什么要专门写这份指南？** BareMetal Android Linux 首个完整参考机型是 **vivo Pad6 Pro（骁龙 8 至尊版 Gen 5 `SM8850`）**，属于相对小众的平板。但整套**编排框架、四门禁安全机制、原厂驱动复用方法论与 KDE 桌面运行时均面向可迁移设计**，可将 **`SM8850` / `SM8750` / `SM8650` / `SM8550` 及其他 Android 14–16 GKI 6.x 设备**作为移植目标（新机型需独立适配与实机验证）。本文教你如何：
> - **场景 A**：在同一台设备上，**安卓系统 OTA 升级导致内核变化后**快速重新适配；
> - **场景 B**：把整套框架**移植到一台全新的高通 / Android GKI 平板或手机**。

---

## 第一部分：安卓系统 OTA 升级内核变化后的再适配（同设备）

### 哪些不受影响？哪些需要重校准？
- **几乎零改动（90%+）**：整个 KDE Plasma 6 根文件系统、Mesa/Adreno 用户态、Wayland/KWin、输入法、PipeWire 零空载音频桥接、动态温控守卫、电源键状态机与 `core/orchestrator/` 框架——因为**原生 Linux 运行的是自打包的目标内核与模块，跟安卓 OTA 升到什么版本天然解耦**。
- **需要重新校准的部分（~10%）**：
  1. **合法 root 环境**：确认新版本安卓上仍有可用的 `su` / KernelSU / Magisk。
  2. **安卓侧内存布局与门禁基线**：运行 `tools/ota_calibrate/calibrate_ota.py` 采集新内核的 `/proc/iomem` 与保留内存段，复核 DTB 边界。
  3. **硬件静默 sysfs 路径**：核对 `mdss`、`remoteproc`（ADSP）、`ufshc` 与 `wdt` 路径是否与 `device.yaml` 一致。

### OTA 重校准步骤
```bash
# 1. 在升级后的安卓（已有 root）上只读采集新版本 OTA 基线
python3 tools/ota_calibrate/calibrate_ota.py \
  --profile devices/vivo-pad6-pro-sm8850/device.yaml \
  --out ota-profile-new.json

# 2. 对比新旧基线的保留内存段与 sysfs 路径变化
# 3. 先跑 --stage-only 离线四门禁预检（零起跳），确认全部 ok=true 后再上机
```

---

## 第二部分：移植到全新的高通 / Android GKI 设备

### 基础软硬件要求
1. **架构**：ARM64（`aarch64`），Android GKI 内核（Linux `6.1` / `6.6` / `6.12`）。
2. **芯片（推荐）**：高通骁龙 `SM8850`（8 至尊版 Gen 5，首个参考平台），以及待移植目标 `SM8750`（8 至尊版）、`SM8650`（8 Gen 3）、`SM8550`（8 Gen 2）等支持 DRM/MSM 或 KGSL 的 GKI 平台。
3. **权限前提**：用户自主拥有的合法 root（`su` / KernelSU / Magisk），**无需解锁 Bootloader**。
4. **存储空间**：约 12–16 GiB 用于持久化 ext4 Linux 根文件系统 + 64 MiB 用于 No-PC 本地引导载体。

### 六步移植清单

#### 第 1 步：复制通用设备模板
```bash
cp -r devices/_template-qcom-gki devices/<vendor>-<model>-<soc>
```

#### 第 2 步：在目标设备上只读提取硬件拓扑与所需固件
**严禁向 Git 提交任何厂商闭源固件！** 请在自己设备上运行提取脚本就地采集：
```sh
sh tools/blob_extractor/extract_device_blobs.sh /data/local/tmp/my-device-blobs
```
脚本会只读收集以下关键适配信息：
- `/proc/iomem` 与 `/proc/cmdline`
- `/sys/class/remoteproc/*`（ADSP / CDSP / MPSS 节点路径）
- `/sys/bus/platform/devices/*`（`ufshc`、`ssusb`、`wdt`、`mdss`）
- `/proc/bus/input/devices`（电源键、音量键、触控屏、主动笔节点）
- `/sys/class/thermal/thermal_zone*`（CPU / GPU / 电池热区名称）
- `/vendor/firmware` 下所需的 GPU / Wi-Fi / 蓝牙 / ADSP / 触控固件清单

#### 第 3 步：填写 `devices/<vendor>-<model>-<soc>/device.yaml`
对照采集结果依次填入（与 `core/profile.py` 校验器及 `devices/_template-qcom-gki/device.yaml` 字段严格对应）：
- **`device`**：`id`、`vendor`、`model`、`model_ids`、`codename`、`soc`、`soc_family`、`gpu`、`kernel_release`；
- **`memory` 与 `dtb`**：物理内存安全窗口（`kernel_span_addr`、`initrd_span_addr`、`dtb_span_addr`、`initrd_expected_end`、`initrd_capacity_limit`、`usable_ram_gib`、`zram_gib`）与 `dtb.patch_policy` / `kgsl_mode`（**绝对禁止释放 Hypervisor / TrustZone / IOMMU / ramoops 区域**）；
- **`power` 与 `handoff`**：`backlight_path`、`dpms_path`、`screen_off_mode`、`s2idle`（`udc_path`、`usb_online_path`）以及安全返航 `timers` / `proof_steps`；
- **`input`**：`touch_device_names`、`never_grab`、`power_primary_names`、`power_fallback_names`、`clock_domain: CLOCK_MONOTONIC`，以及 `pen_name` / `pen_resolution`（Schema 必填；无主动笔机型填入占位名称与正整数即可）；
- **`thermal`**：`warning_c`、`critical_c`、`battery_limit_c`、`hysteresis_c`、`unsafe_markers` 与 `dynfreq` 调频档位及阈值（`thermal_step_down_cpu_c`、`thermal_step_down_gpu_c`、`thermal_recover_cpu_c`、`thermal_recover_gpu_c`）；
- **`audio`**：`profile`、`source_name`、`controls`、`card`、`device`、`intf`（建议前期先留空 `controls: []`，等显示与触控点亮后再接音频）。

运行离线配置校验器验证格式与约束：
```bash
python3 -m core.profile devices/<vendor>-<model>-<soc>/device.yaml
```

#### 第 4 步：离线核验安全内存图与 `pstore` 排障链
在任何真机起跳之前务必确认：
- `iomem_reserved_intersection_bytes == 0`
- `release_outside_system_ram_bytes == 0`
- 完整保留 `ramoops` / `pstore` 区域，以便早期内核异常时立刻用内置工具无损解码崩溃栈：
  ```bash
  python3 tools/diagnostics/decode_pstore.py /path/to/pmsg-ramoops-0
  ```

#### 第 5 步：分阶段点亮（切忌一步拉满全部外设！）
建议严格遵循已经验证成功的点亮顺序：
1. **阶段 1（`--stage-only` 零起跳）**：先把四门禁、载体校验和干净恢复跑全绿；
2. **阶段 2（最小内核 + `pstore` / USB 串口）**：确认 `/init` 跑通并能挂载 UFS/块设备；
3. **阶段 3（显示 + 触控 + KDE Plasma 6）**：点亮 DRM/KMS、KWin Wayland 与触摸屏；
4. **阶段 4（Wi-Fi + 蓝牙 + 动态温控守卫）**：接入网络与 `core/thermal` 温控降档；
5. **阶段 5（音频 + 传感器 + 主动笔 + 待机电源键）**：最后接入 `core/audio` 与 `core/power`。

#### 第 6 步：提交你的 Device Profile PR！
验证通过后，欢迎提交 PR 新增 `devices/<vendor>-<model>-<soc>/`（仅提交纯文本配置、脚本与文档，严禁夹带任何二进制闭源固件），并运行 `python3 -m unittest discover -s tests -p "test_*.py"` 通过自动化合规扫描即可！
