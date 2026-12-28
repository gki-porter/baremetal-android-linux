# 架构与安全设计

[English](ARCHITECTURE.md) | [简体中文](ARCHITECTURE_zh.md)

## 1. 为什么选择「裸机内存热切换」，而不是虚拟机或解锁刷机？

在现代安卓平板上运行桌面 Linux，传统上有三条路，但各有硬伤：
1. **容器方案（Termux / `proot` / `chroot`）**：安全，但始终被安卓内核、内存管理与 SurfaceFlinger 限制，无法跑真正的原生 KMS/DRM Wayland 与完整硬件驱动栈。
2. **虚拟机（QEMU / KVM）**：性能损耗大，且大多数零售锁 BL 固件屏蔽或限制了非受信任 KVM，GPU/显示直通困难。
3. **解锁 Bootloader + 刷机**：清数据、永久破坏绿锁与 DRM/银行验证，且大量国产平板根本不提供官方解锁通道。

**BareMetal-Linux** 采用第四条路线：**纯内存裸机内核热切换（RAM-Only Bare-Metal Hot-Switch）**。
- **零分区刷写**：绝不修改 `boot`、`init_boot`、`vendor_boot`、`dtbo`、`userdata` 等任何闪存分区。
- **零 FBE 挂载**：原生 Linux 绝不挂载或解密安卓加密的用户数据分区。
- **可校验的纯数据载体**：引导载体与持久化 ext4 Linux 根文件系统作为独立数据镜像存放，每次起跳前逐字节 SHA-256 核验。
- **100% 干净回原厂**：用户点击「返回安卓」或重启后，设备直接冷/热启回**毫发无损的原厂绿锁安卓**（`Verified Boot: green`、`Bootloader: locked`、`SELinux: Enforcing`）。

---

## 2. 两层解耦架构（核心层 + 设备适配层）

```text
+-------------------------------------------------------------------------+
|  第一层：设备无关通用核心（core/）                                          |
|  - core/profile.py       声明式 device.yaml 加载与 Schema 校验           |
|  - core/orchestrator/    四门禁预检、载体校验、initrd 构建、状态机          |
|  - core/handoff/         安全返航卸载与清理证明状态机                       |
|  - core/power/           统一单调时钟电源键、触摸防误触、待机准备            |
|  - core/thermal/         动态 CPU/GPU 调频 + 主动温控降档守护               |
|  - core/audio/           零空载 CPU 的 PipeWire/WirePlumber 按需音频桥接    |
|  - core/desktop/         只读系统体检、主动笔 EVIOCSABS、自动亮度开关        |
+------------------------------------+------------------------------------+
                                     | DeviceProfile 接口
                                     v
+-------------------------------------------------------------------------+
|  第二层：插件化设备适配层（devices/<vendor-model>/）                        |
|  - device.yaml           内存窗口、DTB 规则、输入/音频/温控参数声明          |
|  - kgsl_dtb.py           特定芯片/机型的安全保留内存 DTB 生成器              |
|  - boot-linux.sh         本机一键启动封装（wakelock + setsid）              |
+-------------------------------------------------------------------------+
```

由于 **90% 以上的 Linux 用户态、KDE 桌面与守护进程运行在原生 Linux 侧**，当安卓系统进行小版本 OTA 升级时，原生 Linux 侧几乎无需改动，只需通过 `tools/ota_calibrate/` 重新校准安卓侧起跳基线即可。

---

## 3. Fail-Closed 四门禁起跳流水线

每一次从安卓热切到原生 Linux，都必须严格通过 `core/orchestrator/` 的四道 Fail-Closed 门禁（任一失败即拒绝起跳，零写盘、零风险）：

1. **前置与安全不变量检查**：
   - 核验 `Verified Boot: green`、`flash.locked == 1`、`SELinux: Enforcing`、`panic_on_oops == 1`；
   - 获取单拥有者租约锁（`owner.lock`），杜绝并发起跳冲突。
2. **载体与存储完整性校验**：
   - 校验 64 MiB 引导载体的物理 extent 布局与全量 SHA-256（`file_full_sha256 == physical_full_sha256`），强制断言与持久化 Linux 根文件系统**零字节重叠（`m3_overlap_bytes == 0`）**；
   - 逐文件核验 `PACKAGE-PINS.json`（0 缺失、0 未锁定、0 错配）。
3. **安全 DTB 与 Initrd 构建回读**：
   - 依据当前实机 `/proc/iomem` 生成安全 DTB（强制断言 `iomem_reserved_intersection_bytes == 0` 且不释放 System RAM 以外的任何地址）；
   - 构建 `daily-initrd.cpio.gz` 并完整回读校验每个成员。
4. **硬件静默（Quiesce）与四门禁终审**：
   - 自动息屏（`Asleep`）、确认 MDSS 显示控制器进入 `suspended`、将 ADSP 安全置为 `offline` 并禁用自动恢复、排空 UFS 在途队列至 `0 0` 并执行 `sync`；
   - 终审四门禁（`kernel_first`、`tables.used`、`published`、`entry_checks_pass`）全部通过后，仅执行单次不可重试的热切交接。

---

## 4. 原生 Linux 运行时与可靠性工程

原生 Linux 接管硬件后：
- **Stage 1（`initramfs`）**：加载 UFS 驱动并关闭自动 hibern8 休眠，直接从块设备读取已校验的本地载体，使用硬件加速 SHA-2 校验完整性，挂载持久化 ext4 根文件系统后交棒 Stage 2。
- **Stage 2（宿主监督与 KDE 桌面）**：
  - 拉起 `kwin_wayland` + `plasmashell` + `maliit-keyboard` + `fcitx5` + `hexagonrpcd`（传感器）；
  - **统一单调时钟域（`core/power`）**：电源键 evdev 事件与按压时长全程统一使用 `CLOCK_MONOTONIC`（绝不混用包含休眠时间的 `/proc/uptime`），彻底根治休眠后短按电源键被误判为 >3 秒长按返航的隐患；
  - **零空载 CPU 音频桥接（`core/audio`）**：PipeWire/AGM 按需桥接严格过滤非 `source-output` 事件，待机音频 CPU **0.0%**，录音/外放随需瞬间唤醒；
  - **主动温控与动态调频（`core/thermal`）**：负载上升时平滑从 `SAFE_DYNAMIC` 降档到 `THERMAL_COOL`（CPU ≥75°C 或 GPU ≥65°C 主动降档、≤68°C/≤58°C 迟滞恢复，82°C 预警、93°C 持续临界才触发安全返航、电池 55°C 独立保护），多开重负载既流畅又不会动辄热保护踢出；
  - **带清理证明的安全返航（`core/handoff`）**：用户请求返航（或真实 3 秒长按电源键）时，按相对超时优雅关闭 KDE，确认全部挂载点、loop 设备与持久化存储彻底卸载并 `sync` 落盘后，再执行 `reboot -f` 返回原厂安卓。
