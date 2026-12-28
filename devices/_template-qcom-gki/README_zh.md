# 新设备接入模板：高通 / Android GKI 6.x

以本目录作为新高通 Android GKI 6.x 平板或手机的起点。
**待移植目标 SoC：`SM8750` / `SM8650` / `SM8550`** 及后续骁龙 GKI 平台。
复制目录为 `devices/<vendor-model>/`，按注释修改 `device.yaml`，然后运行：

```bash
python3 -m unittest tests.test_profile
```

## 接入步骤

1. **复制模板**
   ```bash
   cp -r devices/_template-qcom-gki devices/acme-x1
   ```
   替换 `device.yaml` 中所有示例值；保留中英双语注释作为字段说明。

2. **只读提取设备事实**
   在你自己的设备上运行 `tools/blob_extractor/extract_device_blobs.sh <输出目录>`。
   它会只读采集 `/proc/iomem`、`/proc/bus/input/devices`、DTB 快照、
   `/vendor/firmware` 清单与 sysfs 拓扑，不写任何分区。提取结果只保存在本地，
   严禁提交到仓库。

3. **Android OTA 升级后重新校准**
   内核升级可能改变 `/proc/iomem` 窗口与 DTB initrd 边界：
   ```bash
   python3 tools/ota_calibrate/calibrate_ota.py \
     --profile devices/acme-x1/device.yaml --out ota-profile.json
   ```
   将核验后的数值写回 `memory`、`dtb` 与 `orchestrator.gates`。

4. **填写声明式配置**
   - `device`：`getprop ro.product.model` / `ro.product.device` 的型号标识，
     以及 `uname -r` 的完整内核版本。
   - `memory` / `dtb`：物理内存窗口、DTB 跨度、initrd 边界和 KGSL 策略
     （`kgsl_ledger` / `vendor_ledger` / `none`）。
   - `input`：按 `/proc/bus/input/devices` 名称填写触控/主动笔节点，禁止写死
     `eventN` 编号；`never_grab` 列出永不被抓取的设备。
   - `audio`：采集控制表、声卡/设备号、FIFO/生产者/兼容库路径与休眠锁路径。
   - `thermal`：摄氏温控阈值、不可读温度的安全 zone 标记与调频档位。
   - `power`：运行时目录、背光/DPMS 节点、唤醒默认亮度与 s2idle 辅助脚本路径。
   - `desktop`：主动笔分辨率、健康检查截断上限与自动亮度 CLI。
   - `handoff`：返航目录、计时器与清理证明步骤。
   - `orchestrator`：Stock 预检期望、四门禁策略、存储几何与 initrd 限制。
   - `bt8m`：仅列固件文件名与期望数量/字节数，绝不包含固件二进制。

5. **离线验证**
   ```bash
   python3 -B -m unittest discover -s tests -p "test_*.py"
   ```
   `tests/test_profile.py` 校验配置 schema；`tests/test_release_hygiene.py`
   会拒绝二进制、个人路径、设备序列号、MAC/内网 IP 与提权脚本。

6. **提供本地启动模板**
   参考 `boot-linux.sh` 适配你本地暂存布局。必须保留四门禁 fail-closed、
   Android wake lock、`setsid` 后台脱离，且不得包含刷写、解锁或提权操作。

## 红线

- **禁止二进制**：不得提交固件、`.ko`、`.dtb`、`.img`、`.tar`、`.so`、`.elf`
  等闭源或二进制文件。
- **禁止提权绕过**：只能使用用户已有合法 root 环境，不得包含漏洞利用、
  Bootloader 解锁或分区写入代码。
- **失败关闭**：配置缺失、格式错误或预检不通过时必须拒绝继续。
