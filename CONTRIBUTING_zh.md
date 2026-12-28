# 参与贡献（BareMetal-Linux）

[English](CONTRIBUTING.md) | [简体中文](CONTRIBUTING_zh.md)

欢迎你一起把真正的裸机原生 Linux 带到更多未解锁 Bootloader 的安卓平板和手机上！

## 最欢迎的贡献方向

1. **适配新机型（`devices/<vendor>-<model>-<soc>/`）**：
   - 复制 `devices/_template-qcom-gki/` 并参考 [docs/PORTING_GUIDE_zh.md](docs/PORTING_GUIDE_zh.md)；
   - 提交清晰的 `device.yaml`、`README.md` / `README_zh.md`，并诚实标注每个硬件子系统的实测等级（L1 离线 / L2 机器实测 / L4 真人实测）。
2. **改进设备无关核心层（`core/`）**：
   - 保持 `core/` 严格与具体机型解耦，禁止在 `core/` 里硬编码特定机型的分区号、内存地址或厂商路径，一律通过 `DeviceProfile`（`device.yaml`）读取。
3. **完善中英双语文档（`docs/`）**：
   - 保持英文（`*.md`）与简体中文（`*_zh.md`）同步更新。

## PR 硬性合规门禁（CI 自动强制检查）

所有提交都必须通过 `python3 -m unittest discover -s tests -p "test_*.py"`（含 `tests/test_release_hygiene.py`）：
- **严禁提交任何厂商闭源固件或二进制文件**（`.bin`/`.mbn`/`.tlv`/`.so`/`.ko`/`.dtb`/`.img`/`.tar`/`.elf`）；
- **严禁夹带任何个人或敏感标识**（设备序列号、MAC 地址、邮箱、局域网/内网 IP、本机用户路径、凭据）；
- **严禁包含任何 root 提权漏洞利用或绕过安全启动的代码**（详见 [SECURITY.md](SECURITY.md)）；
- 所有 `.sh` 脚本必须使用 LF 换行，所有 `.py` 文件必须通过语法编译检查；
- **诚实标注验证边界**：严格区分离线测试（L1）、实机自动检测（L2）与真人端到端实测（L4）。
