# 小白 5 分钟上手指南（v0.5.0 一键部署版）

[English](BEGINNER_GUIDE.md) | 简体中文

> 适用设备：vivo Pad6 Pro（`PA2671` / `DPD2540`，`SM8850`，原厂 Android 16 `DPD2540_A_16.0.13.3.W10`，内核前缀 `6.12.58`）。
> 全程不刷写任何分区、不解锁 Bootloader、不关闭 SELinux、不挂载安卓 FBE 加密区、不包含任何提权工具；只复用你设备上**已有的合法 ADB 与 `su` root**。默认模式是只读演练，只有显式 `--apply` 或向导中输入 `YES` 才会向设备写入。

---

> **想让 AI 全程代办？** 直接复制 [AI Agent 小白一键部署提示词](AI_AGENT_DEPLOY_PROMPT_zh.md) 发给你的 AI（Antigravity / Claude Code / Codex / Cursor 等），它会自动体检、排错并一步步带你完成。

## 1. 开始前的 5 样准备

| 准备项 | 说明 |
|---|---|
| 电脑 | Windows / Linux / macOS，已安装 **Python 3.10+**（脚本只用标准库，不装第三方包） |
| ADB | 安装 Android Platform Tools，并确保终端里能运行 `adb version` |
| 平板 | 原厂系统能正常开机，已开启“开发者选项 → USB 调试”，并用**数据线**连接电脑 |
| Root | 原厂安卓下已有你可正常使用的 `su` root（本项目不提供解锁或提权） |
| 本地产物 | 按主 README 构建并放到仓库 `out/` 目录：`release.tar`、`kde-rootfs.img`、`python-runtime*.tar.*`（ARM64 压缩包） |

> 仓库不附带任何专有固件、内核模块、rootfs 镜像或二进制文件，这些需要你在本地按 [README_zh.md](../README_zh.md) 的构建步骤准备。

> **免编译一键组装（`--prebuilt`）**：如果已获得纯开源预编译附件包（`.tar.gz`，内含 `prebuilt-manifest.json` 逐文件 SHA-256，绝不含任何厂商固件），把它放到 `out/prebuilt/`（解包目录）或 `out/bml-prebuilt-*.tar.gz`，也可以显式传入 `--prebuilt <目录或.tar.gz>`。当 `out/release.tar` 尚不存在时，`install.py` 会自动校验预编译包 SHA-256，并调用 `tools/release_builder/build_release_tar.py --verify-double-build` 在本地生成 `out/release.tar` 与 `out/release-manifest.json`（同时自动发现其中的 `python-runtime`），Windows / macOS / Linux 无需交叉编译器和 WSL 即可完成组装；若哈希校验失败会立即 Fail-Closed 中止并给出中英文提示。
>
> 本地重新打包纯开源预编译组件：
> `python3 tools/release_builder/pack_prebuilt_bundle.py --bridges-dir ./bridges/build --kernel-assets-dir ./out/kernel-assets --python-runtime-dir ./out/python-runtime --out ./out/bml-prebuilt-v0.5.1.tar.gz`

---

## 2. 双击一键安装（推荐）

### Windows

直接双击仓库根目录的 **`install.bat`**。脚本会自动检测 `python` / `py -3`，缺失时会提示你到 Python 官网安装并勾选“Add python.exe to PATH”。窗口结束前会暂停，不会闪退。

### Linux / macOS

在仓库根目录执行：

```sh
./install.sh
```

它会检测 `python3` 并启动同一个交互向导。如果你在命令行传入参数，参数会原样透传给 `install.py`，例如 `./install.sh --doctor`。

---

## 3. 跟着向导走 5 步

1. **看体检结果**：向导先运行一键体检，逐项显示 `[PASS]` / `[WARN]` / `[FAIL]`。全绿才允许继续；有红灯时按屏幕上的“修复建议”处理后重跑。
   - 想只看体检报告：`python install.py --doctor --lang zh`
   - 机器可读输出：`python install.py --doctor --json`
   - 落盘脱敏报告：`python install.py --doctor --report report.json`
2. **确认产物**：向导会列出自动发现的 `release.tar`、`kde-rootfs.img`、`python-runtime*.tar.*`，以及将要执行的只读演练步骤（脚本会自动扫描 `./out/` 和 `./`）。
3. **输入 `YES` 开始部署**：只有完整输入大写的 `YES` 才会进入写入流程；输入其他任何内容都会安全退出，不会改动平板。
   - 也可以显式执行：`python3 install.py --apply`（同样要求体检全部通过且产物齐全）。
4. **拔线并在平板启动**：部署完成后拔掉 USB 线，在平板上用你已有的 root 环境（例如 MT 管理器或终端）运行 `/sdcard/boot-linux.sh`。冷切进入 KDE 桌面约需 4–5 分钟（约 272 秒到达 `KDE_READY`），请耐心等待，不要锁屏。
5. **进入 KDE 桌面**：看到 KDE Plasma 6 桌面（含任务栏、虚拟键盘与中文输入法）即完成。整个过程不会刷写分区，重启即可回到原厂绿锁 Android。

---

## 4. 休眠唤醒与安全返航

- **短按电源键**：合盖/息屏与亮屏；拔线状态下支持 `s2idle` 休眠与长时唤醒，短按电源键即可唤醒继续使用。
- **正常安全返航**：拔线日常模式默认采用手动返航、**没有 1400 秒时长限制**；需要切回 Android 时，直接点击桌面内的返航入口即可优雅安全返回原厂系统（1400 秒自动返航仅用于 PC 无人值守自动化测试波次）。
- **应急恢复**：如果遇到黑屏或卡死，**长按电源键约 10 秒**强制硬件重启，设备会毫发无损回到原厂绿锁 Android，不会变砖或清空数据。
- 返回安卓后如果 `su` 不再是持久 root，请先按你原来的方式恢复合法 root，再重新运行 `boot-linux.sh`。

---

## 5. 常见 6 大报错自救表

> 如果体检提示缺少 `release.tar` / `kde-rootfs.img` / `python-runtime*.tar.*`，请先回到“准备”把对应文件放进 `out/`，或用 `--package` / `--rootfs` / `--python-runtime` 指定路径。

| # | 体检/报错现象 | 原因 | 自救方法 |
|---|---|---|---|
| 1 | `adb_available` 失败：`adb executable not found in PATH` | 电脑没装 adb 或不在 PATH | 安装 Android Platform Tools，把 platform-tools 目录加入系统 PATH，重新打开终端后运行 `adb version` 确认 |
| 2 | `adb_devices` 失败：`0 devices` 或 `state=unauthorized` | 未开 USB 调试、线只能充电、未授权电脑 | 换数据线；在“开发者选项”打开 USB 调试；解锁平板并在弹窗点“允许 USB 调试”；如无弹窗，先“撤销 USB 调试授权”再重新插线 |
| 3 | `adb_devices` 失败：`multiple devices; pass --serial` | 同时连接了多台 ADB 设备 | 拔掉其他设备，或运行 `python install.py --apply --serial <设备序列号>`；序列号只用于连接，不会打印也不会写入报告 |
| 4 | `su_root` 失败：`root shell failed` 或 `uid != 0` | 原厂安卓下没有可用的合法 `su` | 先在安卓侧启用你已有的合法 root（本项目不提供提权或解锁工具），确认 `adb shell su -W -c id -u` 返回 `0` 后重试 |
| 5 | `kernel_version` 失败：`expected prefix 6.12.58` | 安卓 OTA 升级导致内核版本变化 | 使用匹配 `6.12.58` 的固件，或运行 `python3 tools/ota_calibrate/calibrate_ota.py --profile devices/vivo-pad6-pro-sm8850/device.yaml` 重新校准 |
| 6 | `stock_verified_boot` / `stock_bootloader_locked` / `stock_selinux` / `stock_panic_on_oops` 失败 | 设备不在原厂安全状态（要求 `green / locked=1 / Enforcing / panic_on_oops=1`） | 长按电源键重启回原厂 Android；不要解锁 Bootloader、不要刷分区、不要关闭 SELinux；回原厂后重新体检 |

---

## 6. 安全说明与更多参数

- **默认只读**：不带参数或 `--dry-run` 只做体检并调用 `deploy-from-pc.py --dry-run` 生成计划，绝不写入设备。
- **失败即停（Fail-Closed）**：`--apply` 在体检有阻断项或产物缺失时，会用编号列出中文修复建议并以非零退出码停止，不会抛出原始 Python traceback。
- **隐私脱敏**：`--doctor --json`、`--report report.json` 与所有终端输出都不会包含真实设备序列号。
- 更多选项：`python install.py --help`。常见组合：

```sh
python install.py --doctor --lang zh
python install.py --dry-run --json --report plan.json
python install.py --apply --package out/release.tar --rootfs out/kde-rootfs.img --python-runtime out/python-runtime-aarch64.tar.gz --yes
python install.py --apply --prebuilt out/bml-prebuilt-v0.5.1.tar.gz --rootfs out/kde-rootfs.img --yes
```

祝你在原生 KDE 桌面上玩得开心！
