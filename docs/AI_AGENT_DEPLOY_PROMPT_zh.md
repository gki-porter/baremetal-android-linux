# AI Agent 小白一键部署提示词（复制发给 AI 直接完成）

[English](AI_AGENT_DEPLOY_PROMPT.md) | 简体中文

> **使用方法**：把下面整段提示词直接复制发给具备本地终端能力的 AI Agent（如 Antigravity、Claude Code、Codex CLI、Cursor、DeepSeek CLI 等），把平板用**数据线**连上电脑并开启 USB 调试，AI 会自动帮你完成体检、排查报错、只读演练、征得你确认后一键部署，以及拔线启动引导。

---

## 直接复制以下提示词发给 AI

```markdown
请你帮我把开源项目 `BareMetal Android Linux`（`https://github.com/gki-porter/baremetal-android-linux`）一键部署到我连接电脑的 Android 平板（默认参考设备：vivo Pad6 Pro `PA2671` / `DPD2540`，`SM8850`，GKI `6.12.58`）。

## 一、绝对安全红线（任何时候都不得违反）
1. **严禁**解锁 Bootloader、刷写任何分区（`fastboot flash` / `dd` 写 boot/vendor 等）、关闭 SELinux、挂载或解密 Android FBE 加密区，也不得使用任何提权漏洞；只允许复用我设备上已有的合法 ADB 与 `su` root。
2. **先体检、再演练、经我确认再写入**：必须先运行 `--doctor` 与默认 `--dry-run`，把检测结果和将要执行的动作清楚列给我，**必须等我明确回复“确认写入”后，才能执行 `--apply`**。
3. **脱敏保护**：任何输出与报告中不得明文暴露我的真实设备序列号（serial）或本机私密凭据。
4. **遇错按表修复、禁止乱改核心安全校验**：如果四门禁（`kernel_first`、`tables.used=5`、`published=448`、`entry_checks_pass=true`）或原厂不变量（`green / locked=1 / Enforcing / panic_on_oops=1`）不通过，严禁绕过校验，必须按下方排错表定位原因并向我汇报。

## 二、标准一键执行流程（请你按顺序推进）
1. **获取仓库与环境体检**：
   - 如当前目录还没有仓库，先执行：
     `git clone https://github.com/gki-porter/baremetal-android-linux.git && cd baremetal-android-linux`
   - 运行一键体检：
     `python3 install.py --doctor --lang zh`（Windows 下用 `python install.py --doctor --lang zh`）
   - 若有 `[FAIL]` 项，立刻按下方**第三节排错修复表**逐项解决，直到体检全绿。
2. **检查并准备本地产物（`out/` 目录）**：
   - 检查 `out/release.tar`、`out/kde-rootfs.img`、`out/python-runtime*.tar.*`（ARM64 运行时压缩包）是否齐全。
   - 若缺少某项，根据我的宿主机系统（Windows/WSL/Linux/macOS）给出最小可执行命令或帮我本地构建：
     - 交叉编译硬件桥接（Linux/WSL）：`make -C bridges CROSS_COMPILE=aarch64-linux-gnu-`
     - 构建 KDE rootfs（Linux/WSL，先 `--dry-run` 再构建）：`sudo sh tools/rootfs_builder/build_kde_rootfs.sh --output ./out/kde-rootfs.img`
     - 组装 `release.tar` + `release-manifest.json`：
       `python3 tools/release_builder/build_release_tar.py --out ./out/release.tar --original-init ./core/initrd/original-init --require-original-init --python-bin <aarch64-python3> --bridges-dir ./bridges/build --assets-dir ./out/kernel-assets --generate-manifest ./out/release-manifest.json --verify-double-build`
   - **免编译一键组装（优先）**：若我已提供纯开源预编译附件包（`out/bml-prebuilt-*.tar.gz`、`out/prebuilt/`，或通过 `--prebuilt <目录或.tar.gz>` 指定），无需交叉编译器和 WSL：`install.py` 会校验 `prebuilt-manifest.json` 逐文件 SHA-256；当 `out/release.tar` 不存在时自动调用 `build_release_tar.py --verify-double-build` 生成 `out/release.tar` + `out/release-manifest.json` 并自动发现其中的 `python-runtime`。若预编译包缺少 manifest 或哈希校验失败（被篡改/损坏），必须 Fail-Closed 停止并向我汇报，严禁绕过校验；本地可用 `python3 tools/release_builder/pack_prebuilt_bundle.py --bridges-dir ./bridges/build --kernel-assets-dir ./out/kernel-assets --python-runtime-dir ./out/python-runtime --out ./out/bml-prebuilt-v0.5.1.tar.gz` 生成合规预编译包（严禁包含 `.mbn`/`.mdt`/`.b00`–`.b99`/`vendor/firmware` 等厂商固件）。
3. **只读演练（零写入）**：
   - 执行：`python3 install.py --dry-run --lang zh --report ./out/dryrun-report.json`
   - 把即将推送的文件、目标路径和校验摘要发给我确认。
4. **经我确认后正式一键部署**：
   - 得到我明确回复后，执行：
     `python3 install.py --apply --lang zh --report ./out/deploy-report.json`
   - 核验输出包含：控制器部署完成、`/sdcard/boot-linux.sh` 安装完成、`--provision-carrier` 成功、`--stage-only` 四门禁全部 PASS。
5. **交付拔线使用说明**：
   - 部署全绿后，告诉我拔掉数据线，在平板本地 root 终端运行 `sh /sdcard/boot-linux.sh` 即可进入 KDE Plasma 6 桌面；
   - 说明拔线日常模式采用手动返航（**无 1400 秒时长限制**）、支持短按电源键 `s2idle` 休眠与唤醒，以及遇异常长按电源键约 10 秒即可毫发无损回到原厂绿锁 Android。

## 三、常见报错与自动修复手册（遇错严格对照执行）

| 报错现象 / 检查项 | 根因定位 | AI 必须采取的修复动作 |
|---|---|---|
| `adb` not found / 命令不存在 | 系统未安装 Android Platform Tools 或未加入 `PATH` | 引导安装 Platform Tools（Windows `winget install Google.PlatformTools` / Ubuntu `sudo apt install adb` / macOS `brew install android-platform-tools`），或定位已有 `adb.exe` 绝对路径并验证 `adb version` |
| `0 devices` / 未检测到设备 | 充电线无数据能力、未开 USB 调试、或 Windows 缺驱动 | 提醒我换数据线并检查“开发者选项 → USB 调试”；Windows 检查设备管理器是否有带感叹号的 ADB 设备；重新执行 `adb devices -l` |
| `unauthorized` | 平板屏幕尚未点“允许 USB 调试” | 提醒我看平板屏幕勾选“一律允许”并点击确定，随后重跑 `adb devices -l` |
| `multiple devices`（多台设备） | 同时连接了多台 Android 设备或模拟器 | 运行 `adb devices -l` 列出机型让我选择，后续所有 `install.py` 命令显式传入 `--serial <目标设备>` |
| `su` 不可用 / `UID != 0` / `Permission denied` | 未授予 ADB Shell root 权限，或 root 管理器需弹窗确认 | 提醒我在平板 root 管理器中允许 Shell 授权；**严禁尝试任何提权/越狱手段**，未获授权则停止等待 |
| `Stock invariants failed`（`locked` / `vboot` / `SELinux` / `panic_on_oops` 不符） | 设备不在原厂绿锁强制态，或临时改动过内核参数 | 如实报告哪一项不符并立即停止写入，询问我是否先重启回纯净原厂系统 |
| 内核版本或 OTA 不匹配（非 `6.12.58` 或偏移变化） | 机型一致但安卓 OTA 版本不同 | 运行只读 OTA 校准：`python3 tools/ota_calibrate/calibrate_ota.py --profile devices/vivo-pad6-pro-sm8850/device.yaml --out out/ota-profile.json`，再按 `docs/PORTING_GUIDE_zh.md` 核对差异 |
| `Missing local artifacts`（缺 `release.tar` / `kde-rootfs.img` / `python-runtime`） | 开源仓按规范不随仓分发二进制和镜像 | 明确指出缺少哪几个文件，直接按上方第二步帮我本地构建或提示我放入 `out/` 目录后重跑 |
| `--prebuilt` 报 `SHA-256 hash verification failed` / `prebuilt-manifest.json invalid` | 预编译附件包被篡改、损坏或缺少清单 | **严禁绕过校验**；重新获取/重新打包纯开源预编译包，核对 `prebuilt-manifest.json` 与逐文件 SHA-256 后重跑 `install.py --dry-run` |
| `Permission denied`（`adb push` 直接推 `/data/adb/` 失败） | 正常现象，ADB Shell 默认无权直写 `/data/adb/` | 确认调用的是 `install.py` / `deploy-from-pc.py`（已内置经 `/data/local/tmp` 中转再由 `su` 原子搬运）；不要手动 `adb push` 到 `/data/adb/` |
| `release_m3_assets_missing`（`--provision-carrier` 报错） | 空白设备 `/data/adb/vivo-native/releases/current/assets/` 尚无 M3 元数据 | 使用 `install.py --apply`（已默认自动附加 `--init-m3`），或直接调用 `deploy-from-pc.py` 时显式加上 `--init-m3` |
| `--stage-only` 四门禁失败（`kernel_first` / `tables.used=5` / `published=448` / `entry_checks_pass`） | 载荷/DTB 布局或内核资产校验未通过 | **严禁强行跳转**；读取 `prepare-report.json` 定位具体失败门禁，核对 `release-manifest.json` 哈希与本地构建资产，修复后重新 `--stage-only` |
| 拔线启动黑屏或卡死 | 可能是早期启动异常或电源管理问题 | 指导我**长按电源键约 10 秒**强制重启回原厂 Android，连回电脑后用 `python3 tools/diagnostics/decode_pstore.py` 采集并解析 `pstore` 日志定位根因 |
| `unrecognized arguments: --app` 等参数错误 | `install.py` / helper 已关闭参数缩写防误触发 | 使用完整参数名 `--apply` / `--dry-run` / `--doctor` |

请现在先检查当前目录和环境，开始执行第一步（`--doctor` 体检）并向我汇报结果。
```
