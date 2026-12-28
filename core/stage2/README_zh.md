# Stage 2 Bootstrap 入口与原生会话编排器

本目录补齐 No-PC 启动链的最后一段源码闭环：

```
Stage 1 (local-bootstrap.sh) -> Stage 2 Bootstrap (bml_bootstrap.py)
    -> native_local_stage2.py -> KDE Plasma 6 桌面与硬件服务
```

两个 Python 文件均采用 Apache License 2.0，仅依赖 Python 3.10 标准库。

## `bml_bootstrap.py`

`core/initrd/local-bootstrap.sh` 直接调用打包后的入口：

```
"$PKG_DIR/python" -B "$PKG_DIR/bml_bootstrap.py" --local-seed "$SEED_JSON"
```

支持的参数：

- `--local-seed <SEED_JSON>`：严格校验 21 字段 `launch-seed.json`；
- `--package-root <DIR>`：解包后的 `bml-package` 根目录（默认取脚本所在目录）；
- `--check-plan` / `--dry-run`：仅宿主只读校验并输出完整 JSON 启动计划，零设备写入、零设备动作；
- `--live`：原生设备执行（仅 Linux ARM64 root）；携带 `--local-seed` 且未指定规划模式时默认按 live 执行；
- `--manual-return`：显式 manual-return 模式；
- 可选 `--carrier-json <PATH>` 与 `--boot-id-file <PATH>` 用于受限验证与宿主测试。

下列任一情况均 fail-closed 返回非零退出码：

- `PACKAGE-PINS.json` 成员缺失、为符号链接、不是单链接普通文件，或 SHA-256 不一致；
- seed 字段缺失、多余、格式错误或越界；
- seed 中的包引脚摘要与 `PACKAGE-PINS.json` 或 `original-init` 引脚不一致；
- 载体描述符与 seed 几何字段、extent manifest 不一致；
- 内核 `boot_id` 缺失、格式错误、全零或与绑定启动身份不一致；
- 防重入锁或已绑定的 `launch.json` 已存在。

live 模式会绑定启动身份 `sha256(boot_id)[:16]`，获取一次性
`/run/bml-stage2-<run_marker>-<boot16>` 锁，写入 `launch.json` 并更新包引脚，
随后拉起 `core/stage2/native_local_stage2.py`。

持久 ext4 载体与时钟/时区种子解析结果：

- 持久 ext4 挂载点：`/mnt/m3-persist`；
- 持久 home bind：`/mnt/m3-persist/home/root` -> `/mnt/kde_root/root`；
- OverlayFS upper/work：`/mnt/m3-persist/overlay/{upper,work}`；
- 时区：`Asia/Shanghai`，`/etc/localtime` 以 TZif 普通文件方式原子复制。

## `native_local_stage2.py`

不带参数或使用 `--check-plan` / `--dry-run` 时只输出完整的只读 JSON 启动计划；
`--live` 在原生设备上依次执行：

1. 幂等修复 `/dev/urandom`（字符设备 1:9）、`/dev/random`（1:8）、可选
   `/dev/uhid`（字符设备 10:<minor>，来自 `/proc/misc`）以及 `/dev/shm`
   tmpfs（`size=512m,mode=1777`）。
2. 持久 ext4 挂载、OverlayFS 合并根 `/mnt/kde_root` 与持久 ext4 home bind。
3. 按 `host_epoch_utc` 播种墙钟（失败不阻塞桌面）并播种 `Asia/Shanghai` 时区。
4. 将公开 helper 模块与设备配置暂存到 `/opt/baremetal-linux`。
5. 桌面会话使用 Quad-LM `LD_PRELOAD=libdrm_duallm_kde.so`，并拉起
   `vts_thp_uinput` 触控桥。
6. 在 Plasma 之前启动 PipeWire + WirePlumber + PipeWire-Pulse，并按需拉起
   `pw_agm_mic_bridge.py` 麦克风桥。
7. WCN7750 Wi-Fi 与 8M UART H4 蓝牙拉起（fail-soft；固件由用户本地 rootfs 提供）。
8. `hexagonrpcd` 传感器守护（fail-soft）。
9. 监督进程内置 `powerkey_screen_fix.py`、`touch_inhibit_fix.py`、
   `thermal_guard_fix.py`，并拉起 `dynfreq.py` 守护。
10. 监督 `dbus-daemon`、`kwin_wayland`、`plasmashell`、
    `maliit-keyboard` / `fcitx5`，使用 1400/1450/600/2280/2400 安全计时
    （manual-return 使用 `manual_hard`），退出时衔接
    `teardown_return_fix.py` 安全返航。

规划模式不会写入 `/dev`、挂载文件系统、修改时钟或拉起任何服务进程。

## 打包

`tools/release_builder/build_release_tar.py` 默认将 `core/stage2/bml_bootstrap.py`
打包为 `bml-package/bml_bootstrap.py`，并将
`core/stage2/native_local_stage2.py` 纳入 `CORE_USERLAND_FILES`，对应
`bml-package/core/stage2/native_local_stage2.py`。无需传 `--bootstrap-py` 即可生成完整默认包。
