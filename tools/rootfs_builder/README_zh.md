# 纯净 KDE Plasma 6 根文件系统构建脚本

`build_kde_rootfs.sh` 用于在宿主机上构建纯净、零个人数据的 ARM64 KDE
Plasma 6 根文件系统镜像（默认 **16 GiB ext4**），供 BareMetal-Linux
参考机型流程使用。该脚本仅做宿主机侧构建，不访问任何平板、不刷写任何分区。

## 构建内容

1. **Stage 1 —— Alpine ARM64 引导根文件系统**
   下载（或通过 `--alpine-tarball` 指定）Alpine ARM64 minirootfs，写入通用
   主机名与清单，生成可复用的 Stage 1 压缩包；使用 `--stage1-only` 时只构建
   该 Stage 1 产物。
2. **Stage 2 —— 16 GiB Debian/Alpine ARM64 KDE Plasma 6 ext4 镜像**
   创建标记为 `bml-kde-rootfs` 的稀疏 ext4 镜像并安装：
   - `kwin_wayland`（Alpine 包名 `kwin`，Debian 包名 `kwin-wayland`）
   - `plasmashell`（`plasma-desktop` / `plasma-workspace`）
   - `maliit-keyboard`
   - `fcitx5`
   - `fcitx5-rime`
   - `pipewire`
   - `wireplumber`
   - `bluez`
   - `networkmanager`
   - `mesa-vulkan-freedreno`（Alpine 包名；Debian 由 `mesa-vulkan-drivers`
     提供 Freedreno Vulkan 驱动）
   - `mpv`
   - 终端、文件管理器、字体等辅助包
3. **桌面快捷方式模板**
   在 `/usr/share/baremetal-linux/desktop-templates/` 写入带
   `X-BareMetal-Template=true` 的 `.desktop` 模板，首次登录时可复制到用户的
   桌面目录。

最终镜像不包含任何用户账号、密码、SSH 密钥、Wi-Fi/蓝牙凭据、命令历史、
软件包缓存、日志、machine-id 或主机私有配置，并在
`/etc/baremetal-linux/rootfs-manifest.txt` 写入构建清单。

## 依赖环境

- Linux 宿主机（或 ARM64 构建机），需要 root 权限（`sudo`）以执行 chroot
  和 loop 挂载。
- 宿主机工具：`truncate`、`mkfs.ext4`、`e2fsck`、`mount`、`umount`、
  `losetup`、`tar`、`chroot`、`sha256sum`；Debian 模式需要 `debootstrap`；
  非 ARM64 宿主机需要 `qemu-aarch64-static`。
- 安装软件包时需要访问所选的 Debian 源和/或 Alpine 源。

## 干跑预览（零副作用）

```sh
sh tools/rootfs_builder/build_kde_rootfs.sh --dry-run
```

干跑会打印完整构建步骤、Alpine Stage 1 计划与 Debian/Alpine 完整包清单，
返回 `0`，不会改动宿主机。

## 构建示例

```sh
# Debian ARM64 KDE Plasma 6，16 GiB ext4（默认）
sudo sh tools/rootfs_builder/build_kde_rootfs.sh \
  --distro debian --suite trixie --output /path/to/kde-rootfs.img

# Alpine ARM64 KDE Plasma 6，16 GiB ext4
sudo sh tools/rootfs_builder/build_kde_rootfs.sh \
  --distro alpine --alpine-branch v3.21 --output /path/to/kde-rootfs.img

# 仅构建 Alpine ARM64 Stage 1 压缩包
sudo sh tools/rootfs_builder/build_kde_rootfs.sh --stage1-only \
  --alpine-tarball /path/to/alpine-minirootfs-3.21.0-aarch64.tar.gz \
  --stage1-output /path/to/alpine-stage1-arm64.tar.gz
```

可通过 `--alpine-sha256 <64位十六进制>` 校验 Alpine minirootfs。镜像构建完成后，
可直接运行
`python3 devices/vivo-pad6-pro-sm8850/deploy-from-pc.py --rootfs <kde-rootfs.img>`
推送到设备持久化路径。

## 安全与卫生边界

- 全程 HOST_ONLY：不调用 adb、不访问设备、不刷写分区。
- 不创建任何个人数据、凭据、用户账号或 SSH 密钥。
- 所有软件包安装均在 `mktemp -d` 临时 chroot 内完成，loop 挂载与临时文件
  由 `EXIT` trap 自动清理。
