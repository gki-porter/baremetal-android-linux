# BareMetal-Linux 硬件桥接层（Apache-2.0）

本目录包含三个体量小、可审计的用户态桥接程序，把参考机型原厂内核接口暴露给
标准 Linux 桌面栈。三份源码均为纯 AArch64 系统调用实现（不依赖 libc），采用
Apache-2.0 许可证。

| 桥接程序 | 源码 | 产物 | 用途 |
|---|---|---|---|
| THP2 环形缓冲触控 | `touch/vts_thp_uinput.c` | `vts_thp_uinput` | 以 120 Hz 读取原厂 `/dev/vts_thp0` mmap 环形缓冲，自动校准 60x40 互容矩阵，并通过 `/dev/uinput` 以 `vivo_nvt_diff_touchscreen` 注入 Linux MT Type-B `BTN_TOUCH` 事件。 |
| NVT 差分触控 | `touch/nvt_diff_uinput.c` | `nvt_diff_uinput` | 以约 100 Hz 读取 `/proc/nvt_diff` 的 60x40 有符号差分矩阵，计算 5x5 加权质心，并通过 `/dev/uinput` 注入 Linux MT Type-B 触控事件。 |
| Quad-LM DRM 垫片 | `display/libdrm_duallm_kde.c` | `libdrm_duallm_kde.so` | `LD_PRELOAD` 垫片，拦截 `DRM_IOCTL_MODE_ATOMIC`，把参考机 3840x2512 面板拆分为四路 960 宽的 Layer Mixer 切片，供 SM8850 上的 KDE/KWin 与 Weston 合成器使用。 |

## 交叉编译

安装 AArch64 Linux 交叉工具链（Debian/Ubuntu 可安装
`gcc-aarch64-linux-gnu`），然后运行：

```sh
make -C bridges CROSS_COMPILE=aarch64-linux-gnu-
```

产物默认生成在 `bridges/build/` 下（可通过 `OUT_DIR=...` 修改）：
`vts_thp_uinput`、`nvt_diff_uinput` 与 `libdrm_duallm_kde.so`（也可单独编译，例如
`make -C bridges CROSS_COMPILE=aarch64-linux-gnu- vts_thp_uinput`）。

可通过覆盖 `CC` / `CROSS_COMPILE` 切换工具链，使用
`make -C bridges clean` 清理产物。编译产物不会提交到仓库；如需随本地
`release.tar` 分发，可在运行
`tools/release_builder/build_release_tar.py --bridges-dir ./bridges/build` 时
传入该构建目录。

## 运行方式（在用户自己的设备上）

* 触控桥：在原生 Linux 启动流程中以 root 运行对应桥接程序即可创建虚拟输入
  设备。同一时刻只应有一个桥接程序发布 `vivo_nvt_diff_touchscreen`。桥接程序
  不会抢占原厂输入节点（不使用 `EVIOCGRAB`）。
* 显示垫片：把共享库放到目标 rootfs（例如
  `/usr/lib/libdrm_duallm_kde.so`），并以
  `LD_PRELOAD=/usr/lib/libdrm_duallm_kde.so` 启动 Wayland 合成器。垫片保留
  原生首选模式，只拦截 atomic KMS ioctl。

这些桥接程序不包含任何原厂固件、序列号、凭据或提权逻辑，属于洁净接口实现。
实际硬件可用性仍取决于与设备版本匹配的原厂内核、DTB 以及用户在本地提取的
设备固件/拓扑文件。
