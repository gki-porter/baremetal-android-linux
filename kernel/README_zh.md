# 内核交接模块（GPL-2.0）

本目录下所有源码均采用 **GNU GPL v2.0** 许可
（`SPDX-License-Identifier: GPL-2.0`），详见仓库根目录 `LICENSE` 与
`NOTICE`。这些是面向参考平板工作流所使用的 Android 16 GKI `6.12.58`
aarch64 内核的树外内核模块。

| 目录 | 用途 |
|---|---|
| `common/` | 两个 Stage C 模块共用的托管、流式读写与控制上下文源码。各模块目录保留一行同目录 include 包装，使既有 Kbuild 与生成器调用无需改变构建布局即可解析头文件与目标文件。 |
| `stagec_joint/` | Stage C 内存托管、载荷流式读写、别名扫描、候选页表构建/校验与交接入口模块（`stagec_joint.ko`）。包含以纯文本汇编数据形式保存的已审查 ARM64 入口页。 |
| `ram16g_ro_ledger/` | 只读物理页账本诊断模块（`ram16g_ro_ledger.ko`）：在 Stock 内核上收集 KGSL/IOMMU/mem_buf 物理页区间，并通过 `/proc/ram16g_ro_ledger` 输出四门禁账本报告。 |
| `vhp/` | 洁净室实现的 Movable 区物理内存热插拔辅助模块（`vhp.ko`）。通过 GPL 导出的 `add_memory()` 接口显式热插拔对齐的物理内存区间，不使用任何厂商私有二进制或固件接口。 |
| `stagec_payload/` | 生成 `payload.bin` 与 `control-progress-linked-page.bin` 的纯文本源码（C、ARM64 汇编、Python）与 Makefile，同时保留可选的 `stagec_payload` 模块源码。 |

本目录不提交任何 `.ko`、`.o`、`.bin` 等二进制产物；编译输出应写入仓库外
或忽略的构建目录（例如 `build/`）。

## Android 16 GKI 6.12.58 与 Clang 交叉编译

准备匹配的 Android 16 GKI `6.12.58` 内核源码树及其 Kbuild 配置与
Clang/LLVM 工具链（例如对应的 `android16-6.12.58` GKI 源码和匹配的
Android Clang 预编译工具链）。树外模块必须与目标内核的 release、
配置、vermagic 和模块签名策略一致。

在仓库根目录，通用 Kbuild 编译方式如下：

```sh
export ARCH=arm64
export LLVM=1
export CC=clang
KDIR=/path/to/android16-6.12.58

make -C "$KDIR" M="$PWD/kernel/stagec_joint"        ARCH=arm64 LLVM=1 modules
make -C "$KDIR" M="$PWD/kernel/ram16g_ro_ledger"    ARCH=arm64 LLVM=1 modules
make -C "$KDIR" M="$PWD/kernel/vhp"                 ARCH=arm64 LLVM=1 modules
make -C "$KDIR" M="$PWD/kernel/stagec_payload"      ARCH=arm64 LLVM=1 modules
```

各模块目录也提供便捷 `Makefile`：

```sh
make -C kernel/stagec_joint     KDIR=/path/to/android16-6.12.58
make -C kernel/ram16g_ro_ledger KDIR=/path/to/android16-6.12.58
make -C kernel/vhp              KDIR=/path/to/android16-6.12.58
make -C kernel/stagec_payload   KDIR=/path/to/android16-6.12.58 modules
```

如使用 GNU binutils 交叉工具链而非 Clang/LLVM，可设置 `LLVM=0` 与
`CROSS_COMPILE=aarch64-linux-gnu-`；参考目标使用 Clang/LLVM（`LLVM=1`）。
`joint_kcfi.h` 中的 KCFI 类型标记是针对参考内核构建生成的，如更换内核
配置需重新生成。模块加载、签名校验与任何设备侧测试均由用户自行负责。

## 构建 payload 与控制页源码

`kernel/stagec_payload/` 中的生成器均为纯文本源码，仅使用 Python 标准库
（控制页另需可用的 AArch64 汇编器）：

```sh
# 汇编 native_control_progress.S -> control-progress-linked-page.bin
python3 kernel/stagec_payload/build_control_page.py \
    --source kernel/stagec_payload/native_control_progress.S \
    --output build/control-progress-linked-page.bin

# 使用本地输入组装 54 MiB 基础 payload.bin 与 staged DTB
python3 kernel/stagec_payload/make_payload.py \
    --kernel /path/to/Image \
    --initrd /path/to/initrd.cpio.gz \
    --dtb /path/to/live.dtb \
    --layout 0xe2400000,0xe4c20000,0xe5473000,0xe5556000 \
    --out-dir build/payload
```

`make_payload_with_content.py`、`build_aux_content.py`、`initrd_format.py`
提供后续按分配生成 aux 内容并拼接以及 initrd 校验的能力。上述产物均为
宿主侧数据准备文件，不执行任何设备读写。

## 与本地 `release-manifest.json` 集成

当发布目录存在本地 `release-manifest.json`（或通过 `--manifest` 指定）时，
运行时会优先使用其中的 SHA-256 校验 `stagec_joint.ko`、
`ram16g_ro_ledger.ko`、`payload.bin` 与
`control-progress-linked-page.bin`。这样用户本地编译模块后无需修改
Python 源码即可绑定自己的哈希。清单格式如下：

```json
{
  "schema": 1,
  "assets": {
    "stagec_joint.ko": "<64 位小写十六进制 SHA-256>",
    "ram16g_ro_ledger.ko": "<64 位小写十六进制 SHA-256>",
    "payload.bin": "<64 位小写十六进制 SHA-256>",
    "control-progress-linked-page.bin": "<64 位小写十六进制 SHA-256>"
  }
}
```

编译完成后将产物放入发布目录（`releases/current/`）下的 `assets/` 目录，并在发布根目录生成 `release-manifest.json`：

```sh
python3 tools/release_builder/build_release_tar.py \
    --generate-manifest /path/to/releases/current/release-manifest.json \
    --assets-dir /path/to/releases/current/assets
```

也可以在一次构建发布归档的同时生成清单：

```sh
python3 tools/release_builder/build_release_tar.py \
    --output /path/to/release.tar \
    --generate-manifest /path/to/releases/current/release-manifest.json \
    --assets-dir /path/to/releases/current/assets
```

运行时采用 fail-closed 语义：只要存在清单，每个被固定的资产都必须有
SHA-256 条目，任何文件不匹配都会被拒绝。不存在清单时保留原有内置固定
校验值作为兼容回退。
