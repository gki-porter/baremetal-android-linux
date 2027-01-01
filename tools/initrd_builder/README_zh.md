# 开源 Initrd 模板构建脚本

[English](README.md) | [简体中文](README_zh.md)

`build_initrd_templates.py` 在宿主机上以纯 Python 标准库确定性组装参考机型
流程所需的两份 Stage 1 initrd 模板：

- `daily-initrd-template.cpio.gz` —— 日常 Stage 1 模板，包含来自
  [`core/initrd/original-init`](../../core/initrd/original-init) 的 `/init`、
  标准基础目录树、可选的 `local-bootstrap.sh`、可选 AArch64 ELF busybox 及
  基础 applet 符号链接、可选 musl loader 与可选内核模块。
- `initrd-m3-ext4.cpio.gz` —— 最小 M3 持久 ext4 自举模板，包含 `/init`
  （默认 `core/initrd/original-init`，可用 `--m3-init` 覆盖）、可选
  busybox、可选 AArch64 ELF `e2fsck`、可选模块、运行时要求的 3 个 M3
  storage helper，以及仅在显式传入 `--m3-manifest` 时注入的
  `/m3-manifest.json`。

脚本**仅使用 Python 3 标准库**，**不访问设备或网络**，也不会下载任何二进制
文件。busybox、musl loader、e2fsck 等二进制组件请在本机从开源构建获取并
先行校验。

## 可复现构建约定

- 标准 SVR4 `newc` CPIO（`070701` 魔数），头与数据均 4 字节对齐。
- 成员顺序确定并按序分配唯一正整数 inode（`1..N`，`TRAILER!!!` 为
  `0`），`uid=0`、`gid=0`、`mtime=0`、`dev=0`、`rdev=0`、`check=0`。
- 使用固定参数的
  `gzip.GzipFile(filename="", mode="wb", compresslevel=9, mtime=0, ...)`
  压缩，gzip 头不写入主机文件名或时间戳。
- 最小权限：目录 `0755`（`tmp` 为 `1777`），普通文件 `0644`/`0755`，
  符号链接 `0777`。
- 归档以 `TRAILER!!!` 成员结束，尾部填充保持为零字节。
- 在 Windows 或 Linux 上重复执行同一命令，两份模板与
  `initrd-templates-manifest.json` 均逐字节一致、SHA-256 完全一致。

## 使用方法

```sh
# 仅打印完整成员清单与预期路径，不写入任何文件：
python3 tools/initrd_builder/build_initrd_templates.py --dry-run --allow-stub

# 构建两份模板与 initrd-templates-manifest.json：
python3 tools/initrd_builder/build_initrd_templates.py \
  --out-dir ./out/initrd \
  --busybox ./local/busybox-aarch64 \
  --musl-loader ./local/ld-musl-aarch64.so.1 \
  --modules-dir ./local/modules \
  --e2fsck ./local/e2fsck-aarch64

# 仅构建 M3 模板并注入已有 M3 manifest：
python3 tools/initrd_builder/build_initrd_templates.py \
  --target m3-ext4 --out-dir ./out/initrd \
  --busybox ./local/busybox-aarch64 \
  --m3-manifest ./out/m3-metadata/manifest.json
```

完整参数：

| 参数 | 说明 |
|---|---|
| `--target daily\|m3-ext4\|both` | 构建目标（默认 `both`）。 |
| `--out-dir DIR` | 输出目录（默认为当前目录）。 |
| `--init-file PATH` | 日常模板 `/init` 来源（默认 `core/initrd/original-init`）。 |
| `--local-bootstrap PATH` | 可选加入日常模板的 `local-bootstrap.sh`。 |
| `--m3-init PATH` | 覆盖 M3 模板的 `/init`。 |
| `--busybox PATH` | AArch64 ELF busybox；生成 `/bin/busybox` 与基础 applet 符号链接。 |
| `--musl-loader PATH` | AArch64 ELF musl loader，安装到 `/lib/ld-musl-aarch64.so.1`。 |
| `--modules-dir DIR` | 将目录内普通文件复制到 `/lib/modules/`。 |
| `--e2fsck PATH` | AArch64 ELF `e2fsck`，安装到 M3 模板的 `/sbin/e2fsck`。 |
| `--m3-manifest PATH` | 将 JSON 对象注入为 `/m3-manifest.json`；未提供时 M3 模板不包含该文件。 |
| `--storage-helpers-dir DIR` | 从 `DIR` 安装真实的 `m3-mount-existing.py`、`dm_linear_helper.py` 与 `verify_readback.py`（默认 `core/initrd/storage-helpers`）。 |
| `--allow-stub` | 仅用于离线 CI/模板结构验证：生成合法 POSIX `sh` 占位、3 个最小合法 storage helper stub，以及幂等的 No-PC `/init` 分支包装，避免必须提供真实二进制。 |
| `--dry-run` | 打印完整成员清单与预期路径，不写入任何文件。 |

未提供 `--busybox` 时正式构建会 fail-closed 失败；`--allow-stub` 仅用于离线
CI 或模板结构检查，不得用于生成可启动镜像。旧版独立 CLI 形式
`--target m3-ext4 --allow-stub` 且未传 `--m3-manifest` 时，仍会输出带明确
占位标记的 `/m3-manifest.json` 以保持兼容；`build_m3_members()`、
`both`/`daily` 目标以及显式传入 `--m3-manifest` 的构建都不会隐式加入该文件。

## 输出产物

- `daily-initrd-template.cpio.gz`（`--target daily` 或 `both`）。
- `initrd-m3-ext4.cpio.gz`（`--target m3-ext4` 或 `both`）。
- `initrd-templates-manifest.json` —— 确定性 JSON 清单，包含每份模板的
  文件名、SHA-256、压缩/解压大小、成员数与成员列表。

`--dry-run` 会向标准输出打印同样的 JSON 摘要（含完整成员列表、预期输出
路径与计划摘要），不会创建任何目录或文件。

## 与 `runtime/initrd.py` 的兼容性

生成的归档可被真实运行时解析器
[`devices/vivo-pad6-pro-sm8850/runtime/initrd.py`](../../devices/vivo-pad6-pro-sm8850/runtime/initrd.py)
通过 `unpack_newc_gzip`、`unpack_newc_gzip_bytes`、`pack_newc_rows` 与
`build_daily_initrd` 正常读取。两份模板均使用运行时与 Stage C 工具要求的
标准 SVR4 `newc` CPIO 格式与确定性 inode。`tests/test_initrd_builder_e2e.py`
已通过真实 `build_daily_initrd()` 对 daily 与 M3 回退模板完成离线端到端
组装校验，覆盖 `build_prepared_sha256()`、`generate_launch_seed()`、No-PC
包装与成员生成、storage helper 就绪及回读校验。实机空机组装与启动仍待真机
验收，不在上述离线验证声明范围内。

## 安全与卫生边界

- 全程仅宿主机操作：不调用 adb、不写设备、不重启 WSL 或任何服务。
- 仓库不提交任何固件、内核模块、可执行文件或 `.cpio.gz` 产物；构建输出必须
  位于 Git 之外或 `--out-dir` 临时目录。
- 打包前校验 busybox、musl loader 与 `e2fsck` 为 AArch64 ELF（`\x7fELF`、
  完整 64 字节 ELF64 头、64 位、小端、`e_type` 为 `ET_EXEC`/`ET_DYN`、
  `e_machine=183`、`e_ehsize=64`）；20 字节、63 字节、`ET_REL` 与错误
  `e_ehsize` 输入均被拒绝。
- 不访问网络下载，不包含凭据、个人路径或私有端点。
