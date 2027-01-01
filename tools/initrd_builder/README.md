# Open-Source Initrd Template Builder

[English](README.md) | [简体中文](README_zh.md)

`build_initrd_templates.py` deterministically assembles the two host-side
Stage 1 initrd templates used by the reference device flow:

- `daily-initrd-template.cpio.gz` — daily Stage 1 template with `/init`
  from [`core/initrd/original-init`](../../core/initrd/original-init),
  standard bootstrap directories, optional `local-bootstrap.sh`, optional
  AArch64 ELF busybox applet symlinks, optional musl loader and optional
  kernel modules.
- `initrd-m3-ext4.cpio.gz` — minimal M3 persistent-ext4 bootstrap template
  with `/init` (default `core/initrd/original-init` or `--m3-init`),
  optional busybox, optional AArch64 ELF `e2fsck`, optional modules, the
  three runtime-required M3 storage helpers and an optional injected
  `/m3-manifest.json` (only when `--m3-manifest` is supplied).

It uses **only the Python 3 standard library**, performs **zero device or
network access**, and never downloads binaries. You supply any binary
components from open-source builds on your own host and verify them first.

## Reproducible Build Contract

- Standard SVR4 `newc` CPIO (`070701` magic), 4-byte header/data alignment.
- Deterministic member ordering with unique positive integer inodes
  (`1..N`, `TRAILER!!!` uses `0`), `uid=0`, `gid=0`, `mtime=0`, `dev=0`,
  `rdev=0`, `check=0`.
- `gzip.GzipFile(filename="", mode="wb", compresslevel=9, mtime=0, ...)`
  writes a fixed gzip header with no host filename or timestamp.
- Minimum permissions: directories `0755` (`tmp` `1777`), regular files
  `0644`/`0755`, symlinks `0777`.
- `TRAILER!!!` member terminates the archive and trailing bytes stay zero.
- Running the same command twice, on Windows or Linux, produces identical
  bytes and identical SHA-256 digests for both templates and
  `initrd-templates-manifest.json`.

## Usage

```sh
# Print the complete member list and expected paths without writing files:
python3 tools/initrd_builder/build_initrd_templates.py --dry-run --allow-stub

# Build both templates and initrd-templates-manifest.json:
python3 tools/initrd_builder/build_initrd_templates.py \
  --out-dir ./out/initrd \
  --busybox ./local/busybox-aarch64 \
  --musl-loader ./local/ld-musl-aarch64.so.1 \
  --modules-dir ./local/modules \
  --e2fsck ./local/e2fsck-aarch64

# Build only the M3 template with an injected M3 manifest:
python3 tools/initrd_builder/build_initrd_templates.py \
  --target m3-ext4 --out-dir ./out/initrd \
  --busybox ./local/busybox-aarch64 \
  --m3-manifest ./out/m3-metadata/manifest.json
```

All options:

| Option | Description |
|---|---|
| `--target daily\|m3-ext4\|both` | Template(s) to build (default: `both`). |
| `--out-dir DIR` | Output directory (default: current directory). |
| `--init-file PATH` | Daily `/init` source (default: `core/initrd/original-init`). |
| `--local-bootstrap PATH` | Optional `local-bootstrap.sh` in the daily template. |
| `--m3-init PATH` | Override `/init` for the M3 template. |
| `--busybox PATH` | AArch64 ELF busybox; adds `/bin/busybox` and basic applet symlinks. |
| `--musl-loader PATH` | AArch64 ELF musl loader installed at `/lib/ld-musl-aarch64.so.1`. |
| `--modules-dir DIR` | Copy regular files into `/lib/modules/`. |
| `--e2fsck PATH` | AArch64 ELF `e2fsck` installed at `/sbin/e2fsck` in the M3 template. |
| `--m3-manifest PATH` | Inject a JSON object as `/m3-manifest.json`; without this option the M3 template omits that file. |
| `--storage-helpers-dir DIR` | Install real `m3-mount-existing.py`, `dm_linear_helper.py` and `verify_readback.py` from `DIR` (default: `core/initrd/storage-helpers`). |
| `--allow-stub` | Offline CI/template validation only: install a valid POSIX `sh` placeholder and an idempotent No-PC `/init` branch wrapper instead of requiring real busybox binaries; the three real storage helpers are still packed from `core/initrd/storage-helpers`. |
| `--dry-run` | Print full member lists and expected paths; write no files. |

Without `--busybox`, a normal build fails closed; `--allow-stub` is intended
only for offline CI or structural template checks and must not be used to
produce a bootable image. The legacy standalone CLI form
`--target m3-ext4 --allow-stub` without `--m3-manifest` still emits the
clearly marked placeholder `/m3-manifest.json` for backward compatibility;
`build_m3_members()`, the `both`/`daily` targets and builds with an explicit
`--m3-manifest` do not add it implicitly.

## Outputs

- `daily-initrd-template.cpio.gz` (when target is `daily` or `both`).
- `initrd-m3-ext4.cpio.gz` (when target is `m3-ext4` or `both`).
- `initrd-templates-manifest.json` — deterministic JSON manifest with each
  template file name, SHA-256, compressed/uncompressed size, member count and
  member list.

`--dry-run` emits the same JSON summary (including full member lists,
expected output paths and planned digests) to stdout and creates no directory
or file.

## Compatibility with `runtime/initrd.py`

Generated archives are readable by the real runtime parser
[`devices/vivo-pad6-pro-sm8850/runtime/initrd.py`](../../devices/vivo-pad6-pro-sm8850/runtime/initrd.py)
through `unpack_newc_gzip`, `unpack_newc_gzip_bytes`, `pack_newc_rows` and
`build_daily_initrd`. Both templates use the same standard SVR4 `newc` CPIO
format and deterministic inodes expected by the runtime and Stage C tools.
Offline end-to-end assembly through the real `build_daily_initrd()` — including
`build_prepared_sha256()`, `generate_launch_seed()`, No-PC wrapper/member
generation, storage-helper presence and readback verification — is verified
for both the daily and M3 fallback templates by
`tests/test_initrd_builder_e2e.py`. Real on-device blank-device assembly and
boot still require hardware acceptance and are not claimed by these offline
checks.

## Safety and Hygiene

- HOST_ONLY: no adb, no device writes, no WSL or service restarts.
- No firmware, kernel module, executable or `.cpio.gz` artifact is committed
  to this repository; build outputs must live outside Git or in `--out-dir`
  temporary locations.
- Busybox, musl loader and `e2fsck` inputs are validated as AArch64 ELF
  with a full 64-byte ELF64 header (`\x7fELF`, 64-bit, little-endian,
  `e_type` in `ET_EXEC`/`ET_DYN`, `e_machine=183`, `e_ehsize=64`) before
  being packed; 20-byte, 63-byte, `ET_REL` and wrong-`e_ehsize` inputs are
  rejected.
- No network downloads, credentials, personal paths or private endpoints are
  used by the builder.
