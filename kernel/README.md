# Kernel Handoff Modules (GPL-2.0)

Every source file in this directory is licensed under **GNU GPL v2.0**
(`SPDX-License-Identifier: GPL-2.0`). See the repository `LICENSE` and
`NOTICE` files. These are out-of-tree kernel modules for the Android 16 GKI
`6.12.58` aarch64 kernel used by the reference tablet workflow.

| Directory | Purpose |
|---|---|
| `common/` | Shared custody, streaming and control-context sources used by both Stage C modules. Each module directory keeps a one-line same-directory include wrapper so the existing Kbuild and generator invocations continue to resolve headers and objects without changing the build layout. |
| `stagec_joint/` | Stage C custody, payload streaming, alias scan, candidate page-table build/verify, and handoff entry module (`stagec_joint.ko`). Includes the reviewed ARM64 entry page as text assembly data. |
| `ram16g_ro_ledger/` | Read-only physical-page ledger diagnostic (`ram16g_ro_ledger.ko`): collects Stock KGSL/IOMMU/mem_buf page intervals and emits the four-gate ledger report on `/proc/ram16g_ro_ledger`. |
| `vhp/` | Clean-room movable-zone physical memory hotplug helper (`vhp.ko`). Adds an explicitly configured aligned physical range through the GPL-exported `add_memory()` path; no vendor binary or firmware interface is used. |
| `stagec_payload/` | Pure-text generators for `payload.bin` and `control-progress-linked-page.bin` (C, ARM64 assembly, and Python), plus the optional `stagec_payload` module source and Makefile. |

No compiled `.ko`, `.o`, `.bin` or other binary artifacts are committed in
this directory. Build outputs are written outside the repository or to an
ignored build directory such as `build/`.

## Cross-compilation with Android 16 GKI 6.12.58 and Clang

Prepare a matching Android 16 GKI kernel tree (`6.12.58`) with its Kbuild
configuration and Clang/LLVM toolchain (for example from the
`android16-6.12.58` GKI kernel source and the matching Android Clang
prebuilts). Out-of-tree modules must be built with the same kernel release,
configuration, vermagic and module signing policy as the target kernel.

From this repository root, the generic Kbuild invocation is:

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

Each module directory also provides a convenience `Makefile`:

```sh
make -C kernel/stagec_joint     KDIR=/path/to/android16-6.12.58
make -C kernel/ram16g_ro_ledger KDIR=/path/to/android16-6.12.58
make -C kernel/vhp              KDIR=/path/to/android16-6.12.58
make -C kernel/stagec_payload   KDIR=/path/to/android16-6.12.58 modules
```

For GNU binutils cross tools instead of Clang/LLVM, set `LLVM=0` and
`CROSS_COMPILE=aarch64-linux-gnu-`. The reference target uses Clang/LLVM
(`LLVM=1`). `joint_kcfi.h` contains KCFI type markers generated against the
reference build; regenerate them if you build against a different kernel
configuration. Module insertion, signature enforcement and any device-side
testing remain the user's responsibility.

## Building payload and control page sources

The generators in `kernel/stagec_payload/` are pure text and use only the
Python standard library plus an optional AArch64 assembler for the control
page:

```sh
# Assemble native_control_progress.S -> control-progress-linked-page.bin
python3 kernel/stagec_payload/build_control_page.py \
    --source kernel/stagec_payload/native_control_progress.S \
    --output build/control-progress-linked-page.bin

# Assemble the 54 MiB base payload.bin + staged DTB from local inputs
python3 kernel/stagec_payload/make_payload.py \
    --kernel /path/to/Image \
    --initrd /path/to/initrd.cpio.gz \
    --dtb /path/to/live.dtb \
    --layout 0xe2400000,0xe4c20000,0xe5473000,0xe5556000 \
    --out-dir build/payload
```

`make_payload_with_content.py`, `build_aux_content.py` and `initrd_format.py`
provide the later per-allocation aux-content splice and initrd checks. The
outputs are host-side data staging artifacts; they do not perform device I/O.

## Local `release-manifest.json` integration

The runtime verifies `stagec_joint.ko`, `ram16g_ro_ledger.ko`, `payload.bin`
and `control-progress-linked-page.bin` against a local `release-manifest.json`
when one is present in the release directory (or passed with `--manifest`).
This lets a user compile the modules locally and bind their own SHA-256
digests without editing Python source. The manifest schema is:

```json
{
  "schema": 1,
  "assets": {
    "stagec_joint.ko": "<64 lowercase hex SHA-256>",
    "ram16g_ro_ledger.ko": "<64 lowercase hex SHA-256>",
    "payload.bin": "<64 lowercase hex SHA-256>",
    "control-progress-linked-page.bin": "<64 lowercase hex SHA-256>"
  }
}
```

Generate it after building the kernel sources by placing the compiled files
in an `assets/` directory under your release directory (`releases/current/`)
and writing `release-manifest.json` at the release root:

```sh
python3 tools/release_builder/build_release_tar.py \
    --generate-manifest /path/to/releases/current/release-manifest.json \
    --assets-dir /path/to/releases/current/assets
```

You can also build a release archive and emit the manifest together:

```sh
python3 tools/release_builder/build_release_tar.py \
    --output /path/to/release.tar \
    --generate-manifest /path/to/releases/current/release-manifest.json \
    --assets-dir /path/to/releases/current/assets
```

Runtime behavior is fail-closed: when a manifest is present, every pinned
asset must have a matching SHA-256 entry, and any file mismatch is rejected.
When no manifest is present, the runtime keeps its legacy built-in pins as a
compatibility fallback.
