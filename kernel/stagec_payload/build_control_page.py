#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Build the 4096-byte Stage C control page from ARM64 assembly.

The script assembles and links native_control_progress.S at virtual address
zero with an available AArch64 cross toolchain, extracts the .text section
and pads it to a full 4 KiB page.  It uses only the Python standard library;
the resulting binary is written only to the path requested by the caller and
is never checked into the source repository.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def _run(argv, cwd=None):
    proc = subprocess.run(argv, cwd=str(cwd) if cwd else None,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if proc.returncode != 0:
        raise RuntimeError(
            "command failed (%d): %s\n%s" % (
                proc.returncode, " ".join(argv),
                (proc.stderr or b"").decode("utf-8", "replace")[-2000:]))
    return proc.stdout


def _toolchain():
    """Return (assemble_and_link, objcopy) command prefix candidates."""
    candidates = []
    clang = shutil.which("clang")
    lld = shutil.which("ld.lld")
    objcopy = shutil.which("llvm-objcopy")
    if clang and lld and objcopy:
        candidates.append((clang, lld, objcopy))
    gcc = shutil.which("aarch64-linux-gnu-gcc")
    ld = shutil.which("aarch64-linux-gnu-ld")
    gobjcopy = shutil.which("aarch64-linux-gnu-objcopy")
    if gcc and ld and gobjcopy:
        candidates.append((gcc, ld, gobjcopy))
    return candidates


def build_page(source: Path, output: Path, page_bytes: int = 4096,
               expected_sha256: str | None = None) -> dict:
    if page_bytes <= 0 or page_bytes % 4:
        raise ValueError("page size must be a positive multiple of 4")
    source = Path(source).resolve()
    if not source.is_file():
        raise FileNotFoundError("assembly source not found: %s" % source)
    candidates = _toolchain()
    if not candidates:
        raise RuntimeError(
            "no AArch64 toolchain found; install clang + ld.lld + "
            "llvm-objcopy or aarch64-linux-gnu-gcc + ld + objcopy")
    with tempfile.TemporaryDirectory(prefix="bml-control-") as temp_dir:
        temp = Path(temp_dir)
        obj = temp / "control.o"
        elf = temp / "control.elf"
        raw = temp / "control.raw"
        last_error = None
        for compiler, linker, objcopy in candidates:
            try:
                if Path(compiler).name == "clang":
                    _run([compiler, "--target=aarch64-linux-gnu", "-c",
                          "-nostdlib", "-ffreestanding", "-I", str(source.parent),
                          str(source), "-o", str(obj)])
                    _run([linker, "-m", "aarch64elf", "-Ttext=0",
                          "--entry=native_control_start", str(obj), "-o", str(elf)])
                    _run([objcopy, "-O", "binary", "--only-section=.text",
                          str(elf), str(raw)])
                else:
                    _run([compiler, "-c", "-nostdlib", "-ffreestanding",
                          "-I", str(source.parent), str(source), "-o", str(obj)])
                    _run([linker, "-m", "aarch64elf", "-Ttext=0",
                          "--entry=native_control_start", str(obj), "-o", str(elf)])
                    _run([objcopy, "-O", "binary", "--only-section=.text",
                          str(elf), str(raw)])
                last_error = None
                break
            except (OSError, RuntimeError) as exc:
                last_error = exc
        if last_error is not None:
            raise last_error
        code = raw.read_bytes()
    if not code:
        raise RuntimeError("assembled control code is empty")
    if len(code) > page_bytes:
        raise RuntimeError("control code exceeds page size")
    if len(code) < 4 or int.from_bytes(code[:4], "little") != 0xD503245F:
        raise RuntimeError("control page does not start with bti c")
    page = code + bytes(page_bytes - len(code))
    page_sha = hashlib.sha256(page).hexdigest()
    code_sha = hashlib.sha256(code).hexdigest()
    if expected_sha256 is not None:
        if len(expected_sha256) != 64 or any(
                c not in "0123456789abcdef" for c in expected_sha256):
            raise ValueError("expected SHA-256 must be 64 lowercase hex digits")
        if page_sha != expected_sha256:
            raise RuntimeError("control page SHA-256 mismatch: %s != %s"
                               % (page_sha, expected_sha256))
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(page)
    return {
        "ok": True,
        "source": str(source),
        "output": str(output),
        "code_bytes": len(code),
        "page_bytes": len(page),
        "code_sha256": code_sha,
        "page_sha256": page_sha,
    }


def build_parser():
    parser = argparse.ArgumentParser(
        description="Assemble and pad the Stage C control page from ARM64 asm.")
    parser.add_argument("--source", default=str(HERE / "native_control_progress.S"))
    parser.add_argument("--output", required=True)
    parser.add_argument("--page-bytes", type=int, default=4096)
    parser.add_argument("--expected-sha256", default=None)
    parser.add_argument("--dry-run", action="store_true")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        source = Path(args.source).resolve()
        if args.dry_run:
            print("DRY_RUN source=%s output=%s page_bytes=%d"
                  % (source, args.output, args.page_bytes))
            return 0
        result = build_page(source, Path(args.output), args.page_bytes,
                            args.expected_sha256)
    except (OSError, ValueError, RuntimeError) as exc:
        print("ERROR: " + str(exc), file=sys.stderr)
        return 1
    import json
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
