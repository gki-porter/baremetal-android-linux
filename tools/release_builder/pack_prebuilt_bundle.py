#!/usr/bin/env python3
"""Pack locally prepared open-source prebuilt components deterministically.

The packer collects three host-side component directories:

* ``--bridges-dir``        compiled open-source hardware bridges
* ``--kernel-assets-dir``  locally built kernel assets / payload metadata
* ``--python-runtime-dir`` ARM64 Python 3 runtime tree

It validates every input path against a fail-closed vendor-firmware gate,
hashes every regular file with SHA-256 and writes a byte-for-byte
reproducible ``.tar.gz`` bundle containing ``bml-prebuilt/prebuilt-manifest.json``.
Only Python 3.10+ standard library modules are used.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import sys
import tarfile
from pathlib import Path

VERSION = "0.5.1"
PREBUILT_PREFIX = "bml-prebuilt"
MANIFEST_NAME = "prebuilt-manifest.json"
MANIFEST_MEMBER = PREBUILT_PREFIX + "/" + MANIFEST_NAME
COMPONENT_SPECS = (
    ("bridges", "bridges", "bridges-dir"),
    ("kernel_assets", "kernel-assets", "kernel-assets-dir"),
    ("python_runtime", "python-runtime", "python-runtime-dir"),
)
SKIPPED_DIR_NAMES = frozenset({"__pycache__", ".git"})
SKIPPED_SUFFIXES = (".pyc", ".pyo")
FORBIDDEN_SUFFIXES = (".mbn", ".mdt", ".qcn")
FORBIDDEN_B_EXT_RE = re.compile(r"\.b\d{2}$", re.IGNORECASE)
FORBIDDEN_PATH_MARKERS = (
    "vendor/firmware",
    "firmware/",
    "firmware_manifest",
    "firmware-manifest",
    "firmwaremanifest",
)


class BuildError(RuntimeError):
    pass


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _normalized_rel(path: str) -> str:
    return path.replace("\\", "/").strip("/").lower()


def forbidden_vendor_reason(path: str) -> str | None:
    """Return a stable reason when a path looks like proprietary firmware."""
    text = _normalized_rel(path)
    base = text.rsplit("/", 1)[-1]
    if any(base.endswith(suffix) for suffix in FORBIDDEN_SUFFIXES):
        return "forbidden_firmware_extension"
    if FORBIDDEN_B_EXT_RE.search(base):
        return "forbidden_firmware_b_extension"
    for marker in FORBIDDEN_PATH_MARKERS:
        if marker in text:
            return "forbidden_vendor_firmware_path"
    return None


def _entry_mode(subdir: str, rel: str, data: bytes) -> int:
    basename = rel.rsplit("/", 1)[-1]
    if data.startswith(b"#!") or data.startswith(b"\x7fELF"):
        return 0o755
    if basename.endswith(".sh"):
        return 0o755
    if subdir == "python-runtime" and rel.startswith("bin/"):
        return 0o755
    return 0o644


def _collect_component(root: Path, subdir: str, option: str
                       ) -> list[tuple[str, bytes, int]]:
    root = Path(root)
    if not root.exists():
        raise BuildError(f"{option} directory not found: {root}")
    if not root.is_dir():
        raise BuildError(f"{option} is not a directory: {root}")
    entries: list[tuple[str, bytes, int]] = []
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        bundle_rel = subdir + "/" + rel
        reason = forbidden_vendor_reason(bundle_rel)
        if reason is not None:
            raise BuildError(
                f"refusing proprietary vendor firmware content: "
                f"{bundle_rel} ({reason})")
        if path.is_dir() or path.is_symlink() or not path.is_file():
            continue
        if any(part in SKIPPED_DIR_NAMES for part in rel.split("/")):
            continue
        if path.suffix.lower() in SKIPPED_SUFFIXES:
            continue
        data = path.read_bytes()
        mode = _entry_mode(subdir, rel, data)
        entries.append((bundle_rel, data, mode))
    if not entries:
        raise BuildError(f"{option} contains no usable files: {root}")
    return entries


def _build_manifest(component_entries: dict[str, list[tuple[str, bytes, int]]]
                    ) -> dict:
    files: dict[str, str] = {}
    sizes: dict[str, int] = {}
    components: dict[str, dict] = {}
    for key, subdir, _option in COMPONENT_SPECS:
        entries = component_entries[key]
        components[key] = {
            "path": subdir,
            "file_count": len(entries),
        }
        for bundle_rel, data, _mode in entries:
            files[bundle_rel] = sha256_bytes(data)
            sizes[bundle_rel] = len(data)
    return {
        "schema": 1,
        "kind": "bml-prebuilt-bundle",
        "version": VERSION,
        "root": PREBUILT_PREFIX,
        "components": components,
        "files": files,
        "sizes": sizes,
    }


def _add_tar_member(archive: tarfile.TarFile, name: str, data: bytes,
                    mode: int) -> None:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mtime = 0
    info.mode = mode
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    info.type = tarfile.REGTYPE
    info.linkname = ""
    info.pax_headers = {}
    archive.addfile(info, io.BytesIO(data))


def build_bundle_bytes(bridges_dir: Path, kernel_assets_dir: Path,
                       python_runtime_dir: Path) -> tuple[bytes, dict]:
    """Return deterministic gzip-compressed tar bytes and manifest document."""
    roots = {
        "bridges": Path(bridges_dir),
        "kernel_assets": Path(kernel_assets_dir),
        "python_runtime": Path(python_runtime_dir),
    }
    component_entries: dict[str, list[tuple[str, bytes, int]]] = {}
    for key, subdir, option in COMPONENT_SPECS:
        component_entries[key] = _collect_component(
            roots[key], subdir, option)
    manifest = _build_manifest(component_entries)
    manifest_bytes = (
        json.dumps(manifest, sort_keys=True, indent=2, ensure_ascii=False)
        + "\n").encode("utf-8")
    members: list[tuple[str, bytes, int]] = []
    for key, _subdir, _option in COMPONENT_SPECS:
        for bundle_rel, data, mode in component_entries[key]:
            members.append((
                PREBUILT_PREFIX + "/" + bundle_rel, data, mode))
    members.append((MANIFEST_MEMBER, manifest_bytes, 0o644))
    members.sort(key=lambda item: item[0])

    tar_buffer = io.BytesIO()
    with tarfile.open(fileobj=tar_buffer, mode="w",
                      format=tarfile.USTAR_FORMAT) as archive:
        for arcname, data, mode in members:
            _add_tar_member(archive, arcname, data, mode)

    gz_buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=gz_buffer, mode="wb", compresslevel=9,
                       mtime=0, filename="") as gz_handle:
        gz_handle.write(tar_buffer.getvalue())
    return gz_buffer.getvalue(), manifest


def _write_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name("." + path.name + ".tmp." + os.urandom(4).hex())
    try:
        with temp.open("wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    finally:
        try:
            if temp.exists():
                temp.unlink()
        except OSError:
            pass


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pack_prebuilt_bundle.py",
        description="Validate and pack open-source prebuilt bridges, kernel "
                    "assets and Python runtime into a deterministic .tar.gz "
                    "bundle with per-file SHA-256 manifest.",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--bridges-dir", required=True,
        help="directory containing locally compiled open-source bridges")
    parser.add_argument(
        "--kernel-assets-dir", required=True,
        help="directory containing locally built open-source kernel assets")
    parser.add_argument(
        "--python-runtime-dir", required=True,
        help="directory containing the ARM64 Python 3 runtime tree")
    parser.add_argument(
        "output_pos", nargs="?", default=None,
        help="output .tar.gz path (or use --output)")
    parser.add_argument(
        "-o", "--output", "--out", dest="output", default=None,
        help="output .tar.gz path")
    parser.add_argument(
        "--verify-double-build", action="store_true",
        help="explicitly require byte-identical double-build verification "
             "(always enforced)")
    parser.add_argument(
        "--version", action="version",
        version="baremetal-android-linux pack_prebuilt_bundle " + VERSION)
    return parser


def _resolve_output(args) -> Path:
    explicit = args.output or args.output_pos
    if explicit:
        candidate = Path(explicit).expanduser()
        if candidate.is_dir() or str(explicit).endswith(("/", "\\")):
            return candidate / ("bml-prebuilt-v%s.tar.gz" % VERSION)
        return candidate
    return (Path.cwd() / "out"
            / ("bml-prebuilt-v%s.tar.gz" % VERSION))


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2
    output = _resolve_output(args)
    try:
        first_bytes, manifest = build_bundle_bytes(
            Path(args.bridges_dir), Path(args.kernel_assets_dir),
            Path(args.python_runtime_dir))
        # Deterministic builds are mandatory: verify two independent builds.
        second_bytes, second_manifest = build_bundle_bytes(
            Path(args.bridges_dir), Path(args.kernel_assets_dir),
            Path(args.python_runtime_dir))
        if second_manifest != manifest:
            raise BuildError("double build produced different manifests")
        if second_bytes != first_bytes:
            raise BuildError(
                "double build is not byte-identical: %s != %s"
                % (sha256_bytes(first_bytes), sha256_bytes(second_bytes)))
        _write_atomic(output, first_bytes)
        written = output.read_bytes()
        if written != first_bytes:
            raise BuildError("written bundle readback mismatch")
        summary = {
            "ok": True,
            "output": str(output.resolve()),
            "bytes": len(written),
            "sha256": sha256_bytes(written),
            "files_count": len(manifest["files"]),
            "components": {
                key: info["file_count"]
                for key, info in sorted(
                    manifest["components"].items())
            },
            "manifest_sha256": sha256_bytes((
                json.dumps(manifest, sort_keys=True, indent=2,
                           ensure_ascii=False) + "\n").encode("utf-8")),
            "double_build_verified": True,
        }
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0
    except (BuildError, OSError, ValueError, tarfile.TarError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
