#!/usr/bin/env python3
"""One-click PC deployer for a fresh vivo Pad6 Pro (SM8850).

The helper uses only the user's existing legitimate ADB + root environment.
It never unlocks a bootloader, flashes a partition, disables SELinux or runs
a privilege-escalation exploit.

Flow on a blank, matching device:
  1. Verify ADB, model (PA2671 / DPD2540), kernel prefix (6.12.58), root and
     Stock invariants (green / locked=1 / Enforcing / panic_on_oops=1).
  2. Push tools/blob_extractor/extract_device_blobs.sh and extract hardware
     topology + firmware manifest read-only on the device.
  3. Deploy the complete controller code tree (core/profile.py,
      core/orchestrator/* and devices/vivo-pad6-pro-sm8850/{device.yaml,
      kgsl_dtb.py,ledger_parser.py}) into
      /data/adb/vivo-native/controller/.
  4. Deploy the complete local No-PC runtime from
      devices/vivo-pad6-pro-sm8850/runtime/ into
      /data/adb/vivo-native/controller/ and install executable
      /data/adb/vivo-native/bin/vivo-nopc-boot (chmod 0755).
  5. Generate and install executable /data/adb/vivo-native/bin/bml-boot
      (prefers /data/adb/vivo-native/bin/python or /usr/bin/python3 to run
      core.orchestrator.runner; supports an installed complete local runtime
      at /data/adb/vivo-native/bin/vivo-nopc-boot).
  6. Install and syntax-check /sdcard/boot-linux.sh and
      /data/adb/vivo-native/boot-linux.sh (kernel wakelock + setsid).
  7. With --rootfs <kde-rootfs.img>: compute SHA-256, stage under
      /data/local/tmp, install it to the persistent rootfs path and verify the
      remote digest.
  8. With --package <release.tar>: push, verify SHA-256, check that the device
      has an executable Python runtime and the complete local backend, then
      run --provision-carrier and fail-closed four-gate --stage-only checks.
      Missing device runtimes fail with an actionable error, never silently.

Usage:
    python3 devices/vivo-pad6-pro-sm8850/deploy-from-pc.py --dry-run
    python3 devices/vivo-pad6-pro-sm8850/deploy-from-pc.py --package /path/to/release.tar
    python3 devices/vivo-pad6-pro-sm8850/deploy-from-pc.py --rootfs /path/to/kde-rootfs.img
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import importlib.util
import json
import os
import posixpath
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

REPO_ROOT = Path(__file__).resolve().parents[2]
DEVICE_DIR = Path(__file__).resolve().parent
DEVICE_ID = "vivo-pad6-pro-sm8850"
PROFILE_PATH = DEVICE_DIR / "device.yaml"
KGSL_PATH = DEVICE_DIR / "kgsl_dtb.py"
LEDGER_PATH = DEVICE_DIR / "ledger_parser.py"
BLOB_EXTRACTOR = REPO_ROOT / "tools" / "blob_extractor" / "extract_device_blobs.sh"
BOOT_SCRIPT = DEVICE_DIR / "boot-linux.sh"
RUNTIME_DIR = DEVICE_DIR / "runtime"
RUNTIME_ENTRY = RUNTIME_DIR / "vivo-nopc-boot"

# On-device deployment layout (separate from the profile receipt state root).
DEVICE_ROOT = "/data/adb/vivo-native"
CONTROLLER_DIR = DEVICE_ROOT + "/controller"
BIN_DIR = DEVICE_ROOT + "/bin"
BML_BOOT = BIN_DIR + "/bml-boot"
LOCAL_RUNTIME = BIN_DIR + "/vivo-nopc-boot"
PYTHON_RUNTIME_DIR = DEVICE_ROOT + "/runtime"
PYTHON_WRAPPER = BIN_DIR + "/python"
DEVICE_PYTHON_CANDIDATES = (BIN_DIR + "/python", "/usr/bin/python3")
BLOB_OUTPUT_DIR = DEVICE_ROOT + "/device-blobs"
RELEASES_DIR = DEVICE_ROOT + "/releases/current"
PACKAGE_DIR = RELEASES_DIR + "/package"
PREPARE_REPORT = RELEASES_DIR + "/prepare-report.json"
DEVICE_PROFILE_REMOTE = CONTROLLER_DIR + "/devices/" + DEVICE_ID + "/device.yaml"
BOOT_SCRIPT_PATHS = ("/sdcard/boot-linux.sh", DEVICE_ROOT + "/boot-linux.sh")
DEFAULT_KERNEL_PREFIX = "6.12.58"
ROOTFS_TARGET = "/data/gsi/baremetal-linux/kde-rootfs.img"
M3_METADATA_DIR = RELEASES_DIR + "/assets"
M3_CARRIER_PATH = "/data/gsi/baremetal-linux/kde-rootfs.img"
DEFAULT_M3_IMAGE_SIZE = 16 * 1024 ** 3
M3_METADATA_FILES = ("manifest.json", "bounded-view.json", "m3-verify.json")
PYTHON_RUNTIME_ARCHIVE_SUFFIXES = (
    ".tar.gz", ".tgz", ".tar.xz", ".txz", ".tar",
)
PYTHON_RUNTIME_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
ELF_AARCH64_MACHINE = 183

if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
try:
    from core.profile import load_profile
except ImportError:  # pragma: no cover
    load_profile = None


def load_device_profile():
    if load_profile is not None and PROFILE_PATH.is_file():
        return load_profile(PROFILE_PATH)
    return None


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def boot_sha16_from_id(boot_id: str) -> str:
    """Hash a stripped boot_id exactly like core.orchestrator.preflight."""
    if not isinstance(boot_id, str):
        return ""
    value = boot_id.strip()
    if not value:
        return ""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def run_adb(args: list[str], serial: str | None = None,
            timeout: int = 120) -> tuple[int, str, str]:
    cmd = ["adb"]
    if serial:
        cmd += ["-s", serial]
    cmd += args
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return proc.returncode, proc.stdout, proc.stderr


def adb_root(shell_cmd: str, serial: str | None = None,
             timeout: int = 120) -> tuple[int, str, str]:
    """Run a device shell command through the user's existing su -W shell."""
    escaped = shell_cmd.replace("'", "'\\''")
    return run_adb(["shell", f"su -W -c '{escaped}'"], serial=serial,
                   timeout=timeout)


def adb_shell(shell_cmd: str, serial: str | None = None,
              timeout: int = 120, root: bool = True) -> tuple[int, str, str]:
    """Run a local shell command using the user's existing su if requested."""
    if root:
        return adb_root(shell_cmd, serial=serial, timeout=timeout)
    return run_adb(["shell", shell_cmd], serial=serial, timeout=timeout)


def make_stage_dir(serial: str | None = None,
                   timeout: int = 30) -> tuple[str | None, str]:
    """Create a fresh world-writable ADB staging directory under /data/local/tmp."""
    stage_dir = "/data/local/tmp/bml-stage-" + os.urandom(6).hex()
    rc, _out, err = adb_shell(
        f"mkdir -p {stage_dir}", serial=serial, timeout=timeout, root=False)
    if rc != 0:
        return None, f"mkdir staging dir: {err.strip()[:160]}"
    return stage_dir, "ok"


def cleanup_stage_dir(stage_dir: str | None,
                      serial: str | None = None) -> None:
    if not stage_dir:
        return
    try:
        adb_root(f"rm -rf {stage_dir}", serial=serial, timeout=30)
    except (OSError, subprocess.SubprocessError):
        pass


def controller_source_files() -> list[tuple[Path, str]]:
    """Return (local_path, repository-relative POSIX path) controller files."""
    core_dir = REPO_ROOT / "core"
    orchestrator_dir = core_dir / "orchestrator"
    paths = [core_dir / "__init__.py", core_dir / "profile.py"]
    if orchestrator_dir.is_dir():
        paths.extend(sorted(
            path for path in orchestrator_dir.rglob("*.py")
            if "__pycache__" not in path.parts))
    paths.extend([PROFILE_PATH, KGSL_PATH, LEDGER_PATH])
    unique = []
    seen = set()
    for path in paths:
        key = path.resolve() if path.exists() else path
        if key in seen:
            continue
        seen.add(key)
        unique.append(path)
    result = []
    for path in unique:
        rel = path.relative_to(REPO_ROOT).as_posix()
        result.append((path, rel))
    return result


def runtime_source_files() -> list[tuple[Path, str]]:
    """Return (local_path, runtime-relative POSIX path) files to deploy.

    The executable entry point ``vivo-nopc-boot`` is installed separately at
    ``/data/adb/vivo-native/bin/vivo-nopc-boot``; every other file under
    ``runtime/`` is installed below ``/data/adb/vivo-native/controller/``.
    """
    if not RUNTIME_DIR.is_dir():
        raise FileNotFoundError(f"missing local runtime directory: {RUNTIME_DIR}")
    files = []
    for path in sorted(RUNTIME_DIR.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        rel_path = path.relative_to(RUNTIME_DIR)
        if any(part in ("__pycache__", ".git") for part in rel_path.parts):
            continue
        if path.suffix.lower() in (".pyc", ".pyo"):
            continue
        rel = rel_path.as_posix()
        if rel == "vivo-nopc-boot":
            continue
        files.append((path, rel))
    return files


class PythonRuntimeError(RuntimeError):
    """Fail-closed error while validating/provisioning the ARM64 runtime."""


def _normalize_archive_name(name: str) -> str | None:
    """Return a safe relative POSIX path or ``None`` for the root entry."""
    if not isinstance(name, str) or "\x00" in name:
        raise PythonRuntimeError("invalid archive member name")
    text = name.replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    if text in ("", "."):
        return None
    if text.startswith("/"):
        raise PythonRuntimeError("absolute archive member path rejected")
    normalized = posixpath.normpath(text)
    if normalized in (".", ""):
        return None
    if normalized.startswith("../") or normalized == "..":
        raise PythonRuntimeError("archive member path traversal rejected")
    if normalized.startswith("/"):
        raise PythonRuntimeError("absolute archive member path rejected")
    for part in PurePosixPath(normalized).parts:
        if part in ("", "..") or ":" in part:
            raise PythonRuntimeError("unsafe archive member path component")
    return normalized


def _validate_elf_header_bytes(data: bytes, label: str) -> dict:
    """Validate the complete 64-byte ELF64 AArch64 header fields."""
    if len(data) < 64:
        raise PythonRuntimeError(f"{label}: truncated ELF header")
    if data[:4] != b"\x7fELF":
        raise PythonRuntimeError(f"{label}: missing ELF magic")
    if data[4] != 2:
        raise PythonRuntimeError(f"{label}: ELF class is not 64-bit")
    if data[5] != 1:
        raise PythonRuntimeError(f"{label}: ELF byte order is not little-endian")
    elf_type = int.from_bytes(data[16:18], "little")
    if elf_type not in (2, 3):
        raise PythonRuntimeError(
            f"{label}: ELF e_type={elf_type} is not ET_EXEC(2) or ET_DYN(3)")
    machine = int.from_bytes(data[18:20], "little")
    if machine != ELF_AARCH64_MACHINE:
        raise PythonRuntimeError(
            f"{label}: ELF e_machine={machine} is not AArch64 "
            f"(EM_AARCH64={ELF_AARCH64_MACHINE})")
    ehsize = int.from_bytes(data[52:54], "little")
    if ehsize != 64:
        raise PythonRuntimeError(
            f"{label}: ELF e_ehsize={ehsize} is not 64")
    return {"elf_type": elf_type, "e_machine": machine}


def _inspect_elf_file(path: Path, label: str) -> dict:
    with path.open("rb") as handle:
        header = handle.read(64)
        info = _validate_elf_header_bytes(header, label)
        has_interp = False
        if len(header) >= 64:
            phoff = int.from_bytes(header[32:40], "little")
            phentsize = int.from_bytes(header[54:56], "little")
            phnum = int.from_bytes(header[56:58], "little")
            table_size = phnum * phentsize
            if (phoff > 0 and phnum > 0 and phentsize >= 4
                    and table_size <= 1024 * 1024):
                handle.seek(phoff)
                table = handle.read(table_size)
                for index in range(len(table) // phentsize):
                    start = index * phentsize
                    p_type = int.from_bytes(table[start:start + 4], "little")
                    if p_type == 3:  # PT_INTERP
                        has_interp = True
                        break
        info["has_interp"] = has_interp
        info["size"] = path.stat().st_size
        return info


def _runtime_tree_rel_files(root: Path) -> list[str]:
    files = []
    for path in sorted(root.rglob("*")):
        if path.is_file() and not path.is_symlink():
            files.append(path.relative_to(root).as_posix())
    return files


def _runtime_interpreter_candidates(rel_files: list[str]) -> list[str]:
    present = set(rel_files)
    ordered = []
    for preferred in (
            "bin/python3", "bin/python",
            "usr/bin/python3", "usr/bin/python"):
        if preferred in present:
            ordered.append(preferred)
    version_re = re.compile(r"^(?:usr/)?bin/python3(?:\.[0-9]+)?$")
    for rel in sorted(present):
        if rel not in ordered and version_re.match(rel):
            ordered.append(rel)
    return ordered


def _runtime_layout_present(root: Path) -> bool:
    if not root.is_dir():
        return False
    return bool(_runtime_interpreter_candidates(_runtime_tree_rel_files(root)))


def _find_runtime_root(base: Path) -> Path:
    if _runtime_layout_present(base):
        return base
    candidates = [child for child in sorted(base.iterdir())
                  if child.is_dir() and _runtime_layout_present(child)]
    if len(candidates) == 1:
        return candidates[0]
    if len(candidates) > 1:
        raise PythonRuntimeError(
            "ambiguous Python runtime archive: multiple top-level layouts")
    raise PythonRuntimeError(
        "Python runtime layout missing bin/python3 or bin/python "
        "(or usr/bin/python3)")


def _copy_runtime_directory(source: Path, destination: Path) -> None:
    root = source.resolve()
    for dirpath, dirnames, filenames in os.walk(str(root), followlinks=False):
        dirnames.sort()
        filenames.sort()
        current = Path(dirpath)
        for dirname in list(dirnames):
            candidate = current / dirname
            if candidate.is_symlink():
                raise PythonRuntimeError(
                    "unsupported directory symlink in Python runtime: "
                    + candidate.relative_to(root).as_posix())
        for filename in filenames:
            path = current / filename
            rel = path.relative_to(root).as_posix()
            if path.is_symlink():
                try:
                    target = path.resolve(strict=True)
                except OSError as exc:
                    raise PythonRuntimeError(
                        f"broken symlink in Python runtime: {rel}") from exc
                try:
                    target.relative_to(root)
                except ValueError as exc:
                    raise PythonRuntimeError(
                        f"symlink escapes Python runtime: {rel}") from exc
                if not target.is_file():
                    raise PythonRuntimeError(
                        f"symlink does not target a regular file: {rel}")
                source_file = target
            elif path.is_file():
                source_file = path
            else:
                continue
            target_path = destination / rel
            target_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(str(source_file), str(target_path))


def _extract_runtime_archive(source: Path, destination: Path,
                             archive_prefix: str = "") -> None:
    prefix = ""
    if archive_prefix:
        prefix = _normalize_archive_name(archive_prefix) or ""
        if prefix and not prefix.endswith("/"):
            prefix += "/"
    try:
        archive = tarfile.open(str(source), "r:*")
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise PythonRuntimeError(
            f"cannot open Python runtime archive: {exc}") from exc
    with archive:
        regular = {}
        links = {}
        for member in archive.getmembers():
            name = _normalize_archive_name(member.name)
            if name is None:
                continue
            if member.isdir():
                continue
            if prefix:
                if not name.startswith(prefix):
                    continue
                name = name[len(prefix):]
                if not name:
                    continue
            if member.isreg():
                if name in regular or name in links:
                    raise PythonRuntimeError(
                        "duplicate archive member: " + name)
                regular[name] = member
            elif member.issym():
                linkname = member.linkname.replace("\\", "/")
                if linkname.startswith("/"):
                    raise PythonRuntimeError(
                        "absolute symlink rejected in Python runtime archive")
                joined = posixpath.join(
                    posixpath.dirname(member.name.replace("\\", "/")),
                    linkname)
                try:
                    target = _normalize_archive_name(joined)
                except PythonRuntimeError as exc:
                    raise PythonRuntimeError(
                        "unsafe symlink target in Python runtime archive: "
                        + name) from exc
                if target is None:
                    raise PythonRuntimeError(
                        "invalid symlink target in Python runtime archive")
                if prefix:
                    if not target.startswith(prefix):
                        raise PythonRuntimeError(
                            "symlink escapes Python runtime prefix: " + name)
                    target = target[len(prefix):]
                links[name] = target
            elif member.islnk():
                target = _normalize_archive_name(member.linkname)
                if target is None:
                    raise PythonRuntimeError(
                        "invalid hardlink target in Python runtime archive")
                if prefix:
                    if not target.startswith(prefix):
                        raise PythonRuntimeError(
                            "hardlink escapes Python runtime prefix: " + name)
                    target = target[len(prefix):]
                links[name] = target
            else:
                raise PythonRuntimeError(
                    "unsupported archive member type: " + name)
        for rel, member in regular.items():
            handle = archive.extractfile(member)
            if handle is None:
                raise PythonRuntimeError(
                    "cannot read archive member: " + rel)
            target_path = destination / rel
            target_path.parent.mkdir(parents=True, exist_ok=True)
            with handle, target_path.open("wb") as out:
                while True:
                    chunk = handle.read(1024 * 1024)
                    if not chunk:
                        break
                    out.write(chunk)
        for rel, target in links.items():
            seen = {rel}
            current = target
            for _ in range(20):
                if current in regular:
                    break
                if current in links and current not in seen:
                    seen.add(current)
                    current = links[current]
                    continue
                raise PythonRuntimeError(
                    "unresolved symlink/hardlink in Python runtime archive: "
                    + rel)
            source_path = destination / current
            target_path = destination / rel
            target_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(str(source_path), str(target_path))


def _inspect_runtime_tree(root: Path) -> dict:
    rel_files = _runtime_tree_rel_files(root)
    candidates = _runtime_interpreter_candidates(rel_files)
    if not candidates:
        raise PythonRuntimeError(
            "Python runtime layout missing bin/python3 or bin/python "
            "(or usr/bin/python3)")
    interpreter_rel = candidates[0]
    interpreter_info = _inspect_elf_file(
        root / interpreter_rel, "python runtime " + interpreter_rel)
    files = []
    for rel in rel_files:
        path = root / rel
        size = path.stat().st_size
        with path.open("rb") as handle:
            magic = handle.read(4)
        if magic == b"\x7fELF":
            _inspect_elf_file(path, "python runtime " + rel)
        files.append({"rel": rel, "size": size})
    prefix_rel = "usr" if interpreter_rel.startswith("usr/bin/") else ""
    loader_rel = None
    for candidate in (
            "lib/ld-musl-aarch64.so.1",
            "usr/lib/ld-musl-aarch64.so.1"):
        if candidate in rel_files:
            loader_rel = candidate
            break
    uses_loader = bool(loader_rel and interpreter_info.get("has_interp"))
    return {
        "interpreter_rel": interpreter_rel,
        "prefix_rel": prefix_rel,
        "pythonhome_rel": prefix_rel,
        "loader_rel": loader_rel,
        "uses_musl_loader": uses_loader,
        "interpreter_elf": {
            "class_bits": 64,
            "byte_order": "little",
            "e_machine": interpreter_info["e_machine"],
            "has_interp": interpreter_info.get("has_interp", False),
        },
        "files": files,
        "file_count": len(files),
        "total_bytes": sum(item["size"] for item in files),
    }


@contextlib.contextmanager
def _materialized_python_runtime(source: Path,
                                 expected_sha256: str | None = None,
                                 archive_prefix: str = "",
                                 source_label: str | None = None):
    source = Path(source)
    label = source_label or str(source)
    expected = None
    if expected_sha256 is not None:
        if not isinstance(expected_sha256, str) or not \
                PYTHON_RUNTIME_HEX64_RE.match(expected_sha256):
            raise PythonRuntimeError(
                "--python-runtime-sha256 must be 64 hex digits")
        expected = expected_sha256.lower()
    if not source.exists():
        raise PythonRuntimeError(
            f"Python runtime source not found: {label}")
    if source.is_dir():
        if expected is not None:
            raise PythonRuntimeError(
                "--python-runtime-sha256 is only supported for a single "
                "archive file, not a directory")
        source_kind = "directory"
        source_sha = None
    elif source.is_file():
        if not source.name.lower().endswith(PYTHON_RUNTIME_ARCHIVE_SUFFIXES):
            raise PythonRuntimeError(
                "unsupported Python runtime archive type; expected one of "
                + ", ".join(PYTHON_RUNTIME_ARCHIVE_SUFFIXES))
        source_kind = "archive"
        source_sha = sha256_file(source)
        if expected is not None and source_sha != expected:
            raise PythonRuntimeError(
                "Python runtime SHA-256 mismatch: "
                f"expected={expected} actual={source_sha}")
    else:
        raise PythonRuntimeError(
            f"Python runtime source is not a directory or archive: {label}")
    with tempfile.TemporaryDirectory(prefix="bml-python-runtime-") as temp:
        base = Path(temp) / "tree"
        base.mkdir()
        if source.is_dir():
            _copy_runtime_directory(source, base)
        else:
            _extract_runtime_archive(source, base, archive_prefix=archive_prefix)
        root = _find_runtime_root(base)
        info = _inspect_runtime_tree(root)
        info.update({
            "source": label,
            "source_kind": source_kind,
            "source_sha256": source_sha,
            "archive_prefix": archive_prefix or None,
            "materialized_root": root,
        })
        yield info


def inspect_python_runtime_source(source: Path, expected_sha256: str | None = None,
                                  archive_prefix: str = "",
                                  source_label: str | None = None) -> dict:
    with _materialized_python_runtime(
            source, expected_sha256=expected_sha256,
            archive_prefix=archive_prefix,
            source_label=source_label) as info:
        return {key: value for key, value in info.items()
                if key != "materialized_root"}


def detect_package_python_runtime(package_path: Path) -> dict | None:
    """Locate an optional open-source ARM64 Python runtime inside --package."""
    path = Path(package_path)
    if not path.is_file():
        return None
    try:
        archive = tarfile.open(str(path), "r:*")
    except (tarfile.TarError, OSError, EOFError):
        return None
    with archive:
        members = {}
        for member in archive.getmembers():
            try:
                name = _normalize_archive_name(member.name)
            except PythonRuntimeError:
                continue
            if name is None:
                continue
            members[name] = member
        prefix = "runtime/"
        stripped = {}
        for name, member in members.items():
            if name.startswith(prefix):
                stripped[name[len(prefix):]] = (name, member)
        candidates = _runtime_interpreter_candidates(list(stripped))
        if not candidates:
            return None
        interpreter_rel = candidates[0]
        full_name, member = stripped[interpreter_rel]
        seen = set()
        while not member.isreg():
            if len(seen) > 20 or full_name in seen:
                raise PythonRuntimeError(
                    "unresolvable embedded Python interpreter link: "
                    + interpreter_rel)
            seen.add(full_name)
            if member.issym():
                target = _normalize_archive_name(posixpath.join(
                    posixpath.dirname(full_name),
                    member.linkname.replace("\\", "/")))
            elif member.islnk():
                target = _normalize_archive_name(member.linkname)
            else:
                raise PythonRuntimeError(
                    "embedded Python interpreter is not a regular file: "
                    + interpreter_rel)
            if target is None or target not in members:
                raise PythonRuntimeError(
                    "embedded Python interpreter link target missing: "
                    + interpreter_rel)
            full_name, member = target, members[target]
        handle = archive.extractfile(member)
        if handle is None:
            raise PythonRuntimeError(
                "cannot read embedded Python interpreter: " + interpreter_rel)
        with handle:
            header = handle.read(64)
        _validate_elf_header_bytes(
            header, "package runtime " + interpreter_rel)
        return {
            "archive_prefix": prefix,
            "interpreter_rel": interpreter_rel,
            "package_member": full_name,
        }


def build_python_runtime_wrapper(constants, interpreter_rel: str,
                                 prefix_rel: str, loader_rel: str | None,
                                 uses_loader: bool) -> str:
    runtime_remote = constants.get("python_runtime_dir", PYTHON_RUNTIME_DIR)
    prefix = runtime_remote + ("/" + prefix_rel if prefix_rel else "")
    interpreter = runtime_remote + "/" + interpreter_rel
    lines = [
        "#!/system/bin/sh",
        "# Generated by devices/vivo-pad6-pro-sm8850/deploy-from-pc.py.",
        "# Open-source ARM64 Python 3 runtime wrapper (no downloads, no",
        "# credentials, no privilege escalation).",
        "set -eu",
        f'RUNTIME="{runtime_remote}"',
        f'PREFIX="{prefix}"',
        f'PY="{interpreter}"',
        'export PYTHONHOME="$PREFIX"',
        "export PYTHONDONTWRITEBYTECODE=1",
        '_LIBPATH="$PREFIX/lib:$RUNTIME/lib"',
        'if [ -d "$PREFIX/lib64" ]; then _LIBPATH="$PREFIX/lib64:$_LIBPATH"; fi',
        'export LD_LIBRARY_PATH="$_LIBPATH${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"',
        'if [ -z "${PYTHONPATH:-}" ]; then',
        '    _PP=""',
        '    for _p in "$PREFIX"/lib/python3*.zip "$PREFIX"/lib/python3.*/lib-dynload; do',
        '        [ -e "$_p" ] || continue',
        '        _PP="${_PP:+$_PP:}$_p"',
        "    done",
        '    [ -z "$_PP" ] || export PYTHONPATH="$_PP"',
        "fi",
    ]
    if uses_loader and loader_rel:
        lines.extend([
            f'LOADER="{runtime_remote}/{loader_rel}"',
            'if [ -x "$LOADER" ]; then',
            '    exec "$LOADER" --library-path "$LD_LIBRARY_PATH" "$PY" "$@"',
            "fi",
        ])
    lines.append('exec "$PY" "$@"')
    return "\n".join(lines) + "\n"


def provision_python_runtime(constants, source: Path,
                             expected_sha256: str | None,
                             serial: str | None,
                             archive_prefix: str = "",
                             source_label: str | None = None) -> tuple[bool, str]:
    """Validate, stage and install an open-source ARM64 Python 3 runtime."""
    runtime_remote = constants.get("python_runtime_dir", PYTHON_RUNTIME_DIR)
    wrapper_remote = constants.get("python_wrapper", PYTHON_WRAPPER)
    try:
        context = _materialized_python_runtime(
            source, expected_sha256=expected_sha256,
            archive_prefix=archive_prefix, source_label=source_label)
        with context as info:
            root = info["materialized_root"]
            files = info["files"]
            interpreter_rel = info["interpreter_rel"]
            prefix_rel = info["prefix_rel"]
            loader_rel = info["loader_rel"]
            uses_loader = info["uses_musl_loader"]
            wrapper = build_python_runtime_wrapper(
                constants, interpreter_rel, prefix_rel, loader_rel,
                uses_loader)
            stage_dir, message = make_stage_dir(serial)
            if stage_dir is None:
                return False, message
            try:
                stage_rt = stage_dir + "/runtime"
                stage_wrapper = stage_dir + "/bin/python"
                stage_dirs = {stage_rt, stage_dir + "/bin"}
                target_dirs = {runtime_remote, constants["bin_dir"]}
                for item in files:
                    rel = item["rel"]
                    stage_path = stage_rt + "/" + rel
                    target_path = runtime_remote + "/" + rel
                    stage_dirs.add(stage_path.rsplit("/", 1)[0])
                    target_dirs.add(target_path.rsplit("/", 1)[0])
                rc, _out, err = adb_shell(
                    "mkdir -p " + " ".join(sorted(stage_dirs)),
                    serial=serial, timeout=60, root=False)
                if rc != 0:
                    return False, (
                        "mkdir python runtime staging tree: "
                        + err.strip()[:160])
                for item in files:
                    rel = item["rel"]
                    rc, _out, err = run_adb(
                        ["push", str(root / rel), stage_rt + "/" + rel],
                        serial=serial, timeout=300)
                    if rc != 0:
                        return False, (
                            f"push python runtime {rel}: "
                            + err.strip()[:160])
                with tempfile.TemporaryDirectory(prefix="bml-py-wrapper-") as tmp:
                    local_wrapper = Path(tmp) / "python"
                    local_wrapper.write_bytes(wrapper.encode("utf-8"))
                    rc, _out, err = run_adb(
                        ["push", str(local_wrapper), stage_wrapper],
                        serial=serial, timeout=60)
                    if rc != 0:
                        return False, (
                            "push python wrapper: " + err.strip()[:160])
                mkdir_cmd = "mkdir -p " + " ".join(sorted(target_dirs))
                rc, _out, err = adb_root(
                    mkdir_cmd, serial=serial, timeout=120)
                if rc != 0:
                    return False, (
                        "mkdir python runtime target: "
                        + err.strip()[:160])
                segments = []
                for item in files:
                    rel = item["rel"]
                    segments.append(
                        f"cp {stage_rt}/{rel} {runtime_remote}/{rel}")
                segments.append(
                    f"chmod 0755 {runtime_remote}/{interpreter_rel}")
                if loader_rel:
                    segments.append(
                        f"chmod 0755 {runtime_remote}/{loader_rel}")
                segments.append(
                    f"cp {stage_wrapper} {wrapper_remote}")
                segments.append(f"chmod 0755 {wrapper_remote}")
                segments.append(f"/system/bin/sh -n {wrapper_remote}")
                batch = []
                batch_len = 0
                for segment in segments:
                    if batch and batch_len + len(segment) + 4 > 24000:
                        rc, _out, err = adb_root(
                            " && ".join(batch), serial=serial, timeout=300)
                        if rc != 0:
                            return False, (
                                "install python runtime: "
                                + err.strip()[:160])
                        batch = []
                        batch_len = 0
                    batch.append(segment)
                    batch_len += len(segment) + 4
                if batch:
                    rc, _out, err = adb_root(
                        " && ".join(batch), serial=serial, timeout=300)
                    if rc != 0:
                        return False, (
                            "install python runtime: " + err.strip()[:160])
            finally:
                cleanup_stage_dir(stage_dir, serial)
        rc, out, err = adb_shell(
            f"{wrapper_remote} --version", serial=serial, timeout=60)
        combined = (out or "") + (err or "")
        if rc != 0 or not re.search(r"Python\s+3\.", combined):
            return False, (
                "python runtime smoke check failed: "
                f"rc={rc} output={(combined.strip()[:160] or '<empty>')}")
        version_line = next(
            (line.strip() for line in combined.splitlines()
             if "Python" in line), "Python 3")
        return True, (
            f"{len(files)} files -> {runtime_remote}, "
            f"wrapper={wrapper_remote}, smoke={version_line}")
    except (PythonRuntimeError, OSError, ValueError, tarfile.TarError) as exc:
        return False, str(exc)


def python_runtime_usage_hint() -> str:
    """Return an actionable, privacy-free open-source runtime acquisition hint."""
    return (
        "Use an open-source ARM64 Python 3 build such as "
        "python-build-standalone (aarch64 musl/static) or an Alpine aarch64 "
        "Python 3 package, verify its SHA-256 locally, and pass it with "
        "--python-runtime <dir|tar.gz|tar.xz|tar> "
        "[--python-runtime-sha256 <64-hex>].")


def device_constants(profile):
    if profile is None:
        profile_state_root = "/data/adb/baremetal-linux"
        models = ["PA2671", "DPD2540"]
        kernel = ""
    else:
        profile_state_root = profile.require("orchestrator.state_root")
        models = list(profile.model_ids)
        kernel = profile.require("orchestrator.kgsl.expected_kernel")
    kernel_prefix = DEFAULT_KERNEL_PREFIX
    if kernel:
        parts = kernel.split("-", 1)[0].split(".")
        if len(parts) >= 3:
            kernel_prefix = ".".join(parts[:3])
    return {
        "state_root": DEVICE_ROOT,
        "profile_state_root": profile_state_root,
        "device_root": DEVICE_ROOT,
        "controller_dir": CONTROLLER_DIR,
        "runtime_dir": RUNTIME_DIR,
        "runtime_entry_local": RUNTIME_ENTRY,
        "runtime_entry_remote": LOCAL_RUNTIME,
        "bin_dir": BIN_DIR,
        "bml_boot": BML_BOOT,
        "local_runtime": LOCAL_RUNTIME,
        "python_runtime_dir": PYTHON_RUNTIME_DIR,
        "python_wrapper": PYTHON_WRAPPER,
        "m3_metadata_dir": M3_METADATA_DIR,
        "m3_carrier": M3_CARRIER_PATH,
        "rootfs_target": ROOTFS_TARGET,
        "device_python_candidates": list(DEVICE_PYTHON_CANDIDATES),
        "device_profile": DEVICE_PROFILE_REMOTE,
        "boot_scripts": list(BOOT_SCRIPT_PATHS),
        "blob_output": BLOB_OUTPUT_DIR,
        "releases_dir": RELEASES_DIR,
        "package_dir": PACKAGE_DIR,
        "prepare_report": PREPARE_REPORT,
        "models": models,
        "kernel": kernel,
        "kernel_prefix": kernel_prefix,
        "stage_entry": BML_BOOT,
    }


def check_adb_available(serial: str | None = None) -> tuple[bool, str]:
    """Verify that the adb executable itself is callable."""
    try:
        rc, out, err = run_adb(["version"], serial=None, timeout=20)
    except FileNotFoundError:
        return False, "adb executable not found in PATH"
    except subprocess.TimeoutExpired:
        return False, "adb version timed out"
    except OSError as exc:
        return False, f"adb executable failed: {type(exc).__name__}: {exc}"
    if rc != 0:
        detail = (err or out or "").strip()[:200]
        return False, f"adb version failed rc={rc}: {detail}"
    first = (out or "").strip().splitlines()
    return True, (first[0].strip() if first else "adb available")


def check_device_invariants(constants, serial: str | None = None) -> dict:
    cmd = (
        "echo MODEL=$(getprop ro.product.model);"
        "echo DEVICE=$(getprop ro.product.device);"
        "echo KERNEL=$(uname -r);"
        "echo VBOOT=$(getprop ro.boot.verifiedbootstate);"
        "echo LOCKED=$(getprop ro.boot.flash.locked);"
        "echo SELINUX=$(getenforce);"
        "echo OOPS=$(cat /proc/sys/kernel/panic_on_oops);"
        "echo UID=$(id -u)"
    )
    try:
        rc, out, err = adb_shell(cmd, serial=serial, timeout=20)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("root shell check timed out") from exc
    if rc != 0:
        raise RuntimeError(
            "root shell check failed (ensure USB debugging and your existing "
            f"user-owned su are active): rc={rc} err={err.strip()[:200]}")
    values = {}
    for line in out.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    errors = []
    if values.get("UID") != "0":
        errors.append(f"uid_not_root:{values.get('UID')}")
    model = values.get("MODEL")
    device = values.get("DEVICE")
    if model not in constants["models"] or device not in constants["models"]:
        errors.append(f"unexpected_model:{model}/{device}")
    kernel = values.get("KERNEL", "")
    if constants["kernel_prefix"] and not kernel.startswith(
            constants["kernel_prefix"]):
        errors.append(f"kernel_mismatch:{kernel}")
    if values.get("VBOOT") != "green":
        errors.append(f"verified_boot_not_green:{values.get('VBOOT')}")
    if values.get("LOCKED") != "1":
        errors.append(f"bootloader_not_locked:{values.get('LOCKED')}")
    if values.get("SELINUX") != "Enforcing":
        errors.append(f"selinux_not_enforcing:{values.get('SELINUX')}")
    if values.get("OOPS") != "1":
        errors.append(f"panic_on_oops_not_1:{values.get('OOPS')}")
    return {"ok": not errors, "errors": errors, "facts": values}


def build_bml_boot_script(constants=None) -> str:
    """Generate the on-device bml-boot wrapper (LF-only POSIX shell)."""
    constants = constants or device_constants(load_device_profile())
    root = constants.get("device_root", DEVICE_ROOT)
    controller = constants.get("controller_dir", CONTROLLER_DIR)
    profile_remote = constants.get("device_profile", DEVICE_PROFILE_REMOTE)
    dev_py = DEVICE_PYTHON_CANDIDATES[0]
    sys_py = DEVICE_PYTHON_CANDIDATES[1]
    local_runtime = constants.get("local_runtime", LOCAL_RUNTIME)
    return (
        "#!/system/bin/sh\n"
        "# Generated by devices/vivo-pad6-pro-sm8850/deploy-from-pc.py.\n"
        "# Staged controller entry. Uses only the user's existing root shell;\n"
        "# no flashing, no unlock, no SELinux change, no privilege escalation.\n"
        "set -eu\n"
        f'ROOT="{root}"\n'
        f'CONTROLLER="{controller}"\n'
        f'PROFILE="{profile_remote}"\n'
        f'DEV_PY="{dev_py}"\n'
        f'SYS_PY="{sys_py}"\n'
        f'LOCAL_RUNTIME="{local_runtime}"\n'
        "MODE_PROVISION=0\n"
        "MODE_STAGE_ONLY=0\n"
        "PREPARE_REPORT_ARG=\"\"\n"
        "EXPECT_REPORT=0\n"
        'for arg in "$@"; do\n'
        '    if [ "$EXPECT_REPORT" = "1" ]; then\n'
        '        PREPARE_REPORT_ARG="$arg"\n'
        "        EXPECT_REPORT=0\n"
        "        continue\n"
        "    fi\n"
        '    if [ "$arg" = "--provision-carrier" ]; then\n'
        "        MODE_PROVISION=1\n"
        "    fi\n"
        '    if [ "$arg" = "--stage-only" ]; then\n'
        "        MODE_STAGE_ONLY=1\n"
        "    fi\n"
        '    if [ "$arg" = "--prepare-report" ]; then\n'
        "        EXPECT_REPORT=1\n"
        "    fi\n"
        "done\n"
        'if [ "$MODE_PROVISION" = "1" ]; then\n'
        '    if [ -x "$LOCAL_RUNTIME" ]; then\n'
        '        exec "$LOCAL_RUNTIME" "$@"\n'
        "    fi\n"
        '    echo "bml-boot: --provision-carrier requires the complete local '
        f'backend at $LOCAL_RUNTIME" >&2\n'
        '    echo "bml-boot: install the device-built runtime executable '
        '(chmod 0755) and retry" >&2\n'
        "    exit 3\n"
        "fi\n"
        'if [ "$MODE_STAGE_ONLY" = "1" ] && [ -x "$LOCAL_RUNTIME" ]; then\n'
        '    if [ -z "$PREPARE_REPORT_ARG" ] || [ ! -f "$PREPARE_REPORT_ARG" ]; then\n'
        '        exec "$LOCAL_RUNTIME" --stage-only\n'
        "    fi\n"
        "fi\n"
        'if [ -x "$DEV_PY" ]; then\n'
        '    PY="$DEV_PY"\n'
        'elif [ -x "$SYS_PY" ]; then\n'
        '    PY="$SYS_PY"\n'
        "else\n"
        '    PY=""\n'
        "fi\n"
        'if [ -n "$PY" ]; then\n'
        '    BML_PROFILE="${BML_PROFILE:-$PROFILE}"\n'
        "    export BML_PROFILE\n"
        '    PYTHONPATH="$CONTROLLER${PYTHONPATH:+:$PYTHONPATH}"\n'
        "    export PYTHONPATH\n"
        '    exec "$PY" -B -m core.orchestrator.runner "$@"\n'
        "fi\n"
        'if [ -x "$LOCAL_RUNTIME" ]; then\n'
        '    exec "$LOCAL_RUNTIME" "$@"\n'
        "fi\n"
        'echo "bml-boot: no executable Python runtime at $DEV_PY or '
        f'$SYS_PY" >&2\n'
        'echo "bml-boot: install Python 3 there, or install the complete local '
        f'runtime at $LOCAL_RUNTIME" >&2\n'
        "exit 3\n"
    )


def build_deploy_plan(profile, package: Path | None, skip_blobs: bool,
                      dry_run: bool, rootfs: Path | None = None,
                      python_runtime: Path | None = None,
                      python_runtime_sha256: str | None = None,
                      init_m3: bool = False,
                      m3_carrier_file: Path | None = None,
                      m3_image_size: int = DEFAULT_M3_IMAGE_SIZE,
                      m3_out_dir: Path | None = None) -> dict:
    constants = device_constants(profile)
    controller_entries = controller_source_files()
    missing_local = [str(path) for path, _rel in controller_entries
                     if not path.is_file()]
    if missing_local:
        raise FileNotFoundError(
            "missing local controller files: " + ", ".join(missing_local))
    runtime_entries = runtime_source_files()
    missing_runtime = [str(path) for path, _rel in runtime_entries
                       if not path.is_file()]
    if not RUNTIME_ENTRY.is_file():
        missing_runtime.append(str(RUNTIME_ENTRY))
    if missing_runtime:
        raise FileNotFoundError(
            "missing local runtime files: " + ", ".join(missing_runtime))
    python_runtime_plan = {"enabled": False}
    if python_runtime is not None:
        runtime_info = inspect_python_runtime_source(
            python_runtime, expected_sha256=python_runtime_sha256)
        wrapper = build_python_runtime_wrapper(
            constants, runtime_info["interpreter_rel"],
            runtime_info["prefix_rel"], runtime_info["loader_rel"],
            runtime_info["uses_musl_loader"])
        python_runtime_plan = {
            "enabled": True,
            "source_kind": runtime_info["source_kind"],
            "source": runtime_info["source"],
            "source_sha256": runtime_info["source_sha256"],
            "expected_sha256": (python_runtime_sha256.lower()
                                if python_runtime_sha256 else None),
            "interpreter_rel": runtime_info["interpreter_rel"],
            "interpreter_remote": (
                PYTHON_RUNTIME_DIR + "/"
                + runtime_info["interpreter_rel"]),
            "prefix_rel": runtime_info["prefix_rel"],
            "loader_rel": runtime_info["loader_rel"],
            "uses_musl_loader": runtime_info["uses_musl_loader"],
            "runtime_remote_dir": PYTHON_RUNTIME_DIR,
            "wrapper_remote": constants["python_wrapper"],
            "wrapper_script": wrapper,
            "smoke_test": constants["python_wrapper"] + " --version",
            "file_count": runtime_info["file_count"],
            "total_bytes": runtime_info["total_bytes"],
            "files": runtime_info["files"],
        }
    package_runtime_plan = None
    if python_runtime is None and package is not None:
        package_runtime = detect_package_python_runtime(package)
        if package_runtime is not None:
            package_runtime_plan = {
                "enabled": True,
                "source": str(package),
                "archive_prefix": package_runtime["archive_prefix"],
                "interpreter_rel": package_runtime["interpreter_rel"],
                "package_member": package_runtime["package_member"],
                "runtime_remote_dir": PYTHON_RUNTIME_DIR,
                "wrapper_remote": constants["python_wrapper"],
            }
            python_runtime_plan = package_runtime_plan
    if init_m3:
        if dry_run:
            m3_plan = plan_m3_metadata(
                m3_image_size, m3_carrier_file, m3_out_dir)
        else:
            if m3_carrier_file is not None:
                raise ValueError(
                    "--m3-carrier-file is local host simulation only and "
                    "cannot be used for formal M3 installation; use "
                    "--dry-run for offline planning or omit it to run the "
                    "read-only on-device --device probe")
            image_size = _require_formal_m3_image_size(m3_image_size)
            m3_plan = {
                "enabled": True,
                "mode": "device-readonly",
                "image_size": image_size,
                "carrier": _m3_carrier_path(),
                "carrier_file": None,
                "out_dir": (str(Path(m3_out_dir).resolve())
                            if m3_out_dir else None),
                "remote_dir": M3_METADATA_DIR,
                "files": {
                    name: {
                        "remote": M3_METADATA_DIR + "/" + name,
                    }
                    for name in M3_METADATA_FILES
                },
            }
    else:
        m3_plan = {"enabled": False}
    steps = [
        "verify_adb_and_device_invariants",
        ("extract_readonly_device_blobs" if not skip_blobs
         else "skip_blob_extraction"),
        "deploy_controller_tree",
        "deploy_local_nopc_runtime",
    ]
    if python_runtime is not None:
        steps.append("provision_python_runtime")
    steps.extend([
        "generate_and_install_bml_boot",
        "install_and_syntax_check_boot_linux_sh",
    ])
    if rootfs is not None:
        steps.append("install_kde_rootfs_image")
    if package is not None:
        steps.extend([
            "push_and_verify_release_package",
            "check_device_python_runtime_and_complete_local_backend",
        ])
        if package_runtime_plan is not None:
            steps.append("provision_embedded_package_python_runtime")
    if init_m3:
        steps.append("initialize_and_install_m3_metadata")
    if package is not None:
        steps.extend([
            "provision_carrier",
            "run_four_gate_stage_only",
        ])
    return {
        "device_profile": profile.device_id if profile else DEVICE_ID,
        "soc": (profile.require("device.soc") if profile else "SM8850"),
        "model_ids": constants["models"],
        "kernel_prefix": constants["kernel_prefix"],
        "state_root": constants["state_root"],
        "profile_state_root": constants["profile_state_root"],
        "device_root": constants["device_root"],
        "dry_run": dry_run,
        "device_actions": 0 if dry_run else None,
        "skip_blobs": skip_blobs,
        "boot_script": BOOT_SCRIPT.relative_to(REPO_ROOT).as_posix(),
        "boot_script_paths": constants["boot_scripts"],
        "blob_extractor": BLOB_EXTRACTOR.relative_to(REPO_ROOT).as_posix(),
        "blob_output": constants["blob_output"],
        "controller_dir": constants["controller_dir"],
        "controller_files": [
            {"local": rel, "remote": constants["controller_dir"] + "/" + rel}
            for _path, rel in controller_entries
        ],
        "runtime_dir": constants["runtime_dir"].relative_to(REPO_ROOT).as_posix(),
        "runtime_files": [
            {"local": path.relative_to(REPO_ROOT).as_posix(),
             "remote": constants["controller_dir"] + "/" + rel}
            for path, rel in runtime_entries
        ] + [{
            "local": RUNTIME_ENTRY.relative_to(REPO_ROOT).as_posix(),
            "remote": constants["local_runtime"],
            "mode": "0755",
        }],
        "bml_boot": constants["bml_boot"],
        "bml_boot_script": build_bml_boot_script(constants),
        "device_python_candidates": constants["device_python_candidates"],
        "local_runtime": constants["local_runtime"],
        "python_runtime": python_runtime_plan,
        "m3_metadata": m3_plan,
        "device_profile_path": constants["device_profile"],
        "rootfs": str(rootfs) if rootfs else None,
        "rootfs_sha256": (sha256_file(rootfs)
                          if rootfs and rootfs.is_file() else None),
        "rootfs_bytes": (rootfs.stat().st_size
                         if rootfs and rootfs.is_file() else None),
        "rootfs_target": constants["rootfs_target"] if rootfs else None,
        "rootfs_remote": constants["rootfs_target"] if rootfs else None,
        "package": str(package) if package else None,
        "package_sha256": (sha256_file(package)
                           if package and package.is_file() else None),
        "package_remote": (f"{constants['package_dir']}/{package.name}"
                           if package else None),
        "prepare_report": constants["prepare_report"] if package else None,
        "steps": steps,
    }


def push_tree(local_dir: Path, remote_dir: str, serial: str | None):
    """Backward-compatible recursive push via /data/local/tmp staging."""
    files = []
    for path in sorted(local_dir.rglob("*")):
        if not path.is_file() or "__pycache__" in path.parts:
            continue
        rel = path.relative_to(local_dir).as_posix()
        files.append((path, rel))
    if not files:
        return True, "ok"
    stage_dir, message = make_stage_dir(serial)
    if stage_dir is None:
        return False, message
    try:
        stage_dirs = {stage_dir}
        target_dirs = {remote_dir.rstrip("/")}
        staged = []
        for path, rel in files:
            stage_path = stage_dir + "/tree/" + rel
            remote = remote_dir.rstrip("/") + "/" + rel
            stage_dirs.add(stage_path.rsplit("/", 1)[0])
            target_dirs.add(remote.rsplit("/", 1)[0])
            staged.append((path, rel, stage_path, remote))
        rc, _, err = adb_shell(
            "mkdir -p " + " ".join(sorted(stage_dirs)),
            serial=serial, timeout=60, root=False)
        if rc != 0:
            return False, f"mkdir staging tree: {err.strip()[:160]}"
        for path, rel, stage_path, _remote in staged:
            rc, _, err = run_adb(
                ["push", str(path), stage_path], serial=serial)
            if rc != 0:
                return False, f"push {rel}: {err.strip()[:160]}"
        copy_chain = " && ".join(
            f"cp {stage_path} {remote}"
            for _path, _rel, stage_path, remote in staged)
        targets = " ".join(remote for _p, _r, _s, remote in staged)
        cmd = (
            f"mkdir -p {' '.join(sorted(target_dirs))} && "
            f"{copy_chain} && chmod 0644 {targets}"
        )
        rc, _, err = adb_root(cmd, serial=serial, timeout=120)
        if rc != 0:
            return False, f"install tree: {err.strip()[:160]}"
        return True, "ok"
    finally:
        cleanup_stage_dir(stage_dir, serial)


def deploy_controller(constants, serial: str | None) -> tuple[bool, str]:
    entries = controller_source_files()
    missing = [str(path) for path, _rel in entries if not path.is_file()]
    if missing:
        return False, "missing local controller files: " + ", ".join(missing)
    stage_dir, message = make_stage_dir(serial)
    if stage_dir is None:
        return False, message
    try:
        stage_dirs = {stage_dir}
        target_dirs = {constants["controller_dir"]}
        staged = []
        for path, rel in entries:
            stage_path = stage_dir + "/controller/" + rel
            target = constants["controller_dir"] + "/" + rel
            stage_dirs.add(stage_path.rsplit("/", 1)[0])
            target_dirs.add(target.rsplit("/", 1)[0])
            staged.append((path, rel, stage_path, target))
        rc, _, err = adb_shell(
            "mkdir -p " + " ".join(sorted(stage_dirs)),
            serial=serial, timeout=60, root=False)
        if rc != 0:
            return False, f"mkdir staging tree: {err.strip()[:160]}"
        for path, rel, stage_path, _target in staged:
            rc, _, err = run_adb(
                ["push", str(path), stage_path], serial=serial, timeout=120)
            if rc != 0:
                return False, f"push {rel}: {err.strip()[:160]}"
        copy_chain = " && ".join(
            f"cp {stage_path} {target}"
            for _path, _rel, stage_path, target in staged)
        targets = " ".join(target for _p, _r, _s, target in staged)
        cmd = (
            f"mkdir -p {' '.join(sorted(target_dirs))} && "
            f"{copy_chain} && chmod 0644 {targets}"
        )
        rc, _, err = adb_root(cmd, serial=serial, timeout=120)
        if rc != 0:
            return False, f"install controller tree: {err.strip()[:160]}"
        return True, f"{len(entries)} files"
    finally:
        cleanup_stage_dir(stage_dir, serial)


def deploy_local_runtime(constants, serial: str | None) -> tuple[bool, str]:
    """Stage and install the complete local No-PC runtime tree.

    All files are staged under ``/data/local/tmp/bml-stage-*`` first; the
    user's existing ``su -W -c`` root shell then installs the backend tree to
    ``/data/adb/vivo-native/controller/`` and the executable entry point to
    ``/data/adb/vivo-native/bin/vivo-nopc-boot`` (chmod 0755, syntax checked).
    """
    if not RUNTIME_ENTRY.is_file():
        return False, f"missing runtime entry point: {RUNTIME_ENTRY}"
    entries = runtime_source_files()
    if not entries:
        return False, f"runtime tree is empty: {RUNTIME_DIR}"
    stage_dir, message = make_stage_dir(serial)
    if stage_dir is None:
        return False, message
    try:
        stage_dirs = {stage_dir}
        target_dirs = {constants["controller_dir"], constants["bin_dir"]}
        staged = []
        for path, rel in entries:
            stage_path = stage_dir + "/runtime/" + rel
            target = constants["controller_dir"] + "/" + rel
            stage_dirs.add(stage_path.rsplit("/", 1)[0])
            target_dirs.add(target.rsplit("/", 1)[0])
            staged.append((path, rel, stage_path, target))
        stage_entry = stage_dir + "/bin/vivo-nopc-boot"
        stage_dirs.add(stage_dir + "/bin")
        rc, _, err = adb_shell(
            "mkdir -p " + " ".join(sorted(stage_dirs)),
            serial=serial, timeout=60, root=False)
        if rc != 0:
            return False, f"mkdir runtime staging tree: {err.strip()[:160]}"
        for path, rel, stage_path, _target in staged:
            rc, _, err = run_adb(
                ["push", str(path), stage_path], serial=serial, timeout=120)
            if rc != 0:
                return False, f"push runtime {rel}: {err.strip()[:160]}"
        rc, _, err = run_adb(
            ["push", str(RUNTIME_ENTRY), stage_entry],
            serial=serial, timeout=60)
        if rc != 0:
            return False, f"push runtime vivo-nopc-boot: {err.strip()[:160]}"
        copy_chain = " && ".join(
            f"cp {stage_path} {target}"
            for _path, _rel, stage_path, target in staged)
        targets = " ".join(target for _p, _r, _s, target in staged)
        entry_target = constants["local_runtime"]
        cmd = (
            f"mkdir -p {' '.join(sorted(target_dirs))} && "
            f"{copy_chain} && "
            f"cp {stage_entry} {entry_target} && "
            f"chmod 0644 {targets} && "
            f"chmod 0755 {entry_target} && "
            f"/system/bin/sh -n {entry_target}"
        )
        rc, _, err = adb_root(cmd, serial=serial, timeout=180)
        if rc != 0:
            return False, f"install runtime tree: {err.strip()[:160]}"
        return True, (f"{len(entries)} runtime files + "
                      f"{entry_target} (chmod 0755)")
    finally:
        cleanup_stage_dir(stage_dir, serial)


def install_rootfs_image(constants, rootfs: Path, expected_sha: str,
                         serial: str | None) -> tuple[bool, str]:
    """Push a local KDE ext4 image via staging and install it persistently."""
    if not rootfs.is_file():
        return False, f"rootfs image not found: {rootfs}"
    target = constants["rootfs_target"]
    stage_dir, message = make_stage_dir(serial)
    if stage_dir is None:
        return False, message
    rc = 1
    out = ""
    err = ""
    try:
        staged = stage_dir + "/kde-rootfs.img"
        timeout = max(600, min(3600, 300 + rootfs.stat().st_size // (1024 * 1024)))
        rc_push, _, err_push = run_adb(
            ["push", str(rootfs), staged], serial=serial, timeout=timeout)
        if rc_push != 0:
            return False, f"push rootfs image: {err_push.strip()[:160]}"
        target_dir = target.rsplit("/", 1)[0]
        cmd = (
            f"mkdir -p {target_dir} && "
            f"mv -f {staged} {target} && "
            f"chmod 0644 {target} && "
            f"sha256sum {target}"
        )
        rc, out, err = adb_root(cmd, serial=serial, timeout=600)
    finally:
        cleanup_stage_dir(stage_dir, serial)
    if rc != 0:
        return False, ("install rootfs image: "
                       + ((out or err).strip()[:200] or f"rc={rc}"))
    match = re.search(r"(?i)\b([0-9a-f]{64})\b", out or "")
    remote_sha = match.group(1).lower() if match else None
    if remote_sha != expected_sha.lower():
        return False, ("rootfs SHA-256 mismatch: "
                       f"local={expected_sha} remote={remote_sha}")
    return True, f"{target} SHA-256 verified ({remote_sha[:16]}...)"


def install_bml_boot(constants, serial: str | None) -> tuple[bool, str]:
    script = build_bml_boot_script(constants)
    with tempfile.TemporaryDirectory(prefix="bml-boot-") as temp_dir:
        local = Path(temp_dir) / "bml-boot"
        local.write_bytes(script.encode("utf-8"))
        stage_dir, message = make_stage_dir(serial)
        if stage_dir is None:
            return False, message
        try:
            staged = stage_dir + "/bml-boot"
            rc, _, err = run_adb(
                ["push", str(local), staged], serial=serial, timeout=60)
            if rc != 0:
                return False, f"push bml-boot: {err.strip()[:160]}"
            cmd = (
                f"mkdir -p {constants['bin_dir']} && "
                f"cp {staged} {constants['bml_boot']} && "
                f"chmod 0755 {constants['bml_boot']} && "
                f"/system/bin/sh -n {constants['bml_boot']}"
            )
            rc, _, err = adb_root(cmd, serial=serial, timeout=60)
            if rc != 0:
                return False, f"install bml-boot: {err.strip()[:160]}"
            return True, constants["bml_boot"]
        finally:
            cleanup_stage_dir(stage_dir, serial)


def install_boot_script(constants, serial: str | None) -> tuple[bool, str]:
    stage_dir, message = make_stage_dir(serial)
    if stage_dir is None:
        return False, message
    try:
        staged = stage_dir + "/boot-linux.sh"
        rc, _, err = run_adb(
            ["push", str(BOOT_SCRIPT), staged], serial=serial, timeout=60)
        if rc != 0:
            return False, f"push boot-linux.sh: {err.strip()[:160]}"
        dest_state = constants["device_root"] + "/boot-linux.sh"
        dest_sdcard = "/sdcard/boot-linux.sh"
        cmd = (
            f"mkdir -p {constants['device_root']} && "
            f"cp {staged} {dest_state} && "
            f"cp {staged} {dest_sdcard} && "
            f"chmod 0755 {dest_state} {dest_sdcard} && "
            f"/system/bin/sh -n {dest_state} && "
            f"/system/bin/sh -n {dest_sdcard}"
        )
        rc, _, err = adb_root(cmd, serial=serial, timeout=60)
        if rc != 0:
            return False, f"install boot-linux.sh: {err.strip()[:160]}"
        return True, f"{dest_state}, {dest_sdcard}"
    finally:
        cleanup_stage_dir(stage_dir, serial)


def extract_device_blobs(constants, serial: str | None) -> tuple[bool, str]:
    stage_dir, message = make_stage_dir(serial)
    if stage_dir is None:
        return False, message
    try:
        staged = stage_dir + "/extract_device_blobs.sh"
        rc, _, err = run_adb(
            ["push", str(BLOB_EXTRACTOR), staged], serial=serial, timeout=60)
        if rc != 0:
            return False, f"push blob extractor: {err.strip()[:160]}"
        cmd = f"sh {staged} {constants['blob_output']}"
        rc, out, err = adb_root(cmd, serial=serial, timeout=300)
        if rc != 0:
            return False, f"blob extraction failed: {err.strip()[:160]}"
        lines = [line for line in out.strip().splitlines() if line.strip()]
        return True, (lines[-1] if lines else "ok")
    finally:
        cleanup_stage_dir(stage_dir, serial)


def device_runtime_status(serial: str | None = None) -> dict:
    status = {
        "python": None,
        "python_candidates": {},
        "local_runtime": False,
        "local_runtime_path": LOCAL_RUNTIME,
    }
    for path in DEVICE_PYTHON_CANDIDATES:
        rc, out, _err = adb_shell(
            f"test -x {path} && echo 1 || echo 0",
            serial=serial, timeout=15)
        lines = [line.strip() for line in out.splitlines() if line.strip()]
        present = (rc == 0
                   and (not lines or lines[-1] not in ("0", "no", "false")))
        status["python_candidates"][path] = present
        if present and status["python"] is None:
            status["python"] = path
    rc, out, _err = adb_shell(
        f"test -x {LOCAL_RUNTIME} && echo 1 || echo 0",
        serial=serial, timeout=15)
    lines = [line.strip() for line in out.splitlines() if line.strip()]
    status["local_runtime"] = (
        rc == 0 and (not lines or lines[-1] not in ("0", "no", "false")))
    return status


def runtime_error_message(status: dict) -> str:
    lines = [
        "ERROR: --package deployment requires both an executable on-device "
        "Python runtime and the complete local backend; refusing to continue."
    ]
    if not status.get("python"):
        candidates = " or ".join(DEVICE_PYTHON_CANDIDATES)
        lines.append(
            f"  MISSING Python runtime: none of {candidates} is executable.")
        lines.append(
            f"  ACTION: install Python 3 at {DEVICE_PYTHON_CANDIDATES[0]} "
            f"(or {DEVICE_PYTHON_CANDIDATES[1]}) and rerun.")
        lines.append("  HINT: " + python_runtime_usage_hint())
    if not status.get("local_runtime"):
        path = status.get("local_runtime_path", LOCAL_RUNTIME)
        lines.append(
            f"  MISSING complete local backend: {path} is not executable.")
        lines.append(
            f"  ACTION: reinstall the complete runtime tree so the deployer "
            f"installs vivo-nopc-boot at {path} (chmod 0755) and rerun.")
    return "\n".join(lines)


_M3_TOOL_MODULE = None


def load_m3_tool():
    """Import tools/m3_init/init_m3_storage.py once as a module."""
    global _M3_TOOL_MODULE
    if _M3_TOOL_MODULE is not None:
        return _M3_TOOL_MODULE
    tool_path = REPO_ROOT / "tools" / "m3_init" / "init_m3_storage.py"
    if not tool_path.is_file():
        raise RuntimeError(f"missing M3 initializer: {tool_path}")
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))
    spec = importlib.util.spec_from_file_location(
        "bml_init_m3_storage_tool", str(tool_path))
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load M3 initializer module")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    _M3_TOOL_MODULE = module
    return module


def _m3_canonical_bytes(doc: dict) -> bytes:
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _validate_m3_image_size(image_size: int) -> int:
    if not isinstance(image_size, int) or isinstance(image_size, bool):
        raise ValueError("--m3-image-size must be a positive integer")
    if image_size <= 0 or image_size % 4096:
        raise ValueError("--m3-image-size must be positive and 4 KiB aligned")
    if image_size <= 2 * 1024 * 1024:
        raise ValueError("--m3-image-size must be larger than two guard MiB")
    return image_size


def _storage_m3_image_size() -> int:
    module = load_m3_tool()
    storage = getattr(module, "storage", None)
    return int(getattr(storage, "M3_IMAGE_SIZE", DEFAULT_M3_IMAGE_SIZE))


def _require_formal_m3_image_size(image_size: int) -> int:
    """Formal M3 installs are locked to storage.M3_IMAGE_SIZE (16 GiB)."""
    image_size = _validate_m3_image_size(image_size)
    expected = _storage_m3_image_size()
    if image_size != expected:
        raise ValueError(
            "--m3-image-size must equal storage.M3_IMAGE_SIZE "
            f"({expected}) for formal M3 deployment; got {image_size}")
    return image_size


def _m3_carrier_path() -> str:
    module = load_m3_tool()
    storage = getattr(module, "storage", None)
    return getattr(storage, "M3_CARRIER", M3_CARRIER_PATH)


def _m3_summary_from_result(result: dict, mode: str,
                            image_size: int, out_dir: Path | None,
                            carrier_file: Path | None) -> dict:
    files = {}
    for name in M3_METADATA_FILES:
        doc = {
            "manifest.json": result["manifest"],
            "bounded-view.json": result["bounded_view"],
            "m3-verify.json": result["expected"],
        }[name]
        raw = _m3_canonical_bytes(doc)
        files[name] = {
            "sha256": hashlib.sha256(raw).hexdigest(),
            "bytes": len(raw),
            "local": (str((out_dir / name).resolve())
                      if out_dir is not None else name),
            "remote": M3_METADATA_DIR + "/" + name,
        }
    return {
        "enabled": True,
        "mode": mode,
        "image_size": image_size,
        "carrier": _m3_carrier_path(),
        "carrier_file": str(carrier_file) if carrier_file else None,
        "out_dir": str(out_dir.resolve()) if out_dir is not None else None,
        "remote_dir": M3_METADATA_DIR,
        "files": files,
        "validation": result.get("validation"),
        "manifest": result.get("manifest"),
        "bounded_view": result.get("bounded_view"),
        "expected": result.get("expected"),
    }


def plan_m3_metadata(image_size: int, carrier_file: Path | None = None,
                     out_dir: Path | None = None) -> dict:
    """Validate and describe the three M3 metadata files without writing."""
    image_size = _validate_m3_image_size(image_size)
    module = load_m3_tool()
    carrier = _m3_carrier_path()
    if carrier_file is not None:
        carrier_file = Path(carrier_file).resolve()
        if not carrier_file.is_file():
            raise ValueError(f"M3 carrier file not found: {carrier_file}")
        mode = "local-carrier"
    else:
        mode = "local-simulated"
    plan_dir = (Path(out_dir).resolve() if out_dir is not None
                else Path(tempfile.gettempdir()) / "bml-m3-plan")
    try:
        if carrier_file is not None:
            result = module.generate_metadata(
                plan_dir, dry_run=True, carrier=carrier,
                image_size=image_size, carrier_file=str(carrier_file))
        else:
            result = module.generate_metadata(
                plan_dir, dry_run=True, carrier=carrier,
                image_size=image_size)
    except Exception as exc:  # storage.StorageError / ValueError / OSError
        raise ValueError(f"M3 metadata validation failed: {exc}") from exc
    summary = _m3_summary_from_result(
        result, "dry-run-" + mode, image_size,
        Path(out_dir).resolve() if out_dir is not None else None,
        carrier_file)
    summary["planned_output_dir"] = str(plan_dir)
    return summary


def _validate_m3_documents(manifest: dict, bounded_view: dict,
                           expected: dict, image_size: int,
                           formal: bool = False) -> dict:
    module = load_m3_tool()
    storage = module.storage
    if not isinstance(manifest, dict) or not isinstance(bounded_view, dict) \
            or not isinstance(expected, dict):
        raise ValueError("M3 metadata JSON document is not an object")
    if formal:
        required_size = int(getattr(storage, "M3_IMAGE_SIZE", 16 * 1024 ** 3))
        if image_size != required_size:
            raise ValueError(
                f"formal M3 deployment requires image_size={required_size}; "
                f"got {image_size}")
        if manifest.get("metadata_source") != "device-readonly":
            raise ValueError(
                "formal M3 installation requires metadata_source="
                "'device-readonly'; got "
                f"{manifest.get('metadata_source')!r}")
        dev_id = manifest.get("device_identity")
        if not isinstance(dev_id, dict) or not dev_id:
            raise ValueError(
                "formal M3 installation requires non-empty device_identity")
        if dev_id.get("inode") != manifest.get("inode"):
            raise ValueError(
                "formal M3 device_identity.inode does not match manifest inode")
        if bounded_view.get("metadata_source") not in (None, "device-readonly"):
            raise ValueError(
                "formal M3 bounded-view has non-device metadata_source")
        nested_view = bounded_view.get("view")
        if isinstance(nested_view, dict) and nested_view.get("metadata_source") not in (
                None, "device-readonly"):
            raise ValueError(
                "formal M3 bounded-view nested view has non-device metadata_source")
        if expected.get("metadata_source") not in (None, "device-readonly"):
            raise ValueError(
                "formal M3 expected has non-device metadata_source")
    carrier = _m3_carrier_path()
    if manifest.get("pinned") is not True:
        raise ValueError("M3 manifest is not pinned")
    if manifest.get("file") != carrier:
        raise ValueError("M3 manifest carrier path mismatch")
    if manifest.get("image_size") != image_size:
        raise ValueError("M3 manifest image_size mismatch")
    extents = manifest.get("extents")
    partition_size = manifest.get("partition_size")
    if not isinstance(partition_size, int) or partition_size <= 0:
        raise ValueError("M3 manifest partition_size invalid")
    storage.validate_extents(extents, image_size, partition_size)
    start = manifest.get("partition_start_sector")
    if not isinstance(start, int) or start < 0:
        raise ValueError("M3 manifest partition_start_sector invalid")
    inode = manifest.get("inode")
    if not isinstance(inode, int) or inode < 0:
        raise ValueError("M3 manifest inode invalid")
    guard_bytes = int(getattr(storage, "M3_GUARD_BYTES", 1024 ** 2))
    view = bounded_view.get("view")
    if bounded_view.get("parent_bytes") != image_size:
        raise ValueError("M3 bounded-view parent_bytes mismatch")
    if bounded_view.get("prefix_guard_bytes") != guard_bytes \
            or bounded_view.get("suffix_guard_bytes") != guard_bytes:
        raise ValueError("M3 bounded-view guard size mismatch")
    if not isinstance(view, dict) or view.get("image_size") != (
            image_size - 2 * guard_bytes):
        raise ValueError("M3 bounded-view geometry mismatch")
    if view.get("extents") != extents or view.get("file") != carrier:
        raise ValueError("M3 bounded-view does not match manifest")
    if view.get("partition_size") != partition_size \
            or view.get("partition_start_sector") != start \
            or view.get("inode") != inode:
        raise ValueError("M3 bounded-view identity mismatch")
    if expected.get("event") != "M3_METADATA_READY":
        raise ValueError("M3 expected event mismatch")
    for key in ("prefix_sha256", "suffix_sha256", "test_sha256"):
        value = expected.get(key)
        if not isinstance(value, str) or not re.fullmatch(
                r"[0-9a-f]{64}", value):
            raise ValueError("M3 expected digest invalid: " + key)
    if not isinstance(expected.get("test_bytes"), int) \
            or expected["test_bytes"] <= 0:
        raise ValueError("M3 expected test_bytes invalid")
    return {
        "ok": True,
        "extent_count": len(extents),
        "prefix_sha256": expected["prefix_sha256"],
        "suffix_sha256": expected["suffix_sha256"],
    }


def _read_local_m3_documents(directory: Path) -> dict:
    docs = {}
    for name in M3_METADATA_FILES:
        path = directory / name
        if not path.is_file():
            raise ValueError(f"missing generated M3 metadata file: {name}")
        try:
            docs[name] = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ValueError(f"invalid M3 metadata JSON {name}: {exc}") from exc
    return docs


def _generate_m3_local(carrier_file: Path, image_size: int,
                       output_dir: Path) -> dict:
    image_size = _validate_m3_image_size(image_size)
    module = load_m3_tool()
    try:
        result = module.generate_metadata(
            output_dir, dry_run=False, carrier=_m3_carrier_path(),
            image_size=image_size, carrier_file=str(carrier_file))
    except Exception as exc:
        raise ValueError(f"M3 metadata generation failed: {exc}") from exc
    docs = _read_local_m3_documents(output_dir)
    _validate_m3_documents(
        docs["manifest.json"], docs["bounded-view.json"],
        docs["m3-verify.json"], image_size)
    return result


def _device_python_path(serial: str | None) -> str | None:
    for path in DEVICE_PYTHON_CANDIDATES:
        rc, out, _err = adb_shell(
            f"test -x {path} && echo 1 || echo 0",
            serial=serial, timeout=15)
        lines = [line.strip() for line in out.splitlines() if line.strip()]
        if rc == 0 and (not lines or lines[-1] not in ("0", "no", "false")):
            return path
    return None


def _generate_m3_from_device(constants, image_size: int, output_dir: Path,
                             serial: str | None) -> dict:
    """Run init_m3_storage.py --device read-only on the device and pull JSON."""
    image_size = _validate_m3_image_size(image_size)
    python = _device_python_path(serial)
    if python is None:
        raise ValueError(
            "M3 device probe requires executable device Python 3; pass "
            "--python-runtime <path> or --m3-carrier-file <local-file>")
    m3_tool = REPO_ROOT / "tools" / "m3_init" / "init_m3_storage.py"
    storage_tool = RUNTIME_DIR / "storage.py"
    if not m3_tool.is_file() or not storage_tool.is_file():
        raise ValueError("local M3 initializer sources are missing")
    stage_dir, message = make_stage_dir(serial)
    if stage_dir is None:
        raise ValueError(message)
    try:
        stage_repo = stage_dir + "/repo"
        stage_script = stage_repo + "/tools/m3_init/init_m3_storage.py"
        stage_storage = (stage_repo + "/devices/vivo-pad6-pro-sm8850/"
                         "runtime/storage.py")
        stage_out = stage_dir + "/m3-out"
        rc, _out, err = adb_shell(
            "mkdir -p " + " ".join(sorted({
                stage_repo + "/tools/m3_init",
                stage_repo + "/devices/vivo-pad6-pro-sm8850/runtime",
                stage_out})),
            serial=serial, timeout=60, root=False)
        if rc != 0:
            raise ValueError(
                "mkdir M3 staging tree: " + err.strip()[:160])
        for local_path, remote_path in (
                (m3_tool, stage_script), (storage_tool, stage_storage)):
            rc, _out, err = run_adb(
                ["push", str(local_path), remote_path],
                serial=serial, timeout=120)
            if rc != 0:
                raise ValueError(
                    f"push {local_path.name}: " + err.strip()[:160])
        carrier = _m3_carrier_path()
        cmd = (
            f"{python} -B {stage_script} --device "
            f"--output-dir {stage_out} --image-size {image_size} "
            f"--carrier {carrier}"
        )
        rc, out, err = adb_shell(cmd, serial=serial, timeout=300)
        if rc != 0:
            raise ValueError(
                "device M3 --device probe failed: "
                + ((out or err).strip()[:300] or f"rc={rc}"))
        remote_summary = None
        try:
            remote_summary = json.loads((out or "").strip())
        except ValueError as exc:
            raise ValueError(
                "device M3 probe did not return valid JSON summary") from exc
        if not isinstance(remote_summary, dict):
            raise ValueError("device M3 probe summary must be a JSON object")
        if remote_summary.get("ok") is not True:
            raise ValueError("device M3 summary is not ok")
        for field in ("metadata_source", "mode"):
            val = remote_summary.get(field)
            if val not in (None, "device-readonly"):
                raise ValueError(
                    f"device M3 probe returned non-device {field}: {val!r}")
        contents = {}
        for name in M3_METADATA_FILES:
            rc, text, err = adb_shell(
                f"cat {stage_out}/{name}", serial=serial, timeout=60)
            if rc != 0:
                raise ValueError(
                    f"read generated {name}: "
                    + (err or text).strip()[:160])
            try:
                doc = json.loads(text)
            except ValueError as exc:
                raise ValueError(
                    f"device generated {name} is not valid JSON") from exc
            contents[name] = (doc, text.encode("utf-8"))
        validation = _validate_m3_documents(
            contents["manifest.json"][0],
            contents["bounded-view.json"][0],
            contents["m3-verify.json"][0], image_size, formal=True)
        remote_validation = remote_summary.get("validation") or {}
        if not isinstance(remote_validation, dict) \
                or remote_validation.get("ok") is not True:
            raise ValueError("device M3 storage validation is not ok")
        if remote_validation.get("prefix_sha256") != \
                contents["m3-verify.json"][0].get("prefix_sha256") or \
                remote_validation.get("suffix_sha256") != \
                contents["m3-verify.json"][0].get("suffix_sha256"):
            raise ValueError(
                "device M3 storage validation digest mismatch")
        output_dir.mkdir(parents=True, exist_ok=True)
        for name in M3_METADATA_FILES:
            (output_dir / name).write_bytes(contents[name][1])
        return {
            "ok": True,
            "mode": "device-readonly",
            "validation": validation,
        }
    finally:
        cleanup_stage_dir(stage_dir, serial)


def install_m3_metadata(constants, source_dir: Path,
                        serial: str | None) -> tuple[bool, str]:
    """Stage and install the three M3 metadata files with SHA-256 checks."""
    source_dir = Path(source_dir)
    local_files = {}
    for name in M3_METADATA_FILES:
        path = source_dir / name
        if not path.is_file():
            return False, f"missing local M3 metadata file: {name}"
        local_files[name] = (path, sha256_file(path))
    target_dir = constants.get("m3_metadata_dir", M3_METADATA_DIR)
    stage_dir, message = make_stage_dir(serial)
    if stage_dir is None:
        return False, message
    try:
        stage_m3 = stage_dir + "/m3"
        rc, _out, err = adb_shell(
            f"mkdir -p {stage_m3}", serial=serial, timeout=30, root=False)
        if rc != 0:
            return False, (
                "mkdir M3 staging: " + err.strip()[:160])
        for name, (path, _digest) in local_files.items():
            rc, _out, err = run_adb(
                ["push", str(path), stage_m3 + "/" + name],
                serial=serial, timeout=120)
            if rc != 0:
                return False, (
                    f"push M3 {name}: " + err.strip()[:160])
        targets = [target_dir + "/" + name for name in M3_METADATA_FILES]
        segments = [f"mkdir -p {target_dir}"]
        for name in M3_METADATA_FILES:
            segments.append(
                f"cp {stage_m3}/{name} {target_dir}/{name}")
        segments.append("chmod 0644 " + " ".join(targets))
        for target in targets:
            segments.append(f"sha256sum {target}")
        rc, out, err = adb_root(
            " && ".join(segments), serial=serial, timeout=180)
        if rc != 0:
            return False, (
                "install M3 metadata: " + (err or out).strip()[:200])
        hashes = re.findall(r"(?i)\b([0-9a-f]{64})\b", out or "")
        if len(hashes) < len(M3_METADATA_FILES):
            return False, "M3 metadata SHA-256 verification output missing"
        for index, name in enumerate(M3_METADATA_FILES):
            expected = local_files[name][1]
            remote = hashes[index].lower()
            if remote != expected:
                return False, (
                    f"M3 metadata SHA-256 mismatch for {name}: "
                    f"local={expected} remote={remote}")
        return True, (
            f"{len(M3_METADATA_FILES)} metadata files installed to "
            f"{target_dir} (SHA-256 verified)")
    finally:
        cleanup_stage_dir(stage_dir, serial)


def provision_m3_metadata(constants, image_size: int,
                          carrier_file: Path | None,
                          out_dir: Path | None,
                          serial: str | None) -> tuple[bool, str, dict | None]:
    if carrier_file is not None:
        return False, (
            "--m3-carrier-file is local host simulation only and cannot be "
            "used for formal M3 installation; use --dry-run for offline "
            "planning or omit it to run the read-only on-device --device probe"
        ), None
    required_size = int(
        getattr(load_m3_tool().storage, "M3_IMAGE_SIZE", 16 * 1024 ** 3))
    image_size = _validate_m3_image_size(image_size)
    if image_size != required_size:
        return False, (
            f"--m3-image-size must equal storage.M3_IMAGE_SIZE "
            f"({required_size}) for formal M3 deployment; got {image_size}"
        ), None
    temp_ctx = None
    if out_dir is None:
        temp_ctx = tempfile.TemporaryDirectory(prefix="bml-m3-")
        local_dir = Path(temp_ctx.name) / "metadata"
    else:
        local_dir = Path(out_dir).resolve()
    try:
        local_dir.mkdir(parents=True, exist_ok=True)
        result = _generate_m3_from_device(
            constants, image_size, local_dir, serial)
        mode = "device-readonly"
        docs = _read_local_m3_documents(local_dir)
        validation = _validate_m3_documents(
            docs["manifest.json"], docs["bounded-view.json"],
            docs["m3-verify.json"], image_size, formal=True)
        if isinstance(result, dict) and result.get("validation"):
            validation = result["validation"]
        ok, message = install_m3_metadata(constants, local_dir, serial)
        summary = {
            "mode": mode,
            "image_size": image_size,
            "remote_dir": constants.get(
                "m3_metadata_dir", M3_METADATA_DIR),
            "local_dir": str(local_dir),
            "files": {
                name: {
                    "sha256": sha256_file(local_dir / name),
                    "bytes": (local_dir / name).stat().st_size,
                    "remote": (constants.get(
                        "m3_metadata_dir", M3_METADATA_DIR) + "/" + name),
                }
                for name in M3_METADATA_FILES
            },
            "validation": validation,
        }
        return ok, message, summary
    except (OSError, ValueError, RuntimeError) as exc:
        return False, str(exc), None
    finally:
        if temp_ctx is not None:
            temp_ctx.cleanup()


def _deploy_validate_args(args):
    profile = load_device_profile()
    package = Path(args.package).resolve() if args.package else None
    if package is not None and not package.is_file():
        return None, f"ERROR: package not found: {package}"
    rootfs = (Path(args.rootfs).resolve()
              if getattr(args, "rootfs", None) else None)
    if rootfs is not None and not rootfs.is_file():
        return None, f"ERROR: rootfs image not found: {rootfs}"
    python_runtime = (
        Path(args.python_runtime).resolve()
        if getattr(args, "python_runtime", None) else None)
    if python_runtime is not None and not python_runtime.exists():
        return None, f"ERROR: python runtime not found: {python_runtime}"
    python_runtime_sha256 = getattr(args, "python_runtime_sha256", None)
    if python_runtime_sha256 is not None:
        if python_runtime is None:
            return None, ("ERROR: --python-runtime-sha256 requires "
                          "--python-runtime")
        if not PYTHON_RUNTIME_HEX64_RE.match(python_runtime_sha256):
            return None, ("ERROR: --python-runtime-sha256 must be 64 hex "
                          "digits")
    init_m3 = bool(getattr(args, "init_m3", False))
    m3_carrier_file = (
        Path(args.m3_carrier_file).resolve()
        if getattr(args, "m3_carrier_file", None) else None)
    if m3_carrier_file is not None and not m3_carrier_file.is_file():
        return None, f"ERROR: M3 carrier file not found: {m3_carrier_file}"
    m3_image_size = getattr(args, "m3_image_size", DEFAULT_M3_IMAGE_SIZE)
    m3_out_dir = (
        Path(args.m3_out_dir).resolve()
        if getattr(args, "m3_out_dir", None) else None)
    return {
        "profile": profile, "package": package, "rootfs": rootfs,
        "python_runtime": python_runtime,
        "python_runtime_sha256": python_runtime_sha256,
        "init_m3": init_m3, "m3_carrier_file": m3_carrier_file,
        "m3_image_size": m3_image_size, "m3_out_dir": m3_out_dir,
    }, None


def _deploy_build_plan(args, values):
    try:
        constants = device_constants(values["profile"])
        plan = build_deploy_plan(
            values["profile"], values["package"], args.skip_blobs,
            args.dry_run, rootfs=values["rootfs"],
            python_runtime=values["python_runtime"],
            python_runtime_sha256=values["python_runtime_sha256"],
            init_m3=values["init_m3"],
            m3_carrier_file=values["m3_carrier_file"],
            m3_image_size=values["m3_image_size"],
            m3_out_dir=values["m3_out_dir"])
    except (OSError, RuntimeError, ValueError) as exc:
        return None, None, str(exc)
    return constants, plan, None


def _deploy_adb_preflight(args, constants):
    print("[1/9] Checking ADB, device model, kernel, root and Stock invariants...")
    adb_ok, adb_info = check_adb_available(serial=args.serial)
    if not adb_ok:
        print(f"ERROR: ADB preflight failed: {adb_info}", file=sys.stderr)
        return 1
    print(f"      ADB: {adb_info}")
    try:
        invariants = check_device_invariants(constants, serial=args.serial)
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
        print(f"ERROR: device check failed: {exc}", file=sys.stderr)
        return 1
    if not invariants["ok"]:
        non_kernel = [item for item in invariants["errors"]
                      if not item.startswith("kernel_mismatch:")]
        if args.allow_kernel_mismatch and not non_kernel:
            print("WARN: continuing despite kernel mismatch:",
                  invariants["errors"], file=sys.stderr)
        else:
            print("ABORT: pre-deploy invariant check failed:",
                  invariants["errors"], file=sys.stderr)
            return 1
    print("      PASS:", invariants["facts"])
    return 0


def _deploy_extract_and_controller(args, constants):
    if not args.skip_blobs:
        print("[2/9] Extracting read-only hardware topology and firmware manifest...")
        ok, message = extract_device_blobs(constants, args.serial)
        if not ok:
            print(f"ERROR: {message}", file=sys.stderr)
            return 1
        print("      DONE:", message)
    else:
        print("[2/9] Skipping blob extraction.")
    print("[3/9] Deploying complete controller tree to "
          f"{constants['controller_dir']}/ ...")
    ok, message = deploy_controller(constants, args.serial)
    if not ok:
        print(f"ERROR: controller deployment failed: {message}",
              file=sys.stderr)
        return 1
    print(f"      DONE: controller files installed ({message}).")
    return 0


def _deploy_runtime_and_boot(args, constants, values):
    print("[4/9] Deploying complete local No-PC runtime to "
          f"{constants['controller_dir']}/ and {LOCAL_RUNTIME} ...")
    ok, message = deploy_local_runtime(constants, args.serial)
    if not ok:
        print(f"ERROR: local runtime deployment failed: {message}",
              file=sys.stderr)
        return 1
    print(f"      DONE: {message} installed (staged + chmod 0755 + sh -n).")
    python_runtime = values["python_runtime"]
    if python_runtime is not None:
        print("[4b/9] Validating and provisioning open-source ARM64 Python 3 "
              f"runtime from {python_runtime.name} ...")
        ok, message = provision_python_runtime(
            constants, python_runtime, values["python_runtime_sha256"],
            args.serial)
        if not ok:
            print(f"ERROR: Python runtime provisioning failed: {message}",
                  file=sys.stderr)
            print("        " + python_runtime_usage_hint(), file=sys.stderr)
            return 1
        print(f"      DONE: {message}")
    print("[5/9] Generating and installing bml-boot wrapper...")
    ok, message = install_bml_boot(constants, args.serial)
    if not ok:
        print(f"ERROR: {message}", file=sys.stderr)
        return 1
    print(f"      DONE: {message} installed and syntax-checked.")
    print("[6/9] Installing and syntax-checking boot-linux.sh ...")
    ok, message = install_boot_script(constants, args.serial)
    if not ok:
        print(f"ERROR: {message}", file=sys.stderr)
        return 1
    print(f"      DONE: {message} installed (wakelock + setsid).")
    return 0


def _deploy_rootfs(args, constants, values, plan):
    rootfs = values["rootfs"]
    if rootfs is None:
        print("[7/9] No --rootfs supplied; skipping KDE rootfs image install.")
        return 0
    print(f"[7/9] Pushing rootfs image {rootfs.name} "
          f"({rootfs.stat().st_size:,} B) and verifying SHA-256...")
    ok, message = install_rootfs_image(
        constants, rootfs, plan["rootfs_sha256"], args.serial)
    if not ok:
        print(f"ERROR: rootfs deployment failed: {message}",
              file=sys.stderr)
        return 1
    print(f"      DONE: rootfs image SHA-256 verified: {message}")
    return 0


def _deploy_no_package_tail(args, constants, values):
    print("[8/9] No --package supplied; skipping package push, carrier "
          "provisioning and four-gate stage-only check.")
    if values["init_m3"]:
        print("[M3] Initializing and installing M3 persistent-storage "
              "metadata ...")
        ok, message, summary = provision_m3_metadata(
            constants, values["m3_image_size"],
            values["m3_carrier_file"], values["m3_out_dir"], args.serial)
        if not ok:
            print(f"ERROR: M3 metadata initialization failed: {message}",
                  file=sys.stderr)
            return 1
        print(f"      DONE: {message} "
              f"(mode={(summary or {}).get('mode', 'unknown')})")
    print("[9/9] Re-run with --package <release.tar> once your device "
          "runtime is ready to provision and validate.")
    print("\nStaging complete. Unplug USB and run /sdcard/boot-linux.sh "
          "with your existing root environment (for example MT Manager) "
          "to launch.")
    return 0


def _deploy_push_package(args, constants, plan, package):
    expected_sha = plan["package_sha256"]
    remote_pkg = plan["package_remote"]
    print(f"[8/9] Pushing {package.name} ({package.stat().st_size:,} B) "
          "and verifying SHA-256...")
    stage_dir, message = make_stage_dir(args.serial)
    if stage_dir is None:
        print(f"ERROR: {message}", file=sys.stderr)
        return 1
    try:
        staged = f"{stage_dir}/{package.name}"
        rc, _, err = run_adb(
            ["push", str(package), staged], serial=args.serial, timeout=600)
        if rc != 0:
            print(f"ERROR: adb push package failed: {err.strip()[:200]}",
                  file=sys.stderr)
            return 1
        rc, out, err = adb_root(
            f"mkdir -p {constants['package_dir']} && "
            f"mv -f {staged} {remote_pkg} && "
            f"chmod 0644 {remote_pkg} && sha256sum {remote_pkg}",
            serial=args.serial, timeout=180)
    finally:
        cleanup_stage_dir(stage_dir, args.serial)
    if rc != 0:
        print("ERROR: package installation failed:",
              (out or err).strip()[:300], file=sys.stderr)
        return 1
    match = re.search(r"(?i)\b([0-9a-f]{64})\b", out or "")
    remote_sha = match.group(1).lower() if match else None
    if remote_sha != expected_sha:
        print("ERROR: package SHA-256 mismatch: "
              f"local={expected_sha} remote={remote_sha}",
              file=sys.stderr)
        return 1
    print("      DONE: package SHA-256 verified.")
    return 0


def _deploy_runtime_check(args, constants, package, values):
    runtime = device_runtime_status(args.serial)
    if not runtime["python"] and values["python_runtime"] is None:
        package_runtime = None
        try:
            package_runtime = detect_package_python_runtime(package)
        except (PythonRuntimeError, OSError, ValueError) as exc:
            print(f"ERROR: embedded Python runtime invalid: {exc}",
                  file=sys.stderr)
            return 1
        if package_runtime is not None:
            print("[8b/9] Installing embedded open-source ARM64 Python 3 "
                  "runtime from package ...")
            ok, message = provision_python_runtime(
                constants, package, None, args.serial,
                archive_prefix=package_runtime["archive_prefix"],
                source_label=(package.name + ":"
                              + package_runtime["package_member"]))
            if not ok:
                print(f"ERROR: embedded Python runtime provisioning failed: "
                      f"{message}", file=sys.stderr)
                return 1
            print(f"      DONE: {message}")
            runtime = device_runtime_status(args.serial)
    if not runtime["python"] or not runtime["local_runtime"]:
        print(runtime_error_message(runtime), file=sys.stderr)
        return 1
    print(f"      runtime ready: python={runtime['python']} "
          f"local_backend={LOCAL_RUNTIME}")
    return 0


def _deploy_m3_metadata(args, constants, values):
    if not values["init_m3"]:
        return 0
    print("[M3] Initializing and installing M3 persistent-storage "
          "metadata ...")
    ok, message, summary = provision_m3_metadata(
        constants, values["m3_image_size"], values["m3_carrier_file"],
        values["m3_out_dir"], args.serial)
    if not ok:
        print(f"ERROR: M3 metadata initialization failed: {message}",
              file=sys.stderr)
        return 1
    print(f"      DONE: {message} "
          f"(mode={(summary or {}).get('mode', 'unknown')})")
    return 0


def _deploy_provision_and_stage(args, constants, plan):
    remote_pkg = plan["package_remote"]
    print("[9/9] Provisioning carrier and running fail-closed --stage-only "
          "four-gate checks...")
    provision_cmd = (
        f"{constants['bml_boot']} --provision-carrier {remote_pkg} "
        f"--profile {constants['device_profile']}"
    )
    rc, out, err = adb_shell(provision_cmd, serial=args.serial, timeout=600)
    if rc != 0:
        if rc == 3:
            print("ERROR: --provision-carrier requires the complete local "
                  f"backend at {LOCAL_RUNTIME} (chmod 0755).",
                  file=sys.stderr)
        else:
            print("ERROR: --provision-carrier failed:",
                  (out or err).strip()[:300], file=sys.stderr)
        return 1
    lines = [line for line in out.strip().splitlines() if line.strip()]
    print("      DONE: carrier provisioned:",
          lines[-1] if lines else "ok")
    stage_cmd = (
        f"{constants['bml_boot']} "
        f"--profile {constants['device_profile']} --stage-only "
        f"--prepare-report {constants['prepare_report']} "
        "--boot-sha16 \"$(" 
        "bml_boot_id=$(cat /proc/sys/kernel/random/boot_id); "
        "bml_boot_id=$(printf '%s' \"$bml_boot_id\" | "
        "sed 's/^[[:space:]]*//;s/[[:space:]]*$//'); "
        "printf '%s' \"$bml_boot_id\" | sha256sum | cut -c1-16"
        ")\""
    )
    rc, out, err = adb_shell(stage_cmd, serial=args.serial, timeout=300)
    if rc != 0:
        if rc == 3:
            print("ERROR: staged runtime entry could not start; check "
                  "/data/adb/vivo-native/bin/bml-boot and the Python/local "
                  "runtime under /data/adb/vivo-native/bin/.",
                  file=sys.stderr)
        else:
            print("ERROR: four-gate --stage-only check failed:",
                  (out or err).strip()[:300], file=sys.stderr)
        return 1
    lines = [line for line in out.strip().splitlines() if line.strip()]
    print("      PASS:", lines[-1] if lines else "stage-only ok")
    print("\nStaging complete. Unplug USB and run /sdcard/boot-linux.sh "
          "with your existing root environment (for example MT Manager) "
          "to launch.")
    return 0


def execute_deploy(args: argparse.Namespace) -> int:
    values, error = _deploy_validate_args(args)
    if error is not None:
        print(error, file=sys.stderr)
        return 2
    constants, plan, plan_error = _deploy_build_plan(args, values)
    if plan_error is not None:
        print(f"ERROR: cannot build deploy plan: {plan_error}",
              file=sys.stderr)
        return 2
    if args.dry_run:
        print(json.dumps(plan, indent=2, ensure_ascii=False))
        return 0
    if values["profile"] is None:
        print("ERROR: device profile could not be loaded", file=sys.stderr)
        return 2
    rc = _deploy_adb_preflight(args, constants)
    if rc:
        return rc
    rc = _deploy_extract_and_controller(args, constants)
    if rc:
        return rc
    rc = _deploy_runtime_and_boot(args, constants, values)
    if rc:
        return rc
    rc = _deploy_rootfs(args, constants, values, plan)
    if rc:
        return rc
    if values["package"] is None:
        return _deploy_no_package_tail(args, constants, values)
    rc = _deploy_push_package(args, constants, plan, values["package"])
    if rc:
        return rc
    rc = _deploy_runtime_check(
        args, constants, values["package"], values)
    if rc:
        return rc
    rc = _deploy_m3_metadata(args, constants, values)
    if rc:
        return rc
    return _deploy_provision_and_stage(args, constants, plan)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Zero-flash one-click deploy helper for vivo Pad6 Pro "
                    "(PA2671 / DPD2540 / SM8850).")
    parser.add_argument("--package", default=None,
                        help="path to local release TAR to verify/stage")
    parser.add_argument("--rootfs", default=None,
                        help="optional local KDE ext4 rootfs image to install")
    parser.add_argument("--python-runtime", default=None,
                        help="local open-source ARM64 Python 3 runtime "
                             "directory or .tar/.tar.gz/.tar.xz archive "
                             "(bin/python3 or usr/bin/python3 layout)")
    parser.add_argument("--python-runtime-sha256", default=None,
                        help="optional SHA-256 of the --python-runtime archive")
    parser.add_argument("--init-m3", action="store_true",
                        help="initialize and install M3 persistent-storage "
                             "metadata (manifest.json, bounded-view.json, "
                             "m3-verify.json)")
    parser.add_argument("--m3-carrier-file", default=None,
                        help="optional local carrier file for M3 metadata")
    parser.add_argument("--m3-image-size", type=int,
                        default=DEFAULT_M3_IMAGE_SIZE,
                        help="M3 carrier image size in bytes (default: 16 GiB)")
    parser.add_argument("--m3-out-dir", default=None,
                        help="optional local directory for generated M3 "
                             "metadata files")
    parser.add_argument("--serial", default=None,
                        help="optional ADB device serial")
    parser.add_argument("--skip-blobs", action="store_true",
                        help="skip on-device read-only blob extraction")
    parser.add_argument("--allow-kernel-mismatch", action="store_true",
                        help="continue if Android OTA kernel differs")
    parser.add_argument("--dry-run", action="store_true",
                        help="print complete JSON plan without touching any device")
    parser.add_argument("--yes", action="store_true",
                        help="accepted for install.py compatibility; explicit "
                             "non-dry-run execution is still required")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    return execute_deploy(parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
