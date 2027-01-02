#!/usr/bin/env python3
"""BareMetal Android Linux v0.5.0 beginner one-click installer.

This host-side entry point wraps the proven offline deployer
(``devices/vivo-pad6-pro-sm8850/deploy-from-pc.py``) with a friendly,
fail-closed workflow:

* ``--doctor``     environment and device health check (read-only)
* default / ``--dry-run``  health check, local artifact discovery and a
  read-only deploy plan; it never writes to the device
* ``--apply``      deploy only after every health check passes and all
  required local artifacts are present
* ``--interactive`` guided flow used by ``install.bat`` / ``install.sh``;
  asks the user to type ``YES`` before any write

Safety red lines are inherited from the deployer: the user's existing
legitimate ADB + ``su`` are reused, and no bootloader unlock, partition
flashing, SELinux disabling, FBE mounting or privilege escalation is
performed.  Only Python 3.10+ standard library modules are used.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import locale
import os
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

VERSION = "0.5.0"
REPO_ROOT = Path(__file__).resolve().parent
DEPLOYER = (REPO_ROOT / "devices" / "vivo-pad6-pro-sm8850"
            / "deploy-from-pc.py")
BUILDER = (REPO_ROOT / "tools" / "release_builder"
           / "build_release_tar.py")
ORIGINAL_INIT = REPO_ROOT / "core" / "initrd" / "original-init"
EXPECTED_MODELS = ("PA2671", "DPD2540")
EXPECTED_KERNEL_PREFIX = "6.12.58"
PYTHON_MIN = (3, 10)
ARTIFACT_NAMES = {
    "package": "release.tar",
    "rootfs": "kde-rootfs.img",
}
PYTHON_RUNTIME_NAME = "python-runtime*.tar.*"
PYTHON_RUNTIME_RE = re.compile(
    r"^python-runtime.*\.(?:tar\.gz|tar\.xz|tar\.bz2|tar\.zst|tgz|txz|tar)$",
    re.IGNORECASE,
)
PREBUILT_PREFIX = "bml-prebuilt"
PREBUILT_MANIFEST_NAME = "prebuilt-manifest.json"
PREBUILT_COMPONENT_SUBDIRS = ("bridges", "kernel-assets", "python-runtime")
PREBUILT_ARCHIVE_RE = re.compile(
    r"^bml-prebuilt-.*\.(?:tar\.gz|tgz)$", re.IGNORECASE)
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
PREBUILT_FORBIDDEN_SUFFIXES = (".mbn", ".mdt", ".qcn")
PREBUILT_FORBIDDEN_PATH_MARKERS = (
    "vendor/firmware",
    "firmware/",
    "firmware_manifest",
    "firmware-manifest",
    "firmwaremanifest",
)
PYTHON_INTERPRETER_CANDIDATES = (
    "bin/python3", "bin/python", "python3", "python",
    "usr/bin/python3", "usr/bin/python",
)
PROBE_COMMAND = (
    "echo MODEL=$(getprop ro.product.model);"
    "echo DEVICE=$(getprop ro.product.device);"
    "echo KERNEL=$(uname -r);"
    "echo VBOOT=$(getprop ro.boot.verifiedbootstate);"
    "echo LOCKED=$(getprop ro.boot.flash.locked);"
    "echo SELINUX=$(getenforce);"
    "echo OOPS=$(cat /proc/sys/kernel/panic_on_oops);"
    "echo UID=$(id -u)"
)
AFTER_DEVICE_CHECKS = (
    "su_root",
    "device_model",
    "kernel_version",
    "stock_verified_boot",
    "stock_bootloader_locked",
    "stock_selinux",
    "stock_panic_on_oops",
)
AFTER_ROOT_CHECKS = (
    "device_model",
    "kernel_version",
    "stock_verified_boot",
    "stock_bootloader_locked",
    "stock_selinux",
    "stock_panic_on_oops",
)
CHECK_TITLES = {
    "zh": {
        "python_version": "Python 版本",
        "adb_available": "ADB 可用性",
        "adb_devices": "ADB 设备与授权",
        "su_root": "su Root 权限",
        "device_model": "机型匹配",
        "kernel_version": "内核版本",
        "stock_verified_boot": "Verified Boot 状态",
        "stock_bootloader_locked": "Bootloader 锁状态",
        "stock_selinux": "SELinux 模式",
        "stock_panic_on_oops": "panic_on_oops 内核保护",
        "local_artifacts": "本地部署产物",
    },
    "en": {
        "python_version": "Python version",
        "adb_available": "ADB availability",
        "adb_devices": "ADB device & authorization",
        "su_root": "su root access",
        "device_model": "Device model",
        "kernel_version": "Kernel version",
        "stock_verified_boot": "Verified Boot state",
        "stock_bootloader_locked": "Bootloader lock state",
        "stock_selinux": "SELinux mode",
        "stock_panic_on_oops": "panic_on_oops protection",
        "local_artifacts": "Local deployment artifacts",
    },
}

STEP_DESCRIPTIONS = {
    "zh": {
        "verify_adb_and_device_invariants":
            "校验 ADB、设备型号、内核与原厂安全不变量",
        "extract_readonly_device_blobs": "只读提取原厂固件与硬件拓扑信息",
        "skip_blob_extraction": "跳过固件提取",
        "deploy_controller_tree": "部署设备端控制器代码树",
        "deploy_local_nopc_runtime": "部署拔线本地 No-PC 运行时",
        "provision_python_runtime": "校验并安装 ARM64 Python 3 运行时",
        "generate_and_install_bml_boot": "生成并安装 bml-boot 入口脚本",
        "install_and_syntax_check_boot_linux_sh":
            "安装并语法检查 boot-linux.sh",
        "install_kde_rootfs_image": "安装 KDE rootfs 镜像并校验 SHA-256",
        "push_and_verify_release_package": "推送 release 包并校验 SHA-256",
        "check_device_python_runtime_and_complete_local_backend":
            "检查设备端 Python 与本地后端完整性",
        "provision_embedded_package_python_runtime":
            "安装 release 包内嵌的 Python 运行时",
        "initialize_and_install_m3_metadata": "初始化并安装 M3 持久化元数据",
        "provision_carrier": "灌装设备端 No-PC 启动载体",
        "run_four_gate_stage_only": "执行四门禁 stage-only 校验",
    },
    "en": {
        "verify_adb_and_device_invariants":
            "Verify ADB, device model, kernel and Stock invariants",
        "extract_readonly_device_blobs":
            "Extract Stock firmware and topology read-only",
        "skip_blob_extraction": "Skip firmware extraction",
        "deploy_controller_tree": "Deploy on-device controller tree",
        "deploy_local_nopc_runtime": "Deploy unplugged No-PC runtime",
        "provision_python_runtime": "Validate and install ARM64 Python 3 runtime",
        "generate_and_install_bml_boot": "Generate and install bml-boot wrapper",
        "install_and_syntax_check_boot_linux_sh":
            "Install and syntax-check boot-linux.sh",
        "install_kde_rootfs_image": "Install and SHA-256 verify KDE rootfs",
        "push_and_verify_release_package": "Push and SHA-256 verify release package",
        "check_device_python_runtime_and_complete_local_backend":
            "Check device Python and complete local backend",
        "provision_embedded_package_python_runtime":
            "Install embedded package Python runtime",
        "initialize_and_install_m3_metadata":
            "Initialize and install M3 metadata",
        "provision_carrier": "Provision on-device No-PC carrier",
        "run_four_gate_stage_only": "Run fail-closed four-gate stage-only check",
    },
}


def tr(lang: str, zh_text: str, en_text: str) -> str:
    return zh_text if lang == "zh" else en_text


def resolve_language(value: str) -> str:
    if value in ("zh", "en"):
        return value
    env_locale = " ".join(
        os.environ.get(name, "")
        for name in ("LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"))
    if "zh" in env_locale.lower():
        return "zh"
    try:
        system_locale = locale.getlocale()[0] or ""
    except (ValueError, AttributeError):
        system_locale = ""
    lowered = system_locale.lower()
    if "zh" in lowered or "chinese" in lowered:
        return "zh"
    return "en"


def run_process(cmd: list[str], timeout: int = 60) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        return 127, "", "executable not found in PATH"
    except subprocess.TimeoutExpired:
        return 124, "", f"command timed out after {timeout}s"
    except OSError as exc:
        return 126, "", f"command failed: {type(exc).__name__}"
    return proc.returncode, proc.stdout or "", proc.stderr or ""


def run_adb_command(args: list[str], serial: str | None = None,
                    timeout: int = 30) -> tuple[int, str, str]:
    cmd = ["adb"]
    if serial:
        cmd.extend(["-s", serial])
    cmd.extend(args)
    return run_process(cmd, timeout=timeout)


def run_deployer(deploy_args: list[str],
                 timeout: int = 3600) -> tuple[int, str, str]:
    cmd = [sys.executable, str(DEPLOYER)]
    cmd.extend(deploy_args)
    return run_process(cmd, timeout=timeout)


def redact_text(text: str, secrets: set[str]) -> str:
    result = text or ""
    for secret in sorted(
            (item for item in secrets if item), key=len, reverse=True):
        result = result.replace(secret, "<redacted>")
    return result


def display_path(path: Path) -> str:
    resolved = path.resolve()
    for base in (Path.cwd(), REPO_ROOT):
        try:
            return resolved.relative_to(base.resolve()).as_posix()
        except (OSError, ValueError):
            continue
    return str(path)


def _artifact_label(kind: str) -> str:
    if kind == "python_runtime":
        return PYTHON_RUNTIME_NAME
    return ARTIFACT_NAMES[kind]


def _artifact_entry(kind: str, path: Path) -> dict:
    return {
        "kind": kind,
        "found": True,
        "name": path.name,
        "path": display_path(path),
        "abs_path": str(path.resolve()),
        "bytes": path.stat().st_size,
        "expected": _artifact_label(kind),
    }


def _missing_artifact(kind: str, path: Path | None = None) -> dict:
    return {
        "kind": kind,
        "found": False,
        "name": path.name if path is not None else None,
        "path": str(path) if path is not None else None,
        "abs_path": str(path.resolve()) if path is not None else None,
        "bytes": None,
        "expected": _artifact_label(kind),
    }


def _candidate_roots(base: Path | None = None) -> list[Path]:
    if base is not None:
        root = Path(base)
        ordered = [root / "out", root]
    else:
        cwd = Path.cwd()
        ordered = [cwd / "out", cwd]
        if REPO_ROOT != cwd:
            ordered.extend([REPO_ROOT / "out", REPO_ROOT])
    roots = []
    seen = set()
    for item in ordered:
        try:
            key = str(item.resolve())
        except OSError:
            key = str(item)
        if key in seen or not item.is_dir():
            continue
        seen.add(key)
        roots.append(item)
    return roots


def _find_in_roots(roots: list[Path], kind: str) -> Path | None:
    for root in roots:
        try:
            entries = sorted(root.iterdir(), key=lambda p: p.name.lower())
        except OSError:
            continue
        for entry in entries:
            if not entry.is_file():
                continue
            if kind == "python_runtime":
                if PYTHON_RUNTIME_RE.match(entry.name):
                    return entry
            elif entry.name == ARTIFACT_NAMES[kind]:
                return entry
    return None


def discover_artifacts(base: Path | None = None) -> dict:
    roots = _candidate_roots(base)
    artifacts = {}
    for kind in ("package", "rootfs", "python_runtime"):
        found = _find_in_roots(roots, kind)
        if found is None:
            artifacts[kind] = _missing_artifact(kind)
        else:
            artifacts[kind] = _artifact_entry(kind, found)
    return artifacts


class PrebuiltError(RuntimeError):
    def __init__(self, code: str, detail: str = ""):
        self.code = code
        self.detail = detail
        super().__init__(code + (": " + detail if detail else ""))


def _prebuilt_error_message(exc: PrebuiltError) -> str:
    labels = {
        "missing": (
            "预编译包不存在",
            "Prebuilt bundle not found"),
        "manifest_missing": (
            "预编译包缺少 prebuilt-manifest.json",
            "Prebuilt bundle is missing prebuilt-manifest.json"),
        "manifest_invalid": (
            "预编译包 prebuilt-manifest.json 无效",
            "Prebuilt bundle prebuilt-manifest.json is invalid"),
        "hash_mismatch": (
            "预编译包 SHA-256 哈希校验失败（文件被篡改或已损坏）",
            "Prebuilt bundle SHA-256 hash verification failed "
            "(tampered or corrupted)"),
        "missing_file": (
            "预编译包缺少 manifest 中声明的文件",
            "Prebuilt bundle is missing a file listed in the manifest"),
        "unexpected_file": (
            "预编译包包含 manifest 未声明的文件",
            "Prebuilt bundle contains a file not listed in the manifest"),
        "forbidden_content": (
            "预编译包包含禁止的专有厂商固件",
            "Prebuilt bundle contains forbidden proprietary vendor firmware"),
        "bad_archive": (
            "预编译压缩包损坏或包含不安全的成员",
            "Prebuilt archive is corrupted or contains unsafe members"),
        "python_runtime_missing": (
            "预编译包中未找到可用的 python-runtime 解释器",
            "No usable python-runtime interpreter found in the prebuilt "
            "bundle"),
        "build_failed": (
            "调用 build_release_tar.py 本地组装 release.tar 失败",
            "Local release.tar assembly via build_release_tar.py failed"),
        "release_missing": (
            "本地组装后未生成 release.tar 或 release-manifest.json",
            "Local assembly did not produce release.tar and "
            "release-manifest.json"),
    }
    zh, en = labels.get(
        exc.code,
        ("预编译包处理失败", "Prebuilt bundle processing failed"))
    detail = (" [" + exc.detail + "]") if exc.detail else ""
    return (
        f"{zh}{detail}，已安全中止：未构建或向设备写入任何内容。 / "
        f"{en}{detail}; aborted safely with no build or device writes."
    )


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1048576), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _prebuilt_forbidden_reason(rel: str) -> str | None:
    text = rel.replace("\\", "/").strip("/").lower()
    base = text.rsplit("/", 1)[-1]
    if any(base.endswith(suffix)
           for suffix in PREBUILT_FORBIDDEN_SUFFIXES):
        return "forbidden_firmware_extension"
    if re.search(r"\.b\d{2}$", base):
        return "forbidden_firmware_b_extension"
    for marker in PREBUILT_FORBIDDEN_PATH_MARKERS:
        if marker in text:
            return "forbidden_vendor_firmware_path"
    return None


def _validate_prebuilt_rel(rel: str) -> None:
    if (not isinstance(rel, str) or not rel or rel.startswith("/")
            or "\\" in rel):
        raise PrebuiltError("manifest_invalid", "member_path")
    parts = rel.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise PrebuiltError("manifest_invalid", "member_path")
    if parts[0] not in PREBUILT_COMPONENT_SUBDIRS:
        raise PrebuiltError("manifest_invalid", "component:" + parts[0])
    reason = _prebuilt_forbidden_reason(rel)
    if reason is not None:
        raise PrebuiltError("forbidden_content", rel + ":" + reason)


def _read_prebuilt_manifest(root: Path
                            ) -> tuple[dict, bytes, dict[str, str],
                                       dict[str, int] | None]:
    manifest_path = Path(root) / PREBUILT_MANIFEST_NAME
    if not manifest_path.is_file() or manifest_path.is_symlink():
        raise PrebuiltError("manifest_missing", PREBUILT_MANIFEST_NAME)
    try:
        raw = manifest_path.read_bytes()
    except OSError as exc:
        raise PrebuiltError(
            "manifest_invalid", type(exc).__name__) from None
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise PrebuiltError("manifest_invalid", "json") from None
    if (not isinstance(doc, dict) or doc.get("schema") != 1
            or doc.get("kind") != "bml-prebuilt-bundle"):
        raise PrebuiltError("manifest_invalid", "schema")
    files = doc.get("files")
    if not isinstance(files, dict) or not files:
        raise PrebuiltError("manifest_invalid", "files")
    validated: dict[str, str] = {}
    for rel, digest in files.items():
        _validate_prebuilt_rel(rel)
        if not isinstance(digest, str) or not HEX64_RE.match(digest):
            raise PrebuiltError("manifest_invalid", "sha256:" + str(rel))
        validated[rel] = digest.lower()
    sizes = doc.get("sizes")
    validated_sizes = None
    if sizes is not None:
        if not isinstance(sizes, dict) or set(sizes) != set(files):
            raise PrebuiltError("manifest_invalid", "sizes")
        validated_sizes = {}
        for rel, size in sizes.items():
            if type(size) is not int or size < 0:
                raise PrebuiltError("manifest_invalid", "sizes:" + rel)
            validated_sizes[rel] = size
    for subdir in PREBUILT_COMPONENT_SUBDIRS:
        if not any(rel.startswith(subdir + "/") for rel in validated):
            raise PrebuiltError(
                "manifest_invalid", "component:" + subdir)
    return doc, raw, validated, validated_sizes


def _verify_prebuilt_tree(root: Path, manifest_files: dict[str, str],
                          manifest_sizes: dict[str, int] | None) -> None:
    root = Path(root)
    if not root.is_dir():
        raise PrebuiltError("manifest_invalid", "root_not_directory")
    actual: dict[str, Path] = {}
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        if rel == PREBUILT_MANIFEST_NAME:
            continue
        if path.is_symlink():
            raise PrebuiltError("unexpected_file", rel + ":symlink")
        reason = _prebuilt_forbidden_reason(rel)
        if reason is not None:
            raise PrebuiltError("forbidden_content", rel + ":" + reason)
        if path.is_dir():
            continue
        if not path.is_file():
            raise PrebuiltError("unexpected_file", rel + ":not_regular")
        if rel not in manifest_files:
            raise PrebuiltError("unexpected_file", rel)
        actual[rel] = path
    missing = sorted(set(manifest_files) - set(actual))
    if missing:
        raise PrebuiltError("missing_file", missing[0])
    for rel, expected in sorted(manifest_files.items()):
        path = actual[rel]
        if (manifest_sizes is not None
                and path.stat().st_size != manifest_sizes[rel]):
            raise PrebuiltError("hash_mismatch", rel + ":size")
        if _sha256_file(path) != expected:
            raise PrebuiltError("hash_mismatch", rel)


def _prebuilt_archive_member_rel(name: str) -> str:
    if "\\" in name or name.startswith("/"):
        raise PrebuiltError("bad_archive", name)
    parts = [part for part in name.split("/") if part not in ("", ".")]
    if not parts or any(part == ".." for part in parts):
        raise PrebuiltError("bad_archive", name)
    if parts[0] != PREBUILT_PREFIX:
        raise PrebuiltError("bad_archive", name)
    rel = "/".join(parts[1:])
    if rel and rel != PREBUILT_MANIFEST_NAME:
        _validate_prebuilt_rel(rel)
    return rel


def _extract_prebuilt_archive(archive_path: Path, work_dir: Path) -> None:
    try:
        archive = tarfile.open(str(archive_path), "r:gz")
    except (tarfile.TarError, OSError, EOFError):
        raise PrebuiltError("bad_archive", "not_tar_gz") from None
    try:
        if work_dir.exists():
            shutil.rmtree(work_dir)
        work_dir.mkdir(parents=True, exist_ok=False)
        seen: set[str] = set()
        with archive:
            for member in archive.getmembers():
                rel = _prebuilt_archive_member_rel(member.name)
                if member.isdir():
                    continue
                if (member.issym() or member.islnk()
                        or not member.isreg()):
                    raise PrebuiltError("bad_archive", member.name)
                if not rel:
                    raise PrebuiltError("bad_archive", member.name)
                if rel in seen:
                    raise PrebuiltError(
                        "bad_archive", "duplicate:" + rel)
                seen.add(rel)
                target = work_dir / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                extracted = archive.extractfile(member)
                if extracted is None:
                    raise PrebuiltError("bad_archive", member.name)
                target.write_bytes(extracted.read())
    except (OSError, tarfile.TarError) as exc:
        raise PrebuiltError("bad_archive", type(exc).__name__) from None


def verify_prebuilt(path: Path) -> dict:
    """Fail-closed verification of a prebuilt bundle directory or archive."""
    path = Path(path)
    if path.is_dir():
        root = path
        if (not (root / PREBUILT_MANIFEST_NAME).is_file()
                and (root / PREBUILT_PREFIX
                     / PREBUILT_MANIFEST_NAME).is_file()):
            root = root / PREBUILT_PREFIX
        _doc, raw, files, sizes = _read_prebuilt_manifest(root)
        _verify_prebuilt_tree(root, files, sizes)
        kind = "directory"
        archive_sha = None
    elif path.is_file():
        work_dir = Path.cwd() / "out" / ".bml-prebuilt-unpacked"
        _extract_prebuilt_archive(path, work_dir)
        _doc, raw, files, sizes = _read_prebuilt_manifest(work_dir)
        _verify_prebuilt_tree(work_dir, files, sizes)
        root = work_dir
        kind = "archive"
        archive_sha = _sha256_file(path)
    else:
        raise PrebuiltError("missing", str(path))
    return {
        "path": path,
        "kind": kind,
        "root": root,
        "sha256": archive_sha,
        "manifest_sha256": hashlib.sha256(raw).hexdigest(),
        "files_count": len(files),
        "bridges_dir": root / "bridges",
        "kernel_assets_dir": root / "kernel-assets",
        "python_runtime_dir": root / "python-runtime",
    }


def discover_prebuilt(base: Path | None = None) -> Path | None:
    roots = _candidate_roots(base)
    for root in roots:
        candidate = root / "prebuilt"
        if candidate.exists():
            return candidate
    for root in roots:
        try:
            entries = sorted(root.iterdir(), key=lambda p: p.name.lower())
        except OSError:
            continue
        for entry in entries:
            if (entry.is_file()
                    and PREBUILT_ARCHIVE_RE.match(entry.name)):
                return entry
    return None


def _find_prebuilt_python_binary(runtime_dir: Path) -> Path | None:
    for rel in PYTHON_INTERPRETER_CANDIDATES:
        candidate = runtime_dir / rel
        if candidate.is_file() and not candidate.is_symlink():
            return candidate
    for path in sorted(runtime_dir.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        if re.match(r"^python(?:3(?:\.\d+)?)?$", path.name.lower()):
            return path
    return None


def assemble_release_from_prebuilt(info: dict) -> dict:
    """Build out/release.tar + out/release-manifest.json + python runtime."""
    out_dir = Path.cwd() / "out"
    out_dir.mkdir(parents=True, exist_ok=True)
    release_path = out_dir / "release.tar"
    manifest_path = out_dir / "release-manifest.json"
    python_bin = _find_prebuilt_python_binary(info["python_runtime_dir"])
    if python_bin is None:
        raise PrebuiltError(
            "python_runtime_missing", "python-runtime")
    cmd = [
        sys.executable, str(BUILDER),
        "--out", str(release_path),
        "--repo-root", str(REPO_ROOT),
        "--python-bin", str(python_bin),
        "--bridges-dir", str(info["bridges_dir"]),
        "--assets-dir", str(info["kernel_assets_dir"]),
        "--generate-manifest", str(manifest_path),
        "--verify-double-build",
    ]
    if ORIGINAL_INIT.is_file():
        cmd.extend([
            "--original-init", str(ORIGINAL_INIT),
            "--require-original-init",
        ])
    rc, out, err = run_process(cmd, timeout=600)
    if rc != 0:
        for leftover in (release_path, manifest_path):
            try:
                if leftover.is_file():
                    leftover.unlink()
            except OSError:
                pass
        lines = [line for line in (err or out or "").splitlines()
                 if line.strip()]
        tail = lines[-1][:200] if lines else f"rc={rc}"
        raise PrebuiltError("build_failed", tail)
    if not release_path.is_file() or not manifest_path.is_file():
        raise PrebuiltError(
            "release_missing", "release.tar/release-manifest.json")
    return {
        "release": release_path,
        "manifest": manifest_path,
        "python_bin": python_bin,
    }


def summarize_prebuilt(info: dict | None) -> dict | None:
    if not info:
        return None
    return {
        "found": True,
        "path": display_path(Path(info["path"])),
        "kind": info["kind"],
        "verified": True,
        "files_count": info["files_count"],
        "sha256": info["sha256"],
        "manifest_sha256": info["manifest_sha256"],
        "assembled": bool(info.get("assembled")),
        "release": info.get("release"),
        "release_manifest": info.get("release_manifest"),
        "python_runtime": display_path(Path(info["python_runtime_dir"])),
    }


def resolve_artifacts(args: argparse.Namespace) -> dict:
    discovered = discover_artifacts()
    explicit_paths = {
        "package": args.package,
        "rootfs": args.rootfs,
        "python_runtime": args.python_runtime,
    }
    artifacts = {}
    for kind in ("package", "rootfs", "python_runtime"):
        explicit = explicit_paths[kind]
        if explicit:
            candidate = Path(explicit).expanduser()
            if candidate.is_file():
                artifacts[kind] = _artifact_entry(kind, candidate)
            else:
                artifacts[kind] = _missing_artifact(kind, candidate)
        else:
            artifacts[kind] = discovered[kind]
    return artifacts


def summarize_artifacts(artifacts: dict) -> dict:
    summary = {}
    for kind in ("package", "rootfs", "python_runtime"):
        entry = artifacts[kind]
        summary[kind] = {
            "found": entry["found"],
            "name": entry["name"],
            "path": entry["path"],
            "bytes": entry["bytes"],
            "expected": entry["expected"],
        }
    return summary


def _make_check(check_id: str, status: str, detail: str, hint: str,
                lang: str) -> dict:
    return {
        "id": check_id,
        "title": CHECK_TITLES[lang].get(check_id, check_id),
        "status": status,
        "detail": detail,
        "hint": hint,
    }


def _append_skipped(checks: list[dict], ids: tuple[str, ...],
                    lang: str) -> None:
    detail = tr(lang, "未执行：ADB/设备不可用",
                "Not run: ADB/device unavailable")
    for check_id in ids:
        checks.append(_make_check(check_id, "skip", detail, "", lang))


def parse_adb_devices(output: str) -> list[dict]:
    devices = []
    for raw in output.splitlines():
        line = raw.strip()
        if (not line or line.startswith("List of devices")
                or line.startswith("*")):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        state = parts[1]
        if state == "no" and len(parts) >= 3 and parts[2] == "permissions":
            state = "no permissions"
        devices.append({"serial": parts[0], "state": state})
    return devices


def artifact_check(artifacts: dict, lang: str) -> dict:
    missing = [
        _artifact_label(kind)
        for kind in ("package", "rootfs", "python_runtime")
        if not artifacts[kind]["found"]
    ]
    if not missing:
        detail = tr(
            lang,
            "已找到 release.tar、kde-rootfs.img 和 ARM64 python-runtime 压缩包",
            "Found release.tar, kde-rootfs.img and ARM64 python-runtime archive")
        return _make_check("local_artifacts", "pass", detail, "", lang)
    detail = tr(lang, "缺少: " + ", ".join(missing),
                "missing: " + ", ".join(missing))
    hint = tr(
        lang,
        "请按 docs/BEGINNER_GUIDE_zh.md 准备产物，或用 "
        "--package/--rootfs/--python-runtime 指定路径。",
        "Prepare artifacts per docs/BEGINNER_GUIDE.md or pass "
        "--package/--rootfs/--python-runtime.")
    return _make_check("local_artifacts", "warn", detail, hint, lang)


def run_doctor(selected_serial: str | None, lang: str,
               artifacts: dict) -> tuple[dict, set[str]]:
    checks: list[dict] = []
    secrets: set[str] = set()
    bound_serial: str | None = None
    if selected_serial:
        secrets.add(selected_serial)
    device_info = None

    py_version = ".".join(str(part) for part in sys.version_info[:3])
    if sys.version_info >= PYTHON_MIN:
        detail = tr(lang, f"Python {py_version}（满足 >= 3.10）",
                    f"Python {py_version} (>= 3.10)")
        checks.append(_make_check("python_version", "pass", detail, "", lang))
    else:
        detail = tr(lang, f"Python {py_version}（需要 >= 3.10）",
                    f"Python {py_version} (>= 3.10 required)")
        hint = tr(
            lang,
            "请安装 Python 3.10 或更高版本，并确保 python3/python 在 PATH 中。",
            "Install Python 3.10+ and make sure python3/python is on PATH.")
        checks.append(_make_check("python_version", "fail", detail, hint, lang))

    rc, out, err = run_adb_command(["version"], timeout=20)
    if rc != 0:
        lowered = (err + " " + out).lower()
        if rc in (126, 127) or "not found" in lowered:
            detail = tr(lang, "未找到 adb 可执行文件",
                        "adb executable not found in PATH")
        elif rc == 124:
            detail = tr(lang, "adb version 超时",
                        "adb version timed out")
        else:
            detail = tr(lang, f"adb 启动失败 (rc={rc})",
                        f"adb failed (rc={rc})")
        hint = tr(
            lang,
            "请安装 Android Platform Tools（adb），并将其加入系统 PATH 后重试。",
            "Install Android Platform Tools (adb), add it to PATH, and retry.")
        checks.append(_make_check("adb_available", "fail", detail, hint, lang))
        _append_skipped(checks, ("adb_devices",) + AFTER_DEVICE_CHECKS, lang)
        checks.append(artifact_check(artifacts, lang))
        blockers = [item["id"] for item in checks if item["status"] == "fail"]
        return ({"ok": not blockers, "checks": checks, "blockers": blockers,
                 "device": None, "selected_serial": bound_serial}, secrets)

    first_line = next(
        (line.strip() for line in out.splitlines() if line.strip()), "adb")
    checks.append(_make_check(
        "adb_available", "pass", first_line[:120], "", lang))

    rc, out, err = run_adb_command(["devices", "-l"], timeout=20)
    if rc != 0:
        detail = tr(lang, f"adb devices 失败 (rc={rc})",
                    f"adb devices failed (rc={rc})")
        hint = tr(
            lang,
            "请检查 USB 线与驱动，可尝试执行 adb kill-server 后重新插线。",
            "Check the USB cable/driver, run adb kill-server, and replug.")
        checks.append(_make_check("adb_devices", "fail", detail, hint, lang))
        _append_skipped(checks, AFTER_DEVICE_CHECKS, lang)
        checks.append(artifact_check(artifacts, lang))
        blockers = [item["id"] for item in checks if item["status"] == "fail"]
        return ({"ok": not blockers, "checks": checks, "blockers": blockers,
                 "device": None, "selected_serial": bound_serial}, secrets)

    devices = parse_adb_devices(out)
    for device in devices:
        secrets.add(device["serial"])
    target = None
    if not devices:
        detail = tr(lang, "未检测到 ADB 设备 (0 devices)",
                    "No ADB device detected (0 devices)")
        hint = tr(
            lang,
            "请用数据线连接平板，在开发者选项中打开 USB 调试，"
            "并在弹窗中点击“允许 USB 调试”，然后重新运行。",
            "Connect the tablet over USB, enable USB debugging in Developer "
            "options, tap Allow USB debugging, then rerun.")
        checks.append(_make_check("adb_devices", "fail", detail, hint, lang))
    elif selected_serial:
        matches = [item for item in devices
                   if item["serial"] == selected_serial]
        if not matches:
            detail = tr(
                lang,
                "指定的 --serial 设备未连接 (specified device not connected)",
                "Specified --serial device is not connected")
            hint = tr(
                lang,
                "请确认 --serial 指定的设备已连接并授权，或去掉 --serial "
                "让脚本自动选择唯一设备。",
                "Confirm the --serial device is connected and authorized, "
                "or omit --serial to auto-select the only device.")
            checks.append(_make_check("adb_devices", "fail", detail, hint, lang))
        else:
            target = matches[0]
    elif len(devices) > 1:
        detail = tr(
            lang,
            f"检测到 {len(devices)} 台设备，需要 --serial 指定目标 "
            "(multiple devices; pass --serial)",
            f"Multiple ADB devices detected: {len(devices)}; pass --serial")
        hint = tr(
            lang,
            "请断开其他设备，或使用 --serial <设备序列号> 明确指定目标；"
            "序列号仅用于连接，不会写入报告。",
            "Unplug other devices or pass --serial <device-serial>; the "
            "serial is never written to the report.")
        checks.append(_make_check("adb_devices", "fail", detail, hint, lang))
    else:
        target = devices[0]

    if target is not None:
        state = target["state"]
        if state == "device":
            bound_serial = target["serial"]
            detail = tr(lang, "已连接 1 台已授权设备 (state=device)",
                        "Connected authorized device (state=device)")
            checks.append(_make_check(
                "adb_devices", "pass", detail, "", lang))
        else:
            if state == "unauthorized":
                detail = tr(lang, "设备未授权 (state=unauthorized)",
                            "Device unauthorized (state=unauthorized)")
                hint = tr(
                    lang,
                    "请解锁平板并在弹窗中点击“允许 USB 调试”；如无弹窗，"
                    "在开发者选项里撤销 USB 调试授权后重新插线。",
                    "Unlock the tablet and tap Allow USB debugging; if there "
                    "is no prompt, revoke USB debugging authorizations and "
                    "replug.")
            elif state == "offline":
                detail = tr(lang, "设备离线 (state=offline)",
                            "Device offline (state=offline)")
                hint = tr(
                    lang,
                    "请重新插拔 USB 线，或执行 adb kill-server 后重试。",
                    "Replug the USB cable or run adb kill-server and retry.")
            elif state == "no permissions":
                detail = tr(lang, "USB 权限不足 (state=no permissions)",
                            "USB permission denied (state=no permissions)")
                hint = tr(
                    lang,
                    "请检查系统 USB/udev 权限，或换用管理员终端重新运行。",
                    "Check host USB/udev permissions or rerun as an admin "
                    "terminal.")
            else:
                detail = tr(lang, f"设备状态异常 (state={state})",
                            f"Unexpected device state (state={state})")
                hint = tr(
                    lang,
                    "请确认设备已正常启动并处于 Android 系统，然后重新插线。",
                    "Make sure the device is booted into Android and replug.")
            checks.append(_make_check("adb_devices", "fail", detail, hint, lang))
            target = None

    if target is None:
        _append_skipped(checks, AFTER_DEVICE_CHECKS, lang)
        checks.append(artifact_check(artifacts, lang))
        blockers = [item["id"] for item in checks if item["status"] == "fail"]
        return ({"ok": not blockers, "checks": checks, "blockers": blockers,
                 "device": None, "selected_serial": bound_serial}, secrets)

    escaped = PROBE_COMMAND.replace("'", "'\\''")
    rc, out, err = run_adb_command(
        ["shell", "su -W -c '" + escaped + "'"],
        serial=target["serial"], timeout=30)
    safe_err = redact_text(err.strip(), secrets)[:160]
    values: dict[str, str] = {}
    if rc == 0:
        for line in out.splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip()
    su_ok = rc == 0 and values.get("UID") == "0"
    if not su_ok:
        if rc != 0:
            detail = tr(
                lang,
                f"su root 不可用 (root shell failed rc={rc})",
                f"su root unavailable (root shell failed rc={rc})")
        else:
            detail = tr(
                lang,
                f"当前 uid={values.get('UID', 'unknown')}，不是 root (uid != 0)",
                f"uid={values.get('UID', 'unknown')} is not root (expected 0)")
        if safe_err:
            detail += ": " + safe_err
        hint = tr(
            lang,
            "请先在原厂 Android 上启用你已有的合法 su/root 权限"
            "（本工具不提供提权或解锁），确认 "
            "`adb shell su -W -c id -u` 返回 0 后重试。",
            "Enable your existing legitimate su/root on Stock Android first "
            "(no exploit/unlock is provided), confirm "
            "`adb shell su -W -c id -u` returns 0, then retry.")
        checks.append(_make_check("su_root", "fail", detail, hint, lang))
        _append_skipped(checks, AFTER_ROOT_CHECKS, lang)
        checks.append(artifact_check(artifacts, lang))
        blockers = [item["id"] for item in checks if item["status"] == "fail"]
        return ({"ok": not blockers, "checks": checks, "blockers": blockers,
                 "device": None, "selected_serial": bound_serial}, secrets)

    checks.append(_make_check(
        "su_root", "pass", tr(lang, "uid=0（su -W shell 正常）",
                              "uid=0 (su -W shell OK)"), "", lang))

    model = values.get("MODEL", "")
    device_code = values.get("DEVICE", "")
    if model in EXPECTED_MODELS and device_code in EXPECTED_MODELS:
        detail = f"MODEL={model} DEVICE={device_code}"
        checks.append(_make_check("device_model", "pass", detail, "", lang))
    else:
        detail = (f"MODEL={model or 'missing'} "
                  f"DEVICE={device_code or 'missing'}")
        hint = tr(
            lang,
            "本一键脚本仅支持 vivo Pad6 Pro（PA2671 / DPD2540）；"
            "其他机型请参考 docs/PORTING_GUIDE_zh.md 适配。",
            "This one-click installer supports vivo Pad6 Pro only "
            "(PA2671 / DPD2540); see docs/PORTING_GUIDE.md to port others.")
        checks.append(_make_check("device_model", "fail", detail, hint, lang))

    kernel = values.get("KERNEL", "")
    if kernel.startswith(EXPECTED_KERNEL_PREFIX):
        checks.append(_make_check(
            "kernel_version", "pass", f"KERNEL={kernel}", "", lang))
    else:
        detail = tr(
            lang,
            f"KERNEL={kernel or 'missing'}（需要前缀 {EXPECTED_KERNEL_PREFIX}）",
            f"KERNEL={kernel or 'missing'} (expected prefix "
            f"{EXPECTED_KERNEL_PREFIX})")
        hint = tr(
            lang,
            "检测到 Android OTA 内核不匹配：请使用匹配的 6.12.58 固件，"
            "或运行 python3 tools/ota_calibrate/calibrate_ota.py "
            "--profile devices/vivo-pad6-pro-sm8850/device.yaml 重新校准。",
            "Android OTA kernel mismatch: use matching 6.12.58 firmware or "
            "recalibrate with python3 tools/ota_calibrate/calibrate_ota.py "
            "--profile devices/vivo-pad6-pro-sm8850/device.yaml.")
        checks.append(_make_check("kernel_version", "fail", detail, hint, lang))

    stock_hint = tr(
        lang,
        "请长按电源键重启回原厂 Android，保持 Bootloader 锁定"
        "（green / locked=1 / Enforcing / panic_on_oops=1）；"
        "本工具不会解锁 BL、刷写分区或关闭 SELinux。",
        "Reboot back to Stock Android and keep the bootloader locked "
        "(green / locked=1 / Enforcing / panic_on_oops=1); this tool never "
        "unlocks, flashes partitions or disables SELinux.")
    stock_specs = (
        ("stock_verified_boot", "VBOOT", "green"),
        ("stock_bootloader_locked", "LOCKED", "1"),
        ("stock_selinux", "SELINUX", "Enforcing"),
        ("stock_panic_on_oops", "OOPS", "1"),
    )
    for check_id, key, expected in stock_specs:
        actual = values.get(key, "")
        if actual == expected:
            checks.append(_make_check(
                check_id, "pass", f"{key}={actual}", "", lang))
        else:
            detail = f"{key}={actual or 'missing'} (required {expected})"
            checks.append(_make_check(
                check_id, "fail", detail, stock_hint, lang))

    device_info = {
        "redacted": True,
        "authorized": True,
        "model": model,
        "device_code": device_code,
        "kernel": kernel,
        "invariants": {
            "verified_boot": values.get("VBOOT", ""),
            "flash_locked": values.get("LOCKED", ""),
            "selinux": values.get("SELINUX", ""),
            "panic_on_oops": values.get("OOPS", ""),
        },
    }
    checks.append(artifact_check(artifacts, lang))
    blockers = [item["id"] for item in checks if item["status"] == "fail"]
    return ({"ok": not blockers, "checks": checks, "blockers": blockers,
             "device": device_info, "selected_serial": bound_serial}, secrets)


def collect_apply_blockers(doctor: dict, artifacts: dict,
                           lang: str) -> list[dict]:
    blockers = [item for item in doctor["checks"]
                if item["status"] == "fail"]
    hints = {
        "package": tr(
            lang,
            "缺少 release.tar：请按 docs/BEGINNER_GUIDE_zh.md 准备，"
            "或用 --package 指定。",
            "Missing release.tar: prepare per docs/BEGINNER_GUIDE.md or "
            "pass --package."),
        "rootfs": tr(
            lang,
            "缺少 kde-rootfs.img：请按 docs/BEGINNER_GUIDE_zh.md 准备，"
            "或用 --rootfs 指定。",
            "Missing kde-rootfs.img: prepare per docs/BEGINNER_GUIDE.md or "
            "pass --rootfs."),
        "python_runtime": tr(
            lang,
            "缺少 ARM64 python-runtime*.tar.*：请准备 ARM64 Python 3 "
            "运行时压缩包，或用 --python-runtime 指定。",
            "Missing ARM64 python-runtime*.tar.*: prepare an ARM64 Python 3 "
            "runtime archive or pass --python-runtime."),
    }
    for kind in ("package", "rootfs", "python_runtime"):
        if artifacts[kind]["found"]:
            continue
        blockers.append({
            "id": "artifact_" + kind,
            "title": tr(lang, "缺少部署产物", "Missing deployment artifact"),
            "status": "fail",
            "detail": tr(lang, f"缺少 {_artifact_label(kind)}",
                         f"missing {_artifact_label(kind)}"),
            "hint": hints[kind],
        })
    return blockers


def render_doctor(doctor: dict, artifacts: dict, lang: str) -> str:
    lines = [
        tr(lang,
           f"BareMetal Android Linux v{VERSION} — 一键环境与设备体检",
           f"BareMetal Android Linux v{VERSION} — Environment & Device Doctor"),
    ]
    for check in doctor["checks"]:
        status = check["status"].upper()
        lines.append(
            f"[{status}] {check['title']}: {check['detail']}")
        if check.get("hint") and check["status"] in ("fail", "warn"):
            lines.append("       " + tr(lang, "建议: ", "Hint: ")
                         + check["hint"])
    lines.append(tr(lang, "本地待部署产物扫描:", "Local artifact scan:"))
    for kind in ("package", "rootfs", "python_runtime"):
        entry = artifacts[kind]
        label = _artifact_label(kind)
        if entry["found"]:
            lines.append(f"  - {label}: {entry['path']} "
                         f"({entry['bytes']} B)")
        else:
            lines.append("  - " + label + tr(lang, ": 未找到", ": not found"))
    if doctor["blockers"]:
        lines.append(tr(
            lang,
            f"体检结果: 未通过（{len(doctor['blockers'])} 个阻断项）",
            f"Doctor result: FAILED ({len(doctor['blockers'])} blockers)"))
    else:
        lines.append(tr(lang, "体检结果: 通过", "Doctor result: PASS"))
    return "\n".join(lines)


def render_blockers(blockers: list[dict], lang: str) -> str:
    lines = [tr(lang, "阻断项与修复建议:", "Blockers and fixes:")]
    for index, item in enumerate(blockers, 1):
        lines.append(f"{index}. {item['title']}: {item['detail']}")
        if item.get("hint"):
            lines.append("   " + tr(lang, "修复建议: ", "Fix: ")
                         + item["hint"])
    lines.append(tr(
        lang,
        "已安全中止：未向设备写入任何文件。",
        "Aborted safely: no files were written to the device."))
    return "\n".join(lines)


def summarize_plan(plan: dict) -> dict:
    python_runtime = plan.get("python_runtime") or {}
    return {
        "device_profile": plan.get("device_profile"),
        "soc": plan.get("soc"),
        "model_ids": plan.get("model_ids"),
        "dry_run": plan.get("dry_run"),
        "device_actions": plan.get("device_actions"),
        "steps": list(plan.get("steps") or []),
        "package": plan.get("package"),
        "package_sha256": plan.get("package_sha256"),
        "rootfs": plan.get("rootfs"),
        "rootfs_sha256": plan.get("rootfs_sha256"),
        "rootfs_bytes": plan.get("rootfs_bytes"),
        "python_runtime_enabled": bool(python_runtime.get("enabled")),
        "python_runtime_source": python_runtime.get("source"),
    }


def render_plan_summary(summary: dict, lang: str) -> str:
    lines = [
        tr(lang,
           "只读演练计划（零设备写入）",
           "Read-only dry-run plan (zero device writes)"),
    ]
    lines.append(
        tr(lang, "设备配置: ", "Device profile: ")
        + f"{summary.get('device_profile')} ({summary.get('soc')})")
    lines.append(
        tr(lang, "release 包: ", "Release package: ")
        + (str(summary.get("package")) if summary.get("package")
           else tr(lang, "未指定（跳过）", "not specified (skipped)")))
    lines.append(
        tr(lang, "KDE rootfs: ", "KDE rootfs: ")
        + (str(summary.get("rootfs")) if summary.get("rootfs")
           else tr(lang, "未指定（跳过）", "not specified (skipped)")))
    lines.append(
        tr(lang, "Python 运行时: ", "Python runtime: ")
        + (str(summary.get("python_runtime_source"))
           if summary.get("python_runtime_enabled")
           else tr(lang, "未指定（跳过）", "not specified (skipped)")))
    steps = summary.get("steps") or []
    lines.append(tr(lang, f"计划步骤 ({len(steps)}):",
                    f"Planned steps ({len(steps)}):"))
    descriptions = STEP_DESCRIPTIONS[lang]
    for index, step in enumerate(steps, 1):
        lines.append(f"  {index}. {descriptions.get(step, step)} [{step}]")
    lines.append(
        tr(lang,
           f"设备动作数: {summary.get('device_actions')} "
           "（只读演练，不会写入设备）",
           f"Device actions: {summary.get('device_actions')} "
           "(read-only dry-run; no device writes)"))
    return "\n".join(lines)


def build_deployer_args(args: argparse.Namespace, artifacts: dict,
                        dry_run: bool, serial: str | None = None) -> list[str]:
    deploy_args: list[str] = []
    if dry_run:
        deploy_args.append("--dry-run")
    for kind, flag in (
            ("package", "--package"),
            ("rootfs", "--rootfs"),
            ("python_runtime", "--python-runtime")):
        if artifacts[kind]["found"]:
            deploy_args.extend([flag, artifacts[kind]["abs_path"]])
    if artifacts["package"]["found"] and not getattr(args, "no_init_m3", False):
        deploy_args.append("--init-m3")
    effective_serial = serial if serial is not None else args.serial
    if effective_serial:
        deploy_args.extend(["--serial", effective_serial])
    if args.yes:
        deploy_args.append("--yes")
    return deploy_args


def _parse_plan_output(out: str, err: str, rc: int,
                       secrets: set[str], lang: str) -> tuple[dict | None, str]:
    safe_err = redact_text((err or "").strip(), secrets)[:300]
    if rc != 0:
        return None, tr(
            lang,
            f"部署器预检失败 (rc={rc})" + (f": {safe_err}" if safe_err else ""),
            f"Deployer preflight failed (rc={rc})"
            + (f": {safe_err}" if safe_err else ""))
    try:
        plan = json.loads(out)
    except (json.JSONDecodeError, TypeError):
        return None, tr(
            lang, "无法解析部署器返回的只读计划 JSON",
            "Cannot parse deployer dry-run plan JSON")
    if not isinstance(plan, dict):
        return None, tr(lang, "部署器返回了非法计划格式",
                        "Deployer returned an invalid plan format")
    return plan, ""


def _clean_deploy_stream(text: str, secrets: set[str]) -> str:
    cleaned = redact_text(text or "", secrets)
    marker = "Traceback (most recent call last)"
    if marker in cleaned:
        head = cleaned.split(marker, 1)[0].rstrip()
        tail_lines = [line for line in cleaned.strip().splitlines() if line]
        tail = tail_lines[-1] if tail_lines else ""
        cleaned = (head + "\n" if head else "") + "ERROR: " + tail + "\n"
    return cleaned


def _elapsed_error_report(report: dict, secrets: set[str],
                          message: str) -> None:
    report["ok"] = False
    report["error"] = message
    if "redaction" not in report:
        report["redaction"] = {"serials_redacted": True}
    report["redaction"]["secret_count"] = len([s for s in secrets if s])


def apply_deploy(args: argparse.Namespace, artifacts: dict, report: dict,
                 secrets: set[str], lang: str, emit,
                 serial: str | None = None) -> int:
    deploy_args = build_deployer_args(
        args, artifacts, dry_run=False, serial=serial)
    rc, out, err = run_deployer(deploy_args)
    safe_out = _clean_deploy_stream(out, secrets)
    safe_err = _clean_deploy_stream(err, secrets)
    if safe_out.strip():
        emit(safe_out.rstrip())
    if safe_err.strip():
        emit(safe_err.rstrip())
    report["deploy"] = {
        "invoked": True,
        "dry_run": False,
        "returncode": rc,
        "ok": rc == 0,
    }
    report["device_actions"] = None
    report["ok"] = rc == 0
    if rc == 0:
        emit(tr(
            lang,
            "部署完成。请拔掉 USB 线，在平板上运行 /sdcard/boot-linux.sh "
            "进入 KDE 桌面。",
            "Deployment complete. Unplug USB and run /sdcard/boot-linux.sh "
            "on the tablet to enter KDE."))
        return 0
    emit(tr(
        lang,
        f"部署失败 (rc={rc})：未完成设备写入，请按上方提示修复后重试。",
        f"Deployment failed (rc={rc}); fix the error above and retry."))
    return rc if rc > 0 else 1


def execute(args: argparse.Namespace, mode: str, lang: str, emit,
            json_mode: bool, secrets: set[str]) -> tuple[int, dict]:
    report = {
        "schema": 1,
        "tool": "install.py",
        "version": VERSION,
        "mode": mode,
        "lang": lang,
        "ok": False,
        "dry_run": mode != "apply",
        "device_actions": 0 if mode in ("doctor", "dry_run") else None,
        "checks": [],
        "blockers": [],
        "artifacts": {},
        "device": None,
        "plan": None,
        "plan_summary": None,
        "deploy": None,
        "interactive": None,
        "prebuilt": None,
        "redaction": {"serials_redacted": True},
    }
    artifacts = resolve_artifacts(args)
    prebuilt_path: Path | None = None
    prebuilt_info: dict | None = None
    prebuilt_error: PrebuiltError | None = None
    explicit_prebuilt = getattr(args, "prebuilt", None)
    if explicit_prebuilt:
        candidate = Path(explicit_prebuilt).expanduser()
        prebuilt_path = candidate
        if not candidate.exists():
            prebuilt_error = PrebuiltError("missing", str(candidate))
    else:
        prebuilt_path = discover_prebuilt()
    if prebuilt_path is not None and prebuilt_error is None:
        try:
            prebuilt_info = verify_prebuilt(prebuilt_path)
            if (not artifacts["package"]["found"]
                    and not getattr(args, "package", None)):
                assembly = assemble_release_from_prebuilt(prebuilt_info)
                artifacts["package"] = _artifact_entry(
                    "package", assembly["release"])
                prebuilt_info["assembled"] = True
                prebuilt_info["release"] = display_path(
                    assembly["release"])
                prebuilt_info["release_manifest"] = display_path(
                    assembly["manifest"])
            else:
                prebuilt_info["assembled"] = False
            if not artifacts["python_runtime"]["found"]:
                artifacts["python_runtime"] = _artifact_entry(
                    "python_runtime", prebuilt_info["python_runtime_dir"])
        except PrebuiltError as exc:
            prebuilt_error = exc
    if prebuilt_error is not None:
        message = _prebuilt_error_message(prebuilt_error)
        report["artifacts"] = summarize_artifacts(artifacts)
        report["prebuilt"] = {
            "found": True,
            "path": (display_path(prebuilt_path)
                     if prebuilt_path is not None else None),
            "verified": False,
            "error": prebuilt_error.code,
            "detail": prebuilt_error.detail,
        }
        _elapsed_error_report(report, secrets, message)
        report["device_actions"] = 0
        emit("ERROR: " + message)
        return 1, report
    report["artifacts"] = summarize_artifacts(artifacts)
    report["prebuilt"] = summarize_prebuilt(prebuilt_info)
    doctor, found_secrets = run_doctor(args.serial, lang, artifacts)
    secrets.update(found_secrets)
    selected_serial = (
        doctor.pop("selected_serial", None) or args.serial)
    report["checks"] = doctor["checks"]
    report["blockers"] = list(doctor["blockers"])
    report["device"] = doctor["device"]
    report["redaction"]["secret_count"] = len(
        [item for item in secrets if item])

    emit(render_doctor(doctor, artifacts, lang))

    if mode == "doctor":
        report["ok"] = doctor["ok"]
        report["device_actions"] = 0
        return (0 if doctor["ok"] else 1), report

    if mode == "dry_run":
        explicit_missing = [
            kind for kind in ("package", "rootfs", "python_runtime")
            if artifacts[kind]["found"] is False
            and getattr(args, kind) is not None
        ]
        if explicit_missing:
            labels = ", ".join(
                _artifact_label(kind) for kind in explicit_missing)
            message = tr(
                lang, f"指定的产物文件不存在: {labels}",
                f"Specified artifact file not found: {labels}")
            _elapsed_error_report(report, secrets, message)
            emit("ERROR: " + message)
            return 2, report
        deploy_args = build_deployer_args(
            args, artifacts, dry_run=True, serial=selected_serial)
        rc, out, err = run_deployer(deploy_args)
        plan, error = _parse_plan_output(out, err, rc, secrets, lang)
        if plan is None:
            _elapsed_error_report(report, secrets, error)
            emit("ERROR: " + error)
            report["deploy"] = {
                "invoked": True, "dry_run": True, "returncode": rc,
                "ok": False,
            }
            return 1, report
        summary = summarize_plan(plan)
        report["plan"] = plan
        report["plan_summary"] = summary
        report["device_actions"] = summary.get("device_actions")
        report["ok"] = True
        emit(render_plan_summary(summary, lang))
        return 0, report

    blockers = collect_apply_blockers(doctor, artifacts, lang)
    if mode == "apply":
        if blockers:
            report["blockers"] = [item["id"] for item in blockers]
            report["ok"] = False
            report["device_actions"] = 0
            report["apply_blockers"] = blockers
            emit(render_blockers(blockers, lang))
            return 1, report
        rc = apply_deploy(
            args, artifacts, report, secrets, lang, emit,
            serial=selected_serial)
        return rc, report

    # Interactive wizard used by install.bat / install.sh.
    if blockers:
        report["blockers"] = [item["id"] for item in blockers]
        report["ok"] = False
        report["device_actions"] = 0
        report["apply_blockers"] = blockers
        report["interactive"] = {"confirmed": False, "aborted": True}
        emit(render_blockers(blockers, lang))
        return 1, report
    deploy_args = build_deployer_args(
        args, artifacts, dry_run=True, serial=selected_serial)
    rc, out, err = run_deployer(deploy_args)
    plan, error = _parse_plan_output(out, err, rc, secrets, lang)
    if plan is None:
        _elapsed_error_report(report, secrets, error)
        report["interactive"] = {"confirmed": False, "aborted": True}
        emit("ERROR: " + error)
        report["deploy"] = {
            "invoked": True, "dry_run": True, "returncode": rc, "ok": False,
        }
        return 1, report
    summary = summarize_plan(plan)
    report["plan"] = plan
    report["plan_summary"] = summary
    report["device_actions"] = 0
    emit(render_plan_summary(summary, lang))
    prompt = tr(
        lang,
        "\n请确认平板已连接并授权；输入 YES 继续部署，其他任意输入将安全退出: ",
        "\nConfirm the tablet is connected and authorized; type YES to "
        "deploy, anything else aborts safely: ")
    if json_mode:
        sys.stderr.write(prompt)
        sys.stderr.flush()
        try:
            answer = input()
        except (EOFError, KeyboardInterrupt):
            answer = ""
    else:
        try:
            answer = input(prompt)
        except (EOFError, KeyboardInterrupt):
            answer = ""
    if answer.strip() != "YES":
        emit(tr(
            lang,
            "已安全取消：未向设备写入任何文件。",
            "Cancelled safely: no files were written to the device."))
        report["ok"] = True
        report["device_actions"] = 0
        report["interactive"] = {
            "confirmed": False, "aborted": False, "cancelled": True,
        }
        return 0, report
    report["interactive"] = {"confirmed": True, "aborted": False}
    emit(tr(lang, "已收到 YES，开始执行部署...",
            "YES received; starting deployment..."))
    rc = apply_deploy(
        args, artifacts, report, secrets, lang, emit,
        serial=selected_serial)
    return rc, report


def write_report(path_value: str, report: dict,
                 secrets: set[str]) -> tuple[bool, str]:
    path = Path(path_value).expanduser()
    try:
        parent = path.parent
        if str(parent) not in ("", "."):
            parent.mkdir(parents=True, exist_ok=True)
        text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
        text = redact_text(text, secrets)
        path.write_text(text, encoding="utf-8")
        return True, ""
    except OSError as exc:
        return False, type(exc).__name__


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="install.py",
        description="BareMetal Android Linux v0.5.0 beginner one-click "
                    "installer for vivo Pad6 Pro (PA2671 / DPD2540 / "
                    "SM8850).",
        allow_abbrev=False,
    )
    parser.add_argument("--version", action="version",
                        version="baremetal-android-linux " + VERSION)
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--doctor", action="store_true",
        help="run read-only environment, device and artifact diagnostics")
    mode_group.add_argument(
        "--dry-run", action="store_true",
        help="health check + artifact discovery + read-only deploy plan "
             "(default)")
    mode_group.add_argument(
        "--apply", action="store_true",
        help="deploy after doctor passes and all artifacts are present")
    mode_group.add_argument(
        "--interactive", action="store_true",
        help="guided wizard requiring explicit YES before deployment")
    parser.add_argument("--lang", choices=("auto", "zh", "en"),
                        default="auto",
                        help="diagnostic language (default: auto)")
    parser.add_argument("--json", action="store_true",
                        help="print machine-readable JSON")
    parser.add_argument("--report", metavar="PATH", default=None,
                        help="write a redacted JSON report to PATH")
    parser.add_argument("--package", default=None,
                        help="local release.tar path (auto-discovered if "
                             "omitted)")
    parser.add_argument("--rootfs", default=None,
                        help="local kde-rootfs.img path (auto-discovered if "
                             "omitted)")
    parser.add_argument("--python-runtime", default=None,
                        help="local ARM64 Python runtime archive/directory "
                             "(auto-discovered if omitted)")
    parser.add_argument("--prebuilt", default=None, metavar="PATH",
                        help="open-source prebuilt bundle directory or "
                             ".tar.gz archive with prebuilt-manifest.json "
                             "(auto-discovered from out/prebuilt/ or "
                             "out/bml-prebuilt-*.tar.gz if omitted); used to "
                             "build out/release.tar locally without a cross "
                             "compiler or WSL")
    parser.add_argument("--serial", default=None,
                        help="target ADB serial when multiple devices are "
                             "connected (never printed or written to report)")
    parser.add_argument("--yes", action="store_true",
                        help="pass --yes through to deploy-from-pc.py")
    parser.add_argument("--no-init-m3", action="store_true",
                        help="skip automatic --init-m3 when deploying a "
                             "release package (for devices with existing "
                             "M3 metadata)")
    return parser.parse_args(argv)


def determine_mode(args: argparse.Namespace) -> str:
    if args.doctor:
        return "doctor"
    if args.apply:
        return "apply"
    if args.interactive:
        return "interactive"
    return "dry_run"


def main(argv: list[str] | None = None) -> int:
    try:
        args = parse_args(argv)
    except SystemExit as exc:
        code = exc.code
        if isinstance(code, int):
            return code
        return 2
    lang = resolve_language(args.lang)
    mode = determine_mode(args)
    secrets: set[str] = set()
    report: dict | None = None

    def emit(text: str) -> None:
        if args.json:
            return
        if text:
            sys.stdout.write(text.rstrip() + "\n")
            sys.stdout.flush()

    try:
        rc, report = execute(args, mode, lang, emit, args.json, secrets)
    except KeyboardInterrupt:
        rc = 130
        report = {
            "schema": 1, "tool": "install.py", "version": VERSION,
            "mode": mode, "lang": lang, "ok": False, "dry_run": mode != "apply",
            "device_actions": 0 if mode != "apply" else None,
            "checks": [], "blockers": [], "artifacts": {}, "device": None,
            "plan": None, "plan_summary": None, "deploy": None,
            "interactive": None,
            "error": tr(lang, "用户中断", "interrupted by user"),
            "redaction": {"serials_redacted": True},
        }
        emit(tr(lang, "已中断：未向设备写入任何文件。",
                "Interrupted: no files were written to the device."))
    except Exception as exc:
        rc = 1
        report = {
            "schema": 1, "tool": "install.py", "version": VERSION,
            "mode": mode, "lang": lang, "ok": False, "dry_run": mode != "apply",
            "device_actions": 0 if mode != "apply" else None,
            "checks": [], "blockers": [], "artifacts": {}, "device": None,
            "plan": None, "plan_summary": None, "deploy": None,
            "interactive": None,
            "error": tr(
                lang,
                f"发生未预期错误: {type(exc).__name__}",
                f"Unexpected error: {type(exc).__name__}"),
            "redaction": {"serials_redacted": True},
        }
        if args.json:
            sys.stderr.write(report["error"] + "\n")
        else:
            sys.stderr.write(report["error"] + "\n")

    if args.report:
        ok, err = write_report(args.report, report, secrets)
        if not ok:
            message = tr(
                lang,
                f"无法写入报告文件: {args.report} ({err})",
                f"Cannot write report file: {args.report} ({err})")
            report["report_write_error"] = err
            sys.stderr.write(message + "\n")
            if rc == 0:
                rc = 1

    if args.json:
        payload = json.dumps(report, indent=2, ensure_ascii=False)
        payload = redact_text(payload, secrets)
        sys.stdout.write(payload + "\n")
        sys.stdout.flush()
    return rc


if __name__ == "__main__":
    sys.exit(main())
