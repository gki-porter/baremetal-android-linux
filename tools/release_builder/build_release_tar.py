#!/usr/bin/env python3
"""Build a deterministic local release.tar with complete PACKAGE-PINS.json.

The builder runs entirely on the user's computer with the Python standard
library. It collects the repository userland scripts, the reference
device.yaml and optional user-supplied device blobs / locally compiled bridge
artifacts into a byte-for-byte reproducible USTAR archive.

Every package member (except PACKAGE-PINS.json itself) is pinned under the
``bml-package/`` prefix using its package-relative path and SHA-256 digest.
The resulting archive is accepted by ``deploy-from-pc.py --package`` and the
on-device provisioning/identity checks.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import sys
import tarfile
from pathlib import Path

PACKAGE_PREFIX = "bml-package"
PACKAGE_PINS_NAME = PACKAGE_PREFIX + "/PACKAGE-PINS.json"

CORE_USERLAND_FILES = (
    "core/__init__.py",
    "core/profile.py",
    "core/power/__init__.py",
    "core/power/input_events.py",
    "core/power/powerkey_screen_fix.py",
    "core/power/touch_inhibit_fix.py",
    "core/power/baremetal-sleep.sh",
    "core/thermal/thermal_guard_fix.py",
    "core/thermal/dynfreq.py",
    "core/audio/pw_agm_mic_bridge.py",
    "core/handoff/teardown_return_fix.py",
    "core/desktop/__init__.py",
    "core/desktop/baremetal-health-check.py",
    "core/desktop/pen_res_fix.py",
    "core/desktop/autobright_toggle.sh",
    "core/diagnostics.py",
    "core/stage2/__init__.py",
    "core/stage2/common.py",
    "core/stage2/mounts.py",
    "core/stage2/services.py",
    "core/stage2/staging.py",
    "core/stage2/lifecycle.py",
    "core/stage2/native_local_stage2.py",
    "devices/vivo-pad6-pro-sm8850/device.yaml",
)

DEFAULT_BOOTSTRAP_FILE = "core/stage2/bml_bootstrap.py"
DEFAULT_SAFE_RETURN_FILE = "core/initrd/original-safe-return-android"
BOOTSTRAP_MEMBER = PACKAGE_PREFIX + "/bml_bootstrap.py"
SAFE_RETURN_MEMBER = PACKAGE_PREFIX + "/original-safe-return-android"
PYTHON_MEMBER = PACKAGE_PREFIX + "/python"

SKIPPED_DIR_NAMES = frozenset({"__pycache__", ".git"})
SKIPPED_SUFFIXES = (".pyc", ".pyo")


class BuildError(RuntimeError):
    pass


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def collect_asset_hashes(assets_dir: Path, exclude=None) -> dict[str, str]:
    """Hash all regular local asset files under assets_dir deterministically."""
    root = Path(assets_dir)
    if not root.exists():
        raise BuildError(f"assets directory not found: {root}")
    if not root.is_dir():
        raise BuildError(f"assets path is not a directory: {root}")
    exclude_path = None
    if exclude is not None:
        try:
            exclude_path = Path(exclude).resolve()
        except OSError:
            exclude_path = None
    assets: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        if exclude_path is not None:
            try:
                if path.resolve() == exclude_path:
                    continue
            except OSError:
                pass
        rel = path.relative_to(root)
        if any(part in SKIPPED_DIR_NAMES for part in rel.parts):
            continue
        if path.suffix.lower() in SKIPPED_SUFFIXES:
            continue
        assets[rel.as_posix()] = sha256_bytes(path.read_bytes())
    if not assets:
        raise BuildError(f"no asset files found in: {root}")
    return assets


def generate_manifest(assets_dir: Path, manifest_path: Path) -> dict:
    """Generate a runtime-compatible release-manifest.json from local assets."""
    assets = collect_asset_hashes(assets_dir, exclude=manifest_path)
    doc = {"schema": 1, "assets": assets}
    data = (json.dumps(doc, sort_keys=True, indent=2,
                       ensure_ascii=False) + "\n").encode("utf-8")
    _write_atomic(Path(manifest_path), data)
    written = Path(manifest_path).read_bytes()
    if written != data:
        raise BuildError("written manifest readback mismatch")
    return {
        "manifest": str(Path(manifest_path).resolve()),
        "manifest_sha256": sha256_bytes(written),
        "assets_count": len(assets),
        "assets": assets,
    }


def _file_mode(data: bytes, suffix: str = "") -> int:
    if suffix == ".sh" or data.startswith(b"#!"):
        return 0o755
    return 0o644


def _collect_optional_tree(root: Path, prefix: str) -> list[tuple[str, Path]]:
    """Collect regular files under root in deterministic sorted order."""
    if not root.exists():
        raise BuildError(f"optional input directory not found: {root}")
    if not root.is_dir():
        raise BuildError(f"optional input is not a directory: {root}")
    entries = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(root)
        if any(part in SKIPPED_DIR_NAMES for part in rel.parts):
            continue
        if path.suffix.lower() in SKIPPED_SUFFIXES:
            continue
        entries.append((PACKAGE_PREFIX + "/" + prefix + "/" + rel.as_posix(),
                        path))
    return entries


def collect_entries(repo_root: Path, blobs_dir: Path | None,
                    bridges_dir: Path | None,
                    original_init: Path | None = None,
                    python_bin: Path | None = None,
                    bootstrap_py: Path | None = None,
                    safe_return_script: Path | None = None
                    ) -> list[tuple[str, Path]]:
    repo_root = Path(repo_root)
    entries: list[tuple[str, Path]] = []
    for rel in CORE_USERLAND_FILES:
        path = repo_root / rel
        if not path.is_file():
            raise BuildError(f"required repository file missing: {rel}")
        entries.append(("bml-package/" + rel.replace("\\", "/"), path))
    if original_init is not None:
        orig_path = Path(original_init)
        if not orig_path.is_file():
            raise BuildError(f"original-init file not found: {orig_path}")
        entries.append((PACKAGE_PREFIX + "/original-init", orig_path))
    if python_bin is not None:
        py_path = Path(python_bin)
        if not py_path.is_file():
            raise BuildError(f"python binary not found: {py_path}")
        entries.append((PACKAGE_PREFIX + "/python", py_path))
    if bootstrap_py is not None:
        boot_path = Path(bootstrap_py)
        if not boot_path.is_file():
            raise BuildError(f"bootstrap script not found: {boot_path}")
        entries.append((BOOTSTRAP_MEMBER, boot_path))
    else:
        default_boot = repo_root / DEFAULT_BOOTSTRAP_FILE
        if not default_boot.is_file():
            raise BuildError(
                "required repository file missing: "
                + DEFAULT_BOOTSTRAP_FILE)
        entries.append((BOOTSTRAP_MEMBER, default_boot))
    if safe_return_script is not None:
        sr_path = Path(safe_return_script)
        if not sr_path.is_file():
            raise BuildError(f"safe-return script not found: {sr_path}")
        entries.append((SAFE_RETURN_MEMBER, sr_path))
    else:
        default_sr = repo_root / DEFAULT_SAFE_RETURN_FILE
        if not default_sr.is_file():
            raise BuildError(
                "required repository file missing: "
                + DEFAULT_SAFE_RETURN_FILE)
        entries.append((SAFE_RETURN_MEMBER, default_sr))
    if blobs_dir is not None:
        entries.extend(_collect_optional_tree(Path(blobs_dir), "device-blobs"))
    if bridges_dir is not None:
        entries.extend(_collect_optional_tree(Path(bridges_dir), "bridges"))
    # Normalize/verify unique archive names.
    seen = set()
    normalized = []
    for name, path in entries:
        if name in seen:
            raise BuildError(f"duplicate package member: {name}")
        seen.add(name)
        normalized.append((name, path))
    normalized.sort(key=lambda item: item[0])
    return normalized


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


def build_release_bytes(repo_root: Path, blobs_dir: Path | None = None,
                        bridges_dir: Path | None = None,
                        original_init: Path | None = None,
                        python_bin: Path | None = None,
                        bootstrap_py: Path | None = None,
                        safe_return_script: Path | None = None
                        ) -> tuple[bytes, dict[str, str], list[str]]:
    entries = collect_entries(
        Path(repo_root), blobs_dir, bridges_dir,
        original_init=original_init, python_bin=python_bin,
        bootstrap_py=bootstrap_py, safe_return_script=safe_return_script)
    members: list[tuple[str, bytes, int]] = []
    pins: dict[str, str] = {}
    for arcname, path in entries:
        data = path.read_bytes()
        mode = (0o755 if arcname in (PYTHON_MEMBER, SAFE_RETURN_MEMBER)
                else _file_mode(data, path.suffix))
        members.append((arcname, data, mode))
        rel = arcname
        if rel.startswith(PACKAGE_PREFIX + "/"):
            rel = rel[len(PACKAGE_PREFIX) + 1:]
        pins[rel] = sha256_bytes(data)
    pins_bytes = (json.dumps(pins, sort_keys=True, indent=2,
                             ensure_ascii=False) + "\n").encode("utf-8")
    members.append((PACKAGE_PINS_NAME, pins_bytes, 0o644))
    members.sort(key=lambda item: item[0])

    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w",
                      format=tarfile.USTAR_FORMAT) as archive:
        for arcname, data, mode in members:
            _add_tar_member(archive, arcname, data, mode)
    return buffer.getvalue(), pins, [name for name, _data, _mode in members]


def verify_release_bytes(data: bytes,
                         require_original_init: bool = False) -> dict:
    """Read back the archive and verify PACKAGE-PINS.json with zero drift."""
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        members = archive.getmembers()
        file_names = [m.name for m in members]
        if len(file_names) != len(set(file_names)):
            raise BuildError("archive contains duplicate member names")
        if not all(m.isfile() for m in members):
            raise BuildError("archive contains a non-regular member")
        by_name = {}
        for member in members:
            extracted = archive.extractfile(member)
            if extracted is None:
                raise BuildError(f"unreadable member: {member.name}")
            by_name[member.name] = extracted.read()
    if PACKAGE_PINS_NAME not in by_name:
        raise BuildError("PACKAGE-PINS.json missing from archive")
    pins_bytes = by_name[PACKAGE_PINS_NAME]
    try:
        pins = json.loads(pins_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise BuildError(f"PACKAGE-PINS.json is not valid JSON: {exc}") from exc
    if not isinstance(pins, dict) or not pins:
        raise BuildError("PACKAGE-PINS.json must be a non-empty object")
    member_rel = {}
    for name, content in by_name.items():
        if name == PACKAGE_PINS_NAME:
            continue
        if not name.startswith(PACKAGE_PREFIX + "/"):
            raise BuildError(f"member outside package prefix: {name}")
        rel = name[len(PACKAGE_PREFIX) + 1:]
        member_rel[rel] = content
    unpinned = []
    missing = []
    mismatched = []
    for rel, content in sorted(member_rel.items()):
        if rel not in pins:
            unpinned.append(rel)
            continue
        if pins[rel] != sha256_bytes(content):
            mismatched.append(rel)
    for key in sorted(pins):
        value = pins[key]
        if (not isinstance(key, str) or not isinstance(value, str)
                or len(value) != 64
                or any(ch not in "0123456789abcdef" for ch in value)):
            raise BuildError(f"malformed pin entry: {key!r}")
        if key not in member_rel:
            missing.append(key)
    has_original_init = (
        "original-init" in member_rel and "original-init" in pins
        and pins["original-init"] == sha256_bytes(member_rel["original-init"])
    )
    if require_original_init and not has_original_init:
        raise BuildError(
            "required bml-package/original-init member or pin is missing; "
            "pass --original-init <path> for bootable No-PC packages")
    return {
        "ok": not unpinned and not missing and not mismatched,
        "members": len(by_name),
        "pins_count": len(pins),
        "has_original_init": has_original_init,
        "unpinned": sorted(unpinned),
        "missing": sorted(missing),
        "mismatched": sorted(mismatched),
        "pins_sha256": sha256_bytes(pins_bytes),
    }


def _resolve_output(args, repo_root: Path) -> Path:
    explicit = args.output or args.output_pos
    if args.out_dir:
        directory = Path(args.out_dir)
        if explicit:
            candidate = Path(explicit)
            if not candidate.is_absolute():
                directory = directory / candidate
            elif candidate.exists() and candidate.is_dir():
                directory = candidate
                candidate = Path("")
            else:
                directory = candidate.parent
                candidate = Path(candidate.name)
            return directory / candidate if candidate.name else directory / "release.tar"
        return directory / "release.tar"
    if explicit:
        candidate = Path(explicit)
        if candidate.exists() and candidate.is_dir():
            return candidate / "release.tar"
        if str(explicit).endswith(("/", "\\")):
            return candidate / "release.tar"
        return candidate
    return Path.cwd() / "release.tar"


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
        description="Build a deterministic local release.tar with "
                    "PACKAGE-PINS.json for deploy-from-pc.py --package.")
    parser.add_argument("output_pos", nargs="?", default=None,
                        help="output tar path (or directory)")
    parser.add_argument("-o", "--output", "--out", dest="output",
                        default=None, help="output tar path (or directory)")
    parser.add_argument("--out-dir", "--output-dir", dest="out_dir",
                        default=None,
                        help="output directory (defaults to release.tar inside)")
    parser.add_argument("--repo-root", default=None,
                        help="repository root (default: derived from this script)")
    parser.add_argument("--blobs-dir", default=None,
                        help="optional directory of locally extracted device blobs")
    parser.add_argument("--bridges-dir", default=None,
                        help="optional directory of locally compiled bridge artifacts")
    parser.add_argument("--original-init", default=None,
                        help="device-local original-init file to pack as "
                             "bml-package/original-init (required by No-PC "
                             "Stage 1 runtime boot verification)")
    parser.add_argument("--python-bin", default=None,
                        help="optional ARM64 python binary to pack as "
                             "bml-package/python (used by local-bootstrap.sh)")
    parser.add_argument("--bootstrap-py", default=None,
                        help="optional Stage 2 bootstrap script override to "
                             "pack as bml-package/bml_bootstrap.py "
                             "(default: core/stage2/bml_bootstrap.py)")
    parser.add_argument("--safe-return-script", default=None,
                        help="optional safe-return script override to pack as "
                             "bml-package/original-safe-return-android "
                             "(default: core/initrd/original-safe-return-android)")
    parser.add_argument("--require-original-init", action="store_true",
                        help="fail closed if --original-init is not supplied")
    parser.add_argument("--verify-double-build", action="store_true",
                        help="build twice and require byte-identical SHA-256 output")
    parser.add_argument("--assets-dir", default=None,
                        help="local directory of compiled/collected assets used "
                             "by --generate-manifest "
                             "(default: <output-dir>/assets or <repo>/assets)")
    parser.add_argument("--generate-manifest", default=None, metavar="PATH",
                        help="generate release-manifest.json with SHA-256 pins "
                             "for --assets-dir; can run standalone when no "
                             "release.tar output is requested")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    repo_root = (Path(args.repo_root).resolve() if args.repo_root
                 else Path(__file__).resolve().parents[2])
    if not (repo_root / "core").is_dir():
        print(f"ERROR: repository root not found: {repo_root}", file=sys.stderr)
        return 2
    blobs_dir = Path(args.blobs_dir).resolve() if args.blobs_dir else None
    bridges_dir = Path(args.bridges_dir).resolve() if args.bridges_dir else None
    original_init = (Path(args.original_init).resolve()
                     if args.original_init else None)
    python_bin = (Path(args.python_bin).resolve()
                  if args.python_bin else None)
    bootstrap_py = (Path(args.bootstrap_py).resolve()
                    if args.bootstrap_py else None)
    safe_return_script = (Path(args.safe_return_script).resolve()
                          if args.safe_return_script else None)
    if args.require_original_init and original_init is None:
        print("ERROR: --require-original-init set without --original-init",
              file=sys.stderr)
        return 2
    explicit_output = bool(args.output or args.output_pos or args.out_dir)
    manifest_result = None
    if args.generate_manifest:
        manifest_path = Path(args.generate_manifest).resolve()
        assets_dir = (Path(args.assets_dir).resolve()
                      if args.assets_dir else None)
        if assets_dir is None:
            candidates = []
            if explicit_output:
                candidates.append(_resolve_output(args, repo_root).parent
                                  / "assets")
            candidates.append(repo_root / "assets")
            candidates.append(Path.cwd() / "assets")
            for candidate in candidates:
                if candidate.is_dir():
                    assets_dir = candidate.resolve()
                    break
        if assets_dir is None:
            print("ERROR: --generate-manifest requires --assets-dir or an "
                  "existing assets directory", file=sys.stderr)
            return 2
        try:
            manifest_result = generate_manifest(assets_dir, manifest_path)
        except (BuildError, OSError, ValueError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        if not explicit_output:
            print(json.dumps({
                "ok": True,
                "manifest": manifest_result["manifest"],
                "manifest_sha256": manifest_result["manifest_sha256"],
                "assets_count": manifest_result["assets_count"],
                "assets": manifest_result["assets"],
            }, indent=2, sort_keys=True))
            return 0
    output = _resolve_output(args, repo_root)
    try:
        first_bytes, pins, member_names = build_release_bytes(
            repo_root, blobs_dir, bridges_dir, original_init=original_init,
            python_bin=python_bin, bootstrap_py=bootstrap_py,
            safe_return_script=safe_return_script)
        check = verify_release_bytes(
            first_bytes, require_original_init=args.require_original_init)
        if not check["ok"]:
            raise BuildError(
                "package self-check failed: unpinned=%s missing=%s mismatched=%s"
                % (check["unpinned"], check["missing"], check["mismatched"]))
        double_ok = None
        if args.verify_double_build:
            second_bytes, second_pins, _ = build_release_bytes(
                repo_root, blobs_dir, bridges_dir, original_init=original_init,
                python_bin=python_bin, bootstrap_py=bootstrap_py,
                safe_return_script=safe_return_script)
            if second_pins != pins:
                raise BuildError("double build produced different pin sets")
            if second_bytes != first_bytes:
                raise BuildError(
                    "double build is not byte-identical: %s != %s"
                    % (sha256_bytes(first_bytes), sha256_bytes(second_bytes)))
            double_ok = True
        _write_atomic(output, first_bytes)
        written = output.read_bytes()
        if written != first_bytes:
            raise BuildError("written archive readback mismatch")
        check = verify_release_bytes(
            written, require_original_init=args.require_original_init)
        if not check["ok"]:
            raise BuildError("written archive pin verification failed")
        has_bml_bootstrap = (
            BOOTSTRAP_MEMBER in member_names
            and "bml_bootstrap.py" in pins
        )
        has_python_bin = PYTHON_MEMBER in member_names
        summary = {
            "ok": True,
            "output": str(output.resolve()),
            "bytes": len(written),
            "sha256": sha256_bytes(written),
            "members": check["members"],
            "member_names": member_names,
            "pins_count": check["pins_count"],
            "pins_sha256": check["pins_sha256"],
            "has_original_init": check["has_original_init"],
            "has_bml_bootstrap": has_bml_bootstrap,
            "has_python_bin": has_python_bin,
            "unpinned": len(check["unpinned"]),
            "missing": len(check["missing"]),
            "mismatched": len(check["mismatched"]),
            "double_build_verified": bool(args.verify_double_build),
            "double_build_identical": double_ok,
        }
        if manifest_result is not None:
            summary["manifest"] = manifest_result["manifest"]
            summary["manifest_sha256"] = manifest_result["manifest_sha256"]
            summary["manifest_assets_count"] = manifest_result["assets_count"]
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0
    except (BuildError, OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
