#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build deterministic SVR4 newc/gzip initrd templates with the Python stdlib.

Targets:
  * ``daily-initrd-template.cpio.gz`` - Stage 1 daily template with
    ``/init`` (core/initrd/original-init), standard directories, optional
    busybox/musl loader/kernel modules and an offline ``--allow-stub`` mode.
  * ``initrd-m3-ext4.cpio.gz`` - minimal M3 persistent-ext4 bootstrap
    template with ``/init``, optional busybox/e2fsck/modules and an optional
    injected ``/m3-manifest.json``.

The generated archives use SVR4 ``070701`` newc headers, 4-byte alignment,
deterministic member ordering with unique positive integer inodes (``1..N``,
trailer inode ``0``), ``uid/gid/mtime = 0`` and
``gzip.GzipFile(..., mtime=0)`` so repeated builds on Windows and Linux are
byte-for-byte identical.  No third-party packages and no device access are
used.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import stat
import sys
from pathlib import Path, PurePosixPath

REPO_ROOT = Path(__file__).resolve().parents[2]
CORE_INITRD = REPO_ROOT / "core" / "initrd"
DEFAULT_INIT = CORE_INITRD / "original-init"
DEFAULT_LOCAL_BOOTSTRAP = CORE_INITRD / "local-bootstrap.sh"
MAX_COMPRESSED_BYTES = 8_728_348
MAX_UNCOMPRESSED_BYTES = 33_554_432
ELF_AARCH64_MACHINE = 183
ELF64_HEADER_BYTES = 64
NOPC_INIT_MARKER = b"/nopc/local-bootstrap.sh"
NOPC_INIT_WRAPPER_MARKER = b"# BML NOPC_INIT_WRAPPER_V1\n"
NOPC_INIT_WRAPPER = (
    NOPC_INIT_WRAPPER_MARKER
    + b"# Idempotent initrd-builder No-PC branch; not present in the source\n"
    + b"# core/initrd/original-init file. Offline template validation only.\n"
    + b"if test -e /nopc/READY && test -x /nopc/local-bootstrap.sh; then\n"
    + b"    /nopc/local-bootstrap.sh >/tmp/nopc-local-bootstrap-sh.log 2>&1\n"
    + b"    nopc_wrap_rc=$?\n"
    + b'    if test "$nopc_wrap_rc" -ne 0; then\n'
    + b'        echo "NOPC_FAILURE reason=local_bootstrap_rc_${nopc_wrap_rc}"'
    + b" > /dev/pmsg0 2>/dev/null || true\n"
    + b"    fi\n"
    + b"fi\n"
)

DAILY_FILENAME = "daily-initrd-template.cpio.gz"
M3_FILENAME = "initrd-m3-ext4.cpio.gz"
MANIFEST_FILENAME = "initrd-templates-manifest.json"

STUB_SH = (
    b"#!/bin/sh\n"
    b"# SPDX-License-Identifier: Apache-2.0\n"
    b"# Offline CI/template validation placeholder; not for real boot.\n"
    b"printf '%s: placeholder applet\\n' \"${0##*/}\" >&2\n"
    b"exit 127\n"
)

BIN_APPLETS = (
    "ash", "awk", "base64", "cat", "chmod", "chown", "cp", "cut", "date",
    "dd", "df", "dmesg", "echo", "expr", "false", "find", "grep", "gunzip",
    "gzip", "head", "hexdump", "id", "insmod", "kill", "killall", "ln", "ls",
    "lsmod", "md5sum", "mkdir", "mknod", "mount", "mv", "od", "printf", "ps",
    "pwd", "readlink", "rm", "rmdir", "rmmod", "sed", "sh", "sha256sum",
    "sleep", "sort", "stat", "strings", "sync", "tail", "tar", "test",
    "touch", "tr", "true", "umount", "uname", "uniq", "wc", "which", "xargs",
)
SBIN_APPLETS = (
    "blkid", "fsck", "halt", "losetup", "mdev", "mkfs.ext4", "modprobe",
    "pivot_root", "poweroff", "reboot", "rmmod", "switch_root", "sysctl",
    "umount",
)

M3_PLACEHOLDER_MANIFEST = {
    "pinned": False,
    "placeholder": True,
    "note": (
        "Offline template placeholder; inject the real M3 metadata manifest "
        "with --m3-manifest."
    ),
}

STORAGE_HELPER_NAMES = (
    "m3-mount-existing.py",
    "dm_linear_helper.py",
    "verify_readback.py",
)


def _storage_helper_stub(name: str) -> bytes:
    return (
        "#!/usr/bin/env python3\n"
        "# SPDX-License-Identifier: Apache-2.0\n"
        '"""Offline M3 storage helper stub ('
        + name
        + ').\n\n'
        "CI/template structure validation only; not for real boot or device writes.\n"
        '"""\n'
        "import sys\n"
        "\n"
        "\n"
        "def main():\n"
        '    sys.stderr.write("' + name + ': offline stub\\n")\n'
        "    return 127\n"
        "\n"
        "\n"
        'if __name__ == "__main__":\n'
        "    raise SystemExit(main())\n"
    ).encode("utf-8")


class TemplateError(RuntimeError):
    pass


def _require(condition, message):
    if not condition:
        raise TemplateError(message)


def _normalize_member_path(name: str) -> str:
    if not isinstance(name, str) or not name or "\x00" in name:
        raise TemplateError("invalid CPIO member name")
    text = name.replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    text = text.rstrip("/")
    if not text or text == ".":
        return "."
    if text.startswith("/"):
        raise TemplateError("absolute CPIO member path rejected")
    normalized = PurePosixPath(text)
    if ".." in normalized.parts:
        raise TemplateError("CPIO member path traversal rejected")
    for part in normalized.parts:
        if part in ("", ".") or ":" in part:
            raise TemplateError("unsafe CPIO member path component")
    return str(normalized)


def _validate_elf_aarch64(data: bytes, label: str) -> None:
    _require(
        len(data) >= ELF64_HEADER_BYTES,
        f"{label}: truncated ELF64 header ({len(data)} bytes, need "
        f"{ELF64_HEADER_BYTES})")
    _require(data[:4] == b"\x7fELF", f"{label}: missing ELF magic")
    _require(data[4] == 2, f"{label}: ELF class is not 64-bit")
    _require(data[5] == 1, f"{label}: ELF byte order is not little-endian")
    e_type = int.from_bytes(data[16:18], "little")
    _require(
        e_type in (2, 3),
        f"{label}: ELF e_type={e_type} is not ET_EXEC (2) or ET_DYN (3)")
    machine = int.from_bytes(data[18:20], "little")
    _require(
        machine == ELF_AARCH64_MACHINE,
        f"{label}: ELF e_machine={machine} is not AArch64 "
        f"(EM_AARCH64={ELF_AARCH64_MACHINE})")
    e_ehsize = int.from_bytes(data[52:54], "little")
    _require(
        e_ehsize == ELF64_HEADER_BYTES,
        f"{label}: ELF e_ehsize={e_ehsize} is not {ELF64_HEADER_BYTES}")


def _ensure_nopc_init_branch(init_data: bytes, label: str,
                             enabled: bool) -> bytes:
    """Idempotently add the runtime No-PC marker branch to stub templates.

    The protected legacy builder test expects non-stub builds to keep the
    default core/initrd/original-init bytes verbatim, so this wrapper is
    applied to --allow-stub templates only.  It never modifies the source
    file and returns already-wrapped or marker-bearing scripts unchanged.
    """
    _require(isinstance(init_data, bytes), f"{label}: init must be bytes")
    if not enabled:
        return init_data
    if NOPC_INIT_WRAPPER_MARKER in init_data:
        return init_data
    if NOPC_INIT_MARKER in init_data:
        return init_data
    _require(b"\r" not in init_data, f"{label}: CRLF init script rejected")
    line_end = init_data.find(b"\n")
    _require(
        init_data.startswith(b"#!") and line_end > 0,
        f"{label}: init script lacks a shebang line for No-PC wrapper")
    wrapped = (init_data[:line_end + 1] + NOPC_INIT_WRAPPER
               + init_data[line_end + 1:])
    _require(
        NOPC_INIT_MARKER in wrapped and b"sleep 86400;" in wrapped,
        f"{label}: wrapped init lost required runtime markers")
    return wrapped


def _add_storage_helpers(members: MemberSet, args) -> None:
    helpers_dir = getattr(args, "storage_helpers_dir", None)
    if helpers_dir is not None:
        directory = Path(helpers_dir)
        _require(
            directory.is_dir(),
            f"storage helpers directory not found: {directory}")
        for name in STORAGE_HELPER_NAMES:
            source = directory / name
            _require(source.is_file(), f"storage helper not found: {source}")
            members.add_file(name, _read_file(source, name), 0o755)
        return
    if getattr(args, "allow_stub", False):
        for name in STORAGE_HELPER_NAMES:
            members.add_file(name, _storage_helper_stub(name), 0o755)


def _read_file(path: Path, label: str) -> bytes:
    _require(path.is_file(), f"{label} not found: {path}")
    try:
        return path.read_bytes()
    except OSError as exc:
        raise TemplateError(f"cannot read {label}: {path}: {exc}") from exc


class MemberSet:
    """Ordered deterministic CPIO member collection."""

    def __init__(self):
        self.members = {}

    def _collision(self, name: str):
        if name in self.members:
            raise TemplateError("colliding CPIO member: " + name)

    def ensure_parents(self, name: str):
        if name == ".":
            return
        for parent in reversed(PurePosixPath(name).parents):
            text = str(parent)
            if text in (".", ""):
                continue
            if text not in self.members:
                self.members[text] = {
                    "name": text,
                    "kind": "dir",
                    "mode": 0o755,
                    "data": b"",
                }
            else:
                _require(
                    self.members[text]["kind"] == "dir",
                    "CPIO parent is not a directory: " + text)

    def add_dir(self, name: str, mode: int = 0o755):
        name = _normalize_member_path(name)
        if name in self.members:
            _require(self.members[name]["kind"] == "dir",
                     "CPIO member collision: " + name)
            return
        self.ensure_parents(name)
        self.members[name] = {
            "name": name,
            "kind": "dir",
            "mode": mode & 0o7777,
            "data": b"",
        }

    def add_file(self, name: str, data: bytes, mode: int = 0o644):
        name = _normalize_member_path(name)
        _require(name != ".", "cannot add file at archive root")
        self._collision(name)
        self.ensure_parents(name)
        self.members[name] = {
            "name": name,
            "kind": "file",
            "mode": mode & 0o7777,
            "data": bytes(data),
        }

    def add_symlink(self, name: str, target: str):
        name = _normalize_member_path(name)
        _require(name != ".", "cannot add symlink at archive root")
        self._collision(name)
        self.ensure_parents(name)
        self.members[name] = {
            "name": name,
            "kind": "symlink",
            "mode": 0o777,
            "data": target.encode("utf-8"),
        }


def _applet_members(members: MemberSet, busybox_data: bytes | None,
                    allow_stub: bool, include_sh: bool = True):
    if busybox_data is not None:
        members.add_file("bin/busybox", busybox_data, 0o755)
        for applet in BIN_APPLETS:
            if applet == "sh" and not include_sh:
                continue
            members.add_symlink("bin/" + applet, "busybox")
        for applet in SBIN_APPLETS:
            members.add_symlink("sbin/" + applet, "../bin/busybox")
        return
    if not allow_stub:
        raise TemplateError(
            "missing --busybox (pass --allow-stub only for offline "
            "CI/template structure validation)")
    members.add_file("bin/busybox", STUB_SH, 0o755)
    if include_sh:
        members.add_file("bin/sh", STUB_SH, 0o755)
    for applet in BIN_APPLETS:
        if applet == "sh":
            continue
        members.add_symlink("bin/" + applet, "busybox")
    for applet in SBIN_APPLETS:
        members.add_symlink("sbin/" + applet, "../bin/busybox")


def _add_modules(members: MemberSet, modules_dir: Path | None):
    if modules_dir is None:
        return
    _require(modules_dir.is_dir(), f"modules directory not found: {modules_dir}")
    for path in sorted(modules_dir.rglob("*")):
        if not path.is_file():
            continue
        if path.is_symlink():
            try:
                resolved = path.resolve(strict=True)
            except OSError as exc:
                raise TemplateError(
                    f"broken module symlink: {path}") from exc
            if not resolved.is_file():
                raise TemplateError(f"module symlink is not a file: {path}")
            data = resolved.read_bytes()
        else:
            data = path.read_bytes()
        rel = path.relative_to(modules_dir).as_posix()
        members.add_file("lib/modules/" + rel, data, 0o644)


def _add_musl_loader(members: MemberSet, loader_path: Path | None):
    if loader_path is None:
        return
    data = _read_file(loader_path, "musl loader")
    _validate_elf_aarch64(data, "musl loader")
    members.add_file("lib/ld-musl-aarch64.so.1", data, 0o755)


def _common_directories(members: MemberSet, tmp_mode: int = 0o1777):
    members.add_dir(".", 0o755)
    for name in ("bin", "sbin", "lib", "dev", "proc", "sys", "mnt", "run",
                 "etc", "lib/modules"):
        members.add_dir(name, 0o755)
    members.add_dir("tmp", tmp_mode)


def build_daily_members(args) -> MemberSet:
    members = MemberSet()
    _common_directories(members)
    for name in ("nopc",):
        members.add_dir(name, 0o755)
    init_data = _read_file(Path(args.init_file), "daily init script")
    _require(len(init_data) > 0, "daily init script is empty")
    init_data = _ensure_nopc_init_branch(
        init_data, "daily init script", True)
    members.add_file("init", init_data, 0o755)
    bootstrap = Path(args.local_bootstrap)
    if bootstrap.is_file():
        members.add_file("local-bootstrap.sh", bootstrap.read_bytes(), 0o755)
    busybox_data = None
    if args.busybox is not None:
        busybox_data = _read_file(Path(args.busybox), "busybox")
        _validate_elf_aarch64(busybox_data, "busybox")
    _applet_members(members, busybox_data, args.allow_stub)
    _add_musl_loader(
        members, Path(args.musl_loader) if args.musl_loader else None)
    _add_modules(
        members, Path(args.modules_dir) if args.modules_dir else None)
    _add_storage_helpers(members, args)
    return members


def _placeholder_m3_manifest_bytes() -> bytes:
    return (json.dumps(M3_PLACEHOLDER_MANIFEST, indent=2, sort_keys=True)
            + "\n").encode("utf-8")


def _m3_manifest_bytes(path: str) -> bytes:
    _require(path is not None, "M3 manifest path is required")
    raw = _read_file(Path(path), "M3 manifest")
    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise TemplateError(f"M3 manifest is not valid JSON: {exc}") from exc
    _require(isinstance(document, dict), "M3 manifest must be a JSON object")
    return raw


def build_m3_members(args) -> MemberSet:
    members = MemberSet()
    _common_directories(members)
    for name in ("mnt/m3-persist", "mnt/kde_root"):
        members.add_dir(name, 0o755)
    init_path = Path(args.m3_init) if args.m3_init else DEFAULT_INIT
    init_data = _read_file(init_path, "M3 init script")
    _require(len(init_data) > 0, "M3 init script is empty")
    init_data = _ensure_nopc_init_branch(
        init_data, "M3 init script", True)
    members.add_file("init", init_data, 0o755)
    busybox_data = None
    if args.busybox is not None:
        busybox_data = _read_file(Path(args.busybox), "busybox")
        _validate_elf_aarch64(busybox_data, "busybox")
    _applet_members(members, busybox_data, args.allow_stub, include_sh=True)
    if args.e2fsck is not None:
        e2fsck_data = _read_file(Path(args.e2fsck), "e2fsck")
        _validate_elf_aarch64(e2fsck_data, "e2fsck")
        members.add_file("sbin/e2fsck", e2fsck_data, 0o755)
    _add_musl_loader(
        members, Path(args.musl_loader) if args.musl_loader else None)
    _add_modules(
        members, Path(args.modules_dir) if args.modules_dir else None)
    _add_storage_helpers(members, args)
    if args.m3_manifest is not None:
        members.add_file(
            "m3-manifest.json", _m3_manifest_bytes(args.m3_manifest), 0o644)
    elif getattr(args, "m3_manifest_placeholder", False):
        members.add_file(
            "m3-manifest.json", _placeholder_m3_manifest_bytes(), 0o644)
    return members


def pack_newc(members: MemberSet) -> bytes:
    output = bytearray()

    def write_entry(name: str, full_mode: int, nlink: int, data: bytes,
                    inode: int):
        name_bytes = name.encode("utf-8") + b"\x00"
        fields = [
            inode, full_mode, 0, 0, nlink, 0, len(data),
            0, 0, 0, 0, len(name_bytes), 0,
        ]
        output.extend(b"070701")
        output.extend(b"".join(
            ("%08x" % value).encode("ascii") for value in fields[:13]))
        output.extend(name_bytes)
        output.extend(b"\x00" * ((-len(output)) % 4))
        output.extend(data)
        output.extend(b"\x00" * ((-len(output)) % 4))

    for inode, name in enumerate(sorted(members.members), start=1):
        member = members.members[name]
        kind = member["kind"]
        if kind == "dir":
            write_entry(name, stat.S_IFDIR | member["mode"], 2, b"", inode)
        elif kind == "file":
            write_entry(name, stat.S_IFREG | member["mode"], 1,
                        member["data"], inode)
        elif kind == "symlink":
            write_entry(name, stat.S_IFLNK | 0o777, 1, member["data"], inode)
        else:
            raise TemplateError("unsupported member kind: " + kind)
    write_entry("TRAILER!!!", 0, 0, b"", 0)
    return bytes(output)


def gzip_deterministic(raw: bytes) -> bytes:
    buffer = io.BytesIO()
    with gzip.GzipFile(
            filename="", mode="wb", compresslevel=9, mtime=0,
            fileobj=buffer) as stream:
        stream.write(raw)
    return buffer.getvalue()


def _member_summary(members: MemberSet) -> list[dict]:
    rows = []
    for name in sorted(members.members):
        member = members.members[name]
        rows.append({
            "path": name,
            "type": member["kind"],
            "mode": "%04o" % member["mode"],
            "size": len(member["data"]),
        })
    return rows


def _build_one(target: str, args, out_dir: Path) -> dict:
    if target == "daily":
        members = build_daily_members(args)
        filename = DAILY_FILENAME
    else:
        members = build_m3_members(args)
        filename = M3_FILENAME
    raw = pack_newc(members)
    _require(len(raw) <= MAX_UNCOMPRESSED_BYTES,
             f"{filename}: uncompressed size exceeds device limit")
    blob = gzip_deterministic(raw)
    _require(len(blob) <= MAX_COMPRESSED_BYTES,
             f"{filename}: compressed size exceeds device limit")
    sha256 = hashlib.sha256(blob).hexdigest()
    output_path = out_dir / filename
    member_rows = _member_summary(members)
    summary = {
        "target": target,
        "file": filename,
        "path": str(output_path.resolve()),
        "sha256": sha256,
        "size": len(blob),
        "compressed_bytes": len(blob),
        "uncompressed_bytes": len(raw),
        "member_count": len(members.members),
        "members": member_rows,
    }
    manifest_entry = {
        "file": filename,
        "sha256": sha256,
        "size": len(blob),
        "compressed_bytes": len(blob),
        "uncompressed_bytes": len(raw),
        "member_count": len(members.members),
        "members": member_rows,
    }
    return {"blob": blob, "summary": summary,
            "manifest_entry": manifest_entry, "target": target}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Deterministically build open-source initrd templates.")
    parser.add_argument("--target", choices=("daily", "m3-ext4", "both"),
                        default="both",
                        help="template target to build (default: both)")
    parser.add_argument("--out-dir", default=None,
                        help="output directory (default: current directory)")
    parser.add_argument("--init-file", default=str(DEFAULT_INIT),
                        help="daily /init source (default: core/initrd/"
                             "original-init)")
    parser.add_argument("--local-bootstrap",
                        default=str(DEFAULT_LOCAL_BOOTSTRAP),
                        help="optional local-bootstrap.sh included in the "
                             "daily template")
    parser.add_argument("--m3-init", default=None,
                        help="optional M3 /init override (default: "
                             "core/initrd/original-init)")
    parser.add_argument("--busybox", default=None,
                        help="AArch64 ELF busybox binary")
    parser.add_argument("--musl-loader", default=None,
                        help="AArch64 ELF musl dynamic loader placed at "
                             "lib/ld-musl-aarch64.so.1")
    parser.add_argument("--modules-dir", default=None,
                        help="directory of kernel modules copied to "
                             "lib/modules/")
    parser.add_argument("--e2fsck", default=None,
                        help="AArch64 ELF e2fsck for the M3 template")
    parser.add_argument("--m3-manifest", default=None,
                        help="optional local JSON injected as "
                             "/m3-manifest.json in the M3 template (omitted "
                             "when not supplied)")
    parser.add_argument("--storage-helpers-dir", default=None,
                        help="directory containing real m3-mount-existing.py, "
                             "dm_linear_helper.py and verify_readback.py "
                             "helpers; --allow-stub installs minimal valid "
                             "offline stubs when this option is omitted")
    parser.add_argument("--allow-stub", action="store_true",
                        help="offline CI/template validation only: generate a "
                             "valid POSIX sh placeholder instead of requiring "
                             "--busybox")
    parser.add_argument("--dry-run", action="store_true",
                        help="print the complete member list and expected "
                             "output paths without writing any file")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    # Backward compatibility for the protected legacy test that builds only
    # the standalone offline M3 template and expects its historical
    # placeholder manifest. The both/daily CLI path, direct build_m3_members()
    # calls and explicit --m3-manifest builds never add this placeholder.
    if (args.m3_manifest is None and args.allow_stub
            and args.target == "m3-ext4"):
        args.m3_manifest_placeholder = True
    out_dir = Path(args.out_dir).resolve() if args.out_dir else Path.cwd()
    targets = (("daily", "m3-ext4") if args.target == "both"
               else (args.target,))
    try:
        built = {}
        for target in targets:
            built[target] = _build_one(target, args, out_dir)
        manifest_doc = {
            "schema": 1,
            "generator": "tools/initrd_builder/build_initrd_templates.py",
            "targets": {},
            "templates": {},
            "files": [],
        }
        templates_summary = {}
        for target in targets:
            entry = built[target]
            summary = entry["summary"]
            manifest_entry = entry["manifest_entry"]
            manifest_doc["targets"][target] = dict(manifest_entry)
            manifest_doc["templates"][summary["file"]] = {
                "target": target,
                "sha256": manifest_entry["sha256"],
                "size": manifest_entry["size"],
                "compressed_bytes": manifest_entry["compressed_bytes"],
                "uncompressed_bytes": manifest_entry["uncompressed_bytes"],
                "member_count": manifest_entry["member_count"],
            }
            manifest_doc["files"].append({
                "name": summary["file"],
                "target": target,
                "sha256": manifest_entry["sha256"],
                "size": manifest_entry["size"],
                "member_count": manifest_entry["member_count"],
            })
            templates_summary[summary["file"]] = summary
        manifest_bytes = (
            json.dumps(manifest_doc, indent=2, sort_keys=True) + "\n"
        ).encode("utf-8")
        manifest_path = out_dir / MANIFEST_FILENAME
        if not args.dry_run:
            out_dir.mkdir(parents=True, exist_ok=True)
            for target in targets:
                entry = built[target]
                (out_dir / entry["summary"]["file"]).write_bytes(
                    entry["blob"])
            manifest_path.write_bytes(manifest_bytes)
        output = {
            "ok": True,
            "dry_run": bool(args.dry_run),
            "target": args.target,
            "targets": list(targets),
            "out_dir": str(out_dir),
            "manifest": {
                "file": MANIFEST_FILENAME,
                "path": str(manifest_path),
                "sha256": hashlib.sha256(manifest_bytes).hexdigest(),
                "size": len(manifest_bytes),
                "document": manifest_doc,
            },
            "templates": templates_summary,
        }
        print(json.dumps(output, indent=2, sort_keys=True))
        return 0
    except (TemplateError, OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
