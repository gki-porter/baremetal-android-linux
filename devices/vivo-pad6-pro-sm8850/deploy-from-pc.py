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
  4. Generate and install executable /data/adb/vivo-native/bin/bml-boot
     (prefers /data/adb/vivo-native/bin/python or /usr/bin/python3 to run
     core.orchestrator.runner; supports an installed complete local runtime
     at /data/adb/vivo-native/bin/vivo-nopc-boot).
  5. Install and syntax-check /sdcard/boot-linux.sh and
     /data/adb/vivo-native/boot-linux.sh (kernel wakelock + setsid).
  6. With --package <release.tar>: push, verify SHA-256, check that the device
     has an executable Python runtime and the complete local backend, then
     run --provision-carrier and fail-closed four-gate --stage-only checks.
     Missing device runtimes fail with an actionable error, never silently.

Usage:
    python3 devices/vivo-pad6-pro-sm8850/deploy-from-pc.py --dry-run
    python3 devices/vivo-pad6-pro-sm8850/deploy-from-pc.py --package /path/to/release.tar
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEVICE_DIR = Path(__file__).resolve().parent
DEVICE_ID = "vivo-pad6-pro-sm8850"
PROFILE_PATH = DEVICE_DIR / "device.yaml"
KGSL_PATH = DEVICE_DIR / "kgsl_dtb.py"
LEDGER_PATH = DEVICE_DIR / "ledger_parser.py"
BLOB_EXTRACTOR = REPO_ROOT / "tools" / "blob_extractor" / "extract_device_blobs.sh"
BOOT_SCRIPT = DEVICE_DIR / "boot-linux.sh"

# On-device deployment layout (separate from the profile receipt state root).
DEVICE_ROOT = "/data/adb/vivo-native"
CONTROLLER_DIR = DEVICE_ROOT + "/controller"
BIN_DIR = DEVICE_ROOT + "/bin"
BML_BOOT = BIN_DIR + "/bml-boot"
LOCAL_RUNTIME = BIN_DIR + "/vivo-nopc-boot"
DEVICE_PYTHON_CANDIDATES = (BIN_DIR + "/python", "/usr/bin/python3")
BLOB_OUTPUT_DIR = DEVICE_ROOT + "/device-blobs"
RELEASES_DIR = DEVICE_ROOT + "/releases/current"
PACKAGE_DIR = RELEASES_DIR + "/package"
PREPARE_REPORT = RELEASES_DIR + "/prepare-report.json"
DEVICE_PROFILE_REMOTE = CONTROLLER_DIR + "/devices/" + DEVICE_ID + "/device.yaml"
BOOT_SCRIPT_PATHS = ("/sdcard/boot-linux.sh", DEVICE_ROOT + "/boot-linux.sh")
DEFAULT_KERNEL_PREFIX = "6.12.58"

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
        "bin_dir": BIN_DIR,
        "bml_boot": BML_BOOT,
        "local_runtime": LOCAL_RUNTIME,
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
        'for arg in "$@"; do\n'
        '    if [ "$arg" = "--provision-carrier" ]; then\n'
        "        MODE_PROVISION=1\n"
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
                      dry_run: bool) -> dict:
    constants = device_constants(profile)
    controller_entries = controller_source_files()
    missing_local = [str(path) for path, _rel in controller_entries
                     if not path.is_file()]
    if missing_local:
        raise FileNotFoundError(
            "missing local controller files: " + ", ".join(missing_local))
    steps = [
        "verify_adb_and_device_invariants",
        ("extract_readonly_device_blobs" if not skip_blobs
         else "skip_blob_extraction"),
        "deploy_controller_tree",
        "generate_and_install_bml_boot",
        "install_and_syntax_check_boot_linux_sh",
    ]
    if package is not None:
        steps.extend([
            "push_and_verify_release_package",
            "check_device_python_runtime_and_complete_local_backend",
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
        "bml_boot": constants["bml_boot"],
        "bml_boot_script": build_bml_boot_script(constants),
        "device_python_candidates": constants["device_python_candidates"],
        "local_runtime": constants["local_runtime"],
        "device_profile_path": constants["device_profile"],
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
    if not status.get("local_runtime"):
        path = status.get("local_runtime_path", LOCAL_RUNTIME)
        lines.append(
            f"  MISSING complete local backend: {path} is not executable.")
        lines.append(
            f"  ACTION: install your device-built vivo-nopc-boot runtime "
            f"executable at {path} (chmod 0755) and rerun.")
    return "\n".join(lines)


def execute_deploy(args: argparse.Namespace) -> int:
    profile = load_device_profile()
    package = Path(args.package).resolve() if args.package else None
    if package is not None and not package.is_file():
        print(f"ERROR: package not found: {package}", file=sys.stderr)
        return 2
    try:
        constants = device_constants(profile)
        plan = build_deploy_plan(
            profile, package, args.skip_blobs, args.dry_run)
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"ERROR: cannot build deploy plan: {exc}", file=sys.stderr)
        return 2
    if args.dry_run:
        print(json.dumps(plan, indent=2, ensure_ascii=False))
        return 0
    if profile is None:
        print("ERROR: device profile could not be loaded", file=sys.stderr)
        return 2

    print("[1/7] Checking ADB, device model, kernel, root and Stock invariants...")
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

    if not args.skip_blobs:
        print("[2/7] Extracting read-only hardware topology and firmware manifest...")
        ok, message = extract_device_blobs(constants, args.serial)
        if not ok:
            print(f"ERROR: {message}", file=sys.stderr)
            return 1
        print("      DONE:", message)
    else:
        print("[2/7] Skipping blob extraction.")

    print("[3/7] Deploying complete controller tree to "
          f"{constants['controller_dir']}/ ...")
    ok, message = deploy_controller(constants, args.serial)
    if not ok:
        print(f"ERROR: controller deployment failed: {message}",
              file=sys.stderr)
        return 1
    print(f"      DONE: controller files installed ({message}).")

    print("[4/7] Generating and installing bml-boot wrapper...")
    ok, message = install_bml_boot(constants, args.serial)
    if not ok:
        print(f"ERROR: {message}", file=sys.stderr)
        return 1
    print(f"      DONE: {message} installed and syntax-checked.")

    print("[5/7] Installing and syntax-checking boot-linux.sh ...")
    ok, message = install_boot_script(constants, args.serial)
    if not ok:
        print(f"ERROR: {message}", file=sys.stderr)
        return 1
    print(f"      DONE: {message} installed (wakelock + setsid).")

    if package is None:
        print("[6/7] No --package supplied; skipping package push, carrier "
              "provisioning and four-gate stage-only check.")
        print("[7/7] Re-run with --package <release.tar> once your device "
              "runtime is ready to provision and validate.")
        print("\nStaging complete. Unplug USB and run /sdcard/boot-linux.sh "
              "with your existing root environment (for example MT Manager) "
              "to launch.")
        return 0

    expected_sha = plan["package_sha256"]
    remote_pkg = plan["package_remote"]
    print(f"[6/7] Pushing {package.name} ({package.stat().st_size:,} B) "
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

    runtime = device_runtime_status(args.serial)
    if not runtime["python"] or not runtime["local_runtime"]:
        print(runtime_error_message(runtime), file=sys.stderr)
        return 1
    print(f"      runtime ready: python={runtime['python']} "
          f"local_backend={LOCAL_RUNTIME}")

    print("[7/7] Provisioning carrier and running fail-closed --stage-only "
          "four-gate checks...")
    provision_cmd = (
        f"{constants['bml_boot']} --provision-carrier "
        f"--profile {constants['device_profile']} "
        f"--package {remote_pkg}"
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


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Zero-flash one-click deploy helper for vivo Pad6 Pro "
                    "(PA2671 / DPD2540 / SM8850).")
    parser.add_argument("--package", default=None,
                        help="path to local release TAR to verify/stage")
    parser.add_argument("--serial", default=None,
                        help="optional ADB device serial")
    parser.add_argument("--skip-blobs", action="store_true",
                        help="skip on-device read-only blob extraction")
    parser.add_argument("--allow-kernel-mismatch", action="store_true",
                        help="continue if Android OTA kernel differs")
    parser.add_argument("--dry-run", action="store_true",
                        help="print complete JSON plan without touching any device")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    return execute_deploy(parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
