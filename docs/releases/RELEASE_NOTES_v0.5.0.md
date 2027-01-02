# Release Notes — `v0.5.0` (Beginner One-Click Deploy Edition)

> **小白一键部署版：跨平台 `install.py` / `install.bat` / `install.sh`、零写入演练、Fail-Closed 体检与脱敏报告，叠加 Phase 2B 安全加固收口**
>
> **Beginner-friendly one-click deployment on top of the hardened Phase 2B deployer: cross-platform entrypoints, read-only dry-run/apply isolation, redacted JSON reports and offline test coverage.**

---

## Highlights in `v0.5.0`

### 1. Cross-Platform One-Click Installer Entrypoints

- **`install.py`** (repository root, Python 3.10+ standard library only, `ArgumentParser(..., allow_abbrev=False)`):
  - `--doctor`: one-shot environment and device health check covering Python version, `adb` availability, connected/authorized device count, model (`PA2671` / `DPD2540`), kernel prefix (`6.12.58`), Stock invariants (`green / locked=1 / Enforcing / panic_on_oops=1`), `su` root access and automatic local artifact discovery. Supports `--lang zh|en`, `--json` and redacted `--report <path>`; real device serials are never printed or written to reports.
  - **Default / `--dry-run`**: runs the doctor first, auto-discovers local artifacts in `./out/` and `./` (`release.tar`, `kde-rootfs.img`, ARM64 `python-runtime*.tar.*`) and delegates to `devices/vivo-pad6-pro-sm8850/deploy-from-pc.py --dry-run` to produce a clear read-only plan summary with **zero device writes**.
  - `--apply`: only proceeds after all health checks pass and all required artifacts are present; passes `--package`, `--rootfs`, `--python-runtime`, `--serial`, `--yes` through to the deployer and records a redacted JSON report via `--report <path>`. Any blocker prints numbered Chinese/English repair advice and exits non-zero fail-closed without raw Python tracebacks.
  - `--interactive`: guided wizard used by `install.bat` / `install.sh` — doctor result -> artifacts and plan -> explicit `YES` confirmation -> deploy; anything else exits safely.
- **`install.bat`**: Windows double-click entrypoint; detects `python` / `py -3`, gives a friendly Python installation hint when missing, defaults to `install.py --interactive`, passes CLI arguments through and pauses before closing.
- **`install.sh`**: executable Linux/macOS entrypoint; detects `python3` (3.10+), defaults to `install.py --interactive`, passes CLI arguments through and stays POSIX `sh` + ShellCheck warning-clean.

### 2. Beginner Documentation

- **`docs/BEGINNER_GUIDE_zh.md`** & **`docs/BEGINNER_GUIDE.md`**: minimal 5-minute walkthrough (preparation -> double-click `install.bat` or run `./install.sh` -> green doctor and confirmation -> unplug and run `boot-linux.sh` into KDE -> sleep/wake and safe return -> six common-error self-rescue table).
- **`README.md`** / **`README_zh.md`**: Quick Start now leads with the `v0.5.0` one-click installer and beginner-guide links; `s2idle` long-duration wake and `v0.5.0` status are synchronized.
- **`docs/ROADMAP.md`** / **`docs/ROADMAP_zh.md`**: records the shipped `v0.5.0` beginner deployment milestone.

### 3. Phase 2B Safety Hardening Preserved and Extended

- Resolved the remaining three P0 mount/identity blockers in the Stage 2 helper layer.
- Added TOCTOU re-validation around mount/identity checks.
- Removed the legacy `_SYNC_NAMES` synchronization surface completely.
- Zero static warnings across all Python sources, with all 212 pre-existing unit tests preserved; the new installer is fully offline-testable with mocked ADB and deployer subprocesses.
- Safety red lines unchanged: never unlock the bootloader, never flash partitions, never disable SELinux, never mount Android FBE, no privilege escalation or credential collection; only existing legitimate ADB + `su` is used.

---

## Verification Matrix

| Gate | Scope | Result |
|---|---|---|
| `unittest discover -s tests -p "test_*.py"` | Existing 212 tests + new `tests/test_beginner_installer.py` | **237 / 237 PASS** (0 fail, 0 error), Python 3.10 / 3.11 / 3.12 CI |
| Offline installer tests | Doctor scenarios (all green, missing adb, 0 devices, multiple devices + `--serial`, unauthorized, missing su, Stock invariant failures, OTA kernel mismatch), artifact discovery, dry-run/apply isolation, `--app` rejection, interactive non-`YES` / `YES`, redacted report, `install.sh` / `install.bat` structure | **25 / 25 PASS**, zero real ADB/device contact |
| Static Python check | All `.py` files: syntax, unused imports, unused non-dummy locals, zero `__pycache__` / `.pyc` | **0 warnings / 0 artifacts** |
| Shell lint | All `.sh` files (including `install.sh`) | `bash -n` / `sh -n` clean; ShellCheck warning-level lint clean |
| C cross-compile | `bridges/` touch and display sources | CI `c-cross-compile` job unchanged and green |
| Privacy / hygiene | Repository tree scan | Zero personal paths, zero real hardware serials, zero forbidden binaries |

---

## Migration Notes

- Existing direct deployer usage (`python3 devices/vivo-pad6-pro-sm8850/deploy-from-pc.py --dry-run ...`) remains fully supported.
- `install.py --apply` defaults to auto-discovered artifacts from `./out/`; explicit `--package`, `--rootfs`, `--python-runtime` and `--serial` override discovery.
- `--yes` is accepted by both `install.py` and the deployer for scripted non-interactive runs; it never bypasses health checks or artifact validation.
