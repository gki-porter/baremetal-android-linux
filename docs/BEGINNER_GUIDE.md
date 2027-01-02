# 5-Minute Beginner Guide (`v0.5.0` One-Click Deploy Edition)

English | [简体中文](BEGINNER_GUIDE_zh.md)

> Supported device: vivo Pad6 Pro (`PA2671` / `DPD2540`, `SM8850`, Stock Android 16 `DPD2540_A_16.0.13.3.W10`, kernel prefix `6.12.58`).
> No partition flashing, no bootloader unlock, no SELinux disabling, no FBE mounting, and no privilege-escalation tool. Only your **existing legitimate ADB + `su` root** is used. The default mode is a read-only dry run; only explicit `--apply` or typing `YES` in the wizard writes to the device.

---

> **Want an AI agent to handle everything for you?** Copy and paste the [AI Agent One-Click Deploy Prompt](AI_AGENT_DEPLOY_PROMPT.md) into your AI coding agent (Antigravity, Claude Code, Codex, Cursor, etc.) for guided doctor checks, error fixes, and deployment.

## 1. Five Preparation Items

| Item | Details |
|---|---|
| PC | Windows / Linux / macOS with **Python 3.10+** (standard library only, no third-party packages) |
| ADB | Install Android Platform Tools and make sure `adb version` works in a terminal |
| Tablet | Stock Android boots normally, "Developer options -> USB debugging" is on, and a **data** USB cable is connected |
| Root | Existing legitimate `su` root on Stock Android (this project provides no unlock or exploit) |
| Local artifacts | Build and place in the repository `out/` directory: `release.tar`, `kde-rootfs.img`, `python-runtime*.tar.*` (ARM64 archive) |

> The repository ships no proprietary firmware, kernel modules, rootfs image or binaries; prepare them locally following the build steps in [README.md](../README.md).

> **No-compiler one-click assembly (`--prebuilt`)**: if you already have a pure open-source prebuilt bundle (`.tar.gz` with a per-file SHA-256 `prebuilt-manifest.json`, containing no vendor firmware), place it at `out/prebuilt/` (unpacked directory) or `out/bml-prebuilt-*.tar.gz`, or pass `--prebuilt <dir-or-.tar.gz>`. When `out/release.tar` is absent, `install.py` verifies the prebuilt SHA-256 hashes and runs `tools/release_builder/build_release_tar.py --verify-double-build` locally to produce `out/release.tar` + `out/release-manifest.json` (auto-discovering the embedded `python-runtime`) — no cross compiler or WSL required on Windows / macOS / Linux. Any hash mismatch aborts fail-closed with a clear bilingual hint.
>
> Repack pure open-source prebuilt components locally:
> `python3 tools/release_builder/pack_prebuilt_bundle.py --bridges-dir ./bridges/build --kernel-assets-dir ./out/kernel-assets --python-runtime-dir ./out/python-runtime --out ./out/bml-prebuilt-v0.5.1.tar.gz`

---

## 2. Double-Click One-Click Install (Recommended)

### Windows

Double-click **`install.bat`** in the repository root. It detects `python` / `py -3` and reminds you to install Python with "Add python.exe to PATH" if missing. The window pauses before closing.

### Linux / macOS

From the repository root run:

```sh
./install.sh
```

It checks `python3` and starts the same interactive wizard. Any command-line arguments are passed through to `install.py`, for example `./install.sh --doctor`.

---

## 3. Follow the Wizard in Five Steps

1. **Review the health check**: the wizard runs the doctor and prints `[PASS]` / `[WARN]` / `[FAIL]` for every item. Only an all-green environment proceeds; follow the on-screen fix hints for any red item and rerun.
   - Doctor only: `python install.py --doctor --lang en`
   - Machine-readable: `python install.py --doctor --json`
   - Redacted report file: `python install.py --doctor --report report.json`
2. **Confirm artifacts**: the wizard lists auto-discovered `release.tar`, `kde-rootfs.img`, `python-runtime*.tar.*` (it scans `./out/` then `./`) and the upcoming read-only plan steps.
3. **Type `YES` to deploy**: only an exact uppercase `YES` enters the write path; anything else aborts safely without touching the tablet.
   - Explicit CLI alternative: `python3 install.py --apply` (also requires all checks passing and complete artifacts).
4. **Unplug USB and launch on the tablet**: after deployment, unplug USB and run `/sdcard/boot-linux.sh` from your existing root environment (for example MT Manager or a terminal). Cold switching to the KDE desktop takes about 4–5 minutes (~272 s to `KDE_READY`); keep the screen awake and be patient.
5. **Enter the KDE desktop**: once KDE Plasma 6 appears (panel, Maliit virtual keyboard and Pinyin IME), you are done. Nothing is flashed; a reboot always returns to Stock Android with `Verified Boot: green`.

---

## 4. Sleep/Wake and Safe Return to Android

- **Short power-key press**: screen off/on. Unplugged, `s2idle` suspend and long-duration wake are supported; press the power key again to wake and continue.
- **Normal safe return**: unplugged daily No-PC mode uses manual return with **no 1400 s session limit**. Whenever you want to switch back to Android, click the desktop return entry to exit cleanly to Stock Android (the 1400 s automatic cutoff applies only to unattended PC test waves).
- **Emergency recovery**: if the screen is black or unresponsive, **hold the power key for about 10 seconds** to force a hardware reboot. The tablet returns to Stock locked-bootloader Android with no bricking or data loss.
- If `su` is non-persistent after returning to Android, restore your own legitimate root the same way you did before and rerun `boot-linux.sh`.

---

## 5. Six Common Errors and Self-Rescue Table

> If the doctor warns about missing `release.tar` / `kde-rootfs.img` / `python-runtime*.tar.*`, first place the files in `out/` as described in Preparation, or pass `--package` / `--rootfs` / `--python-runtime`.

| # | Doctor / error message | Cause | Self-rescue |
|---|---|---|---|
| 1 | `adb_available` fails: `adb executable not found in PATH` | adb missing or not on PATH | Install Android Platform Tools, add its directory to PATH, reopen the terminal and confirm `adb version` |
| 2 | `adb_devices` fails: `0 devices` or `state=unauthorized` | USB debugging off, charge-only cable, or host not authorized | Use a data cable; enable USB debugging in Developer options; unlock the tablet and tap "Allow USB debugging"; if no prompt appears, revoke USB debugging authorizations and replug |
| 3 | `adb_devices` fails: `multiple devices; pass --serial` | Several ADB devices are connected | Unplug other devices, or run `python install.py --apply --serial <device-serial>`; the serial is used only for the connection and is never printed or written to the report |
| 4 | `su_root` fails: `root shell failed` or `uid != 0` | No working legitimate `su` on Stock Android | Enable your existing legitimate root on Android first (no exploit or unlock tool is provided) and confirm `adb shell su -W -c id -u` prints `0` |
| 5 | `kernel_version` fails: `expected prefix 6.12.58` | Android OTA changed the kernel | Use matching `6.12.58` firmware or recalibrate with `python3 tools/ota_calibrate/calibrate_ota.py --profile devices/vivo-pad6-pro-sm8850/device.yaml` |
| 6 | `stock_verified_boot` / `stock_bootloader_locked` / `stock_selinux` / `stock_panic_on_oops` fails | Device is not in the required Stock safe state (`green / locked=1 / Enforcing / panic_on_oops=1`) | Hold the power key to reboot to Stock Android; never unlock the bootloader, flash partitions or disable SELinux; rerun the doctor after returning to Stock |

---

## 6. Safety Notes and Extra Options

- **Read-only by default**: no arguments or `--dry-run` only runs the doctor and calls `deploy-from-pc.py --dry-run` to render a plan; it never writes to the device.
- **Fail-closed**: if `--apply` finds blockers or missing artifacts, it prints numbered repair advice and exits non-zero without a raw Python traceback.
- **Privacy redaction**: `--doctor --json`, `--report report.json` and terminal output never include the real device serial.
- More options: `python install.py --help`. Common combinations:

```sh
python install.py --doctor --lang en
python install.py --dry-run --json --report plan.json
python install.py --apply --package out/release.tar --rootfs out/kde-rootfs.img --python-runtime out/python-runtime-aarch64.tar.gz --yes
python install.py --apply --prebuilt out/bml-prebuilt-v0.5.1.tar.gz --rootfs out/kde-rootfs.img --yes
```

Enjoy your native KDE desktop!
