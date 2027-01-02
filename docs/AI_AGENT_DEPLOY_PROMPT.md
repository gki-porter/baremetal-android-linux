# AI Agent One-Click Deployment Prompt (Copy & Paste to Your AI)

English | [简体中文](AI_AGENT_DEPLOY_PROMPT_zh.md)

> **How to use**: Copy the entire prompt block below and paste it into any terminal-capable AI coding agent (Antigravity, Claude Code, Codex CLI, Cursor, DeepSeek CLI, etc.) while your tablet is connected via a **data USB cable** with USB Debugging enabled. The AI will run the health check, diagnose and fix errors automatically, preview a zero-write dry run, ask for your confirmation before writing, and guide you to unplugged boot.

---

## Copy & Paste This Prompt to Your AI Agent

```markdown
Help me deploy the open-source project `BareMetal Android Linux` (`https://github.com/gki-porter/baremetal-android-linux`) to my connected Android tablet (default reference device: vivo Pad6 Pro `PA2671` / `DPD2540`, `SM8850`, GKI `6.12.58`).

## 1. Hard Safety Rules (Never Violate)
1. **NEVER** unlock the bootloader, flash any partition (`fastboot flash`, `dd` to boot/vendor, etc.), disable SELinux, mount or decrypt Android FBE userdata, or run any privilege-escalation exploit. Use only my existing legitimate ADB + `su` root.
2. **Doctor -> Dry-Run -> Explicit User Confirmation -> Apply**: Always run `--doctor` and `--dry-run` first, summarize the results and planned actions clearly, and **wait for my explicit confirmation before running `--apply`**.
3. **Privacy**: Never print my raw device serial or local secrets in summaries or reports.
4. **Fail-Closed Discipline**: Never bypass the four Stage C gates (`kernel_first`, `tables.used=5`, `published=448`, `entry_checks_pass=true`) or stock invariants (`green / locked=1 / Enforcing / panic_on_oops=1`). If any check fails, diagnose using the table below and report clearly.

## 2. Standard Execution Flow
1. **Clone & Run Health Check (`--doctor`)**:
   - If the repository is not cloned yet:
     `git clone https://github.com/gki-porter/baremetal-android-linux.git && cd baremetal-android-linux`
   - Run the read-only doctor:
     `python3 install.py --doctor --lang en` (on Windows: `python install.py --doctor --lang en`)
   - Resolve any `[FAIL]` item using Section 3 below until the doctor is all green.
2. **Verify / Build Local Artifacts (`out/`)**:
   - Check whether `out/release.tar`, `out/kde-rootfs.img`, and `out/python-runtime*.tar.*` (ARM64 runtime archive) exist.
   - If any artifact is missing, guide me or build it locally according to my host OS:
     - Cross-compile bridges (Linux/WSL): `make -C bridges CROSS_COMPILE=aarch64-linux-gnu-`
     - Build KDE rootfs (Linux/WSL, `--dry-run` first): `sudo sh tools/rootfs_builder/build_kde_rootfs.sh --output ./out/kde-rootfs.img`
     - Assemble `release.tar` + `release-manifest.json`:
       `python3 tools/release_builder/build_release_tar.py --out ./out/release.tar --original-init ./core/initrd/original-init --require-original-init --python-bin <aarch64-python3> --bridges-dir ./bridges/build --assets-dir ./out/kernel-assets --generate-manifest ./out/release-manifest.json --verify-double-build`
   - **No-compiler one-click assembly (preferred when available)**: if I provide a pure open-source prebuilt bundle (`out/bml-prebuilt-*.tar.gz`, `out/prebuilt/`, or via `--prebuilt <dir-or-.tar.gz>`), no cross compiler or WSL is needed: `install.py` verifies every per-file SHA-256 in `prebuilt-manifest.json`; when `out/release.tar` is absent it invokes `build_release_tar.py --verify-double-build` to generate `out/release.tar` + `out/release-manifest.json` and auto-discovers the embedded `python-runtime`. If the manifest is missing or any hash check fails (tampered/corrupted), stop fail-closed and report to me — never bypass verification. Locally pack a compliant bundle with `python3 tools/release_builder/pack_prebuilt_bundle.py --bridges-dir ./bridges/build --kernel-assets-dir ./out/kernel-assets --python-runtime-dir ./out/python-runtime --out ./out/bml-prebuilt-v0.5.1.tar.gz` (never include `.mbn`/`.mdt`/`.b00`–`.b99`/`vendor/firmware` or other vendor firmware).
3. **Zero-Write Dry Run**:
   - Run: `python3 install.py --dry-run --lang en --report ./out/dryrun-report.json`
   - Show me the exact files, targets, and checks, then ask for confirmation.
4. **Apply After Confirmation**:
   - Only after I explicitly confirm, run:
     `python3 install.py --apply --lang en --report ./out/deploy-report.json`
   - Verify that controller deployment, `/sdcard/boot-linux.sh`, `--provision-carrier`, and `--stage-only` 4-gate verification all PASS.
5. **Unplugged Usage Handoff**:
   - Tell me to unplug USB and run `sh /sdcard/boot-linux.sh` in a local root shell on the tablet to enter KDE Plasma 6.
   - Remind me that unplugged No-PC mode uses manual return (**no 1400 s session cutoff**), supports short power-key `s2idle` suspend/wake, and that holding the power key for ~10 seconds always recovers cleanly to Stock locked-bootloader Android.

## 3. Error -> Diagnosis -> Automatic Fix Playbook

| Symptom / Failed Check | Root Cause | Required Fix Action |
|---|---|---|
| `adb` not found | Android Platform Tools not installed or missing from `PATH` | Install Platform Tools (Windows `winget install Google.PlatformTools` / Ubuntu `sudo apt install adb` / macOS `brew install android-platform-tools`) or locate existing `adb` and verify `adb version` |
| `0 devices` | Charge-only cable, USB debugging disabled, or missing Windows driver | Ask me to swap to a data cable, verify Developer Options -> USB Debugging, check Windows Device Manager, and re-run `adb devices -l` |
| `unauthorized` | USB debugging prompt not accepted on tablet | Ask me to tap "Always allow" on the tablet screen, then re-run `adb devices -l` |
| `multiple devices` | More than one Android device/emulator connected | List devices via `adb devices -l`, ask me which one to target, and pass `--serial <id>` explicitly |
| `su` missing / `UID != 0` / `Permission denied` | Shell root not granted in root manager | Ask me to grant Shell root in my root manager; **never attempt privilege escalation** |
| Stock invariants failed (`locked` / `vboot` / `SELinux` / `panic_on_oops`) | Device not in clean locked Stock state | Report the exact failed invariant, stop immediately, and ask if I want to reboot to clean Stock Android first |
| Kernel / OTA mismatch (not `6.12.58` or different build) | Different Android OTA build on same device | Run read-only calibration: `python3 tools/ota_calibrate/calibrate_ota.py --profile devices/vivo-pad6-pro-sm8850/device.yaml --out out/ota-profile.json`, then follow `docs/PORTING_GUIDE.md` |
| Missing `release.tar` / `kde-rootfs.img` / `python-runtime` | Repo intentionally ships no proprietary binaries/images | List the exact missing files and build/place them into `out/` per Step 2 |
| `--prebuilt` reports `SHA-256 hash verification failed` / `prebuilt-manifest.json invalid` | Prebuilt bundle is tampered, corrupted or missing its manifest | **Never bypass verification**; re-obtain or repack a pure open-source prebuilt bundle, confirm `prebuilt-manifest.json` and all per-file SHA-256 digests, then rerun `install.py --dry-run` |
| `Permission denied` pushing to `/data/adb/` | Normal ADB shell restriction | Always use `install.py` / `deploy-from-pc.py` (stages via `/data/local/tmp` then installs atomically via `su`) |
| `release_m3_assets_missing` during `--provision-carrier` | Blank device has no M3 metadata under `/data/adb/vivo-native/releases/current/assets/` yet | Use `install.py --apply` (auto-passes `--init-m3`), or pass `--init-m3` explicitly when calling `deploy-from-pc.py` directly |
| `--stage-only` 4-gate failure (`kernel_first` / `tables.used=5` / `published=448` / `entry_checks_pass`) | Layout/DTB or manifest mismatch | **Never force a jump**; inspect `prepare-report.json`, verify `release-manifest.json` digests, fix the artifact, and re-run `--stage-only` |
| Black screen or hang during unplugged boot | Early-boot or PM edge case | Instruct me to **hold power key ~10 s** to reboot cleanly to Stock Android, reconnect USB, and run `python3 tools/diagnostics/decode_pstore.py` |
| `unrecognized arguments: --app` | Flag abbreviation is disabled (`allow_abbrev=False`) for safety | Use full flag names: `--apply`, `--dry-run`, `--doctor` |

Start now by checking the current directory and running Step 1 (`--doctor`), then report the result to me.
```
