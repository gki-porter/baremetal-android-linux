# Roadmap

[English](ROADMAP.md) | [简体中文](ROADMAP_zh.md)

## Shipped (`v0.5.0`) — Beginner One-Click Deployment
- [x] **Cross-Platform One-Click Installer**: `install.py` (`--doctor`, default zero-write dry-run, fail-closed `--apply`, `--interactive` wizard, `--lang zh|en`, `--json`, redacted `--report`), plus `install.bat` and `install.sh`.
- [x] **Beginner Documentation**: `docs/BEGINNER_GUIDE.md` / `docs/BEGINNER_GUIDE_zh.md` (5-minute guide and common-error self-rescue table) and `docs/releases/RELEASE_NOTES_v0.5.0.md`.
- [x] **Phase 2B Safety Hardening**: remaining P0 mount/identity blockers resolved, TOCTOU re-validation added, `_SYNC_NAMES` removed and zero Python static warnings.
- [x] **Long-Idle Wake & Safe Return**: `s2idle` suspend/wake including long-duration wake verified; Stock return and emergency power-key recovery documented for beginners.

## Near-Term (`v0.2.0`) — Daily-Driver Stability & Polish
- [ ] **Live Soak Verification of `FIX738` Improvements**: 20-minute sustained heavy multi-app stress test, repeated sleep/wake cycles (verifying unified `CLOCK_MONOTONIC` power key), and unplugged No-PC clean auto-return to Android.
- [ ] **Pure Production Launch Path**: Isolate and eliminate the remaining dependency on `--diag-obs` for 100% standalone unplugged boot.
- [ ] **Early-Boot Big-Core `el0_da` Root Fix**: Permanently eliminate the low-frequency `0.26–0.52 s` Oryon-L `PID 1 /init` `el0_da` without breaking Stage 1 boot.
- [ ] **Input Method Smoothness**: Fix rapid `Fcitx5` ↔ `Maliit` switching and post-switch touch popup consistency.

## Mid-Term (`v0.3.0`) — UX, Boot Animation & Fast Switching
- [ ] **Bare-Metal Linux Boot Splash Animation**: Lightweight DRM/framebuffer splash with stage progress indicator (`Mounting rootfs...` → `Starting KDE Plasma 6...`) once native DRM comes up, replacing the long black screen during boot.
- [ ] **Fast Switch (~60–90 s Target)**:
  - Cache verified Android-side staging checksums (~15 s saved);
  - Persist immutable runtime files in ext4 instead of full unpack every boot (~30–60 s saved);
  - Event-driven parallel init instead of fixed `sleep` waits (~20–40 s saved);
  - Defer non-critical background services until after KWin first frame (~10–20 s saved).
- [ ] **Zero-Idle Supervisor**: Reduce Stage 2 supervisor overhead to `<1%` CPU and verify 0 zombie processes on live hardware.

## Long-Term (`v1.0.0`) — Multi-Device Community Ecosystem
- [ ] **Additional Qualcomm Device Profiles**: Community ports for other Snapdragon 8 Elite Gen 5 (`SM8850`), 8 Elite (`SM8750`), 8 Gen 3 (`SM8650`), and 8 Gen 2 (`SM8550`) locked-bootloader Android tablets and phones.
- [ ] **Automated OTA Calibration Assistant**: Streamline one-command baseline regeneration after Android security patches and minor GKI updates.
- [ ] **Optional On-Device GUI Launcher App**: Simple Android companion wrapper around `boot-linux.sh` showing gate status and logs.
