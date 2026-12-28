# Troubleshooting & Known Limitations

[English](TROUBLESHOOTING.md) | [简体中文](TROUBLESHOOTING_zh.md)

## Known Limitations (`v0.1.0-preview`)

1. **Occasional Early-Boot Big-Core `el0_da` (`0.26–0.52 s`)**:
   - On `SM8850` (Oryon-L big cores CPU 6/7 — and also observed on CPU 0 in `maxcpus=6` testing), early `/init` startup occasionally hits a `SIGSEGV` (`el0_da`) and automatically reboots cleanly back to Stock Android.
   - How to diagnose: pull `/sys/fs/pstore/pmsg-ramoops-0` after reboot and decode it with:
     ```bash
     python3 tools/diagnostics/decode_pstore.py pmsg-ramoops-0
     ```
2. **Occasional `JUMP_UNRESPONSIVE` at Handoff**:
   - Rarely, the RAM handoff stalls before the native kernel prints to `pstore` (screen stays black; USB shows offline/unknown).
   - **Recovery**: Long-press the **Power button for ~10 seconds** to force a hardware reboot straight back into untouched Stock Android. Zero data or partition risk.
3. **Pure Production Mode Without `--diag-obs`**:
   - Currently, the most reliable unplugged launch path uses `--diag-obs` (which starts background Stage 1 observation). Isolating the exact minimal requirement for pure non-`--diag-obs` mode is an active roadmap item.
4. **Input Method Edge Cases**:
   - Rapid consecutive switching between `Fcitx5` and `Maliit` can occasionally stop auto-popping the virtual keyboard on touch; tapping the keyboard icon or restarting `maliit-keyboard` recovers it.
5. **Root Persistence After Returning to Android**:
   - If your Android environment uses non-persistent/temporary root, returning to Stock Android requires re-enabling your own root environment before running `boot-linux.sh` again.

---

## Frequently Asked Questions

### Q: I ran `boot-linux.sh` and locked the screen immediately, and nothing happened for minutes!
Ensure you are using the latest `boot-linux.sh` template (`devices/vivo-pad6-pro-sm8850/boot-linux.sh`), which acquires a kernel wakelock (`/sys/power/wake_lock`) before launching the orchestrator so Android Doze/suspend does not pause SHA-256 staging when the screen locks.

### Q: Can this brick my tablet or void Verified Boot?
**No flash partitions are ever modified.** All four gates run fail-closed before handoff, Android's FBE userdata is never mounted, and `Verified Boot: green / Bootloader: locked / SELinux: Enforcing` are preserved at all times. If anything fails in RAM, a 10-second Power button reboot restores 100% Stock Android.

### Q: Why does `top` / `uptime` show a load average of ~4.0 even when idle?
On SM8850 Linux 6.12 GKI, four vendor kernel threads (`hfi_core_dbg_client_listener`, `adci_thread`, `zram_comp`, `rsc_gki_group_late_init`) sit in uninterruptible sleep (`D` state) by design, adding a constant `+4.0` baseline to Linux load average even at ~0% CPU utilization. Check per-process CPU% instead.

### Q: How do I inspect a crash dump after an unexpected reboot?
Copy `/sys/fs/pstore/pmsg-ramoops-0` on Android (with root) and run:
```bash
python3 tools/diagnostics/decode_pstore.py /path/to/pmsg-ramoops-0
```
It automatically strips the `====<timestamp>-C` header, performs bounded raw-DEFLATE decompression, and extracts any `Kernel panic`, `Internal error`, or `Oops` lines.
