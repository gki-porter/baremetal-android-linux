# Stage 2 Bootstrap and Native Session Orchestrator

This directory closes the final source-level gap in the No-PC launch chain:

```
Stage 1 (local-bootstrap.sh) -> Stage 2 Bootstrap (bml_bootstrap.py)
    -> native_local_stage2.py -> KDE Plasma 6 desktop + hardware services
```

Both Python files are licensed under the Apache License, Version 2.0 and only
use the Python 3.10 standard library.

## `bml_bootstrap.py`

`core/initrd/local-bootstrap.sh` invokes the packaged bootstrap directly:

```
"$PKG_DIR/python" -B "$PKG_DIR/bml_bootstrap.py" --local-seed "$SEED_JSON"
```

The entry point supports:

- `--local-seed <SEED_JSON>`: strict 21-field `launch-seed.json` validation;
- `--package-root <DIR>`: extracted `bml-package` root (defaults to the
  directory containing the script inside the package);
- `--check-plan` / `--dry-run`: host-only read-only validation and complete
  JSON launch plan with zero device actions and zero writes;
- `--live`: native execution (Linux ARM64 root only); a seed invocation
  without a planning flag behaves as live;
- `--manual-return`: explicit manual-return mode;
- optional `--carrier-json <PATH>` and `--boot-id-file <PATH>` for
  constrained verification and host-side testing.

The bootstrap fails closed with a non-zero exit code when any of the following
is observed:

- a `PACKAGE-PINS.json` member is missing, is a symlink, is not a regular
  single-link file, or its SHA-256 differs from the pin;
- the seed fields are missing, extra, malformed or out of range;
- the seed pin digest does not match `PACKAGE-PINS.json` or the
  `original-init` pin;
- the carrier descriptor does not match the seed geometry or extent manifest;
- the kernel `boot_id` is missing, malformed, all-zero or bound to a different
  boot identity;
- the once-only re-entry lock or the bound `launch.json` already exists.

In live mode it binds the boot identity (`sha256(boot_id)[:16]`), acquires a
once-only `/run/bml-stage2-<run_marker>-<boot16>` lock, writes `launch.json`,
updates the package pins with its digest, and launches
`core/stage2/native_local_stage2.py`.

The persistent ext4 layout and clock/timezone seed resolved by the bootstrap
are:

- persistent ext4 mount: `/mnt/m3-persist`;
- persistent home bind: `/mnt/m3-persist/home/root` -> `/mnt/kde_root/root`;
- OverlayFS upper/work: `/mnt/m3-persist/overlay/{upper,work}`;
- timezone: `Asia/Shanghai` with `/etc/localtime` copied as a TZif file.

## `native_local_stage2.py`

Run without flags (or with `--check-plan` / `--dry-run`) to print the complete
read-only JSON launch plan.  `--live` executes the plan on the native device:

1. Idempotent repair of `/dev/urandom` (char 1:9), `/dev/random` (char 1:8),
   optional `/dev/uhid` (char 10:<minor> from `/proc/misc`) and the
   `/dev/shm` tmpfs (`size=512m,mode=1777`).
2. Persistent ext4 mount, OverlayFS merged root `/mnt/kde_root`, and the
   persistent ext4 home bind mount.
3. Fail-soft wall-clock seed from `host_epoch_utc` and `Asia/Shanghai`
   timezone seeding.
4. Runtime staging of the public helper modules and device profile into
   `/opt/baremetal-linux`.
5. Quad-LM `LD_PRELOAD=libdrm_duallm_kde.so` for the desktop environment and
   the `vts_thp_uinput` touch bridge.
6. PipeWire + WirePlumber + PipeWire-Pulse started before Plasma, followed
   by the on-demand `pw_agm_mic_bridge.py` microphone bridge.
7. WCN7750 Wi-Fi and 8M UART H4 Bluetooth bring-up (fail-soft; firmware is
   supplied by the user's local rootfs).
8. `hexagonrpcd` sensor daemon (fail-soft).
9. Supervisor-owned `powerkey_screen_fix.py`, `touch_inhibit_fix.py` and
   `thermal_guard_fix.py`, plus the `dynfreq.py` daemon.
10. `dbus-daemon`, `kwin_wayland`, `plasmashell`, and
    `maliit-keyboard` / `fcitx5` session supervision with bounded safety
    timers (1400/1450/600/2280/2400, manual-return uses `manual_hard`) and the
    `teardown_return_fix.py` safe-return handoff.

The plan mode never writes to `/dev`, mounts filesystems, sets the clock or
spawns service processes.

## Packaging

`tools/release_builder/build_release_tar.py` packs `core/stage2/bml_bootstrap.py`
as `bml-package/bml_bootstrap.py` by default, and includes
`core/stage2/native_local_stage2.py` as
`bml-package/core/stage2/native_local_stage2.py` in `CORE_USERLAND_FILES`.
No `--bootstrap-py` argument is required for a complete default package.
