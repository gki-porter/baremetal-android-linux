#!/system/bin/sh
# BareMetal-Linux on-device launch template (MT Manager / terminal).
#
# Default invocation launches the complete local runtime:
#   /data/adb/vivo-native/bin/vivo-nopc-boot --boot --diag-obs --countdown-seconds 2
# It holds an Android wake lock across the handoff window and detaches with
# `setsid`.  Stale sleep-lock files left by a previous session are removed
# before launch.  This script performs no flashing, no bootloader unlock, no
# SELinux change and no privilege escalation.
#
# The bml-boot preflight entry is used only for explicit preflight modes:
#   --dry-run     print the plan (bml-boot --dry-run when installed)
#   --stage-only  run the fail-closed four-gate stage-only check
#
# Environment (override before running):
#   BML_PKG_DIR        staged package directory (default /data/adb/vivo-native)
#   BML_PROFILE        path to device.yaml
#   BML_LOCAL_RUNTIME  complete local runtime (default $BML_PKG_DIR/bin/vivo-nopc-boot)
#   BML_BOOT_ENTRY     preflight entry (default $BML_PKG_DIR/bin/bml-boot)
#   BML_LOCAL_ENTRY    optional explicit executable launch override
#   BML_WAKELOCK_NAME  wake-lock token (default baremetal-linux)
#   BML_LOG            log file (default $BML_PKG_DIR/logs/local-launch.log)
#
# Usage:
#   sh boot-linux.sh
#   sh boot-linux.sh --dry-run
#   sh boot-linux.sh --stage-only [--prepare-report ... --boot-sha16 ...]
set -eu

MODE=launch
while [ "$#" -gt 0 ]; do
    case "$1" in
        --dry-run)
            MODE=dry-run
            shift
            ;;
        --stage-only)
            MODE=stage-only
            shift
            ;;
        --launch)
            if [ "$MODE" != "dry-run" ] && [ "$MODE" != "stage-only" ]; then
                MODE=launch
            fi
            shift
            ;;
        -h|--help)
            sed -n '2,28p' "$0" 2>/dev/null || true
            exit 0
            ;;
        *)
            break
            ;;
    esac
done

PKG_DIR="${BML_PKG_DIR:-/data/adb/vivo-native}"
CONTROLLER_ROOT="${BML_CONTROLLER_ROOT:-$PKG_DIR/controller}"
PROFILE="${BML_PROFILE:-$CONTROLLER_ROOT/devices/vivo-pad6-pro-sm8850/device.yaml}"
CONTROLLER="${BML_CONTROLLER:-$CONTROLLER_ROOT/core/orchestrator/runner.py}"
LOCAL_RUNTIME="${BML_LOCAL_RUNTIME:-$PKG_DIR/bin/vivo-nopc-boot}"
BML_BOOT_ENTRY="${BML_BOOT_ENTRY:-$PKG_DIR/bin/bml-boot}"
ENTRY="${BML_LOCAL_ENTRY:-}"
WAKELOCK="${BML_WAKELOCK_NAME:-baremetal-linux}"
LOG_DIR="$PKG_DIR/logs"
LOG="${BML_LOG:-$LOG_DIR/local-launch.log}"

if [ "$MODE" = "dry-run" ]; then
    echo "BML_LAUNCH_DRY_RUN pkg=$PKG_DIR profile=$PROFILE controller=$CONTROLLER controller_root=$CONTROLLER_ROOT entry=${ENTRY:-none} runtime=$LOCAL_RUNTIME preflight=$BML_BOOT_ENTRY wakelock=$WAKELOCK setsid=yes"
    if [ -x "$BML_BOOT_ENTRY" ]; then
        exec "$BML_BOOT_ENTRY" --profile "$PROFILE" --dry-run "$@"
    elif [ -f "$BML_BOOT_ENTRY" ]; then
        if [ -x /system/bin/sh ]; then
            exec /system/bin/sh "$BML_BOOT_ENTRY" --profile "$PROFILE" --dry-run "$@"
        fi
        exec sh "$BML_BOOT_ENTRY" --profile "$PROFILE" --dry-run "$@"
    fi
    exit 0
fi

cleanup_stale_locks() {
    for lock in /tmp/baremetal-s2idle.lock \
                /proc/1/root/tmp/baremetal-s2idle.lock \
                /proc/1/root/mnt/alpine/tmp/baremetal-s2idle.lock; do
        if [ -e "$lock" ] || [ -L "$lock" ]; then
            if rm -f "$lock" 2>/dev/null; then
                echo "BML_LOCK cleaned=$lock"
            fi
        fi
    done
}

WAKELOCK_HELD=0
acquire_wakelock() {
    if [ -w /sys/power/wake_lock ]; then
        if printf '%s\n' "$WAKELOCK" > /sys/power/wake_lock 2>/dev/null; then
            WAKELOCK_HELD=1
            echo "BML_WAKELOCK acquired=$WAKELOCK backend=sysfs"
            return 0
        fi
    fi
    if command -v termux-wake-lock >/dev/null 2>&1; then
        if termux-wake-lock >/dev/null 2>&1; then
            WAKELOCK_HELD=1
            echo "BML_WAKELOCK acquired=$WAKELOCK backend=termux"
            return 0
        fi
    fi
    echo "BML_WAKELOCK unavailable=$WAKELOCK (continuing; fail-soft)" >&2
    return 0
}
release_wakelock() {
    [ "$WAKELOCK_HELD" = "1" ] || return 0
    if [ -w /sys/power/wake_unlock ]; then
        printf '%s\n' "$WAKELOCK" > /sys/power/wake_unlock 2>/dev/null || true
    fi
    if command -v termux-wake-unlock >/dev/null 2>&1; then
        termux-wake-unlock >/dev/null 2>&1 || true
    fi
    WAKELOCK_HELD=0
}

if [ "$MODE" = "stage-only" ]; then
    if [ ! -x "$BML_BOOT_ENTRY" ] && [ ! -f "$BML_BOOT_ENTRY" ]; then
        echo "boot-linux: missing preflight entry: $BML_BOOT_ENTRY" >&2
        echo "boot-linux: run deploy-from-pc.py to install bml-boot first" >&2
        exit 3
    fi
    cleanup_stale_locks
    acquire_wakelock
    RC=0
    if [ -x "$BML_BOOT_ENTRY" ]; then
        "$BML_BOOT_ENTRY" --profile "$PROFILE" --stage-only "$@" || RC=$?
    elif [ -x /system/bin/sh ]; then
        /system/bin/sh "$BML_BOOT_ENTRY" --profile "$PROFILE" --stage-only "$@" || RC=$?
    else
        sh "$BML_BOOT_ENTRY" --profile "$PROFILE" --stage-only "$@" || RC=$?
    fi
    release_wakelock
    exit "$RC"
fi

if [ -x "$LOCAL_RUNTIME" ]; then
    LAUNCH_KIND=runtime
    set -- "$LOCAL_RUNTIME" --boot --diag-obs --countdown-seconds 2 "$@"
elif [ -n "$ENTRY" ]; then
    if [ ! -x "$ENTRY" ] && [ ! -f "$ENTRY" ]; then
        echo "boot-linux: missing local entry: $ENTRY" >&2
        exit 2
    fi
    LAUNCH_KIND=entry
    set -- "$ENTRY" "$@"
else
    echo "boot-linux: ERROR: complete local launch runtime is missing or not executable: $LOCAL_RUNTIME" >&2
    echo "boot-linux: ERROR: install the complete local runtime at $LOCAL_RUNTIME (chmod 0755) before launching." >&2
    echo "boot-linux: ERROR: refusing to fall back to bml-boot dry-run; use --dry-run or --stage-only explicitly for preflight." >&2
    exit 3
fi

mkdir -p "$LOG_DIR" 2>/dev/null || true
cleanup_stale_locks
acquire_wakelock

# Android toybox setsid detaches into a new session; stdio is redirected to a
# bounded log so the terminal can be closed safely.  No su/escalation here.
if command -v setsid >/dev/null 2>&1; then
    setsid "$@" </dev/null >>"$LOG" 2>&1 &
else
    nohup "$@" </dev/null >>"$LOG" 2>&1 &
fi
CHILD_PID=$!
sleep 1
if kill -0 "$CHILD_PID" 2>/dev/null; then
    echo "BML_LAUNCH detached=yes pid=$CHILD_PID mode=launch kind=$LAUNCH_KIND log=$LOG"
    # Keep the wake lock for the handoff window; the Android wake lock is
    # released automatically when Android boots again after safe return.
    exit 0
fi
echo "boot-linux: detached controller exited immediately; see $LOG" >&2
release_wakelock
exit 1
