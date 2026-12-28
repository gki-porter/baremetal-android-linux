#!/bin/sh
# Read-only local blob and hardware-topology extractor.
#
# Run on YOUR OWN device with normal permissions (adb shell, terminal or
# MT Manager).  The script copies readable vendor firmware files and hardware
# topology snapshots into an output directory you choose and writes a
# SHA-256 manifest.  It never modifies /vendor, /system, partitions, boot
# state or SELinux, and never invokes su or any privilege-escalation helper.
#
# This repository ships ZERO firmware or binary blobs.  Keep the extracted
# directory local; do not commit it to Git.
#
# Usage:
#   sh extract_device_blobs.sh <output_dir>
#   sh extract_device_blobs.sh --dry-run <output_dir>
#
# Environment:
#   BML_EXTRACT_MAX_FILES  per-tree file cap (default 2048)
#   BML_EXTRACT_LIBS       1 to also snapshot readable /vendor/lib64 entries
#                          matching audio/display/dsp library name patterns
set -eu

DRY_RUN=0
if [ "${1:-}" = "--dry-run" ]; then
    DRY_RUN=1
    shift
fi
if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
    sed -n '2,24p' "$0" 2>/dev/null || true
    exit 0
fi
OUT="${1:-}"
if [ -z "$OUT" ]; then
    echo "usage: $0 [--dry-run] <output_dir>" >&2
    exit 2
fi
case "$OUT" in
    /|/vendor|/vendor/*|/system|/system/*|/proc|/proc/*|/sys|/sys/*|/data/block/*)
        echo "extract_device_blobs: refusing unsafe output path: $OUT" >&2
        exit 2
        ;;
esac

MAX_FILES="${BML_EXTRACT_MAX_FILES:-2048}"
case "$MAX_FILES" in ''|*[!0-9]*|0) MAX_FILES=2048 ;; esac
umask 077

echo "BML_BLOB_EXTRACT output=$OUT dry_run=$DRY_RUN read_only=1 max_files=$MAX_FILES"
if [ "$DRY_RUN" = "1" ]; then
    echo "PLAN copy readable /vendor/firmware* and topology snapshots; write MANIFEST.sha256"
    exit 0
fi

mkdir -p "$OUT" || {
    echo "extract_device_blobs: cannot create output directory: $OUT" >&2
    exit 1
}
OUT_ABS=$(cd "$OUT" && pwd)
LOG="$OUT_ABS/extract.log"
: > "$LOG"
log() {
    printf '%s\n' "$*" >> "$LOG"
    printf '%s\n' "$*"
}

copy_tree() {
    src=$1
    dest=$2
    count=0
    skipped=0
    if [ ! -d "$src" ]; then
        log "SKIP missing_dir=$src"
        return 0
    fi
    log "SCAN dir=$src dest=$dest"
    find "$src" -type f 2>/dev/null | sort | while IFS= read -r file; do
        count=$((count + 1))
        if [ "$count" -gt "$MAX_FILES" ]; then
            skipped=$((skipped + 1))
            if [ "$skipped" -eq 1 ]; then
                log "CAP reached=$MAX_FILES dir=$src (remaining entries skipped)"
            fi
            continue
        fi
        rel=${file#"$src"/}
        target="$OUT_ABS/$dest/$rel"
        parent=$(dirname "$target")
        mkdir -p "$parent" 2>/dev/null || { log "SKIP mkdir_failed=$rel"; continue; }
        if [ -r "$file" ] && [ ! -L "$file" ]; then
            if cp "$file" "$target" 2>/dev/null; then
                log "COPIED $dest/$rel"
            else
                log "SKIP copy_failed=$dest/$rel"
            fi
        else
            log "SKIP unreadable_or_symlink=$dest/$rel"
        fi
    done
}

snapshot_file() {
    label=$1
    path=$2
    target="$OUT_ABS/topology/$label"
    mkdir -p "$OUT_ABS/topology" 2>/dev/null || return 0
    if [ -r "$path" ] && [ ! -L "$path" ]; then
        cp "$path" "$target" 2>/dev/null && log "SNAPSHOT topology/$label" \
            || log "SKIP snapshot_unreadable=$path"
    else
        log "SKIP snapshot_missing=$path"
    fi
}

# 1) Readable vendor firmware trees (copied only; no writes to source).
for dir in /vendor/firmware /vendor/firmware_mnt/image /vendor/firmware_mnt; do
    [ -d "$dir" ] && copy_tree "$dir" "vendor/firmware"
done

# 2) Optional selective library snapshot (off by default to stay small).
if [ "${BML_EXTRACT_LIBS:-0}" = "1" ] && [ -d /vendor/lib64 ]; then
    mkdir -p "$OUT_ABS/vendor/lib64"
    for lib in /vendor/lib64/*; do
        [ -f "$lib" ] || continue
        [ -L "$lib" ] && continue
        base=$(basename "$lib")
        case "$base" in
            *agm*|*audio*|*dsp*|*display*|*adreno*|*kgsl*|*sensor*|*hexagon*)
                [ -r "$lib" ] && cp "$lib" "$OUT_ABS/vendor/lib64/$base" 2>/dev/null \
                    && log "COPIED vendor/lib64/$base" || true
                ;;
        esac
    done
fi

# 3) Hardware topology snapshots (read-only proc/sysfs).
snapshot_file "input_devices.txt" "/proc/bus/input/devices"
snapshot_file "iomem.txt" "/proc/iomem"
snapshot_file "cpuinfo.txt" "/proc/cpuinfo"
snapshot_file "osrelease.txt" "/proc/sys/kernel/osrelease"
snapshot_file "device_tree_model.txt" "/proc/device-tree/model"
snapshot_file "device_tree_compatible.txt" "/proc/device-tree/compatible"
for dtb_prop in linux,initrd-start linux,initrd-end bootargs; do
    if [ -r "/proc/device-tree/chosen/$dtb_prop" ] && [ ! -L "/proc/device-tree/chosen/$dtb_prop" ]; then
        snapshot_file "chosen_${dtb_prop}" "/proc/device-tree/chosen/$dtb_prop"
    fi
done

mkdir -p "$OUT_ABS/topology"
# /proc/cmdline is snapshotted with identifier-bearing tokens redacted.
if [ -r /proc/cmdline ] && [ ! -L /proc/cmdline ]; then
    tr ' ' '\n' < /proc/cmdline 2>/dev/null | while IFS= read -r token; do
        case "$token" in
            *serialno*|*serial*|*boot_id*|*bootid*|*android_id*|*mac*|*imei*|*uuid*)
                key=${token%%=*}
                printf '%s=[REDACTED]\n' "$key"
                ;;
            *)
                [ -n "$token" ] && printf '%s\n' "$token"
                ;;
        esac
    done > "$OUT_ABS/topology/cmdline_sanitized.txt" 2>/dev/null || true
    log "SNAPSHOT topology/cmdline_sanitized.txt"
fi
if [ -d /sys/class/remoteproc ]; then
    {
        for node in /sys/class/remoteproc/*; do
            [ -d "$node" ] || continue
            printf '%s state=%s\n' "$(basename "$node")" \
                "$(cat "$node/state" 2>/dev/null || true)"
        done
    } > "$OUT_ABS/topology/remoteproc.txt" 2>/dev/null || true
    log "SNAPSHOT topology/remoteproc.txt"
fi
if [ -d /sys/bus/platform/devices ]; then
    ls /sys/bus/platform/devices 2>/dev/null \
        > "$OUT_ABS/topology/platform_devices.txt" || true
    log "SNAPSHOT topology/platform_devices.txt"
fi
if command -v getprop >/dev/null 2>&1; then
    : > "$OUT_ABS/topology/getprop.txt"
    for prop in ro.product.model ro.product.device ro.product.brand \
                ro.build.version.release ro.boot.flash.locked \
                ro.boot.verifiedbootstate ro.boot.slot_suffix; do
        value=$(getprop "$prop" 2>/dev/null || true)
        printf '%s=%s\n' "$prop" "$value" >> "$OUT_ABS/topology/getprop.txt"
    done
    log "SNAPSHOT topology/getprop.txt"
fi
{
    printf 'uname_s=%s\n' "$(uname -s 2>/dev/null || true)"
    printf 'uname_r=%s\n' "$(uname -r 2>/dev/null || true)"
    printf 'uname_m=%s\n' "$(uname -m 2>/dev/null || true)"
} > "$OUT_ABS/topology/uname.txt"

# Thermal zone types only (never read PMIC/descriptor temp files here).
{
    for zone in /sys/class/thermal/thermal_zone*; do
        [ -d "$zone" ] || continue
        type=$(cat "$zone/type" 2>/dev/null || true)
        printf '%s=%s\n' "$(basename "$zone")" "$type"
    done
} > "$OUT_ABS/topology/thermal_zones.txt" 2>/dev/null || true

# Display backlight/DPMS node names and power-supply types (no serials).
{
    for bl in /sys/class/backlight/*; do
        [ -d "$bl" ] || continue
        printf 'backlight.%s.max_brightness=%s\n' "$(basename "$bl")" \
            "$(cat "$bl/max_brightness" 2>/dev/null || true)"
    done
    for drm in /sys/class/drm/*; do
        [ -e "$drm/dpms" ] || continue
        printf 'drm.%s.dpms=%s\n' "$(basename "$drm")" \
            "$(cat "$drm/dpms" 2>/dev/null || true)"
    done
    for psy in /sys/class/power_supply/*; do
        [ -d "$psy" ] || continue
        printf 'power_supply.%s.type=%s\n' "$(basename "$psy")" \
            "$(cat "$psy/type" 2>/dev/null || true)"
    done
} > "$OUT_ABS/topology/display_power.txt" 2>/dev/null || true

# 4) Local manifest; extracted files stay outside the repository.
MANIFEST="$OUT_ABS/MANIFEST.sha256"
if command -v sha256sum >/dev/null 2>&1; then
    (
        cd "$OUT_ABS" || exit 1
        find . -type f ! -name MANIFEST.sha256 ! -name extract.log | sort | while IFS= read -r rel; do
            sha256sum "$rel"
        done
    ) > "$MANIFEST"
    log "MANIFEST entries=$(wc -l < "$MANIFEST" | tr -d ' ') path=$MANIFEST"
else
    log "WARN sha256sum unavailable; manifest skipped"
fi
cat > "$OUT_ABS/README.txt" <<'EOF'
Local read-only extract of vendor blobs and hardware topology.
This directory is NOT part of the BareMetal-Linux repository.
Keep it private; do not commit firmware, binaries or device identifiers.
EOF
log "DONE output=$OUT_ABS"
