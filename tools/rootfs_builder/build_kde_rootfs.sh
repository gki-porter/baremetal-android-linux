#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Build a clean, zero-personal-data KDE Plasma 6 ARM64 root filesystem image
# (default: 16 GiB ext4) for the BareMetal-Linux reference device workflow.
#
# Pipeline:
#   Stage 1  Alpine ARM64 bootstrap rootfs (minirootfs + optional stage1-only
#            tarball; used as the minimal ARM64 userland bootstrap).
#   Stage 2  16 GiB ext4 image populated with Debian OR Alpine ARM64
#            KDE Plasma 6 Wayland desktop + required hardware/desktop packages
#            and desktop shortcut templates.
#
# Required KDE userland components (binary names / package equivalents):
#   kwin_wayland           (Alpine: kwin; Debian: kwin-wayland)
#   plasmashell            (plasma-desktop / plasma-workspace)
#   maliit-keyboard
#   fcitx5
#   fcitx5-rime
#   pipewire
#   wireplumber
#   bluez
#   networkmanager
#   mesa-vulkan-freedreno  (Alpine: mesa-vulkan-freedreno; Debian: mesa-vulkan-drivers)
#   mpv
#
# The produced image contains no user accounts, no SSH keys, no Wi-Fi/BT
# credentials, no history files and no personal data. Run only on a Linux
# host (or an ARM64 builder) with root privileges for loop mount / chroot.
set -eu

OUTPUT="./kde-rootfs.img"
STAGE1_OUTPUT="./alpine-stage1-arm64.tar.gz"
SIZE="16G"
DISTRO="debian"
SUITE="trixie"
MIRROR="http://deb.debian.org/debian"
ALPINE_BRANCH="v3.21"
ALPINE_MIRROR="https://dl-cdn.alpinelinux.org/alpine"
ALPINE_MINIROOTFS="alpine-minirootfs-3.21.0-aarch64.tar.gz"
ALPINE_TARBALL=""
ALPINE_SHA256=""
STAGE1_ONLY=0
DRY_RUN=0
KEEP_WORK=0
WORKDIR=""
MNT=""
LOOP_DEV=""
MOUNTED=0
LOOP_ATTACHED=0
STAGE1_DIR=""
QEMU_SRC=""
QEMU_DST=""

usage() {
    cat <<'EOF'
Usage: build_kde_rootfs.sh [options]

Options:
  --dry-run                 print the complete build steps and package list,
                            then exit 0 without touching the host or disk
  --output PATH             output ext4 image path (default: ./kde-rootfs.img)
  --size SIZE               image size (default: 16G)
  --distro debian|alpine    KDE userland distribution (default: debian)
  --suite NAME              Debian suite (default: trixie)
  --mirror URL              Debian mirror (default: http://deb.debian.org/debian)
  --alpine-branch NAME      Alpine branch (default: v3.21)
  --alpine-mirror URL       Alpine mirror mirror root
  --alpine-minirootfs FILE  Alpine minirootfs filename under releases/aarch64
  --alpine-tarball PATH     use an already-downloaded Alpine ARM64 minirootfs
  --alpine-sha256 HEX       verify the Alpine minirootfs SHA-256 if supplied
  --stage1-only             build only the Alpine ARM64 Stage 1 tarball
  --stage1-output PATH      Stage 1 tarball output (default: ./alpine-stage1-arm64.tar.gz)
  --keep-work               keep the temporary build directory for inspection
  --help                    show this help
EOF
}

err() {
    echo "ERROR: $*" >&2
    exit 1
}

log() {
    echo "[build_kde_rootfs] $*"
}

need_arg() {
    [ "$2" -ge 2 ] || err "option $1 requires an argument"
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --dry-run) DRY_RUN=1; shift ;;
        --output) need_arg "$1" "$#"; OUTPUT=$2; shift 2 ;;
        --size) need_arg "$1" "$#"; SIZE=$2; shift 2 ;;
        --distro) need_arg "$1" "$#"; DISTRO=$2; shift 2 ;;
        --suite) need_arg "$1" "$#"; SUITE=$2; shift 2 ;;
        --mirror) need_arg "$1" "$#"; MIRROR=$2; shift 2 ;;
        --alpine-branch) need_arg "$1" "$#"; ALPINE_BRANCH=$2; shift 2 ;;
        --alpine-mirror) need_arg "$1" "$#"; ALPINE_MIRROR=$2; shift 2 ;;
        --alpine-minirootfs) need_arg "$1" "$#"; ALPINE_MINIROOTFS=$2; shift 2 ;;
        --alpine-tarball) need_arg "$1" "$#"; ALPINE_TARBALL=$2; shift 2 ;;
        --alpine-sha256) need_arg "$1" "$#"; ALPINE_SHA256=$2; shift 2 ;;
        --stage1-only) STAGE1_ONLY=1; shift ;;
        --stage1-output) need_arg "$1" "$#"; STAGE1_OUTPUT=$2; shift 2 ;;
        --keep-work) KEEP_WORK=1; shift ;;
        --help|-h) usage; exit 0 ;;
        *) usage >&2; err "unknown option: $1" ;;
    esac
done

case "$DISTRO" in
    debian|alpine) ;;
    *) err "unsupported --distro '$DISTRO' (expected debian or alpine)" ;;
esac

if [ -n "$ALPINE_SHA256" ]; then
    case "$ALPINE_SHA256" in
        *[!0-9a-fA-F]*|"") err "--alpine-sha256 must be a 64-hex digest" ;;
    esac
    [ "${#ALPINE_SHA256}" -eq 64 ] || err "--alpine-sha256 must be 64 hex characters"
fi

print_dry_run() {
    echo "== BareMetal-Linux KDE Plasma 6 rootfs builder (dry-run) =="
    echo "Target image : $OUTPUT (size=$SIZE; 16 GiB default; ext4 label bml-kde-rootfs)"
    echo "Distribution : $DISTRO (Debian suite/mirror: $SUITE / $MIRROR)"
    echo "Stage 1      : Alpine ARM64 bootstrap rootfs ($ALPINE_BRANCH, $ALPINE_MINIROOTFS)"
    echo "Kernel arch  : arm64 / aarch64"
    echo "Privacy      : zero personal accounts, zero credentials, zero history, no SSH keys"
    echo
    echo "Required KDE Plasma 6 userland components:"
    echo "  kwin_wayland           (kwin / kwin-wayland)"
    echo "  plasmashell            (plasma-desktop / plasma-workspace)"
    echo "  maliit-keyboard        (maliit-keyboard)"
    echo "  fcitx5                 (fcitx5)"
    echo "  fcitx5-rime            (fcitx5-rime)"
    echo "  pipewire               (pipewire)"
    echo "  wireplumber            (wireplumber)"
    echo "  bluez                  (bluez)"
    echo "  networkmanager         (networkmanager)"
    echo "  mesa-vulkan-freedreno  (Alpine: mesa-vulkan-freedreno; Debian: mesa-vulkan-drivers)"
    echo "  mpv                    (mpv)"
    echo
    echo "Alpine package set:"
    echo "  alpine-base kwin plasma-desktop plasma-workspace maliit-keyboard fcitx5"
    echo "  fcitx5-rime pipewire wireplumber bluez networkmanager mesa-vulkan-freedreno"
    echo "  mpv konsole dolphin dbus font-noto-cjk"
    echo
    echo "Debian package set:"
    echo "  kwin-wayland plasma-desktop plasma-workspace maliit-keyboard fcitx5"
    echo "  fcitx5-rime pipewire wireplumber bluez networkmanager mesa-vulkan-drivers"
    echo "  (provides mesa-vulkan-freedreno) mpv konsole dolphin dbus-x11 fonts-noto-cjk"
    echo
    echo "Desktop shortcut templates:"
    echo "  /usr/share/baremetal-linux/desktop-templates/{konsole,dolphin,mpv,systemsettings}.desktop"
    echo "  (X-BareMetal-Template=true; copied to a user's desktop on first login)"
    echo
    echo "Build steps:"
    echo "  1. Check host tools: root, truncate, mkfs.ext4, mount, umount, losetup, tar, chroot"
    echo "  2. Stage 1: acquire/verify Alpine ARM64 minirootfs into a bootstrap rootfs"
    if [ "$STAGE1_ONLY" = "1" ]; then
        echo "  3. Stage1-only: normalize rootfs, strip identity/history, write manifest"
        echo "  4. Repack deterministic Alpine ARM64 Stage 1 tarball: $STAGE1_OUTPUT"
        return 0
    fi
    echo "  3. Create sparse $SIZE ext4 image ($OUTPUT) and mount via loop device"
    echo "  4. Stage 2: populate ARM64 KDE Plasma 6 userland ($DISTRO/$SUITE)"
    echo "  5. Install required KDE/Wayland/audio/BT/network/Vulkan packages"
    echo "  6. Create desktop shortcut templates and generic /etc/hostname + /etc/hosts"
    echo "  7. Verify required binaries exist: kwin_wayland, plasmashell, maliit-keyboard,"
    echo "     fcitx5, pipewire, wireplumber, bluetoothd, NetworkManager, mpv"
    echo "  8. Remove caches, logs, machine-id, history, qemu-aarch64-static and apt/apk lists"
    echo "  9. Sync, unmount, detach loop device, verify ext4 and print image SHA-256"
    echo " 10. Stage 1 tarball: $STAGE1_OUTPUT"
}

if [ "$DRY_RUN" = "1" ]; then
    print_dry_run
    exit 0
fi

cleanup() {
    set +e
    unmount_failed=0
    if [ -n "$MNT" ]; then
        for d in "$MNT/dev/pts" "$MNT/dev" "$MNT/sys" "$MNT/proc"; do
            if mountpoint -q "$d" 2>/dev/null; then
                umount "$d" 2>/dev/null || unmount_failed=1
            fi
        done
        if mountpoint -q "$MNT" 2>/dev/null; then
            if [ "$unmount_failed" -eq 0 ]; then
                umount "$MNT" 2>/dev/null || unmount_failed=1
            fi
        fi
    fi
    if [ "$unmount_failed" -eq 0 ] && [ "$LOOP_ATTACHED" = "1" ] && [ -n "$LOOP_DEV" ]; then
        losetup -d "$LOOP_DEV" 2>/dev/null || true
    fi
    if [ "$unmount_failed" -ne 0 ]; then
        echo "[rootfs-builder] WARNING: unmount failed; refusing to remove $WORKDIR" >&2
        return
    fi
    if [ -n "$MNT" ] && mountpoint -q "$MNT" 2>/dev/null; then
        echo "[rootfs-builder] WARNING: $MNT still mounted; refusing to remove $WORKDIR" >&2
        return
    fi
    if [ "$KEEP_WORK" != "1" ] && [ -n "$WORKDIR" ] && [ -d "$WORKDIR" ]; then
        rm -rf "$WORKDIR"
    fi
}
trap cleanup EXIT INT TERM HUP

need_cmd() {
    command -v "$1" >/dev/null 2>&1 || err "missing host command: $1"
}

[ "$(id -u)" -eq 0 ] || err "must run as root (use sudo) for chroot and loop mount"
for tool in truncate mkfs.ext4 e2fsck mount umount losetup tar chroot sha256sum; do
    need_cmd "$tool"
done
if [ "$STAGE1_ONLY" != "1" ]; then
    need_cmd mktemp
    need_cmd mountpoint
fi

HOST_ARCH=$(uname -m)
NEED_QEMU=0
if [ "$HOST_ARCH" != "aarch64" ] && [ "$HOST_ARCH" != "arm64" ]; then
    NEED_QEMU=1
    need_cmd qemu-aarch64-static
    QEMU_SRC=$(command -v qemu-aarch64-static)
fi

if [ "$DISTRO" = "debian" ] && [ "$STAGE1_ONLY" != "1" ]; then
    need_cmd debootstrap
fi
if [ "$DISTRO" = "alpine" ]; then
    :
fi

WORKDIR=$(mktemp -d "${TMPDIR:-/tmp}/bml-rootfs.XXXXXX")
STAGE1_DIR="$WORKDIR/stage1-rootfs"
mkdir -p "$STAGE1_DIR"

log "Stage 1: preparing Alpine ARM64 bootstrap rootfs"
if [ -n "$ALPINE_TARBALL" ]; then
    [ -f "$ALPINE_TARBALL" ] || err "Alpine tarball not found: $ALPINE_TARBALL"
    ALPINE_FILE=$ALPINE_TARBALL
else
    ALPINE_FILE="$WORKDIR/$ALPINE_MINIROOTFS"
    ALPINE_URL="$ALPINE_MIRROR/$ALPINE_BRANCH/releases/aarch64/$ALPINE_MINIROOTFS"
    log "Downloading $ALPINE_URL"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$ALPINE_URL" -o "$ALPINE_FILE" || err "download failed: $ALPINE_URL"
    elif command -v wget >/dev/null 2>&1; then
        wget -q "$ALPINE_URL" -O "$ALPINE_FILE" || err "download failed: $ALPINE_URL"
    else
        err "curl or wget is required to download Alpine minirootfs"
    fi
fi
if [ -n "$ALPINE_SHA256" ]; then
    ACTUAL_ALPINE_SHA=$(sha256sum "$ALPINE_FILE" | awk '{print $1}')
    if [ "$ACTUAL_ALPINE_SHA" != "$ALPINE_SHA256" ]; then
        err "Alpine minirootfs SHA-256 mismatch: $ACTUAL_ALPINE_SHA != $ALPINE_SHA256"
    fi
    log "Alpine minirootfs SHA-256 verified: $ACTUAL_ALPINE_SHA"
else
    log "Alpine minirootfs SHA-256: $(sha256sum "$ALPINE_FILE" | awk '{print $1}')"
fi
tar -xzf "$ALPINE_FILE" -C "$STAGE1_DIR" --numeric-owner
[ -d "$STAGE1_DIR/etc" ] || err "Alpine minirootfs extraction incomplete"
printf '%s\n' 'baremetal-linux' > "$STAGE1_DIR/etc/hostname"
rm -f "$STAGE1_DIR/etc/machine-id" "$STAGE1_DIR/root/.ash_history" \
      "$STAGE1_DIR/root/.bash_history" 2>/dev/null || true
mkdir -p "$STAGE1_DIR/etc/baremetal-linux"
cat > "$STAGE1_DIR/etc/baremetal-linux/rootfs-manifest.txt" <<EOF
distro=alpine-stage1
arch=arm64
branch=$ALPINE_BRANCH
zero_personal_data=1
EOF

STAGE1_PARENT=$(dirname "$STAGE1_OUTPUT")
mkdir -p "$STAGE1_PARENT"
stage1_tar() {
    tar --numeric-owner --owner=0 --group=0 -czf "$STAGE1_OUTPUT" -C "$STAGE1_DIR" .
    log "Stage 1 tarball written: $STAGE1_OUTPUT ($(stat -c '%s' "$STAGE1_OUTPUT") bytes)"
    log "Stage 1 SHA-256: $(sha256sum "$STAGE1_OUTPUT" | awk '{print $1}')"
}

if [ "$STAGE1_ONLY" = "1" ]; then
    stage1_tar
    log "Stage 1 only build complete"
    exit 0
fi

OUTPUT_PARENT=$(dirname "$OUTPUT")
mkdir -p "$OUTPUT_PARENT"
log "Stage 2: creating $SIZE ext4 image at $OUTPUT"
rm -f "$OUTPUT"
truncate -s "$SIZE" "$OUTPUT"
mkfs.ext4 -F -q -L bml-kde-rootfs -E root_owner=0:0 "$OUTPUT"
MNT="$WORKDIR/mnt"
mkdir -p "$MNT"
LOOP_DEV=$(losetup --find --show "$OUTPUT")
LOOP_ATTACHED=1
mount "$LOOP_DEV" "$MNT"
MOUNTED=1

mount_pseudo_fs() {
    mkdir -p "$MNT/proc" "$MNT/sys" "$MNT/dev" "$MNT/dev/pts"
    mount -t proc proc "$MNT/proc"
    mount -t sysfs sysfs "$MNT/sys"
    mount --bind /dev "$MNT/dev"
    mount --bind /dev/pts "$MNT/dev/pts" 2>/dev/null || true
    if [ -f /etc/resolv.conf ]; then
        cp /etc/resolv.conf "$MNT/etc/resolv.conf"
    fi
}

unmount_pseudo_fs() {
    for d in "$MNT/dev/pts" "$MNT/dev" "$MNT/sys" "$MNT/proc"; do
        if mountpoint -q "$d" 2>/dev/null; then
            umount "$d"
        fi
    done
}

install_qemu() {
    if [ "$NEED_QEMU" = "1" ]; then
        QEMU_DST="$MNT/usr/bin/qemu-aarch64-static"
        mkdir -p "$MNT/usr/bin"
        cp "$QEMU_SRC" "$QEMU_DST"
        chmod 0755 "$QEMU_DST"
    fi
}

remove_qemu() {
    rm -f "$MNT/usr/bin/qemu-aarch64-static"
}

if [ "$DISTRO" = "alpine" ]; then
    log "Installing Alpine ARM64 KDE Plasma 6 userland (branch $ALPINE_BRANCH)"
    cp -a "$STAGE1_DIR/." "$MNT/"
    mkdir -p "$MNT/etc/apk"
    cat > "$MNT/etc/apk/repositories" <<EOF
$ALPINE_MIRROR/$ALPINE_BRANCH/main
$ALPINE_MIRROR/$ALPINE_BRANCH/community
EOF
    install_qemu
    mount_pseudo_fs
    chroot "$MNT" /sbin/apk --no-cache update
    chroot "$MNT" /sbin/apk --no-cache add \
        alpine-base kwin plasma-desktop plasma-workspace \
        maliit-keyboard fcitx5 fcitx5-rime \
        pipewire wireplumber bluez networkmanager \
        mesa-vulkan-freedreno mpv konsole dolphin dbus font-noto-cjk
    unmount_pseudo_fs
else
    log "Installing Debian ARM64 KDE Plasma 6 userland ($SUITE)"
    debootstrap --arch=arm64 --foreign --components=main \
        "$SUITE" "$MNT" "$MIRROR"
    install_qemu
    mount_pseudo_fs
    chroot "$MNT" /debootstrap/debootstrap --second-stage
    chroot "$MNT" /usr/bin/env DEBIAN_FRONTEND=noninteractive \
        apt-get update
    chroot "$MNT" /usr/bin/env DEBIAN_FRONTEND=noninteractive \
        apt-get install -y --no-install-recommends \
        kwin-wayland plasma-desktop plasma-workspace \
        maliit-keyboard fcitx5 fcitx5-rime \
        pipewire wireplumber bluez networkmanager \
        mesa-vulkan-drivers mpv konsole dolphin dbus-x11 fonts-noto-cjk
    chroot "$MNT" /usr/bin/env DEBIAN_FRONTEND=noninteractive \
        apt-get clean
    unmount_pseudo_fs
fi

log "Writing clean host configuration and desktop shortcut templates"
printf '%s\n' 'baremetal-linux' > "$MNT/etc/hostname"
cat > "$MNT/etc/hosts" <<'EOF'
127.0.0.1 localhost baremetal-linux
::1 localhost ip6-localhost ip6-loopback
EOF

TPL_DIR="$MNT/usr/share/baremetal-linux/desktop-templates"
mkdir -p "$TPL_DIR"
cat > "$TPL_DIR/konsole.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=Terminal
Comment=Konsole terminal
Exec=konsole
Icon=utilities-terminal
Terminal=false
Categories=System;TerminalEmulator;
X-BareMetal-Template=true
EOF
cat > "$TPL_DIR/dolphin.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=Files
Comment=File manager
Exec=dolphin
Icon=system-file-manager
Terminal=false
Categories=System;FileManager;
X-BareMetal-Template=true
EOF
cat > "$TPL_DIR/mpv.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=Media Player
Comment=Play local media with mpv
Exec=mpv --player-operation-mode=pseudo-gui
Icon=multimedia-player
Terminal=false
Categories=AudioVideo;Player;
X-BareMetal-Template=true
EOF
cat > "$TPL_DIR/systemsettings.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=System Settings
Comment=KDE System Settings
Exec=systemsettings
Icon=preferences-system
Terminal=false
Categories=Settings;DesktopSettings;
X-BareMetal-Template=true
EOF

for bin_name in kwin_wayland plasmashell maliit-keyboard fcitx5 mpv; do
    found=0
    for bin_dir in "$MNT/usr/bin" "$MNT/bin" "$MNT/usr/local/bin"; do
        if [ -x "$bin_dir/$bin_name" ]; then
            found=1
            break
        fi
    done
    [ "$found" = "1" ] || err "required binary missing after install: $bin_name"
done
for bin_name in pipewire wireplumber bluetoothd NetworkManager; do
    found=0
    for bin_dir in "$MNT/usr/bin" "$MNT/usr/sbin" "$MNT/bin" "$MNT/sbin" \
        "$MNT/usr/lib/bluetooth" "$MNT/usr/libexec/bluetooth" "$MNT/usr/libexec"; do
        if [ -x "$bin_dir/$bin_name" ]; then
            found=1
            break
        fi
    done
    [ "$found" = "1" ] || err "required binary missing after install: $bin_name"
done

log "Sanitizing image: no caches, logs, history, credentials or personal data"
remove_qemu
rm -rf "$MNT/var/cache/apk"/* "$MNT/var/cache/apt/archives"/* \
       "$MNT/var/lib/apt/lists"/* "$MNT/var/lib/dpkg/status-old" \
       "$MNT/root/.cache" "$MNT/root/.config" "$MNT/root/.local" \
       "$MNT/root/.bash_history" "$MNT/root/.ash_history" \
       "$MNT/home"/* "$MNT/tmp"/* "$MNT/var/tmp"/* 2>/dev/null || true
mkdir -p "$MNT/tmp" "$MNT/var/tmp" "$MNT/home"
chmod 1777 "$MNT/tmp" "$MNT/var/tmp"
rm -f "$MNT/etc/machine-id" "$MNT/var/lib/dbus/machine-id" 2>/dev/null || true
rm -f "$MNT/etc/resolv.conf" 2>/dev/null || true
: > "$MNT/etc/machine-id"
mkdir -p "$MNT/var/lib/dbus"
: > "$MNT/var/lib/dbus/machine-id"
rm -rf "$MNT/var/log"/* 2>/dev/null || true
mkdir -p "$MNT/etc/baremetal-linux"
cat > "$MNT/etc/baremetal-linux/rootfs-manifest.txt" <<EOF
distro=$DISTRO
suite=$SUITE
arch=arm64
stage1=alpine-arm64
size=$SIZE
zero_personal_data=1
desktop_templates=/usr/share/baremetal-linux/desktop-templates
EOF

sync
umount "$MNT" || err "failed to unmount $MNT"
MOUNTED=0
losetup -d "$LOOP_DEV" || err "failed to detach loop device $LOOP_DEV"
LOOP_ATTACHED=0
fsck_rc=0
e2fsck -fy "$OUTPUT" >/dev/null 2>&1 || fsck_rc=$?
if [ "$fsck_rc" -ge 2 ]; then
    err "e2fsck reported filesystem error (rc=$fsck_rc) for $OUTPUT"
fi
stage1_tar
log "KDE Plasma 6 rootfs image ready: $OUTPUT ($(stat -c '%s' "$OUTPUT") bytes)"
log "Image SHA-256: $(sha256sum "$OUTPUT" | awk '{print $1}')"
log "Zero personal data: no user accounts, credentials, SSH keys or history"
