# Clean KDE Plasma 6 Rootfs Builder

`build_kde_rootfs.sh` builds a clean, zero-personal-data ARM64 KDE Plasma 6
root filesystem image (default: **16 GiB ext4**) for the BareMetal-Linux
reference device flow. It is a host-side build tool; it never touches a tablet
or any device partition.

## What It Builds

1. **Stage 1 — Alpine ARM64 bootstrap rootfs**
   Downloads (or accepts `--alpine-tarball`) an Alpine ARM64 minirootfs, writes
   a generic hostname and a tiny manifest, and produces a reusable Stage 1
   tarball (or only this tarball with `--stage1-only`).
2. **Stage 2 — 16 GiB Debian/Alpine ARM64 KDE Plasma 6 ext4 image**
   Creates a sparse ext4 image labeled `bml-kde-rootfs` and installs:
   - `kwin_wayland` (Alpine `kwin`, Debian `kwin-wayland`)
   - `plasmashell` (`plasma-desktop` / `plasma-workspace`)
   - `maliit-keyboard`
   - `fcitx5`
   - `fcitx5-rime`
   - `pipewire`
   - `wireplumber`
   - `bluez`
   - `networkmanager`
   - `mesa-vulkan-freedreno` on Alpine (`mesa-vulkan-drivers` on Debian provides
     the Freedreno Vulkan driver)
   - `mpv`
   - supporting terminal/file manager/font packages
3. **Desktop shortcut templates**
   Installs `.desktop` templates under
   `/usr/share/baremetal-linux/desktop-templates/` with
   `X-BareMetal-Template=true`. Copy them into a user's desktop directory on
   first login if desired.

The finished image contains no user accounts, passwords, SSH keys, Wi-Fi or
Bluetooth credentials, shell history, package caches, logs, machine-id or
host-specific configuration. A build manifest is written to
`/etc/baremetal-linux/rootfs-manifest.txt`.

## Requirements

- Linux host (or ARM64 builder) with root privileges (`sudo`) for chroot and
  loop mounting.
- Host tools: `truncate`, `mkfs.ext4`, `e2fsck`, `mount`, `umount`, `losetup`,
  `tar`, `chroot`, `sha256sum`, `debootstrap` (Debian mode), `qemu-aarch64-static`
  (needed when the host is not ARM64).
- Network access to the chosen Debian mirror and/or Alpine mirror for package
  installation.

## Dry Run (Zero Side Effects)

```sh
sh tools/rootfs_builder/build_kde_rootfs.sh --dry-run
```

The dry-run prints the complete build steps, the Alpine Stage 1 plan and the
full Debian/Alpine package list, then exits `0` without touching the host.

## Build Examples

```sh
# Debian ARM64 KDE Plasma 6, 16 GiB ext4 (default)
sudo sh tools/rootfs_builder/build_kde_rootfs.sh \
  --distro debian --suite trixie --output /path/to/kde-rootfs.img

# Alpine ARM64 KDE Plasma 6, 16 GiB ext4
sudo sh tools/rootfs_builder/build_kde_rootfs.sh \
  --distro alpine --alpine-branch v3.21 --output /path/to/kde-rootfs.img

# Alpine ARM64 Stage 1 tarball only
sudo sh tools/rootfs_builder/build_kde_rootfs.sh --stage1-only \
  --alpine-tarball /path/to/alpine-minirootfs-3.21.0-aarch64.tar.gz \
  --stage1-output /path/to/alpine-stage1-arm64.tar.gz
```

Pass `--alpine-sha256 <64-hex>` to verify the Alpine minirootfs before use.
When the image is ready, deploy it with
`python3 devices/vivo-pad6-pro-sm8850/deploy-from-pc.py --rootfs <kde-rootfs.img>`.

## Safety & Hygiene

- HOST_ONLY: no device access, no adb, no flashing and no partition writes.
- No personal data, credentials, user accounts or SSH keys are created.
- All package installation happens inside a temporary chroot under `mktemp -d`;
  loop mounts and temporary files are cleaned up by an `EXIT` trap.
