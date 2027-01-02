# M3 Storage Helpers

These three self-contained Python standard-library helpers are packaged into
the Stage 1 initrd templates as `/m3-mount-existing.py`,
`/dm_linear_helper.py` and `/verify_readback.py`.

- `dm_linear_helper.py` — validates and builds a single device-mapper
  `linear` table for a dedicated mapping (default `m3_data_rw`). It is
  read-only/dry-run unless `--execute` is supplied.
- `m3-mount-existing.py` — verifies the ext4 superblock and idempotently
  mounts an existing dedicated mapping (default `/dev/mapper/m3_data_rw`) at
  `/mnt/m3-persist`. It defaults to read-only dry-run; only an explicit
  `--apply` performs the mount (the mount plan still reports target and
  options in dry-run mode). It never formats a device and rejects raw
  `/dev/block/...` partition nodes including
  `/dev/block/by-name/userdata`.
- `verify_readback.py` — read-only SHA-256 and byte-count verification for a
  file, block device or byte range.

All three helpers perform zero device writes unless an explicit execution
flag is passed, contain no private paths or credentials, and are resolved by
`tools/initrd_builder/build_initrd_templates.py` and
`devices/vivo-pad6-pro-sm8850/runtime/initrd.py` directly from this directory
when no external helper directory is supplied.
