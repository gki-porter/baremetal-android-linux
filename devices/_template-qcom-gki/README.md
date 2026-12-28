# Template: Porting a New Qualcomm / Android GKI Device

Use this directory as the starting point for a new Qualcomm Android GKI 6.x
tablet or phone. **Pending port targets / 待移植目标**: `SM8750`, `SM8650`,
`SM8550` (and later Qualcomm GKI SoCs). Copy the directory to
`devices/<vendor-model>/`, edit `device.yaml`, and validate it:

```bash
python3 -m unittest tests.test_profile
```

## Step-by-Step Checklist

1. **Copy the template**
   ```bash
   cp -r devices/_template-qcom-gki devices/acme-x1
   ```
   Replace every example value in `device.yaml`; keep the bilingual comments
   as a map of what each field means.

2. **Extract read-only device facts**
   Run `tools/blob_extractor/extract_device_blobs.sh <out_dir>` on your own
   device. It records `/proc/iomem`, `/proc/bus/input/devices`, DTB
   snapshots, `/vendor/firmware` listings and sysfs topology without writing
   any partition. Never commit the extracted directory.

3. **Calibrate after an Android OTA**
   Kernel updates can move `/proc/iomem` windows and DTB initrd bounds:
   ```bash
   python3 tools/ota_calibrate/calibrate_ota.py \
     --profile devices/acme-x1/device.yaml --out ota-profile.json
   ```
   Merge the verified values back into `memory`, `dtb` and `orchestrator.gates`.

4. **Fill the declarative sections**
   - `device`: vendor/model IDs from `getprop ro.product.model` and
     `ro.product.device`; `kernel_release` from `uname -r`.
   - `memory` / `dtb`: physical windows, DTB span, initrd bounds and KGSL
     ledger policy (`kgsl_ledger`, `vendor_ledger` or `none`).
   - `input`: touch/stylus names discovered from
     `/proc/bus/input/devices`; never hard-code `eventN` numbers. Choose
     `never_grab` devices that must never be inhibited.
   - `audio`: capture control table, card/device IDs, FIFO/producer/shim
     paths and sleep-lock paths for your own DSP/codec.
   - `thermal`: thresholds (Celsius), unsafe zone markers and dynfreq tiers.
   - `power`: runtime paths, backlight/DPMS nodes, wake defaults and s2idle
     helper/lock paths.
   - `desktop`: pen resolution, health-check limits and auto-brightness CLI.
   - `handoff`: return directories, timers and cleanup proof steps.
   - `orchestrator`: Stock preflight expectations, four-gate policy, storage
     geometry and initrd limits.
   - `bt8m`: firmware file-name catalog and expected counts/sizes only.

5. **Validate offline**
   ```bash
   python3 -B -m unittest discover -s tests -p "test_*.py"
   ```
   `tests/test_profile.py` validates the schema; the hygiene gate in
   `tests/test_release_hygiene.py` rejects binaries, personal paths, device
   serials, MAC/IP leaks and privilege-escalation scripts.

6. **Provide a launch template**
   Copy and adapt the reference `boot-linux.sh` for your staged layout. It
   must keep the four fail-closed gates enabled, hold an Android wake lock,
   detach with `setsid`, and avoid any flashing, unlock or escalation.

## Rules and Boundaries

- **No binaries**: never commit firmware, `.ko`, `.dtb`, `.img`, `.tar`,
  `.so`, `.elf` or other proprietary artifacts.
- **No privilege bypass**: use only the user's legitimate root environment;
  no exploits, no bootloader unlock, no partition writes.
- **Fail closed**: any missing or malformed profile field or preflight report
  must refuse to continue.
