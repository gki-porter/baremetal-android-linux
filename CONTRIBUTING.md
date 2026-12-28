# Contributing to BareMetal-Linux

[English](CONTRIBUTING.md) | [简体中文](CONTRIBUTING_zh.md)

Thank you for your interest in bringing true bare-metal Linux to more locked-bootloader Android devices!

## Best Ways to Contribute

1. **Port a New Device Profile (`devices/<vendor>-<model>-<soc>/`)**:
   - Copy `devices/_template-qcom-gki/` and follow [docs/PORTING_GUIDE.md](docs/PORTING_GUIDE.md).
   - Include a clear `device.yaml`, `README.md` / `README_zh.md`, and honest hardware verification status (L1/L2/L4).
2. **Core Framework Improvements (`core/`)**:
   - Keep `core/` strictly device-agnostic — never hardcode vendor paths, partition numbers, or device-specific addresses inside `core/`; read them from `DeviceProfile` (`device.yaml`).
3. **Bilingual Documentation (`docs/`)**:
   - Keep English (`*.md`) and Simplified Chinese (`*_zh.md`) documentation in sync.

## Hard Pull-Request Rules (Enforced by CI)

Every PR must pass `python3 -m unittest discover -s tests -p "test_*.py"`, including `tests/test_release_hygiene.py`:
- **Zero proprietary binaries or vendor firmware** (`.bin`, `.mbn`, `.tlv`, `.so`, `.ko`, `.dtb`, `.img`, `.tar`, `.elf`).
- **Zero personal or sensitive identifiers** (device serials, MAC addresses, emails, private LAN IPs, local user paths, credentials).
- **Zero root-exploit or bootloader-bypass tools** (see [SECURITY.md](SECURITY.md)).
- **LF line endings** for all `.sh` scripts and valid Python syntax for all `.py` files.
- **Honest verification labels**: Clearly distinguish offline tests (L1), live automated checks (L2), and live human end-to-end verification (L4).
