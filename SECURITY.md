# Security Policy

## Scope and Safety Boundaries

BareMetal-Linux is a local, user-controlled framework for booting a native
Linux kernel on a device where the user already has a legitimate root
environment and where the bootloader may remain locked.

This repository intentionally does **not** include:

- root exploits, privilege-escalation payloads or vulnerability tooling;
- bootloader-unlock or verified-boot bypass code;
- partition-flashing, encryption-bypass or FBE-decryption tooling;
- proprietary firmware, kernel images, kernel modules, DTB blobs, TAR
  packages or other binary artifacts;
- private keys, credentials, device serial numbers, real MAC addresses or
  internal network information.

The four safety gates in `core/orchestrator/gates.py` and the Stock preflight
in `core/orchestrator/preflight.py` are fail-closed: malformed or incomplete
evidence must stop staging. Users remain responsible for complying with the
laws, warranties and terms applicable to their own devices.

## Supported Versions

The `main` branch and the latest tagged preview release receive security and
hygiene fixes. Release candidates marked preview are engineering snapshots
and should be reviewed before use on personal hardware.

## Reporting a Vulnerability

Please report security or privacy issues privately through the repository
host's private vulnerability reporting / security-advisory channel rather
than opening a public issue with exploit details. Include:

- affected file and version/commit;
- a minimal reproduction;
- potential impact and whether any device identifier or personal data could
  be exposed.

We aim to acknowledge reports within a reasonable time and coordinate
disclosure after a fix is available. Because this project does not operate
any user device and never requests credentials, please do not send device
serials, boot IDs, MAC addresses or private firmware files in reports.

## Automated Compliance Gate

Every pull request must pass `tests/test_release_hygiene.py`, which scans the
whole repository tree for binary artifacts, personal paths, device serials,
MAC/IP/email leaks, privilege-escalation scripts and malformed shell/Python
files.
