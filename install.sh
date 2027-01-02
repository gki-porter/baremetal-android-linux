#!/bin/sh
# BareMetal Android Linux v0.5.0 Linux/macOS one-click installer.
# Usage: ./install.sh [install.py options...]
# With no arguments it launches the guided interactive wizard.
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd) || exit 1

if ! command -v python3 >/dev/null 2>&1; then
    printf '%s\n' "ERROR: python3 was not found. Install Python 3.10+ first:" >&2
    printf '%s\n' "  Debian/Ubuntu: sudo apt-get install python3" >&2
    printf '%s\n' "  macOS:         brew install python3" >&2
    exit 1
fi

if ! python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1; then
    printf '%s\n' "ERROR: Python 3.10 or newer is required." >&2
    python3 --version >&2 || true
    exit 1
fi

if [ "$#" -eq 0 ]; then
    exec python3 "$SCRIPT_DIR/install.py" --interactive
fi

exec python3 "$SCRIPT_DIR/install.py" "$@"
