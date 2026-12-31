# SPDX-License-Identifier: GPL-2.0
"""Compatibility entry point for the canonical aux-content generator.

The single implementation lives in the device runtime tools tree and is
executed here so ``python build_aux_content.py`` keeps writing its output
next to this kernel payload directory.
"""
from pathlib import Path

_CANONICAL = (
    Path(__file__).resolve().parents[2]
    / "devices" / "vivo-pad6-pro-sm8850" / "runtime"
    / "tools" / "stage_c" / "build_aux_content.py"
)
if not _CANONICAL.is_file():
    raise SystemExit("canonical build_aux_content.py not found")
exec(compile(_CANONICAL.read_text(encoding="utf-8"),
             str(_CANONICAL), "exec"), globals())
