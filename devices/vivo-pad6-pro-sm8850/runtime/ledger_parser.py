"""Compatibility shim for the canonical ledger_parser module.

The single implementation lives next to device.yaml.  The device runtime
deploys both copies, so resolve whichever layout is active and execute the
canonical source into this module's namespace.
"""
from __future__ import annotations

from pathlib import Path

_HERE = Path(__file__).resolve().parent
_CANDIDATES = (
    _HERE / "devices" / "vivo-pad6-pro-sm8850" / "ledger_parser.py",
    _HERE.parent / "ledger_parser.py",
)
_CANONICAL = next(
    (candidate for candidate in _CANDIDATES if candidate.is_file()), None)
if _CANONICAL is None:
    raise ImportError("canonical ledger_parser.py not found")
exec(compile(_CANONICAL.read_text(encoding="utf-8"),
             str(_CANONICAL), "exec"), globals())
