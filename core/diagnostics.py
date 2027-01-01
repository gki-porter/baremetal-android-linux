# Copyright (c) 2026 BareMetal-Linux contributors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Structured, redacted diagnostics for best-effort cleanup handlers.

Every broad exception handler records the same four fields: ``stage`` (the
owning phase or module), ``op`` (the concrete operation), ``exc_type`` (the
exception class name) and a short redacted ``detail`` string.  Callers keep
their fail-soft / best-effort control flow; only observability changes.
"""
from __future__ import annotations

import json
import re
import sys

DETAIL_LIMIT = 160

_SECRET_RE = re.compile(
    r"(?i)\b(pass(?:word|wd)?|token|secret|api[_-]?key|authorization|"
    r"cookie|serial(?:no)?|imei|meid|pin)\s*[=:]\s*\S+")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]+")
_SPACE_RE = re.compile(r"\s+")


def sanitize_detail(value, limit=DETAIL_LIMIT):
    """Return a single-line, bounded, credential-redacted summary string."""
    if value is None:
        return ""
    if isinstance(value, str):
        text = value
    else:
        text = repr(value)
    text = _CONTROL_RE.sub(" ", text)
    text = _SECRET_RE.sub(lambda match: match.group(1) + "=<redacted>", text)
    text = _SPACE_RE.sub(" ", text).strip()
    if limit <= 0:
        return ""
    if len(text) > limit:
        text = text[:max(0, limit - 3)] + "..."
    return text


def exception_diagnostic(stage, op, exc=None, detail=None):
    """Build one structured diagnostic record with the canonical fields."""
    if detail is None:
        raw_detail = str(exc) if exc is not None else ""
    else:
        raw_detail = detail
    return {
        "stage": str(stage),
        "op": str(op),
        "exc_type": type(exc).__name__ if exc is not None else "None",
        "detail": sanitize_detail(raw_detail),
    }


def record_diagnostic(sink, stage, op, exc=None, detail=None):
    """Append a diagnostic to ``sink`` when it is a list and return it."""
    entry = exception_diagnostic(stage, op, exc=exc, detail=detail)
    if isinstance(sink, list):
        sink.append(entry)
    return entry


def log_diagnostic(stage, op, exc=None, detail=None, stream=None):
    """Emit one diagnostic JSON line to stderr and return the record."""
    entry = exception_diagnostic(stage, op, exc=exc, detail=detail)
    try:
        print(json.dumps(entry, sort_keys=True, ensure_ascii=False),
              file=stream if stream is not None else sys.stderr)
    except (OSError, ValueError, TypeError):
        pass
    return entry
