#!/usr/bin/env python3
"""Decode pstore/ramoops dmesg records and extract panic/oops evidence.

Android pstore may store a compressed dmesg record in the same ramoops slot
used by ``pmsg``:

    ====<seconds>.<microseconds>-C
    <raw DEFLATE stream (no zlib/gzip header)>

``-D`` records carry uncompressed text after the same header.  Plain pmsg
content without a header is reported as ``kind=pmsg``.

A bounded decoder (defaults: 8 MiB compressed input, 4 MiB output) rejects
oversized, truncated or trailing-garbage streams instead of silently
truncating or allocating unbounded memory.  This tool is read-only and never
touches a device.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import zlib
from pathlib import Path


MAX_DECODE_INPUT = 8 * 1024 * 1024
MAX_DECODE_OUTPUT = 4 * 1024 * 1024
KMSG_HDR_RE = re.compile(rb"====(\d+)\.(\d+)-([CD])\n")
PANIC_RE = re.compile(
    rb"(?m)^(?:<\d+>)?\[\s*([0-9]+\.[0-9]+)\]\s*"
    rb"(?:\[[^\]]{1,32}\]\s*)?Kernel panic - not syncing:\s*([^\n]*)")
INTERNAL_RE = re.compile(
    rb"(?m)^(?:<\d+>)?\[\s*([0-9]+\.[0-9]+)\]\s*"
    rb"(?:\[[^\]]{1,32}\]\s*)?Internal error:\s*([^\n]*)")
OOPS_RE = re.compile(
    rb"(?m)^(?:<\d+>)?\[\s*([0-9]+\.[0-9]+)\]\s*"
    rb"(?:\[[^\]]{1,32}\]\s*)?(Oops|BUG:)\s*([^\n]*)")


class DecodeError(ValueError):
    pass


def _bounded_raw_deflate(payload, max_input=MAX_DECODE_INPUT,
                         max_output=MAX_DECODE_OUTPUT):
    if len(payload) > max_input:
        raise DecodeError("decode_input_too_large")
    obj = zlib.decompressobj(-15)
    try:
        output = obj.decompress(payload, max_output + 1)
    except zlib.error as exc:
        raise DecodeError("decompress_failed:" + str(exc)[:120])
    if len(output) > max_output:
        raise DecodeError("decode_output_too_large")
    if not obj.eof:
        raise DecodeError("decompress_truncated")
    if obj.unused_data and obj.unused_data.strip(b"\x00\r\n\t "):
        raise DecodeError("decompress_trailing_data")
    return output


def extract_fault(text):
    """Return structured panic/internal-error/oops findings from decoded text."""
    if not text:
        return {
            "panic": False, "panic_uptime_s": None, "panic_line": None,
            "internal_error": False, "internal_error_uptime_s": None,
            "internal_error_line": None, "oops": False,
            "oops_uptime_s": None, "oops_line": None,
        }
    panic = PANIC_RE.search(text)
    internal = INTERNAL_RE.search(text)
    oops = OOPS_RE.search(text)
    return {
        "panic": bool(panic),
        "panic_uptime_s": float(panic.group(1)) if panic else None,
        "panic_line": (panic.group(0).decode("utf-8", "replace")[:300]
                       if panic else None),
        "internal_error": bool(internal),
        "internal_error_uptime_s": (
            float(internal.group(1)) if internal else None),
        "internal_error_line": (
            internal.group(0).decode("utf-8", "replace")[:300]
            if internal else None),
        "oops": bool(oops),
        "oops_uptime_s": float(oops.group(1)) if oops else None,
        "oops_line": (oops.group(0).decode("utf-8", "replace")[:300]
                      if oops else None),
    }


def decode_record(raw, max_input=MAX_DECODE_INPUT,
                  max_output=MAX_DECODE_OUTPUT, include_text=False):
    """Decode one pmsg/pstore record and return JSON-serializable metadata."""
    if not isinstance(raw, (bytes, bytearray)):
        raise DecodeError("record_not_bytes")
    raw = bytes(raw)
    meta = {
        "kind": "pmsg",
        "header": None,
        "compressed": False,
        "compressed_bytes": None,
        "raw_bytes": len(raw),
        "raw_sha256": hashlib.sha256(raw).hexdigest(),
        "decode_status": "ok",
        "decode_error": None,
        "decoded_bytes": len(raw),
        "decoded_sha256": hashlib.sha256(raw).hexdigest(),
        "fault": extract_fault(raw),
    }
    match = KMSG_HDR_RE.match(raw)
    if not match:
        if include_text:
            meta["text"] = raw.decode("utf-8", "replace")
        return meta
    kind = match.group(3).decode("ascii")
    payload = raw[match.end():]
    meta.update(
        kind="dmesg-" + kind,
        header=match.group(1).decode("ascii") + "."
        + match.group(2).decode("ascii"),
        compressed=(kind == "C"),
        compressed_bytes=len(payload) if kind == "C" else None,
    )
    try:
        if kind == "C":
            text = _bounded_raw_deflate(payload, max_input, max_output)
        else:
            if len(payload) > max_output:
                raise DecodeError("decode_output_too_large")
            text = payload
    except DecodeError as exc:
        meta.update(
            decode_status="failed",
            decode_error=str(exc),
            decoded_bytes=None,
            decoded_sha256=None,
            fault=extract_fault(None),
        )
        return meta
    meta.update(
        decoded_bytes=len(text),
        decoded_sha256=hashlib.sha256(text).hexdigest(),
        fault=extract_fault(text),
    )
    if include_text:
        meta["text"] = text.decode("utf-8", "replace")
    return meta


def decode_file(path, max_input=MAX_DECODE_INPUT,
                max_output=MAX_DECODE_OUTPUT, include_text=False):
    path = Path(path)
    size = path.stat().st_size
    if size > max_input:
        raise DecodeError("record_input_too_large")
    return decode_record(path.read_bytes(), max_input=max_input,
                         max_output=max_output, include_text=include_text)


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="+", help="pstore dump file(s), or - for stdin")
    parser.add_argument("--json", action="store_true", dest="json_mode",
                        help="emit JSON lines (default human summary)")
    parser.add_argument("--text", action="store_true",
                        help="include decoded text in JSON output / print it")
    parser.add_argument("--max-input", type=int, default=MAX_DECODE_INPUT)
    parser.add_argument("--max-output", type=int, default=MAX_DECODE_OUTPUT)
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.max_input <= 0 or args.max_output <= 0:
        parser.error("bounds must be positive")
    exit_code = 0
    for name in args.files:
        try:
            if name == "-":
                raw = sys.stdin.buffer.read(args.max_input + 1)
                if len(raw) > args.max_input:
                    raise DecodeError("record_input_too_large")
                result = decode_record(
                    raw, max_input=args.max_input,
                    max_output=args.max_output, include_text=args.text)
                result["path"] = "<stdin>"
            else:
                result = decode_file(
                    name, max_input=args.max_input,
                    max_output=args.max_output, include_text=args.text)
                result["path"] = name
        except (OSError, DecodeError) as exc:
            result = {
                "path": name, "decode_status": "error",
                "decode_error": type(exc).__name__ + ":" + str(exc)[:120],
            }
        if result.get("decode_status") in ("failed", "error"):
            exit_code = 1
        if args.json_mode:
            print(json.dumps(result, sort_keys=True))
        else:
            if args.text and "text" in result:
                print(result["text"], end="" if result["text"].endswith("\n")
                      else "\n")
                continue
            fault = result.get("fault") or {}
            print("%s: kind=%s status=%s compressed=%s raw=%s decoded=%s "
                  "panic=%s oops=%s internal=%s%s" % (
                      result.get("path"), result.get("kind", "?"),
                      result.get("decode_status"), result.get("compressed"),
                      result.get("raw_bytes"), result.get("decoded_bytes"),
                      fault.get("panic", False), fault.get("oops", False),
                      fault.get("internal_error", False),
                      (" error=" + str(result.get("decode_error"))
                       if result.get("decode_error") else "")))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
