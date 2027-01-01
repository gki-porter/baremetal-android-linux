#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Read-only SHA-256 readback verifier for M3 storage and carrier data.

Reads a file or block device (optionally a byte range) and compares the
resulting SHA-256 digest and byte count with expected values.  The helper
never opens the target for writing.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
DEFAULT_CHUNK_SIZE = 1024 * 1024


class ReadbackError(ValueError):
    pass


def _require(condition, message):
    if not condition:
        raise ReadbackError(message)


def normalize_sha256(value):
    _require(isinstance(value, str), "expected SHA-256 must be text")
    text = value.strip().lower()
    _require(HEX64_RE.fullmatch(text) is not None,
             "expected SHA-256 must be 64 lowercase hex digits")
    return text


def hash_range(path, offset=0, length=None, chunk_size=DEFAULT_CHUNK_SIZE):
    """Hash a read-only byte range and return (hexdigest, bytes_read)."""
    _require(type(offset) is int and offset >= 0,
             "offset must be a non-negative integer")
    _require(length is None or (type(length) is int and length >= 0),
             "length must be a non-negative integer")
    _require(type(chunk_size) is int and chunk_size > 0,
             "chunk_size must be a positive integer")
    try:
        info = os.stat(str(path))
    except OSError:
        raise ReadbackError("readback_path_unavailable") from None
    if not (stat.S_ISREG(info.st_mode) or stat.S_ISBLK(info.st_mode)):
        raise ReadbackError("readback_path_not_regular_or_block")
    try:
        handle = open(str(path), "rb")
    except OSError:
        raise ReadbackError("readback_open_failed") from None
    digest = hashlib.sha256()
    total = 0
    with handle:
        if offset:
            try:
                handle.seek(offset)
            except OSError:
                raise ReadbackError("readback_seek_failed") from None
        remaining = length
        while remaining is None or remaining > 0:
            want = chunk_size if remaining is None else min(
                chunk_size, remaining)
            try:
                chunk = handle.read(want)
            except OSError:
                raise ReadbackError("readback_read_failed") from None
            if not chunk:
                if remaining is not None and remaining > 0:
                    raise ReadbackError("readback_short_read")
                break
            digest.update(chunk)
            total += len(chunk)
            if remaining is not None:
                remaining -= len(chunk)
    return digest.hexdigest(), total


def verify_readback(path, expected_sha256, offset=0, length=None,
                    expected_size=None, chunk_size=DEFAULT_CHUNK_SIZE):
    expected = normalize_sha256(expected_sha256)
    if expected_size is not None:
        _require(type(expected_size) is int and expected_size >= 0,
                 "expected_size must be a non-negative integer")
    digest, total = hash_range(
        path, offset=offset, length=length, chunk_size=chunk_size)
    ok_hash = digest == expected
    ok_size = expected_size is None or total == expected_size
    result = {
        "ok": bool(ok_hash and ok_size),
        "path": os.fspath(path),
        "offset": offset,
        "bytes": total,
        "sha256": digest,
        "expected_sha256": expected,
        "hash_match": bool(ok_hash),
        "size_match": bool(ok_size),
        "read_only": True,
    }
    if not ok_hash:
        result["error"] = "readback_sha256_mismatch"
    elif not ok_size:
        result["error"] = "readback_size_mismatch"
    return result


def build_parser():
    parser = argparse.ArgumentParser(
        description="Verify SHA-256 readback without writing to the target.")
    parser.add_argument("path_pos", nargs="?", default=None,
                        help="file or block device to read back")
    parser.add_argument("sha_pos", nargs="?", default=None,
                        help="expected SHA-256 hex digest")
    parser.add_argument("--path", "--file", "--device", dest="path",
                        default=None, help="file or block device to read")
    parser.add_argument("--expected-sha256", "--sha256", "--expected",
                        dest="expected_sha256", default=None)
    parser.add_argument("--offset", type=int, default=0)
    parser.add_argument("--length", type=int, default=None)
    parser.add_argument("--expected-size", type=int, default=None)
    parser.add_argument("--chunk-size", type=int,
                        default=DEFAULT_CHUNK_SIZE)
    parser.add_argument("--json", action="store_true")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    path = args.path if args.path is not None else args.path_pos
    expected = (args.expected_sha256 if args.expected_sha256 is not None
                else args.sha_pos)
    if path is None or expected is None:
        print("ERROR: path and expected SHA-256 are required",
              file=sys.stderr)
        return 2
    try:
        result = verify_readback(
            path, expected, offset=args.offset, length=args.length,
            expected_size=args.expected_size, chunk_size=args.chunk_size)
    except (ReadbackError, OSError, ValueError) as exc:
        print("ERROR: " + str(exc), file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, sort_keys=True))
    else:
        print("READBACK %s bytes=%d sha256=%s expected=%s"
              % ("OK" if result["ok"] else "FAIL",
                 result["bytes"], result["sha256"],
                 result["expected_sha256"]))
        if result.get("error"):
            print("READBACK_ERROR " + result["error"], file=sys.stderr)
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
