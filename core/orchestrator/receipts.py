"""Exclusive ownership lock, atomic sanitized receipts and approval binding."""
from __future__ import annotations

try:
    import fcntl
except ImportError:  # host fallback for offline test harnesses only
    fcntl = None

import hashlib
import json
import os
import re
import time
from pathlib import Path


APPROVAL_LIFETIME_S = 60.0
APPROVAL_KIND = "baremetal-approval"
TIMERS = {
    "cutoff": 1400,
    "session": 1450,
    "stable": 600,
    "soft": 2280,
    "hard": 2400,
    "manual_hard": 86400,
}
SENSITIVE_KEY_TOKENS = (
    "serial", "boot_id", "raw_boot", "mac", "imei", "uuid", "android_id",
    "ssid", "password", "secret", "private_key",
)
UUID_RE = re.compile(
    r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
MAC_RE = re.compile(r"(?i)\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b")
KEY_RE = re.compile(r"\bsk-[A-Za-z0-9_-]{16,}")
INPUT_KEYS = (
    "release_manifest_sha256", "package_sha256", "package_pins_sha256",
    "carrier_sha256", "dtb_sha256", "initrd_sha256", "storage_report_sha256",
    "guard_report_sha256", "carrier_descriptor_sha256",
    "prepare_report_sha256",
)
FALLBACK_LOCKS = set()


class LockHeldError(RuntimeError):
    pass


class ReceiptError(RuntimeError):
    pass


class ApprovalError(RuntimeError):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _is_hex(value, length):
    return isinstance(value, str) and re.fullmatch(
        "[0-9a-f]{%d}" % length, value) is not None


def redact_text(text):
    if not isinstance(text, str):
        return text
    text = UUID_RE.sub("[UUID-REDACTED]", text)
    text = MAC_RE.sub("[MAC-REDACTED]", text)
    text = KEY_RE.sub("[KEY-REDACTED]", text)
    return text


def redact_value(value, key=None):
    if key is not None:
        lower = str(key).lower()
        if any(token in lower for token in SENSITIVE_KEY_TOKENS):
            if not lower.endswith(("sha16", "sha256", "hash")):
                return "[REDACTED]"
    if isinstance(value, dict):
        return {redact_text(str(k)): redact_value(v, str(k))
                for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_value(item) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, bytes):
        return {"bytes_len": len(value)}
    return value


def _fsync_dir(path):
    try:
        fd = os.open(str(path), os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def atomic_write_bytes(path, data, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name("." + path.name + ".tmp." + os.urandom(6).hex())
    fd = os.open(str(temp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        total = 0
        while total < len(data):
            written = os.write(fd, data[total:])
            if written <= 0:
                raise OSError("short write")
            total += written
        os.fsync(fd)
    finally:
        os.close(fd)
    try:
        os.replace(str(temp), str(path))
    except OSError:
        try:
            os.unlink(str(temp))
        except OSError:
            pass
        raise
    _fsync_dir(path.parent)
    return path


def atomic_write_json(path, obj, mode=0o600):
    clean = redact_value(obj)
    payload = (json.dumps(clean, sort_keys=True, indent=2,
                          ensure_ascii=False) + "\n").encode("utf-8")
    atomic_write_bytes(path, payload, mode)
    return clean


def read_json_strict(path):
    path = Path(path)
    try:
        raw = path.read_bytes()
    except OSError:
        raise ReceiptError("receipt_missing")
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise ReceiptError("receipt_corrupt")
    if not isinstance(doc, dict):
        raise ReceiptError("receipt_schema")
    return doc


class OwnerLock:
    """Single-owner exclusive lock with redacted metadata and safe release."""

    def __init__(self, path):
        self.path = Path(path)
        self.fd = None
        self.held = False

    def _metadata(self):
        return {
            "pid": os.getpid(),
            "acquired_epoch": int(time.time()),
            "acquired_mono": time.monotonic(),
            "nonce": os.urandom(8).hex(),
            "mode": "flock" if fcntl is not None else "exclusive-create",
        }

    def acquire(self):
        if self.held:
            raise LockHeldError("owner_lock_already_held")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if fcntl is not None:
            fd = os.open(str(self.path), os.O_RDWR | os.O_CREAT, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                os.close(fd)
                raise LockHeldError("owner_lock_held")
            metadata = json.dumps(self._metadata(), sort_keys=True).encode("utf-8")
            os.ftruncate(fd, 0)
            os.lseek(fd, 0, os.SEEK_SET)
            os.write(fd, metadata + b"\n")
            os.fsync(fd)
            self.fd = fd
            self.held = True
            return self
        key = str(self.path.resolve())
        if key in FALLBACK_LOCKS or self.path.exists():
            raise LockHeldError("owner_lock_held")
        fd = os.open(str(self.path), os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
        metadata = json.dumps(self._metadata(), sort_keys=True).encode("utf-8")
        os.write(fd, metadata + b"\n")
        os.fsync(fd)
        self.fd = fd
        self.held = True
        FALLBACK_LOCKS.add(key)
        return self

    def release(self):
        if not self.held:
            return
        try:
            if fcntl is not None and self.fd is not None:
                try:
                    fcntl.flock(self.fd, fcntl.LOCK_UN)
                except OSError:
                    pass
                os.close(self.fd)
            elif self.fd is not None:
                os.close(self.fd)
                try:
                    self.path.unlink()
                except OSError:
                    pass
                FALLBACK_LOCKS.discard(str(self.path.resolve()))
        finally:
            self.fd = None
            self.held = False

    def read_metadata(self):
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}

    def __enter__(self):
        return self.acquire()

    def __exit__(self, *exc):
        self.release()
        return False


class ReceiptStore:
    def __init__(self, run_dir):
        self.run_dir = Path(run_dir)
        self.run_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

    def write_json(self, name, obj):
        clean = redact_value(obj)
        payload = (json.dumps(clean, sort_keys=True, indent=2,
                              ensure_ascii=False) + "\n").encode("utf-8")
        atomic_write_bytes(self.run_dir / name, payload, 0o600)
        return clean

    def read_json(self, name, required=True):
        path = self.run_dir / name
        if not path.exists():
            if required:
                raise ReceiptError("receipt_missing:" + name)
            return None
        return read_json_strict(path)

    def append_event(self, event, fields=None):
        record = {"event": event}
        if fields:
            record.update(fields)
        clean = redact_value(record)
        line = (json.dumps(clean, sort_keys=True, ensure_ascii=False)
                + "\n").encode("utf-8")
        path = self.run_dir / "events.jsonl"
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            total = 0
            while total < len(line):
                n = os.write(fd, line[total:])
                if n <= 0:
                    raise OSError("short append")
                total += n
            os.fsync(fd)
        finally:
            os.close(fd)
        return clean

    def read_events(self):
        path = self.run_dir / "events.jsonl"
        if not path.exists():
            return []
        events = []
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if not raw.strip():
                continue
            try:
                doc = json.loads(raw)
            except ValueError:
                raise ReceiptError("events_corrupt")
            if not isinstance(doc, dict):
                raise ReceiptError("events_schema")
            events.append(doc)
        return events

    def sync_dir(self):
        _fsync_dir(self.run_dir)


def write_active_run(state_dir, doc):
    return atomic_write_json(Path(state_dir) / "active-run.json", doc, 0o600)


def read_active_run(state_dir):
    path = Path(state_dir) / "active-run.json"
    if not path.exists():
        return None
    return read_json_strict(path)


def make_approval(run_id, stock_boot_sha16, input_digests, now_wall, now_mono,
                  lifetime=APPROVAL_LIFETIME_S, nonce=None, timers=None,
                  kind=APPROVAL_KIND):
    if not isinstance(run_id, str) or not run_id:
        raise ApprovalError("run_id")
    if not _is_hex(stock_boot_sha16, 16):
        raise ApprovalError("stock_boot_sha16")
    if lifetime <= 0 or lifetime > APPROVAL_LIFETIME_S:
        raise ApprovalError("approval_lifetime")
    for key, value in input_digests.items():
        if not _is_hex(value, 64):
            raise ApprovalError("approval_input_digest:" + key)
    if set(input_digests) != set(INPUT_KEYS):
        raise ApprovalError("approval_input_fields")
    nonce_value = nonce if nonce is not None else os.urandom(16).hex()
    if not _is_hex(nonce_value, 32):
        raise ApprovalError("approval_nonce")
    timer_values = dict(TIMERS if timers is None else timers)
    approval = {
        "schema": 1,
        "kind": kind,
        "run_id": run_id,
        "nonce": nonce_value,
        "stock_boot_sha16": stock_boot_sha16,
        "issued_wall": float(now_wall),
        "issued_mono": float(now_mono),
        "expires_wall": float(now_wall) + float(lifetime),
        "expires_mono": float(now_mono) + float(lifetime),
        "lifetime_s": float(lifetime),
        "manual_return": True,
        "timers": timer_values,
    }
    for key in INPUT_KEYS:
        approval[key] = input_digests[key]
    return approval


def approval_digest(approval):
    body = json.dumps(approval, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(body).hexdigest()


def verify_approval(approval, current_boot_sha16, current_inputs,
                    now_wall, now_mono, timers=None, kind=APPROVAL_KIND):
    if not isinstance(approval, dict):
        raise ApprovalError("approval_not_object")
    if approval.get("schema") != 1 or approval.get("kind") != kind:
        raise ApprovalError("approval_schema")
    if approval.get("manual_return") is not True:
        raise ApprovalError("approval_manual_return")
    expected_timers = dict(TIMERS if timers is None else timers)
    if approval.get("timers") != expected_timers:
        raise ApprovalError("approval_timers")
    if not _is_hex(approval.get("nonce"), 32):
        raise ApprovalError("approval_nonce")
    if not _is_hex(approval.get("stock_boot_sha16"), 16):
        raise ApprovalError("approval_boot")
    lifetime = approval.get("lifetime_s")
    if not isinstance(lifetime, (int, float)) or isinstance(lifetime, bool):
        raise ApprovalError("approval_lifetime")
    if not (0 < lifetime <= APPROVAL_LIFETIME_S):
        raise ApprovalError("approval_lifetime")
    issued_wall = approval.get("issued_wall")
    issued_mono = approval.get("issued_mono")
    expires_wall = approval.get("expires_wall")
    expires_mono = approval.get("expires_mono")
    for value in (issued_wall, issued_mono, expires_wall, expires_mono):
        if not isinstance(value, (int, float)) or isinstance(value, bool):
            raise ApprovalError("approval_clock")
    if abs((expires_wall - issued_wall) - lifetime) > 1e-6:
        raise ApprovalError("approval_expiry_binding")
    if abs((expires_mono - issued_mono) - lifetime) > 1e-6:
        raise ApprovalError("approval_expiry_binding")
    if now_mono < issued_mono - 1e-6:
        raise ApprovalError("approval_clock_reversed")
    if now_mono > expires_mono + 1e-9 or now_wall > expires_wall + 1e-9:
        raise ApprovalError("approval_expired")
    if current_boot_sha16 != approval["stock_boot_sha16"]:
        raise ApprovalError("approval_boot_changed")
    for key in INPUT_KEYS:
        if not _is_hex(approval.get(key), 64):
            raise ApprovalError("approval_input_digest:" + key)
        if not isinstance(current_inputs, dict):
            raise ApprovalError("approval_inputs")
        if current_inputs.get(key) != approval[key]:
            raise ApprovalError("approval_input_changed:" + key)
    age = float(now_mono) - float(issued_mono)
    return {
        "ok": True,
        "age_s": round(age, 3),
        "remaining_s": round(float(expires_mono) - float(now_mono), 3),
        "digest": approval_digest(approval),
    }
