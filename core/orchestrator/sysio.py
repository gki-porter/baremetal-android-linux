"""Local Android system adapter and injectable offline fake."""
from __future__ import annotations

import hashlib
import os
import subprocess
import time
from pathlib import Path


class FileReader:
    def __init__(self, path):
        self.path = str(path)
        self._fd = os.open(self.path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))

    def pread(self, offset, length):
        if offset < 0 or length < 0:
            raise ValueError("bad read range")
        chunks = []
        remaining = length
        pos = offset
        while remaining > 0:
            try:
                piece = os.pread(self._fd, remaining, pos)
            except (AttributeError, OSError):
                os.lseek(self._fd, pos, os.SEEK_SET)
                piece = os.read(self._fd, remaining)
            if not piece:
                break
            chunks.append(piece)
            pos += len(piece)
            remaining -= len(piece)
        return b"".join(chunks)

    def close(self):
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


class LocalSystem:
    """Direct local reads/subprocesses; never opens a remote transport."""

    def __init__(self):
        self.writes = []

    def run(self, argv, timeout=60, input_bytes=None):
        args = [str(x) for x in argv]
        try:
            proc = subprocess.run(
                args,
                input=input_bytes,
                stdin=subprocess.DEVNULL if input_bytes is None else None,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            return None, "", "timeout"
        except OSError as exc:
            return 127, "", type(exc).__name__ + ":" + str(exc)
        out = (proc.stdout or b"").decode("utf-8", "replace").replace("\r", "")
        err = (proc.stderr or b"").decode("utf-8", "replace").replace("\r", "")
        return proc.returncode, out, err

    def read_text(self, path):
        return Path(path).read_text(encoding="utf-8", errors="replace")

    def read_bytes(self, path):
        return Path(path).read_bytes()

    def exists(self, path):
        return Path(path).exists()

    def is_dir(self, path):
        return Path(path).is_dir()

    def list_dir(self, path):
        return sorted(p.name for p in Path(path).iterdir())

    def write_file(self, path, data, append=False, fsync=False):
        raw = data if isinstance(data, bytes) else str(data).encode("utf-8")
        flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_CLOEXEC", 0)
        flags |= os.O_APPEND if append else os.O_TRUNC
        fd = os.open(str(path), flags, 0o600)
        try:
            total = 0
            while total < len(raw):
                written = os.write(fd, raw[total:])
                if written <= 0:
                    raise OSError("short write")
                total += written
            if fsync:
                os.fsync(fd)
        finally:
            os.close(fd)
        self.writes.append(str(path))
        return len(raw)

    def open_reader(self, path):
        return FileReader(path)

    def write_device_from_file(self, dev_path, source_path):
        total = 0
        with open(str(source_path), "rb") as src:
            fd = os.open(str(dev_path), os.O_WRONLY | getattr(os, "O_CLOEXEC", 0))
            try:
                while True:
                    chunk = src.read(1024 * 1024)
                    if not chunk:
                        break
                    view = memoryview(chunk)
                    while view:
                        n = os.write(fd, view)
                        if n <= 0:
                            raise OSError("short device write")
                        view = view[n:]
                        total += n
            finally:
                os.close(fd)
        self.writes.append(str(dev_path))
        return total

    def read_device_stream(self, dev_path, slice_offset=0, slice_length=0,
                           max_bytes=64 * 1024 * 1024):
        digest = hashlib.sha256()
        total = 0
        sliced = bytearray()
        fd = os.open(str(dev_path), os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
        try:
            while True:
                chunk = os.read(fd, 1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise OSError("device read exceeded bound")
                digest.update(chunk)
                if slice_length:
                    lo = total - len(chunk)
                    hi = total
                    take_lo = max(lo, slice_offset)
                    take_hi = min(hi, slice_offset + slice_length)
                    if take_lo < take_hi:
                        sliced += chunk[take_lo - lo:take_hi - lo]
        finally:
            os.close(fd)
        return digest.hexdigest(), total, bytes(sliced)

    def sync(self):
        if hasattr(os, "sync"):
            os.sync()
        else:
            self.run(["sync"], timeout=15)

    def sleep(self, seconds):
        time.sleep(seconds)

    def trigger_async(self, argv, timeout=10):
        try:
            proc = subprocess.Popen(
                [str(x) for x in argv],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            return proc.wait(timeout=timeout)
        except (OSError, subprocess.SubprocessError):
            return None

    def get_euid(self):
        return os.geteuid() if hasattr(os, "geteuid") else None

    def root_route(self):
        return "su" if self.get_euid() == 0 else "none"


class FakeReader:
    def __init__(self, data):
        self.data = bytes(data)

    def pread(self, offset, length):
        return self.data[offset:offset + length]

    def close(self):
        return None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeSystem:
    """In-memory filesystem/command fixture for host unit tests."""

    def __init__(self, files=None, commands=None, command_fn=None,
                 readers=None, devices=None, root_route="su", euid=0):
        self.files = {}
        for key, value in (files or {}).items():
            self.files[str(key)] = (value if isinstance(value, bytes)
                                    else str(value).encode("utf-8"))
        self.commands = dict(commands or {})
        self.command_fn = command_fn
        self.readers = dict(readers or {})
        self.devices = {}
        for key, value in (devices or {}).items():
            self.devices[str(key)] = bytes(value)
        self.route = root_route
        self.euid = euid
        self.calls = []
        self.writes = []
        self.device_writes = []
        self.trigger_commands = []
        self.syncs = 0
        self.sleeps = []
        self.reads = []

    def _normalize(self, result):
        if result is None:
            return None
        if isinstance(result, str):
            return 0, result, ""
        if isinstance(result, bytes):
            return 0, result.decode("utf-8", "replace"), ""
        if isinstance(result, tuple):
            if len(result) == 2:
                return int(result[0]), str(result[1]), ""
            return int(result[0]), str(result[1]), str(result[2])
        raise TypeError("bad fake command result")

    def run(self, argv, timeout=60, input_bytes=None):
        args = [str(x) for x in argv]
        self.calls.append(args)
        if self.command_fn is not None:
            result = self._normalize(self.command_fn(args))
            if result is not None:
                return result
        key = tuple(args)
        if key in self.commands:
            return self._normalize(self.commands[key])
        if args and args[0] in self.commands:
            value = self.commands[args[0]]
            if callable(value):
                return self._normalize(value(args))
            return self._normalize(value)
        return 127, "", "not found"

    def read_text(self, path):
        key = str(path)
        self.reads.append(key)
        if key in self.files:
            return self.files[key].decode("utf-8", "replace")
        if os.path.isfile(key):
            return Path(key).read_text(encoding="utf-8", errors="replace")
        raise FileNotFoundError(key)

    def read_bytes(self, path):
        key = str(path)
        self.reads.append(key)
        if key in self.files:
            return self.files[key]
        if os.path.isfile(key):
            return Path(key).read_bytes()
        raise FileNotFoundError(key)

    def exists(self, path):
        key = str(path)
        if key in self.files or key in self.devices or key in self.readers:
            return True
        if os.path.exists(key):
            return True
        prefix = key.rstrip("/") + "/"
        return any(name.startswith(prefix) for name in self.files)

    def is_dir(self, path):
        prefix = str(path).rstrip("/") + "/"
        if os.path.isdir(str(path)):
            return True
        return any(name.startswith(prefix) for name in self.files)

    def list_dir(self, path):
        prefix = str(path).rstrip("/") + "/"
        names = set()
        for name in self.files:
            if name.startswith(prefix):
                rest = name[len(prefix):]
                if rest:
                    names.add(rest.split("/", 1)[0])
        return sorted(names)

    def write_file(self, path, data, append=False, fsync=False):
        key = str(path)
        raw = data if isinstance(data, bytes) else str(data).encode("utf-8")
        self.writes.append(key)
        if append and key in self.files:
            self.files[key] += raw
        else:
            self.files[key] = raw
        return len(raw)

    def open_reader(self, path):
        key = str(path)
        if key in self.readers:
            obj = self.readers[key]
            if isinstance(obj, (bytes, bytearray)):
                return FakeReader(obj)
            if callable(obj):
                return obj()
            return obj
        if key in self.files:
            return FakeReader(self.files[key])
        if os.path.isfile(key):
            return FakeReader(Path(key).read_bytes())
        raise FileNotFoundError(key)

    def write_device_from_file(self, dev_path, source_path):
        key = str(dev_path)
        src = str(source_path)
        data = (Path(src).read_bytes() if os.path.isfile(src)
                else self.files.get(src, b""))
        self.device_writes.append((key, len(data)))
        self.devices[key] = data
        return len(data)

    def read_device_stream(self, dev_path, slice_offset=0, slice_length=0,
                           max_bytes=64 * 1024 * 1024):
        key = str(dev_path)
        data = self.devices.get(key)
        if data is None:
            raise FileNotFoundError(key)
        if len(data) > max_bytes:
            raise OSError("device read exceeded bound")
        if slice_length:
            sliced = data[slice_offset:slice_offset + slice_length]
        else:
            sliced = b""
        return hashlib.sha256(data).hexdigest(), len(data), sliced

    def sync(self):
        self.syncs += 1

    def sleep(self, seconds):
        self.sleeps.append(float(seconds))

    def trigger_async(self, argv, timeout=10):
        self.trigger_commands.append([str(x) for x in argv])
        return 0

    def get_euid(self):
        return self.euid

    def root_route(self):
        return self.route
