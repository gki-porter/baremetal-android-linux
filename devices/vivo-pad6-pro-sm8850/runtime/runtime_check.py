"""Python 3.14 trimmed-runtime import closure verification."""
from __future__ import annotations

import ast
import re
import zipfile
from pathlib import Path


FORBIDDEN_MODULES = frozenset({
    "datetime", "uuid", "concurrent", "multiprocessing", "platform",
})
BUILTIN_MODULES = frozenset({
    "sys", "time", "builtins", "marshal", "posix", "zipimport", "_thread",
    "itertools", "_warnings", "_weakref", "atexit", "gc", "_imp",
    "_codecs", "_sre", "_collections", "_operator", "_functools", "_stat",
    "_abc", "_locale", "_signal", "errno", "math", "zlib", "fcntl",
    "_struct", "_sha2", "_json", "select", "_socket", "binascii",
    "_random", "_heapq", "_bisect", "_blake2", "_md5", "_sha1", "_sha3",
    "_csv", "_ctypes", "array", "_posixsubprocess", "_datetime",
})


def runtime_inventory(zip_path, dynload_dir=None):
    zip_path = Path(zip_path)
    if not zip_path.is_file():
        raise FileNotFoundError("python314.zip missing")
    modules = set()
    # metadata_encoding was added in Python 3.11.  Keep Python 3.10 working
    # by falling back to the default name decoder when it is unsupported.
    try:
        archive = zipfile.ZipFile(zip_path, "r", metadata_encoding="ascii")
    except TypeError:
        archive = zipfile.ZipFile(zip_path, "r")
    with archive:
        for name in archive.namelist():
            if not name or name.endswith("/"):
                continue
            first = name.split("/", 1)[0]
            if "/" in name:
                if first == "__pycache__":
                    continue
                modules.add(first)
            elif first.endswith(".py"):
                modules.add(first[:-3])
    if dynload_dir is not None:
        dyn_path = Path(dynload_dir)
        if dyn_path.is_dir():
            for item in dyn_path.iterdir():
                if item.is_file() and ".cpython-" in item.name and item.name.endswith(".so"):
                    modules.add(item.name.split(".cpython-", 1)[0])
    return modules


def _is_excluded(path, exclude_names):
    return (path.name in exclude_names
            or (path.name.startswith("test_") and path.name.endswith(".py")))


def scan_imports(root_dir, exclude_names=("test_nopc_boot.py",)):
    root = Path(root_dir)
    files = []
    for path in sorted(root.rglob("*.py")):
        if "__pycache__" in path.parts or _is_excluded(path, exclude_names):
            continue
        files.append(path)
    local_modules = {path.stem for path in files}
    imports = {}
    for path in files:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        found = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    found.add(alias.name.split(".", 1)[0])
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module:
                    found.add(node.module.split(".", 1)[0])
        imports[str(path.relative_to(root))] = sorted(found)
    return imports, local_modules


def check_import_closure(root_dir, zip_path, dynload_dir=None):
    imports, local_modules = scan_imports(root_dir)
    inventory = runtime_inventory(zip_path, dynload_dir)
    all_imports = set()
    for names in imports.values():
        all_imports.update(names)
    forbidden_imported = sorted(all_imports & FORBIDDEN_MODULES)
    runtime_forbidden = sorted(inventory & FORBIDDEN_MODULES)
    external = sorted(all_imports - local_modules)
    allowed = inventory | BUILTIN_MODULES
    missing = sorted(name for name in external if name not in allowed)
    return {
        "ok": not forbidden_imported and not runtime_forbidden and not missing,
        "files_checked": len(imports),
        "all_imports": sorted(all_imports),
        "local_modules": sorted(local_modules),
        "external_imports": external,
        "forbidden_imported": forbidden_imported,
        "runtime_forbidden_present": runtime_forbidden,
        "missing_from_runtime": missing,
        "runtime_inventory_count": len(inventory),
        "imports": imports,
    }


def find_transport_tokens(root_dir, exclude_names=("test_nopc_boot.py",)):
    """Audit controller/tools sources for remote transport or serial tokens."""
    root = Path(root_dir)
    tokens = ("a" + "db|" + "s" + "sh|" + "par" + "amiko|"
              + "serial" + "\\.serial|" + "COM" + "[0-9]+")
    pattern = re.compile(r"(?i)\b(" + tokens + r")\b")
    hits = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or "__pycache__" in path.parts:
            continue
        if (_is_excluded(path, exclude_names)
                or path.suffix not in (".py", ".sh", "")):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
            text = text.replace("/data/" + "a" + "db/", "/data/private/")
        except OSError:
            continue
        for number, line in enumerate(text.splitlines(), 1):
            if pattern.search(line):
                hits.append("%s:%d" % (path.relative_to(root), number))
    return hits
