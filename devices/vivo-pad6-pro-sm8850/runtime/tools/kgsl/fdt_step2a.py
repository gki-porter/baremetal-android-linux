#!/usr/bin/env python3
"""Strict pure-Python Flattened Device Tree (FDT v17) reader and Step 2a builder.

Pure-Python helper: no transport, network, or device access.  The original
frozen safe.dtb is only read by the caller; every new byte is produced in memory
or written under the caller output directory.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Iterable

FDT_MAGIC = 0xD00DFEED
FDT_VERSION = 17
FDT_LAST_COMP_VERSION = 16
FDT_HEADER_FMT = ">10I"
FDT_HEADER_SIZE = 40

FDT_BEGIN_NODE = 1
FDT_END_NODE = 2
FDT_PROP = 3
FDT_NOP = 4
FDT_END = 9

BASELINE_CODEX_8C = (0x8C0000000, 0x140000000)  # 0x8c0000000..0xa00000000, 5 GiB
LO_NAME = "codex_exclude_8c_lo@8c0000000"
LO_REG = (0x8C0000000, 0xB0000000)  # 0x8c0000000..0x970000000, 2.75 GiB

CANDIDATES = {
    "256m": {
        "filename": "safe_step2a_256m_b151.dtb",
        "label": "Candidate 2a-256 (bucket 151)",
        "release": (0x970000000, 0x980000000),
        "release_bytes": 0x10000000,  # 256 MiB
        "bucket_ids": [151],
        "hi_name": "codex_exclude_8c_hi@980000000",
        "hi_reg": (0x980000000, 0x80000000),  # 0x980000000..0xa00000000, 2.00 GiB
    },
    "512m": {
        "filename": "safe_step2a_512m_b151_152.dtb",
        "label": "Candidate 2a-512 (buckets 151-152)",
        "release": (0x970000000, 0x990000000),
        "release_bytes": 0x20000000,  # 512 MiB
        "bucket_ids": [151, 152],
        "hi_name": "codex_exclude_8c_hi@990000000",
        "hi_reg": (0x990000000, 0x70000000),  # 0x990000000..0xa00000000, 1.75 GiB
    },
}

HEADER_KEYS = (
    "magic",
    "totalsize",
    "off_dt_struct",
    "off_dt_strings",
    "off_mem_rsvmap",
    "version",
    "last_comp_version",
    "boot_cpuid_phys",
    "size_dt_strings",
    "size_dt_struct",
)


class FDTError(ValueError):
    """Raised when a DTB violates a structural invariant."""


@dataclass
class Prop:
    name: str
    nameoff: int
    data: bytes


@dataclass
class Node:
    name: str
    path: str
    props: list[Prop]
    children: list["Node"]
    start: int
    end: int
    parent_path: str | None

    def prop(self, name: str) -> Prop | None:
        for p in self.props:
            if p.name == name:
                return p
        return None

    def prop_names(self) -> list[str]:
        return [p.name for p in self.props]


@dataclass
class FDT:
    raw: bytes
    header: dict[str, int]
    pre_struct: bytes
    memreserve: list[tuple[int, int]]
    memreserve_end: int
    struct: bytes
    strings: bytes
    trailing: bytes
    root: Node
    nodes: list[Node] = field(default_factory=list)

    def find_path(self, path: str) -> Node:
        for n in self.nodes:
            if n.path == path:
                return n
        raise FDTError(f"node not found: {path}")

    def children_of(self, path: str) -> list[Node]:
        return self.find_path(path).children


def _u32(data: bytes, pos: int, what: str) -> int:
    if pos < 0 or pos + 4 > len(data):
        raise FDTError(f"truncated u32 at {what}")
    return struct.unpack_from(">I", data, pos)[0]


def _checked_name(strings: bytes, noff: int) -> str:
    if noff < 0 or noff >= len(strings):
        raise FDTError(f"nameoff out of range: {noff}")
    # dtc may suffix-compress the strings block, so a property name is allowed
    # to point inside a longer string as long as it runs to a NUL terminator.
    end = strings.find(b"\0", noff)
    if end < 0:
        raise FDTError(f"unterminated property name at {noff}")
    if end == noff:
        raise FDTError(f"empty property name at {noff}")
    try:
        return strings[noff:end].decode("ascii")
    except UnicodeDecodeError as exc:
        raise FDTError(f"non-ASCII property name at {noff}") from exc


def parse_fdt(data: bytes, *, strict_layout: bool = True) -> FDT:
    """Parse and validate a DTB v17 blob, retaining exact node byte spans."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("DTB must be bytes")
    raw = bytes(data)
    if len(raw) < FDT_HEADER_SIZE:
        raise FDTError("blob shorter than FDT header")
    vals = struct.unpack_from(FDT_HEADER_FMT, raw, 0)
    header = dict(zip(HEADER_KEYS, vals))
    if header["magic"] != FDT_MAGIC:
        raise FDTError(f"bad magic 0x{header['magic']:08x}")
    if header["version"] != FDT_VERSION:
        raise FDTError(f"version {header['version']} != {FDT_VERSION}")
    if header["last_comp_version"] != FDT_LAST_COMP_VERSION:
        raise FDTError(
            f"last_comp_version {header['last_comp_version']} != {FDT_LAST_COMP_VERSION}"
        )
    totalsize = header["totalsize"]
    if totalsize != len(raw):
        raise FDTError(f"totalsize {totalsize} != file bytes {len(raw)}")
    if header["off_mem_rsvmap"] % 8 != 0:
        raise FDTError("mem_rsvmap not 8-byte aligned")
    if header["off_dt_struct"] % 4 != 0:
        raise FDTError("dt_struct not 4-byte aligned")
    if header["off_dt_strings"] % 4 != 0:
        raise FDTError("dt_strings not 4-byte aligned")
    off_rsv = header["off_mem_rsvmap"]
    off_st = header["off_dt_struct"]
    off_str = header["off_dt_strings"]
    size_st = header["size_dt_struct"]
    size_str = header["size_dt_strings"]
    if not (FDT_HEADER_SIZE <= off_rsv < off_st <= off_str):
        raise FDTError(
            f"invalid block order header={FDT_HEADER_SIZE} rsv={off_rsv} "
            f"struct={off_st} strings={off_str}"
        )
    if off_st + size_st > totalsize:
        raise FDTError("dt_struct extends beyond totalsize")
    if off_st + size_st > off_str and off_st + size_st != off_str:
        raise FDTError("dt_struct overlaps dt_strings")
    if off_str + size_str > totalsize:
        raise FDTError("dt_strings extends beyond totalsize")
    if size_st % 4 != 0:
        raise FDTError("size_dt_struct not 4-byte aligned")
    if size_str == 0:
        raise FDTError("empty dt_strings")

    strings = raw[off_str:off_str + size_str]
    if strings[-1] != 0:
        raise FDTError("dt_strings block does not end with NUL")

    # Memory reservation block: (addr, size) big-endian u64 pairs, (0,0) terminator.
    memreserve: list[tuple[int, int]] = []
    pos = off_rsv
    while True:
        if pos + 16 > off_st:
            raise FDTError("memreserve terminator missing before dt_struct")
        addr, size = struct.unpack_from(">QQ", raw, pos)
        pos += 16
        if addr == 0 and size == 0:
            break
        memreserve.append((addr, size))
    memreserve_end = pos
    if strict_layout and any(raw[memreserve_end:off_st]):
        raise FDTError("nonzero gap between memreserve block and dt_struct")
    pre_struct = raw[FDT_HEADER_SIZE:off_st]

    st = raw[off_st:off_st + size_st]
    if len(st) != size_st:
        raise FDTError("dt_struct truncated")

    nodes: list[Node] = []

    def parse_node(rel: int, parent_path: str | None) -> tuple[Node, int]:
        start = rel
        if _u32(st, rel, "node token") != FDT_BEGIN_NODE:
            raise FDTError(f"expected FDT_BEGIN_NODE at struct+0x{rel:x}")
        rel += 4
        try:
            nul = st.index(b"\0", rel)
        except ValueError as exc:
            raise FDTError(f"unterminated node name at struct+0x{rel:x}") from exc
        name_bytes = st[rel:nul]
        try:
            name = name_bytes.decode("ascii")
        except UnicodeDecodeError as exc:
            raise FDTError(f"non-ASCII node name at struct+0x{rel:x}") from exc
        if parent_path is None:
            if name != "":
                raise FDTError(f"root node name must be empty, got {name!r}")
            path = "/"
        else:
            if not name:
                raise FDTError("empty non-root node name")
            path = "/" + name if parent_path == "/" else parent_path + "/" + name
        name_total = nul - rel + 1
        pad = (-name_total) % 4
        if strict_layout and any(st[nul + 1:nul + 1 + pad]):
            raise FDTError(f"nonzero node-name padding for {path}")
        rel = nul + 1 + pad

        props: list[Prop] = []
        children: list[Node] = []
        prop_names: set[str] = set()
        child_names: set[str] = set()
        while True:
            tpos = rel
            tok = _u32(st, rel, f"token in {path}")
            rel += 4
            if tok == FDT_END_NODE:
                if not props and parent_path is None:
                    # A root node can legitimately have no properties; keep strict.
                    pass
                end = rel
                node = Node(
                    name=name,
                    path=path,
                    props=props,
                    children=children,
                    start=start,
                    end=end,
                    parent_path=parent_path,
                )
                nodes.append(node)
                return node, rel
            if tok == FDT_BEGIN_NODE:
                child, rel = parse_node(tpos, path)
                if child.name in child_names:
                    raise FDTError(f"duplicate child node {child.name!r} under {path}")
                child_names.add(child.name)
                children.append(child)
                continue
            if tok == FDT_PROP:
                if rel + 8 > len(st):
                    raise FDTError(f"truncated property header in {path}")
                plen, noff = struct.unpack_from(">II", st, rel)
                rel += 8
                if rel + plen > len(st):
                    raise FDTError(f"truncated property data in {path}")
                pdata = st[rel:rel + plen]
                rel += plen
                ppad = (-plen) % 4
                if strict_layout and any(st[rel:rel + ppad]):
                    raise FDTError(f"nonzero property padding in {path}")
                rel += ppad
                pname = _checked_name(strings, noff)
                if pname in prop_names:
                    raise FDTError(f"duplicate property {pname!r} in {path}")
                prop_names.add(pname)
                props.append(Prop(name=pname, nameoff=noff, data=pdata))
                continue
            if tok == FDT_NOP:
                continue
            if tok == FDT_END:
                raise FDTError(f"FDT_END inside node {path}")
            raise FDTError(f"unknown FDT token {tok} at struct+0x{tpos:x}")

    root, end_rel = parse_node(0, None)
    if _u32(st, end_rel, "FDT_END") != FDT_END:
        raise FDTError("missing FDT_END after root node")
    end_rel += 4
    if end_rel != size_st:
        raise FDTError(
            f"trailing struct bytes after FDT_END: {size_st - end_rel}"
        )
    trailing = raw[off_str + size_str:totalsize]
    if strict_layout and any(trailing):
        raise FDTError("nonzero trailing bytes after dt_strings")

    fdt = FDT(
        raw=raw,
        header=header,
        pre_struct=pre_struct,
        memreserve=memreserve,
        memreserve_end=memreserve_end,
        struct=st,
        strings=strings,
        trailing=trailing,
        root=root,
        nodes=nodes,
    )
    # All parsed nodes were appended in pre-order including nested nodes; root
    # is the first entry.  Keep a deterministic path-indexed helper available.
    return fdt


def reg_entries(node: Node, addr_cells: int = 2, size_cells: int = 2) -> list[tuple[int, int]]:
    """Decode a node's `reg` property into (address, size) pairs."""
    prop = node.prop("reg")
    if prop is None:
        return []
    cell_bytes = 4
    entry_bytes = (addr_cells + size_cells) * cell_bytes
    if len(prop.data) % entry_bytes != 0:
        raise FDTError(
            f"{node.path} reg length {len(prop.data)} not a multiple of {entry_bytes}"
        )
    out: list[tuple[int, int]] = []
    for off in range(0, len(prop.data), entry_bytes):
        addr = 0
        for _ in range(addr_cells):
            addr = (addr << 32) | struct.unpack_from(">I", prop.data, off)[0]
            off += 4
        size = 0
        for _ in range(size_cells):
            size = (size << 32) | struct.unpack_from(">I", prop.data, off)[0]
            off += 4
        out.append((addr, size))
    return out


def reserved_memory_cells(fdt: FDT) -> tuple[int, int]:
    """Read #address-cells/#size-cells from /reserved-memory (or defaults)."""
    rm = fdt.find_path("/reserved-memory")
    ac = rm.prop("#address-cells")
    sc = rm.prop("#size-cells")
    if ac is None or sc is None:
        raise FDTError("/reserved-memory lacks #address-cells/#size-cells")
    if len(ac.data) != 4 or len(sc.data) != 4:
        raise FDTError("bad /reserved-memory cell-size properties")
    return (
        struct.unpack(">I", ac.data)[0],
        struct.unpack(">I", sc.data)[0],
    )


def all_reserved_regions(fdt: FDT) -> list[tuple[int, int, str]]:
    """All nonzero fixed `reg` regions of direct /reserved-memory children."""
    ac, sc = reserved_memory_cells(fdt)
    regions: list[tuple[int, int, str]] = []
    for child in fdt.find_path("/reserved-memory").children:
        for addr, size in reg_entries(child, ac, sc):
            if size:
                regions.append((addr, addr + size, child.path))
    return regions


def _find_existing_nameoff(fdt: FDT, name: str) -> int:
    offsets = {p.nameoff for n in fdt.nodes for p in n.props if p.name == name}
    if len(offsets) != 1:
        raise FDTError(f"property name {name!r} has nameoffs {sorted(offsets)}")
    off = next(iter(offsets))
    if _checked_name(fdt.strings, off) != name:
        raise FDTError(f"nameoff {off} does not resolve to {name!r}")
    return off


def _serialize_node(name: str, reg_nameoff: int, nomap_nameoff: int,
                    addr: int, size: int) -> bytes:
    out = bytearray()
    out += struct.pack(">I", FDT_BEGIN_NODE)
    nb = name.encode("ascii") + b"\0"
    out += nb
    out += b"\0" * ((-len(nb)) % 4)
    reg_data = struct.pack(">QQ", addr, size)
    # Match existing codex_protect_* reserved-memory child property order:
    # reg first, then the zero-length no-map boolean property.
    out += struct.pack(">III", FDT_PROP, len(reg_data), reg_nameoff)
    out += reg_data
    out += struct.pack(">III", FDT_PROP, 0, nomap_nameoff)
    out += struct.pack(">I", FDT_END_NODE)
    return bytes(out)


def build_candidate(baseline: bytes, candidate_key: str) -> bytes:
    """Return a candidate DTB with only codex_exclude_8c replaced by lo/hi nodes."""
    if candidate_key not in CANDIDATES:
        raise ValueError(f"unknown candidate key: {candidate_key}")
    spec = CANDIDATES[candidate_key]
    fdt = parse_fdt(baseline)
    if fdt.header["off_dt_struct"] + fdt.header["size_dt_struct"] != fdt.header["off_dt_strings"]:
        raise FDTError("baseline struct/strings blocks are not contiguous")

    rm = fdt.find_path("/reserved-memory")
    matches = [c for c in rm.children if c.name == "codex_exclude_8c"]
    if len(matches) != 1:
        raise FDTError(f"expected one codex_exclude_8c, found {len(matches)}")
    orig = matches[0]
    ac, sc = reserved_memory_cells(fdt)
    if (ac, sc) != (2, 2):
        raise FDTError(f"unexpected /reserved-memory cells ({ac},{sc})")
    entries = reg_entries(orig, ac, sc)
    if entries != [BASELINE_CODEX_8C]:
        raise FDTError(f"unexpected baseline codex_exclude_8c reg: {entries!r}")
    if orig.prop("no-map") is not None:
        raise FDTError("baseline codex_exclude_8c unexpectedly already has no-map")
    reg_nameoff = orig.prop("reg").nameoff
    if _checked_name(fdt.strings, reg_nameoff) != "reg":
        raise FDTError("bad reg nameoff")
    nomap_nameoff = _find_existing_nameoff(fdt, "no-map")
    if nomap_nameoff != fdt.strings.find(b"no-map\0"):
        raise FDTError("no-map string is not the unique baseline string entry")

    # Validate expected split values against the fixed spec.
    rel_lo, rel_hi = spec["release"]
    lo_addr, lo_size = LO_REG
    hi_addr, hi_size = spec["hi_reg"]
    if lo_addr + lo_size != rel_lo:
        raise FDTError("lo node does not end at release start")
    if hi_addr != rel_hi:
        raise FDTError("hi node does not start at release end")
    if hi_addr + hi_size != BASELINE_CODEX_8C[0] + BASELINE_CODEX_8C[1]:
        raise FDTError("hi node does not end at original exclusion end")

    repl = (
        _serialize_node(LO_NAME, reg_nameoff, nomap_nameoff, lo_addr, lo_size)
        + _serialize_node(spec["hi_name"], reg_nameoff, nomap_nameoff, hi_addr, hi_size)
    )
    new_struct = fdt.struct[:orig.start] + repl + fdt.struct[orig.end:]
    new_off_strings = fdt.header["off_dt_struct"] + len(new_struct)
    end_of_strings = new_off_strings + fdt.header["size_dt_strings"]
    totalsize = (end_of_strings + 7) & ~7
    pad = b"\0" * (totalsize - end_of_strings)
    new_header = dict(fdt.header)
    new_header["totalsize"] = totalsize
    new_header["off_dt_strings"] = new_off_strings
    new_header["size_dt_struct"] = len(new_struct)
    header_bytes = struct.pack(FDT_HEADER_FMT, *(new_header[k] for k in HEADER_KEYS))
    out = header_bytes + fdt.pre_struct + new_struct + fdt.strings + pad
    if len(out) != totalsize:
        raise AssertionError((len(out), totalsize))
    return out


def semantic_projection(fdt: FDT, drop_paths: Iterable[str]):
    """Build an order-preserving nested structure for exact semantic comparison."""
    drop = set(drop_paths)

    def conv(node: Node):
        return {
            "name": node.name,
            "props": [(p.name, p.nameoff, p.data) for p in node.props],
            "children": [
                conv(c) for c in node.children if c.path not in drop
            ],
        }

    return conv(fdt.root)


def diff_nodes(a: Node, b: Node, path: str = "") -> list[str]:
    """Return exact differences between two nodes (name/props/children order)."""
    diffs: list[str] = []
    here = path or a.path
    if a.name != b.name:
        diffs.append(f"{here}: name {a.name!r} != {b.name!r}")
    ap = [(p.name, p.nameoff, p.data) for p in a.props]
    bp = [(p.name, p.nameoff, p.data) for p in b.props]
    if ap != bp:
        diffs.append(f"{here}: props differ")
    if len(a.children) != len(b.children):
        diffs.append(f"{here}: child count {len(a.children)} != {len(b.children)}")
    for ca, cb in zip(a.children, b.children):
        if ca.path != cb.path:
            diffs.append(f"{here}: child path {ca.path} != {cb.path}")
        diffs.extend(diff_nodes(ca, cb, ca.path))
    return diffs
