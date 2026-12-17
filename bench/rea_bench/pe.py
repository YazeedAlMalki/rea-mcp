"""Read a few facts from a Windows PE file: debug directory, PDB path, section names."""

from __future__ import annotations

import struct
from dataclasses import dataclass

_DEBUG_INDEX = 6
_CODEVIEW = 2


@dataclass(frozen=True)
class PeFacts:
    """What the benchmark needs to know about a binary."""

    is_pe: bool
    has_debug_directory: bool
    pdb_path: str | None
    section_names: tuple[str, ...]
    debug_types: tuple[int, ...] = ()
    debug_blank: tuple[bool, ...] = ()
    debug_unreadable: bool = False
    """debug_types: the Type of each debug entry, in order. debug_blank: whether that
    whole 28-byte entry is zero. debug_unreadable: a debug directory exists but points outside the file."""


_NOT_PE = PeFacts(is_pe=False, has_debug_directory=False, pdb_path=None, section_names=())
_DEBUG_UNREADABLE = PeFacts(
    is_pe=False, has_debug_directory=True, pdb_path=None, section_names=(), debug_unreadable=True
)


def _rva_to_offset(rva: int, sections: list[tuple[int, int, int, int]]) -> int | None:
    for virtual_address, virtual_size, raw_size, raw_pointer in sections:
        if virtual_address <= rva < virtual_address + max(virtual_size, raw_size, 1):
            return raw_pointer + (rva - virtual_address)
    return None


def _parse(data: bytes) -> PeFacts:
    if data[:2] != b"MZ":
        return _NOT_PE
    (e_lfanew,) = struct.unpack_from("<I", data, 0x3C)
    if data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return _NOT_PE
    coff = e_lfanew + 4
    _machine, section_count, _stamp, _symtab, _nsyms, opt_size, _chars = struct.unpack_from(
        "<HHIIIHH", data, coff
    )
    opt = coff + 20
    (magic,) = struct.unpack_from("<H", data, opt)
    if magic == 0x10B:
        fixed = 96
    elif magic == 0x20B:
        fixed = 112
    else:
        return _NOT_PE
    dirs_at = opt + fixed
    if opt_size < fixed:
        return _NOT_PE
    (dir_count,) = struct.unpack_from("<I", data, dirs_at - 4)
    if dir_count * 8 > opt_size - fixed:
        return _NOT_PE
    table = opt + opt_size
    names: list[str] = []
    spans: list[tuple[int, int, int, int]] = []
    for index in range(section_count):
        raw = struct.unpack_from("<8sIIIIIIHHI", data, table + 40 * index)
        names.append(raw[0].rstrip(b"\x00").decode("latin-1"))
        spans.append((raw[2], raw[1], raw[3], raw[4]))

    debug_rva = debug_size = 0
    if dir_count > _DEBUG_INDEX:
        debug_rva, debug_size = struct.unpack_from("<II", data, dirs_at + 8 * _DEBUG_INDEX)
    has_debug = debug_rva != 0 and debug_size != 0
    pdb: str | None = None
    types: list[int] = []
    blank: list[bool] = []
    if has_debug:
        if debug_size < 28 or debug_size % 28 != 0:
            return _DEBUG_UNREADABLE
        start = _rva_to_offset(debug_rva, spans)
        if start is None or start + debug_size > len(data):
            return _DEBUG_UNREADABLE
        for entry in range(debug_size // 28):
            raw_entry = data[start + 28 * entry : start + 28 * entry + 28]
            fields = struct.unpack("<IIHHIIII", raw_entry)
            kind, record_size, record_at = fields[4], fields[5], fields[7]
            types.append(kind)
            blank.append(not any(raw_entry))
            if kind != _CODEVIEW or pdb is not None:
                continue
            if record_at + record_size > len(data):
                return _DEBUG_UNREADABLE
            record = data[record_at : record_at + record_size]
            if record[:4] == b"RSDS":
                path = record[24:].split(b"\x00", 1)[0]
                pdb = path.decode("utf-8", errors="replace") or None
    return PeFacts(
        is_pe=True,
        has_debug_directory=has_debug,
        pdb_path=pdb,
        section_names=tuple(names),
        debug_types=tuple(types),
        debug_blank=tuple(blank),
    )


def pe_facts(data: bytes) -> PeFacts:
    """Report PE facts about data; anything malformed or truncated is simply not a PE."""
    try:
        return _parse(data)
    except (struct.error, IndexError, ValueError):
        return _NOT_PE
