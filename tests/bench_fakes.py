"""Test helpers that build tiny, valid-looking binaries for the benchmark's readers."""

from __future__ import annotations

import struct

_FILE_ALIGN = 0x200
_SECTION_ALIGN = 0x1000
_HEADERS_SIZE = 0x400
_DEBUG_ENTRY = 28


def _pad(data: bytes, size: int) -> bytes:
    return data + b"\x00" * (size - len(data))


def make_pe(
    *, debug_pdb: str | None, sections: list[str], payload: bytes, pe32: bool = False
) -> bytes:
    """Build a minimal PE32+ image (PE32 when pe32 is true).

    The payload goes into the first section. When debug_pdb is given, one more
    section holds a CodeView debug directory entry and its RSDS record.
    """
    if not sections:
        raise ValueError("a PE image needs at least one section")
    names = list(sections)
    datas = [payload]
    datas += [b""] * (len(names) - 1)
    if debug_pdb is not None:
        names.append(".rdata")
        datas.append(b"")
    count = len(names)

    sizes = [max(_FILE_ALIGN, (len(d) + _FILE_ALIGN - 1) // _FILE_ALIGN * _FILE_ALIGN) for d in datas]
    raw_ptrs: list[int] = []
    rvas: list[int] = []
    pos = _HEADERS_SIZE
    for index, size in enumerate(sizes):
        raw_ptrs.append(pos)
        rvas.append(_SECTION_ALIGN * (index + 1))
        pos += size

    debug_rva = 0
    debug_size = 0
    if debug_pdb is not None:
        last = count - 1
        record = b"RSDS" + bytes(range(16)) + struct.pack("<I", 1) + debug_pdb.encode() + b"\x00"
        record_offset = raw_ptrs[last] + _DEBUG_ENTRY
        entry = struct.pack(
            "<IIHHIIII", 0, 0, 0, 0, 2, len(record), rvas[last] + _DEBUG_ENTRY, record_offset
        )
        datas[last] = entry + record
        sizes[last] = max(sizes[last], (len(datas[last]) + _FILE_ALIGN - 1) // _FILE_ALIGN * _FILE_ALIGN)
        debug_rva = rvas[last]
        debug_size = _DEBUG_ENTRY

    e_lfanew = 0x80
    dos = _pad(b"MZ" + b"\x00" * 58 + struct.pack("<I", e_lfanew), e_lfanew)
    fixed = 96 if pe32 else 112
    opt_size = fixed + 16 * 8
    coff = struct.pack("<HHIIIHH", 0x8664, count, 0, 0, 0, opt_size, 0x22)
    dirs = [(0, 0)] * 16
    dirs[6] = (debug_rva, debug_size)
    image_size = _SECTION_ALIGN * (count + 1)
    if pe32:
        optional = struct.pack(
            "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
            0x10B, 14, 0, 0, 0, 0, 0, 0, 0, 0x400000, _SECTION_ALIGN, _FILE_ALIGN,
            6, 0, 0, 0, 6, 0, 0, image_size, _HEADERS_SIZE, 0, 3, 0,
            0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
        )
    else:
        optional = struct.pack(
            "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
            0x20B, 14, 0, 0, 0, 0, 0, 0, 0x140000000, _SECTION_ALIGN, _FILE_ALIGN,
            6, 0, 0, 0, 6, 0, 0, image_size, _HEADERS_SIZE, 0, 3, 0,
            0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
        )
    optional += b"".join(struct.pack("<II", rva, size) for rva, size in dirs)

    table = b""
    for index, name in enumerate(names):
        table += struct.pack(
            "<8sIIIIIIHHI",
            name.encode("latin-1")[:8], len(datas[index]), rvas[index], sizes[index],
            raw_ptrs[index], 0, 0, 0, 0, 0x40000040,
        )
    headers = dos + b"PE\x00\x00" + coff + optional + table
    out = _pad(headers, _HEADERS_SIZE)
    for data, size in zip(datas, sizes, strict=True):
        out += _pad(data, size)
    return out
