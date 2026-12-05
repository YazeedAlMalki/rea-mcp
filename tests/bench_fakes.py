"""Test helpers: tiny, valid-looking binaries for the benchmark's readers, and fake claude programs."""

from __future__ import annotations

import struct
import sys
from pathlib import Path
from typing import Literal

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


FakeMode = Literal["normal", "no_result", "hang"]

_FAKE_CLAUDE = '''\
"""A stand-in for the claude CLI: records how it was started and prints stream-json lines."""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
MODE = {mode!r}

prompt = sys.stdin.buffer.read().decode("utf-8")
record = {{
    "argv": sys.argv[1:],
    "stdin": prompt,
    "cwd": os.getcwd(),
    "config_dir_set": "CLAUDE_CONFIG_DIR" in os.environ,
    "api_key_present": "ANTHROPIC_API_KEY" in os.environ,
}}
(HERE / "record.json").write_text(json.dumps(record), encoding="utf-8")


def emit(event):
    print(json.dumps(event), flush=True)


emit({{
    "type": "system",
    "subtype": "init",
    "session_id": "fake-session",
    "tools": ["Bash", "Read", "Write", "Edit", "Glob", "Grep"],
    "mcp_servers": [],
    "model": "claude-fake-1",
    "permissionMode": "default",
}})
print("not a json line", flush=True)
print("[1, 2, 3]", flush=True)
emit({{"type": "assistant", "message": {{"role": "assistant", "content": [{{"type": "text", "text": "working"}}]}}}})
if MODE == "hang":
    subprocess.Popen([sys.executable, str(HERE / "heartbeat.py"), str(HERE / "heartbeat.txt")])
    time.sleep(3600)
if MODE == "normal":
    emit({{
        "type": "result",
        "subtype": "success",
        "is_error": False,
        "duration_ms": 1234,
        "num_turns": 3,
        "result": "done",
        "total_cost_usd": 0.0125,
        "usage": {{
            "input_tokens": 10,
            "output_tokens": 40,
            "cache_creation_input_tokens": 20,
            "cache_read_input_tokens": 30,
        }},
    }})
'''

_HEARTBEAT = '''import sys
import time

while True:
    with open(sys.argv[1], "a", encoding="utf-8") as beat:
        beat.write("x")
    time.sleep(0.1)
'''


def write_fake_claude(directory: Path, mode: FakeMode) -> Path:
    """Write a fake claude program into directory and return the path to start it with.

    It records its argv, its stdin, its working folder and whether CLAUDE_CONFIG_DIR and ANTHROPIC_API_KEY are set
    (true or false only) to directory/record.json. On Windows the returned path is a .cmd wrapper, like the
    npm-installed CLI; elsewhere it is a small sh launcher.
    """
    directory.mkdir(parents=True, exist_ok=True)
    script = directory / "fake_claude.py"
    script.write_text(_FAKE_CLAUDE.format(mode=mode), encoding="utf-8")
    (directory / "heartbeat.py").write_text(_HEARTBEAT, encoding="utf-8")
    if sys.platform == "win32":
        wrapper = directory / "claude.cmd"
        wrapper.write_text(f'@echo off\r\n"{sys.executable}" "{script}" %*\r\n', encoding="utf-8")
        return wrapper
    launcher = directory / "claude"
    launcher.write_text(f"#!/bin/sh\nexec '{sys.executable}' '{script}' \"$@\"\n", encoding="utf-8")
    launcher.chmod(0o755)
    return launcher
