"""Test helpers: tiny, valid-looking binaries for the benchmark's readers, and fake claude programs."""

from __future__ import annotations

import os
import signal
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
    *,
    debug_pdb: str | None,
    sections: list[str],
    payload: bytes,
    pe32: bool = False,
    debug_types: list[int] | None = None,
) -> bytes:
    """Build a minimal PE32+ image (PE32 when pe32 is true).

    The payload goes into the first section. When debug_pdb is given, one more
    section holds a CodeView debug directory entry and its RSDS record. With
    debug_types, that section holds one entry per listed type instead (type 0 is
    an all-zero entry); entries of type 2 point at the RSDS record from debug_pdb.
    """
    if not sections:
        raise ValueError("a PE image needs at least one section")
    names = list(sections)
    datas = [payload]
    datas += [b""] * (len(names) - 1)
    wanted_types = debug_types if debug_types is not None else ([2] if debug_pdb is not None else [])
    has_debug = debug_pdb is not None or debug_types is not None
    if has_debug:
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
    if has_debug:
        last = count - 1
        table_size = _DEBUG_ENTRY * len(wanted_types)
        record = b""
        if debug_pdb is not None:
            record = b"RSDS" + bytes(range(16)) + struct.pack("<I", 1) + debug_pdb.encode() + b"\x00"
        record_offset = raw_ptrs[last] + table_size
        entries = b""
        for kind in wanted_types:
            if kind == 0:
                entries += b"\x00" * _DEBUG_ENTRY
            elif kind == 2:
                entries += struct.pack(
                    "<IIHHIIII", 0, 0, 0, 0, 2, len(record), rvas[last] + table_size, record_offset
                )
            else:
                entries += struct.pack("<IIHHIIII", 0, 0, 0, 0, kind, 0, 0, 0)
        datas[last] = entries + record
        sizes[last] = max(sizes[last], (len(datas[last]) + _FILE_ALIGN - 1) // _FILE_ALIGN * _FILE_ALIGN)
        debug_rva = rvas[last]
        debug_size = table_size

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


FakeMode = Literal["normal", "no_result", "hang", "orphan", "deaf", "not_logged_in", "limit_reached"]
"""What a fake claude does after its init event.

normal: prints a result event and exits 0. no_result: exits 0 without one. hang: starts a heartbeat grandchild and
sleeps. orphan: starts a heartbeat grandchild, prints a result event and exits 0, leaving the grandchild behind.
deaf: never reads stdin and sleeps. not_logged_in: prints the events claude 2.1.337 prints with no sign-in and
exits 1. limit_reached: prints the events claude prints when the subscription limit is used up and exits 1.
"""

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
WATCHED = ("CLAUDE", "ANTHROPIC", "MCP_")
OFFLINE_NAMES = ("PIP_NO_INDEX", "NPM_CONFIG_OFFLINE", "UV_OFFLINE")
PROFILE_NAMES = ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "HOMEDRIVE", "HOMEPATH", "DOTNET_CLI_HOME",
                 "NUGET_PACKAGES", "TMPDIR", "PYTHONUSERBASE", "DOTNET_CLI_TELEMETRY_OPTOUT", "DOTNET_NOLOGO")

(HERE / "fake.pid").write_text(str(os.getpid()), encoding="utf-8")
prompt = None if MODE == "deaf" else sys.stdin.buffer.read().decode("utf-8")
record = {{
    "argv": sys.argv[1:],
    "stdin": prompt,
    "cwd": os.getcwd(),
    "config_dir_set": "CLAUDE_CONFIG_DIR" in os.environ,
    "api_key_present": "ANTHROPIC_API_KEY" in os.environ,
    "path_set": "PATH" in os.environ,
    "path": os.environ.get("PATH", ""),
    "temp": [os.environ.get("TEMP", ""), os.environ.get("TMP", "")],
    "watched_names": sorted(name for name in os.environ if name.upper().startswith(WATCHED)),
    "profile": dict((name, os.environ.get(name)) for name in PROFILE_NAMES),
    "offline": dict((name, os.environ.get(name)) for name in OFFLINE_NAMES),
}}
(HERE / "record.json").write_text(json.dumps(record), encoding="utf-8")


def emit(event):
    print(json.dumps(event), flush=True)


def start_heartbeat():
    subprocess.Popen([sys.executable, str(HERE / "heartbeat.py"), str(HERE / "heartbeat.txt")])
    deadline = time.monotonic() + 10
    while not (HERE / "heartbeat.txt").exists() and time.monotonic() < deadline:
        time.sleep(0.05)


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
if MODE == "not_logged_in":
    emit({{"type": "assistant", "error": "authentication_failed",
           "message": {{"role": "assistant", "content": [{{"type": "text", "text": "Not logged in"}}]}}}})
    emit({{"type": "result", "subtype": "success", "is_error": True, "api_error": "no_credential",
           "terminal_reason": "api_error", "result": "Not logged in", "duration_ms": 501, "num_turns": 1,
           "total_cost_usd": 0, "usage": {{"input_tokens": 0, "output_tokens": 0}}}})
    sys.exit(1)
if MODE == "limit_reached":
    emit({{"type": "assistant", "error": "rate_limit", "api_error": "usage_limit_reached",
           "message": {{"role": "assistant", "content": [{{"type": "text", "text": "You've hit your 5-hour limit"}}]}}}})
    emit({{"type": "result", "subtype": "success", "is_error": True, "api_error": "usage_limit_reached",
           "terminal_reason": "api_error", "result": "You've hit your 5-hour limit", "duration_ms": 9,
           "num_turns": 1, "total_cost_usd": 0, "usage": {{"input_tokens": 0, "output_tokens": 0}}}})
    sys.exit(1)
if MODE in ("hang", "orphan"):
    start_heartbeat()
if MODE in ("hang", "deaf"):
    time.sleep(3600)
if MODE in ("normal", "orphan"):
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

_HEARTBEAT = '''import os
import sys
import time
from pathlib import Path

beat_file = Path(sys.argv[1])
beat_file.with_suffix(".pid").write_text(str(os.getpid()), encoding="utf-8")
while True:
    with open(beat_file, "a", encoding="utf-8") as beat:
        beat.write("x")
    time.sleep(0.1)
'''


def write_heartbeat(directory: Path) -> Path:
    """Write the heartbeat program (it appends to a file given as argv[1] and records its PID next to it)."""
    directory.mkdir(parents=True, exist_ok=True)
    script = directory / "heartbeat.py"
    script.write_text(_HEARTBEAT, encoding="utf-8")
    return script


def write_fake_claude(directory: Path, mode: FakeMode) -> Path:
    """Write a fake claude program into directory and return the path to start it with.

    It records its argv, its stdin, its working folder, whether CLAUDE_CONFIG_DIR, ANTHROPIC_API_KEY and PATH are
    set (true or false only) and the names (never the values) of any CLAUDE*, ANTHROPIC* or MCP_* variables to
    directory/record.json. It writes its own PID to fake.pid and a heartbeat grandchild's PID to heartbeat.pid, so
    a test can clean up after a failure. On Windows the returned path is a .cmd wrapper, like the npm-installed
    CLI; elsewhere it is a small sh launcher.
    """
    directory.mkdir(parents=True, exist_ok=True)
    script = directory / "fake_claude.py"
    script.write_text(_FAKE_CLAUDE.format(mode=mode), encoding="utf-8")
    write_heartbeat(directory)
    if sys.platform == "win32":
        wrapper = directory / "claude.cmd"
        wrapper.write_text(f'@echo off\r\n"{sys.executable}" "{script}" %*\r\n', encoding="utf-8")
        return wrapper
    launcher = directory / "claude"
    launcher.write_text(f"#!/bin/sh\nexec '{sys.executable}' '{script}' \"$@\"\n", encoding="utf-8")
    launcher.chmod(0o755)
    return launcher


def kill_recorded_pids(directory: Path) -> None:
    """Kill every process whose PID a fake recorded under directory (fake.pid, heartbeat.pid); gone ones are fine."""
    for pid_file in directory.rglob("*.pid"):
        try:
            os.kill(int(pid_file.read_text(encoding="utf-8").strip()), signal.SIGTERM)
        except (OSError, ValueError):
            continue
