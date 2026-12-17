"""What the worker streams to the server: files, refusals and notes, then one end frame.

Each frame is one JSON header line; a file's bytes follow its header. ``rea_mcp.core.extract`` reads this format
and checks every name again, so a bug here cannot write outside the job folder.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import BinaryIO

MAX_HEADER_BYTES = 4_096  # the server's own cap on a header line
_TEXT = 300


@dataclass(frozen=True, slots=True)
class FileOut:
    path: str
    data: bytes


@dataclass(frozen=True, slots=True)
class RefusedOut:
    path: str
    why: str


@dataclass(frozen=True, slots=True)
class NoteOut:
    path: str
    note: str


Frame = FileOut | RefusedOut | NoteOut


def _plain(value: object) -> object:
    """A name from a Linux folder may hold undecodable bytes (a lone surrogate): JSON cannot carry them, so show ``?``."""
    return value.encode("utf-8", "replace").decode("utf-8") if isinstance(value, str) else value


def _header(fields: dict[str, object]) -> bytes:
    fields = {k: _plain(v) for k, v in fields.items()}
    line = json.dumps(fields, ensure_ascii=True, separators=(",", ":")).encode("ascii") + b"\n"
    if len(line) > MAX_HEADER_BYTES:  # a very long name: shorten it rather than break the stream
        fields = {k: (v[:_TEXT] if isinstance(v, str) else v) for k, v in fields.items()}
        line = json.dumps(fields, ensure_ascii=True, separators=(",", ":")).encode("ascii") + b"\n"
    return line


def write_frame(out: BinaryIO, frame: Frame) -> None:
    if isinstance(frame, FileOut):
        out.write(_header({"t": "file", "path": frame.path, "size": len(frame.data)}))
        out.write(frame.data)
    elif isinstance(frame, RefusedOut):
        out.write(_header({"t": "refused", "path": frame.path, "why": frame.why[:_TEXT]}))
    else:
        out.write(_header({"t": "note", "path": frame.path, "note": frame.note[:_TEXT]}))
    out.flush()


def write_end(out: BinaryIO, *, ok: bool, input_sha256: str | None, error: str | None) -> None:
    out.write(_header({"t": "end", "ok": ok, "input_sha256": input_sha256, "error": error[:400] if error else None}))
    out.flush()
