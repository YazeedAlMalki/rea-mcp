"""Read an Electron ``.asar`` archive with the standard library only. Nothing is ever executed or extracted to disk.

An archive is ``[u32 4][u32 header_size]`` then a header (``[u32 payload][u32 json_len][json][padding]``) then the
file data. The header is JSON written by whoever made the archive: every number, name and offset in it is checked here.
"""

from __future__ import annotations

import json
import re
import struct
from collections.abc import Iterator
from dataclasses import dataclass
from typing import BinaryIO, Final, Literal

from .names import UnsafePathError, check_relative

MAX_HEADER_BYTES: Final = 16 << 20
MAX_DEPTH: Final = 64
MAX_ENTRIES: Final = 500_000
_NUMBER: Final = re.compile(r"^[0-9]{1,15}$")


class AsarError(ValueError):
    """The archive's header is not one this reader will follow."""


@dataclass(frozen=True, slots=True)
class AsarEntry:
    path: str
    kind: Literal["file", "unpacked", "refused"]
    offset: int = 0  # absolute, in the archive
    size: int = 0
    why: str = ""


def read_entries(data: BinaryIO, size: int) -> Iterator[AsarEntry]:
    """Every entry of the archive, in header order. Hostile ones come back as ``refused`` with the reason."""
    data.seek(0)
    start = data.read(8)
    if len(start) < 8:
        raise AsarError("the file is too short to be an asar archive")
    marker, header_size = struct.unpack("<II", start)
    if marker != 4:
        raise AsarError("the file does not start like an asar archive")
    if header_size < 8 or header_size > MAX_HEADER_BYTES:
        raise AsarError(f"the header size {header_size} is outside 8 bytes to {MAX_HEADER_BYTES >> 20} MiB")
    if 8 + header_size > size:
        raise AsarError("the header is larger than the file")
    header = data.read(header_size)
    if len(header) != header_size:
        raise AsarError("the file ended inside the header")
    _, json_len = struct.unpack("<II", header[:8])
    if json_len > header_size - 8:
        raise AsarError("the header's JSON is longer than the header")
    try:
        root = json.loads(header[8:8 + json_len])
    except (ValueError, RecursionError) as exc:
        raise AsarError("the header is not valid JSON") from exc
    if not isinstance(root, dict) or not isinstance(root.get("files"), dict):
        raise AsarError("the header has no file tree")
    yield from _walk(root["files"], "", 8 + header_size, size)


def _walk(tree: dict[str, object], prefix: str, data_start: int, size: int) -> Iterator[AsarEntry]:
    stack: list[tuple[str, dict[str, object], int]] = [(prefix, tree, 1)]
    seen = 0
    while stack:
        base, folder, depth = stack.pop()
        pending: list[tuple[str, dict[str, object], int]] = []
        for name, node in folder.items():
            seen += 1
            if seen > MAX_ENTRIES:
                yield AsarEntry(base or ".", "refused", why=f"more than {MAX_ENTRIES} entries; the rest are not listed")
                return
            path = f"{base}/{name}" if base else name
            try:
                check_relative(path)
            except UnsafePathError as exc:
                yield AsarEntry(path, "refused", why=str(exc))
                continue
            if not isinstance(node, dict):
                yield AsarEntry(path, "refused", why="not an entry")
            elif "files" in node:
                children = node["files"]
                if not isinstance(children, dict):
                    yield AsarEntry(path, "refused", why="a folder without a file list")
                elif depth >= MAX_DEPTH:
                    yield AsarEntry(path, "refused", why=f"folders nested deeper than {MAX_DEPTH}")
                else:
                    pending.append((path, children, depth + 1))
            elif "link" in node:
                target = node["link"]
                yield AsarEntry(path, "refused", why=f"a link to {str(target)[:100]!r}; links are never followed")
            else:
                yield _file(path, node, data_start, size)
        stack.extend(reversed(pending))


def _file(path: str, node: dict[str, object], data_start: int, size: int) -> AsarEntry:
    length = node.get("size")
    if not isinstance(length, int) or isinstance(length, bool) or length < 0:
        return AsarEntry(path, "refused", why="its size is not a whole number of bytes")
    if node.get("unpacked") is True:
        return AsarEntry(path, "unpacked", size=length)
    offset = node.get("offset")
    if not isinstance(offset, str) or not _NUMBER.match(offset):
        return AsarEntry(path, "refused", why="its offset is missing, negative or not a number")
    start = data_start + int(offset)
    if start + length > size:
        return AsarEntry(path, "refused", why="it ends after the end of the archive")
    return AsarEntry(path, "file", offset=start, size=length)
