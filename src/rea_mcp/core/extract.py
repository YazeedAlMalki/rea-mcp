"""Writing what a managed-target worker extracts (Phase 11).

The worker runs in a sandbox and reads hostile data, so the server treats every name it sends as untrusted:
:func:`safe_write` checks the name with the same pure function the worker used, then writes it one folder at a time
without following a link, never over an existing file, and refuses a name that differs from an existing sibling only
in case (two such names would be one file on Windows and macOS).
"""

from __future__ import annotations

import os
import unicodedata
from pathlib import Path

from rea_mcp.core import fsafe
from rea_mcp.managed_worker.names import UnsafePathError, check_relative

__all__ = ["UnsafePathError", "safe_write"]


def _fold(name: str) -> str:
    return unicodedata.normalize("NFC", name).casefold()


def _clash(folder: Path, name: str) -> str | None:
    """A sibling in ``folder`` with the same folded name but different spelling, or None."""
    folded = _fold(name)
    with os.scandir(folder) as entries:
        for entry in entries:
            if entry.name != name and _fold(entry.name) == folded:
                return entry.name
    return None


def safe_write(root: Path, relative: str, data: bytes) -> Path:
    """Write ``data`` to ``relative`` under ``root`` (an existing real folder) and return the file's path."""
    segments = check_relative(relative)
    if fsafe.path_is_link(root) or not root.is_dir():
        raise UnsafePathError(f"the job folder {root.name!r} is not a plain folder")
    here = root
    for segment in segments[:-1]:
        clash = _clash(here, segment)
        if clash is not None:
            raise UnsafePathError(f"{segment!r} differs from the existing {clash!r} only in case")
        here = here / segment
        if fsafe.path_is_link(here):
            raise UnsafePathError(f"{segment!r} is a link, not a folder")
        if here.is_dir():
            continue
        if os.path.lexists(here):
            raise UnsafePathError(f"{segment!r} is a file, not a folder")
        os.mkdir(here)
    leaf = segments[-1]
    clash = _clash(here, leaf)
    if clash is not None:
        raise UnsafePathError(f"{leaf!r} differs from the existing {clash!r} only in case")
    target = here / leaf
    fd = fsafe.open_nofollow(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
    return target
