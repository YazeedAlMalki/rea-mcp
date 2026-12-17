"""One pure decision, shared by the worker and the server: is this archive entry name safe to write?

The worker refuses bad names before it sends a file; the server refuses them again, because the worker reads
hostile data and may lie. Both call :func:`check_relative`, so they cannot disagree. Standard library only: the
sandbox image has no ``rea_mcp`` package.

A name is refused when it could leave the job folder or mean something else on Windows: a ``..`` or ``.`` or empty
segment (so also an absolute path or ``a//b``), a backslash (a Windows separator, so ``..\\x`` and UNC paths),
a colon (drive letters and ``a:stream`` alternate data streams), the characters Windows forbids in names,
control characters, a segment that ends in a dot or a space, a device name (``CON``, ``NUL``, ``COM1``, ``CONIN$`` ... with
or without an extension, and ``CON .txt``), a name that is not valid UTF-8, and names or paths over the length caps.
"""

from __future__ import annotations

import re

MAX_PATH_CHARS = 1024
MAX_SEGMENT_CHARS = 255

_FORBIDDEN = re.compile(r'[\x00-\x1f\x7f\\:<>"|?*]')
_DEVICE = re.compile(r"(?i)^(con|prn|aux|nul|conin\$|conout\$|com[0-9\u00b9\u00b2\u00b3]|lpt[0-9\u00b9\u00b2\u00b3])$")


class UnsafePathError(ValueError):
    """An archive entry name that must not be written."""


def _refuse(reason: str, name: str) -> UnsafePathError:
    shown = name if len(name) <= 80 else name[:80] + "..."
    return UnsafePathError(f"unsafe name {shown!r}: {reason}")


def check_relative(relative: str) -> tuple[str, ...]:
    """The name's segments, or ``UnsafePathError``."""
    if not relative:
        raise _refuse("empty", relative)
    if len(relative) > MAX_PATH_CHARS:
        raise _refuse(f"longer than {MAX_PATH_CHARS} characters", relative)
    try:
        relative.encode("utf-8")
    except UnicodeEncodeError:
        raise _refuse("is not valid UTF-8 (a file name with undecodable bytes)", relative) from None
    if _FORBIDDEN.search(relative):
        raise _refuse("contains a control character, a backslash, a colon or a character Windows forbids", relative)
    segments = tuple(relative.split("/"))
    for segment in segments:
        if segment in ("", ".", ".."):
            raise _refuse("empty, '.' or '..' segment (absolute path or a way out of the folder)", relative)
        if len(segment) > MAX_SEGMENT_CHARS:
            raise _refuse(f"a segment is longer than {MAX_SEGMENT_CHARS} characters", relative)
        if segment.endswith((".", " ")):
            raise _refuse("a segment ends in a dot or a space", relative)
        if _DEVICE.match(segment.split(".", 1)[0].rstrip(" ")):
            raise _refuse("a segment is a Windows device name", relative)
    return segments
