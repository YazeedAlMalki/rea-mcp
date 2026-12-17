"""Pull printable text out of raw bytes, the way the `strings` tool does."""

from __future__ import annotations

import re


def strings(data: bytes, min_len: int = 3) -> set[str]:
    """Return printable ASCII runs and UTF-16LE runs of at least min_len characters.

    A wide run that directly follows a printable ASCII byte also yields a variant
    without its first character (the merged-with-an-ASCII-terminator case).
    """
    count = max(1, min_len)
    ascii_runs = re.findall(rb"[\x20-\x7e]{%d,}" % count, data)
    found = {run.decode("ascii") for run in ascii_runs}
    for match in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % count, data):
        text = match.group().decode("utf-16-le")
        found.add(text)
        # When a printable ASCII byte sits right before the run, it may be the end
        # of a NUL-terminated ASCII string whose last byte paired with the NUL
        # into a false first wide character. Only then also offer the run without
        # its first character.
        start = match.start()
        if start > 0 and 0x20 <= data[start - 1] <= 0x7E and len(text) - 1 >= count:
            found.add(text[1:])
    return found
