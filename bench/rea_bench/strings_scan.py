"""Pull printable text out of raw bytes, the way the `strings` tool does."""

from __future__ import annotations

import re


def strings(data: bytes, min_len: int = 3) -> set[str]:
    """Return printable ASCII runs and UTF-16LE runs of at least min_len characters."""
    count = max(1, min_len)
    ascii_runs = re.findall(rb"[\x20-\x7e]{%d,}" % count, data)
    wide_runs = re.findall(rb"(?:[\x20-\x7e]\x00){%d,}" % count, data)
    found = {run.decode("ascii") for run in ascii_runs}
    for run in wide_runs:
        text = run.decode("utf-16-le")
        found.add(text)
        # The last byte of a NUL-terminated ASCII string can pair with the first
        # byte of a wide string that follows it, so also offer the run without it.
        if len(text) - 1 >= count:
            found.add(text[1:])
    return found
