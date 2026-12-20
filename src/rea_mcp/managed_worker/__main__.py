"""Start the managed worker inside the sandbox container: one request on stdin, then a reply or a frame stream on stdout.

Descriptor 1 is kept for the reply and then pointed at stderr, so nothing a tool or library prints can corrupt it.
"""

from __future__ import annotations

import os
import sys

from .handler import Handler, serve_one
from .tools import RealTools


def main() -> int:
    reply = os.fdopen(os.dup(1), "wb", buffering=0)
    os.dup2(2, 1)
    sys.stdout = sys.stderr
    serve_one(Handler(RealTools()), sys.stdin.buffer, reply)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
