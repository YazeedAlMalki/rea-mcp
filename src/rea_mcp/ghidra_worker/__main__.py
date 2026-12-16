"""Start the worker inside the sandbox container.

Descriptor 1 is taken for the protocol before anything else runs, and descriptor 1 is then pointed at stderr, so
Java, Ghidra and PyGhidra can print whatever they like without corrupting a reply.
"""

from __future__ import annotations

import importlib
import os
import sys
from collections.abc import Callable
from typing import cast

from .handler import Handler, serve
from .java_session import JavaSession, load_java
from .jtypes import JProgram


def main() -> int:
    protocol = os.fdopen(os.dup(1), "wb", buffering=0)
    os.dup2(2, 1)
    sys.stdout = sys.stderr
    pyghidra = importlib.import_module("pyghidra")
    cast(Callable[[], object], getattr(pyghidra, "start"))()
    analyze = cast(Callable[[JProgram], object], getattr(pyghidra, "analyze"))
    serve(Handler(JavaSession(load_java(), analyze)), sys.stdin.buffer, protocol)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
