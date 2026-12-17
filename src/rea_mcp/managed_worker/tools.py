"""The real tools, as they sit in the sandbox image (``rea_mcp.ghidra_image``).

Files are read from the read-only ``/target`` mount without following links. The only program run on a target's text
is Prettier, which parses it from stdin and never runs it.
"""

from __future__ import annotations

import os
import subprocess
from collections.abc import Iterator
from typing import BinaryIO, Final, Literal

from .handler import WalkEntry, WorkerError

NODE: Final = "/opt/node/bin/node"
PRETTIER: Final = "/opt/prettier/bin/prettier.cjs"
TOOL_SCRATCH: Final = "/run/tools"
_MAX_FORMATTED: Final = 128 << 20
MAX_WALK: Final = 200_000


def _env() -> dict[str, str]:
    return {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": "/tmp", "TMPDIR": TOOL_SCRATCH, "LANG": "C.UTF-8"}


class RealTools:
    def kind(self, path: str) -> Literal["file", "dir", "link", "missing"]:
        if os.path.islink(path):
            return "link"
        if os.path.isfile(path):
            return "file"
        if os.path.isdir(path):
            return "dir"
        return "missing"

    def open(self, path: str) -> BinaryIO:
        return open(path, "rb")

    def walk(self, path: str) -> Iterator[WalkEntry]:
        """Every file below ``path`` in a stable order; links and special files are listed, never followed."""
        count = 0
        stack = [""]
        while stack:
            relative = stack.pop()
            folder = f"{path}/{relative}" if relative else path
            try:
                names = sorted(os.listdir(folder))
            except OSError as exc:
                raise WorkerError(f"cannot list a folder: {exc.strerror or 'error'}") from exc
            for name in reversed(names):
                count += 1
                if count > MAX_WALK:
                    raise WorkerError(f"the folder holds more than {MAX_WALK} entries")
                child = f"{relative}/{name}" if relative else name
                full = f"{path}/{child}"
                if os.path.islink(full):
                    yield WalkEntry(child, "link", 0)
                elif os.path.isdir(full):
                    stack.append(child)
                elif os.path.isfile(full):
                    yield WalkEntry(child, "file", os.path.getsize(full))
                else:
                    yield WalkEntry(child, "other", 0)

    def prettier(self, name: str, source: bytes, timeout_s: float) -> bytes:
        argv = [NODE, PRETTIER, "--no-config", "--no-editorconfig", "--stdin-filepath", name]
        try:
            done = subprocess.run(argv, input=source, capture_output=True, env=_env(), timeout=timeout_s, check=False)
        except subprocess.TimeoutExpired as exc:
            raise WorkerError(f"Prettier did not finish in {timeout_s:.0f} s") from exc
        if done.returncode != 0:
            lines = [ln for ln in done.stderr.decode("utf-8", "replace").splitlines() if ln.strip()]
            raise WorkerError(f"Prettier failed: {lines[0] if lines else 'exit status ' + str(done.returncode)}"[:300])
        if len(done.stdout) > _MAX_FORMATTED:
            raise WorkerError("Prettier printed too much")
        return done.stdout
