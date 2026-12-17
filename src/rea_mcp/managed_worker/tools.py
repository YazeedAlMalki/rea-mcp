"""The real tools, as they sit in the sandbox image (``rea_mcp.ghidra_image``).

Files are read from the read-only ``/target`` mount without following links. The only program run on a target's text
is Prettier, which parses it from stdin and never runs it.
"""

from __future__ import annotations

import os
import subprocess
from collections.abc import Iterator, Sequence
from typing import BinaryIO, Final, Literal

from .handler import WalkEntry, WorkerError

NODE: Final = "/opt/node/bin/node"
PRETTIER: Final = "/opt/prettier/bin/prettier.cjs"
TOOL_SCRATCH: Final = "/tmp"  # the managed container has no exec scratch folder; nothing here needs to run from it
_MAX_FORMATTED: Final = 128 << 20
MAX_WALK: Final = 200_000


PROGRAM_TIMEOUT_CAP_S: Final = 3_600.0
MAX_PROGRAM_OUTPUT: Final = 64 << 20
DOTNET: Final = "/opt/dotnet/dotnet"
ILSPYCMD: Final = "/opt/ilspy/ilspycmd.dll"
JADX: Final = "/opt/jadx/bin/jadx"
WASM2WAT: Final = "/opt/wabt/bin/wasm2wat"
JAVA: Final = "/opt/jdk/bin/java"
APKTOOL: Final = "/opt/apktool/apktool.jar"
FRAMEWORK_DIR: Final = "/tmp/apktool-framework"
ACCEPTED_EXIT: Final = {"jadx": (0, 1)}  # jadx exits 1 when some class could not be decompiled but still writes the rest


def _env(**extra: str) -> dict[str, str]:
    return {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": "/tmp", "TMPDIR": TOOL_SCRATCH, "LANG": "C.UTF-8", **extra}


def argv_for(program: str, args: Sequence[str]) -> tuple[list[str], dict[str, str]]:
    """The command line and environment for one of the image's programs: fixed paths, fixed options, no network."""
    if program == "ilspycmd":
        env = _env(DOTNET_ROOT="/opt/dotnet", DOTNET_CLI_TELEMETRY_OPTOUT="1", DOTNET_NOLOGO="1",
                   DOTNET_SYSTEM_GLOBALIZATION_INVARIANT="1", DOTNET_gcServer="0")
        return [DOTNET, ILSPYCMD, *args], env
    # The container sets JAVA_TOOL_OPTIONS (heap size, user.home=/tmp): without it Java looks for a home folder that is not there.
    java_env = _env(JAVA_HOME="/opt/jdk", XDG_CONFIG_HOME="/tmp", XDG_CACHE_HOME="/tmp", XDG_DATA_HOME="/tmp",
                    JAVA_TOOL_OPTIONS=os.environ.get("JAVA_TOOL_OPTIONS", "-Duser.home=/tmp -Djava.io.tmpdir=/tmp"))
    if program == "wasm2wat":
        return [WASM2WAT, *args], _env()
    if program == "jadx":
        # --config none: no settings file is looked up or written; jadx never makes a network request.
        return [JADX, "--config", "none", *args], java_env
    if program == "apktool":
        # Subcommand first, then fixed options: -f replaces the output folder; -p is a local framework folder, so the
        # Android framework Apktool carries inside its own jar is used and none is ever fetched.
        return [JAVA, "-jar", APKTOOL, args[0], "-f", "-p", FRAMEWORK_DIR, *args[1:]], java_env
    raise WorkerError(f"the worker does not know the program {program!r}")


def _first_line(data: bytes) -> str:
    for line in data.decode("utf-8", "replace").splitlines():
        if line.strip():
            return line.strip()
    return ""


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

    def run(self, program: str, args: Sequence[str], timeout_s: float) -> str:
        argv, env = argv_for(program, args)
        try:
            done = subprocess.run(argv, capture_output=True, env=env, timeout=min(timeout_s, PROGRAM_TIMEOUT_CAP_S),
                                  check=False, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired as exc:
            raise WorkerError(f"{program} did not finish in {timeout_s:.0f} s") from exc
        if done.returncode not in ACCEPTED_EXIT.get(program, (0,)):
            raise WorkerError(f"{program} failed: {_first_line(done.stderr) or _first_line(done.stdout) or done.returncode}"[:400])
        if len(done.stdout) > MAX_PROGRAM_OUTPUT:
            raise WorkerError(f"{program} printed more than {MAX_PROGRAM_OUTPUT >> 20} MB")
        text = done.stdout.decode("utf-8", "replace")
        if done.returncode != 0:  # an accepted failure (jadx exit 1): keep what it said, for the "no output" error
            text += "\n" + done.stderr.decode("utf-8", "replace")
        return text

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
