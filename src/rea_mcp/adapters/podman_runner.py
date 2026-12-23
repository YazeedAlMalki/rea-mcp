"""Rootless-Podman sandbox for ``script_eval`` (deobfuscation / crypto-solver scripts).

Threat model: the script is untrusted (model-written, driven by attacker-controlled binary
content). It gets a Python interpreter, the bytes/text the *router* fetched for it, and nothing
else: no network, no host mounts except one read-only input directory, no capabilities, no
privilege escalation, bounded memory/CPU/processes/output/time. It never talks to IDA or Ghidra,
and nothing here forwards to ``py_eval``.

Flags (the brief's set, plus ``--pull=never`` so the sandbox cannot fetch anything, ``--user``
nobody, a size-limited noexec ``/tmp``, a pids limit, swap == memory, and podman's own timeout):

    podman run --rm --name N --network=none --read-only --cap-drop=ALL
      --security-opt=no-new-privileges --memory=512m --memory-swap=512m --cpus=1 ...

The runner refuses to start as root: "rootless" is enforced, not assumed. The image must already
be present locally (``podman pull`` it once as the operator).

Windows: ``podman`` there is a client for a Linux VM (``podman machine``, on WSL2). Before the first run the
runner asks that VM whether it is rootless and checks that the default connection is a local machine (a
named pipe or loopback SSH), so a script is never sent to a remote host. The input folder is mounted by its
path inside the VM (``C:\\Users\\...`` is ``/mnt/c/Users/...``), read-only, without the SELinux relabel that
a Windows drive mount cannot take.
"""

from __future__ import annotations

import asyncio
import os
import re
import secrets
import shutil
import sys
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePath
from typing import Final, Protocol
from urllib.parse import urlsplit

from rea_mcp.core.cleanup import to_the_end
from rea_mcp.core.models import BackendItem, BackendResult
from rea_mcp.core.programs import find_program
from rea_mcp.core.router import (
    RESERVED_SCRIPT_NAME,
    BackendError,
    SandboxUnavailableError,
    ScriptFile,
)

DEFAULT_IMAGE: Final = "docker.io/library/python:3.12-slim"
_IMAGE_OK: Final = re.compile(r"^[a-z0-9][a-z0-9._/@:-]{0,200}$")
_FILE_NAME_OK: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_MOUNT_SOURCE: Final = re.compile(r"^/[^\x00-\x1f:,]{1,1024}$")  # no ':' or ',' that would corrupt --volume
_ENV_ALLOWLIST: Final = (
    "PATH", "HOME", "XDG_RUNTIME_DIR", "XDG_DATA_HOME", "XDG_CONFIG_HOME",
    "CONTAINERS_CONF", "CONTAINERS_STORAGE_CONF",
    # what the Windows podman client needs to find its machine; never CONTAINER_HOST (it could point elsewhere)
    "SYSTEMROOT", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "TEMP", "TMP",
)
_DRIVE_PATH: Final = re.compile(r"([A-Za-z]):[\\/](.*)")
_LOCAL_HOSTS: Final = frozenset({"127.0.0.1", "localhost", "::1"})
_PODMAN_FAILURE_EXIT: Final = 125
_GRACE_S: Final = 3.0
REMOVE_PAUSES_S = (0.0, 1.0, 3.0)  # the waits before each removal of a container that may still be on its way
_MACHINE_PROBE_S: Final = 30.0
_END_WAIT_S: Final = 5.0  # a killed program is gone long before this


@dataclass(frozen=True, slots=True)
class SandboxLimits:
    memory: str = "512m"
    cpus: str = "1"
    pids: int = 128
    tmp_size: str = "64m"
    max_output_bytes: int = 65_536
    max_script_bytes: int = 64_000
    max_input_bytes: int = 2_097_152


@dataclass(frozen=True, slots=True)
class ProcessOutput:
    exit_code: int
    stdout: bytes
    stderr: bytes
    timed_out: bool
    truncated: bool


class ProcessLauncher(Protocol):
    async def run(
        self, argv: Sequence[str], *, env: Mapping[str, str], timeout_s: float, max_output: int
    ) -> ProcessOutput: ...


async def end_program(proc: asyncio.subprocess.Process) -> None:
    """Kill a program, if it still runs, and wait for its end.

    asyncio reports the end only once the program's output is read to its own end, so whatever nobody read is thrown away
    here. The wait is bounded: another process may hold the pipe open, and the caller has a container to remove.
    """
    if proc.returncode is not None:
        return
    proc.kill()

    async def discard(stream: asyncio.StreamReader | None) -> None:
        try:
            while stream is not None and await stream.read(65_536):
                pass
        except RuntimeError:  # another task is reading it, and will meet its end
            pass

    try:
        async with asyncio.timeout(_END_WAIT_S):
            await asyncio.gather(discard(proc.stdout), discard(proc.stderr), proc.wait())
    except TimeoutError:
        pass


class SubprocessLauncher:
    async def run(
        self, argv: Sequence[str], *, env: Mapping[str, str], timeout_s: float, max_output: int
    ) -> ProcessOutput:
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=dict(env),
            )
        except OSError as exc:
            raise SandboxUnavailableError(f"cannot execute podman: {type(exc).__name__}") from exc
        assert proc.stdout is not None and proc.stderr is not None
        overflow = asyncio.Event()

        async def drain(stream: asyncio.StreamReader) -> bytes:
            kept = bytearray()
            while chunk := await stream.read(16_384):
                if len(kept) < max_output:
                    kept += chunk[: max_output - len(kept)]
                if len(kept) >= max_output and not overflow.is_set():
                    overflow.set()
                    proc.kill()  # stop a flood; the runner force-removes the container by name
            return bytes(kept)

        timed_out = False
        try:
            async with asyncio.timeout(timeout_s):
                out, err, _ = await asyncio.gather(drain(proc.stdout), drain(proc.stderr), proc.wait())
        except TimeoutError:
            timed_out = True
            out, err = b"", b""
            await to_the_end(end_program(proc))
        except asyncio.CancelledError:  # nobody waits for the answer any more: the program must not run on
            await to_the_end(end_program(proc))
            raise
        return ProcessOutput(proc.returncode if proc.returncode is not None else -1, out, err, timed_out, overflow.is_set())


def removal_pauses(may_still_appear: bool) -> tuple[float, ...]:
    """The wait before each ``podman rm -f``: several when podman was stopped before its service had made the container."""
    return REMOVE_PAUSES_S if may_still_appear else (0.0,)


def _first_line(stderr: bytes) -> str:
    first = stderr.decode("utf-8", errors="replace").strip().splitlines()[:1]
    return first[0][:160] if first else "unknown"


def machine_path(path: PurePath, *, windows: bool) -> str:
    """Where ``path`` appears to podman. On Windows that is inside the podman machine VM: ``/mnt/<drive>/...``."""
    if not windows:
        return str(path)
    match = _DRIVE_PATH.fullmatch(str(path))
    if match is None:  # a UNC or relative path: nothing the VM mounts, and never a network share
        raise SandboxUnavailableError("temporary directory is not on a local drive")
    return f"/mnt/{match.group(1).lower()}/" + match.group(2).replace("\\", "/")


def mount_source(path: PurePath, windows: bool) -> str:
    """``path`` as the first part of ``--volume``: any letters, but not the two characters that end that part."""
    source = machine_path(path, windows=windows)
    if not _MOUNT_SOURCE.fullmatch(source):
        raise SandboxUnavailableError("a path to mount contains characters podman cannot take safely (':' or ',')")
    return source


def is_local_connection(uri: str) -> bool:
    """A podman connection that stays on this computer: the machine's named pipe, a unix socket or loopback SSH."""
    try:
        parts = urlsplit(uri)
    except ValueError:
        return False
    if parts.scheme in {"npipe", "unix"}:
        return parts.hostname in {None, "", "."}
    return parts.scheme == "ssh" and parts.hostname in _LOCAL_HOSTS


def forwarded_environment(source: Mapping[str, str]) -> dict[str, str]:
    """The few variables podman itself needs; never host secrets, never ``CONTAINER_HOST``."""
    return {k: source[k] for k in _ENV_ALLOWLIST if k in source}


async def check_podman_machine(launcher: ProcessLauncher, podman: str, env: Mapping[str, str]) -> None:
    """Windows: the VM must run podman rootless, and the default connection must be this computer's."""
    info = await launcher.run(
        (podman, "info", "--format", "{{.Host.Security.Rootless}}"),
        env=env, timeout_s=_MACHINE_PROBE_S, max_output=4_096,
    )
    if info.exit_code != 0 or info.timed_out:
        raise SandboxUnavailableError("podman machine is not reachable (start it with: podman machine start): " + _first_line(info.stderr))
    if info.stdout.strip().lower() != b"true":
        raise SandboxUnavailableError("refusing a rootful podman machine: rootless podman is required (podman machine set --rootful=false)")
    listing = await launcher.run(
        (podman, "system", "connection", "list", "--format", "{{.Default}} {{.URI}}"),
        env=env, timeout_s=_MACHINE_PROBE_S, max_output=16_384,
    )
    lines = listing.stdout.decode("utf-8", errors="replace").splitlines()
    defaults = [line.split(" ", 1)[1].strip() for line in lines if line.startswith("true ")]
    if listing.exit_code != 0 or len(defaults) != 1 or not is_local_connection(defaults[0]):
        raise SandboxUnavailableError("the default podman connection is not a podman machine on this computer; refusing to send a script elsewhere")


def build_podman_argv(
    *, podman: str, image: str, name: str, input_dir: PurePath, limits: SandboxLimits, timeout_s: int, windows: bool = False
) -> tuple[str, ...]:
    if not _IMAGE_OK.fullmatch(image):
        raise SandboxUnavailableError("invalid sandbox image reference")
    source = mount_source(input_dir, windows)
    options = "ro" if windows else "ro,Z"  # a Windows drive mount cannot be SELinux-relabelled
    return (
        podman, "run", "--rm", f"--name={name}",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        f"--memory={limits.memory}", f"--memory-swap={limits.memory}", f"--cpus={limits.cpus}",
        f"--pids-limit={limits.pids}",
        "--pull=never",
        "--user=65534:65534",
        f"--timeout={timeout_s}",
        f"--tmpfs=/tmp:rw,noexec,nosuid,nodev,size={limits.tmp_size}",
        f"--volume={source}:/input:{options}",
        "--workdir=/tmp",
        "--env=HOME=/tmp", "--env=PYTHONDONTWRITEBYTECODE=1", "--env=PYTHONUNBUFFERED=1",
        image,
        "python3", "-I", f"/input/{RESERVED_SCRIPT_NAME}",
    )


class PodmanScriptRunner:
    def __init__(
        self,
        *,
        image: str = DEFAULT_IMAGE,
        podman_path: str | None = None,
        limits: SandboxLimits = SandboxLimits(),
        launcher: ProcessLauncher | None = None,
        tmp_root: Path | None = None,
        environ: Mapping[str, str] | None = None,
        geteuid: Callable[[], int] = getattr(os, "geteuid", lambda: 1),  # Windows has no uid: never "root"
        windows: bool = sys.platform == "win32",
    ) -> None:
        self._image = image
        self._limits = limits
        self._launcher: ProcessLauncher = launcher if launcher is not None else SubprocessLauncher()
        self._tmp_root = tmp_root
        source = os.environ if environ is None else environ
        self._env = forwarded_environment(source)  # never forward host secrets
        self._podman = podman_path or find_program("podman", self._env.get("PATH"))
        self._geteuid = geteuid
        self._windows = windows
        self._machine_checked = False

    async def _check_machine(self, podman: str) -> None:
        """Windows only: the VM must run podman rootless, and the default connection must be this computer's."""
        if self._machine_checked:
            return
        await check_podman_machine(self._launcher, podman, self._env)
        self._machine_checked = True

    async def run(self, code: str, files: Sequence[ScriptFile], timeout_s: float) -> BackendResult:
        if self._podman is None:
            raise SandboxUnavailableError("podman is not installed")
        if self._geteuid() == 0:
            raise SandboxUnavailableError("refusing to run as root: rootless podman is required")
        if self._windows:
            await self._check_machine(self._podman)
        script = code.encode("utf-8")
        if len(script) > self._limits.max_script_bytes:
            raise BackendError("script is too large")
        if sum(len(f.data) for f in files) > self._limits.max_input_bytes:
            raise BackendError("script inputs are too large")

        workdir = Path(tempfile.mkdtemp(prefix="rea-sbx-", dir=self._tmp_root)).resolve()  # no 8.3 name (FIRSTL~1): podman gets the real one
        name = f"rea-{secrets.token_hex(8)}"
        cancelled = False
        try:
            input_dir = workdir / "input"
            input_dir.mkdir(mode=0o755)
            self._write(input_dir / RESERVED_SCRIPT_NAME, script)
            for file in files:
                if not _FILE_NAME_OK.fullmatch(file.name) or file.name == RESERVED_SCRIPT_NAME:
                    raise BackendError("invalid sandbox input name")
                self._write(input_dir / file.name, file.data)
            effective = max(1, int(timeout_s - 2 * _GRACE_S))
            argv = build_podman_argv(
                podman=self._podman, image=self._image, name=name, input_dir=input_dir,
                limits=self._limits, timeout_s=effective, windows=self._windows,
            )
            output = await self._launcher.run(
                argv, env=self._env, timeout_s=effective + _GRACE_S, max_output=self._limits.max_output_bytes
            )
            return self._result(output)
        except asyncio.CancelledError:
            cancelled = True
            raise
        finally:
            try:
                await to_the_end(self._force_remove(name, may_still_appear=cancelled))
            finally:
                shutil.rmtree(workdir, ignore_errors=True)

    @staticmethod
    def _write(path: Path, data: bytes) -> None:
        path.write_bytes(data)
        path.chmod(0o644)  # readable by uid 65534 inside the container, never writable

    def _result(self, output: ProcessOutput) -> BackendResult:
        if output.timed_out:
            raise BackendError("script exceeded the time limit")
        if output.exit_code == _PODMAN_FAILURE_EXIT:
            raise SandboxUnavailableError("podman failed: " + _first_line(output.stderr))
        note = " (output truncated)" if output.truncated else ""
        items = (
            BackendItem(label="stdout", text=output.stdout.decode("utf-8", errors="backslashreplace") + note),
            BackendItem(label="stderr", text=output.stderr.decode("utf-8", errors="backslashreplace")),
            BackendItem(label="exit_code", text=str(output.exit_code)),
        )
        return BackendResult(items=items, next_offset=None, generation=0)

    async def _force_remove(self, name: str, *, may_still_appear: bool) -> None:
        """``may_still_appear``: podman was stopped, perhaps before its service had made the container; ask again."""
        if self._podman is None:
            return
        for pause in removal_pauses(may_still_appear):
            await asyncio.sleep(pause)
            try:
                await self._launcher.run(
                    (self._podman, "rm", "-f", "-t", "0", name),
                    env=self._env, timeout_s=10.0, max_output=4_096,
                )
            except (BackendError, OSError):
                pass  # best effort: --rm already removes it on a normal exit
