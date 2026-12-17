"""Managed targets in the rootless Podman sandbox (Phase 11): Electron, .NET, JVM/Android and WebAssembly.

The server never opens a target. Each call starts one throwaway container from the sandbox image, with the same
locks as headless Ghidra and triage (``sandbox_locks``) and these mounts::

    --volume=<target>:/target/<name>:ro,noexec        the file or folder to unpack, read-only
    --volume=<worker>:/opt/rea/managed_worker:ro,noexec
    --tmpfs=/out:rw,noexec,nosuid,nodev,size=640m     the tools' scratch and output; nothing persists

Two kinds of call:

* Read-only (``dotnet_types``, ``apk_info``): the worker answers one JSON line, exactly like triage. The reply is
  capped, paged and cached here.
* Writers (``app_extract``, ``dotnet_decompile``, ``jvm_decompile``, ``apk_resources``, ``wasm_text``): the worker
  streams the text it produced on stdout, framed (see ``core.extract``). The server writes each file into a new job
  folder under ``REA_EXTRACT_DIR`` after checking its name again, computes the hashes itself, stops at fixed limits
  with a truncation record, and removes the folder and the container on a cancel or a crash. Without
  ``REA_EXTRACT_DIR`` the writers are off.

The worker reads hostile data, so everything it says is untrusted: names are re-checked, sizes and counts are capped,
and its error text is quoted, never believed.
"""

from __future__ import annotations

import asyncio
import collections
import json
import os
import secrets
import shutil
import sys
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePath
from typing import Final, Protocol, cast

from pydantic import JsonValue, ValidationError

from rea_mcp import ghidra_image, managed_worker
from rea_mcp.adapters.base import json_item
from rea_mcp.adapters.ghidra_headless import (
    DEADLINE_MARGIN_S,
    PodmanWorkerSpawner,
    SettingsError,
    TargetFile,
    WorkerReply,
    WorkerSpawner,
    container_name,
    mount_source,
    remove_container,
    sandbox_locks,
    sandbox_problems,
)
from rea_mcp.adapters.podman_runner import ProcessLauncher, SubprocessLauncher, forwarded_environment
from rea_mcp.core import fsafe
from rea_mcp.core.extract import (
    ByteSource,
    ExtractLimits,
    JobFolder,
    StreamError,
    StreamOutcome,
    UnsafePathError,
    read_job_stream,
)
from rea_mcp.core.models import (
    BackendItem,
    BackendKind,
    BackendResult,
    Capability,
    MANAGED_ARGS,
    MANAGED_READ_ARGS,
    MANAGED_WRITE_ARGS,
    WasmTextArgs,
)
from rea_mcp.core.paging import window
from rea_mcp.core.router import BackendCall, BackendError, SandboxUnavailableError, UnsupportedOperationError

EXTRACT_ENV: Final = "REA_EXTRACT_DIR"
SETTINGS_ENV: Final = frozenset({EXTRACT_ENV})

WORKER_DIR: Final = Path(managed_worker.__file__).resolve().parent
WORKER_MOUNT: Final = "/opt/rea/managed_worker"
WORKER_START: Final = (
    "import sys; sys.path.insert(0, '/opt/rea'); import runpy; "
    "runpy.run_module('managed_worker', run_name='__main__', alter_sys=True)"
)
OUT_DIR: Final = "/out"
READ_CAPABILITIES: Final[frozenset[Capability]] = frozenset({Capability.DOTNET_TYPES, Capability.APK_INFO})
WRITE_CAPABILITIES: Final[frozenset[Capability]] = frozenset({
    Capability.APP_EXTRACT, Capability.DOTNET_DECOMPILE, Capability.JVM_DECOMPILE, Capability.APK_RESOURCES,
    Capability.WASM_TEXT,
})
MANAGED_CAPABILITIES: Final = READ_CAPABILITIES | WRITE_CAPABILITIES
MAX_READ_RECORDS: Final = 20_000
_CACHE_ENTRIES: Final = 8
_CACHE_MAX_BYTES: Final = 256 << 20


@dataclass(frozen=True, slots=True)
class ManagedLimits:
    """Fixed, not settings (Yazeed's decision P2, 2026-12-17)."""

    memory: str = "4g"
    cpus: str = "2"
    pids: int = 512
    tmp_size: str = "256m"
    out_size: str = "640m"
    java_heap: str = "2g"
    max_reply_bytes: int = 64 << 20
    extract: ExtractLimits = field(default_factory=ExtractLimits)


@dataclass(frozen=True, slots=True)
class ManagedSettings:
    extract_dir: Path | None = None  # None: the five writers are off
    image: str = ghidra_image.IMAGE
    limits: ManagedLimits = field(default_factory=ManagedLimits)

    @classmethod
    def from_environ(cls, env: Mapping[str, str], allowed_roots: Sequence[Path] = ()) -> ManagedSettings:
        raw = env.get(EXTRACT_ENV, "").strip()
        if not raw:
            return cls()
        folder = Path(raw)
        if not folder.is_absolute():
            raise SettingsError(f"{EXTRACT_ENV}: must be an absolute path")
        if fsafe.path_is_link(folder) or (folder.exists() and not folder.is_dir()):
            raise SettingsError(f"{EXTRACT_ENV}: must be a plain folder, not a link or a file")
        resolved = folder.resolve()
        if not any(resolved.is_relative_to(root.resolve()) for root in allowed_roots):
            raise SettingsError(
                f"{EXTRACT_ENV}: must be inside REA_ALLOWED_ROOTS, so that source_read can open what is extracted"
            )
        return cls(extract_dir=resolved)


def build_managed_argv(
    *,
    podman: str,
    image: str,
    name: str,
    target: TargetFile,
    worker_dir: PurePath,
    limits: ManagedLimits,
    windows: bool,
) -> tuple[str, ...]:
    """Every flag of the managed-target sandbox, in one place (the tests check each one)."""
    ro = "ro,noexec" if windows else "ro,noexec,z"  # a Windows drive mount cannot be SELinux-relabelled
    return (
        podman, "run", "--rm", "-i", f"--name={name}",
        *sandbox_locks(memory=limits.memory, cpus=limits.cpus, pids=limits.pids, tmp_size=limits.tmp_size),
        f"--tmpfs={OUT_DIR}:rw,noexec,nosuid,nodev,size={limits.out_size}",
        f"--volume={mount_source(target.host, windows)}:/target/{target.name}:{ro}",
        f"--volume={mount_source(worker_dir, windows)}:{WORKER_MOUNT}:{ro}",
        "--workdir=/tmp",
        "--env=HOME=/tmp",
        f"--env=JAVA_TOOL_OPTIONS=-Xmx{limits.java_heap} -Duser.home=/tmp -Djava.io.tmpdir=/tmp",
        "--env=DOTNET_CLI_TELEMETRY_OPTOUT=1",
        "--env=PYTHONDONTWRITEBYTECODE=1",
        image,
        "python3", "-I", "-c", WORKER_START,
    )


# --------------------------------------------------------------------------- #
# The worker process for writers: a byte stream on stdout
# --------------------------------------------------------------------------- #


class StreamWorker(Protocol):
    @property
    def source(self) -> ByteSource: ...
    async def send(self, line: bytes) -> None: ...
    async def stop(self) -> None: ...
    def diagnostics(self) -> str: ...


class StreamSpawner(Protocol):
    async def spawn(self, argv: Sequence[str], env: Mapping[str, str]) -> StreamWorker: ...


ContainerRemover = Callable[[str, str, Mapping[str, str]], Awaitable[None]]


class _PodmanStream:
    def __init__(self, proc: asyncio.subprocess.Process, podman: str, name: str, env: Mapping[str, str]) -> None:
        self._proc = proc
        self._podman = podman
        self._name = name
        self._env = dict(env)
        self._stderr: collections.deque[str] = collections.deque(maxlen=40)
        self._drain = asyncio.create_task(self._read_stderr())

    async def _read_stderr(self) -> None:
        assert self._proc.stderr is not None
        while line := await self._proc.stderr.readline():
            self._stderr.append(line.decode("utf-8", errors="replace").rstrip()[:300])

    @property
    def source(self) -> ByteSource:
        assert self._proc.stdout is not None
        return self._proc.stdout

    async def send(self, line: bytes) -> None:
        assert self._proc.stdin is not None
        self._proc.stdin.write(line)
        await self._proc.stdin.drain()
        self._proc.stdin.close()

    def diagnostics(self) -> str:
        return " | ".join(list(self._stderr)[-3:]) or "no output"

    async def stop(self) -> None:
        if self._proc.returncode is None:
            self._proc.kill()
            await self._proc.wait()
        await remove_container(self._podman, self._name, self._env)
        self._drain.cancel()


class PodmanStreamSpawner:
    async def spawn(self, argv: Sequence[str], env: Mapping[str, str]) -> StreamWorker:
        name = next((a.split("=", 1)[1] for a in argv if a.startswith("--name=")), "")
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                env=dict(env), limit=64 * 1024,  # the stream reader's own cap on a header line is checked again
            )
        except OSError as exc:
            raise SandboxUnavailableError(f"cannot execute podman: {type(exc).__name__}") from exc
        return _PodmanStream(proc, argv[0], name, env)


# --------------------------------------------------------------------------- #
# The backend
# --------------------------------------------------------------------------- #


def _quote(text: str | None) -> str:
    return json.dumps((text or "unknown failure")[:300])


class ManagedBackend:
    def __init__(
        self,
        settings: ManagedSettings,
        *,
        environ: Mapping[str, str] | None = None,
        podman_path: str | None = None,
        spawner: WorkerSpawner | None = None,
        stream_spawner: StreamSpawner | None = None,
        launcher: ProcessLauncher | None = None,
        image_check: Callable[[str], list[str]] | None = None,
        geteuid: Callable[[], int] = getattr(os, "geteuid", lambda: 1),
        windows: bool = sys.platform == "win32",
        worker_dir: Path = WORKER_DIR,
        remove: ContainerRemover = remove_container,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._settings = settings
        self._env = forwarded_environment(os.environ if environ is None else environ)
        self._podman = podman_path or shutil.which("podman", path=self._env.get("PATH"))
        self._spawner: WorkerSpawner = spawner or PodmanWorkerSpawner(
            settings.limits.max_reply_bytes, what="managed-target sandbox"
        )
        self._streams: StreamSpawner = stream_spawner or PodmanStreamSpawner()
        self._launcher: ProcessLauncher = launcher or SubprocessLauncher()
        self._image_check = image_check or (lambda podman: ghidra_image.check_image(ghidra_image.inspect_image(podman)))
        self._geteuid = geteuid
        self._windows = windows
        self._worker_dir = worker_dir
        self._remove = remove
        self._clock = clock
        self._ready = False
        self._problems: tuple[str, ...] = ()
        # read-only answers: (capability, file state, arguments) -> the records and the size of the reply they came in
        self._cache: collections.OrderedDict[str, tuple[list[JsonValue], int]] = collections.OrderedDict()
        self._states: dict[str, str] = {}
        self._generation = 0

    @property
    def kind(self) -> BackendKind:
        return BackendKind.MANAGED

    def diagnostics(self) -> tuple[str, ...]:
        return self._problems

    async def start(self) -> None:
        if self._ready:
            return
        self._problems = tuple(await sandbox_problems(
            self._podman, geteuid=self._geteuid, windows=self._windows, launcher=self._launcher, env=self._env,
            image_check=self._image_check,
        ))
        self._ready = not self._problems

    async def aclose(self) -> None:
        self._cache.clear()

    def supports(self, capability: Capability) -> bool:
        if capability in WRITE_CAPABILITIES and self._settings.extract_dir is None:
            return False
        return self._ready and capability in MANAGED_CAPABILITIES

    def timeout_for(self, capability: Capability) -> float:
        return self._settings.limits.extract.max_seconds + DEADLINE_MARGIN_S

    async def execute(self, call: BackendCall) -> BackendResult:
        await self.start()
        args, path = call.args, call.resolved_path
        if not self.supports(call.capability) or not isinstance(args, MANAGED_ARGS):
            raise UnsupportedOperationError(f"managed targets cannot {call.capability.value}")
        if path is None:
            raise BackendError("managed targets need a resolved input path")
        wire: dict[str, JsonValue] = {}
        if isinstance(args, WasmTextArgs):
            wire["mode"] = args.mode
        if call.capability in WRITE_CAPABILITIES:
            if not isinstance(args, MANAGED_WRITE_ARGS):
                raise UnsupportedOperationError(f"managed targets cannot {call.capability.value}")
            items = await self._extract(call.capability, path, wire, args.limit)
            return BackendResult(items=tuple(items), next_offset=None, generation=0)
        if not isinstance(args, MANAGED_READ_ARGS):
            raise UnsupportedOperationError(f"managed targets cannot {call.capability.value}")
        items = await self._reader_items(call, path, wire)
        page = items[call.offset: call.offset + args.limit + 1]
        return window(page, args.limit, call.offset, self._generation)

    # ---- read-only: one JSON line back, as triage ----------------------------------------------

    async def _reader_items(self, call: BackendCall, path: Path, wire: dict[str, JsonValue]) -> list[BackendItem]:
        info = path.stat()  # metadata only; the file is read inside the sandbox
        identity = json.dumps([call.capability.value, str(path), wire], sort_keys=True)
        state = json.dumps([info.st_size, info.st_mtime_ns])
        key = identity + state
        cached = self._cache.get(key)
        if cached is None:
            if self._states.get(identity, state) != state:
                self._generation += 1  # a cursor into the old result must not page the new one
            self._states[identity] = state
            cached = await self._ask(call.capability, path, wire)
            self._cache[key] = cached
            while self._cache and (len(self._cache) > _CACHE_ENTRIES
                                   or sum(size for _, size in self._cache.values()) > _CACHE_MAX_BYTES):
                self._cache.popitem(last=False)
        else:
            self._cache.move_to_end(key)
        return [json_item(record, i, "artifact") for i, record in enumerate(cached[0])]

    async def _ask(self, capability: Capability, path: Path, wire: dict[str, JsonValue]) -> tuple[list[JsonValue], int]:
        if self._podman is None:
            raise BackendError("podman is not installed")
        target = TargetFile(path, container_name(path, set(), 0))
        argv = self._argv(target)
        line = json.dumps({"id": 1, "op": capability.value, "args": {"name": target.name, **wire}}).encode() + b"\n"
        worker = await self._spawner.spawn(argv, self._env)
        try:
            raw = await worker.request(line, self.timeout_for(capability) - DEADLINE_MARGIN_S)
        finally:
            await worker.stop()
        try:
            reply = WorkerReply.model_validate_json(raw)
        except ValidationError as exc:
            raise BackendError(f"the sandbox sent a malformed reply to {capability.value}") from exc
        if reply.id != 1:
            raise BackendError("the sandbox answered a different request")
        if not reply.ok:  # the tool's own message, often about the hostile file it read: quoted, never trusted
            raise BackendError(f"{capability.value} failed; the tool said (untrusted): {_quote(reply.error)}")
        records = reply.records or []
        if len(records) > MAX_READ_RECORDS + 1:
            raise BackendError("the sandbox sent more records than allowed")
        return [cast(JsonValue, managed_worker.cap_record(r)) for r in records], len(raw)

    # ---- writers: a framed byte stream into a new job folder -----------------------------------

    def _argv(self, target: TargetFile) -> tuple[str, ...]:
        assert self._podman is not None
        return build_managed_argv(
            podman=self._podman, image=self._settings.image, name=f"rea-mg-{secrets.token_hex(4)}", target=target,
            worker_dir=self._worker_dir, limits=self._settings.limits, windows=self._windows,
        )

    async def _extract(
        self, capability: Capability, path: Path, wire: dict[str, JsonValue], rows: int
    ) -> list[BackendItem]:
        extract_dir = self._settings.extract_dir
        if self._podman is None or extract_dir is None:
            raise BackendError("podman is not installed or REA_EXTRACT_DIR is not set")
        target = TargetFile(path, container_name(path, set(), 0))
        argv = self._argv(target)
        name = next(a.split("=", 1)[1] for a in argv if a.startswith("--name="))
        limits = self._settings.limits.extract
        request = json.dumps({
            "id": 1, "op": capability.value,
            "args": {"name": target.name, "max_files": limits.max_files, "max_bytes": limits.max_bytes,
                     "max_file_bytes": limits.max_file_bytes, "max_seconds": limits.max_seconds, **wire},
        }).encode() + b"\n"
        try:
            job = JobFolder.create(extract_dir, capability.value)
        except (OSError, UnsafePathError) as exc:
            raise BackendError(f"cannot create a job folder under {EXTRACT_ENV}: {type(exc).__name__}") from exc
        worker: StreamWorker | None = None
        try:
            worker = await self._streams.spawn(argv, self._env)
            await worker.send(request)
            if self._clock is None:
                outcome = await read_job_stream(worker.source, job, limits)
            else:
                outcome = await read_job_stream(worker.source, job, limits, self._clock)
        except BaseException as exc:  # includes a cancel: nothing is left behind, folder or container
            job.discard()
            if worker is None:  # cancelled or failed while starting: the container may exist without us holding it
                await self._remove(self._podman, name, self._env)
            if isinstance(exc, (UnsafePathError, StreamError)):
                said = worker.diagnostics() if worker is not None else "no output"
                raise BackendError(
                    f"the sandbox sent a bad stream for {capability.value} ({type(exc).__name__}); nothing was kept; "
                    f"its output (untrusted): {_quote(said)}"
                ) from exc
            raise
        finally:
            if worker is not None:
                await worker.stop()
        if not outcome.ok:
            job.discard()
            raise BackendError(f"{capability.value} failed; the tool said (untrusted): {_quote(outcome.error)}")
        try:
            job.finish(outcome.truncated, outcome.input_sha256)
        except BaseException:
            job.discard()
            raise
        return _items(job, outcome, rows)


def _items(job: JobFolder, outcome: StreamOutcome, rows: int) -> list[BackendItem]:
    """The job, then the first ``rows`` manifest rows. The whole manifest is in the job's ``manifest.json``."""
    truncated = outcome.truncated.to_json() if outcome.truncated is not None else None
    record: dict[str, JsonValue] = {
        "kind": "job",
        "job": str(job.root),
        "files_dir": str(job.files),
        "manifest": str(job.manifest_path),
        "files": len(job.entries),
        "bytes": sum(e.size for e in job.entries),
        "refused": job.refused_count,
        "rows_shown": min(rows, len(job.entries)),
        "truncated": truncated,
        "input_sha256": outcome.input_sha256,
        "input_sha256_from": "the sandbox worker (the server never opens the target)",
        "read_with": "source_read / source_outline, target {kind: file, path: <files_dir>/<path>}; "
                     "every file is listed in manifest, one per line",
    }
    # The folder is on the analyst's machine (host channel); the names inside came from the target (artifact channel).
    items = [BackendItem(label="job", text=json.dumps(record, separators=(",", ":"), ensure_ascii=False), channel="host")]
    items += [json_item(cast(JsonValue, e.to_json()), i, "artifact") for i, e in enumerate(job.entries[:rows])]
    if outcome.truncated is not None:
        items.append(json_item(cast(JsonValue, outcome.truncated.to_json()), 0, "host"))
    return items
