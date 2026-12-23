"""Headless Ghidra in the rootless Podman sandbox (Phase 9).

The server never opens a target file. ``open_database`` starts one container per database::

    podman run --rm -i --network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges
      --memory=3g --memory-swap=3g --cpus=2 --pids-limit=512 --pull=never --user=65534:65534
      --tmpfs=/tmp:... noexec --tmpfs=/project:... noexec
      --volume=<target>:/target/<name>:ro ... --volume=<worker>:/opt/rea/ghidra_worker:ro
      localhost/rea-sandbox:1 python3 -I -c <start the worker>

Inside, the worker (``rea_mcp.ghidra_worker``) imports the targets into a Ghidra project on a tmpfs and answers JSON
lines on stdin/stdout, its only channel: no socket, no network, no writable host folder. Edits change that
project only. ``save_database`` asks the worker for the patched file over the same pipe and writes it as a new file
in the operator's output folder; it never writes over anything, so the original cannot be replaced.

A folder given to ``open_database`` is a batch: every regular, visible file directly in it (at most
``REA_BATCH_MAX_FILES`` files and ``REA_BATCH_MAX_MB`` megabytes together) is mounted read-only and analysed in one
project, with each EXE's imports linked to the DLLs beside it. Links, junctions, hidden files and folders are
skipped and listed in the result. Database ids are ``gh-<hex>`` for the first program and ``gh-<hex>:<n>`` for the
others.

Off unless the operator sets ``REA_GHIDRA_HEADLESS=on``. The image must be the one ``rea_mcp.ghidra_image`` builds
from the pinned inputs; the backend checks its labels before it offers anything.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import collections
import hashlib
import json
import os
import re
import secrets
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePath
from typing import Final, Literal, Protocol

from pydantic import BaseModel, ConfigDict, JsonValue, ValidationError

from rea_mcp import ghidra_image, ghidra_worker
from rea_mcp.adapters.base import Addr, Sem, json_item, safe_label, semantic_args
from rea_mcp.adapters.podman_runner import (
    end_program,
    removal_pauses,
    ProcessLauncher,
    SubprocessLauncher,
    check_podman_machine,
    forwarded_environment,
    machine_path,
)
from rea_mcp.core.cleanup import to_the_end
from rea_mcp.core.fsafe import open_nofollow
from rea_mcp.core.models import (
    BackendItem,
    BackendKind,
    BackendResult,
    Capability,
    FindBytesArgs,
    OpenDatabaseArgs,
    PagedListArgs,
    PatchAsmArgs,
    PatchBytesArgs,
    SaveDatabaseArgs,
    SearchArgs,
    SignatureMatchArgs,
    SecurityTier,
    SetCommentArgs,
)
from rea_mcp.core.paging import GenerationCounter, window
from rea_mcp.core.programs import find_program
from rea_mcp.core.progress import stage
from rea_mcp.core.router import (
    BackendCall,
    BackendError,
    RefusedError,
    SandboxUnavailableError,
    UnsupportedOperationError,
)
from rea_mcp.core.models import ErrorCategory
from rea_mcp.core.security import tier_of

ENABLE_ENV: Final = "REA_GHIDRA_HEADLESS"
OUTPUT_DIR_ENV: Final = "REA_GHIDRA_OUTPUT_DIR"
BATCH_FILES_ENV: Final = "REA_BATCH_MAX_FILES"
BATCH_MB_ENV: Final = "REA_BATCH_MAX_MB"
SETTINGS_ENV: Final = frozenset({ENABLE_ENV, OUTPUT_DIR_ENV, BATCH_FILES_ENV, BATCH_MB_ENV})

WORKER_DIR: Final = Path(ghidra_worker.__file__).resolve().parent
WORKER_MOUNT: Final = "/opt/rea/ghidra_worker"
WORKER_START: Final = (
    "import sys; sys.path.insert(0, '/opt/rea'); import runpy; "
    "runpy.run_module('ghidra_worker', run_name='__main__', alter_sys=True)"
)
_SAFE_NAME: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.+()-]{0,127}$")
_MOUNT_SOURCE: Final = re.compile(r"^/[^\x00-\x1f:,]{1,1024}$")
_DB_ID: Final = re.compile(r"^(gh-[0-9a-f]{8})(?::(\d{1,3}))?$")  # program index < BATCH_FILES_CEILING
_EXPORT_MAX_BYTES: Final = 512 << 20

READS: Final[frozenset[Capability]] = frozenset({
    Capability.LIST_DATABASES, Capability.DECOMPILE, Capability.DISASM, Capability.XREFS_TO, Capability.XREFS_FROM,
    Capability.CALLEES, Capability.BASIC_BLOCKS, Capability.STACK_FRAME, Capability.FUNCTION_INFO,
    Capability.LIST_FUNCTIONS, Capability.LIST_GLOBALS, Capability.LIST_SEGMENTS, Capability.LIST_IMPORTS,
    Capability.LIST_EXPORTS, Capability.LIST_STRINGS, Capability.LIST_NAMESPACES, Capability.SEARCH_FUNCTIONS,
    Capability.FIND_REGEX, Capability.FIND_BYTES, Capability.GET_BYTES, Capability.CALLGRAPH, Capability.READ_STRUCT,
    Capability.SIGNATURE_MATCH,
})
EDITS: Final[frozenset[Capability]] = frozenset({
    Capability.OPEN_DATABASE, Capability.CLOSE_DATABASE, Capability.RENAME_SYMBOL, Capability.RENAME_VARIABLE,
    Capability.SET_COMMENT, Capability.SET_TYPE, Capability.SET_FUNCTION_PROTOTYPE, Capability.SET_VARIABLE_TYPE,
    Capability.DECLARE_TYPE, Capability.ADD_BOOKMARK, Capability.DEFINE_FUNCTION, Capability.DEFINE_CODE,
    Capability.UNDEFINE, Capability.DECLARE_STACK_VAR, Capability.DELETE_STACK_VAR,
})
PRIVILEGED: Final[frozenset[Capability]] = frozenset({
    Capability.PATCH_BYTES, Capability.PATCH_ASM, Capability.SAVE_DATABASE,
})
SUPPORTED: Final = READS | EDITS | PRIVILEGED
DEADLINE_MARGIN_S: Final = 30.0  # the router waits this much longer than the sandbox, so the sandbox's own timeout fires first


class SettingsError(ValueError):
    """A sandbox setting (``REA_GHIDRA_*``, ``REA_BATCH_*``, ``REA_YARA_RULES``) is unusable."""


@dataclass(frozen=True, slots=True)
class HeadlessLimits:
    memory: str = "3g"
    cpus: str = "2"
    pids: int = 512
    tmp_size: str = "256m"
    project_size: str = "1g"
    java_heap: str = "1800m"
    max_reply_bytes: int = 16 << 20
    open_timeout_s: float = 1_800.0
    call_timeout_s: float = 300.0


@dataclass(frozen=True, slots=True)
class HeadlessSettings:
    output_dir: Path
    batch_max_files: int = 50
    batch_max_bytes: int = 500 * 1_000_000
    image: str = ghidra_image.IMAGE
    limits: HeadlessLimits = field(default_factory=HeadlessLimits)

    @staticmethod
    def enabled(env: Mapping[str, str]) -> bool:
        return env.get(ENABLE_ENV, "").strip().lower() == "on"

    @classmethod
    def from_environ(cls, env: Mapping[str, str]) -> HeadlessSettings:
        value = env.get(ENABLE_ENV, "").strip().lower()
        if value not in {"", "on", "off"}:
            raise SettingsError(f"{ENABLE_ENV}: use on or off")
        output = env.get(OUTPUT_DIR_ENV, "").strip()
        output_dir = Path(output) if output else Path.home() / ".rea-mcp" / "ghidra-exports"
        if output and not output_dir.is_absolute():
            raise SettingsError(f"{OUTPUT_DIR_ENV}: must be an absolute path")
        return cls(
            output_dir=output_dir,
            batch_max_files=_positive(env, BATCH_FILES_ENV, 50, ghidra_worker.BATCH_FILES_CEILING),
            batch_max_bytes=_positive(env, BATCH_MB_ENV, 500, 100_000) * 1_000_000,
        )


def _positive(env: Mapping[str, str], name: str, default: int, ceiling: int) -> int:
    raw = env.get(name, "").strip()
    if not raw:
        return default
    if not (raw.isascii() and raw.isdigit() and len(raw) < 20) or not 0 < int(raw) <= ceiling:
        raise SettingsError(f"{name}: use a whole number from 1 to {ceiling}")
    return int(raw)


# --------------------------------------------------------------------------- #
# Which files a database gets
# --------------------------------------------------------------------------- #


@dataclass(frozen=True, slots=True)
class TargetFile:
    host: PurePath
    name: str  # its name under /target inside the container


@dataclass(frozen=True, slots=True)
class Selection:
    files: tuple[TargetFile, ...]
    skipped: tuple[tuple[str, str], ...]  # (entry name, reason)


def container_name(path: Path, taken: set[str], index: int) -> str:
    name = path.name if _SAFE_NAME.fullmatch(path.name) else f"file{index}.bin"
    while name.lower() in taken:
        name = f"_{name}"
    taken.add(name.lower())
    return name


def select_targets(path: Path, settings: HeadlessSettings) -> Selection:
    """The files to mount. A folder is a batch, checked against the limits before anything starts.

    Only the folder listing and each entry's metadata are read here; no target file is opened by the server.
    """
    if not path.is_dir():
        return Selection((TargetFile(path, container_name(path, set(), 0)),), ())
    root = path.resolve()
    chosen: list[Path] = []
    skipped: list[tuple[str, str]] = []
    for entry in sorted(root.iterdir(), key=lambda p: p.name.lower()):
        if entry.name.startswith("."):
            skipped.append((entry.name, "hidden"))
        elif entry.is_symlink() or entry.is_junction():
            skipped.append((entry.name, "link"))
        elif entry.is_dir():
            skipped.append((entry.name, "folder (batches are not recursive)"))
        elif not entry.is_file():
            skipped.append((entry.name, "not a regular file"))
        elif entry.resolve().parent != root:
            skipped.append((entry.name, "outside the folder"))
        else:
            chosen.append(entry)
    if not chosen:
        raise RefusedError(ErrorCategory.INVALID_REQUEST, "the folder has no regular files to analyse")
    if len(chosen) > settings.batch_max_files:
        raise RefusedError(
            ErrorCategory.INVALID_REQUEST,
            f"batch refused: {len(chosen)} files, the limit is {settings.batch_max_files} ({BATCH_FILES_ENV})",
        )
    total = sum(entry.stat().st_size for entry in chosen)
    if total > settings.batch_max_bytes:
        raise RefusedError(
            ErrorCategory.INVALID_REQUEST,
            f"batch refused: {total // 1_000_000} MB, the limit is {settings.batch_max_bytes // 1_000_000} MB "
            f"({BATCH_MB_ENV})",
        )
    chosen.sort(key=lambda p: (p.suffix.lower() != ".exe", p.name.lower()))  # the first EXE is the primary
    taken: set[str] = set()
    files = tuple(TargetFile(p, container_name(p, taken, i)) for i, p in enumerate(chosen))
    return Selection(files, tuple(skipped))


# --------------------------------------------------------------------------- #
# The container command
# --------------------------------------------------------------------------- #


def sandbox_locks(*, memory: str, cpus: str, pids: int, tmp_size: str) -> tuple[str, ...]:
    """The locks every sandbox container gets (headless Ghidra and triage): one place to harden them."""
    return (
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        f"--memory={memory}", f"--memory-swap={memory}", f"--cpus={cpus}",
        f"--pids-limit={pids}",
        "--pull=never",
        "--user=65534:65534",
        f"--tmpfs=/tmp:rw,noexec,nosuid,nodev,size={tmp_size}",
    )


async def sandbox_problems(
    podman: str | None,
    *,
    geteuid: Callable[[], int],
    windows: bool,
    launcher: ProcessLauncher,
    env: Mapping[str, str],
    image_check: Callable[[str], list[str]],
) -> list[str]:
    """Why the sandbox cannot run (no podman, root, no local rootless machine, wrong image); empty when it can."""
    if podman is None:
        return ["podman is not installed"]
    if geteuid() == 0:
        return ["refusing to run as root: rootless podman is required"]
    if windows:
        try:
            await check_podman_machine(launcher, podman, env)
        except SandboxUnavailableError as exc:
            return [exc.message]
    return await asyncio.to_thread(image_check, podman)


def mount_source(path: PurePath, windows: bool) -> str:
    source = machine_path(path, windows=windows)
    if not _MOUNT_SOURCE.fullmatch(source):
        raise SandboxUnavailableError("a path to mount contains characters podman cannot take safely (':' or ',')")
    return source


def build_worker_argv(
    *,
    podman: str,
    image: str,
    name: str,
    targets: Sequence[TargetFile],
    worker_dir: PurePath,
    limits: HeadlessLimits,
    windows: bool,
) -> tuple[str, ...]:
    """Every flag of the sandbox, in one place (the tests check each one)."""
    ro = "ro" if windows else "ro,Z"  # a Windows drive mount cannot be SELinux-relabelled
    volumes = [f"--volume={mount_source(t.host, windows)}:/target/{t.name}:{ro}" for t in targets]
    volumes.append(f"--volume={mount_source(worker_dir, windows)}:{WORKER_MOUNT}:{ro}")
    return (
        podman, "run", "--rm", "-i", f"--name={name}",
        *sandbox_locks(memory=limits.memory, cpus=limits.cpus, pids=limits.pids, tmp_size=limits.tmp_size),
        f"--tmpfs=/project:rw,noexec,nosuid,nodev,size={limits.project_size}",
        *volumes,
        "--workdir=/tmp",
        "--env=HOME=/tmp",
        f"--env=JAVA_TOOL_OPTIONS=-Duser.home=/tmp -Djava.io.tmpdir=/tmp -Xmx{limits.java_heap}",
        "--env=PYTHONDONTWRITEBYTECODE=1",
        image,
        "python3", "-I", "-c", WORKER_START,
    )


# --------------------------------------------------------------------------- #
# The worker process
# --------------------------------------------------------------------------- #


class WorkerProcess(Protocol):
    async def request(self, line: bytes, timeout_s: float) -> bytes: ...
    async def stop(self) -> None: ...
    def diagnostics(self) -> str: ...


class WorkerSpawner(Protocol):
    async def spawn(self, argv: Sequence[str], env: Mapping[str, str]) -> WorkerProcess: ...


async def remove_container(podman: str, name: str, env: Mapping[str, str], *, may_still_appear: bool = False) -> None:
    """``podman rm -f`` of a sandbox container, whether or not it exists; never raises (shared by every sandbox backend).

    ``may_still_appear``: its ``podman run`` was stopped before the container answered. Podman's service may still be
    making the container, so one removal could come too early: it is asked for again after each pause.
    """
    for pause in removal_pauses(may_still_appear):
        await asyncio.sleep(pause)
        try:
            remover = await asyncio.create_subprocess_exec(
                podman, "rm", "-f", "-t", "0", name,
                stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL, env=dict(env),
            )
            async with asyncio.timeout(15):
                await remover.wait()
        except (OSError, TimeoutError):
            pass


async def start_container(argv: Sequence[str], env: Mapping[str, str], limit: int) -> asyncio.subprocess.Process:
    """Run ``podman run ... --name=<name> ...``. A cancel while it starts removes the container it may have asked for."""
    try:
        return await asyncio.create_subprocess_exec(
            *argv,
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            env=dict(env), limit=limit,
        )
    except OSError as exc:
        raise SandboxUnavailableError(f"cannot execute podman: {type(exc).__name__}") from exc
    except asyncio.CancelledError:
        await to_the_end(remove_container(argv[0], _name_in(argv), env, may_still_appear=True))
        raise


def _name_in(argv: Sequence[str]) -> str:
    return next((a.split("=", 1)[1] for a in argv if a.startswith("--name=")), "")


class PodmanContainer:
    """One ``podman run`` process and the container it stands for: its stderr, and how both are ended."""

    def __init__(self, proc: asyncio.subprocess.Process, argv: Sequence[str], env: Mapping[str, str]) -> None:
        self._proc = proc
        self._podman = argv[0]
        self._name = _name_in(argv)
        self._env = dict(env)
        self._answered = False  # the container said something, so it exists: one removal is enough
        self._stderr: collections.deque[str] = collections.deque(maxlen=40)
        self._drain = asyncio.create_task(self._read_stderr())
        self._stopping: asyncio.Task[None] | None = None

    async def _read_stderr(self) -> None:
        assert self._proc.stderr is not None
        while line := await self._proc.stderr.readline():
            self._stderr.append(line.decode("utf-8", errors="replace").rstrip()[:300])

    def diagnostics(self) -> str:
        return " | ".join(list(self._stderr)[-3:]) or "no output"

    async def stop(self) -> None:
        """Safe to call again, from another task too: there is one removal, and every caller waits for its end."""
        if self._stopping is None:
            self._stopping = asyncio.create_task(self._stop())
        await to_the_end(self._stopping)

    async def _stop(self) -> None:
        cut_off = self._proc.returncode is None
        await end_program(self._proc)
        # --rm removes it on exit; make sure even if killed
        await remove_container(self._podman, self._name, self._env, may_still_appear=cut_off and not self._answered)
        self._drain.cancel()


class _PodmanWorker(PodmanContainer):
    def __init__(self, proc: asyncio.subprocess.Process, argv: Sequence[str], env: Mapping[str, str], what: str) -> None:
        super().__init__(proc, argv, env)
        self._what = what  # how errors name it: "Ghidra sandbox" or "triage sandbox"
        self._dead = False  # set once a request was cut off: the pipe may hold a late reply, so it is never read again

    def _said(self) -> str:
        """The container's last output: tools print text from the file they read, so it is quoted, never trusted."""
        return "; its output (untrusted): " + json.dumps(self.diagnostics())

    async def request(self, line: bytes, timeout_s: float) -> bytes:
        assert self._proc.stdin is not None and self._proc.stdout is not None
        if self._dead:
            raise BackendError(f"the {self._what} was stopped after a request was cut off")
        if self._proc.returncode is not None:
            raise BackendError(f"the {self._what} has exited" + self._said())
        try:
            async with asyncio.timeout(timeout_s):
                self._proc.stdin.write(line)
                await self._proc.stdin.drain()
                reply = await self._proc.stdout.readline()
        except asyncio.CancelledError:  # cut off from outside: the client's cancel, or the router's deadline
            self._dead = True
            await self.stop()
            raise
        except TimeoutError as exc:
            await self.stop()
            raise BackendError(f"the {self._what} did not answer in time; it was stopped", retryable=True) from exc
        except (ConnectionError, ValueError, asyncio.LimitOverrunError) as exc:  # ValueError: reply over the limit
            await self.stop()
            raise BackendError(f"the {self._what} pipe failed ({type(exc).__name__}); it was stopped") from exc
        if not reply:
            await asyncio.sleep(0.2)  # let the last stderr lines arrive
            raise BackendError(f"the {self._what} closed its pipe" + self._said())
        self._answered = True
        return reply


class PodmanWorkerSpawner:
    def __init__(self, max_reply_bytes: int, *, what: str = "Ghidra sandbox") -> None:
        self._limit = max_reply_bytes
        self._what = what

    async def spawn(self, argv: Sequence[str], env: Mapping[str, str]) -> WorkerProcess:
        return _PodmanWorker(await start_container(argv, env, self._limit), argv, env, self._what)


# --------------------------------------------------------------------------- #
# Replies from the worker: untrusted (the worker parsed attacker-controlled bytes)
# --------------------------------------------------------------------------- #


class WorkerReply(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    id: int
    ok: bool
    records: list[dict[str, JsonValue]] | None = None
    text: str | None = None
    kind: Literal["error", "not_found", "unsupported", "original_changed"] | None = None
    error: str | None = None


@dataclass
class _Program:
    index: int
    name: str
    summary: dict[str, JsonValue]


@dataclass
class _Database:
    base_id: str
    worker: WorkerProcess
    programs: list[_Program]
    source: str  # the host path it was opened from (host channel only)
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    next_id: int = 1
    exports: int = 0


# --------------------------------------------------------------------------- #
# The backend
# --------------------------------------------------------------------------- #


class GhidraHeadlessBackend:
    def __init__(
        self,
        settings: HeadlessSettings,
        *,
        environ: Mapping[str, str] | None = None,
        podman_path: str | None = None,
        spawner: WorkerSpawner | None = None,
        launcher: ProcessLauncher | None = None,
        image_check: Callable[[str], list[str]] | None = None,
        geteuid: Callable[[], int] = getattr(os, "geteuid", lambda: 1),
        windows: bool = sys.platform == "win32",
        worker_dir: Path = WORKER_DIR,
    ) -> None:
        self._settings = settings
        self._env = forwarded_environment(os.environ if environ is None else environ)
        self._podman = podman_path or find_program("podman", self._env.get("PATH"))
        self._spawner: WorkerSpawner = spawner or PodmanWorkerSpawner(settings.limits.max_reply_bytes)
        self._launcher: ProcessLauncher = launcher or SubprocessLauncher()
        self._image_check = image_check or (lambda podman: ghidra_image.check_image(ghidra_image.inspect_image(podman)))
        self._geteuid = geteuid
        self._windows = windows
        self._worker_dir = worker_dir
        self._ready = False
        self._problems: tuple[str, ...] = ()
        self._databases: dict[str, _Database] = {}
        self._gen = GenerationCounter()
        self._start_lock = asyncio.Lock()

    @property
    def kind(self) -> BackendKind:
        return BackendKind.GHIDRA_HEADLESS

    def diagnostics(self) -> tuple[str, ...]:
        return self._problems

    async def start(self) -> None:
        """Check podman, the machine and the image once; until all pass, nothing is offered."""
        async with self._start_lock:
            if self._ready:
                return
            problems = await sandbox_problems(
                self._podman, geteuid=self._geteuid, windows=self._windows, launcher=self._launcher, env=self._env,
                image_check=self._image_check,
            )
            self._problems = tuple(problems)
            self._ready = not problems

    async def aclose(self) -> None:
        databases = list(self._databases.values())
        self._databases.clear()
        await asyncio.gather(*(d.worker.stop() for d in databases))  # together: a client gives a closing server little time

    def supports(self, capability: Capability) -> bool:
        return self._ready and capability in SUPPORTED

    def timeout_for(self, capability: Capability) -> float:
        """The router's deadline: above the sandbox's own, so the sandbox times out (and is stopped) first.
        A save is several chunked calls, so it gets the long deadline, as an open does."""
        limits = self._settings.limits
        long = capability in (Capability.OPEN_DATABASE, Capability.SAVE_DATABASE)
        return (limits.open_timeout_s if long else limits.call_timeout_s) + DEADLINE_MARGIN_S

    async def execute(self, call: BackendCall) -> BackendResult:
        await self.start()
        if not self.supports(call.capability):
            raise UnsupportedOperationError(f"headless Ghidra cannot {call.capability.value}")
        capability = call.capability
        if capability is Capability.OPEN_DATABASE:
            return await self._open(call)
        if capability is Capability.LIST_DATABASES:
            return self._list()
        if capability is Capability.CLOSE_DATABASE:
            return await self._close(call.database)
        database, program = self._resolve(call.database)
        async with database.lock:
            if capability is Capability.SAVE_DATABASE:
                result = await self._save(database, program, call)
            else:
                result = await self._forward(database, program, call)
        if tier_of(capability) is not SecurityTier.READ_ONLY:
            self._gen.bump()
            result = result.model_copy(update={"generation": self._gen.value})
        return result

    # ---- lifecycle -----------------------------------------------------------

    async def _open(self, call: BackendCall) -> BackendResult:
        if not isinstance(call.args, OpenDatabaseArgs) or call.resolved_path is None or self._podman is None:
            raise BackendError("open_database needs a resolved input path")
        selection = await asyncio.to_thread(select_targets, call.resolved_path, self._settings)
        base_id = f"gh-{secrets.token_hex(4)}"
        argv = build_worker_argv(
            podman=self._podman, image=self._settings.image, name=f"rea-{base_id}", targets=selection.files,
            worker_dir=self._worker_dir, limits=self._settings.limits, windows=self._windows,
        )
        async with stage("starting the Ghidra sandbox"):
            worker = await self._spawner.spawn(argv, self._env)
            database = _Database(base_id, worker, [], str(call.resolved_path))
            try:
                await self._ask(database, "hello", {}, self._settings.limits.call_timeout_s)
            except BaseException:
                await worker.stop()
                raise
        try:
            async with stage("Ghidra is reading and analysing the file" if call.args.run_auto_analysis else "Ghidra is reading the file"):
                reply = await self._ask(
                    database, "open",
                    {"paths": [f"/target/{f.name}" for f in selection.files], "analyze": call.args.run_auto_analysis},
                    self._settings.limits.open_timeout_s,
                )
        except BaseException:
            await worker.stop()
            raise
        for record in reply.records or []:
            index = record.get("index")
            name = record.get("name")
            if not isinstance(index, int) or isinstance(index, bool) or not isinstance(name, str):
                await worker.stop()
                raise BackendError("the Ghidra sandbox sent a malformed program list")
            database.programs.append(_Program(index, name, record))
        if not database.programs:
            await worker.stop()
            raise BackendError("Ghidra imported nothing from the input")
        self._databases[base_id] = database
        self._gen.bump()
        items = [self._program_item(database, p) for p in database.programs]
        if selection.skipped:
            skipped = [{"name": n, "reason": r} for n, r in selection.skipped]
            items.append(BackendItem(label="skipped", text=json.dumps({"skipped": skipped}), channel="host"))
        return BackendResult(items=tuple(items), next_offset=None, generation=self._gen.value)

    @staticmethod
    def _db_id(database: _Database, program: _Program) -> str:
        return database.base_id if program.index == 0 else f"{database.base_id}:{program.index}"

    def _program_item(self, database: _Database, program: _Program) -> BackendItem:
        body = {"database": self._db_id(database, program), **program.summary}
        return BackendItem(label=self._db_id(database, program), text=json.dumps(body), channel="host")

    def _list(self) -> BackendResult:
        items = [self._program_item(d, p) for d in self._databases.values() for p in d.programs]
        return BackendResult(items=tuple(items), next_offset=None, generation=self._gen.value)

    async def _close(self, database_id: str | None) -> BackendResult:
        database, _ = self._resolve(database_id)
        async with database.lock:
            try:
                await self._ask(database, "close", {}, self._settings.limits.call_timeout_s)
            finally:
                await database.worker.stop()
                self._databases.pop(database.base_id, None)
        self._gen.bump()
        return BackendResult(
            items=(BackendItem(label="closed", text=f"closed {database.base_id} (nothing was saved)", channel="host"),),
            next_offset=None, generation=self._gen.value,
        )

    def _resolve(self, database_id: str | None) -> tuple[_Database, _Program]:
        if database_id is None:
            if len(self._databases) != 1:
                raise RefusedError(
                    ErrorCategory.INVALID_REQUEST,
                    "no database is open (use open_database)" if not self._databases
                    else "several databases are open; pass database (see list_databases)",
                )
            only = next(iter(self._databases.values()))
            return only, only.programs[0]
        match = _DB_ID.fullmatch(database_id)
        found = self._databases.get(match.group(1)) if match else None
        if match is None or found is None:
            raise RefusedError(ErrorCategory.NOT_FOUND, "unknown database id (see list_databases)")
        index = int(match.group(2) or 0)
        if index >= len(found.programs):
            raise RefusedError(ErrorCategory.NOT_FOUND, "unknown program in that database (see list_databases)")
        return found, found.programs[index]

    # ---- requests ------------------------------------------------------------

    async def _discard(self, database: _Database) -> None:
        """Stop a sandbox whose pipe can no longer be trusted, and forget its database (and its batch programs)."""
        self._databases.pop(database.base_id, None)
        await database.worker.stop()

    async def _ask(self, database: _Database, op: str, args: Mapping[str, JsonValue], timeout_s: float) -> WorkerReply:
        request_id = database.next_id
        database.next_id += 1
        line = json.dumps({"id": request_id, "op": op, "args": dict(args)}, separators=(",", ":")).encode() + b"\n"
        try:
            raw = await database.worker.request(line, timeout_s)
        except asyncio.CancelledError:
            self._databases.pop(database.base_id, None)  # the worker stopped itself; see _PodmanWorker.request
            raise
        except BackendError as exc:
            await self._discard(database)
            raise BackendError(f"{exc.message}; the database was closed", retryable=exc.retryable) from exc
        try:
            reply = WorkerReply.model_validate_json(raw)
        except ValidationError as exc:
            await self._discard(database)
            raise BackendError("the Ghidra sandbox sent a malformed reply; the database was closed") from exc
        if reply.id != request_id:
            await self._discard(database)
            raise BackendError("the Ghidra sandbox answered out of order; the database was closed")
        if reply.ok:
            return reply
        message = (reply.error or "unknown failure")[:240]
        if reply.kind == "original_changed":
            await self._discard(database)
            raise BackendError("an original file changed while it was open; the database was closed: " + message)
        if reply.kind == "not_found":
            raise RefusedError(ErrorCategory.NOT_FOUND, message)
        if reply.kind == "unsupported":
            raise UnsupportedOperationError(message)
        raise BackendError(message)

    async def _forward(self, database: _Database, program: _Program, call: BackendCall) -> BackendResult:
        capability = call.capability
        args = call.args
        if isinstance(args, PatchBytesArgs):
            wire: dict[str, JsonValue] = {"address": args.address, "data": args.data}
        elif isinstance(args, PatchAsmArgs):
            wire = {"address": args.address, "asm": args.asm}
        else:
            wire = {key: _to_wire(value) for key, value in semantic_args(args, call.offset, None).items()}
        if isinstance(args, SetCommentArgs):
            wire["kind"] = args.kind  # which view the comment belongs to
        wire["program"] = program.index
        reply = await self._ask(database, capability.value, wire, self._settings.limits.call_timeout_s)
        items = _items(capability, reply)
        if isinstance(args, (PagedListArgs, SearchArgs, FindBytesArgs, SignatureMatchArgs)):
            return window(items, args.limit, call.offset, self._gen.value)
        return BackendResult(items=tuple(items), next_offset=None, generation=self._gen.value)

    async def _save(self, database: _Database, program: _Program, call: BackendCall) -> BackendResult:
        if not isinstance(call.args, SaveDatabaseArgs):
            raise BackendError("save_database needs its arguments")
        if call.args.path is not None:
            raise UnsupportedOperationError(
                f"headless Ghidra writes the patched copy only to its output folder ({OUTPUT_DIR_ENV}); leave path empty"
            )
        timeout = self._settings.limits.call_timeout_s
        reply = await self._ask(database, "export", {"program": program.index}, timeout)
        head = (reply.records or [{}])[0]
        size, digest, chunks = head.get("size"), head.get("sha256"), head.get("chunks")
        if not (isinstance(size, int) and isinstance(digest, str) and isinstance(chunks, int)) or not (
            0 < size <= _EXPORT_MAX_BYTES and 0 < chunks <= 1 + size // 1_000_000
        ):
            raise BackendError("the Ghidra sandbox described its export badly or it is too large")
        data = bytearray()
        for index in range(chunks):
            part = await self._ask(database, "export_chunk", {"index": index}, timeout)
            try:
                data += base64.b64decode(part.text or "", validate=True)
            except binascii.Error as exc:
                raise BackendError("the Ghidra sandbox sent a corrupt export chunk") from exc
            if len(data) > size:
                raise BackendError("the Ghidra sandbox sent more export data than it announced")
        if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
            raise BackendError("the exported copy does not match the size and hash the sandbox announced")
        database.exports += 1
        target = await asyncio.to_thread(self._write_export, program.name, database, bytes(data))
        body = {"saved_copy": str(target), "size": size, "sha256": digest, "original": "unchanged"}
        return BackendResult(
            items=(BackendItem(label="saved_copy", text=json.dumps(body), channel="host"),),
            next_offset=None, generation=self._gen.value,
        )

    def _write_export(self, program_name: str, database: _Database, data: bytes) -> Path:
        out = self._settings.output_dir
        out.mkdir(parents=True, exist_ok=True)
        stem = re.sub(r"[^A-Za-z0-9_.-]", "_", program_name)[:80] or "program"
        target = out / f"{stem}.{database.base_id}.patched-{database.exports}.bin"
        # A new file only (never replaces anything, the original included), not through a link, owner-only.
        fd = open_nofollow(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        return target


def _to_wire(value: Sem) -> JsonValue:
    if isinstance(value, Addr):
        return value.value
    if isinstance(value, tuple):
        return [a.value for a in value]
    return value


def _items(capability: Capability, reply: WorkerReply) -> list[BackendItem]:
    if capability is Capability.DECOMPILE and reply.records:
        record = reply.records[0]
        name, code = record.get("name"), record.get("code")
        if isinstance(name, str) and isinstance(code, str):
            return [BackendItem(label=safe_label(name), text=code)]
    if reply.records is not None:
        return [json_item(record, i, "artifact") for i, record in enumerate(reply.records)]
    return [BackendItem(label=capability.value, text=reply.text or "(empty)")]
