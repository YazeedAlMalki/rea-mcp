"""Triage in the rootless Podman sandbox (Phase 10): six file checks that need no disassembler.

The server never opens a target. Each call starts one throwaway container from the sandbox image::

    podman run --rm -i --network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges
      --memory=3g --memory-swap=3g --cpus=2 --pids-limit=256 --pull=never --user=65534:65534
      --tmpfs=/tmp:... noexec --tmpfs=/run/tools:... exec
      --volume=<target>:/target/<name>:ro,noexec [--volume=<rules>:/rules:ro,noexec]
      --volume=<worker>:/opt/rea/triage_worker:ro,noexec
      localhost/rea-sandbox:1 python3 -I -c <start the worker>

The worker (``rea_mcp.triage_worker``) runs one tool on the file and answers one JSON line. ``/run/tools`` is the one
exec-capable scratch folder (Yazeed's decision 5, 2026-12-17): capa and FLOSS are one-file programs that unpack
themselves there and load what they unpacked. ``/tmp`` stays ``noexec``; the target and the rules are read-only and
``noexec``.

Replies are untrusted: validated, capped and paged here. A result is kept in a small cache keyed by the path, its
size and modification time and the arguments, so asking for the next page does not run capa or FLOSS again.

On with the sandbox (``REA_GHIDRA_HEADLESS=on``), the same switch and image as headless Ghidra. ``yara_scan`` also
needs ``REA_YARA_RULES``: a folder of the operator's own rules (none are shipped; decision 4).
"""

from __future__ import annotations

import collections
import json
import math
import os
import secrets
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path, PurePath
from typing import Final, cast

from pydantic import JsonValue, ValidationError

from rea_mcp import ghidra_image, triage_worker
from rea_mcp.triage_worker.handler import cap_record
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
    sandbox_locks,
    sandbox_problems,
)
from rea_mcp.adapters.podman_runner import ProcessLauncher, SubprocessLauncher, forwarded_environment
from rea_mcp.core.models import (
    BackendKind,
    BackendResult,
    Capability,
    EntropyMapArgs,
    FlossStringsArgs,
    TRIAGE_FILE_ARGS,
)
from rea_mcp.core.paging import window
from rea_mcp.core.programs import find_program
from rea_mcp.core.progress import stage
from rea_mcp.core.router import BackendCall, BackendError, UnsupportedOperationError

RULES_ENV: Final = "REA_YARA_RULES"
SETTINGS_ENV: Final = frozenset({RULES_ENV})
RULES_MAX_FILES: Final = 5_000  # decision 4 (2026-12-17): fixed limits, not settings
RULES_MAX_BYTES: Final = 50 * 1_000_000

WORKER_DIR: Final = Path(triage_worker.__file__).resolve().parent
WORKER_MOUNT: Final = "/opt/rea/triage_worker"
WORKER_START: Final = (
    "import sys; sys.path.insert(0, '/opt/rea'); import runpy; "
    "runpy.run_module('triage_worker', run_name='__main__', alter_sys=True)"
)
TOOL_SCRATCH: Final = "/run/tools"
TRIAGE_CAPABILITIES: Final[frozenset[Capability]] = frozenset({
    Capability.FILE_IDENTIFY, Capability.PE_ELF_INFO, Capability.ENTROPY_MAP, Capability.CAPA_SCAN,
    Capability.FLOSS_STRINGS, Capability.YARA_SCAN,
})
_CACHE_ENTRIES: Final = 32
_CACHE_MAX_BYTES: Final = 256 << 20  # what the cached replies may add up to, as received


@dataclass(frozen=True, slots=True)
class TriageLimits:
    memory: str = "3g"
    cpus: str = "2"
    pids: int = 256
    tmp_size: str = "256m"
    tools_size: str = "512m"
    max_reply_bytes: int = 64 << 20
    call_timeout_s: float = 900.0  # capa and FLOSS on a large file take minutes; the worker gives up at 840 s


@dataclass(frozen=True, slots=True)
class TriageSettings:
    rules_dir: Path | None = None  # None: yara_scan is off
    rules_max_files: int = RULES_MAX_FILES
    rules_max_bytes: int = RULES_MAX_BYTES
    image: str = ghidra_image.IMAGE
    limits: TriageLimits = field(default_factory=TriageLimits)

    @classmethod
    def from_environ(cls, env: Mapping[str, str]) -> TriageSettings:
        raw = env.get(RULES_ENV, "").strip()
        rules = Path(raw) if raw else None
        if rules is not None and (not rules.is_absolute() or not rules.is_dir()):
            raise SettingsError(f"{RULES_ENV}: must be the absolute path of an existing folder")
        return cls(rules_dir=rules)


def build_triage_argv(
    *,
    podman: str,
    image: str,
    name: str,
    target: TargetFile,
    rules_dir: PurePath | None,
    worker_dir: PurePath,
    limits: TriageLimits,
    windows: bool,
) -> tuple[str, ...]:
    """Every flag of the triage sandbox, in one place (the tests check each one)."""
    # Shared label ("z"): ":Z" would make the operator's rules folder, or a target another sandbox holds, private
    # to this one container. A Windows drive mount cannot be SELinux-relabelled at all.
    ro = "ro,noexec" if windows else "ro,noexec,z"
    volumes = [f"--volume={mount_source(target.host, windows)}:/target/{target.name}:{ro}"]
    if rules_dir is not None:
        volumes.append(f"--volume={mount_source(rules_dir, windows)}:/rules:{ro}")
    volumes.append(f"--volume={mount_source(worker_dir, windows)}:{WORKER_MOUNT}:{ro}")
    return (
        podman, "run", "--rm", "-i", f"--name={name}",
        f"--timeout={math.ceil(limits.call_timeout_s + DEADLINE_MARGIN_S)}",  # podman's own end of it, should this server be killed
        *sandbox_locks(memory=limits.memory, cpus=limits.cpus, pids=limits.pids, tmp_size=limits.tmp_size),
        f"--tmpfs={TOOL_SCRATCH}:rw,exec,nosuid,nodev,size={limits.tools_size}",
        *volumes,
        "--workdir=/tmp",
        "--env=HOME=/tmp",
        f"--env=TMPDIR={TOOL_SCRATCH}",
        "--env=PYTHONDONTWRITEBYTECODE=1",
        image,
        "python3", "-I", "-c", WORKER_START,
    )


class TriageBackend:
    def __init__(
        self,
        settings: TriageSettings,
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
        self._spawner: WorkerSpawner = spawner or PodmanWorkerSpawner(settings.limits.max_reply_bytes, what="triage sandbox")
        self._launcher: ProcessLauncher = launcher or SubprocessLauncher()
        self._image_check = image_check or (lambda podman: ghidra_image.check_image(ghidra_image.inspect_image(podman)))
        self._geteuid = geteuid
        self._windows = windows
        self._worker_dir = worker_dir
        self._ready = False
        self._problems: tuple[str, ...] = ()
        # one entry per (capability, file state, arguments): the records and the size of the reply they came in
        self._cache: collections.OrderedDict[str, tuple[list[JsonValue], int]] = collections.OrderedDict()
        self._cache_max_bytes = _CACHE_MAX_BYTES
        self._states: dict[str, str] = {}  # (capability, path, arguments) -> the file (and rules) state last run on
        self._generation = 0  # bumped when a file or the rules change under a result already given out

    @property
    def kind(self) -> BackendKind:
        return BackendKind.TRIAGE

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
        if capability is Capability.YARA_SCAN and self._settings.rules_dir is None:
            return False
        return self._ready and capability in TRIAGE_CAPABILITIES

    def timeout_for(self, capability: Capability) -> float:
        return self._settings.limits.call_timeout_s + DEADLINE_MARGIN_S

    async def execute(self, call: BackendCall) -> BackendResult:
        await self.start()
        args, path = call.args, call.resolved_path
        if not self.supports(call.capability) or not isinstance(args, TRIAGE_FILE_ARGS):
            raise UnsupportedOperationError(f"triage cannot {call.capability.value}")
        if path is None:
            raise BackendError("triage needs a resolved input path")
        wire: dict[str, JsonValue] = {}
        if isinstance(args, EntropyMapArgs):
            wire["window"] = args.window
        elif isinstance(args, FlossStringsArgs):
            wire.update(min_length=args.min_length, kinds=list(args.kinds))
        elif call.capability is Capability.YARA_SCAN:
            wire.update(max_files=self._settings.rules_max_files, max_bytes=self._settings.rules_max_bytes)
        info = path.stat()  # metadata only; the file is read inside the sandbox
        state: list[object] = [info.st_size, info.st_mtime_ns]
        if call.capability is Capability.YARA_SCAN and self._settings.rules_dir is not None:
            state.append(_rules_state(self._settings.rules_dir, self._settings.rules_max_files))
        identity = json.dumps([call.capability.value, str(path), wire], sort_keys=True)
        state_text = json.dumps(state)
        key = identity + state_text
        cached = self._cache.get(key)
        if cached is None:
            if self._states.get(identity, state_text) != state_text:
                self._generation += 1  # a cursor into the old result must not page the new one
            self._states[identity] = state_text
            cached = await self._run(call.capability, path, wire)
            self._remember(key, cached)
        else:
            self._cache.move_to_end(key)
        records = cached[0]
        page = records[call.offset: call.offset + args.limit + 1]
        items = [json_item(record, call.offset + i, "artifact") for i, record in enumerate(page)]
        return window(items, args.limit, call.offset, self._generation)

    def _remember(self, key: str, entry: tuple[list[JsonValue], int]) -> None:
        self._cache[key] = entry
        while self._cache and (len(self._cache) > _CACHE_ENTRIES
                               or sum(size for _, size in self._cache.values()) > self._cache_max_bytes):
            self._cache.popitem(last=False)

    async def _run(self, capability: Capability, path: Path, wire: dict[str, JsonValue]) -> tuple[list[JsonValue], int]:
        if self._podman is None:
            raise BackendError("podman is not installed")
        target = TargetFile(path, container_name(path, set(), 0))
        argv = build_triage_argv(
            podman=self._podman, image=self._settings.image, name=f"rea-tr-{secrets.token_hex(4)}", target=target,
            rules_dir=self._settings.rules_dir if capability is Capability.YARA_SCAN else None,
            worker_dir=self._worker_dir, limits=self._settings.limits, windows=self._windows,
        )
        line = json.dumps({"id": 1, "op": capability.value, "args": {"name": target.name, **wire}}).encode() + b"\n"
        async with stage(f"running {capability.value} in the sandbox"):
            worker = await self._spawner.spawn(argv, self._env)
            try:
                raw = await worker.request(line, self._settings.limits.call_timeout_s)
            finally:
                await worker.stop()
        try:
            reply = WorkerReply.model_validate_json(raw)
        except ValidationError as exc:
            raise BackendError(f"the triage sandbox sent a malformed reply to {capability.value}") from exc
        if reply.id != 1:
            raise BackendError("the triage sandbox answered a different request")
        if not reply.ok:  # the tool's own message, often about the hostile file it read: quoted, never trusted
            said = json.dumps((reply.error or "unknown failure")[:300])
            raise BackendError(f"{capability.value} failed; the tool said (untrusted): {said}")
        records = reply.records or []
        if len(records) > triage_worker.MAX_RECORDS + 1:  # + 1: the worker's "truncated" marker
            raise BackendError("the triage sandbox sent more records than allowed")
        # The worker caps strings too, but it parses hostile files in the same process: cap again here.
        return [cast(JsonValue, cap_record(r)) for r in records], len(raw)


def _rules_state(root: Path, max_files: int) -> list[object]:
    """Names, sizes and dates of the rule files (metadata only), so an edited rules folder runs YARA again."""
    seen: list[object] = []
    for folder, dirs, names in os.walk(root, followlinks=False):
        dirs.sort()
        for name in sorted(names):
            if len(seen) > max_files:
                return seen  # over the limit: the worker refuses the folder anyway
            try:
                info = os.stat(os.path.join(folder, name), follow_symlinks=False)
            except OSError:
                continue
            seen.append([os.path.relpath(os.path.join(folder, name), root), info.st_size, info.st_mtime_ns])
    return seen

