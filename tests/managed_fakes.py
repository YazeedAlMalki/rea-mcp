"""The sandbox container, played in-process, for the managed-target tests (Phase 11).

``FakeStream`` is the worker's stdout: a byte buffer read like an asyncio stream. ``ScriptedSpawner`` stands in for
podman: it records the argv, plays one scripted byte stream (or hangs, to test a cancel), and records every stop.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field


def file_frame(path: str, data: bytes, *, declared: int | None = None) -> bytes:
    head = json.dumps({"t": "file", "path": path, "size": len(data) if declared is None else declared})
    return head.encode() + b"\n" + data


def refused_frame(path: str, why: str) -> bytes:
    return json.dumps({"t": "refused", "path": path, "why": why}).encode() + b"\n"


def end_frame(*, ok: bool = True, sha: str | None = "a" * 64, error: str | None = None) -> bytes:
    return json.dumps({"t": "end", "ok": ok, "input_sha256": sha, "error": error}).encode() + b"\n"


class FakeStream:
    def __init__(self, data: bytes, *, on_read: Callable[[], None] | None = None) -> None:
        self._data = data
        self._at = 0
        self._on_read = on_read
        self.reads = 0

    async def readline(self) -> bytes:
        self.reads += 1
        if self._on_read is not None:
            self._on_read()
        end = self._data.find(b"\n", self._at)
        stop = len(self._data) if end < 0 else end + 1
        line = self._data[self._at:stop]
        self._at = stop
        return line

    async def readexactly(self, n: int) -> bytes:
        self.reads += 1
        if self._on_read is not None:
            self._on_read()
        chunk = self._data[self._at:self._at + n]
        if len(chunk) < n:
            self._at = len(self._data)
            raise asyncio.IncompleteReadError(chunk, n)
        self._at += n
        return chunk


class HangingStream:
    """Never produces a byte: the container is still starting."""

    async def readline(self) -> bytes:
        await asyncio.Event().wait()
        return b""

    async def readexactly(self, n: int) -> bytes:
        await asyncio.Event().wait()
        return b""


@dataclass
class ScriptedWorker:
    source: FakeStream | HangingStream
    sent: list[bytes] = field(default_factory=list)
    stopped: int = 0

    async def send(self, line: bytes) -> None:
        self.sent.append(line)

    async def stop(self) -> None:
        self.stopped += 1

    def diagnostics(self) -> str:
        return "no output"


@dataclass
class ScriptedSpawner:
    """One scripted stream per spawn (the last one repeats). ``delay`` makes the spawn itself slow."""

    scripts: Sequence[bytes | None]  # None: hang
    delay: float = 0.0
    argvs: list[tuple[str, ...]] = field(default_factory=list)
    workers: list[ScriptedWorker] = field(default_factory=list)

    async def spawn(self, argv: Sequence[str], env: Mapping[str, str]) -> ScriptedWorker:
        self.argvs.append(tuple(argv))
        if self.delay:
            await asyncio.sleep(self.delay)
        script = self.scripts[min(len(self.workers), len(self.scripts) - 1)]
        worker = ScriptedWorker(HangingStream() if script is None else FakeStream(script))
        self.workers.append(worker)
        return worker


@dataclass
class LineWorker:
    reply: bytes
    sent: list[bytes] = field(default_factory=list)
    stopped: int = 0

    async def request(self, line: bytes, timeout_s: float) -> bytes:
        self.sent.append(line)
        return self.reply

    async def stop(self) -> None:
        self.stopped += 1

    def diagnostics(self) -> str:
        return "no output"


@dataclass
class LineSpawner:
    """The read-only calls: one JSON line back, like the triage worker."""

    reply: bytes
    argvs: list[tuple[str, ...]] = field(default_factory=list)
    workers: list[LineWorker] = field(default_factory=list)

    async def spawn(self, argv: Sequence[str], env: Mapping[str, str]) -> LineWorker:
        self.argvs.append(tuple(argv))
        worker = LineWorker(self.reply)
        self.workers.append(worker)
        return worker


def records_reply(records: Sequence[Mapping[str, object]]) -> bytes:
    return json.dumps({"id": 1, "ok": True, "records": list(records)}).encode() + b"\n"
