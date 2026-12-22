"""A stand-in for ``podman`` as a program: ``asyncio.create_subprocess_exec`` is replaced, everything above it is real.

It plays the awkward part of the real one: the container is made by a service, not by the ``podman run`` process, so
killing that process while it starts does not stop the container from appearing a moment later.
"""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

import pytest

Answer = Callable[[Mapping[str, object]], Mapping[str, object] | None]  # None: the job runs on and never answers


def never(request: Mapping[str, object]) -> Mapping[str, object] | None:
    return None


class FakeStdin:
    def __init__(self, on_line: Callable[[bytes], None]) -> None:
        self._on_line = on_line

    def write(self, data: bytes) -> None:
        self._on_line(data)

    async def drain(self) -> None:
        await asyncio.sleep(0)

    def close(self) -> None:
        pass


class FakeProcess:
    def __init__(self, on_line: Callable[[bytes], None]) -> None:
        self.stdin = FakeStdin(on_line)
        self.stdout = asyncio.StreamReader()
        self.stderr = asyncio.StreamReader()
        self.returncode: int | None = None
        self._ended = asyncio.Event()

    def end(self, code: int) -> None:
        if self.returncode is None:
            self.returncode = code
            self.stdout.feed_eof()
            self.stderr.feed_eof()
            self._ended.set()

    def kill(self) -> None:
        self.end(-9)

    async def wait(self) -> int:
        await self._ended.wait()
        assert self.returncode is not None
        return self.returncode


@dataclass
class FakePodman:
    answer: Answer = never
    program_delay: float = 0.0  # how long the ``podman`` program itself takes to start
    create_delay: float = 0.0  # how long the service takes to make the container once asked
    rm_delay: float = 0.02  # a removal is never instant: one whose program is killed first removes nothing
    due: dict[str, float] = field(default_factory=dict)  # container -> when it appears; gone once removed
    started: list[str] = field(default_factory=list)  # every container asked for
    asked: list[Mapping[str, object]] = field(default_factory=list)
    processes: list[FakeProcess] = field(default_factory=list)

    @property
    def containers(self) -> set[str]:
        """What ``podman ps -a`` would list now."""
        return {name for name, when in self.due.items() if when <= time.monotonic()}

    @property
    def left(self) -> set[str]:
        """The same, with the ones the service is still making: what stays on the machine if nobody removes them."""
        return set(self.due)

    async def exec(self, *argv: str, **options: object) -> FakeProcess:
        if argv[1] == "rm":
            process = FakeProcess(lambda line: None)
            asyncio.get_running_loop().call_later(self.rm_delay, self._removed, argv[-1], process)
            return process
        assert argv[1] == "run", argv
        name = next(a.split("=", 1)[1] for a in argv if a.startswith("--name="))
        self.started.append(name)
        process = FakeProcess(lambda line: self._line(process, line))
        self.processes.append(process)
        self.due[name] = time.monotonic() + self.create_delay  # whatever happens to us
        try:
            await asyncio.sleep(self.program_delay)
        except asyncio.CancelledError:
            process.kill()
            raise
        return process

    def _removed(self, name: str, process: FakeProcess) -> None:
        if process.returncode is None and name in self.containers:  # one that does not exist yet cannot be removed
            del self.due[name]
        process.end(0)

    def _line(self, process: FakeProcess, line: bytes) -> None:
        request: dict[str, object] = json.loads(line)
        self.asked.append(request)
        reply = self.answer(request)
        if reply is not None:
            process.stdout.feed_data(json.dumps({"id": request["id"], "ok": True, **reply}).encode() + b"\n")

    async def until(self, ready: Callable[[], bool]) -> None:
        async with asyncio.timeout(5):
            while not ready():
                await asyncio.sleep(0.01)


def install(monkeypatch: pytest.MonkeyPatch, podman: FakePodman) -> FakePodman:
    monkeypatch.setattr(asyncio, "create_subprocess_exec", podman.exec)
    return podman


__all__ = ["FakePodman", "FakeProcess", "install", "never"]
