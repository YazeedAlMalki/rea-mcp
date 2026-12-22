"""Progress reports for the calls that can take minutes (opening a database, triage, extraction, starting the VM).

The server says where reports go (``reporting_to``); a backend says what it is doing (``stage``) without knowing who, if
anyone, is listening. Messages are fixed words, elapsed seconds and counts: never a name, path or text from the input,
which would put untrusted text in front of the user outside the marked channels.
"""

from __future__ import annotations

import asyncio
import contextvars
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from contextlib import asynccontextmanager, contextmanager

HEARTBEAT_S = 10.0  # a stage that is still going says so this often

Send = Callable[[float, float | None, str | None], Awaitable[None]]  # MCP: progress, total, message


class _Reporter:
    def __init__(self, send: Send) -> None:
        self._send = send
        self._count = 0

    async def say(self, message: str) -> None:
        self._count += 1  # the protocol wants a number that only goes up; how much is left is not known
        try:
            await self._send(float(self._count), None, message)
        except Exception:  # the client may have gone away: a report must never fail the job it is about
            pass


_REPORTER: contextvars.ContextVar[_Reporter | None] = contextvars.ContextVar("rea_progress", default=None)


@contextmanager
def reporting_to(send: Send) -> Iterator[None]:
    token = _REPORTER.set(_Reporter(send))
    try:
        yield
    finally:
        _REPORTER.reset(token)


@asynccontextmanager
async def stage(message: str, count: Callable[[], str] | None = None) -> AsyncIterator[None]:
    """Report ``message`` now, and again with the elapsed time (and ``count()``) until the block ends."""
    reporter = _REPORTER.get()
    if reporter is None:
        yield
        return
    await reporter.say(message)
    started = time.monotonic()

    async def keep_saying() -> None:
        while True:
            await asyncio.sleep(HEARTBEAT_S)
            so_far = f"{time.monotonic() - started:.0f} s" + (f", {count()}" if count is not None else "")
            await reporter.say(f"{message} ({so_far})")

    heartbeat = asyncio.create_task(keep_saying())
    try:
        yield
    finally:
        heartbeat.cancel()


__all__ = ["reporting_to", "stage"]
