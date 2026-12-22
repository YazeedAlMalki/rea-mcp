"""Phase 12: the line protocol between the server and the agent inside the VM (carried by the one serial port).

One request is one JSON object on one line, UTF-8, at most ``MAX_REQUEST_BYTES``: the spike measured that a serial write
over 1 KiB is lost (the guest's receive buffer overruns), so a request is never longer, and the agent's reply is the
acknowledgement. The target never travels on this link; it comes in on the disc.

The guest is untrusted. Whatever it sends is read as bytes, capped, and parsed into a closed model (``extra="forbid"``);
nothing it says is evaluated, and what it says is never repeated in an error without a cap and a warning. A reply that
is too long is skipped to its end (the session survives); a reply for a request that was never made, a silent guest,
a flood without an end, or a closed pipe ends the session (the caller powers the VM off).

The transport is a small protocol so the tests use a fake guest. ``FdTransport`` is the real one, for the named pipe
``\\\\.\\pipe\\rea-vm``; it never blocks the event loop and never joins its reader threads at exit.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Final, Protocol

from pydantic import BaseModel, ConfigDict, JsonValue, ValidationError

if sys.platform == "win32":
    import ctypes
    import msvcrt
    from ctypes import wintypes

__all__ = [
    "MAX_LINE_BYTES", "MAX_REPLY_ITEMS", "MAX_REQUEST_BYTES", "REQUEST_TIMEOUT_S", "ChannelClosed", "ChannelError",
    "ChannelTimeout", "FdTransport", "GuestRefused", "Reply", "ReplyInvalid", "ReplyMismatch", "ReplyTooLong",
    "RequestTooLarge", "Transport", "VmChannel",
]

MAX_REQUEST_BYTES: Final = 1_024
MAX_LINE_BYTES: Final = 65_536
MAX_REPLY_ITEMS: Final = 256
REQUEST_TIMEOUT_S: Final = 30.0
MAX_DISCARD_BYTES: Final = 4 << 20  # how much of one over-long reply is skipped before the guest is given up on
MAX_STALE_REPLIES: Final = 4
_READ_CHUNK: Final = 65_536
_REPLY_START: Final = b'{"id"'
_POLL_S: Final = 0.02
_GUEST_MESSAGE_CHARS: Final = 300
# hashing the target or starting a debugger takes longer than answering a question
DEFAULT_OP_TIMEOUTS: Final[Mapping[str, float]] = {"hello": 10.0, "selftest": 120.0, "fetch_target": 600.0}


class ChannelError(RuntimeError):
    """Something the guest or the link did wrong. ``ends_session`` says whether the link can still be used."""

    ends_session = False


class RequestTooLarge(ChannelError):
    """Nothing was written."""


class ReplyTooLong(ChannelError):
    """The reply was longer than the cap; it was skipped to its end."""


class ReplyInvalid(ChannelError):
    """The reply was not what the protocol allows (not JSON, wrong shape, an unknown field)."""


class GuestRefused(ChannelError):
    """The guest answered ``ok: false``. Its words are untrusted: quoted and capped."""


class ReplyMismatch(ChannelError):
    ends_session = True


class ChannelTimeout(ChannelError):
    ends_session = True


class ChannelClosed(ChannelError):
    ends_session = True


class WireReply(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", frozen=True)

    id: int
    ok: bool
    error: str | None = None
    items: list[JsonValue] | None = None
    value: dict[str, JsonValue] | None = None


@dataclass(frozen=True, slots=True)
class Reply:
    """What the guest answered, after the caps: ``cut`` is true when it sent more items than ``MAX_REPLY_ITEMS``."""

    items: tuple[JsonValue, ...]
    value: Mapping[str, JsonValue]
    cut: bool


class Transport(Protocol):
    async def read(self, limit: int) -> bytes:
        """Up to ``limit`` bytes; ``b""`` when the other end has closed."""
        ...

    async def write(self, data: bytes) -> None: ...

    async def close(self) -> None: ...


class VmChannel:
    def __init__(
        self,
        transport: Transport,
        *,
        timeout_s: float = REQUEST_TIMEOUT_S,
        op_timeouts: Mapping[str, float] | None = None,  # the backend passes DEFAULT_OP_TIMEOUTS
        resend_every: Mapping[str, float] | None = None,  # op -> seconds: send it again until the guest answers
        max_line_bytes: int = MAX_LINE_BYTES,
        max_items: int = MAX_REPLY_ITEMS,
        max_discard_bytes: int = MAX_DISCARD_BYTES,
    ) -> None:
        self._transport = transport
        self._timeout_s = timeout_s
        self._op_timeouts: Mapping[str, float] = {} if op_timeouts is None else op_timeouts
        self._resend_every: Mapping[str, float] = {} if resend_every is None else resend_every
        self._resent: set[int] = set()  # ids of resent requests whose answers may still come: not "stale" replies
        self._max_line = max_line_bytes
        self._max_items = max_items
        self._max_discard = max_discard_bytes
        self._buffer = bytearray()
        self._next_id = 1
        self._lock = asyncio.Lock()
        self._closed = False

    @property
    def closed(self) -> bool:
        return self._closed

    async def close(self) -> None:
        if not self._closed:
            self._closed = True
            await self._transport.close()

    async def request(self, op: str, **fields: JsonValue) -> Reply:
        if "id" in fields or "op" in fields:
            raise ValueError("the names id and op are reserved by the protocol")
        async with self._lock:
            if self._closed:
                raise ChannelClosed("the link to the guest is closed")
            request_id = self._next_id
            self._next_id += 1
            line = json.dumps({"id": request_id, "op": op, "args": fields}, separators=(",", ":")).encode("utf-8") + b"\n"
            if len(line) > MAX_REQUEST_BYTES:
                raise RequestTooLarge(f"the request is {len(line)} bytes; a serial write over {MAX_REQUEST_BYTES} is lost")
            timeout = self._op_timeouts.get(op, self._timeout_s)
            try:
                async with asyncio.timeout(timeout):
                    if op in self._resend_every:
                        wire = await self._ask_until_answered(op, fields, request_id, line, self._resend_every[op])
                    else:
                        await self._transport.write(line)
                        wire = await self._read_reply(request_id, lambda: request_id, noisy=False)
            except TimeoutError:
                await self.close()
                raise ChannelTimeout(f"the guest did not answer {op} within {timeout:g} s") from None
            except ChannelError as exc:
                if exc.ends_session:
                    await self.close()
                raise
        return self._checked(op, wire)

    # ---- reading ------------------------------------------------------------

    async def _ask_until_answered(
        self, op: str, fields: Mapping[str, JsonValue], first_id: int, first_line: bytes, every_s: float
    ) -> WireReply:
        """Send the request, and again every ``every_s`` seconds under a new id, until the guest answers any of them.

        Found in the live check (task 12.6): bytes written before the guest opens its serial port are lost, so the first
        ``hello`` after a boot is never answered. One reader waits throughout, so no answer can be dropped between tries.
        """
        newest = first_id
        await self._transport.write(first_line)
        reader = asyncio.ensure_future(self._read_reply(first_id, lambda: newest, noisy=True))
        try:
            while True:
                done, _ = await asyncio.wait({reader}, timeout=every_s)
                if done:
                    wire = reader.result()
                    self._resent.update(i for i in range(first_id, newest + 1) if i != wire.id)
                    return wire
                newest = self._next_id
                self._next_id += 1
                again = json.dumps({"id": newest, "op": op, "args": fields}, separators=(",", ":")).encode("utf-8") + b"\n"
                await self._transport.write(again)
        finally:
            if not reader.done():
                reader.cancel()
            elif not reader.cancelled():
                reader.exception()  # an error is re-raised by result() above; this only marks it as seen

    async def _read_reply(self, lowest: int, newest: Callable[[], int], *, noisy: bool) -> WireReply:
        """``noisy``: while the VM boots its firmware and boot loader write text to the same serial port (found in the
        live check, task 12.6), so before the agent has answered, lines that are not a reply are skipped, and a reply
        that follows noise on its line is read from its start. Once the agent has answered, nothing is skipped."""
        stale = 0
        while True:
            try:
                raw = await self._read_line()
            except ReplyTooLong:
                if noisy:
                    continue
                raise
            if noisy:
                start = raw.find(_REPLY_START)
                if start < 0:
                    continue
                raw = raw[start:]
            try:
                wire = WireReply.model_validate_json(raw)
            except ValidationError:  # never echo the input: it came from the guest
                if noisy:
                    continue
                raise ReplyInvalid("the guest sent a reply the protocol does not allow") from None
            if lowest <= wire.id <= newest():
                return wire
            if wire.id in self._resent:  # the answer to a hello that was sent twice
                self._resent.discard(wire.id)
                continue
            stale += 1
            if wire.id > newest() or wire.id < 0 or stale > MAX_STALE_REPLIES:
                raise ReplyMismatch("the guest answered a request that was not the one asked")

    async def _read_line(self) -> bytes:
        """One line without its newline, at most ``max_line_bytes``; an over-long one is skipped to its end."""
        while True:
            newline = self._buffer.find(b"\n")
            if newline >= 0:
                line = bytes(self._buffer[:newline])
                del self._buffer[: newline + 1]
                if len(line) > self._max_line:
                    raise ReplyTooLong(f"the guest sent a line over {self._max_line} bytes; it was skipped")
                return line
            if len(self._buffer) > self._max_line:
                self._buffer.clear()
                await self._skip_to_newline()
                raise ReplyTooLong(f"the guest sent a line over {self._max_line} bytes; it was skipped")
            chunk = await self._transport.read(_READ_CHUNK)
            if not chunk:
                raise ChannelClosed("the guest closed the link")
            self._buffer += chunk

    async def _skip_to_newline(self) -> None:
        skipped = 0
        while True:
            chunk = await self._transport.read(_READ_CHUNK)
            if not chunk:
                raise ChannelClosed("the guest closed the link")
            newline = chunk.find(b"\n")
            if newline >= 0:
                self._buffer += chunk[newline + 1:]
                return
            skipped += len(chunk)
            if skipped > self._max_discard:
                raise ChannelClosed("the guest sent a reply that does not end; the link was given up on")

    def _checked(self, op: str, wire: WireReply) -> Reply:
        if not wire.ok:
            said = json.dumps((wire.error or "no message")[:_GUEST_MESSAGE_CHARS])
            raise GuestRefused(f"{op} failed in the guest; it said (untrusted): {said}")
        items = wire.items or []
        cut = len(items) > self._max_items
        return Reply(tuple(items[: self._max_items]), wire.value or {}, cut)


# --------------------------------------------------------------------------- #
# The real pipe
# --------------------------------------------------------------------------- #


class FdTransport:
    """A transport over file descriptors (one duplex pipe: pass the same descriptor twice).

    A blocking ``os.read`` runs in its own daemon thread, so a guest that never answers cannot hold the event loop or
    keep the process from exiting. A timed-out read is abandoned: closing the descriptor can itself block on Windows
    while that read is pending, so ``close`` hands the closing to another daemon thread and returns. Powering the VM
    off (the caller's next step) breaks the pipe and lets the abandoned thread end.
    """

    def __init__(self, read_fd: int, write_fd: int) -> None:
        self._read_fd = read_fd
        self._write_fd = write_fd
        self._closed = False

    async def read(self, limit: int) -> bytes:
        if self._closed:
            return b""
        if sys.platform == "win32":
            return await self._read_when_ready(limit)
        loop = asyncio.get_running_loop()
        future: asyncio.Future[bytes] = loop.create_future()

        def deliver(data: bytes) -> None:
            if not future.done():
                future.set_result(data)

        def work() -> None:
            try:
                data = os.read(self._read_fd, limit)
            except OSError:  # a broken or closed pipe is the end of the stream, not a crash
                data = b""
            try:
                loop.call_soon_threadsafe(deliver, data)
            except RuntimeError:  # the loop is gone: nobody is waiting
                return

        threading.Thread(target=work, daemon=True, name="rea-vm-read").start()
        return await future

    async def _read_when_ready(self, limit: int) -> bytes:
        """Windows: a duplex pipe handle is synchronous, so a read waiting in one thread blocks every write made on the
        same handle from another (found in the live check, task 12.6: the second ``hello`` was never sent). So nothing
        ever waits inside a read: ask the pipe how many bytes are there and read only those."""
        while not self._closed:
            try:
                waiting = _bytes_waiting(self._read_fd)
            except OSError:
                return b""
            if waiting is None:  # the other end is gone
                return b""
            if waiting:
                try:
                    return os.read(self._read_fd, min(limit, waiting))
                except OSError:
                    return b""
            await asyncio.sleep(_POLL_S)
        return b""

    async def write(self, data: bytes) -> None:
        if self._closed:
            raise ChannelClosed("the link to the guest is closed")
        try:
            await asyncio.to_thread(_write_all, self._write_fd, data)
        except OSError as exc:
            raise ChannelClosed(f"the guest closed the link ({exc.strerror or 'write failed'})") from None

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        for fd in {self._read_fd, self._write_fd}:
            threading.Thread(target=_close_quietly, args=(fd,), daemon=True, name="rea-vm-close").start()


if sys.platform == "win32":
    _peek_pipe = ctypes.WinDLL("kernel32").PeekNamedPipe
    _peek_pipe.argtypes = [
        wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD, wintypes.LPDWORD, wintypes.LPDWORD, wintypes.LPDWORD,
    ]
    _peek_pipe.restype = wintypes.BOOL

    def _bytes_waiting(fd: int) -> int | None:
        """How many bytes can be read from the pipe now; None when the pipe is broken or closed."""
        waiting = wintypes.DWORD(0)
        if not _peek_pipe(msvcrt.get_osfhandle(fd), None, 0, None, ctypes.byref(waiting), None):
            return None
        return int(waiting.value)

else:

    def _bytes_waiting(fd: int) -> int | None:
        """Only Windows polls (``_read_when_ready``); the other platforms block in a reader thread."""
        raise OSError("polling a pipe for waiting bytes is only used on Windows")


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        view = view[written:]


def _close_quietly(fd: int) -> None:
    try:
        os.close(fd)
    except OSError:
        return
