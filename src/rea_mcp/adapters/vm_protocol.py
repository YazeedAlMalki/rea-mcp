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
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final, Protocol

from pydantic import BaseModel, ConfigDict, JsonValue, ValidationError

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
        max_line_bytes: int = MAX_LINE_BYTES,
        max_items: int = MAX_REPLY_ITEMS,
        max_discard_bytes: int = MAX_DISCARD_BYTES,
    ) -> None:
        self._transport = transport
        self._timeout_s = timeout_s
        self._op_timeouts: Mapping[str, float] = {} if op_timeouts is None else op_timeouts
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
                    await self._transport.write(line)
                    wire = await self._read_reply(request_id)
            except TimeoutError:
                await self.close()
                raise ChannelTimeout(f"the guest did not answer {op} within {timeout:g} s") from None
            except ChannelError as exc:
                if exc.ends_session:
                    await self.close()
                raise
        return self._checked(op, wire)

    # ---- reading ------------------------------------------------------------

    async def _read_reply(self, request_id: int) -> WireReply:
        stale = 0
        while True:
            raw = await self._read_line()
            try:
                wire = WireReply.model_validate_json(raw)
            except ValidationError:  # never echo the input: it came from the guest
                raise ReplyInvalid("the guest sent a reply the protocol does not allow") from None
            if wire.id == request_id:
                return wire
            stale += 1
            if wire.id > request_id or wire.id < 0 or stale > MAX_STALE_REPLIES:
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
