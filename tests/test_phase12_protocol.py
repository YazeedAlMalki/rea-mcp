"""Phase 12, task 4: the line protocol to the guest agent. The guest is untrusted: every reply is capped and checked."""

from __future__ import annotations

import asyncio
import json
import os
import threading
from collections.abc import Callable, Coroutine, Sequence

import pytest
from pydantic import JsonValue

from rea_mcp.adapters.vm_protocol import (
    MAX_LINE_BYTES,
    MAX_REPLY_ITEMS,
    MAX_REQUEST_BYTES,
    REQUEST_TIMEOUT_S,
    ChannelClosed,
    ChannelError,
    ChannelTimeout,
    FdTransport,
    GuestRefused,
    ReplyInvalid,
    ReplyMismatch,
    ReplyTooLong,
    RequestTooLarge,
    VmChannel,
)

Respond = Callable[[dict[str, JsonValue]], Sequence[bytes]]


def ok(request: dict[str, JsonValue], **fields: JsonValue) -> bytes:
    return json.dumps({"id": request["id"], "ok": True, **fields}).encode() + b"\n"


class FakeTransport:
    """The guest end of the serial pipe: ``respond`` is given each request and returns the byte chunks that come back."""

    def __init__(self, respond: Respond | None = None) -> None:
        self.respond: Respond = respond or (lambda request: [ok(request, value={"echo": request["op"]})])
        self.requests: list[dict[str, JsonValue]] = []
        self.raw: list[bytes] = []
        self.closed = False
        self._inbox: asyncio.Queue[bytes] = asyncio.Queue()
        self._rest = b""

    async def write(self, data: bytes) -> None:
        self.raw.append(data)
        request = json.loads(data)
        self.requests.append(request)
        for chunk in self.respond(request):
            self._inbox.put_nowait(chunk)

    async def read(self, limit: int) -> bytes:
        if not self._rest:
            self._rest = await self._inbox.get()
        chunk, self._rest = self._rest[:limit], self._rest[limit:]
        return chunk

    async def close(self) -> None:
        self.closed = True


def channel(
    transport: FakeTransport,
    *,
    timeout_s: float = 5.0,
    max_line_bytes: int = MAX_LINE_BYTES,
    max_discard_bytes: int = 4 << 20,
) -> VmChannel:
    return VmChannel(transport, timeout_s=timeout_s, max_line_bytes=max_line_bytes, max_discard_bytes=max_discard_bytes)


def run[T](coro: Coroutine[object, object, T]) -> T:
    return asyncio.run(asyncio.wait_for(coro, 10))


# --------------------------------------------------------------------------- #
# The happy path
# --------------------------------------------------------------------------- #


def test_a_request_is_one_json_line_with_an_id_and_the_reply_is_returned() -> None:
    fake = FakeTransport()

    async def go() -> None:
        reply = await channel(fake).request("hello")
        assert reply.value == {"echo": "hello"}
        assert reply.items == () and reply.cut is False

    run(go())
    assert fake.raw[0].endswith(b"\n") and fake.raw[0].count(b"\n") == 1
    assert fake.requests[0] == {"id": 1, "op": "hello", "args": {}}


def test_fields_go_in_args_and_ids_increase() -> None:
    fake = FakeTransport()

    async def go() -> None:
        chan = channel(fake)
        await chan.request("memory", address="0x1000", size=16)
        await chan.request("registers")

    run(go())
    assert fake.requests[0] == {"id": 1, "op": "memory", "args": {"address": "0x1000", "size": 16}}
    assert fake.requests[1]["id"] == 2


def test_a_field_cannot_be_named_id_or_op() -> None:
    chan = channel(FakeTransport())
    with pytest.raises(ValueError, match="reserved"):
        run(chan.request("x", id=3))


def test_a_reply_that_arrives_one_byte_at_a_time_is_assembled() -> None:
    fake = FakeTransport(lambda request: [bytes([b]) for b in ok(request, value={"n": 1})])
    assert run(channel(fake).request("hello")).value == {"n": 1}


def test_requests_are_sent_one_at_a_time() -> None:
    seen: list[int] = []
    pending = 0

    def respond(request: dict[str, JsonValue]) -> Sequence[bytes]:
        nonlocal pending
        pending += 1
        seen.append(pending)  # a second request written before this reply was read would show 2
        pending -= 1
        return [ok(request, value={})]

    fake = FakeTransport(respond)

    async def go() -> None:
        chan = channel(fake)
        await asyncio.gather(*(chan.request("hello") for _ in range(5)))

    run(go())
    assert seen == [1] * 5 and [r["id"] for r in fake.requests] == [1, 2, 3, 4, 5]


def test_the_limits_are_the_documented_ones() -> None:
    assert MAX_REQUEST_BYTES == 1024  # the spike: a serial write over 1 KiB is lost
    assert MAX_LINE_BYTES == 65_536
    assert REQUEST_TIMEOUT_S == 30.0
    assert MAX_REPLY_ITEMS >= 201  # a page of 200 and the one that proves more remain


# --------------------------------------------------------------------------- #
# What the host sends
# --------------------------------------------------------------------------- #


def test_a_request_over_one_kib_is_refused_before_anything_is_written() -> None:
    fake = FakeTransport()
    with pytest.raises(RequestTooLarge):
        run(channel(fake).request("x", blob="a" * 2000))
    assert fake.raw == []


def test_a_request_at_the_limit_is_sent() -> None:
    fake = FakeTransport()
    run(channel(fake).request("x", blob="a" * 900))
    assert len(fake.raw[0]) <= MAX_REQUEST_BYTES


# --------------------------------------------------------------------------- #
# A hostile or broken guest
# --------------------------------------------------------------------------- #


def test_a_line_over_the_cap_is_rejected_and_the_session_survives() -> None:
    big = b"x" * 200_000 + b"\n"

    def respond(request: dict[str, JsonValue]) -> Sequence[bytes]:
        return [big] if request["op"] == "big" else [ok(request, value={"fine": True})]

    fake = FakeTransport(respond)

    async def go() -> None:
        chan = channel(fake)
        with pytest.raises(ReplyTooLong):
            await chan.request("big")
        assert (await chan.request("next")).value == {"fine": True}

    run(go())
    assert not fake.closed


def test_a_long_line_that_arrives_in_pieces_is_rejected_and_skipped_to_its_end() -> None:
    def respond(request: dict[str, JsonValue]) -> Sequence[bytes]:
        if request["op"] == "big":
            return [b"y" * 50_000, b"y" * 50_000, b"y" * 50_000, b"\n"]
        return [ok(request, value={"fine": True})]

    async def go() -> None:
        chan = channel(FakeTransport(respond))
        with pytest.raises(ReplyTooLong):
            await chan.request("big")
        assert (await chan.request("next")).value == {"fine": True}

    run(go())


def test_a_line_exactly_at_the_cap_is_accepted() -> None:
    def respond(request: dict[str, JsonValue]) -> Sequence[bytes]:
        body = json.dumps({"id": request["id"], "ok": True, "value": {"pad": ""}}).encode()
        pad = MAX_LINE_BYTES - len(body)
        line = json.dumps({"id": request["id"], "ok": True, "value": {"pad": "p" * pad}}).encode()
        assert len(line) == MAX_LINE_BYTES
        return [line + b"\n"]

    reply = run(channel(FakeTransport(respond)).request("x"))
    assert isinstance(reply.value["pad"], str) and len(reply.value["pad"]) > 60_000


@pytest.mark.parametrize("line", [
    b"this is not json\n",
    b"\xff\xfe\x00\x01 binary junk \x80\x81\n",
    b"[1, 2, 3]\n",
    b"null\n",
    b'{"ok": true}\n',  # no id
    b'{"id": 1}\n',  # no ok
    b'{"id": "1", "ok": true}\n',  # id is text
    b'{"id": true, "ok": true}\n',  # id is a boolean
    b'{"id": 1, "ok": "yes"}\n',
    b'{"id": 1, "ok": true, "items": "no"}\n',
    b'{"id": 1, "ok": true, "value": [1]}\n',
    b'{"id": 1, "ok": true, "error": 5}\n',
    b"\n",  # an empty line
])
def test_invalid_json_and_malformed_replies_are_rejected_and_the_session_survives(line: bytes) -> None:
    def respond(request: dict[str, JsonValue]) -> Sequence[bytes]:
        return [line] if request["op"] == "bad" else [ok(request, value={"fine": True})]

    async def go() -> None:
        chan = channel(FakeTransport(respond))
        with pytest.raises(ReplyInvalid):
            await chan.request("bad")
        assert (await chan.request("next")).value == {"fine": True}

    run(go())


def test_an_unknown_reply_field_is_refused() -> None:
    def respond(request: dict[str, JsonValue]) -> Sequence[bytes]:
        return [ok(request, value={}, cmd="calc.exe")]

    with pytest.raises(ReplyInvalid):
        run(channel(FakeTransport(respond)).request("x"))


def test_the_error_message_never_repeats_what_the_guest_sent() -> None:
    def respond(request: dict[str, JsonValue]) -> Sequence[bytes]:
        return [ok(request, value={}, secret_field="SECRET-VALUE-123")]

    with pytest.raises(ReplyInvalid) as caught:
        run(channel(FakeTransport(respond)).request("x"))
    assert "SECRET-VALUE-123" not in str(caught.value)


def test_a_reply_for_a_request_that_was_never_made_ends_the_session() -> None:
    fake = FakeTransport(lambda request: [json.dumps({"id": 999, "ok": True}).encode() + b"\n"])

    async def go() -> None:
        chan = channel(fake)
        with pytest.raises(ReplyMismatch):
            await chan.request("x")
        with pytest.raises(ChannelClosed):
            await chan.request("y")

    run(go())
    assert fake.closed


def test_a_late_reply_to_an_earlier_request_is_skipped() -> None:
    def respond(request: dict[str, JsonValue]) -> Sequence[bytes]:
        late = json.dumps({"id": 0, "ok": True, "value": {"late": True}}).encode() + b"\n"
        return [late, ok(request, value={"right": True})]

    assert run(channel(FakeTransport(respond)).request("x")).value == {"right": True}


def test_endless_late_replies_end_the_session() -> None:
    def respond(request: dict[str, JsonValue]) -> Sequence[bytes]:
        return [json.dumps({"id": 0, "ok": True}).encode() + b"\n"] * 50

    with pytest.raises(ReplyMismatch):
        run(channel(FakeTransport(respond)).request("x"))


def test_a_reply_that_never_comes_times_out_and_closes_the_channel() -> None:
    fake = FakeTransport(lambda request: [])

    async def go() -> None:
        chan = channel(fake, timeout_s=0.05)
        with pytest.raises(ChannelTimeout):
            await chan.request("x")
        assert fake.closed
        with pytest.raises(ChannelClosed):
            await chan.request("y")

    run(go())


def test_a_reply_that_never_ends_is_cut_off_and_closes_the_channel() -> None:
    """Endless bytes with no newline: the cap trips, the skip to the next newline is itself capped."""
    fake = FakeTransport(lambda request: [b"z" * 60_000] * 200)

    async def go() -> None:
        chan = channel(fake, max_discard_bytes=1_000_000)
        with pytest.raises(ChannelClosed):
            await chan.request("x")

    run(go())
    assert fake.closed


def test_a_reply_that_trickles_forever_hits_the_timeout() -> None:
    state = {"n": 0}

    class Trickle(FakeTransport):
        async def read(self, limit: int) -> bytes:
            state["n"] += 1
            await asyncio.sleep(0.01)
            return b"."

    async def go() -> None:
        chan = channel(Trickle(), timeout_s=0.2)
        with pytest.raises((ChannelTimeout, ChannelClosed, ReplyTooLong)):
            await chan.request("x")

    run(go())


def test_a_guest_that_closes_the_pipe_ends_the_session() -> None:
    class Closed(FakeTransport):
        async def read(self, limit: int) -> bytes:
            return b""

    with pytest.raises(ChannelClosed):
        run(channel(Closed()).request("x"))


def test_a_guest_that_says_it_failed_is_quoted_capped_and_marked_untrusted() -> None:
    def respond(request: dict[str, JsonValue]) -> Sequence[bytes]:
        return [json.dumps({"id": request["id"], "ok": False, "error": "boom " * 500}).encode() + b"\n"]

    with pytest.raises(GuestRefused) as caught:
        run(channel(FakeTransport(respond)).request("x"))
    assert len(str(caught.value)) < 600
    assert "untrusted" in str(caught.value)


def test_every_channel_error_says_whether_the_session_survives() -> None:
    survives = {ReplyTooLong, ReplyInvalid, GuestRefused, RequestTooLarge}
    ends = {ReplyMismatch, ChannelTimeout, ChannelClosed}
    for cls in survives:
        assert issubclass(cls, ChannelError) and cls("x").ends_session is False
    for cls in ends:
        assert issubclass(cls, ChannelError) and cls("x").ends_session is True


# --------------------------------------------------------------------------- #
# Caps on what a reply carries
# --------------------------------------------------------------------------- #


def test_a_reply_with_more_items_than_the_cap_is_cut_and_says_so() -> None:
    items: list[JsonValue] = list(range(MAX_REPLY_ITEMS + 50))
    fake = FakeTransport(lambda request: [ok(request, items=items)])
    reply = run(channel(fake, max_line_bytes=1_000_000).request("x"))
    assert len(reply.items) == MAX_REPLY_ITEMS
    assert reply.cut is True
    assert reply.items[0] == 0 and reply.items[-1] == MAX_REPLY_ITEMS - 1


def test_a_reply_at_the_item_cap_is_not_marked_cut() -> None:
    items: list[JsonValue] = list(range(MAX_REPLY_ITEMS))
    reply = run(channel(FakeTransport(lambda request: [ok(request, items=items)])).request("x"))
    assert len(reply.items) == MAX_REPLY_ITEMS and reply.cut is False


def test_the_per_request_timeout_can_be_longer_for_a_slow_operation() -> None:
    fake = FakeTransport(lambda request: [])
    chan = VmChannel(fake, timeout_s=0.05, op_timeouts={"slow": 0.3})

    async def go() -> float:
        loop = asyncio.get_running_loop()
        start = loop.time()
        with pytest.raises(ChannelTimeout):
            await chan.request("slow")
        return loop.time() - start

    assert run(go()) >= 0.25


# --------------------------------------------------------------------------- #
# The real pipe transport (an ordinary pipe stands in for the VM's named pipe)
# --------------------------------------------------------------------------- #


def test_the_fd_transport_round_trips_through_a_real_pipe() -> None:
    to_guest_r, to_guest_w = os.pipe()
    from_guest_r, from_guest_w = os.pipe()

    def guest() -> None:
        line = b""
        while not line.endswith(b"\n"):
            line += os.read(to_guest_r, 1)
        request = json.loads(line)
        os.write(from_guest_w, ok(request, value={"echo": request["op"]}))

    thread = threading.Thread(target=guest, daemon=True)
    thread.start()

    async def go() -> None:
        chan = VmChannel(FdTransport(from_guest_r, to_guest_w))
        assert (await chan.request("hello")).value == {"echo": "hello"}
        await chan.close()

    run(go())
    thread.join(5)
    for fd in (to_guest_r, from_guest_w):
        os.close(fd)


def test_the_fd_transport_reports_the_end_of_the_pipe() -> None:
    read_fd, write_fd = os.pipe()
    sink_r, sink_w = os.pipe()
    os.close(write_fd)

    async def go() -> None:
        chan = VmChannel(FdTransport(read_fd, sink_w))
        with pytest.raises(ChannelClosed):
            await chan.request("hello")

    run(go())
    os.close(sink_r)


def test_a_timeout_on_the_fd_transport_does_not_hang_the_loop() -> None:
    read_fd, write_fd = os.pipe()  # nobody writes: the read thread stays blocked
    sink_r, sink_w = os.pipe()

    async def go() -> None:
        chan = VmChannel(FdTransport(read_fd, sink_w), timeout_s=0.1)
        with pytest.raises(ChannelTimeout):
            await chan.request("hello")

    run(go())
    os.close(write_fd)  # lets the abandoned reader thread end
    os.close(sink_r)


# --------------------------------------------------------------------------- #
# A guest that is not listening yet: the first requests of a boot are lost (found in the live check, task 12.6)
# --------------------------------------------------------------------------- #


def lossy(lost: int) -> FakeTransport:
    seen = 0

    def respond(request: dict[str, JsonValue]) -> Sequence[bytes]:
        nonlocal seen
        seen += 1
        return [] if seen <= lost else [ok(request, value={"echo": request["op"]})]

    return FakeTransport(respond)


def resending(fake: FakeTransport, every_s: float = 0.02) -> VmChannel:
    return VmChannel(fake, timeout_s=5.0, resend_every={"hello": every_s})


def test_hello_is_sent_again_until_the_guest_answers() -> None:
    fake = lossy(3)
    reply = run(resending(fake).request("hello"))
    assert reply.value == {"echo": "hello"}
    assert [r["id"] for r in fake.requests] == [1, 2, 3, 4]
    assert all(r["op"] == "hello" for r in fake.requests)


def test_answers_to_resent_hellos_that_arrive_after_the_first_are_skipped() -> None:
    """Three hellos were heard; the guest's answers to the second and third arrive after the first was taken."""
    fake = FakeTransport(lambda request: [])

    async def go() -> None:
        chan = resending(fake, every_s=0.01)
        task = asyncio.ensure_future(chan.request("hello"))
        while len(fake.requests) < 3:
            await asyncio.sleep(0.005)
        for request in fake.requests[:3]:
            fake._inbox.put_nowait(ok(request, value={"echo": "hello"}))
        await task
        fake.respond = lambda request: [ok(request, value={"echo": request["op"]})]
        assert (await chan.request("registers")).value == {"echo": "registers"}

    run(go())


def test_hello_gives_up_at_its_own_timeout_and_the_link_is_closed() -> None:
    fake = lossy(10_000)
    chan = VmChannel(fake, timeout_s=5.0, op_timeouts={"hello": 0.1}, resend_every={"hello": 0.02})
    with pytest.raises(ChannelTimeout):
        run(chan.request("hello"))
    assert chan.closed and len(fake.requests) >= 3


def test_only_the_named_ops_are_sent_again() -> None:
    fake = lossy(10_000)
    chan = VmChannel(fake, timeout_s=0.1, resend_every={"hello": 0.01})
    with pytest.raises(ChannelTimeout):
        run(chan.request("registers"))
    assert len(fake.requests) == 1


def test_noise_the_firmware_writes_before_the_agent_answers_is_skipped() -> None:
    """The UEFI firmware and boot loader write escape sequences to the serial port; none of it ends in a newline."""
    seen = 0

    def respond(request: dict[str, JsonValue]) -> Sequence[bytes]:
        nonlocal seen
        seen += 1
        noise = [b"\x1b[2J\x1b[01;01H\x1b[=3h", b"BdsDxe: loading Boot0001\r\n", b"\xff\xfe not text \n"]
        return [*noise, b"\x1b[2J" + ok(request, value={"echo": "hello"})] if seen > 1 else noise

    fake = FakeTransport(respond)
    assert run(resending(fake).request("hello")).value == {"echo": "hello"}


def test_after_the_agent_has_answered_a_line_that_is_not_a_reply_still_ends_the_exchange() -> None:
    fake = FakeTransport(lambda request: [b"garbage\n"])
    with pytest.raises(ReplyInvalid):
        run(channel(fake).request("registers"))


@pytest.mark.skipif(os.name != "nt", reason="the other platforms abandon the blocked reader thread instead of cancelling it")
def test_a_read_that_timed_out_does_not_swallow_the_bytes_that_come_later() -> None:
    read_fd, write_fd = os.pipe()
    sink_r, sink_w = os.pipe()
    transport = FdTransport(read_fd, sink_w)

    async def go() -> bytes:
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(transport.read(10), 0.1)
        os.write(write_fd, b"hello")
        return await asyncio.wait_for(transport.read(10), 2)

    assert run(go()) == b"hello"
    for fd in (write_fd, sink_r):
        os.close(fd)
