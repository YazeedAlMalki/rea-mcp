"""Phase 12, task 4: the five read-tier debug capabilities, answered by a fake guest agent.

The real agent, cdb and Frida are covered by the live checks on ym-dell (task 12.6); the agent's own parsing of cdb's
output is covered by tests/test_phase12_agent.py.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable, Mapping
from pathlib import Path

import pytest
from pydantic import JsonValue
from test_phase12_vm import FakeVBox, controller, q

from rea_mcp.adapters.debugger import PAGE_CAP, DebuggerBackend
from rea_mcp.adapters.vm import VBoxResult, VmSettings
from rea_mcp.adapters.vm_protocol import ChannelTimeout, GuestRefused, Reply, ReplyInvalid
from rea_mcp.core.models import (
    BackendKind,
    BackendResult,
    Capability,
    CapabilityListing,
    DebugMemoryArgs,
    DebugModulesArgs,
    DebugRegistersArgs,
    DebugStackArgs,
    DebugTraceArgs,
    ErrorCategory,
    SecurityTier,
    ToolResponse,
)
from rea_mcp.core.router import BackendCall, BackendError, RefusedError, UnsupportedOperationError
from rea_mcp.core.security import tier_of
from rea_mcp.server import KNOWN_ENV, ReaApp, load_config

READS = (
    Capability.DEBUG_REGISTERS, Capability.DEBUG_MEMORY, Capability.DEBUG_STACK, Capability.DEBUG_MODULES,
    Capability.DEBUG_TRACE,
)

Handler = Callable[[dict[str, JsonValue]], Reply]


def reply(items: list[JsonValue] | None = None, value: Mapping[str, JsonValue] | None = None, cut: bool = False) -> Reply:
    return Reply(tuple(items or ()), dict(value or {}), cut)


def frames(count: int) -> list[JsonValue]:
    return [
        {"index": i, "sp": f"0x{0x7FFE0000 + i * 16:x}", "ret": f"0x{0x140001000 + i:x}", "site": f"app!func{i}+0x{i:x}"}
        for i in range(count)
    ]


class FakeAgent:
    """The agent inside the guest, as the server sees it: ``handlers`` map an operation to its reply."""

    def __init__(self, **handlers: Handler) -> None:
        self.handlers = handlers
        self.calls: list[tuple[str, dict[str, JsonValue]]] = []
        self.closed = False

    async def request(self, op: str, **fields: JsonValue) -> Reply:
        self.calls.append((op, dict(fields)))
        handler = self.handlers.get(op)
        if handler is None:
            raise GuestRefused(f"{op} failed in the guest; it said (untrusted): \"unknown operation\"")
        return handler(dict(fields))

    async def close(self) -> None:
        self.closed = True


def default_agent() -> FakeAgent:
    def page(records: list[JsonValue]) -> Handler:
        def serve(args: dict[str, JsonValue]) -> Reply:
            offset, limit = args["offset"], args["limit"]
            assert isinstance(offset, int) and isinstance(limit, int)
            return reply(items=records[offset: offset + limit])
        return serve

    return FakeAgent(
        registers=lambda args: reply(items=[
            {"name": "rip", "value": "0x140001000"}, {"name": "rsp", "value": "0x7ffe0000"}, {"name": "rax", "value": "0x2a"},
        ]),
        memory=lambda args: reply(value={"hex": ("4d5a9000" + "00" * 28)[: 2 * int(str(args["size"]))]}),
        stack=page(frames(450)),
        modules=page([
            {"name": "app.exe", "base": "0x140000000", "size": 0x20000},
            {"name": "ntdll.dll", "base": "0x7ff800000000", "size": 0x1F0000},
            {"name": "kernel32.dll", "base": "0x7ff7f0000000", "size": 0xC0000},
        ]),
        trace=page([
            {"seq": 1, "thread": 4, "args": ["0x1", "0x2"], "retval": "0x0"},
            {"seq": 2, "thread": 4, "args": ["0x3"], "retval": None},
        ]),
    )


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def make_backend(fake: FakeVBox | None = None, clock: Clock | None = None) -> tuple[DebuggerBackend, FakeVBox]:
    vbox = fake or FakeVBox()
    backend = DebuggerBackend(VmSettings("rea-vm", "rea-clean", None), controller=controller(vbox), clock=clock or Clock(), recheck_s=60.0)
    return backend, vbox


def call(capability: Capability, args: object, offset: int = 0) -> BackendCall:
    assert isinstance(args, (DebugRegistersArgs, DebugMemoryArgs, DebugStackArgs, DebugModulesArgs, DebugTraceArgs))
    return BackendCall(None, capability, args, offset, None)


def started(agent: FakeAgent | None = None, fake: FakeVBox | None = None) -> tuple[DebuggerBackend, FakeAgent, FakeVBox]:
    backend, vbox = make_backend(fake)
    live = agent or default_agent()
    asyncio.run(backend.start())
    vbox.values["VMState"] = q("running")  # a session means the VM is up
    backend.adopt_session(live)
    return backend, live, vbox


def execute(backend: DebuggerBackend, capability: Capability, args: object, offset: int = 0) -> BackendResult:
    return asyncio.run(backend.execute(call(capability, args, offset)))


# --------------------------------------------------------------------------- #
# The five capabilities
# --------------------------------------------------------------------------- #


def test_the_five_read_capabilities_are_read_tier_and_belong_to_the_debugger() -> None:
    assert all(tier_of(c) is SecurityTier.READ_ONLY for c in READS)
    backend, _ = make_backend()
    assert backend.kind is BackendKind.DEBUGGER


def test_registers_come_back_one_item_each() -> None:
    backend, agent, _ = started()
    result = execute(backend, Capability.DEBUG_REGISTERS, DebugRegistersArgs(capability="debug_registers"))
    assert [i.label for i in result.items] == ["rip", "rsp", "rax"]
    assert json.loads(result.items[0].text) == {"name": "rip", "value": "0x140001000"}
    assert agent.calls == [("registers", {})]
    assert result.next_offset is None


def test_memory_comes_back_as_hex_dump_rows_with_the_address_and_ascii() -> None:
    backend, agent, _ = started()
    result = execute(backend, Capability.DEBUG_MEMORY, DebugMemoryArgs(capability="debug_memory", address=0x140000000, size=16))
    assert len(result.items) == 1
    assert result.items[0].label == "0x0000000140000000"
    assert result.items[0].text.startswith("0x0000000140000000  4d 5a 90 00 00 00 00 00")
    assert result.items[0].text.endswith("|MZ..............|")
    assert agent.calls == [("memory", {"address": "0x140000000", "size": 16})]


def test_memory_of_more_than_one_row_is_one_item_per_sixteen_bytes() -> None:
    backend, agent, _ = started()
    agent.handlers["memory"] = lambda args: reply(value={"hex": "41" * int(str(args["size"]))})
    result = execute(backend, Capability.DEBUG_MEMORY, DebugMemoryArgs(capability="debug_memory", address=0x1000, size=40))
    assert [i.label for i in result.items] == ["0x0000000000001000", "0x0000000000001010", "0x0000000000001020"]
    assert result.items[2].text.endswith("|AAAAAAAA        |")


def test_the_largest_memory_read_is_bounded() -> None:
    backend, agent, _ = started()
    agent.handlers["memory"] = lambda args: reply(value={"hex": "00" * int(str(args["size"]))})
    result = execute(backend, Capability.DEBUG_MEMORY, DebugMemoryArgs(capability="debug_memory", address=0, size=4096))
    assert len(result.items) == 256


def test_memory_past_the_end_of_the_address_space_is_refused_before_the_guest_is_asked() -> None:
    backend, agent, _ = started()
    with pytest.raises(RefusedError) as caught:
        execute(backend, Capability.DEBUG_MEMORY, DebugMemoryArgs.model_validate({"capability": "debug_memory", "address": "0xfffffffffffffff8", "size": 16}))
    assert caught.value.category is ErrorCategory.INVALID_REQUEST
    assert agent.calls == []


@pytest.mark.parametrize("hex_text", ["", "zz", "4d5a", "4D5A9000" * 8, "4d5"])
def test_memory_of_the_wrong_length_or_not_hex_is_refused(hex_text: str) -> None:
    backend, agent, _ = started()
    agent.handlers["memory"] = lambda args: reply(value={"hex": hex_text})
    with pytest.raises(BackendError, match="malformed"):
        execute(backend, Capability.DEBUG_MEMORY, DebugMemoryArgs(capability="debug_memory", address=0x1000, size=16))


def test_the_stack_is_paged_and_the_second_page_continues_where_the_first_ended() -> None:
    backend, agent, _ = started()
    first = execute(backend, Capability.DEBUG_STACK, DebugStackArgs(capability="debug_stack", limit=100))
    assert len(first.items) == 100 and first.next_offset == 100
    assert json.loads(first.items[0].text)["site"] == "app!func0+0x0"
    second = execute(backend, Capability.DEBUG_STACK, DebugStackArgs(capability="debug_stack", limit=100), offset=100)
    assert json.loads(second.items[0].text)["index"] == 100
    assert agent.calls[1] == ("stack", {"offset": 100, "limit": 101})  # one more than the page, to prove there is more


def test_the_last_page_has_no_next_offset() -> None:
    backend, _, _ = started()
    last = execute(backend, Capability.DEBUG_STACK, DebugStackArgs(capability="debug_stack", limit=100), offset=400)
    assert len(last.items) == 50 and last.next_offset is None


def test_a_page_is_never_larger_than_the_page_cap_whatever_limit_is_asked() -> None:
    backend, agent, _ = started()
    result = execute(backend, Capability.DEBUG_STACK, DebugStackArgs(capability="debug_stack", limit=1000))
    assert len(result.items) == PAGE_CAP and result.next_offset == PAGE_CAP
    assert agent.calls[0] == ("stack", {"offset": 0, "limit": PAGE_CAP + 1})


def test_modules_can_be_filtered_by_name() -> None:
    backend, agent, _ = started()
    agent.handlers["modules"] = lambda args: reply(items=[{"name": "ntdll.dll", "base": "0x7ff800000000", "size": 1}] if args.get("filter") == "ntdll" else [])
    result = execute(backend, Capability.DEBUG_MODULES, DebugModulesArgs(capability="debug_modules", filter="ntdll"))
    assert [i.label for i in result.items] == ["ntdll.dll"]
    assert agent.calls[0] == ("modules", {"offset": 0, "limit": 101, "filter": "ntdll"})


def test_modules_without_a_filter_send_none() -> None:
    backend, agent, _ = started()
    result = execute(backend, Capability.DEBUG_MODULES, DebugModulesArgs(capability="debug_modules"))
    assert len(result.items) == 3 and "filter" not in agent.calls[0][1]


def test_trace_asks_for_the_function_by_address_and_pages_what_was_recorded() -> None:
    backend, agent, _ = started()
    result = execute(backend, Capability.DEBUG_TRACE, DebugTraceArgs(capability="debug_trace", address=0x140001230, limit=1))
    assert len(result.items) == 1 and result.next_offset == 1
    assert json.loads(result.items[0].text) == {"seq": 1, "thread": 4, "args": ["0x1", "0x2"], "retval": "0x0"}
    assert agent.calls[0] == ("trace", {"address": "0x140001230", "offset": 0, "limit": 2})


@pytest.mark.parametrize("capability,args,handler,records", [
    (Capability.DEBUG_REGISTERS, DebugRegistersArgs(capability="debug_registers"), "registers",
     [{"name": "rip", "value": "not-hex"}]),
    (Capability.DEBUG_REGISTERS, DebugRegistersArgs(capability="debug_registers"), "registers",
     [{"name": "rip", "value": "0x1", "extra": 1}]),
    (Capability.DEBUG_REGISTERS, DebugRegistersArgs(capability="debug_registers"), "registers", ["rip=0x1"]),
    (Capability.DEBUG_STACK, DebugStackArgs(capability="debug_stack"), "stack",
     [{"index": "0", "sp": "0x1", "ret": "0x2", "site": "x"}]),
    (Capability.DEBUG_STACK, DebugStackArgs(capability="debug_stack"), "stack",
     [{"index": 0, "sp": "0x1", "ret": "0x2", "site": "x" * 1000}]),
    (Capability.DEBUG_STACK, DebugStackArgs(capability="debug_stack"), "stack",
     [{"index": 0, "sp": "0x1", "ret": "0x2", "site": "x", "cmd": "calc"}]),
    (Capability.DEBUG_MODULES, DebugModulesArgs(capability="debug_modules"), "modules",
     [{"name": "a.dll", "base": "1000", "size": 1}]),
    (Capability.DEBUG_MODULES, DebugModulesArgs(capability="debug_modules"), "modules",
     [{"name": "a.dll", "base": "0x1000", "size": -5}]),
    (Capability.DEBUG_TRACE, DebugTraceArgs(capability="debug_trace", address=1), "trace",
     [{"seq": 1, "thread": 1, "args": ["0x1"] * 40, "retval": None}]),
    (Capability.DEBUG_TRACE, DebugTraceArgs(capability="debug_trace", address=1), "trace",
     [{"seq": 1, "thread": 1, "args": [5], "retval": None}]),
])
def test_a_record_that_is_not_what_the_protocol_allows_is_refused(
    capability: Capability, args: object, handler: str, records: list[JsonValue]
) -> None:
    backend, agent, _ = started()
    agent.handlers[handler] = lambda a: reply(items=records)
    with pytest.raises(BackendError, match="malformed"):
        execute(backend, capability, args)


def test_a_guest_that_sends_more_records_than_asked_is_refused() -> None:
    backend, agent, _ = started()
    agent.handlers["stack"] = lambda args: reply(items=frames(50))
    with pytest.raises(BackendError, match="more records than asked"):
        execute(backend, Capability.DEBUG_STACK, DebugStackArgs(capability="debug_stack", limit=10))


def test_a_reply_the_channel_had_to_cut_is_refused() -> None:
    backend, agent, _ = started()
    agent.handlers["stack"] = lambda args: reply(items=frames(10), cut=True)
    with pytest.raises(BackendError, match="more records than asked"):
        execute(backend, Capability.DEBUG_STACK, DebugStackArgs(capability="debug_stack", limit=10))


def test_text_from_the_target_is_kept_as_evidence_not_trusted() -> None:
    backend, agent, _ = started()
    agent.handlers["modules"] = lambda args: reply(items=[{"name": "evil\x1b[31m.dll\n", "base": "0x1000", "size": 1}])
    result = execute(backend, Capability.DEBUG_MODULES, DebugModulesArgs(capability="debug_modules"))
    assert result.items[0].channel == "artifact"
    assert "\n" not in result.items[0].label


# --------------------------------------------------------------------------- #
# No session, a lost session, a refusing guest
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("capability,args", [
    (Capability.DEBUG_REGISTERS, DebugRegistersArgs(capability="debug_registers")),
    (Capability.DEBUG_MEMORY, DebugMemoryArgs(capability="debug_memory", address=0x1000, size=16)),
    (Capability.DEBUG_STACK, DebugStackArgs(capability="debug_stack")),
    (Capability.DEBUG_MODULES, DebugModulesArgs(capability="debug_modules")),
    (Capability.DEBUG_TRACE, DebugTraceArgs(capability="debug_trace", address=0x1000)),
])
def test_every_read_says_to_start_a_session_before_one_exists(capability: Capability, args: object) -> None:
    backend, _ = make_backend()
    asyncio.run(backend.start())
    with pytest.raises(RefusedError) as caught:
        execute(backend, capability, args)
    assert caught.value.category is ErrorCategory.INVALID_STATE
    assert "no debug session; start one with debugger_control" in caught.value.message


def test_a_guest_that_refuses_keeps_the_session() -> None:
    backend, agent, vbox = started()
    agent.handlers["registers"] = lambda args: (_ for _ in ()).throw(GuestRefused("registers failed in the guest; it said (untrusted): \"not stopped\""))
    with pytest.raises(BackendError, match="not stopped"):
        execute(backend, Capability.DEBUG_REGISTERS, DebugRegistersArgs(capability="debug_registers"))
    assert not agent.closed and "controlvm poweroff" not in vbox.verbs()
    agent.handlers["registers"] = lambda args: reply(items=[{"name": "rip", "value": "0x1"}])
    assert execute(backend, Capability.DEBUG_REGISTERS, DebugRegistersArgs(capability="debug_registers")).items


def test_a_bad_reply_keeps_the_session() -> None:
    backend, agent, _ = started()
    agent.handlers["registers"] = lambda args: (_ for _ in ()).throw(ReplyInvalid("the guest sent a reply the protocol does not allow"))
    with pytest.raises(BackendError, match="protocol does not allow"):
        execute(backend, Capability.DEBUG_REGISTERS, DebugRegistersArgs(capability="debug_registers"))
    assert not agent.closed


def test_a_lost_link_powers_the_vm_off_and_ends_the_session() -> None:
    backend, agent, vbox = started()
    agent.handlers["registers"] = lambda args: (_ for _ in ()).throw(ChannelTimeout("the guest did not answer registers within 30 s"))
    with pytest.raises(BackendError, match="debug session was lost"):
        execute(backend, Capability.DEBUG_REGISTERS, DebugRegistersArgs(capability="debug_registers"))
    assert agent.closed
    assert "controlvm poweroff" in vbox.verbs()
    with pytest.raises(RefusedError, match="no debug session"):
        execute(backend, Capability.DEBUG_REGISTERS, DebugRegistersArgs(capability="debug_registers"))


def test_the_session_is_still_dropped_when_powering_off_fails() -> None:
    backend, agent, vbox = started()
    vbox.refuse["controlvm"] = VBoxResult(1, "", "VBoxManage: error: not running", False)
    agent.handlers["registers"] = lambda args: (_ for _ in ()).throw(ChannelTimeout("silent"))
    with pytest.raises(BackendError, match="debug session was lost"):
        execute(backend, Capability.DEBUG_REGISTERS, DebugRegistersArgs(capability="debug_registers"))
    with pytest.raises(RefusedError, match="no debug session"):
        execute(backend, Capability.DEBUG_REGISTERS, DebugRegistersArgs(capability="debug_registers"))


def test_the_generation_changes_when_a_session_starts_and_ends_so_old_cursors_die() -> None:
    backend, _ = make_backend()
    asyncio.run(backend.start())
    backend.adopt_session(default_agent())
    before = execute(backend, Capability.DEBUG_REGISTERS, DebugRegistersArgs(capability="debug_registers")).generation
    asyncio.run(backend.end_session())
    backend.adopt_session(default_agent())
    after = execute(backend, Capability.DEBUG_REGISTERS, DebugRegistersArgs(capability="debug_registers")).generation
    assert after > before


def test_ending_a_session_closes_the_link() -> None:
    backend, agent, _ = started()
    asyncio.run(backend.end_session())
    assert agent.closed


# --------------------------------------------------------------------------- #
# G5: unsupported until the VM is configured and clean
# --------------------------------------------------------------------------- #


def test_read_capabilities_are_unsupported_until_the_vm_is_configured_and_clean() -> None:
    backend, _ = make_backend()
    assert not any(backend.supports(c) for c in READS)  # not checked yet
    asyncio.run(backend.start())
    assert all(backend.supports(c) for c in READS)
    assert backend.diagnostics() == ()


def test_a_vm_with_a_network_adapter_supports_nothing_and_says_why() -> None:
    fake = FakeVBox()
    fake.values["nic1"] = q("nat")
    backend, _ = make_backend(fake)
    asyncio.run(backend.start())
    assert not any(backend.supports(c) for c in READS)
    assert any("network adapter 1" in d for d in backend.diagnostics())


def test_a_vm_that_is_not_registered_supports_nothing() -> None:
    backend, _ = make_backend(FakeVBox({}))
    asyncio.run(backend.start())
    assert not any(backend.supports(c) for c in READS) and backend.diagnostics()


def test_other_capabilities_are_never_supported() -> None:
    backend, _ = make_backend()
    asyncio.run(backend.start())
    assert not backend.supports(Capability.DECOMPILE) and not backend.supports(Capability.DEBUGGER_CONTROL)


def test_an_adapter_added_later_is_noticed_at_the_next_check_and_supports_flips_off() -> None:
    clock = Clock()
    backend, vbox = make_backend(clock=clock)
    asyncio.run(backend.start())
    assert backend.supports(Capability.DEBUG_STACK)
    vbox.values["nic2"] = q("nat")
    clock.now += 10  # inside the interval: the answer is reused
    asyncio.run(backend.start())
    assert backend.supports(Capability.DEBUG_STACK)
    clock.now += 61
    asyncio.run(backend.start())
    assert not backend.supports(Capability.DEBUG_STACK)
    assert any("network adapter 2" in d for d in backend.diagnostics())


def test_a_failed_check_is_retried_at_the_next_call_not_after_the_interval() -> None:
    fake = FakeVBox()
    fake.values["nic1"] = q("nat")
    backend, vbox = make_backend(fake)
    asyncio.run(backend.start())
    assert not backend.supports(Capability.DEBUG_STACK)
    vbox.values["nic1"] = q("none")
    asyncio.run(backend.start())
    assert backend.supports(Capability.DEBUG_STACK)


def test_an_unready_backend_refuses_to_execute() -> None:
    fake = FakeVBox()
    fake.values["nic1"] = q("nat")
    backend, _ = make_backend(fake)
    with pytest.raises(UnsupportedOperationError):
        execute(backend, Capability.DEBUG_REGISTERS, DebugRegistersArgs(capability="debug_registers"))


def test_a_session_does_not_survive_a_vm_that_stopped_being_clean() -> None:
    clock = Clock()
    backend, vbox = make_backend(clock=clock)
    asyncio.run(backend.start())
    backend.adopt_session(default_agent())
    vbox.values["nic1"] = q("nat")
    clock.now += 61
    asyncio.run(backend.start())
    with pytest.raises(UnsupportedOperationError):
        execute(backend, Capability.DEBUG_REGISTERS, DebugRegistersArgs(capability="debug_registers"))


# --------------------------------------------------------------------------- #
# Through the real server wiring
# --------------------------------------------------------------------------- #


def app_with(backend: DebuggerBackend, tmp_path: Path) -> ReaApp:
    env = {"REA_ALLOWED_ROOTS": str(tmp_path), "REA_VM_NAME": "rea-vm"}
    return ReaApp(load_config(env), env, extra_backends=(backend,))


def query(app: ReaApp, args: dict[str, object]) -> ToolResponse:
    outcome = asyncio.run(app.router.call("rea_query", "s1", json.dumps({"args": args})))
    assert isinstance(outcome, ToolResponse)
    return outcome


def test_rea_query_serves_the_stack_with_a_cursor_for_the_next_page(tmp_path: Path) -> None:
    backend, _, _ = started()
    app = app_with(backend, tmp_path)
    first = query(app, {"capability": "debug_stack", "limit": 3})
    assert first.status == "ok" and len(first.fragments) == 3 and first.meta is not None and first.meta.next_cursor
    assert first.meta.backend is BackendKind.DEBUGGER
    second = query(app, {"capability": "debug_stack", "limit": 3, "cursor": first.meta.next_cursor})
    assert second.status == "ok" and json.loads(second.fragments[0].text)["index"] == 3


def test_rea_query_says_to_start_a_session_when_there_is_none(tmp_path: Path) -> None:
    backend, _ = make_backend()
    response = query(app_with(backend, tmp_path), {"capability": "debug_registers"})
    assert response.status == "error" and response.error is not None
    assert response.error.category is ErrorCategory.INVALID_STATE
    assert "debugger_control" in response.error.message


def test_rea_query_refuses_a_field_the_schema_does_not_know(tmp_path: Path) -> None:
    backend, _, _ = started()
    response = query(app_with(backend, tmp_path), {"capability": "debug_registers", "command": "!process 0 0"})
    assert response.status == "error" and response.error is not None
    assert response.error.category is ErrorCategory.INVALID_REQUEST


def test_rea_capabilities_lists_the_five_as_read_only_and_enabled_with_a_clean_vm(tmp_path: Path) -> None:
    backend, _ = make_backend()
    app = app_with(backend, tmp_path)
    listing = asyncio.run(app.router.call("rea_capabilities", "s1", "{}"))
    assert isinstance(listing, CapabilityListing)
    entries = {e.capability: e for e in listing.entries}
    for capability in READS:
        assert entries[capability].tier is SecurityTier.READ_ONLY and entries[capability].enabled


def test_the_settings_are_known_to_the_server() -> None:
    assert {"REA_VM_NAME", "REA_VM_SNAPSHOT", "REA_VBOXMANAGE"} <= KNOWN_ENV
