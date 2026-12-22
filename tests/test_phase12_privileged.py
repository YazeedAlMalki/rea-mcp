"""Phase 12, task 5: ``debugger_control`` and ``write_memory`` on the debugger backend, with a fake VM, disc builder and guest.

The real VM, disc helper, cdb and Frida are covered by the live checks on ym-dell (task 12.6); the agent's own handling of
these operations is covered by tests/test_phase12_agent.py.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import pytest
from pydantic import JsonValue
from test_phase12_disc import HELPER_RUNNING, OPENED, WATCHED, watch
from test_phase12_read import Clock, FakeAgent, reply
from test_phase12_vm import FakeVBox, controller, q

from rea_mcp.adapters.debugger import DebuggerBackend, GuestLink
from rea_mcp.adapters.vm import VBoxResult, VmSettings
from rea_mcp.adapters.vm_disc import Disc, DiscError
from rea_mcp.adapters.vm_protocol import ChannelTimeout, GuestRefused, Reply
from rea_mcp.core.models import (
    BackendResult,
    Capability,
    DebuggerControlArgs,
    DebugRegistersArgs,
    ErrorCategory,
    ToolResponse,
    WriteMemoryArgs,
)
from rea_mcp.core.router import BackendCall, BackendError, RefusedError, UnsupportedOperationError
from rea_mcp.server import ReaApp, load_config

TARGET_BYTES = b"MZ" + b"\x00" * 200
TARGET_SHA = hashlib.sha256(TARGET_BYTES).hexdigest()
WHY = "look at how the sample decodes its config"


class Events:
    """One ordered record of what the fakes were asked, across the VM, the disc builder and the guest."""

    def __init__(self) -> None:
        self.items: list[str] = []

    def add(self, event: str) -> None:
        self.items.append(event)

    def summary(self) -> list[str]:
        out: list[str] = []
        for event in self.items:
            if event == "check" and out and out[-1] == "check":
                continue
            out.append(event)
        return out


class RecordingVBox(FakeVBox):
    def __init__(self, events: Events) -> None:
        super().__init__()  # the settings are the clean ones; ``restoring`` may be changed by a test
        self.events = events

    async def run(self, *args: str) -> VBoxResult:
        if args[0] == "showvminfo":
            self.events.add("check")
        elif args[0] == "snapshot":
            self.events.add(f"snapshot {args[2]}")
        elif args[0] == "controlvm":
            self.events.add(f"controlvm {args[2]}")
        elif args[0] == "storageattach":
            self.events.add("detach disc" if args[-1] == "emptydrive" else "attach disc")
        else:
            self.events.add(args[0])
        return await super().run(*args)


class FakeDiscBuilder:
    def __init__(self, events: Events, content: bytes = TARGET_BYTES) -> None:
        self.events = events
        self.content = content
        self.scratch: Path | None = None
        self.targets: list[Path] = []
        self.fail: str | None = None

    async def build(self, target: Path, scratch: Path) -> Disc:
        self.events.add("disc built")
        self.scratch = scratch
        self.targets.append(target)
        if self.fail is not None:
            raise DiscError(self.fail)
        iso = scratch / "target.iso"
        HELPER_RUNNING[0] = True  # this fake plays the separate helper process, whose file work is not the server's
        try:
            iso.write_bytes(b"ISO" + self.content)
        finally:
            HELPER_RUNNING[0] = False
        return Disc(iso, hashlib.sha256(self.content).hexdigest(), len(self.content))


class Rig:
    def __init__(self, tmp_path: Path, *, restoring_nic: bool = False) -> None:
        self.events = Events()
        self.vbox = RecordingVBox(self.events)
        if restoring_nic:
            self.vbox.restoring["nic1"] = q("nat")
        self.builder = FakeDiscBuilder(self.events)
        self.clock = Clock()
        self.agents: list[FakeAgent] = []
        self.tweaks: list[Callable[[FakeAgent], None]] = []  # a test's changes to each new guest
        self.hello_fails = False
        self.scratch_base = tmp_path / "scratch"
        self.target = tmp_path / "sample.exe"
        self.target.write_bytes(TARGET_BYTES)
        self.backend = DebuggerBackend(
            VmSettings("rea-vm", "rea-clean", None),
            controller=controller(self.vbox),
            clock=self.clock,
            recheck_s=60.0,
            disc_builder=self.builder,
            link_factory=self.open_link,
            scratch_base=self.scratch_base,
        )

    async def open_link(self) -> GuestLink:
        agent = self.new_agent()
        self.agents.append(agent)
        return agent

    def new_agent(self) -> FakeAgent:
        events = self.events

        def hello(args: dict[str, JsonValue]) -> Reply:
            if self.hello_fails:
                raise ChannelTimeout("the guest did not answer hello")
            events.add("agent:hello")
            return reply(value={"agent": "rea-guest-agent", "version": 1})

        def fetch(args: dict[str, JsonValue]) -> Reply:
            events.add("agent:fetch_target")
            return reply(value={"sha256": TARGET_SHA, "size": len(TARGET_BYTES)})

        def launch(args: dict[str, JsonValue]) -> Reply:
            events.add("agent:launch")
            return reply(value={"state": "stopped", "pc": "0x140001000"})

        def control(args: dict[str, JsonValue]) -> Reply:
            events.add(f"agent:control {args['action']}")
            return reply(value={"state": "stopped", "pc": "0x140001010"})

        def write(args: dict[str, JsonValue]) -> Reply:
            events.add("agent:write_memory")
            data = args["data"]
            assert isinstance(data, str)
            return reply(value={"written": len(data) // 2})

        agent = FakeAgent(
            hello=hello, fetch_target=fetch, launch=launch, control=control, write_memory=write,
            registers=lambda args: reply(items=[{"name": "rip", "value": "0x140001000"}]),
        )
        for tweak in self.tweaks:
            tweak(agent)
        return agent

    def guest(self, op: str, handler: Callable[[dict[str, JsonValue]], Reply]) -> None:
        """Change how every guest answers ``op`` (also the one that is already open)."""
        self.tweaks.append(lambda agent: agent.handlers.__setitem__(op, handler))
        for agent in self.agents:
            agent.handlers[op] = handler

    @property
    def agent(self) -> FakeAgent:
        return self.agents[-1]

    def start(self, engine: str = "cdb") -> BackendResult:
        return self.call("debugger_control", action="start", target=str(self.target), engine=engine)

    def call(self, capability: str, **fields: object) -> BackendResult:
        body: dict[str, object] = {"capability": capability, **fields}
        if capability == "write_memory":
            return self.run_write(WriteMemoryArgs.model_validate({"justification": WHY, **body}))
        args = DebuggerControlArgs.model_validate({"justification": WHY, **body})
        resolved = self.target if args.action == "start" else None
        return asyncio.run(self.backend.execute(BackendCall(None, Capability.DEBUGGER_CONTROL, args, 0, resolved)))

    def run_write(self, args: WriteMemoryArgs) -> BackendResult:
        return asyncio.run(self.backend.execute(BackendCall(None, Capability.WRITE_MEMORY, args, 0, None)))

    def read_registers(self) -> BackendResult:
        args = DebugRegistersArgs(capability="debug_registers")
        return asyncio.run(self.backend.execute(BackendCall(None, Capability.DEBUG_REGISTERS, args, 0, None)))

    def has_session(self) -> bool:
        try:
            self.read_registers()
        except RefusedError:
            return False
        return True


def refusing(message: str) -> Callable[[dict[str, JsonValue]], Reply]:
    def handler(args: dict[str, JsonValue]) -> Reply:
        raise GuestRefused(message)

    return handler


def timing_out(message: str) -> Callable[[dict[str, JsonValue]], Reply]:
    def handler(args: dict[str, JsonValue]) -> Reply:
        raise ChannelTimeout(message)

    return handler


@pytest.fixture
def rig(tmp_path: Path) -> Rig:
    made = Rig(tmp_path)
    asyncio.run(made.backend.start())
    made.events.items.clear()  # the backend's own first look at the VM is not part of what the tests follow
    return made


# --------------------------------------------------------------------------- #
# The arguments
# --------------------------------------------------------------------------- #


def test_start_without_a_target_is_invalid() -> None:
    with pytest.raises(ValueError, match="needs a target"):
        DebuggerControlArgs.model_validate({"capability": "debugger_control", "action": "start", "justification": WHY})


@pytest.mark.parametrize("fields,match", [
    ({"action": "continue", "target": "x.exe"}, "only start takes a target"),
    ({"action": "continue", "engine": "frida"}, "only start takes an engine"),
    ({"action": "run_to"}, "needs an address"),
    ({"action": "add_breakpoint"}, "needs an address"),
    ({"action": "step_over", "address": 4096}, "takes no address"),
    ({"action": "start", "target": "x.exe", "address": 4096}, "takes no address"),
])
def test_the_fields_must_match_the_action(fields: dict[str, object], match: str) -> None:
    with pytest.raises(ValueError, match=match):
        DebuggerControlArgs.model_validate({"capability": "debugger_control", "justification": WHY, **fields})


def test_the_engine_is_cdb_or_frida_and_defaults_to_cdb() -> None:
    base: dict[str, object] = {"capability": "debugger_control", "action": "start", "target": "x.exe", "justification": WHY}
    assert DebuggerControlArgs.model_validate(base).engine == "cdb"
    assert DebuggerControlArgs.model_validate({**base, "engine": "frida"}).engine == "frida"
    with pytest.raises(ValueError):
        DebuggerControlArgs.model_validate({**base, "engine": "gdb"})


# --------------------------------------------------------------------------- #
# start
# --------------------------------------------------------------------------- #


def test_start_follows_the_fixed_order(rig: Rig) -> None:
    result = rig.start()
    assert rig.events.summary() == [
        "check",  # every action runs problems() first
        "disc built",
        "check",  # the restore step looks again before it touches the VM
        "snapshot restore",
        "check",  # ... and again on the restored settings
        "startvm",
        "agent:hello",
        "attach disc",
        "agent:fetch_target",
        "detach disc",
        "agent:launch",
    ]
    order = [e for e in rig.events.summary() if e != "check"]
    assert order == [
        "disc built", "snapshot restore", "startvm", "agent:hello", "attach disc", "agent:fetch_target",
        "detach disc", "agent:launch",
    ]
    assert json.loads(result.items[0].text) == {"action": "start", "engine": "cdb", "state": "stopped", "pc": "0x140001000"}


def test_a_failed_start_leaves_the_drive_empty_and_the_next_start_works(rig: Rig) -> None:
    rig.guest("fetch_target", refusing("the copy failed"))
    with pytest.raises(BackendError):
        rig.start()
    assert rig.vbox.values['"SATA-1-0"'] == q("emptydrive")  # the abort took the disc out before its file was deleted
    rig.guest("fetch_target", lambda args: reply(value={"sha256": TARGET_SHA, "size": len(TARGET_BYTES)}))
    rig.events.items.clear()
    rig.start()
    assert "snapshot restore" in rig.events.items and rig.has_session()


def test_a_disc_left_by_a_crashed_server_does_not_block_the_next_start(tmp_path: Path) -> None:
    made = Rig(tmp_path)
    made.vbox.values['"SATA-1-0"'] = q(str(tmp_path / "gone" / "target.iso"))  # attached, then the server died
    asyncio.run(made.backend.start())
    made.start()  # the restore empties the drive and the settings are checked again, disc included
    assert "snapshot restore" in made.events.items and made.has_session()
    assert made.vbox.values['"SATA-1-0"'] == q("emptydrive")


def test_a_disc_in_the_drive_while_a_session_is_open_ends_the_session(rig: Rig) -> None:
    rig.start()
    rig.vbox.values['"SATA-1-0"'] = q("/some/other.iso")
    rig.clock.now += 61.0
    with pytest.raises((RefusedError, UnsupportedOperationError)):  # the backend's own re-check turns the tools off
        rig.call("debugger_control", action="continue")
    assert not rig.has_session()


def test_the_scratch_folder_is_gone_before_the_target_is_launched(rig: Rig) -> None:
    seen: list[bool] = []

    def launch(args: dict[str, JsonValue]) -> Reply:
        assert rig.builder.scratch is not None
        seen.append(rig.builder.scratch.exists())
        return reply(value={"state": "stopped", "pc": "0x140001000"})

    rig.guest("launch", launch)
    rig.start()
    assert seen == [False]


def test_an_adapter_added_after_the_backend_was_ready_stops_start_before_the_disc_is_built(rig: Rig) -> None:
    rig.vbox.values["nic1"] = q("nat")  # the backend passed its own check earlier and is still "ready"
    with pytest.raises(RefusedError, match="no longer sealed"):
        rig.start()
    assert "disc built" not in rig.events.items and "startvm" not in rig.events.items


def test_the_server_process_never_opens_the_target_or_the_disc_through_a_whole_session(rig: Rig) -> None:
    """Across start, a read, a write, a step and exit (the audit hook sees every open() this process makes)."""
    iso = rig.scratch_base / "never-written-by-the-server.iso"
    watch(rig.target, iso)
    OPENED.clear()
    try:
        rig.start()
        assert rig.builder.scratch is not None
        watch(rig.builder.scratch / "target.iso")
        rig.read_registers()
        rig.call("write_memory", address=4096, data="90", space="process")
        rig.call("debugger_control", action="step_over")
        rig.call("debugger_control", action="exit")
        assert OPENED == []
    finally:
        WATCHED.clear()


def test_start_with_an_open_session_is_refused_and_changes_nothing(rig: Rig) -> None:
    rig.start()
    before = list(rig.events.items)
    with pytest.raises(RefusedError, match="already open") as caught:
        rig.start()
    assert caught.value.category is ErrorCategory.INVALID_STATE
    assert rig.events.items == before


def test_a_session_started_is_one_the_reads_can_use(rig: Rig) -> None:
    rig.start()
    assert [json.loads(i.text)["name"] for i in rig.read_registers().items] == ["rip"]


def test_start_refuses_a_vm_that_is_not_sealed_before_anything_else_happens(tmp_path: Path) -> None:
    made = Rig(tmp_path)
    made.vbox.values["nic1"] = q("nat")
    asyncio.run(made.backend.start())
    with pytest.raises((RefusedError, UnsupportedOperationError)):
        made.start()
    assert "disc built" not in made.events.items and "startvm" not in made.events.items


def test_a_vm_that_is_not_sealed_after_the_restore_is_never_started_and_the_disc_is_removed(tmp_path: Path) -> None:
    made = Rig(tmp_path, restoring_nic=True)
    asyncio.run(made.backend.start())
    with pytest.raises(BackendError, match="refusing to start the restored VM"):
        made.start()
    assert "startvm" not in made.events.items
    assert made.builder.scratch is not None and not made.builder.scratch.exists()
    assert not made.has_session()


def test_a_hash_mismatch_between_the_helper_and_the_guest_aborts_and_powers_off(rig: Rig) -> None:
    rig.builder.content = b"MZ" + b"\x01" * 200  # the helper measured another file than the guest will report
    with pytest.raises(BackendError, match="does not match"):
        rig.start()
    assert rig.events.items[-1] == "controlvm poweroff"
    assert "agent:launch" not in rig.events.items
    assert not rig.has_session()
    assert rig.agent.closed


def test_a_size_mismatch_aborts_too(rig: Rig) -> None:
    rig.guest("fetch_target", lambda args: reply(value={"sha256": TARGET_SHA, "size": 5}))
    with pytest.raises(BackendError, match="does not match"):
        rig.start()
    assert "controlvm poweroff" in rig.events.items and "agent:launch" not in rig.events.items


def test_the_disc_is_detached_and_deleted_after_the_copy(rig: Rig) -> None:
    rig.start()
    assert rig.events.items.index("detach disc") > rig.events.items.index("agent:fetch_target")
    assert rig.vbox.values['"SATA-1-0"'] == q("emptydrive")
    assert rig.builder.scratch is not None and not rig.builder.scratch.exists()


def test_the_disc_is_deleted_even_when_the_copy_fails(rig: Rig) -> None:
    rig.guest("fetch_target", refusing("fetch_target failed in the guest"))
    with pytest.raises(BackendError, match="fetch_target failed"):
        rig.start()
    assert rig.builder.scratch is not None and not rig.builder.scratch.exists()
    assert "controlvm poweroff" in rig.events.items


def test_a_disc_that_cannot_be_built_stops_before_the_vm_is_touched(rig: Rig) -> None:
    rig.builder.fail = "the file is larger than the limit"
    with pytest.raises(BackendError, match="larger than the limit"):
        rig.start()
    assert rig.events.items == ["check", "disc built"]
    assert rig.builder.scratch is not None and not rig.builder.scratch.exists()


def test_a_guest_that_never_says_hello_leaves_the_vm_off(rig: Rig) -> None:
    rig.hello_fails = True
    with pytest.raises(BackendError):
        rig.start()
    assert rig.vbox.values["VMState"] == q("poweroff")
    assert "attach disc" not in rig.events.items and not rig.has_session()


def test_a_launch_that_fails_powers_the_vm_off(rig: Rig) -> None:
    rig.guest("launch", refusing("launch failed in the guest"))
    with pytest.raises(BackendError, match="launch failed"):
        rig.start()
    assert rig.events.items[-1] == "controlvm poweroff" and not rig.has_session()


def test_the_engine_is_passed_to_the_guest(rig: Rig) -> None:
    rig.start(engine="frida")
    assert ("launch", {"engine": "frida"}) in rig.agent.calls


def test_the_target_reaches_the_disc_builder_as_the_resolved_path_and_never_goes_to_the_guest(rig: Rig) -> None:
    rig.start()
    assert rig.builder.targets == [rig.target]
    assert all(str(rig.target) not in json.dumps(fields) for _, fields in rig.agent.calls)


def test_start_without_a_resolved_target_is_refused(rig: Rig) -> None:
    args = DebuggerControlArgs.model_validate({"capability": "debugger_control", "action": "start", "target": "x", "justification": WHY})
    with pytest.raises(RefusedError):
        asyncio.run(rig.backend.execute(BackendCall(None, Capability.DEBUGGER_CONTROL, args, 0, None)))
    assert rig.events.items == []


# --------------------------------------------------------------------------- #
# The other actions
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("fields,sent", [
    ({"action": "continue"}, {"action": "continue"}),
    ({"action": "step_into"}, {"action": "step_into"}),
    ({"action": "step_over"}, {"action": "step_over"}),
    ({"action": "run_to", "address": "0x140001200"}, {"action": "run_to", "address": "0x140001200"}),
    ({"action": "add_breakpoint", "address": 0x401000}, {"action": "add_breakpoint", "address": "0x401000"}),
    ({"action": "delete_breakpoint", "address": 0x401000}, {"action": "delete_breakpoint", "address": "0x401000"}),
    ({"action": "toggle_breakpoint", "address": 0x401000}, {"action": "toggle_breakpoint", "address": "0x401000"}),
])
def test_each_action_is_one_control_request_with_the_address_as_hex(rig: Rig, fields: dict[str, object], sent: dict[str, object]) -> None:
    rig.start()
    result = rig.call("debugger_control", **fields)
    assert rig.agent.calls[-1] == ("control", sent)
    assert json.loads(result.items[0].text) == {"action": fields["action"], "state": "stopped", "pc": "0x140001010"}


@pytest.mark.parametrize("action", ["continue", "step_into", "step_over"])
def test_actions_without_a_session_say_to_start_one(rig: Rig, action: str) -> None:
    with pytest.raises(RefusedError) as caught:
        rig.call("debugger_control", action=action)
    assert caught.value.category is ErrorCategory.INVALID_STATE and "no debug session" in caught.value.message


def test_every_action_checks_the_vm_first_and_a_vm_that_stopped_being_sealed_ends_the_session(rig: Rig) -> None:
    rig.start()
    rig.vbox.values["nic1"] = q("nat")
    with pytest.raises(RefusedError, match="no longer sealed") as caught:
        rig.call("debugger_control", action="continue")
    assert caught.value.category is ErrorCategory.INVALID_STATE
    assert rig.events.items[-1] == "controlvm poweroff" and rig.agent.closed
    assert not any(c[0] == "control" for c in rig.agent.calls)


def test_a_state_the_guest_invents_is_refused(rig: Rig) -> None:
    rig.start()
    rig.guest("control", lambda args: reply(value={"state": "rm -rf", "pc": "0x1"}))
    with pytest.raises(BackendError, match="malformed"):
        rig.call("debugger_control", action="continue")


def test_a_lost_link_during_an_action_powers_the_vm_off(rig: Rig) -> None:
    rig.start()
    rig.guest("control", timing_out("the guest did not answer control"))
    with pytest.raises(BackendError, match="debug session was lost"):
        rig.call("debugger_control", action="continue")
    assert rig.events.items[-1] == "controlvm poweroff" and not rig.has_session()


def test_exit_powers_the_vm_off_even_if_the_agent_does_not_answer(rig: Rig) -> None:
    rig.start()
    rig.guest("control", timing_out("the guest did not answer control"))
    result = rig.call("debugger_control", action="exit")
    assert json.loads(result.items[0].text) == {"action": "exit", "state": "powered_off", "pc": None}
    assert rig.events.items[-1] == "controlvm poweroff" and rig.agent.closed and not rig.has_session()


def test_exit_with_no_session_still_powers_a_running_vm_off(rig: Rig) -> None:
    rig.vbox.values["VMState"] = q("running")
    result = rig.call("debugger_control", action="exit")
    assert json.loads(result.items[0].text)["state"] == "powered_off"
    assert rig.vbox.values["VMState"] == q("poweroff")


def test_the_session_can_be_started_again_after_exit(rig: Rig) -> None:
    rig.start()
    rig.call("debugger_control", action="exit")
    rig.start()
    assert rig.has_session() and len(rig.agents) == 2


# --------------------------------------------------------------------------- #
# write_memory
# --------------------------------------------------------------------------- #


def test_write_memory_with_space_idb_is_refused_by_the_debugger_backend(rig: Rig) -> None:
    rig.start()
    with pytest.raises(RefusedError, match="space=process") as caught:
        rig.call("write_memory", address=0x401000, data="90", space="idb")
    assert caught.value.category is ErrorCategory.INVALID_REQUEST
    assert not any(c[0] == "write_memory" for c in rig.agent.calls)


def test_write_memory_needs_a_session_and_a_running_vm(rig: Rig) -> None:
    with pytest.raises(RefusedError, match="no debug session"):
        rig.call("write_memory", address=0x401000, data="90", space="process")
    rig.start()
    rig.vbox.values["VMState"] = q("poweroff")  # the guest powered itself off (the evaluation guest does, after an hour)
    with pytest.raises(RefusedError, match="not running") as caught:
        rig.call("write_memory", address=0x401000, data="90", space="process")
    assert caught.value.category is ErrorCategory.INVALID_STATE
    assert not rig.has_session()


def test_write_memory_sends_the_address_and_the_bytes_and_reports_how_many_were_written(rig: Rig) -> None:
    rig.start()
    result = rig.call("write_memory", address=0x401000, data="9090CC", space="process")
    assert rig.agent.calls[-1] == ("write_memory", {"address": "0x401000", "data": "9090cc"})
    assert json.loads(result.items[0].text) == {"address": "0x401000", "written": 3}


def test_a_short_write_is_an_error(rig: Rig) -> None:
    rig.start()
    rig.guest("write_memory", lambda args: reply(value={"written": 1}))
    with pytest.raises(BackendError, match="malformed|fewer"):
        rig.call("write_memory", address=0x401000, data="9090CC", space="process")


def test_write_memory_checks_the_vm_first(rig: Rig) -> None:
    rig.start()
    rig.vbox.values["clipboard"] = q("bidirectional")
    with pytest.raises(RefusedError, match="no longer sealed"):
        rig.call("write_memory", address=0x401000, data="90", space="process")
    assert not any(c[0] == "write_memory" for c in rig.agent.calls)


def test_the_largest_write_fits_in_one_request(rig: Rig) -> None:
    rig.start()
    result = rig.call("write_memory", address=0x401000, data="ab" * 256, space="process")
    assert json.loads(result.items[0].text)["written"] == 256


# --------------------------------------------------------------------------- #
# Support, and through the router
# --------------------------------------------------------------------------- #


def test_both_capabilities_are_supported_only_when_the_vm_checks_out(tmp_path: Path) -> None:
    made = Rig(tmp_path)
    assert not made.backend.supports(Capability.DEBUGGER_CONTROL) and not made.backend.supports(Capability.WRITE_MEMORY)
    asyncio.run(made.backend.start())
    assert made.backend.supports(Capability.DEBUGGER_CONTROL) and made.backend.supports(Capability.WRITE_MEMORY)


def test_start_is_given_long_enough_to_boot_and_copy(rig: Rig) -> None:
    assert rig.backend.timeout_for(Capability.DEBUGGER_CONTROL) >= 600
    assert rig.backend.timeout_for(Capability.DEBUG_REGISTERS) < 120


@dataclass
class AppRig:
    app: ReaApp
    rig: Rig
    audit: Path
    root: Path


def app_rig(tmp_path: Path, *, allow: str | None) -> AppRig:
    root = tmp_path / "work"
    root.mkdir()
    made = Rig(tmp_path)
    made.target = root / "sample.exe"
    made.target.write_bytes(TARGET_BYTES)
    audit = tmp_path / "audit.log"
    env = {"REA_ALLOWED_ROOTS": str(root), "REA_AUDIT_LOG": str(audit), "REA_VM_NAME": "rea-vm"}
    if allow is not None:
        env |= {"REA_PRIVILEGED_OVERRIDE": "enable-dangerous-ops", "REA_PRIVILEGED_ALLOW": allow}
    asyncio.run(made.backend.start())
    made.events.items.clear()
    app = ReaApp(load_config(env), env, extra_backends=(made.backend,))
    return AppRig(app, made, audit, root)


def privileged(rigged: AppRig, **args: object) -> ToolResponse:
    outcome = asyncio.run(rigged.app.router.call("rea_privileged", "s1", json.dumps({"args": {"justification": WHY, **args}})))
    assert isinstance(outcome, ToolResponse)
    return outcome


def test_without_the_allow_list_start_continue_and_write_are_refused_and_audited(tmp_path: Path) -> None:
    rigged = app_rig(tmp_path, allow=None)
    sent = [
        privileged(rigged, capability="debugger_control", action="start", target=str(rigged.rig.target)),
        privileged(rigged, capability="debugger_control", action="continue"),
        privileged(rigged, capability="write_memory", address=4096, data="90", space="process"),
    ]
    assert all(r.status == "error" and r.error is not None and r.error.category is ErrorCategory.DENIED_OVERRIDE for r in sent)
    lines = rigged.audit.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3 and [json.loads(line)["capability"] for line in lines] == ["debugger_control", "debugger_control", "write_memory"]
    assert all("denied_override" in line for line in lines)
    assert rigged.rig.events.items == []  # nothing reached the VM, the disc builder or the guest


def test_the_audit_log_never_holds_the_target_path(tmp_path: Path) -> None:
    rigged = app_rig(tmp_path, allow="debugger_control")
    privileged(rigged, capability="debugger_control", action="start", target=str(rigged.rig.target))
    assert "sample.exe" not in rigged.audit.read_text(encoding="utf-8")


def test_with_the_allow_list_start_runs_through_the_router(tmp_path: Path) -> None:
    rigged = app_rig(tmp_path, allow="debugger_control,write_memory")
    started = privileged(rigged, capability="debugger_control", action="start", target=str(rigged.rig.target))
    assert started.status == "ok" and json.loads(started.fragments[0].text)["state"] == "stopped"
    written = privileged(rigged, capability="write_memory", address=4096, data="90", space="process")
    assert written.status == "ok"
    assert privileged(rigged, capability="debugger_control", action="exit").status == "ok"
    assert "completed" in rigged.audit.read_text(encoding="utf-8")


def test_start_with_a_target_outside_allowed_roots_is_refused(tmp_path: Path) -> None:
    rigged = app_rig(tmp_path, allow="debugger_control")
    outside = tmp_path / "elsewhere.exe"
    outside.write_bytes(TARGET_BYTES)
    response = privileged(rigged, capability="debugger_control", action="start", target=str(outside))
    assert response.status == "error" and response.error is not None and response.error.category is ErrorCategory.DENIED_PATH
    assert rigged.rig.events.items == []


def test_start_with_a_target_that_is_not_a_file_is_refused(tmp_path: Path) -> None:
    rigged = app_rig(tmp_path, allow="debugger_control")
    response = privileged(rigged, capability="debugger_control", action="start", target=str(rigged.root))
    assert response.status == "error" and response.error is not None and response.error.category is ErrorCategory.DENIED_PATH


def test_start_without_a_target_is_invalid_at_the_router(tmp_path: Path) -> None:
    rigged = app_rig(tmp_path, allow="debugger_control")
    response = privileged(rigged, capability="debugger_control", action="start")
    assert response.status == "error" and response.error is not None and response.error.category is ErrorCategory.INVALID_REQUEST
    assert rigged.rig.events.items == []

