"""Phase 12: the debugger backend. A target runs only inside the sealed VM (``adapters/vm.py``); this backend asks the
agent in the guest what the debugger sees.

Task 12.4 is the read tier: ``debug_registers``, ``debug_memory``, ``debug_stack``, ``debug_modules`` and ``debug_trace``.
They look; none of them runs or changes the target. They need a debug session; before one exists every read says so.

Task 12.5 is the privileged tier: ``debugger_control`` (start, continue, run_to, step_into, step_over, exit and the
breakpoint actions) and ``write_memory`` (``space=process`` only). ``start`` is the only place a target is ever run, and
only inside the guest, in this fixed order: ``problems()``; build the read-only disc (the helper, never this process,
reads the target); ``revert_and_start`` (power off, restore the snapshot, ``problems()`` again on the restored settings,
start headless, wait for the agent's ``hello``); attach the disc; ``fetch_target`` in the guest; compare its SHA-256
and size with the helper's (a difference powers the VM off); detach the disc and delete the scratch folder; launch.
Every other action runs ``problems()`` first and refuses on any problem; ``exit`` always powers the VM off.

Two rules, both enforced here:

* The guest agent and everything it reports come from a machine that runs hostile code. Each record is parsed into a
  closed model (unknown field, wrong type, a text over its cap: refused), counts are capped, and the text of a record
  is kept as evidence (``artifact`` channel), never as an instruction.
* The backend only answers when the VM is configured and sealed. ``start()`` runs ``VmController.problems()`` and
  repeats it every ``recheck_s`` seconds; a VM that stops being sealed ends the session and powers the VM off. A link
  that is lost (a silent guest, a pipe that closed, a reply for another request) does the same: the session ends and the
  VM is powered off, so nothing is left running.
"""

from __future__ import annotations

import asyncio
import os
import time
from collections.abc import Awaitable, Callable, Mapping
from pathlib import Path
from typing import Annotated, Final, Literal, Protocol

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, JsonValue, StringConstraints, ValidationError

from rea_mcp.adapters.base import json_item
from rea_mcp.adapters.podman_runner import SubprocessLauncher
from rea_mcp.adapters.vm import (
    DEFAULT_BOOT_TIMEOUT_S,
    PIPE_NAME,
    ProcessVBoxRunner,
    VmController,
    VmError,
    VmSettings,
    find_vboxmanage,
)
from rea_mcp.adapters.vm_disc import DiscBuilder, DiscError, PowerShellDiscBuilder, UnsafeTargetName, private_scratch
from rea_mcp.adapters.vm_protocol import (
    DEFAULT_OP_TIMEOUTS,
    REQUEST_TIMEOUT_S,
    ChannelError,
    FdTransport,
    Reply,
    VmChannel,
)
from rea_mcp.core.cleanup import to_the_end
from rea_mcp.core.models import (
    DEBUG_READ_ARGS,
    BackendItem,
    BackendKind,
    BackendResult,
    Capability,
    DebugMemoryArgs,
    DebugModulesArgs,
    DebuggerControlArgs,
    DebugStackArgs,
    DebugTraceArgs,
    ErrorCategory,
    WriteMemoryArgs,
)
from rea_mcp.core.paging import GenerationCounter, window
from rea_mcp.core.progress import stage
from rea_mcp.core.router import BackendCall, BackendError, RefusedError, UnsupportedOperationError

__all__ = ["DEBUG_CONTROL_CAPABILITIES", "DEBUG_READ_CAPABILITIES", "PAGE_CAP", "DebuggerBackend", "GuestLink", "LinkFactory"]

DEBUG_READ_CAPABILITIES: Final[frozenset[Capability]] = frozenset({
    Capability.DEBUG_REGISTERS, Capability.DEBUG_MEMORY, Capability.DEBUG_STACK, Capability.DEBUG_MODULES,
    Capability.DEBUG_TRACE,
})
DEBUG_CONTROL_CAPABILITIES: Final[frozenset[Capability]] = frozenset({Capability.DEBUGGER_CONTROL, Capability.WRITE_MEMORY})
PAGE_CAP: Final = 200  # records per call, whatever limit was asked; the guest is asked for one more to prove there are more
NO_SESSION: Final = "no debug session; start one with debugger_control"
_RECHECK_S: Final = 60.0
_CALL_MARGIN_S: Final = 15.0
_ROW: Final = 16
_FETCH_TIMEOUT_S: Final = 600.0  # the same bound as the channel's fetch_target
_LAUNCH_TIMEOUT_S: Final = 150.0  # the agent waits up to 120 s for cdb to start
_CONTROL_TIMEOUT_S: Final = 45.0  # a run to the next stop; the agent breaks in on its own before this
_WRITE_TIMEOUT_S: Final = 30.0
_EXIT_ASK_S: Final = 10.0
_HELLO_EVERY_S: Final = 3.0
_AGENT_NAME: Final = "rea-guest-agent"


class GuestLink(Protocol):
    """What the backend needs of the link to the agent (``VmChannel`` is one)."""

    async def request(self, op: str, **fields: JsonValue) -> Reply: ...

    async def close(self) -> None: ...


LinkFactory = Callable[[], Awaitable[GuestLink]]


def pipe_link_factory(boot_timeout_s: float) -> LinkFactory:
    """Opens the VM's serial pipe. The live checks (task 12.6) ran through it. The spike saw this pipe refuse a client
    after one failed open, so a failure here is reported, not retried."""

    async def open_link() -> GuestLink:
        flags = os.O_RDWR | getattr(os, "O_BINARY", 0)
        fd = await asyncio.to_thread(os.open, PIPE_NAME, flags)
        timeouts = {
            **DEFAULT_OP_TIMEOUTS, "hello": boot_timeout_s, "launch": _LAUNCH_TIMEOUT_S, "control": _CONTROL_TIMEOUT_S,
            "write_memory": _WRITE_TIMEOUT_S,
        }
        # the guest opens its serial port only after it boots, and bytes sent before that are lost: keep saying hello
        return VmChannel(FdTransport(fd, fd), op_timeouts=timeouts, resend_every={"hello": _HELLO_EVERY_S})

    return open_link


# --------------------------------------------------------------------------- #
# What the guest may report
# --------------------------------------------------------------------------- #


def _escape_controls(text: str) -> str:
    return "".join(f"\\x{ord(c):02x}" if ord(c) < 0x20 or ord(c) == 0x7F else c for c in text)


GuestText = Annotated[str, StringConstraints(max_length=256), AfterValidator(_escape_controls)]
LongGuestText = Annotated[str, StringConstraints(max_length=400), AfterValidator(_escape_controls)]
HexValue = Annotated[str, StringConstraints(pattern=r"^0x[0-9a-fA-F]{1,16}$")]
RegisterName = Annotated[str, StringConstraints(pattern=r"^[A-Za-z][A-Za-z0-9_]{0,15}$")]
Count = Annotated[int, Field(strict=True, ge=0, le=2**53 - 1)]


class _Record(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", frozen=True)


class RegisterRecord(_Record):
    name: RegisterName
    value: HexValue


class StackRecord(_Record):
    index: Annotated[int, Field(strict=True, ge=0, le=1_000_000)]
    sp: HexValue
    ret: HexValue
    site: LongGuestText


class ModuleRecord(_Record):
    name: GuestText
    base: HexValue
    size: Count


class TraceRecord(_Record):
    seq: Count
    thread: Count
    args: Annotated[list[HexValue], Field(max_length=16)]
    retval: HexValue | None


class ControlState(_Record):
    """What ``launch`` and ``control`` answer: the target's state and where it stopped."""

    state: Literal["stopped", "running", "exited"]
    pc: HexValue | None = None


class CopyReport(_Record):
    sha256: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
    size: Count


class WriteReport(_Record):
    written: Count


# --------------------------------------------------------------------------- #
# The backend
# --------------------------------------------------------------------------- #


class DebuggerBackend:
    def __init__(
        self,
        settings: VmSettings,
        *,
        environ: Mapping[str, str] | None = None,
        controller: VmController | None = None,
        clock: Callable[[], float] = time.monotonic,
        recheck_s: float = _RECHECK_S,
        disc_builder: DiscBuilder | None = None,
        link_factory: LinkFactory | None = None,
        scratch_base: Path | None = None,
        allowed_roots: tuple[Path, ...] = (),
    ) -> None:
        self._settings = settings
        self._clock = clock
        self._recheck_s = recheck_s
        self._missing: str | None = None
        if controller is None:
            env = dict(environ or {})
            vboxmanage = find_vboxmanage(settings, env)
            if vboxmanage is None:
                self._missing = "VBoxManage was not found; install VirtualBox or set REA_VBOXMANAGE to its full path"
            else:
                controller = VmController(settings, ProcessVBoxRunner(str(vboxmanage), SubprocessLauncher(), env))
        self._controller = controller
        env_copy = dict(environ or {})
        self._disc_builder: DiscBuilder = disc_builder or PowerShellDiscBuilder(
            SubprocessLauncher(), allowed_roots=allowed_roots, env=env_copy
        )
        boot = controller.boot_timeout_s if controller is not None else DEFAULT_BOOT_TIMEOUT_S
        self._boot_timeout_s = boot
        self._link_factory: LinkFactory = link_factory or pipe_link_factory(boot)
        self._scratch_base = scratch_base
        self._session: GuestLink | None = None
        self._generation = GenerationCounter()
        self._ready = False
        self._checked_at = float("-inf")
        self._problems: tuple[str, ...] = ()

    @property
    def kind(self) -> BackendKind:
        return BackendKind.DEBUGGER

    @property
    def controller(self) -> VmController | None:
        return self._controller

    def diagnostics(self) -> tuple[str, ...]:
        return self._problems

    def supports(self, capability: Capability) -> bool:
        return self._ready and (capability in DEBUG_READ_CAPABILITIES or capability in DEBUG_CONTROL_CAPABILITIES)

    def timeout_for(self, capability: Capability) -> float:
        if capability is Capability.DEBUGGER_CONTROL:  # boot, copy the target, launch; each step has its own bound inside
            return self._boot_timeout_s + _FETCH_TIMEOUT_S + _LAUNCH_TIMEOUT_S + 6 * _CALL_MARGIN_S
        return REQUEST_TIMEOUT_S + _CALL_MARGIN_S  # the channel gives up first and powers the VM off

    async def start(self) -> None:
        """Check the VM now if it was not checked within ``recheck_s`` (or the last check failed)."""
        now = self._clock()
        if self._ready and now - self._checked_at < self._recheck_s:
            return
        found = await self._check()
        self._checked_at = now
        self._problems = tuple(found)
        self._ready = not found
        if found and self._session is not None:
            await self._lose("the VM is no longer sealed: " + "; ".join(found[:2]))

    async def aclose(self) -> None:
        if self._session is not None:
            await self._lose("the server is closing")

    async def _check(self) -> list[str]:
        if self._controller is None:
            return [self._missing or "no VM controller"]
        try:
            # With no session open, a disc left by an earlier session is not a reason to refuse: the restore removes it and the
            # settings are checked again, disc included, before the VM starts. With a session open the disc must be gone.
            return await self._controller.problems(include_disc=self._session is not None)
        except VmError as exc:
            return [str(exc)]

    # ---- the session --------------------------------------------------------

    def adopt_session(self, link: GuestLink) -> None:
        """Called when a session has started (task 12.5): reads are answered through ``link`` from now on."""
        if self._session is not None:
            raise BackendError("a debug session is already open; end it first")
        self._session = link
        self._generation.bump()

    async def end_session(self) -> None:
        """Close the link; the privileged tier decides when the VM is powered off."""
        link, self._session = self._session, None
        self._generation.bump()
        if link is not None:
            await link.close()

    async def _lose(self, reason: str, *, strict: bool = False) -> None:
        """Fail closed: drop the session, close the link and power the VM off, whatever else goes wrong.

        ``reason`` is for the caller's message; nothing here depends on it. A VM that could not be powered off is
        reported only when ``strict`` (``exit``); elsewhere the original failure is the one the caller must see.
        A cancel waits for the power-off: the session is gone by then, so nobody would do it later.
        """
        link, self._session = self._session, None
        self._generation.bump()
        await to_the_end(self._power_off(link, strict=strict))

    async def _power_off(self, link: GuestLink | None, *, strict: bool) -> None:
        if link is not None:
            try:
                await link.close()
            except (ChannelError, OSError):
                pass
        if self._controller is not None:
            try:
                await self._controller.stop()
            except VmError as exc:
                if strict:
                    raise BackendError(f"the VM could not be powered off: {exc}") from exc

    # ---- reads --------------------------------------------------------------

    async def execute(self, call: BackendCall) -> BackendResult:
        await self.start()
        if not self.supports(call.capability):
            raise UnsupportedOperationError(f"the debugger cannot {call.capability.value}")
        args = call.args
        if isinstance(args, DebuggerControlArgs):
            return await self._control(args, call.resolved_path)
        if isinstance(args, WriteMemoryArgs):
            return await self._write_memory(args)
        if not isinstance(args, DEBUG_READ_ARGS):
            raise UnsupportedOperationError(f"the debugger cannot {call.capability.value}")
        link = self._session
        if link is None:
            raise RefusedError(ErrorCategory.INVALID_STATE, NO_SESSION)
        if isinstance(args, DebugMemoryArgs):
            if args.address + args.size > 2**64:
                raise RefusedError(ErrorCategory.INVALID_REQUEST, "the range runs past the end of the address space")
            reply = await self._ask(link, "memory", address=f"0x{args.address:x}", size=args.size)
            return self._memory(args, reply)
        if isinstance(args, DebugStackArgs):
            return await self._paged(link, "stack", StackRecord, args.limit, call.offset, {})
        if isinstance(args, DebugModulesArgs):
            extra: dict[str, JsonValue] = {} if args.filter is None else {"filter": args.filter}
            return await self._paged(link, "modules", ModuleRecord, args.limit, call.offset, extra)
        if isinstance(args, DebugTraceArgs):
            return await self._paged(link, "trace", TraceRecord, args.limit, call.offset, {"address": f"0x{args.address:x}"})
        reply = await self._ask(link, "registers")
        records = self._records(reply, RegisterRecord, 256, "registers")
        return BackendResult(
            items=tuple(json_item(r.model_dump(), i, "artifact") for i, r in enumerate(records)),
            next_offset=None, generation=self._generation.value,
        )

    async def _ask(self, link: GuestLink, op: str, **fields: JsonValue) -> Reply:
        try:
            return await link.request(op, **fields)
        except ChannelError as exc:
            if not exc.ends_session:
                raise BackendError(str(exc)) from exc
            await self._lose(str(exc))
            raise BackendError(f"the debug session was lost: {exc}; the VM was powered off") from exc

    async def _paged[R: _Record](
        self, link: GuestLink, op: str, model: type[R], limit: int, offset: int, fields: dict[str, JsonValue]
    ) -> BackendResult:
        page = min(limit, PAGE_CAP)
        reply = await self._ask(link, op, **fields, offset=offset, limit=page + 1)
        records = self._records(reply, model, page + 1, op)
        items = [json_item(r.model_dump(), offset + i, "artifact") for i, r in enumerate(records)]
        result = window(items, page, offset, self._generation.value)
        return result

    @staticmethod
    def _records[R: _Record](reply: Reply, model: type[R], most: int, what: str) -> list[R]:
        if reply.cut or len(reply.items) > most:
            raise BackendError(f"the guest sent more records than asked for {what}")
        out: list[R] = []
        for record in reply.items:
            try:
                out.append(model.model_validate(record))
            except ValidationError:  # never echo the record: it came from the guest
                raise BackendError(f"the guest sent a malformed {what} record") from None
        return out

    def _memory(self, args: DebugMemoryArgs, reply: Reply) -> BackendResult:
        text = reply.value.get("hex")
        if not isinstance(text, str) or len(text) != 2 * args.size:
            raise BackendError("the guest sent a malformed memory reply")
        try:
            data = bytes.fromhex(text)
        except ValueError:
            raise BackendError("the guest sent a malformed memory reply") from None
        items: list[BackendItem] = []
        for start in range(0, len(data), _ROW):
            chunk = data[start: start + _ROW]
            address = f"0x{args.address + start:016x}"
            hex_part = " ".join(f"{b:02x}" for b in chunk).ljust(_ROW * 3 - 1)
            ascii_part = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in chunk).ljust(_ROW)
            items.append(BackendItem(label=address, text=f"{address}  {hex_part}  |{ascii_part}|", channel="artifact"))
        return BackendResult(items=tuple(items), next_offset=None, generation=self._generation.value)

    # ---- the privileged tier ------------------------------------------------

    def _state_result(self, action: str, report: ControlState | None, **extra: JsonValue) -> BackendResult:
        record: dict[str, JsonValue] = {"action": action, **extra}
        record["state"] = "powered_off" if report is None else report.state
        record["pc"] = None if report is None else report.pc
        return BackendResult(items=(json_item(record, 0, "artifact"),), next_offset=None, generation=self._generation.value)

    async def _require_sealed(self) -> None:
        """Every privileged action looks at the VM first. A session cannot outlive a VM that stopped being sealed."""
        found = await self._check()
        if not found:
            return
        self._problems, self._ready = tuple(found), False
        if self._session is not None:
            await self._lose("the VM is no longer sealed")
        raise RefusedError(ErrorCategory.INVALID_STATE, "the VM is no longer sealed: " + "; ".join(found[:2]))

    def _require_session(self) -> GuestLink:
        if self._session is None:
            raise RefusedError(ErrorCategory.INVALID_STATE, NO_SESSION)
        return self._session

    async def _control(self, args: DebuggerControlArgs, target: Path | None) -> BackendResult:
        if args.action == "exit":
            return await self._exit()
        if args.action == "start":
            return await self._start(args, target)
        link = self._require_session()
        await self._require_sealed()
        fields: dict[str, JsonValue] = {"action": args.action}
        if args.address is not None:
            fields["address"] = f"0x{args.address:x}"
        reply = await self._ask(link, "control", **fields)
        return self._state_result(args.action, self._report(reply, ControlState, "control"))

    @staticmethod
    def _report[R: _Record](reply: Reply, model: type[R], what: str) -> R:
        try:
            return model.model_validate(dict(reply.value))
        except ValidationError:  # never echo it: it came from the guest
            raise BackendError(f"the guest sent a malformed {what} reply") from None

    async def _exit(self) -> BackendResult:
        link = self._session
        if link is not None:
            try:
                async with asyncio.timeout(_EXIT_ASK_S):
                    await link.request("control", action="exit")
            except (ChannelError, TimeoutError, OSError):
                pass  # a debugger that does not answer is why the VM is powered off
        await self._lose("exit", strict=True)
        return self._state_result("exit", None)

    async def _write_memory(self, args: WriteMemoryArgs) -> BackendResult:
        if args.space != "process":
            raise RefusedError(ErrorCategory.INVALID_REQUEST, "the debugger writes only to the process (space=process)")
        link = self._require_session()
        if self._controller is not None:
            try:
                state = await self._controller.state()
            except VmError as exc:
                raise BackendError(str(exc)) from exc
            if state != "running":
                await self._lose("the VM is not running")
                raise RefusedError(ErrorCategory.INVALID_STATE, "the VM is not running; the debug session ended")
        await self._require_sealed()
        data = args.data.lower()
        reply = await self._ask(link, "write_memory", address=f"0x{args.address:x}", data=data)
        report = self._report(reply, WriteReport, "write")
        if report.written != len(data) // 2:
            raise BackendError("the guest wrote fewer bytes than asked: the target's memory may be partly changed")
        record: dict[str, JsonValue] = {"address": f"0x{args.address:x}", "written": report.written}
        return BackendResult(items=(json_item(record, 0, "artifact"),), next_offset=None, generation=self._generation.value)

    async def _start(self, args: DebuggerControlArgs, target: Path | None) -> BackendResult:
        if self._session is not None:
            raise RefusedError(ErrorCategory.INVALID_STATE, "a debug session is already open; end it with exit first")
        if target is None or self._controller is None:
            raise RefusedError(ErrorCategory.INVALID_REQUEST, "start needs the target file the server resolved")
        controller = self._controller
        await self._require_sealed()
        links: list[GuestLink] = []

        async def wait_ready() -> None:
            link = await self._link_factory()
            links.append(link)
            hello = await link.request("hello")
            if hello.value.get("agent") != _AGENT_NAME:
                raise BackendError("the program in the VM did not identify itself as the rea agent")

        try:
            with private_scratch(self._scratch_base) as scratch:
                async with stage("preparing the target disc"):
                    disc = await self._disc_builder.build(target, scratch)  # nothing of the VM is touched until this works
                try:
                    async with stage("restoring the snapshot and starting the VM"):
                        await controller.revert_and_start(wait_ready)
                    link = links[0]
                    async with stage("copying the target into the VM"):
                        await controller.attach_disc(disc.iso)
                        copy = self._report(await link.request("fetch_target"), CopyReport, "copy")
                        if copy.sha256 != disc.sha256 or copy.size != disc.size:
                            raise BackendError("the copy inside the VM does not match the file that was sent")
                        await controller.detach_disc()
                except BaseException:
                    await to_the_end(self._abort_start(links))  # power off and empty the drive before the disc file is deleted
                    raise
            # the scratch folder (and the disc file in it) is gone now, before the target runs
            try:
                async with stage("starting the target under the debugger"):
                    reply = await link.request("launch", engine=args.engine)
                report = self._report(reply, ControlState, "launch")
            except BaseException:
                await to_the_end(self._abort_start(links))
                raise
        except (DiscError, UnsafeTargetName, VmError, ChannelError) as exc:
            raise BackendError(str(exc)) from exc
        self.adopt_session(links[0])
        return self._state_result("start", report, engine=args.engine)

    async def _abort_start(self, links: list[GuestLink]) -> None:
        for link in links:
            try:
                await link.close()
            except (ChannelError, OSError):
                pass
        if self._controller is not None:
            try:
                await self._controller.detach_disc()  # a disc left in the drive would refuse the next session
            except VmError:
                pass
            try:
                await self._controller.stop()
            except VmError:
                pass
