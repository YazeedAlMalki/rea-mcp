"""Phase 12: the debugger backend. A target runs only inside the sealed VM (``adapters/vm.py``); this backend asks the
agent in the guest what the debugger sees.

Task 12.4 is the read tier: ``debug_registers``, ``debug_memory``, ``debug_stack``, ``debug_modules`` and ``debug_trace``.
They look; none of them runs or changes the target. They need a debug session, which the privileged tier opens
(``debugger_control start``, task 12.5, through ``adopt_session``); before one exists every read says so.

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

import time
from collections.abc import Callable, Mapping
from typing import Annotated, Final, Protocol

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, JsonValue, StringConstraints, ValidationError

from rea_mcp.adapters.base import json_item
from rea_mcp.adapters.podman_runner import SubprocessLauncher
from rea_mcp.adapters.vm import (
    ProcessVBoxRunner,
    VmController,
    VmError,
    VmSettings,
    find_vboxmanage,
)
from rea_mcp.adapters.vm_protocol import REQUEST_TIMEOUT_S, ChannelError, Reply
from rea_mcp.core.models import (
    DEBUG_READ_ARGS,
    BackendItem,
    BackendKind,
    BackendResult,
    Capability,
    DebugMemoryArgs,
    DebugModulesArgs,
    DebugStackArgs,
    DebugTraceArgs,
    ErrorCategory,
)
from rea_mcp.core.paging import GenerationCounter, window
from rea_mcp.core.router import BackendCall, BackendError, RefusedError, UnsupportedOperationError

__all__ = ["DEBUG_READ_CAPABILITIES", "PAGE_CAP", "DebuggerBackend", "GuestLink"]

DEBUG_READ_CAPABILITIES: Final[frozenset[Capability]] = frozenset({
    Capability.DEBUG_REGISTERS, Capability.DEBUG_MEMORY, Capability.DEBUG_STACK, Capability.DEBUG_MODULES,
    Capability.DEBUG_TRACE,
})
PAGE_CAP: Final = 200  # records per call, whatever limit was asked; the guest is asked for one more to prove there are more
NO_SESSION: Final = "no debug session; start one with debugger_control"
_RECHECK_S: Final = 60.0
_CALL_MARGIN_S: Final = 15.0
_ROW: Final = 16


class GuestLink(Protocol):
    """What the backend needs of the link to the agent (``VmChannel`` is one)."""

    async def request(self, op: str, **fields: JsonValue) -> Reply: ...

    async def close(self) -> None: ...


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
        return self._ready and capability in DEBUG_READ_CAPABILITIES

    def timeout_for(self, capability: Capability) -> float:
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
            return await self._controller.problems()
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

    async def _lose(self, reason: str) -> None:
        """Fail closed: drop the session, close the link and power the VM off, whatever else goes wrong.

        ``reason`` is for the caller's message; nothing here depends on it.
        """
        link, self._session = self._session, None
        self._generation.bump()
        if link is not None:
            try:
                await link.close()
            except (ChannelError, OSError):
                pass
        if self._controller is not None:
            try:
                await self._controller.stop()
            except VmError:
                pass

    # ---- reads --------------------------------------------------------------

    async def execute(self, call: BackendCall) -> BackendResult:
        await self.start()
        if not self.supports(call.capability):
            raise UnsupportedOperationError(f"the debugger cannot {call.capability.value}")
        args = call.args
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
