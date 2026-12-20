"""Phase 11: ``disasm`` on an address that is data, not code, in the real Java-backed session (Java played by fakes).

The bug: for an address outside every function, ``JavaProgram.disasm`` asked Ghidra for the instructions *from* that
address onward, so a data address (a string, a table) listed whatever code came next in memory, as if it were there.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import cast

import pytest

from rea_mcp.ghidra_worker.java_session import Java, JavaProgram
from rea_mcp.ghidra_worker.jtypes import JProgram
from rea_mcp.ghidra_worker.session import NotFoundError

DATA = 0x402000  # a string table
CODE = 0x402040  # code that happens to follow the data
FUNCTION = 0x401000  # a function, with two instructions


@dataclass(frozen=True)
class FakeAddress:
    offset: int

    def getOffset(self) -> int:
        return self.offset


@dataclass(frozen=True)
class FakeInstruction:
    offset: int
    size: int
    text: str

    def getAddress(self) -> FakeAddress:
        return FakeAddress(self.offset)

    def getBytes(self) -> list[int]:
        return [0x90] * self.size

    def __str__(self) -> str:
        return self.text


@dataclass(frozen=True)
class FakeBody:
    first: int
    last: int


@dataclass(frozen=True)
class FakeFunction:
    start: int
    end: int

    def getBody(self) -> FakeBody:
        return FakeBody(self.start, self.end)


class FakeFunctions:
    def __init__(self, functions: list[FakeFunction]) -> None:
        self._functions = functions

    def getFunctionContaining(self, address: FakeAddress) -> FakeFunction | None:
        return next((f for f in self._functions if f.start <= address.offset <= f.end), None)


class FakeListing:
    """Ghidra's listing: instructions in address order; ``getInstructions`` takes an address or a function body."""

    def __init__(self, instructions: list[FakeInstruction]) -> None:
        self._instructions = sorted(instructions, key=lambda i: i.offset)

    def getInstructionContaining(self, address: FakeAddress) -> FakeInstruction | None:
        return next((i for i in self._instructions if i.offset <= address.offset < i.offset + i.size), None)

    def getInstructions(self, where: FakeAddress | FakeBody, forward: bool) -> list[FakeInstruction]:
        if isinstance(where, FakeBody):
            return [i for i in self._instructions if where.first <= i.offset <= where.last]
        return [i for i in self._instructions if i.offset >= where.offset]


class FakeSpace:
    def getAddress(self, offset: int) -> FakeAddress:
        return FakeAddress(offset)


class FakeFactory:
    def getDefaultAddressSpace(self) -> FakeSpace:
        return FakeSpace()


class FakeProgram:
    def __init__(self) -> None:
        self._functions = FakeFunctions([FakeFunction(FUNCTION, FUNCTION + 1)])
        self._listing = FakeListing([
            FakeInstruction(FUNCTION, 1, "PUSH RBP"),
            FakeInstruction(FUNCTION + 1, 1, "RET"),
            FakeInstruction(CODE, 2, "XOR EAX,EAX"),
            FakeInstruction(CODE + 2, 1, "RET"),
        ])

    def getAddressFactory(self) -> FakeFactory:
        return FakeFactory()

    def getFunctionManager(self) -> FakeFunctions:
        return self._functions

    def getListing(self) -> FakeListing:
        return self._listing


@pytest.fixture
def program() -> JavaProgram:
    # disasm reaches only the program, never the Java handle, so the handle is not needed
    return JavaProgram(cast(Java, None), cast(JProgram, FakeProgram()), "fixture.exe")


def test_a_data_address_lists_no_code(program: JavaProgram) -> None:
    with pytest.raises(NotFoundError, match="0x402000"):
        program.disasm(DATA)


def test_the_error_says_the_address_is_not_code(program: JavaProgram) -> None:
    with pytest.raises(NotFoundError, match="not code"):
        program.disasm(DATA)


def test_code_outside_a_function_still_lists_from_its_instruction(program: JavaProgram) -> None:
    lines = program.disasm(CODE).splitlines()
    assert [line.split(":", 1)[0] for line in lines] == ["0x402040", "0x402042"]
    assert "XOR EAX,EAX" in lines[0]


def test_an_address_inside_an_instruction_starts_at_that_instruction(program: JavaProgram) -> None:
    lines = program.disasm(CODE + 1).splitlines()
    assert lines[0].startswith("0x402040:")


def test_an_address_in_a_function_lists_the_function(program: JavaProgram) -> None:
    lines = program.disasm(FUNCTION + 1).splitlines()
    assert [line.split(":", 1)[0] for line in lines] == ["0x401000", "0x401001"]
