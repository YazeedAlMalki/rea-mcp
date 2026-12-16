"""A stand-in Ghidra for the headless backend's tests.

``FakeProgram`` implements the worker's ``Program`` protocol over a few made-up functions and bytes.
``InProcessSpawner`` plays the container: it records the podman command it was given and serves the real worker
``Handler`` in this process, line by line, exactly as the container would over its pipe. The real worker hashes the
originals under ``/target``; here a dict stands in for those files, so this process never opens a target.
"""

from __future__ import annotations

import io
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Literal

from rea_mcp.adapters.podman_runner import ProcessOutput
from rea_mcp.ghidra_worker.handler import Handler, serve
from rea_mcp.ghidra_worker.session import (
    CommentKind,
    ListingKind,
    NotFoundError,
    ProgramSummary,
    Record,
    TypeTarget,
    WorkerError,
    hex_address,
)

BASE = 0x140001000


@dataclass
class FakeProgram:
    path: str
    functions: dict[int, str] = field(default_factory=lambda: {BASE: "main", BASE + 0x40: "helper", BASE + 0x80: "check_key"})
    memory: bytearray = field(default_factory=lambda: bytearray(b"\x55\x48\x89\xe5" + bytes(range(256)) * 2))
    comments: dict[int, str] = field(default_factory=dict)
    types: list[str] = field(default_factory=list)
    patched: bool = False

    @property
    def name(self) -> str:
        return self.path.rsplit("/", 1)[-1]

    def summary(self) -> ProgramSummary:
        return ProgramSummary(self.name, self.path, "x86:LE:64:default", 0x140000000, len(self.functions))

    def _function(self, address: int) -> tuple[int, str]:
        for start, name in sorted(self.functions.items(), reverse=True):
            if start <= address < start + 0x40:
                return start, name
        raise NotFoundError(f"no function at {hex_address(address)}")

    def listing(self, kind: ListingKind, name_filter: str | None) -> Iterable[Record]:
        if kind == "functions":
            rows: list[Record] = [{"name": n, "address": hex_address(a)} for a, n in sorted(self.functions.items())]
        elif kind == "strings":
            rows = [{"address": hex_address(BASE + 0x200 + i), "value": f"string {i}"} for i in range(5)]
        elif kind == "imports":
            rows = [{"name": "CreateFileW", "library": "KERNEL32.DLL"}]
        else:
            rows = [{"name": f"{kind}-entry"}]
        return [r for r in rows if name_filter is None or name_filter in str(r.get("name", ""))]

    def signature_matches(self) -> Iterable[Record]:
        return [{"name": n, "address": hex_address(a), "match": "Library Function - Single Match"}
                for a, n in ((0x140000F00, "_onexit"), (0x140000F40, "atexit"))]

    def search_functions(self, needle: str) -> Iterable[Record]:
        return [{"name": n, "address": hex_address(a)} for a, n in sorted(self.functions.items()) if needle.lower() in n.lower()]

    def find_regex(self, pattern: str) -> Iterable[Record]:
        rows: list[Record] = [{"address": hex_address(BASE + 0x200), "value": "string 0"}]
        return rows

    def find_bytes(self, values: bytes, mask: bytes) -> Iterable[Record]:
        found: list[Record] = []
        for i in range(len(self.memory) - len(values) + 1):
            if all((self.memory[i + j] & m) == (v & m) for j, (v, m) in enumerate(zip(values, mask))):
                found.append({"address": hex_address(BASE + i)})
        return found

    def get_bytes(self, address: int, size: int) -> bytes:
        start = address - BASE
        if start < 0 or start + size > len(self.memory):
            raise NotFoundError("address is outside loaded memory")
        return bytes(self.memory[start:start + size])

    def decompile(self, address: int | None, name: str | None) -> tuple[str, str]:
        if name is not None:
            matches = [a for a, n in self.functions.items() if n == name]
            if not matches:
                raise NotFoundError(f"no function named {name}")
            address = matches[0]
        assert address is not None
        start, fname = self._function(address)
        note = "".join(f"\n  /* {c} */" for a, c in self.comments.items() if a == start)
        return fname, f"int {fname}(void)\n{{{note}\n  return {start & 0xff};\n}}\n"

    def disasm(self, address: int) -> str:
        start, _ = self._function(address)
        return f"{hex_address(start)}: 55  PUSH RBP\n{hex_address(start + 1)}: c3  RET"

    def xrefs(self, address: int, direction: Literal["to", "from"]) -> Sequence[Record]:
        return [{"from": hex_address(BASE), "to": hex_address(address), "type": "UNCONDITIONAL_CALL", "direction": direction}]

    def callees(self, address: int) -> Sequence[Record]:
        self._function(address)
        return [{"name": "helper", "address": hex_address(BASE + 0x40)}]

    def basic_blocks(self, address: int) -> Sequence[Record]:
        start, _ = self._function(address)
        return [{"address": hex_address(start), "end": hex_address(start + 0x10), "successors": ""}]

    def stack_frame(self, address: int) -> Sequence[Record]:
        self._function(address)
        return [{"name": "local_10", "offset": -16, "type": "int", "size": 4}]

    def function_info(self, address: int) -> Record:
        start, name = self._function(address)
        return {"name": name, "address": hex_address(start), "size": 0x40, "signature": f"int {name}(void)"}

    def callgraph(self, roots: Sequence[int], max_depth: int) -> Sequence[Record]:
        return [{"caller": hex_address(r), "callee": hex_address(BASE + 0x40), "depth": 1} for r in roots]

    def read_struct(self, name: str, address: int | None) -> Sequence[Record]:
        if name != "Header":
            raise NotFoundError(f"no structure named {name}")
        return [{"name": "magic", "offset": 0, "type": "uint", "size": 4}]

    def rename_symbol(self, address: int, new_name: str) -> str:
        start, old = self._function(address)
        self.functions[start] = new_name
        return f"renamed {old} to {new_name}"

    def rename_variable(self, function_address: int, old_name: str, new_name: str) -> str:
        return f"renamed {old_name} to {new_name}"

    def set_comment(self, address: int, comment: str, kind: CommentKind) -> str:
        self.comments[address] = comment
        return f"{kind} comment set at {hex_address(address)}"

    def set_type(self, target: TypeTarget, address: int, declaration: str, variable_name: str | None) -> str:
        self.types.append(declaration)
        return f"{target} applied"

    def declare_type(self, declaration: str) -> str:
        if "struct" not in declaration:
            raise WorkerError("could not parse the declaration")
        self.types.append(declaration)
        return "declared"

    def add_bookmark(self, address: int, note: str) -> str:
        return "bookmarked"

    def define_function(self, start: int, end: int | None) -> str:
        self.functions[start] = f"FUN_{start:x}"
        return f"function defined at {hex_address(start)}"

    def define_code(self, address: int) -> str:
        return "disassembled"

    def undefine(self, address: int, size: int) -> str:
        return "cleared"

    def declare_stack_var(self, function_address: int, frame_offset: int, name: str, declaration: str) -> str:
        return f"declared {name}"

    def delete_stack_var(self, function_address: int, name: str) -> str:
        return f"deleted {name}"

    def patch_bytes(self, address: int, data: bytes) -> str:
        start = address - BASE
        self.memory[start:start + len(data)] = data
        self.patched = True
        return f"patched {len(data)} bytes at {hex_address(address)}"

    def patch_asm(self, address: int, asm: str) -> str:
        return self.patch_bytes(address, b"\x90")

    def export_patched(self, destination: str) -> None:
        with open(destination, "wb") as handle:
            handle.write(b"MZ-copy-" + bytes(self.memory))


@dataclass
class FakeSession:
    programs: list[FakeProgram] = field(default_factory=list)
    analyzed: bool | None = None
    closed: bool = False

    def open(self, paths: Sequence[str], analyze: bool) -> Sequence[FakeProgram]:
        self.analyzed = analyze
        self.programs = [FakeProgram(p) for p in paths]
        return self.programs

    def close(self) -> None:
        self.closed = True


class FakeOriginals:
    """The /target files as the container sees them: name -> content hash. Tests can change one."""

    def __init__(self) -> None:
        self.hashes: dict[str, str] = {}

    def __call__(self, path: str) -> str:
        return self.hashes.setdefault(path, "a" * 64)


class InProcessWorker:
    def __init__(self, handler: Handler) -> None:
        self.handler = handler
        self.requests: list[bytes] = []
        self.stopped = False
        self.tamper: bytes | None = None  # a reply to send instead of the real one

    async def request(self, line: bytes, timeout_s: float) -> bytes:
        if self.stopped:
            raise AssertionError("request after stop")
        self.requests.append(line)
        out = io.BytesIO()
        serve(self.handler, io.BytesIO(line), out)
        if self.tamper is not None:
            return self.tamper
        return out.getvalue()

    async def stop(self) -> None:
        self.stopped = True

    def diagnostics(self) -> str:
        return "in-process"


class LocalRootlessMachine:
    """Answers the Windows machine probe the way a healthy local rootless podman machine does."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, ...]] = []

    async def run(
        self, argv: Sequence[str], *, env: Mapping[str, str], timeout_s: float, max_output: int
    ) -> ProcessOutput:
        self.calls.append(tuple(argv))
        if "info" in argv:
            return ProcessOutput(0, b"true\n", b"", False, False)
        return ProcessOutput(0, b"true npipe:////./pipe/podman-machine-default\n", b"", False, False)


class InProcessSpawner:
    def __init__(self, export_dir: str) -> None:
        self.argvs: list[tuple[str, ...]] = []
        self.workers: list[InProcessWorker] = []
        self.sessions: list[FakeSession] = []
        self.originals = FakeOriginals()
        self._export_dir = export_dir

    async def spawn(self, argv: Sequence[str], env: Mapping[str, str]) -> InProcessWorker:
        self.argvs.append(tuple(argv))
        session = FakeSession()
        self.sessions.append(session)
        worker = InProcessWorker(Handler(session, export_dir=self._export_dir, hasher=self.originals))
        self.workers.append(worker)
        return worker
