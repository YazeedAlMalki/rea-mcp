"""The real ``Session``: PyGhidra and Ghidra's Java API, inside the container.

Programs are imported into a temporary Ghidra project on the ``/project`` tmpfs. Every edit runs in a Ghidra
transaction on that project; nothing here writes under ``/target`` (which is mounted read-only anyway).
"""

from __future__ import annotations

import importlib
import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from typing import Literal, cast

from .jtypes import (
    AddressSetClass,
    ApplySignatureClass,
    AssemblersClass,
    BasicBlockModelClass,
    ByteArrayClass,
    CParserClass,
    CreateFunctionClass,
    DataTypeParserClass,
    DataUtilitiesClass,
    DecompInterfaceClass,
    DefinedStringIteratorClass,
    DisassembleClass,
    ExporterClass,
    FileClass,
    GhidraProjectClass,
    HighFunctionDBUtilClass,
    JAddress,
    JDataType,
    JDecompInterface,
    JFunction,
    JGhidraProject,
    JHighSymbol,
    JProgram,
    JTaskMonitor,
    JVariable,
    SignatureParserClass,
)
from .session import (
    CommentKind,
    ListingKind,
    NotFoundError,
    ProgramSummary,
    Record,
    TypeTarget,
    WorkerError,
    hex_address,
)

DECOMPILE_TIMEOUT_S = 60
MAX_RECORDS = 5_000
MAX_INSTRUCTIONS = 4_000
_STRING_CHARS = 512
FUNCTION_ID_CATEGORY = "Function ID Analyzer"  # the bookmark category FunctionID leaves on each match (Ghidra 12.1.4)


@dataclass(frozen=True, slots=True)
class Java:
    """Ghidra's classes and constants, looked up once after the JVM starts."""

    project: GhidraProjectClass
    file: FileClass
    decompiler: DecompInterfaceClass
    strings: DefinedStringIteratorClass
    blocks: BasicBlockModelClass
    type_parser: DataTypeParserClass
    all_types: object
    signature_parser: SignatureParserClass
    c_parser: CParserClass
    data_utilities: DataUtilitiesClass
    clear_conflicts: object
    apply_signature: ApplySignatureClass
    create_function: CreateFunctionClass
    disassemble: DisassembleClass
    address_set: AddressSetClass
    high_util: HighFunctionDBUtilClass
    assemblers: AssemblersClass
    exporter: ExporterClass
    byte_array: ByteArrayClass
    user_defined: object
    comment_eol: object
    comment_pre: object
    monitor: JTaskMonitor


def load_java() -> Java:
    """Only call after ``pyghidra.start()``: the classes exist once the JVM runs."""
    jpype = importlib.import_module("jpype")
    jclass = cast(Callable[[str], object], getattr(jpype, "JClass"))

    def constant(class_name: str, field: str) -> object:
        return cast(object, getattr(jclass(class_name), field))

    byte_array = cast(ByteArrayClass, getattr(jpype, "JArray")(getattr(jpype, "JByte")))
    return Java(
        project=cast(GhidraProjectClass, jclass("ghidra.base.project.GhidraProject")),
        file=cast(FileClass, jclass("java.io.File")),
        decompiler=cast(DecompInterfaceClass, jclass("ghidra.app.decompiler.DecompInterface")),
        strings=cast(DefinedStringIteratorClass, jclass("ghidra.program.util.DefinedStringIterator")),
        blocks=cast(BasicBlockModelClass, jclass("ghidra.program.model.block.BasicBlockModel")),
        type_parser=cast(DataTypeParserClass, jclass("ghidra.util.data.DataTypeParser")),
        all_types=constant("ghidra.util.data.DataTypeParser$AllowedDataTypes", "ALL"),
        signature_parser=cast(SignatureParserClass, jclass("ghidra.app.util.parser.FunctionSignatureParser")),
        c_parser=cast(CParserClass, jclass("ghidra.app.util.cparser.C.CParser")),
        data_utilities=cast(DataUtilitiesClass, jclass("ghidra.program.model.data.DataUtilities")),
        clear_conflicts=constant("ghidra.program.model.data.DataUtilities$ClearDataMode", "CLEAR_ALL_CONFLICT_DATA"),
        apply_signature=cast(ApplySignatureClass, jclass("ghidra.app.cmd.function.ApplyFunctionSignatureCmd")),
        create_function=cast(CreateFunctionClass, jclass("ghidra.app.cmd.function.CreateFunctionCmd")),
        disassemble=cast(DisassembleClass, jclass("ghidra.app.cmd.disassemble.DisassembleCommand")),
        address_set=cast(AddressSetClass, jclass("ghidra.program.model.address.AddressSet")),
        high_util=cast(HighFunctionDBUtilClass, jclass("ghidra.program.model.pcode.HighFunctionDBUtil")),
        assemblers=cast(AssemblersClass, jclass("ghidra.app.plugin.assembler.Assemblers")),
        exporter=cast(ExporterClass, jclass("ghidra.app.util.exporter.OriginalFileExporter")),
        byte_array=byte_array,
        user_defined=constant("ghidra.program.model.symbol.SourceType", "USER_DEFINED"),
        comment_eol=constant("ghidra.program.model.listing.CommentType", "EOL"),
        comment_pre=constant("ghidra.program.model.listing.CommentType", "PRE"),
        monitor=cast(JTaskMonitor, constant("ghidra.util.task.TaskMonitor", "DUMMY")),
    )


def _contains(text: str, needle: str | None) -> bool:
    return needle is None or needle.lower() in text.lower()


class JavaProgram:
    def __init__(self, java: Java, program: JProgram, path: str) -> None:
        self._j = java
        self._p = program
        self._path = path
        self._decompiler: JDecompInterface | None = None

    # ---- helpers -------------------------------------------------------------

    def _addr(self, offset: int) -> JAddress:
        return self._p.getAddressFactory().getDefaultAddressSpace().getAddress(offset)

    def _function(self, address: int) -> JFunction:
        found = self._p.getFunctionManager().getFunctionContaining(self._addr(address))
        if found is None:
            raise NotFoundError(f"no function contains {hex_address(address)}")
        return found

    def _named(self, name: str) -> JFunction:
        for function in self._p.getFunctionManager().getFunctions(True):
            if function.getName() == name:
                return function
        raise NotFoundError(f"no function named {name!r}")

    def _edit(self, description: str, action: Callable[[], str]) -> str:
        transaction = self._p.startTransaction(f"rea-mcp: {description}")
        committed = False
        try:
            outcome = action()
            committed = True
            return outcome
        finally:
            self._p.endTransaction(transaction, committed)

    def _parse_type(self, declaration: str) -> JDataType:
        manager = self._p.getDataTypeManager()
        try:
            return self._j.type_parser(manager, manager, None, self._j.all_types).parse(declaration)
        except Exception as exc:
            raise WorkerError(f"cannot parse the type {declaration!r}: {exc}") from exc

    @staticmethod
    def _function_record(function: JFunction) -> Record:
        body = function.getBody()
        return {
            "name": function.getName(),
            "address": hex_address(function.getEntryPoint().getOffset()),
            "size": body.getNumAddresses(),
        }

    def _variable(self, function: JFunction, name: str) -> JVariable | None:
        for variable in function.getAllVariables():
            if variable.getName() == name:
                return variable
        return None

    # ---- summary -------------------------------------------------------------

    def summary(self) -> ProgramSummary:
        return ProgramSummary(
            name=self._p.getName(), path=self._path, language=str(self._p.getLanguageID()),
            image_base=self._p.getImageBase().getOffset(),
            functions=self._p.getFunctionManager().getFunctionCount(),
        )

    # ---- reads ---------------------------------------------------------------

    def listing(self, kind: ListingKind, name_filter: str | None) -> Iterable[Record]:
        p = self._p
        if kind == "functions":
            for function in p.getFunctionManager().getFunctions(True):
                if _contains(function.getName(), name_filter):
                    yield self._function_record(function)
        elif kind == "globals":
            for data in p.getListing().getDefinedData(True):
                label = data.getLabel()
                if label and _contains(label, name_filter):
                    yield {"name": label, "address": hex_address(data.getAddress().getOffset()),
                           "type": data.getDataType().getName()}
        elif kind == "segments":
            for block in p.getMemory().getBlocks():
                if _contains(block.getName(), name_filter):
                    perms = "".join(f if ok else "-" for f, ok in (
                        ("r", block.isRead()), ("w", block.isWrite()), ("x", block.isExecute())))
                    yield {"name": block.getName(), "start": hex_address(block.getStart().getOffset()),
                           "end": hex_address(block.getEnd().getOffset()), "size": block.getSize(),
                           "perms": perms, "initialized": block.isInitialized()}
        elif kind == "imports":
            for function in p.getFunctionManager().getExternalFunctions():
                location = function.getExternalLocation()
                if _contains(function.getName(), name_filter):
                    yield {"name": function.getName(),
                           "library": location.getLibraryName() if location is not None else None}
        elif kind == "exports":
            table = p.getSymbolTable()
            for address in table.getExternalEntryPointIterator():
                symbol = table.getPrimarySymbol(address)
                name = symbol.getName(True) if symbol is not None else hex_address(address.getOffset())
                if _contains(name, name_filter):
                    yield {"name": name, "address": hex_address(address.getOffset())}
        elif kind == "strings":
            for data in self._j.strings.forProgram(p):
                value = str(data.getValue())
                if _contains(value, name_filter):
                    yield {"address": hex_address(data.getAddress().getOffset()), "value": value[:_STRING_CHARS],
                           "type": data.getDataType().getName()}
        else:
            for symbol in p.getSymbolTable().getSymbolIterator():
                kind_name = str(symbol.getSymbolType())
                if kind_name in {"Namespace", "Class", "Library"} and _contains(symbol.getName(True), name_filter):
                    yield {"name": symbol.getName(True), "kind": kind_name}

    def search_functions(self, needle: str) -> Iterable[Record]:
        return self.listing("functions", needle)

    def signature_matches(self) -> Iterable[Record]:
        """Functions the FunctionID analyzer named during auto-analysis: it leaves one Analysis bookmark each."""
        functions = self._p.getFunctionManager()
        for mark in self._p.getBookmarkManager().getBookmarksIterator("Analysis"):
            if mark.getCategory() != FUNCTION_ID_CATEGORY:
                continue
            function = functions.getFunctionAt(mark.getAddress())
            if function is not None:
                yield {"name": function.getName(), "address": hex_address(mark.getAddress().getOffset()),
                       "match": mark.getComment().split(",", 1)[0].strip()}

    def find_regex(self, pattern: str) -> Iterable[Record]:
        compiled = re.compile(pattern)
        for record in self.listing("strings", None):
            if compiled.search(str(record["value"])):
                yield record

    def find_bytes(self, values: bytes, mask: bytes) -> Iterable[Record]:
        memory = self._p.getMemory()
        start: JAddress | None = self._p.getMinAddress()
        while start is not None:
            found = memory.findBytes(start, values, mask, True, self._j.monitor)
            if found is None:
                return
            yield {"address": hex_address(found.getOffset())}
            try:
                start = found.add(1)
            except Exception:  # the end of the address space
                return

    def get_bytes(self, address: int, size: int) -> bytes:
        buffer = self._j.byte_array(size)
        count = self._p.getMemory().getBytes(self._addr(address), buffer)
        if count != size:
            raise NotFoundError(f"only {count} of {size} bytes at {hex_address(address)} are in loaded memory")
        return bytes(b & 0xFF for b in buffer)

    def decompile(self, address: int | None, name: str | None) -> tuple[str, str]:
        function = self._named(name) if name is not None else self._function(address if address is not None else 0)
        if self._decompiler is None:
            self._decompiler = self._j.decompiler()
            if not self._decompiler.openProgram(self._p):
                raise WorkerError("the decompiler could not open the program")
        results = self._decompiler.decompileFunction(function, DECOMPILE_TIMEOUT_S, self._j.monitor)
        decompiled = results.getDecompiledFunction()
        if not results.decompileCompleted() or decompiled is None:
            raise WorkerError(f"decompile failed: {results.getErrorMessage()[:200]}")
        return function.getName(), decompiled.getC()

    def disasm(self, address: int) -> str:
        listing = self._p.getListing()
        found = self._p.getFunctionManager().getFunctionContaining(self._addr(address))
        source: object
        if found is not None:
            source = found.getBody()
        else:
            # Outside every function: list from the instruction at this address. Asking for "instructions from here"
            # on a data address would walk on to whatever code follows it and show that as if it were here.
            containing = listing.getInstructionContaining(self._addr(address))
            if containing is None:
                raise NotFoundError(f"{hex_address(address)} is not code (data or undefined): no instructions there")
            source = containing.getAddress()
        lines: list[str] = []
        for instruction in listing.getInstructions(source, True):
            raw = bytes(b & 0xFF for b in instruction.getBytes()).hex()
            lines.append(f"{hex_address(instruction.getAddress().getOffset())}: {raw:<16} {instruction}")
            if len(lines) >= (MAX_INSTRUCTIONS if found is not None else 64):
                break
        if not lines:
            raise NotFoundError(f"no instructions at {hex_address(address)}")
        return "\n".join(lines)

    def xrefs(self, address: int, direction: Literal["to", "from"]) -> Sequence[Record]:
        manager = self._p.getReferenceManager()
        where = self._addr(address)
        references = manager.getReferencesTo(where) if direction == "to" else manager.getReferencesFrom(where)
        functions = self._p.getFunctionManager()
        records: list[Record] = []
        for reference in references:
            source = reference.getFromAddress()
            caller = functions.getFunctionContaining(source)
            records.append({
                "from": hex_address(source.getOffset()), "to": hex_address(reference.getToAddress().getOffset()),
                "type": str(reference.getReferenceType()), "function": caller.getName() if caller else None,
            })
            if len(records) >= MAX_RECORDS:
                break
        return records

    def callees(self, address: int) -> Sequence[Record]:
        called = self._function(address).getCalledFunctions(self._j.monitor)
        return sorted((self._function_record(f) for f in called), key=lambda r: str(r["address"]))

    def basic_blocks(self, address: int) -> Sequence[Record]:
        function = self._function(address)
        blocks = self._j.blocks(self._p).getCodeBlocksContaining(function.getBody(), self._j.monitor)
        records: list[Record] = []
        while blocks.hasNext() and len(records) < MAX_RECORDS:
            block = blocks.next()
            successors: list[str] = []
            destinations = block.getDestinations(self._j.monitor)
            while destinations.hasNext():
                successors.append(hex_address(destinations.next().getDestinationAddress().getOffset()))
            records.append({
                "address": hex_address(block.getMinAddress().getOffset()),
                "end": hex_address(block.getMaxAddress().getOffset()),
                "size": block.getNumAddresses(), "successors": ",".join(successors),
            })
        return records

    def stack_frame(self, address: int) -> Sequence[Record]:
        frame = self._function(address).getStackFrame()
        return [
            {"name": v.getName(), "offset": v.getStackOffset(), "type": v.getDataType().getName(), "size": v.getLength()}
            for v in frame.getStackVariables()
        ]

    def function_info(self, address: int) -> Record:
        function = self._function(address)
        record = self._function_record(function)
        record.update({
            "signature": function.getPrototypeString(False, False),
            "calling_convention": function.getCallingConventionName(),
            "parameters": function.getParameterCount(), "thunk": function.isThunk(),
        })
        return record

    def callgraph(self, roots: Sequence[int], max_depth: int) -> Sequence[Record]:
        edges: list[Record] = []
        seen: set[int] = set()
        frontier = [self._function(root) for root in roots]
        for depth in range(1, max_depth + 1):
            following: list[JFunction] = []
            for caller in frontier:
                entry = caller.getEntryPoint().getOffset()
                if entry in seen:
                    continue
                seen.add(entry)
                for callee in caller.getCalledFunctions(self._j.monitor):
                    edges.append({"caller": caller.getName(), "callee": callee.getName(),
                                  "callee_address": hex_address(callee.getEntryPoint().getOffset()), "depth": depth})
                    following.append(callee)
                    if len(edges) >= MAX_RECORDS:
                        return edges
            frontier = following
        return edges

    def read_struct(self, name: str, address: int | None) -> Sequence[Record]:
        for structure in self._p.getDataTypeManager().getAllStructures():
            if name in (structure.getName(), structure.getPathName()):
                records: list[Record] = []
                for component in structure.getDefinedComponents():
                    record: Record = {
                        "name": component.getFieldName() or f"field_0x{component.getOffset():x}",
                        "offset": component.getOffset(), "type": component.getDataType().getName(),
                        "size": component.getLength(),
                    }
                    if address is not None and 0 < component.getLength() <= 64:
                        record["value"] = self.get_bytes(address + component.getOffset(), component.getLength()).hex()
                    records.append(record)
                return records
        raise NotFoundError(f"no structure named {name!r}")

    # ---- analysis-state edits ------------------------------------------------

    def rename_symbol(self, address: int, new_name: str) -> str:
        def action() -> str:
            where = self._addr(address)
            function = self._p.getFunctionManager().getFunctionAt(where)
            if function is not None:
                old = function.getName()
                function.setName(new_name, self._j.user_defined)
                return f"renamed function {old} to {new_name}"
            table = self._p.getSymbolTable()
            symbol = table.getPrimarySymbol(where)
            if symbol is not None:
                old = symbol.getName(False)
                symbol.setName(new_name, self._j.user_defined)
                return f"renamed {old} to {new_name}"
            table.createLabel(where, new_name, self._j.user_defined)
            return f"labelled {hex_address(address)} {new_name}"
        return self._edit("rename", action)

    def _high_symbol(self, function: JFunction, name: str) -> JHighSymbol | None:
        """A variable that only the decompiler knows (not yet in the database)."""
        if self._decompiler is None:
            self.decompile(function.getEntryPoint().getOffset(), None)
        assert self._decompiler is not None
        results = self._decompiler.decompileFunction(function, DECOMPILE_TIMEOUT_S, self._j.monitor)
        high = results.getHighFunction()
        if high is None:
            return None
        for symbol in high.getLocalSymbolMap().getSymbols():
            if symbol.getName() == name:
                return symbol
        return None

    def rename_variable(self, function_address: int, old_name: str, new_name: str) -> str:
        function = self._function(function_address)

        def action() -> str:
            variable = self._variable(function, old_name)
            if variable is not None:
                variable.setName(new_name, self._j.user_defined)
                return f"renamed {old_name} to {new_name}"
            found = self._high_symbol(function, old_name)
            if found is None:
                raise NotFoundError(f"{function.getName()} has no variable {old_name!r}")
            self._j.high_util.updateDBVariable(found, new_name, None, self._j.user_defined)
            return f"renamed {old_name} to {new_name}"
        return self._edit("rename variable", action)

    def set_comment(self, address: int, comment: str, kind: CommentKind) -> str:
        def action() -> str:
            which = self._j.comment_pre if kind == "decompiler" else self._j.comment_eol
            self._p.getListing().setComment(self._addr(address), which, comment)
            return f"{kind} comment set at {hex_address(address)}"
        return self._edit("comment", action)

    def set_type(self, target: TypeTarget, address: int, declaration: str, variable_name: str | None) -> str:
        if target == "set_function_prototype":
            function = self._function(address)

            def prototype() -> str:
                manager = self._p.getDataTypeManager()
                try:
                    signature = self._j.signature_parser(manager, None).parse(function.getSignature(), declaration)
                except Exception as exc:
                    raise WorkerError(f"cannot parse the prototype: {exc}") from exc
                command = self._j.apply_signature(function.getEntryPoint(), signature, self._j.user_defined)
                if not command.applyTo(self._p):
                    raise WorkerError(f"prototype not applied: {command.getStatusMsg()}")
                return f"prototype of {function.getName()} set"
            return self._edit("prototype", prototype)
        if target == "set_variable_type":
            function = self._function(address)
            name = variable_name or ""

            def variable_type() -> str:
                data_type = self._parse_type(declaration)
                variable = self._variable(function, name)
                if variable is not None:
                    variable.setDataType(data_type, self._j.user_defined)
                    return f"type of {name} set"
                found = self._high_symbol(function, name)
                if found is None:
                    raise NotFoundError(f"{function.getName()} has no variable {name!r}")
                self._j.high_util.updateDBVariable(found, None, data_type, self._j.user_defined)
                return f"type of {name} set"
            return self._edit("variable type", variable_type)

        def data_type_at() -> str:
            data_type = self._parse_type(declaration)
            self._j.data_utilities.createData(self._p, self._addr(address), data_type, -1, self._j.clear_conflicts)
            return f"{data_type.getName()} applied at {hex_address(address)}"
        return self._edit("type", data_type_at)

    def declare_type(self, declaration: str) -> str:
        def action() -> str:
            try:
                data_type = self._j.c_parser(self._p.getDataTypeManager(), True, None).parse(declaration)
            except Exception as exc:
                raise WorkerError(f"cannot parse the declaration: {exc}") from exc
            return f"declared {data_type.getName()}"
        return self._edit("declare type", action)

    def add_bookmark(self, address: int, note: str) -> str:
        def action() -> str:
            self._p.getBookmarkManager().setBookmark(self._addr(address), "Note", "rea-mcp", note)
            return f"bookmark at {hex_address(address)}"
        return self._edit("bookmark", action)

    def define_function(self, start: int, end: int | None) -> str:
        def action() -> str:
            entry = self._addr(start)
            body = self._j.address_set(entry, self._addr(end - 1)) if end is not None else None
            command = self._j.create_function(None, entry, body, self._j.user_defined)
            if not command.applyTo(self._p):
                raise WorkerError(f"no function created: {command.getStatusMsg()}")
            created = self._p.getFunctionManager().getFunctionAt(entry)
            return f"function {created.getName() if created else '?'} defined at {hex_address(start)}"
        return self._edit("define function", action)

    def define_code(self, address: int) -> str:
        def action() -> str:
            command = self._j.disassemble(self._addr(address), None, True)
            if not command.applyTo(self._p):
                raise WorkerError(f"not disassembled: {command.getStatusMsg()}")
            return f"disassembled from {hex_address(address)}"
        return self._edit("define code", action)

    def undefine(self, address: int, size: int) -> str:
        def action() -> str:
            start = self._addr(address)
            self._p.getListing().clearCodeUnits(start, start.add(size - 1), False)
            return f"cleared {size} bytes at {hex_address(address)}"
        return self._edit("undefine", action)

    def declare_stack_var(self, function_address: int, frame_offset: int, name: str, declaration: str) -> str:
        function = self._function(function_address)

        def action() -> str:
            data_type = self._parse_type(declaration)
            function.getStackFrame().createVariable(name, frame_offset, data_type, self._j.user_defined)
            return f"declared {name} at stack offset {frame_offset}"
        return self._edit("declare stack variable", action)

    def delete_stack_var(self, function_address: int, name: str) -> str:
        function = self._function(function_address)

        def action() -> str:
            frame = function.getStackFrame()
            for variable in frame.getStackVariables():
                if variable.getName() == name:
                    frame.clearVariable(variable.getStackOffset())
                    return f"deleted {name}"
            raise NotFoundError(f"{function.getName()} has no stack variable {name!r}")
        return self._edit("delete stack variable", action)

    # ---- program bytes (the project copy only) -------------------------------

    def patch_bytes(self, address: int, data: bytes) -> str:
        def action() -> str:
            start = self._addr(address)
            end = start.add(len(data) - 1)
            listing = self._p.getListing()
            was_code = listing.getInstructionContaining(start) is not None
            listing.clearCodeUnits(start, end, False)
            self._p.getMemory().setBytes(start, data)
            if was_code:
                self._j.disassemble(start, self._j.address_set(start, end), True).applyTo(self._p)
            return f"patched {len(data)} bytes at {hex_address(address)}"
        return self._edit("patch bytes", action)

    def patch_asm(self, address: int, asm: str) -> str:
        def action() -> str:
            try:
                assembled = list(self._j.assemblers.getAssembler(self._p).assemble(self._addr(address), asm))
            except Exception as exc:
                raise WorkerError(f"cannot assemble {asm!r}: {exc}") from exc
            size = sum(len(list(i.getBytes())) for i in assembled)
            return f"assembled {asm!r} ({size} bytes) at {hex_address(address)}"
        return self._edit("patch asm", action)

    def export_patched(self, destination: str) -> None:
        if not self._j.exporter().export(self._j.file(destination), self._p, None, self._j.monitor):
            raise WorkerError("Ghidra could not export the program as its original file format")


class JavaSession:
    def __init__(self, java: Java, analyze: Callable[[JProgram], object]) -> None:
        self._j = java
        self._analyze = analyze
        self._project: JGhidraProject | None = None

    def open(self, paths: Sequence[str], analyze: bool) -> Sequence[JavaProgram]:
        project = self._j.project.createProject("/project", "rea", True)  # temporary: deleted on close
        self._project = project
        programs: list[tuple[JProgram, str]] = []
        for path in paths:
            program = project.importProgram(self._j.file(path))
            if program is None:
                raise WorkerError(f"Ghidra could not import {path.rsplit('/', 1)[-1]}")
            project.saveAs(program, "/", program.getName(), True)
            programs.append((program, path))
        if len(programs) > 1:
            self._link(programs)
        if analyze:
            for program, _ in programs:
                self._analyze(program)
        return [JavaProgram(self._j, program, path) for program, path in programs]

    def _link(self, programs: Sequence[tuple[JProgram, str]]) -> None:
        """Point each program's imported libraries at the programs of the same name in this batch."""
        by_name = {program.getName().lower(): program.getName() for program, _ in programs}
        for program, _ in programs:
            externals = program.getExternalManager()
            transaction = program.startTransaction("rea-mcp: link batch libraries")
            try:
                for library in externals.getExternalLibraryNames():
                    target = by_name.get(str(library).lower())
                    if target is not None:
                        externals.setExternalPath(str(library), f"/{target}", True)
            finally:
                program.endTransaction(transaction, True)

    def close(self) -> None:
        if self._project is not None:
            self._project.close()
            self._project = None

