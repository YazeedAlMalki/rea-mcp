"""Requests to replies, one JSON line each, over the container's stdin and stdout.

Request: ``{"id": 7, "op": "decompile", "args": {"program": 0, "address": 4198400}}``
Reply:   ``{"id": 7, "ok": true, "records": [...]}`` or ``{"id": 7, "ok": true, "text": "..."}``
Error:   ``{"id": 7, "ok": false, "kind": "error" | "not_found" | "unsupported" | "original_changed", "error": "..."}``

Everything a request carries is checked here before it reaches Ghidra. The originals under ``/target`` are hashed
when they are opened and again after every edit and at close; a changed original is reported as
``original_changed`` and no further request is served.
"""

from __future__ import annotations

import base64
import hashlib
import itertools
import json
import os
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import BinaryIO, Final

from . import BATCH_FILES_CEILING, PROTOCOL_VERSION
from .session import (
    CommentKind,
    ListingKind,
    NotFoundError,
    Program,
    Record,
    Session,
    TypeTarget,
    UnsupportedError,
    WorkerError,
)

MAX_LINE_BYTES: Final = 1 << 20  # requests are small; replies may be larger
MAX_LIMIT: Final = 1_001  # the server asks for one more than a page to learn whether more remain
EXPORT_CHUNK_BYTES: Final = 3 << 20
MAX_TEXT_CHARS: Final = 4_000_000
_LISTINGS: Final[Mapping[str, ListingKind]] = {
    "list_functions": "functions", "list_globals": "globals", "list_segments": "segments",
    "list_imports": "imports", "list_exports": "exports", "list_strings": "strings",
    "list_namespaces": "namespaces",
}
_TYPE_TARGETS: Final[Mapping[str, TypeTarget]] = {
    "set_type": "set_type", "set_function_prototype": "set_function_prototype",
    "set_variable_type": "set_variable_type",
}
_BYTE_TOKEN: Final = re.compile(r"^(?:[0-9A-Fa-f]{2}|\?\?)$")
_EDITS: Final = frozenset({
    "rename_symbol", "rename_variable", "set_comment", "set_type", "set_function_prototype", "set_variable_type",
    "declare_type", "add_bookmark", "define_function", "define_code", "undefine", "declare_stack_var",
    "delete_stack_var", "patch_bytes", "patch_asm",
})


class OriginalChangedError(WorkerError):
    kind = "original_changed"


@dataclass(frozen=True, slots=True)
class Reply:
    records: Sequence[Record] | None = None
    text: str | None = None


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


# --------------------------------------------------------------------------- #
# Argument checks (the server already validated; the worker trusts nothing)
# --------------------------------------------------------------------------- #


def _int(args: Mapping[str, object], key: str, *, low: int = 0, high: int = 2**64 - 1) -> int:
    value = args.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise WorkerError(f"argument {key!r} must be an integer in range")
    return value


def _opt_int(args: Mapping[str, object], key: str) -> int | None:
    return None if args.get(key) is None else _int(args, key)


def _str(args: Mapping[str, object], key: str, *, limit: int = 2_000) -> str:
    value = args.get(key)
    if not isinstance(value, str) or not 0 < len(value) <= limit or "\x00" in value:
        raise WorkerError(f"argument {key!r} must be a short non-empty string")
    return value


def _opt_str(args: Mapping[str, object], key: str) -> str | None:
    return None if args.get(key) is None else _str(args, key)


def _bool(args: Mapping[str, object], key: str) -> bool:
    value = args.get(key)
    if not isinstance(value, bool):
        raise WorkerError(f"argument {key!r} must be true or false")
    return value


def _ints(args: Mapping[str, object], key: str) -> list[int]:
    value = args.get(key)
    if not isinstance(value, list) or not 0 < len(value) <= 16:
        raise WorkerError(f"argument {key!r} must be a list of 1-16 addresses")
    return [_int({"v": v}, "v") for v in value]


def _strs(args: Mapping[str, object], key: str) -> list[str]:
    value = args.get(key)
    if not isinstance(value, list) or not 0 < len(value) <= BATCH_FILES_CEILING:
        raise WorkerError(f"argument {key!r} must be a list of 1-{BATCH_FILES_CEILING} paths")
    return [_str({"v": v}, "v", limit=512) for v in value]


def parse_byte_pattern(pattern: str) -> tuple[bytes, bytes]:
    """``"4D 5A ?? 00"`` -> (values, mask); ``??`` matches any byte."""
    tokens = pattern.split()
    if not 0 < len(tokens) <= 64 or not all(_BYTE_TOKEN.fullmatch(t) for t in tokens):
        raise WorkerError("byte pattern must be 1-64 hex bytes or ?? separated by spaces")
    values = bytes(0 if t == "??" else int(t, 16) for t in tokens)
    mask = bytes(0 if t == "??" else 0xFF for t in tokens)
    if not any(mask):
        raise WorkerError("byte pattern must contain at least one fixed byte")
    return values, mask


def _page(records: Iterable[Record], args: Mapping[str, object]) -> list[Record]:
    offset = _int(args, "offset", high=10_000_000)
    limit = _int(args, "limit", low=1, high=MAX_LIMIT)
    return list(itertools.islice(records, offset, offset + limit))


# --------------------------------------------------------------------------- #
# The handler
# --------------------------------------------------------------------------- #


class Handler:
    def __init__(
        self, session: Session, *, export_dir: str = "/project", hasher: Callable[[str], str] = sha256_file
    ) -> None:
        self._session = session
        self._hash = hasher
        self._programs: list[Program] = []
        self._originals: dict[str, str] = {}
        self._export_dir = export_dir
        self._export: bytes | None = None
        self.broken = False

    def handle(self, op: str, args: Mapping[str, object]) -> Reply:
        if self.broken:
            raise OriginalChangedError("an original file changed; this database is closed to further requests")
        if op == "hello":
            return Reply(records=[{"protocol": PROTOCOL_VERSION}])
        if op == "open":
            return self._open(args)
        if op == "close":
            self.verify_originals()
            self._session.close()
            return Reply(text="closed")
        if op == "export_chunk":
            return self._chunk(args)
        program = self._program(args)
        if op == "export":
            return self._export_program(program)
        reply = self._dispatch(op, program, args)
        if op in _EDITS:
            self.verify_originals()
        return reply

    def verify_originals(self) -> None:
        for path, digest in self._originals.items():
            if self._hash(path) != digest:
                self.broken = True
                raise OriginalChangedError(f"original {os.path.basename(path)} changed on disk")

    def _open(self, args: Mapping[str, object]) -> Reply:
        if self._programs:
            raise WorkerError("this worker already has its programs open")
        paths = _strs(args, "paths")
        for path in paths:
            if not path.startswith("/target/") or ".." in path.split("/"):
                raise WorkerError("programs are opened only from /target")
        self._originals = {path: self._hash(path) for path in paths}
        self._programs = list(self._session.open(paths, _bool(args, "analyze")))
        self.verify_originals()
        records: list[Record] = []
        for index, program in enumerate(self._programs):
            summary = program.summary()
            records.append({
                "index": index, "name": summary.name, "language": summary.language,
                "image_base": f"0x{summary.image_base:x}", "functions": summary.functions,
                "sha256": self._originals.get(summary.path),
            })
        return Reply(records=records)

    def _program(self, args: Mapping[str, object]) -> Program:
        if not self._programs:
            raise WorkerError("no program is open")
        index = _int(args, "program", high=len(self._programs) - 1)
        return self._programs[index]

    def _export_program(self, program: Program) -> Reply:
        destination = os.path.join(self._export_dir, "export.bin")
        program.export_patched(destination)
        with open(destination, "rb") as handle:
            data = handle.read()
        os.remove(destination)
        self.verify_originals()
        self._export = data
        chunks = max(1, -(-len(data) // EXPORT_CHUNK_BYTES))
        return Reply(records=[{"size": len(data), "sha256": hashlib.sha256(data).hexdigest(), "chunks": chunks}])

    def _chunk(self, args: Mapping[str, object]) -> Reply:
        if self._export is None:
            raise WorkerError("no export is pending")
        index = _int(args, "index", high=10_000)
        piece = self._export[index * EXPORT_CHUNK_BYTES:(index + 1) * EXPORT_CHUNK_BYTES]
        if not piece and index:
            raise WorkerError("export chunk index out of range")
        return Reply(text=base64.b64encode(piece).decode("ascii"))

    def _dispatch(self, op: str, p: Program, a: Mapping[str, object]) -> Reply:
        listing = _LISTINGS.get(op)
        if listing is not None:
            return Reply(records=_page(p.listing(listing, _opt_str(a, "filter")), a))
        target = _TYPE_TARGETS.get(op)
        if target is not None:
            return Reply(text=p.set_type(target, _int(a, "address"), _str(a, "declaration"), _opt_str(a, "variable_name")))
        handlers: Mapping[str, Callable[[], Reply]] = {
            "search_functions": lambda: Reply(records=_page(p.search_functions(_str(a, "pattern")), a)),
            "signature_match": lambda: Reply(records=_page(p.signature_matches(), a)),
            "find_regex": lambda: Reply(records=_page(p.find_regex(_regex(_str(a, "pattern"))), a)),
            "find_bytes": lambda: Reply(records=_page(p.find_bytes(*parse_byte_pattern(_str(a, "pattern"))), a)),
            "get_bytes": lambda: Reply(text=p.get_bytes(_int(a, "address"), _int(a, "size", low=1, high=4_096)).hex()),
            "decompile": lambda: self._decompile(p, a),
            "disasm": lambda: Reply(text=_cap(p.disasm(_int(a, "address")))),
            "xrefs_to": lambda: Reply(records=p.xrefs(_int(a, "address"), "to")),
            "xrefs_from": lambda: Reply(records=p.xrefs(_int(a, "address"), "from")),
            "callees": lambda: Reply(records=p.callees(_int(a, "address"))),
            "basic_blocks": lambda: Reply(records=p.basic_blocks(_int(a, "address"))),
            "stack_frame": lambda: Reply(records=p.stack_frame(_int(a, "address"))),
            "function_info": lambda: Reply(records=[p.function_info(_int(a, "address"))]),
            "callgraph": lambda: Reply(records=p.callgraph(_ints(a, "roots"), _int(a, "max_depth", low=1, high=8))),
            "read_struct": lambda: Reply(records=p.read_struct(_str(a, "name"), _opt_int(a, "address"))),
            "rename_symbol": lambda: Reply(text=p.rename_symbol(_int(a, "address"), _str(a, "new_name"))),
            "rename_variable": lambda: Reply(text=p.rename_variable(
                _int(a, "function_address"), _str(a, "old_name"), _str(a, "new_name"))),
            "set_comment": lambda: Reply(text=p.set_comment(_int(a, "address"), _str(a, "comment"), _comment_kind(a))),
            "declare_type": lambda: Reply(text=p.declare_type(_str(a, "declaration"))),
            "add_bookmark": lambda: Reply(text=p.add_bookmark(_int(a, "address"), _str(a, "note"))),
            "define_function": lambda: Reply(text=p.define_function(_int(a, "start"), _opt_int(a, "end"))),
            "define_code": lambda: Reply(text=p.define_code(_int(a, "address"))),
            "undefine": lambda: Reply(text=p.undefine(_int(a, "address"), _int(a, "size", low=1, high=4_096))),
            "declare_stack_var": lambda: Reply(text=p.declare_stack_var(
                _int(a, "function_address"), _int(a, "frame_offset", low=-65_536, high=65_536),
                _str(a, "name"), _str(a, "declaration"))),
            "delete_stack_var": lambda: Reply(text=p.delete_stack_var(_int(a, "function_address"), _str(a, "name"))),
            "patch_bytes": lambda: Reply(text=p.patch_bytes(_int(a, "address"), _hex(a, "data"))),
            "patch_asm": lambda: Reply(text=p.patch_asm(_int(a, "address"), _str(a, "asm", limit=256))),
        }
        handler = handlers.get(op)
        if handler is None:
            raise UnsupportedError(f"the worker has no operation {op!r}")
        return handler()

    @staticmethod
    def _decompile(p: Program, a: Mapping[str, object]) -> Reply:
        address, name = _opt_int(a, "address"), _opt_str(a, "name")
        if (address is None) == (name is None):
            raise WorkerError("decompile needs exactly one of address or name")
        label, code = p.decompile(address, name)
        return Reply(records=[{"name": label, "code": _cap(code)}])


def _cap(text: str) -> str:
    return text if len(text) <= MAX_TEXT_CHARS else text[:MAX_TEXT_CHARS] + "\n[truncated]"


def _regex(pattern: str) -> str:
    try:
        re.compile(pattern)
    except re.error as exc:
        raise WorkerError(f"invalid regular expression: {exc.msg}") from exc
    return pattern


def _comment_kind(args: Mapping[str, object]) -> CommentKind:
    kind = args.get("kind", "disasm")
    if kind == "decompiler":
        return "decompiler"
    if kind == "disasm":
        return "disasm"
    raise WorkerError("comment kind must be decompiler or disasm")


def _hex(args: Mapping[str, object], key: str) -> bytes:
    text = _str(args, key, limit=512)
    try:
        data = bytes.fromhex(text)
    except ValueError as exc:
        raise WorkerError(f"argument {key!r} must be hex bytes") from exc
    if not 0 < len(data) <= 256:
        raise WorkerError(f"argument {key!r} must be 1-256 bytes")
    return data


# --------------------------------------------------------------------------- #
# The loop
# --------------------------------------------------------------------------- #


def _reply_line(request_id: int, outcome: Reply | WorkerError) -> bytes:
    body: dict[str, object]
    if isinstance(outcome, WorkerError):
        body = {"id": request_id, "ok": False, "kind": outcome.kind, "error": str(outcome)[:400]}
    else:
        body = {"id": request_id, "ok": True}
        if outcome.records is not None:
            body["records"] = list(outcome.records)
        if outcome.text is not None:
            body["text"] = outcome.text
    return json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8", "backslashreplace") + b"\n"


def _parse(line: bytes) -> tuple[int, str, Mapping[str, object]]:
    try:
        message: object = json.loads(line)
    except (ValueError, RecursionError) as exc:
        raise WorkerError("request is not valid JSON") from exc
    if not isinstance(message, dict):
        raise WorkerError("request must be a JSON object")
    request_id, op, args = message.get("id"), message.get("op"), message.get("args", {})
    if isinstance(request_id, bool) or not isinstance(request_id, int) or not isinstance(op, str):
        raise WorkerError("request needs an integer id and a string op")
    if not isinstance(args, dict) or not all(isinstance(k, str) for k in args):
        raise WorkerError("request args must be an object")
    return request_id, op, {str(k): v for k, v in args.items()}


def serve(handler: Handler, reader: BinaryIO, writer: BinaryIO) -> None:
    """Answer requests until stdin closes or a ``close`` request is served."""
    while True:
        line = reader.readline(MAX_LINE_BYTES + 1)
        if not line:
            return
        request_id = 0
        try:
            if len(line) > MAX_LINE_BYTES:
                raise WorkerError("request line is too long")
            request_id, op, args = _parse(line)
            outcome: Reply | WorkerError = handler.handle(op, args)
        except WorkerError as exc:
            outcome = exc
        except Exception as exc:  # Ghidra's own exceptions: report the class and message, keep serving
            outcome = WorkerError(f"{type(exc).__name__}: {exc}")
        writer.write(_reply_line(request_id, outcome))
        writer.flush()
        if isinstance(outcome, Reply) and outcome.text == "closed":
            return


__all__ = ["Handler", "NotFoundError", "Reply", "serve", "parse_byte_pattern"]
