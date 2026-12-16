"""One request to one reply: check the request, run the tool, shape its output into small records.

Everything a tool prints came from parsing attacker-controlled bytes, so it is read defensively: only the fields
named here are kept, strings are cut to ``MAX_STRING_CHARS`` and a reply holds at most ``MAX_RECORDS`` records.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import BinaryIO, Final, Protocol

from . import MAX_RECORDS, MAX_STRING_CHARS

Record = dict[str, object]
MAX_LINE_BYTES: Final = 1 << 16
TARGET_DIR: Final = "/target"
FLOSS_KINDS: Final = ("static", "stack", "tight", "decoded")
_NAME: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.+()-]{0,127}$")
_MAX_WINDOWS: Final = 4_096


class WorkerError(Exception):
    """Reported to the server as ``{"ok": false, "kind": "error"}``."""


class Tools(Protocol):
    """What the worker needs from the image: the real one runs programs and libraries; tests pass a stand-in."""

    def open(self, path: str) -> BinaryIO: ...
    def diec(self, path: str) -> object: ...
    def capa(self, path: str) -> object: ...
    def floss(self, path: str, min_length: int, kinds: Sequence[str]) -> object: ...
    def binary_info(self, path: str) -> list[Record]: ...
    def yara(self, path: str, max_files: int, max_bytes: int) -> list[Record]: ...


@dataclass(frozen=True, slots=True)
class Handler:
    tools: Tools

    def handle(self, op: str, args: Mapping[str, object]) -> list[Record]:
        path = f"{TARGET_DIR}/{_name(args)}"
        operations: dict[str, Callable[[], list[Record]]] = {
            "file_identify": lambda: self._identify(path),
            "pe_elf_info": lambda: self.tools.binary_info(path),
            "entropy_map": lambda: self._entropy(path, _int(args, "window", 256, 1 << 20)),
            "capa_scan": lambda: capa_records(self.tools.capa(path)),
            "floss_strings": lambda: floss_records(
                self.tools.floss(path, _int(args, "min_length", 4, 64), _kinds(args))),
            "yara_scan": lambda: self.tools.yara(
                path, _int(args, "max_files", 1, 100_000), _int(args, "max_bytes", 1, 1 << 30)),
        }
        operation = operations.get(op)
        if operation is None:
            raise WorkerError(f"the triage worker has no operation {op!r}")
        records = operation()
        kept = [cap_record(r) for r in records[:MAX_RECORDS]]
        if len(records) > MAX_RECORDS:  # said, never silent: the reader must know the list is not complete
            kept.append({"kind": "truncated", "kept": MAX_RECORDS, "total": len(records)})
        return kept

    def _identify(self, path: str) -> list[Record]:
        digest, size = hashlib.sha256(), 0
        with self.tools.open(path) as handle:
            head = handle.read(4)
            digest.update(head)
            size += len(head)
            while chunk := handle.read(1 << 20):
                digest.update(chunk)
                size += len(chunk)
        records: list[Record] = [{"kind": "file", "size": size, "sha256": digest.hexdigest(), "magic": _magic(head)}]
        return records + diec_records(self.tools.diec(path))

    def _entropy(self, path: str, window: int) -> list[Record]:
        rows: list[Record] = []
        total = [0] * 256
        size = 0
        with self.tools.open(path) as handle:
            length = handle.seek(0, 2)
            handle.seek(0)
            if length > window * _MAX_WINDOWS:  # a large file gets wider windows, so one reply still holds them all
                window = _pow2_at_least(-(-length // _MAX_WINDOWS))
            while chunk := handle.read(window):
                counts = _counts(chunk)
                total = [a + b for a, b in zip(total, counts)]
                rows.append({"kind": "window", "offset": hex(size), "size": len(chunk),
                             "entropy": round(_entropy(counts, len(chunk)), 3)})
                size += len(chunk)
        whole: Record = {"kind": "file", "size": size, "window": window, "entropy": round(_entropy(total, size), 3)}
        return [whole, *rows]


# --------------------------------------------------------------------------- #
# Tool output -> records
# --------------------------------------------------------------------------- #


def diec_records(report: object) -> list[Record]:
    """``diec -j``: ``{"detects": [{"filetype": "PE64", "values": [{"type": "packer", "name": "UPX", ...}]}]}``."""
    records: list[Record] = []
    for detect in _list(_get(report, "detects")):
        filetype = _text(_get(detect, "filetype"))
        for value in _list(_get(detect, "values")):
            records.append({
                "kind": "detect", "filetype": filetype, "type": _text(_get(value, "type")),
                "name": _text(_get(value, "name")), "version": _text(_get(value, "version")),
                "info": _text(_get(value, "info")), "string": _text(_get(value, "string")),
            })
    return records


def capa_records(report: object) -> list[Record]:
    """``capa -j``: one record per matched rule, library rules left out as capa's own report does."""
    records: list[Record] = []
    rules = _get(report, "rules")
    if not isinstance(rules, dict):
        raise WorkerError("capa returned no rules section")
    for name, body in sorted(rules.items()):
        meta = _get(body, "meta")
        if _get(meta, "lib") is True:
            continue
        records.append({
            "kind": "capability", "rule": _text(name), "namespace": _text(_get(meta, "namespace")),
            "scope": _text(_get(_get(meta, "scopes"), "static")),
            "attack": [_text(_get(a, "id")) for a in _list(_get(meta, "attack"))][:16],
            "mbc": [_text(_get(m, "id")) for m in _list(_get(meta, "mbc"))][:16],
            "matches": len(_list(_get(body, "matches"))),
        })
    return records


def floss_records(report: object) -> list[Record]:
    """``floss -j``: ``{"strings": {"static_strings": [...], "stack_strings": [...], ...}}``."""
    strings = _get(report, "strings")
    records: list[Record] = []
    for kind in FLOSS_KINDS:
        for item in _list(_get(strings, f"{kind}_strings")):
            record: Record = {"kind": kind, "string": _text(_get(item, "string")),
                              "encoding": _text(_get(item, "encoding"))}
            for key in ("offset", "address", "function", "decoding_routine", "program_counter"):
                value = _get(item, key)
                if isinstance(value, int) and not isinstance(value, bool):
                    record[key] = hex(value)
            records.append(record)
    return records


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def _name(args: Mapping[str, object]) -> str:
    name = args.get("name")
    if not isinstance(name, str) or not _NAME.fullmatch(name):
        raise WorkerError("argument 'name' must be the target's file name under /target")
    return name


def _int(args: Mapping[str, object], key: str, low: int, high: int) -> int:
    value = args.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise WorkerError(f"argument {key!r} must be a whole number from {low} to {high}")
    return value


def _kinds(args: Mapping[str, object]) -> list[str]:
    value = args.get("kinds")
    if not isinstance(value, list) or not value or not all(k in FLOSS_KINDS for k in value):
        raise WorkerError(f"argument 'kinds' must list some of {', '.join(FLOSS_KINDS)}")
    return [k for k in FLOSS_KINDS if k in value]


def _get(value: object, key: str) -> object:
    return value.get(key) if isinstance(value, dict) else None


def _list(value: object) -> list[object]:
    return list(value) if isinstance(value, list) else []


def _text(value: object) -> str:
    text = value if isinstance(value, str) else "" if value is None else str(value)
    return text[:MAX_STRING_CHARS]


def cap_record(record: Mapping[str, object]) -> Record:
    """Every string cut to ``MAX_STRING_CHARS``, at every depth; lists to 1,000 items, nesting to 8 levels.
    The server applies it again to what it receives: the worker parses hostile files."""
    return {str(k)[:MAX_STRING_CHARS]: _cap(v, 0) for k, v in list(record.items())[:1_000]}


def _cap(value: object, depth: int) -> object:
    if isinstance(value, str):
        return value[:MAX_STRING_CHARS]
    if depth >= 8:
        return None if isinstance(value, (list, dict)) else value
    if isinstance(value, list):
        return [_cap(v, depth + 1) for v in value[:1_000]]
    if isinstance(value, dict):
        return {str(k)[:MAX_STRING_CHARS]: _cap(v, depth + 1) for k, v in list(value.items())[:1_000]}
    return value


def _magic(head: bytes) -> str:
    if head[:2] == b"MZ":
        return "MZ (DOS/PE)"
    if head == b"\x7fELF":
        return "ELF"
    if head in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return "Mach-O"
    return head.hex()


def _counts(data: bytes) -> list[int]:
    tally = Counter(data)  # counted in C
    return [tally.get(byte, 0) for byte in range(256)]


def _entropy(counts: Iterable[int], size: int) -> float:
    if size == 0:
        return 0.0
    return -sum(c / size * math.log2(c / size) for c in counts if c)


def _pow2_at_least(value: int) -> int:
    return 1 << max(value - 1, 1).bit_length()


# --------------------------------------------------------------------------- #
# The exchange: one request in, one reply out
# --------------------------------------------------------------------------- #


def _parse(line: bytes) -> tuple[int, str, dict[str, object]]:
    try:
        message: object = json.loads(line)
    except (ValueError, RecursionError) as exc:
        raise WorkerError("request is not valid JSON") from exc
    request_id, op, args = _get(message, "id"), _get(message, "op"), _get(message, "args")
    if isinstance(request_id, bool) or not isinstance(request_id, int) or not isinstance(op, str):
        raise WorkerError("request needs an integer id and a string op")
    if not isinstance(args, dict) or not all(isinstance(k, str) for k in args):
        raise WorkerError("request args must be an object")
    return request_id, op, {str(k): v for k, v in args.items()}


def serve_one(handler: Handler, reader: BinaryIO, writer: BinaryIO) -> None:
    line = reader.readline(MAX_LINE_BYTES + 1)
    request_id = 0
    body: dict[str, object]
    try:
        if len(line) > MAX_LINE_BYTES:
            raise WorkerError("request line is too long")
        request_id, op, args = _parse(line)
        body = {"id": request_id, "ok": True, "records": handler.handle(op, args)}
    except WorkerError as exc:
        body = {"id": request_id, "ok": False, "kind": "error", "error": str(exc)[:400]}
    except Exception as exc:  # a tool or library failed: report the class and message
        body = {"id": request_id, "ok": False, "kind": "error", "error": f"{type(exc).__name__}: {exc}"[:400]}
    writer.write(json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8", "backslashreplace") + b"\n")
    writer.flush()
