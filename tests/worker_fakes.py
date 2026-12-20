"""Stand-ins for the managed worker's tests: ``/target`` as a dict, scripted tool output, a small .asar builder.

Imported by the Phase 11 worker tests without the ``tests.`` prefix (see ``managed_fakes``).
"""

from __future__ import annotations

import io
import json
import struct
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from typing import BinaryIO, Literal

from rea_mcp.managed_worker.handler import Handler, WalkEntry, WorkerError, serve_one

@dataclass
class FakeTools:
    """``/target`` as a dict of path -> bytes; ``links`` are paths that are links. Records every Prettier call."""

    files: dict[str, bytes]
    links: set[str] = field(default_factory=set)
    fail_prettier: str | None = None
    prettier_calls: list[str] = field(default_factory=list)
    now: float = 0.0
    scripts: dict[str, Callable[[FakeTools, Sequence[str]], str]] = field(default_factory=dict)
    runs: list[tuple[str, tuple[str, ...]]] = field(default_factory=list)
    timeouts: list[float] = field(default_factory=list)

    def run(self, program: str, args: Sequence[str], timeout_s: float) -> str:
        """A program of the image, played by ``scripts[program]`` (which may add files under the output folder)."""
        self.runs.append((program, tuple(args)))
        self.timeouts.append(timeout_s)
        script = self.scripts.get(program)
        if script is None:
            raise WorkerError(f"{program} is not scripted in this test")
        return script(self, args)

    def kind(self, path: str) -> Literal["file", "dir", "link", "missing"]:
        if path in self.links:
            return "link"
        if path in self.files:
            return "file"
        if any(f.startswith(path + "/") for f in self.files):
            return "dir"
        return "missing"

    def open(self, path: str) -> BinaryIO:
        return io.BytesIO(self.files[path])

    def walk(self, path: str) -> Iterator[WalkEntry]:
        for name in sorted(self.files):
            if name.startswith(path + "/"):
                yield WalkEntry(name[len(path) + 1:], "file", len(self.files[name]))
        for name in sorted(self.links):
            if name.startswith(path + "/"):
                yield WalkEntry(name[len(path) + 1:], "link", 0)

    def prettier(self, name: str, source: bytes, timeout_s: float) -> bytes:
        self.prettier_calls.append(name)
        if self.fail_prettier is not None:
            raise WorkerError(self.fail_prettier)
        return b"// formatted\n" + source


def asar(
    files: dict[str, bytes | dict[str, object]], *, links: dict[str, str] | None = None, flat: dict[str, bytes] | None = None
) -> bytes:
    """An .asar archive: ``files`` maps a path to its bytes, or to a raw node dict to plant a lie.

    ``flat`` entries go into the top folder under their name as written, slashes and dots included.
    """
    payload = b""
    tree: dict[str, object] = {}
    for path, content in files.items():
        folder = tree
        *parents, leaf = path.split("/")
        for part in parents:
            folder = _child(folder, part)
        if isinstance(content, dict):
            folder[leaf] = content
        else:
            folder[leaf] = {"size": len(content), "offset": str(len(payload))}
            payload += content
    for path, target in (links or {}).items():
        tree[path] = {"link": target}
    for path, content in (flat or {}).items():
        tree[path] = {"size": len(content), "offset": str(len(payload))}
        payload += content
    return pack(json.dumps({"files": tree}).encode(), payload)


def _child(folder: dict[str, object], name: str) -> dict[str, object]:
    node = folder.setdefault(name, {"files": {}})
    assert isinstance(node, dict)
    children = node["files"]
    assert isinstance(children, dict)
    return children


def pack(header_json: bytes, payload: bytes) -> bytes:
    padded = header_json + b"\0" * (-len(header_json) % 4)
    header = struct.pack("<II", len(padded) + 4, len(header_json)) + padded
    return struct.pack("<II", 4, len(header)) + header + payload


@dataclass
class Out:
    files: dict[str, bytes]
    refused: dict[str, str]
    notes: dict[str, str]
    end: dict[str, object]


def run(tools: FakeTools, name: str, *, op: str = "app_extract", **args: object) -> Out:
    request = json.dumps({"id": 1, "op": op, "args": {"name": name, **args}}).encode() + b"\n"
    out = io.BytesIO()
    serve_one(Handler(tools, clock=lambda: tools.now), io.BytesIO(request), out)
    return parse(out.getvalue())


def parse(stream: bytes) -> Out:
    result = Out({}, {}, {}, {})
    at = 0
    while at < len(stream):
        stop = stream.index(b"\n", at)
        head = json.loads(stream[at:stop])
        at = stop + 1
        if head["t"] == "file":
            result.files[head["path"]] = stream[at:at + head["size"]]
            at += head["size"]
        elif head["t"] == "refused":
            result.refused[head["path"]] = head["why"]
        elif head["t"] == "note":
            result.notes[head["path"]] = head["note"]
        else:
            result.end = head
    return result


def ask(tools: FakeTools, op: str, name: str, **args: object) -> dict[str, object]:
    """One reader request; the worker's one JSON reply line."""
    request = json.dumps({"id": 1, "op": op, "args": {"name": name, **args}}).encode() + b"\n"
    out = io.BytesIO()
    serve_one(Handler(tools, clock=lambda: tools.now), io.BytesIO(request), out)
    reply = json.loads(out.getvalue())
    assert isinstance(reply, dict)
    return reply


def target(files: dict[str, bytes], *, links: set[str] | None = None, fail_prettier: str | None = None) -> FakeTools:
    return FakeTools({f"/target/{k}": v for k, v in files.items()}, links or set(), fail_prettier)


