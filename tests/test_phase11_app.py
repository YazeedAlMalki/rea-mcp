"""Phase 11 Task 4: ``app_extract`` in the worker: asar archives, folders, Prettier and source maps (no container)."""

from __future__ import annotations

import asyncio
import io
import itertools
import json
import struct
import subprocess
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Literal

import pytest
from managed_fakes import FakeStream

from rea_mcp.core.extract import ExtractLimits, JobFolder, read_job_stream
from rea_mcp.managed_worker import tools as real_tools
from rea_mcp.managed_worker.handler import Handler, WalkEntry, WorkerError, serve_one


# --------------------------------------------------------------------------- #
# Stand-ins
# --------------------------------------------------------------------------- #


@dataclass
class FakeTools:
    """``/target`` as a dict of path -> bytes; ``links`` are paths that are links. Records every Prettier call."""

    files: dict[str, bytes]
    links: set[str] = field(default_factory=set)
    fail_prettier: str | None = None
    prettier_calls: list[str] = field(default_factory=list)
    now: float = 0.0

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


def target(files: dict[str, bytes], *, links: set[str] | None = None, fail_prettier: str | None = None) -> FakeTools:
    return FakeTools({f"/target/{k}": v for k, v in files.items()}, links or set(), fail_prettier)


# --------------------------------------------------------------------------- #
# asar
# --------------------------------------------------------------------------- #


def test_asar_entries_are_read() -> None:
    archive = asar({"main.js": b"var a=1", "lib/util.js": b"var b=2", "icon.png": b"\x89PNG"})
    out = run(target({"app.asar": archive}), "app.asar", )
    assert out.end["ok"] is True
    assert out.files["main.js"].endswith(b"var a=1")
    assert out.files["lib/util.js"].endswith(b"var b=2")
    assert "icon.png" not in out.files
    assert ".png x1" in out.refused["(other file types)"]


def test_asar_zip_slip_stays_in_job_folder() -> None:
    archive = asar({"ok.js": b"x"}, flat={"../evil.js": b"x", "a/../../evil2.js": b"x", "/abs.js": b"x", "C:\\win.js": b"x"})
    out = run(target({"app.asar": archive}), "app.asar")
    assert set(out.files) == {"ok.js"}
    assert {"../evil.js", "a/../../evil2.js", "/abs.js", "C:\\win.js"} <= set(out.refused)


def test_asar_links_are_never_created() -> None:
    archive = asar({"ok.js": b"x"}, links={"shortcut.js": "/etc/passwd"})
    out = run(target({"app.asar": archive}), "app.asar")
    assert "shortcut.js" not in out.files
    assert "links are never followed" in out.refused["shortcut.js"]


def test_asar_header_lies_are_refused() -> None:
    lies: dict[str, bytes | dict[str, object]] = {
        "past_end.js": {"size": 10, "offset": "999999"},
        "negative.js": {"size": -5, "offset": "0"},
        "bad_offset.js": {"size": 1, "offset": "-3"},
        "float_size.js": {"size": 1.5, "offset": "0"},
        "good.js": b"ok",
    }
    out = run(target({"app.asar": asar(lies)}), "app.asar")
    assert set(out.files) == {"good.js"}
    assert set(out.refused) >= {"past_end.js", "negative.js", "bad_offset.js", "float_size.js"}
    for bad in (b"", b"\x04\x00\x00\x00", struct.pack("<II", 4, 0xFFFFFFF0), struct.pack("<II", 4, 100) + b"zz",
                pack(b"not json", b""), pack(b"[]", b""), pack(b'{"files": 3}', b"")):
        broken = run(target({"app.asar": bad + b"\0" * 8 if bad[:4] == b"\x04\x00\x00\x00" else b"\x04\x00\x00\x00"}),
                     "app.asar")
        assert broken.end["ok"] is True  # the archive is refused by name, the job still ends cleanly
        assert not broken.files
        assert any("not read" in why for why in broken.refused.values())


def test_asar_nesting_and_entry_floods_are_bounded() -> None:
    deep: dict[str, object] = {"size": 1, "offset": "0"}
    for _ in range(100):
        deep = {"files": {"d": deep}}
    out = run(target({"app.asar": pack(json.dumps({"files": {"d": deep}}).encode(), b"x")}), "app.asar")
    assert not out.files
    assert any("nested deeper" in why for why in out.refused.values())


def test_js_is_never_executed() -> None:
    tools = target({"app.asar": asar({"main.js": b"process.exit(1)", "data.json": b"{}"})})
    run(tools, "app.asar")
    assert tools.prettier_calls == ["main.js", "data.json"]  # parsed by Prettier from stdin; nothing else runs


def test_the_real_prettier_call_reads_stdin_and_names_no_target_file(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[tuple[list[str], bytes, dict[str, str]]] = []

    def fake_run(argv: list[str], *, input: bytes, env: dict[str, str], **_: object) -> subprocess.CompletedProcess[bytes]:
        seen.append((argv, input, env))
        return subprocess.CompletedProcess(argv, 0, b"formatted", b"")

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert real_tools.RealTools().prettier("main.js", b"var a", 5.0) == b"formatted"
    argv, stdin, env = seen[0]
    assert stdin == b"var a"
    assert "/target" not in " ".join(argv)
    assert "--no-config" in argv and "--stdin-filepath" in argv
    assert set(env) <= {"PATH", "HOME", "TMPDIR", "LANG"}


def test_prettier_failure_keeps_the_original_and_says_so() -> None:
    tools = target({"app.asar": asar({"broken.js": b"var = ;"})}, fail_prettier="Prettier failed: SyntaxError")
    out = run(tools, "app.asar")
    assert out.files["broken.js"] == b"var = ;"
    assert "not formatted: Prettier failed" in out.notes["broken.js"]
    assert out.end["ok"] is True


def test_files_over_8_MiB_are_not_formatted() -> None:
    big = b"a" * ((8 << 20) + 1)
    tools = target({"app.asar": asar({"big.js": big})})
    out = run(tools, "app.asar")
    assert out.files["big.js"] == big
    assert "over 8 MiB" in out.notes["big.js"]
    assert tools.prettier_calls == []


def test_formatting_stops_when_its_share_of_the_time_is_used() -> None:
    tools = target({"app.asar": asar({"a.js": b"1"})})
    tools.now = 1000.0  # the clock already shows more than half of max_seconds=600 gone
    handler = Handler(tools, clock=iter([0.0, 1000.0, 1000.0, 1000.0]).__next__)
    out = io.BytesIO()
    request = json.dumps({"id": 1, "op": "app_extract", "args": {"name": "app.asar", "max_seconds": 600}}).encode()
    serve_one(handler, io.BytesIO(request + b"\n"), out)
    result = parse(out.getvalue())
    assert result.files["a.js"] == b"1"
    assert "time set aside" in result.notes["a.js"]


# --------------------------------------------------------------------------- #
# Source maps
# --------------------------------------------------------------------------- #


def _map(sources: list[object], contents: list[object]) -> bytes:
    return json.dumps({"version": 3, "sources": sources, "sourcesContent": contents}).encode()


def test_sourcemap_sources_are_recovered() -> None:
    raw = _map(["webpack:///./src/a.js?abc", "./src/b.ts"], ["const a = 1", "let b: number"])
    out = run(target({"app.asar": asar({"dist/main.js.map": raw})}), "app.asar")
    assert out.files["sourcemaps/dist/main.js.map/src/a.js"] == b"const a = 1"
    assert out.files["sourcemaps/dist/main.js.map/src/b.ts"] == b"let b: number"
    assert "dist/main.js.map" in out.refused  # the map itself is replaced by what it carried


def test_hostile_sourcemap_paths_are_refused_and_counted() -> None:
    raw = _map(["../../etc/passwd", "file:///C:/x.js", "webpack:///../up.js", "C:/win.js", "good.js"],
               ["a", "b", "c", "d", "ok"])
    out = run(target({"app.asar": asar({"m.js.map": raw})}), "app.asar")
    assert set(out.files) == {"sourcemaps/m.js.map/good.js"}
    assert len([k for k in out.refused if k != "m.js.map"]) == 4


def test_malformed_map_is_skipped_and_kept_as_it_is() -> None:
    files = {"bad.js.map": b"{not json", "list.js.map": b"[1,2]", "nocontent.js.map": b'{"sources":["a.js"]}',
             "mixed.js.map": _map(["a.js", 5, "b.js"], ["x", "y", None])}
    out = run(target({"app.asar": asar(dict(files))}), "app.asar")
    assert out.end["ok"] is True
    assert "not valid JSON" in out.refused["bad.js.map"]
    assert "not a source map" in out.refused["list.js.map"]
    assert out.files["bad.js.map"] == b"{not json"
    assert out.files["sourcemaps/mixed.js.map/a.js"] == b"x"
    assert not any(p.startswith("sourcemaps/mixed.js.map/b.js") for p in out.files)


# --------------------------------------------------------------------------- #
# Folders and limits
# --------------------------------------------------------------------------- #


def test_unpacked_folder_input() -> None:
    inner = asar({"main.js": b"1", "native.js": {"size": 3, "unpacked": True}})
    tools = target({"app/resources/app.asar": inner, "app/resources/app.asar.unpacked/native.js": b"two",
                    "app/readme.txt": b"hello", "app/logo.png": b"\x89PNG"})
    out = run(tools, "app")
    assert out.files["resources/app.asar/main.js"].endswith(b"1")
    assert out.files["resources/app.asar/native.js"].endswith(b"two")
    assert out.files["readme.txt"] == b"hello"
    assert not any("unpacked" in p for p in out.files)


def test_an_unpacked_file_without_its_folder_is_named_in_a_refusal() -> None:
    inner = asar({"native.js": {"size": 3, "unpacked": True}})
    out = run(target({"app.asar": inner}), "app.asar")
    assert "give the folder that holds both" in out.refused["native.js"]


def test_folder_links_and_clashing_names_are_refused() -> None:
    tools = target({"app/a.js": b"1", "app/A.js": b"2"}, links={"/target/app/ln.js"})
    out = run(tools, "app")
    assert len(out.files) == 1
    assert "never followed" in out.refused["ln.js"]
    assert any("already used" in why for why in out.refused.values())


def test_limits_apply_to_extraction() -> None:
    tools = target({"app.asar": asar({"big.js": b"x" * 500, "small.js": b"y"})})
    out = run(tools, "app.asar", max_file_bytes=100)
    assert set(out.files) == {"small.js"}
    assert "over the 100-byte file limit" in out.refused["big.js"]


def test_a_missing_or_linked_target_ends_with_an_error() -> None:
    assert run(target({}), "nope.asar").end["ok"] is False
    tools = target({"x.asar": b"1"}, links={"/target/x.asar"})
    assert run(tools, "x.asar").end["ok"] is False


def test_a_hostile_request_name_is_an_error_not_a_read() -> None:
    out = run(target({"x.asar": b"1"}), "../x.asar")
    assert out.end["ok"] is False and not out.files


def test_unknown_reader_operations_are_an_error_line() -> None:
    request = json.dumps({"id": 1, "op": "dotnet_types", "args": {"name": "x"}}).encode() + b"\n"
    out = io.BytesIO()
    serve_one(Handler(target({})), io.BytesIO(request), out)
    reply = json.loads(out.getvalue())
    assert reply["ok"] is False and reply["kind"] == "error"


def test_the_workers_stream_is_what_the_servers_reader_accepts(tmp_path: Path) -> None:
    archive = asar({"main.js": b"var a=1", "bad.js": b"x"}, flat={"../evil.js": b"x"})
    tools = target({"app.asar": archive}, fail_prettier="Prettier failed: SyntaxError")
    request = json.dumps({"id": 1, "op": "app_extract", "args": {"name": "app.asar"}}).encode() + b"\n"
    wire = io.BytesIO()
    serve_one(Handler(tools), io.BytesIO(request), wire)
    job = JobFolder.create(tmp_path, "app_extract")
    clock = itertools.count().__next__
    outcome = asyncio.run(read_job_stream(FakeStream(wire.getvalue()), job, ExtractLimits(), lambda: float(clock())))
    job.finish(outcome.truncated, outcome.input_sha256)
    assert outcome.ok and outcome.truncated is None
    assert (job.root / "files" / "main.js").read_bytes() == b"var a=1"
    manifest = json.loads((job.root / "manifest.json").read_text(encoding="utf-8"))
    by_path = {e["path"]: e for e in manifest["files"]}
    assert "not formatted" in by_path["main.js"]["note"]
    assert not (tmp_path / "evil.js").exists() and not (job.root / "evil.js").exists()
