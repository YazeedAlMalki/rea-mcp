"""Phase 15: hostile input for the router, the models and every parser of sandbox, VM, client and source text.

Each test says the same thing: whatever comes in, the code gives a result or its one documented error, and nothing
outside its folder changes. A normal run does not pick inputs at random, so the same command gives the same answer;
``scripts/fuzz.py`` sets ``FUZZ_EXAMPLES`` and a new seed each round. A bug found here gets a plain test in
``test_phase15_found.py``.
"""

from __future__ import annotations

import asyncio
import io
import json
import os
import shutil
import string
import struct
import uuid
from collections.abc import Callable, Iterator, Mapping
from dataclasses import asdict
from pathlib import Path, PurePosixPath, PureWindowsPath

import agent
import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from pydantic import JsonValue, ValidationError
from rea_mcp import ghidra_image, hostconfig
from rea_mcp.adapters import vm_disc
from rea_mcp.adapters.ghidra_headless import WorkerReply, _items
from rea_mcp.adapters.ghidra_v2 import Envelope, Health, parse_envelope, parse_health
from rea_mcp.adapters.vm import parse_machine_readable
from rea_mcp.adapters.vm_protocol import WireReply
from rea_mcp.core.extract import ExtractLimits, JobFolder, StreamError, StreamOutcome, read_job_stream, safe_write
from rea_mcp.core.models import Capability, CapabilityListing, ErrorCategory, ToolResponse
from rea_mcp.core.router import BackendError, CursorCodec, CursorError, ToolName
from rea_mcp.core.schemas import tool_for
from rea_mcp.evidence.scanner import SarifBatch, SarifRejected, parse_sarif, scan_bytes
from rea_mcp.ghidra_worker import handler as ghidra_handler
from rea_mcp.ghidra_worker.session import WorkerError as GhidraWorkerError
from rea_mcp.managed_worker import asar, manifest, sourcemap
from rea_mcp.managed_worker import handler as managed_handler
from rea_mcp.managed_worker.names import UnsafePathError, check_relative
from rea_mcp.registry.catalog import Catalog, RegistryError
from rea_mcp.registry.prompts import PromptError, parse_inputs
from rea_mcp.server import ReaApp, build_app
from rea_mcp.triage_worker import handler as triage_handler
from test_phase14_schemas import EXAMPLES
from test_phase4 import env_for

pytestmark = pytest.mark.fuzz
_ROUNDS = os.environ.get("FUZZ_EXAMPLES")
FUZZ = settings(
    max_examples=int(_ROUNDS or "50"), derandomize=_ROUNDS is None, deadline=None, database=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large, HealthCheck.filter_too_much],
)
MARKER = "zqFUZZMARKqz"
TOOLS: tuple[ToolName, ...] = ("rea_query", "rea_mutate", "rea_privileged", "rea_capabilities")

# --------------------------------------------------------------------------- #
# What hostile input looks like
# --------------------------------------------------------------------------- #

ANY_TEXT = st.text(st.characters(), max_size=60)  # lone surrogates and control characters included
SCALARS = st.one_of(
    st.none(), st.booleans(), st.integers(), st.integers(min_value=-(10**400), max_value=10**400), st.floats(), ANY_TEXT,
    st.sampled_from(["", "0x", "0x-1", "\u00b2", "NaN", "../..", "C:\\Windows", "//[", "file://[", "CON", "a" * 5_000, MARKER]),
)
JSON: st.SearchStrategy[JsonValue] = st.recursive(
    SCALARS, lambda inner: st.one_of(st.lists(inner, max_size=4), st.dictionaries(ANY_TEXT, inner, max_size=4)), max_leaves=12,
)
DEEP = st.integers(1, 200_000).flatmap(
    lambda n: st.sampled_from([b"[" * n, b"[" * n + b"]" * n, b'{"id":1,"op":"x","args":' + b'{"a":' * n + b"1" + b"}" * (n + 1)])
)
ANY_BYTES = st.one_of(st.binary(max_size=300), JSON.map(lambda v: json.dumps(v).encode()), DEEP)
HOSTILE_SEGMENT = st.one_of(
    ANY_TEXT,
    st.sampled_from([
        "..", ".", "", "con", "NUL.txt", "COM\u00b9", "a:stream", "C:", "a.", "a ", "A", "a", "\u00df", "SS", "ss", "\u0130", "i\u0307",
        "\u00e9", "e\u0301", "x" * 255, "x" * 256, "\ud800", "a\\..\\b", "..\\beside.txt", "a\\b", "~", "lpt1.tar.gz", "CONIN$", "\u202e", "a\x00b",
    ]),
)
HOSTILE_PATH = st.one_of(ANY_TEXT, st.lists(HOSTILE_SEGMENT, min_size=1, max_size=5).map("/".join))


def deep_text(count: int) -> str:
    return "[" * count + "]" * count


# --------------------------------------------------------------------------- #
# The client's side: requests, cursors, resources, prompts
# --------------------------------------------------------------------------- #


@pytest.fixture(scope="module")
def ask(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Callable[[ToolName, str | bytes], ToolResponse | CapabilityListing]]:
    app: ReaApp = build_app(env_for(tmp_path_factory.mktemp("roots")))
    with asyncio.Runner() as runner:
        yield lambda tool, raw: runner.run(app.router.call(tool, "fuzz", raw))


def check_answer(answer: ToolResponse | CapabilityListing, raw: str | bytes) -> None:
    answer.model_dump_json()  # it can be sent
    if isinstance(answer, ToolResponse) and answer.error is not None and answer.error.category is ErrorCategory.INVALID_REQUEST:
        assert MARKER not in answer.error.message, raw


@FUZZ
@given(tool=st.sampled_from(TOOLS), raw=st.one_of(ANY_BYTES, ANY_TEXT))
def test_router_answers_any_request(
    ask: Callable[[ToolName, str | bytes], ToolResponse | CapabilityListing], tool: ToolName, raw: str | bytes,
) -> None:
    check_answer(ask(tool, raw), raw)


@st.composite
def nearly_valid(draw: st.DrawFn) -> tuple[ToolName, str]:
    name = draw(st.sampled_from(sorted(EXAMPLES)))
    args: dict[str, JsonValue] = json.loads(json.dumps({"capability": name, **EXAMPLES[name]}))
    for _ in range(draw(st.integers(0, 3))):
        key = draw(st.one_of(st.sampled_from(sorted(args) or ["capability"]), ANY_TEXT, st.just(MARKER)))
        if key in args and draw(st.booleans()):
            del args[key]
        else:
            args[key] = draw(st.one_of(JSON, st.just(MARKER)))
    call: dict[str, JsonValue] = {"args": args}
    if draw(st.booleans()):
        call[draw(st.sampled_from(["control", "database", MARKER]))] = draw(JSON)
    tool = tool_for(Capability(name)) if draw(st.integers(0, 4)) else draw(st.sampled_from(TOOLS))
    return tool, json.dumps(call)


@FUZZ
@given(call=nearly_valid())
def test_router_answers_a_nearly_valid_call(
    ask: Callable[[ToolName, str | bytes], ToolResponse | CapabilityListing], call: tuple[ToolName, str],
) -> None:
    check_answer(ask(*call), call[1])


CODEC = CursorCodec(bytes(range(32)))


@FUZZ
@given(token=st.one_of(ANY_TEXT, st.lists(ANY_TEXT, min_size=4, max_size=4).map(".".join)))
def test_a_made_up_cursor_is_refused(token: str) -> None:
    with pytest.raises(CursorError):
        CODEC.decode(token)


@FUZZ
@given(
    generation=st.integers(0, 10**12), offset=st.integers(0, 10**12), scope=st.text(string.hexdigits, min_size=1, max_size=40),
    place=st.integers(0, 200), other=st.characters(),
)
def test_a_cursor_comes_back_as_it_was_and_a_changed_one_does_not(
    generation: int, offset: int, scope: str, place: int, other: str,
) -> None:
    token = CODEC.encode(generation=generation, offset=offset, scope=scope)
    assert CODEC.decode(token) == (generation, offset, scope)
    place %= len(token)
    changed = token[:place] + other + token[place + 1:]
    if changed != token:
        with pytest.raises(CursorError):
            CODEC.decode(changed)


URI = st.one_of(
    ANY_TEXT,
    st.tuples(
        st.sampled_from(["rea://", "rea:", "REA://", "//"]),
        st.one_of(ANY_TEXT, st.sampled_from(["index", "prompts", "cases", "search", "[", "[::1", "index]"])),
        st.sampled_from(["", "/", "/..", "/%2e%2e/x", "/%00", "/a//b"]),
        st.sampled_from(["", "?", "?budget=\u00b2", "?budget=" + "9" * 5_000, "?from=0", "?a&b&c&d&e&f", "#x"]),
    ).map("".join),
)


@FUZZ
@given(uri=URI)
def test_a_resource_address(uri: str) -> None:
    try:
        kind, _, _ = Catalog._parse(uri)
    except RegistryError:
        return
    assert kind in {"index", "prompts", "cases", "search"}


@FUZZ
@given(raw=st.dictionaries(st.one_of(st.sampled_from(["target", "focus", "episode"]), ANY_TEXT), ANY_TEXT, max_size=3))
def test_prompt_arguments(raw: Mapping[str, str]) -> None:
    try:
        parse_inputs(raw)
    except PromptError:
        pass


# --------------------------------------------------------------------------- #
# Writing files the sandbox names
# --------------------------------------------------------------------------- #


@pytest.fixture(scope="module")
def base(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return tmp_path_factory.mktemp("w")


def tree(folder: Path) -> dict[str, bytes]:
    return {p.relative_to(folder).as_posix(): p.read_bytes() for p in folder.rglob("*") if p.is_file()}


ODD_PARTS = ["", ".", "..", "...", "a.", "a ", "..\\x", "a\\b", "c:", "a:b", "nul", "Com1.txt", "conout$", "a\x00", "a*", "\ud800"]
ONE_ODD_PART = st.tuples(st.sampled_from(["", "a/"]), st.one_of(st.sampled_from(ODD_PARTS), HOSTILE_SEGMENT), st.sampled_from(["", "/b"])).map("".join)


@FUZZ
@given(name=ONE_ODD_PART)
def test_a_name_that_is_accepted_means_the_same_everywhere(name: str) -> None:
    try:
        parts = check_relative(name)
    except UnsafePathError:
        return
    for path in (PureWindowsPath(name), PurePosixPath(name)):  # the standard library's view, not ours
        assert path.parts == parts and not path.anchor and ".." not in parts
    assert not PureWindowsPath(name).is_reserved()


@FUZZ
@given(names=st.lists(HOSTILE_PATH, min_size=1, max_size=5))
def test_safe_write_stays_inside(base: Path, names: list[str]) -> None:
    around = base / uuid.uuid4().hex[:8]
    root = around / "job"
    root.mkdir(parents=True)
    (around / "beside.txt").write_bytes(b"mine")
    written: dict[Path, bytes] = {}
    try:
        for number, name in enumerate(names):
            data = f"{number}".encode()
            try:
                target = safe_write(root, name, data)
            except (UnsafePathError, OSError):  # OSError: a name this disk cannot hold; the caller records it as refused
                continue
            assert target.resolve().is_relative_to(root.resolve())
            assert target not in written
            written[target] = data
        assert tree(root) == {p.relative_to(root).as_posix(): d for p, d in written.items()}
        assert {p.name for p in around.iterdir()} == {"job", "beside.txt"}
        assert (around / "beside.txt").read_bytes() == b"mine"
    finally:
        shutil.rmtree(around)


@st.composite
def frames(draw: st.DrawFn) -> bytes:
    out = b""
    for _ in range(draw(st.integers(0, 6))):
        kind = draw(st.sampled_from(["file", "file", "file", "refused", "note", "junk"]))
        path = draw(st.one_of(st.sampled_from(["a.txt", "A.txt", "d/b.txt", "d", "../x"]), HOSTILE_PATH))
        data = draw(st.binary(max_size=80))
        if kind == "file":
            size = draw(st.one_of(st.just(len(data)), st.integers(-1, 1 << 41)))
            out += json.dumps({"t": "file", "path": path, "size": size}).encode() + b"\n" + data
        elif kind == "junk":
            out += draw(ANY_BYTES) + b"\n"
        else:
            out += json.dumps({"t": kind, "path": path, "why" if kind == "refused" else "note": draw(ANY_TEXT)}).encode() + b"\n"
    if draw(st.booleans()):
        out += json.dumps({"t": "end", "ok": draw(st.booleans()), "error": draw(st.one_of(st.none(), ANY_TEXT))}).encode() + b"\n"
    return out


@FUZZ
@given(stream=frames())
def test_job_stream(base: Path, stream: bytes) -> None:
    around = base / uuid.uuid4().hex[:8]
    around.mkdir()
    (around / "beside.txt").write_bytes(b"mine")
    job = JobFolder.create(around / "out", "app_extract")
    limits = ExtractLimits(max_files=3, max_bytes=150, max_file_bytes=70, max_seconds=30)

    async def go() -> StreamOutcome:
        source = asyncio.StreamReader(limit=8_192)
        source.feed_data(stream)
        source.feed_eof()
        return await read_job_stream(source, job, limits)

    try:
        try:
            outcome = asyncio.run(go())
        except (StreamError, UnsafePathError):
            assert not job.root.exists()
        else:
            job.finish(outcome.truncated, outcome.input_sha256)
            json.loads(job.manifest_path.read_text(encoding="utf-8"))
            files = tree(job.files)
            assert files.keys() == {e.path for e in job.entries}
            assert len(files) <= 3 and sum(map(len, files.values())) <= 150
        assert {p.name for p in around.iterdir()} == {"out", "beside.txt"}
        assert (around / "beside.txt").read_bytes() == b"mine"
    finally:
        shutil.rmtree(around)


# --------------------------------------------------------------------------- #
# Inside the sandbox: requests, archives, manifests, source maps
# --------------------------------------------------------------------------- #

PARSERS: Mapping[str, tuple[Callable[[bytes], tuple[int, str, Mapping[str, object]]], type[Exception]]] = {
    "ghidra": (ghidra_handler._parse, GhidraWorkerError),
    "managed": (managed_handler._parse, managed_handler.WorkerError),
    "triage": (triage_handler._parse, triage_handler.WorkerError),
}
REQUEST = st.fixed_dictionaries({}, optional={"id": JSON, "op": JSON, "args": JSON}).map(lambda v: json.dumps(v).encode())


@pytest.mark.parametrize("worker", sorted(PARSERS))
@FUZZ
@given(line=st.one_of(REQUEST, ANY_BYTES))
def test_worker_requests(worker: str, line: bytes) -> None:
    parse, error = PARSERS[worker]
    try:
        request_id, op, args = parse(line)
    except error:
        return
    assert type(request_id) is int and isinstance(op, str) and all(isinstance(k, str) for k in args)


FILE_NODE = st.fixed_dictionaries({"size": st.integers(0, 400), "offset": st.integers(0, 400).map(str)})
NODE = st.one_of(
    FILE_NODE, JSON,
    st.fixed_dictionaries(
        {"size": st.one_of(st.integers(-1, 400), JSON)},
        optional={"offset": st.one_of(st.integers(-1, 400).map(str), JSON), "unpacked": JSON, "link": JSON},
    ),
)
TREE: st.SearchStrategy[object] = st.recursive(
    NODE, lambda inner: st.dictionaries(st.one_of(HOSTILE_SEGMENT, st.sampled_from("abc")), inner, max_size=4).map(lambda f: {"files": f}),
    max_leaves=10,
)


@st.composite
def archives(draw: st.DrawFn) -> bytes:
    if draw(st.integers(0, 5)) == 0:
        return draw(ANY_BYTES)
    files = draw(st.dictionaries(HOSTILE_SEGMENT, TREE, max_size=4)) | draw(st.dictionaries(st.sampled_from("abc"), FILE_NODE, max_size=3))
    text = json.dumps({"files": files}).encode()
    if draw(st.integers(0, 9)) == 0:
        text = draw(DEEP)
    size, length = 8 + len(text), len(text)
    if draw(st.integers(0, 4)) == 0:
        size, length = draw(st.integers(0, 2**32 - 1)), draw(st.integers(0, 2**32 - 1))
    return struct.pack("<IIII", 4, size, len(text) + 4, length) + text + draw(st.binary(max_size=300))


@FUZZ
@given(data=archives())
def test_asar_entries(data: bytes) -> None:
    try:
        entries = list(asar.read_entries(io.BytesIO(data), len(data)))
    except asar.AsarError:
        return
    for entry in entries:
        if entry.kind == "file":
            check_relative(entry.path)
            assert 0 <= entry.offset and 0 <= entry.size and entry.offset + entry.size <= len(data)


MANIFEST_BODY = st.one_of(
    st.binary(max_size=200),
    st.tuples(
        st.sampled_from(["", *(f'<?xml version="1.0" encoding="{e}"?>' for e in ("utf-8", "utf-16", "utf-7", "nope", "idna", "hex", "big5"))]),
        st.sampled_from(["", '<!DOCTYPE m [<!ENTITY e "BOOM">]>']),
        st.sampled_from(["<manifest package='&e;'/>", "<manifest><application/></manifest>", "<manifest", "<a>" * 3_000, "<a/>"]),
        st.sampled_from(["utf-8", "utf-16", "utf-16-le", "utf-16-be", "utf-8-sig"]),
    ).map(lambda p: (p[0] + p[1] + p[2]).encode(p[3])),
)


@FUZZ
@given(raw=MANIFEST_BODY, yml=st.binary(max_size=80))
def test_an_android_manifest(raw: bytes, yml: bytes) -> None:
    try:
        records = manifest.parse_manifest(raw, yml)
    except manifest.ManifestError:
        return
    assert "BOOM" not in json.dumps(records)  # an entity was never expanded


@FUZZ
@given(source=st.one_of(HOSTILE_PATH, HOSTILE_PATH.map(lambda p: f"webpack:///./{p}"), HOSTILE_PATH.map(lambda p: f"webpack://x/{p}?y")))
def test_a_source_map_name(source: str) -> None:
    try:
        check_relative(sourcemap.clean_source_name(source))
    except UnsafePathError:
        pass


@FUZZ
@given(raw=st.one_of(ANY_BYTES, st.fixed_dictionaries({"sources": JSON, "sourcesContent": JSON}).map(lambda v: json.dumps(v).encode())))
def test_a_source_map(raw: bytes) -> None:
    for found in sourcemap.recover("a.js.map", raw):
        if isinstance(found, sourcemap.Recovered):
            check_relative(found.path)


@FUZZ
@given(pattern=st.one_of(ANY_TEXT, st.lists(st.sampled_from(["4D", "5a", "??", "?", "\u0661\u0662", "+1", "0x"]), max_size=66).map(" ".join)))
def test_a_byte_pattern(pattern: str) -> None:
    try:
        values, mask = ghidra_handler.parse_byte_pattern(pattern)
    except GhidraWorkerError:
        return
    assert len(values) == len(mask) and any(mask)


# --------------------------------------------------------------------------- #
# What the sandbox, the VM, GhidraMCP and local files say to the server
# --------------------------------------------------------------------------- #


@FUZZ
@given(
    capability=st.sampled_from([Capability.DECOMPILE, Capability.LIST_STRINGS, Capability.GET_BYTES]),
    raw=st.one_of(
        ANY_BYTES,
        st.fixed_dictionaries(
            {"id": st.just(1), "ok": st.just(True)},
            optional={"records": st.lists(st.dictionaries(st.one_of(st.sampled_from(["name", "code"]), ANY_TEXT), JSON, max_size=3), max_size=3),
                      "text": ANY_TEXT},
        ).map(lambda v: json.dumps(v).encode()),
    ),
)
def test_a_sandbox_reply(capability: Capability, raw: bytes) -> None:
    try:
        reply = WorkerReply.model_validate_json(raw)
    except ValidationError:
        return
    for item in _items(capability, reply):
        item.model_dump_json()


@FUZZ
@given(text=st.one_of(ANY_TEXT, JSON.map(json.dumps), st.integers(1, 100_000).map(deep_text)))
def test_podman_and_virtualbox_text(text: str) -> None:
    labels = ghidra_image.parse_labels(text)
    assert all(isinstance(k, str) and isinstance(v, str) for k, v in labels.items())
    assert all(key for key in parse_machine_readable(text))


@FUZZ
@given(raw=st.one_of(ANY_BYTES, st.fixed_dictionaries({"files": JSON}).map(lambda v: json.dumps(v).encode() + b"\n")))
def test_the_disc_helpers_reply(raw: bytes) -> None:
    try:
        vm_disc._parse_folder_reply(raw, {"a.txt": 1})
    except vm_disc.DiscError:
        pass


@FUZZ
@given(raw=ANY_BYTES)
def test_a_line_from_the_vm(raw: bytes) -> None:
    try:
        WireReply.model_validate_json(raw)
    except ValidationError:
        pass


CDB_LINE = st.one_of(
    ANY_TEXT,
    st.lists(
        st.one_of(
            st.from_regex(r"[0-9a-f`]{1,17}", fullmatch=True),
            st.sampled_from(["rax=", "rip=00007ff6`1a2b0000", "??", "-", "ntdll", "ntdll!Foo+0x1", "0:000>", "(deferred)", "`", " ", "  "]),
        ), max_size=8,
    ).map(" ".join),
)


@FUZZ
@given(lines=st.lists(CDB_LINE, max_size=6), size=st.integers(0, 64))
def test_what_cdb_prints(lines: list[str], size: int) -> None:
    for parsed in (agent.parse_registers(lines), agent.parse_stack(lines), agent.parse_modules(lines)):
        json.dumps(parsed)
    try:
        assert len(agent.parse_memory(lines, size)) == 2 * size
    except agent.AgentError:
        pass


@FUZZ
@given(text=st.one_of(
    ANY_TEXT, st.integers(1, 100_000).map(deep_text),
    st.fixed_dictionaries({"success": st.one_of(st.booleans(), JSON)}, optional={
        "data": st.one_of(JSON, st.fixed_dictionaries({"version": st.one_of(st.sampled_from(["2.0", "3", "2"]), JSON)}, optional={"program": JSON})),
        "error": JSON,
    }).map(json.dumps),
))
def test_a_ghidramcp_reply(text: str) -> None:
    envelope = parse_envelope(text)
    assert envelope is None or isinstance(envelope, Envelope)
    try:
        health = parse_health(text)
    except BackendError:  # a 2.x-style reply that names a version we do not speak
        return
    assert health is None or isinstance(health, Health)


SOURCE = st.lists(st.one_of(
    st.binary(max_size=40), ANY_TEXT.map(lambda t: t.encode("utf-8", "replace")),
    st.sampled_from([b"9" * 5_000, b"0x_", b"1_", b'"', b"'", b"`", b"/*", b"//", b"\\", b"\n", b"eval(", b"function f(", b"{", b"A" * 80, b"\x00"]),
), max_size=12).map(b" ".join)


@FUZZ
@given(data=SOURCE, name=st.sampled_from(["a.js", "a.py", "a.c", "a.java", "a.txt", "a"]))
def test_scanning_a_source_file(data: bytes, name: str) -> None:
    for spot in scan_bytes(name, Path(name).suffix, data).hotspots:
        json.dumps(asdict(spot)).encode()


SARIF_URI = st.one_of(HOSTILE_PATH, st.sampled_from([
    "a.c", "file:///", "file://[", "//[", "http://x", "file://localhost/%00", "%2e%2e/x", "file:a", "a.c#", "?", "CON", "a" * 2_000,
]))
SARIF = st.fixed_dictionaries({"version": st.sampled_from(["2.1.0", "2.0.0"]), "runs": st.lists(st.fixed_dictionaries({
    "results": st.lists(st.one_of(JSON, st.fixed_dictionaries({
        "locations": st.lists(st.fixed_dictionaries({"physicalLocation": st.fixed_dictionaries(
            {"artifactLocation": st.fixed_dictionaries({"uri": SARIF_URI})}, optional={"region": st.fixed_dictionaries({"startLine": JSON})},
        )}), max_size=2),
    }, optional={"ruleId": JSON, "ruleIndex": JSON, "level": JSON, "message": JSON})), max_size=4),
}, optional={"tool": JSON}), max_size=2)}).map(lambda v: json.dumps(v).encode())


@FUZZ
@given(data=st.one_of(SARIF, ANY_BYTES))
def test_a_sarif_file(base: Path, data: bytes) -> None:
    root = base.resolve()
    try:
        batch = parse_sarif(data, source_root=root, roots=(root,), max_results=3)
    except SarifRejected:
        return
    assert isinstance(batch, SarifBatch) and len(batch.findings) <= 3
    for finding in batch.findings:
        finding.claim.encode("utf-8")


@FUZZ
@given(raw=st.one_of(ANY_BYTES, st.fixed_dictionaries({"mcpServers": st.one_of(JSON, st.fixed_dictionaries({"rea": JSON}))}).map(
    lambda v: json.dumps(v).encode())))
def test_a_host_config_file(base: Path, raw: bytes) -> None:
    path = base / "mcp.host.json"
    path.write_bytes(raw)
    try:
        hostconfig.load(path)
    except hostconfig.HostConfigError:
        pass
