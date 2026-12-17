"""Phase 9 contract tests: the real image, real Podman and real Ghidra 12.1.4, through the real server.

They run only on a machine with the sandbox image built and only when asked:

    $env:REA_GHIDRA_CONTRACT = "1"; pytest -m ghidra -rs

With ``REA_GHIDRA_CONTRACT=1`` a test that cannot run fails instead of skipping, so a green run means every one of
them ran (decision 2, 2026-12-16: on ym-dell only; GitHub CI skips them with the reason below).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shutil
import subprocess
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest

from rea_mcp import ghidra_image
from rea_mcp.adapters.ghidra_headless import HeadlessLimits, TargetFile, build_worker_argv
from rea_mcp.core.models import ToolResponse
from rea_mcp.core.router import ToolName
from rea_mcp.server import ReaApp, build_app

pytestmark = pytest.mark.ghidra

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures" / "ghidra"
CONTRACT_ENV = "REA_GHIDRA_CONTRACT"
PODMAN_DIRS = (r"C:\Program Files\RedHat\Podman",)
KEY_CHECK_PATCH = "b801000000c3"  # mov eax, 1 ; ret


def _podman_path() -> str:
    extra = os.pathsep.join(d for d in PODMAN_DIRS if Path(d).is_dir())
    return os.pathsep.join(p for p in (os.environ.get("PATH", ""), extra) if p)


def _unavailable(reason: str) -> None:
    if os.environ.get(CONTRACT_ENV) == "1":
        pytest.fail(f"{CONTRACT_ENV}=1 but the contract tests cannot run: {reason}")
    pytest.skip(f"real-Ghidra contract tests run on ym-dell with {CONTRACT_ENV}=1 ({reason})")


def _require_sandbox() -> str:
    if os.environ.get(CONTRACT_ENV) != "1":
        _unavailable("not requested")
    podman = shutil.which("podman", path=_podman_path())
    if podman is None:
        _unavailable("podman is not installed")
    assert podman is not None
    problems = ghidra_image.check_image(ghidra_image.inspect_image(podman))
    if problems:
        _unavailable("; ".join(problems))
    return podman


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@dataclass
class Live:
    app: ReaApp
    loop: asyncio.AbstractEventLoop
    roots: Path
    out: Path
    audit: Path
    podman: str

    def call(self, tool: ToolName, body: dict[str, object]) -> ToolResponse:
        outcome = self.loop.run_until_complete(self.app.router.call(tool, "contract", json.dumps(body)))
        assert isinstance(outcome, ToolResponse)
        return outcome

    def ok(self, tool: ToolName, body: dict[str, object]) -> list[str]:
        response = self.call(tool, body)
        assert response.status == "ok", response.error
        return [f.text for f in response.fragments]

    def records(self, tool: ToolName, body: dict[str, object]) -> list[dict[str, object]]:
        return [json.loads(text) for text in self.ok(tool, body)]


@pytest.fixture(scope="module")
def live(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Live]:
    podman = _require_sandbox()
    base = tmp_path_factory.mktemp("contract")
    roots = base / "targets"
    shutil.copytree(FIXTURES, roots, ignore=shutil.ignore_patterns("src"))
    out, audit = base / "exports", base / "audit.log"
    env = {
        "PATH": _podman_path(), "REA_GHIDRA_HEADLESS": "on", "REA_ALLOWED_ROOTS": str(roots),
        "REA_GHIDRA_OUTPUT_DIR": str(out), "REA_AUTO_GRANT_MUTATE": "1", "REA_AUDIT_LOG": str(audit),
        "REA_PRIVILEGED_OVERRIDE": "enable-dangerous-ops", "REA_PRIVILEGED_ALLOW": "patch_bytes,patch_asm,save_database",
        **{k: os.environ[k] for k in ("SYSTEMROOT", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "TEMP", "TMP", "HOME") if k in os.environ},
    }
    loop = asyncio.new_event_loop()
    app = build_app(env)
    try:
        yield Live(app, loop, roots, out, audit, podman)
    finally:
        for backend in app.router._backends.values():
            closer = getattr(backend, "aclose", None)
            if closer is not None:
                loop.run_until_complete(closer())
        loop.close()


@pytest.fixture(scope="module")
def fixture_db(live: Live) -> Iterator[dict[str, object]]:
    target = live.roots / "fixture.exe"
    before = _sha(target)
    [program] = live.records("rea_mutate", {"args": {"capability": "open_database", "input_path": str(target)}})
    yield program
    assert _sha(target) == before, "the original fixture.exe changed"


def addr_of(live: Live, db: str, name: str) -> str:
    for record in live.records("rea_query", {"database": db, "args": {"capability": "search_functions", "pattern": name}}):
        if record["name"] == name:
            return str(record["address"])
    raise AssertionError(f"{name} not found")


# --------------------------------------------------------------------------- #
# Reads
# --------------------------------------------------------------------------- #


def test_open_reports_the_program(live: Live, fixture_db: dict[str, object]) -> None:
    assert fixture_db["name"] == "fixture.exe" and str(fixture_db["language"]).startswith("x86:LE:64")
    assert fixture_db["sha256"] == _sha(FIXTURES / "fixture.exe")
    assert int(str(fixture_db["functions"])) > 3


def test_listings_find_the_known_names(live: Live, fixture_db: dict[str, object]) -> None:
    db = str(fixture_db["database"])
    q = {"database": db}
    names = {r["name"] for r in live.records("rea_query", {**q, "args": {"capability": "list_functions", "limit": 1000}})}
    assert {"check_key", "helper", "read_magic"} <= names
    exports = {r["name"] for r in live.records("rea_query", {**q, "args": {"capability": "list_exports", "limit": 1000}})}
    assert {"check_key", "helper", "read_magic"} <= exports
    segments = {r["name"] for r in live.records("rea_query", {**q, "args": {"capability": "list_segments"}})}
    assert ".text" in segments
    imports = live.records("rea_query", {**q, "args": {"capability": "list_imports", "limit": 1000}})
    assert any(str(r.get("library", "")).lower().endswith(".dll") for r in imports)
    strings = live.records("rea_query", {**q, "args": {"capability": "list_strings", "limit": 1000}})
    assert any(r["value"] == "rea-mcp phase 9 fixture" for r in strings)
    found = live.records("rea_query", {**q, "args": {"capability": "find_regex", "pattern": r"phase \d fixture"}})
    assert found and found[0]["value"] == "rea-mcp phase 9 fixture"
    assert live.records("rea_query", {**q, "args": {"capability": "list_globals", "limit": 1000}})
    assert live.call("rea_query", {**q, "args": {"capability": "list_namespaces"}}).status == "ok"
    databases = live.records("rea_query", {"args": {"capability": "list_databases"}})
    assert any(json.dumps(r).find("fixture.exe") >= 0 and r.get("database") == db for r in databases)


def test_bytes_decompile_and_disassembly(live: Live, fixture_db: dict[str, object]) -> None:
    db = str(fixture_db["database"])
    q = {"database": db}
    base = str(fixture_db["image_base"])
    assert live.ok("rea_query", {**q, "args": {"capability": "get_bytes", "address": base, "size": 2}}) == ["4d5a"]
    hits = live.records("rea_query", {**q, "args": {"capability": "find_bytes", "pattern": "4D 5A ?? 00"}})
    assert hits[0]["address"] == base
    [code] = live.ok("rea_query", {**q, "args": {"capability": "decompile", "name": "check_key"}})
    assert "check_key" in code and ("0x4a" in code.lower() or "0x4A" in code)
    key = addr_of(live, db, "check_key")
    [listing] = live.ok("rea_query", {**q, "args": {"capability": "disasm", "address": key}})
    assert listing.startswith(key + ":") and "RET" in listing.upper()
    callers = live.records("rea_query", {**q, "args": {"capability": "xrefs_to", "address": key}})
    assert callers and any(r["type"] for r in callers)
    blocks = live.records("rea_query", {**q, "args": {"capability": "basic_blocks", "address": key}})
    assert len(blocks) >= 2
    info = live.records("rea_query", {**q, "args": {"capability": "function_info", "address": key}})[0]
    assert info["name"] == "check_key" and "check_key" in str(info["signature"])
    caller = next(str(r["function"]) for r in callers if r["function"])
    caller_addr = addr_of(live, db, caller)
    callees = {r["name"] for r in live.records("rea_query", {**q, "args": {"capability": "callees", "address": caller_addr}})}
    assert "check_key" in callees
    graph = live.records("rea_query", {**q, "args": {"capability": "callgraph", "roots": [caller_addr], "max_depth": 2}})
    assert any(e["callee"] == "check_key" for e in graph)
    assert live.records("rea_query", {**q, "args": {"capability": "stack_frame", "address": caller_addr}})
    call_site = next(str(r["from"]) for r in callers if r["function"] == caller)
    outgoing = live.records("rea_query", {**q, "args": {"capability": "xrefs_from", "address": call_site}})
    assert any(r["to"] == key for r in outgoing)  # the call in the caller refers to check_key


def test_disassembling_a_data_address_says_it_is_not_code(live: Live, fixture_db: dict[str, object]) -> None:
    """The PE header is data that sits *before* .text: listing "from" it used to show the first function as if it were there."""
    db = str(fixture_db["database"])
    q = {"database": db}
    for address in (str(fixture_db["image_base"]),):
        response = live.call("rea_query", {**q, "args": {"capability": "disasm", "address": address}})
        assert response.status != "ok" and not response.fragments, response.fragments
        assert "not code" in str(response.error)
    banner = next(r for r in live.records("rea_query", {**q, "args": {"capability": "list_strings", "limit": 1000}})
                  if r["value"] == "rea-mcp phase 9 fixture")
    response = live.call("rea_query", {**q, "args": {"capability": "disasm", "address": banner["address"]}})
    assert response.status != "ok" and "not code" in str(response.error)


# --------------------------------------------------------------------------- #
# Edits (the project only)
# --------------------------------------------------------------------------- #


def test_edits_show_up_in_later_reads(live: Live, fixture_db: dict[str, object]) -> None:
    db = str(fixture_db["database"])
    q = {"database": db}
    helper = addr_of(live, db, "helper")
    live.ok("rea_mutate", {**q, "args": {"capability": "rename_symbol", "address": helper, "new_name": "triple_plus_seven"}})
    live.ok("rea_mutate", {**q, "args": {"capability": "set_comment", "address": helper, "comment": "x*3+7", "kind": "decompiler"}})
    live.ok("rea_mutate", {**q, "args": {"capability": "rename_variable", "function_address": helper, "old_name": "param_1", "new_name": "value"}})
    live.ok("rea_mutate", {**q, "args": {"capability": "set_function_prototype", "address": helper, "declaration": "int triple_plus_seven(int value)"}})
    [code] = live.ok("rea_query", {**q, "args": {"capability": "decompile", "address": helper}})
    assert "triple_plus_seven" in code and "x*3+7" in code and "value" in code
    live.ok("rea_mutate", {**q, "args": {"capability": "declare_type", "declaration": "struct Header { unsigned int magic; unsigned short version; unsigned short flags; };"}})
    fields = live.records("rea_query", {**q, "args": {"capability": "read_struct", "name": "Header"}})
    assert [f["name"] for f in fields] == ["magic", "version", "flags"] and [f["offset"] for f in fields] == [0, 4, 6]
    banner = next(r for r in live.records("rea_query", {**q, "args": {"capability": "list_strings", "limit": 1000}})
                  if r["value"] == "rea-mcp phase 9 fixture")
    live.ok("rea_mutate", {**q, "args": {"capability": "set_type", "address": banner["address"], "declaration": "char[24]"}})
    live.ok("rea_mutate", {**q, "args": {"capability": "add_bookmark", "address": helper, "note": "checked"}})
    magic = addr_of(live, db, "read_magic")
    live.ok("rea_mutate", {**q, "args": {"capability": "declare_stack_var", "function_address": magic, "frame_offset": -16, "name": "scratch", "declaration": "int"}})
    assert any(v["name"] == "scratch" for v in live.records("rea_query", {**q, "args": {"capability": "stack_frame", "address": magic}}))
    live.ok("rea_mutate", {**q, "args": {"capability": "delete_stack_var", "function_address": magic, "name": "scratch"}})
    def first_instruction() -> str:
        [listing] = live.ok("rea_query", {**q, "args": {"capability": "disasm", "address": magic}})
        return listing.split(":", 1)[0]

    assert first_instruction() == magic
    live.ok("rea_mutate", {**q, "args": {"capability": "undefine", "address": magic, "size": 1}})
    assert first_instruction() != magic  # the first instruction is gone
    live.ok("rea_mutate", {**q, "args": {"capability": "define_code", "address": magic}})
    assert first_instruction() == magic  # and back
    [defined] = live.ok("rea_mutate", {**q, "args": {"capability": "define_function", "start": magic}})
    assert f"defined at {magic}" in defined
    info = live.records("rea_query", {**q, "args": {"capability": "function_info", "address": magic}})[0]
    assert info["address"] == magic and int(str(info["size"])) > 1


# --------------------------------------------------------------------------- #
# Privileged: patch the project, save a new copy, original untouched
# --------------------------------------------------------------------------- #


def test_patch_and_save_write_only_a_new_copy(live: Live, fixture_db: dict[str, object]) -> None:
    db = str(fixture_db["database"])
    q = {"database": db}
    original = live.roots / "fixture.exe"
    before = _sha(original)
    key = addr_of(live, db, "check_key")
    live.ok("rea_privileged", {**q, "args": {"capability": "patch_bytes", "address": key, "data": KEY_CHECK_PATCH, "justification": "accept every key"}})
    assert live.ok("rea_query", {**q, "args": {"capability": "get_bytes", "address": key, "size": 6}}) == [KEY_CHECK_PATCH]
    after = f"0x{int(key, 16) + 6:x}"
    live.ok("rea_privileged", {**q, "args": {"capability": "patch_asm", "address": after, "asm": "NOP", "justification": "pad after the patch"}})
    assert live.ok("rea_query", {**q, "args": {"capability": "get_bytes", "address": after, "size": 1}}) == ["90"]
    [saved] = live.ok("rea_privileged", {**q, "args": {"capability": "save_database", "justification": "keep the patched copy"}})
    body = json.loads(saved)
    copy = Path(str(body["saved_copy"]))
    data = copy.read_bytes()
    assert copy.parent == live.out and len(data) == original.stat().st_size and _sha(copy) == body["sha256"]
    assert KEY_CHECK_PATCH + "90" in data.hex() and data != original.read_bytes()  # both patches are in the copy
    assert _sha(original) == before
    audit = live.audit.read_text(encoding="utf-8")
    assert all(name in audit for name in ("patch_bytes", "patch_asm", "save_database"))


# --------------------------------------------------------------------------- #
# Batch
# --------------------------------------------------------------------------- #


def test_a_folder_opens_an_exe_and_its_three_dlls_in_one_call(live: Live) -> None:
    folder = live.roots / "batch"
    before = {p.name: _sha(p) for p in folder.iterdir()}
    opened = live.records("rea_mutate", {"args": {"capability": "open_database", "input_path": str(folder)}})
    programs = [p for p in opened if "database" in p]
    assert [p["name"] for p in programs] == ["app.exe", "core.dll", "net.dll", "ui.dll"]
    app_db = str(programs[0]["database"])
    imports = live.records("rea_query", {"database": app_db, "args": {"capability": "list_imports", "limit": 1000}})
    libraries = {str(r["name"]): str(r["library"]).lower() for r in imports}
    assert libraries.get("core_add") == "core.dll" and libraries.get("ui_draw") == "ui.dll"
    for program, export in zip(programs[1:], ("core_add", "net_send", "ui_draw")):
        names = {r["name"] for r in live.records("rea_query", {"database": str(program["database"]), "args": {"capability": "list_exports"}})}
        assert export in names
    live.ok("rea_mutate", {"database": app_db, "args": {"capability": "close_database"}})
    assert {p.name: _sha(p) for p in folder.iterdir()} == before


# --------------------------------------------------------------------------- #
# The sandbox itself, observed from inside a container started with the real flags
# --------------------------------------------------------------------------- #

PROBE = """
import json, os, socket
facts = {"uid": os.getuid()}
try:
    socket.create_connection(("1.1.1.1", 53), timeout=3).close()
    facts["network"] = "reachable"
except OSError:
    facts["network"] = "blocked"
facts["interfaces"] = sorted(os.listdir("/sys/class/net"))
options = {}
with open("/proc/self/mountinfo") as handle:
    for line in handle:
        fields = line.split()
        options[fields[4]] = set(fields[5].split(","))
facts["mounts"] = {p: ("ro" in options.get(p, set())) for p in ("/", "/target/fixture.exe", "/opt/rea/ghidra_worker")}
facts["noexec"] = {p: ("noexec" in options.get(p, set())) for p in ("/tmp", "/project")}
with open("/proc/self/uid_map") as handle:
    facts["rootful"] = any(r.split()[:2] == ["0", "0"] for r in handle if r.strip())
try:
    open("/target/fixture.exe", "r+b").close()
    facts["target_writable"] = True
except OSError:
    facts["target_writable"] = False
print(json.dumps(facts))
"""


def test_inside_the_container_there_is_no_network_and_every_mount_is_read_only(live: Live) -> None:
    argv = list(build_worker_argv(
        podman=live.podman, image=ghidra_image.IMAGE, name="rea-contract-probe",
        targets=(TargetFile(live.roots / "fixture.exe", "fixture.exe"),),
        worker_dir=Path(__file__).resolve().parent.parent / "src" / "rea_mcp" / "ghidra_worker",
        limits=HeadlessLimits(), windows=sys.platform == "win32",
    ))
    argv[-1] = PROBE  # same flags and mounts; only the program inside differs
    done = subprocess.run(argv, capture_output=True, text=True, timeout=180, check=False,
                          env={**os.environ, "PATH": _podman_path()})
    assert done.returncode == 0, done.stderr[-500:]
    facts = json.loads(done.stdout.strip().splitlines()[-1])
    assert facts["network"] == "blocked" and set(facts["interfaces"]) <= {"lo"}
    assert facts["uid"] == 65534 and facts["rootful"] is False
    assert facts["mounts"] == {"/": True, "/target/fixture.exe": True, "/opt/rea/ghidra_worker": True}
    assert facts["noexec"] == {"/tmp": True, "/project": True}
    assert facts["target_writable"] is False


# --------------------------------------------------------------------------- #
# G6 with the real sandbox: the server process never opens a target
# --------------------------------------------------------------------------- #

_OPENED: list[str] = []


def _hook(event: str, args: tuple[object, ...]) -> None:
    if event == "open" and args and isinstance(args[0], (str, bytes, os.PathLike)):
        _OPENED.append(os.fsdecode(args[0]))


sys.addaudithook(_hook)


def test_the_server_process_never_opens_the_target_it_analyses(live: Live) -> None:
    target = live.roots / "fixture.exe"
    _OPENED.clear()
    [program] = live.records("rea_mutate", {"args": {"capability": "open_database", "input_path": str(target)}})
    db = str(program["database"])
    live.ok("rea_query", {"database": db, "args": {"capability": "decompile", "name": "check_key"}})
    live.ok("rea_mutate", {"database": db, "args": {"capability": "close_database"}})
    opened = list(_OPENED)
    assert not [p for p in opened if Path(p).name == "fixture.exe"]


def test_close_the_fixture_database_last(live: Live, fixture_db: dict[str, object]) -> None:
    [closed] = live.ok("rea_mutate", {"database": str(fixture_db["database"]), "args": {"capability": "close_database"}})
    assert "nothing was saved" in closed
