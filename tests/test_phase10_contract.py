"""Phase 10 contract tests: the real image, real Podman and the real triage tools, through the real server.

Run with the Phase 9 ones, on ym-dell only (decision 3, 2026-12-17)::

    $env:REA_GHIDRA_CONTRACT = "1"; pytest -m ghidra -rs

With ``REA_GHIDRA_CONTRACT=1`` a test that cannot run fails instead of skipping.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest
from test_phase9_contract import _podman_path, _require_sandbox, _sha

from rea_mcp import ghidra_image
from rea_mcp.adapters.ghidra_headless import TargetFile
from rea_mcp.adapters.triage import WORKER_DIR, TriageLimits, build_triage_argv
from rea_mcp.core.models import ToolResponse
from rea_mcp.core.router import ToolName
from rea_mcp.server import ReaApp, build_app

pytestmark = pytest.mark.ghidra

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "tests" / "fixtures" / "ghidra" / "fixture.exe"
PACKED = ROOT / "bench" / "tasks" / "packed-01" / "packed-01.exe"  # UPX 5 (read only; the bench stays frozen)
RULE = 'rule rea_fixture_banner : test { strings: $a = "rea-mcp phase 9 fixture" condition: $a }\n'


@dataclass
class Live:
    app: ReaApp
    loop: asyncio.AbstractEventLoop
    roots: Path
    rules: Path
    podman: str

    def call(self, tool: ToolName, body: dict[str, object]) -> ToolResponse:
        outcome = self.loop.run_until_complete(self.app.router.call(tool, "contract", json.dumps(body)))
        assert isinstance(outcome, ToolResponse)
        return outcome

    def records(self, name: str, capability: str, **args: object) -> list[dict[str, object]]:
        body: dict[str, object] = {"args": {"capability": capability, "input_path": str(self.roots / name), "limit": 1000, **args}}
        response = self.call("rea_query", body)
        assert response.status == "ok", response.error
        return [json.loads(f.text) for f in response.fragments]


@pytest.fixture(scope="module")
def live(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Live]:
    podman = _require_sandbox()
    base = tmp_path_factory.mktemp("triage")
    roots, rules = base / "targets", base / "rules"
    roots.mkdir()
    rules.mkdir()
    shutil.copy2(FIXTURE, roots / "fixture.exe")
    shutil.copy2(PACKED, roots / "packed-01.exe")
    (rules / "fixture.yar").write_text(RULE, encoding="utf-8")
    env = {
        "PATH": _podman_path(), "REA_GHIDRA_HEADLESS": "on", "REA_ALLOWED_ROOTS": str(roots),
        "REA_YARA_RULES": str(rules), "REA_AUTO_GRANT_MUTATE": "1",
        **{k: os.environ[k] for k in ("SYSTEMROOT", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "TEMP", "TMP", "HOME") if k in os.environ},
    }
    loop = asyncio.new_event_loop()
    app = build_app(env)
    before = {p.name: _sha(p) for p in roots.iterdir()}
    try:
        yield Live(app, loop, roots, rules, podman)
    finally:
        for backend in app.router._backends.values():
            closer = getattr(backend, "aclose", None)
            if closer is not None:
                loop.run_until_complete(closer())
        loop.close()
    assert {p.name: _sha(p) for p in roots.iterdir()} == before, "a target changed"


# --------------------------------------------------------------------------- #
# Each tool, real
# --------------------------------------------------------------------------- #


def test_file_identify_names_upx_on_the_packed_sample(live: Live) -> None:
    records = live.records("packed-01.exe", "file_identify")
    assert records[0]["kind"] == "file" and records[0]["sha256"] == _sha(PACKED)
    packers = [r for r in records if r.get("type") == "packer"]
    assert packers and packers[0]["name"] == "UPX", records
    plain = live.records("fixture.exe", "file_identify")
    assert not [r for r in plain if r.get("type") == "packer"]
    assert any(r.get("type") == "compiler" for r in plain)


def test_pe_elf_info_reads_the_fixture(live: Live) -> None:
    records = live.records("fixture.exe", "pe_elf_info")
    assert records[0]["format"] == "PE" and records[0]["kind"] == "header"
    assert ".text" in {r["name"] for r in records if r["kind"] == "section"}
    assert {"check_key", "helper", "read_magic"} <= {r["name"] for r in records if r["kind"] == "export"}
    assert any(str(r["library"]).lower().endswith(".dll") for r in records if r["kind"] == "import")


def test_entropy_map_sees_the_compressed_body_of_the_packed_sample(live: Live) -> None:
    records = live.records("packed-01.exe", "entropy_map", window=1024)
    assert records[0]["size"] == PACKED.stat().st_size
    assert max(float(str(r["entropy"])) for r in records[1:]) > 7.0


def test_capa_scan_finds_capabilities_in_the_fixture(live: Live) -> None:
    rules = {str(r["rule"]) for r in live.records("fixture.exe", "capa_scan")}
    assert "parse PE header" in rules


def test_floss_strings_finds_the_fixture_banner(live: Live) -> None:
    records = live.records("fixture.exe", "floss_strings", kinds=["static"])
    assert any(r["string"] == "rea-mcp phase 9 fixture" for r in records)
    assert {r["kind"] for r in records} == {"static"}


def test_yara_scan_matches_the_operators_rule(live: Live) -> None:
    [match] = live.records("fixture.exe", "yara_scan")
    assert match["rule"] == "rea_fixture_banner" and match["tags"] == ["test"]
    assert live.records("packed-01.exe", "yara_scan") == []


def test_signature_match_names_the_runtimes_library_functions(live: Live) -> None:
    opened = live.call("rea_mutate", {"args": {"capability": "open_database", "input_path": str(live.roots / "fixture.exe")}})
    assert opened.status == "ok", opened.error
    db = json.loads(opened.fragments[0].text)["database"]
    try:
        response = live.call("rea_query", {"database": db, "args": {"capability": "signature_match", "limit": 1000}})
        assert response.status == "ok", response.error
        matches = [json.loads(f.text) for f in response.fragments]
        assert {"__scrt_acquire_startup_lock", "_onexit", "atexit"} <= {m["name"] for m in matches}
        assert "check_key" not in {m["name"] for m in matches}  # the fixture's own code is not library code
    finally:
        live.call("rea_mutate", {"database": db, "args": {"capability": "close_database"}})


# --------------------------------------------------------------------------- #
# The triage sandbox itself, observed from inside a container started with the real flags
# --------------------------------------------------------------------------- #

PROBE = """
import json, os, socket
facts = {"uid": os.getuid()}
try:
    socket.create_connection(("1.1.1.1", 53), timeout=3).close()
    facts["network"] = "reachable"
except OSError:
    facts["network"] = "blocked"
options = {}
with open("/proc/self/mountinfo") as handle:
    for line in handle:
        fields = line.split()
        options[fields[4]] = set(fields[5].split(","))
paths = ("/", "/target/fixture.exe", "/rules", "/opt/rea/triage_worker", "/tmp", "/run/tools")
facts["ro"] = {p: "ro" in options.get(p, set()) for p in paths}
facts["noexec"] = {p: "noexec" in options.get(p, set()) for p in paths}
def writable(path):
    try:
        with open(path, "ab"):
            return True
    except OSError:
        return False
facts["writable"] = {p: writable(p) for p in ("/rules/fixture.yar", "/rules/new.yar", "/target/fixture.exe")}
facts["tmpdir"] = os.environ.get("TMPDIR")
print(json.dumps(facts))
"""


def test_inside_the_triage_container_only_the_scratch_folder_can_run_programs(live: Live) -> None:
    argv = list(build_triage_argv(
        podman=live.podman, image=ghidra_image.IMAGE, name="rea-triage-probe",
        target=TargetFile(live.roots / "fixture.exe", "fixture.exe"), rules_dir=live.rules,
        worker_dir=WORKER_DIR, limits=TriageLimits(), windows=sys.platform == "win32",
    ))
    argv[-1] = PROBE  # same flags and mounts; only the program inside differs
    done = subprocess.run(argv, capture_output=True, text=True, timeout=180, check=False,
                          env={**os.environ, "PATH": _podman_path()})
    assert done.returncode == 0, done.stderr[-500:]
    facts = json.loads(done.stdout.strip().splitlines()[-1])
    assert facts["uid"] == 65534 and facts["network"] == "blocked"
    assert facts["ro"] == {"/": True, "/target/fixture.exe": True, "/rules": True, "/opt/rea/triage_worker": True,
                           "/tmp": False, "/run/tools": False}
    assert facts["noexec"] == {"/": False, "/target/fixture.exe": True, "/rules": True, "/opt/rea/triage_worker": True,
                               "/tmp": True, "/run/tools": False}
    assert facts["writable"] == {"/rules/fixture.yar": False, "/rules/new.yar": False, "/target/fixture.exe": False}
    assert facts["tmpdir"] == "/run/tools"
