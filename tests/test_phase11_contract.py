"""Phase 11 contract: the managed tools in the real sandbox image. Runs on ym-dell, never in CI.

    podman machine start
    $env:REA_GHIDRA_CONTRACT = "1"; pytest -m ghidra -rs

With ``REA_GHIDRA_CONTRACT=1`` a test that cannot run fails instead of skipping. The fakes in tests/worker_fakes.py are
checked against what these tests see: when the two disagree, the fake is wrong.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import zipfile
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest
from test_phase9_contract import _podman_path, _require_sandbox, _sha
from worker_fakes import asar

from rea_mcp.core.models import ToolResponse
from rea_mcp.core.router import ToolName
from rea_mcp.server import ReaApp, build_app

pytestmark = pytest.mark.ghidra

ROOT = Path(__file__).resolve().parent.parent
MANAGED = ROOT / "tests" / "fixtures" / "managed"
UGLY_MAIN = b"var a=1;function f(x){return x+a}\nconsole.log(f(2))\n"
EVIL = b"require('fs').writeFileSync('/out/PWNED','pwned')\n"  # runs only if something executes the app's code
SECRET_SCRIPT = b"var token='abc';\n"


def electron_archive() -> bytes:
    return asar({"main.js": UGLY_MAIN, "evil.js": EVIL, "package.json": b'{"name":"fixture","main":"main.js"}',
                 "lib/util.js": SECRET_SCRIPT, "icon.png": b"\x89PNG\r\n"})


@dataclass
class Live:
    app: ReaApp
    loop: asyncio.AbstractEventLoop
    roots: Path
    extract: Path
    podman: str

    def call(self, tool: ToolName, capability: str, name: str, **args: object) -> ToolResponse:
        body = {"args": {"capability": capability, "input_path": str(self.roots / name), "limit": 1000, **args}}
        outcome = self.loop.run_until_complete(self.app.router.call(tool, "contract", json.dumps(body)))
        assert isinstance(outcome, ToolResponse)
        return outcome

    def read(self, capability: str, name: str) -> list[dict[str, object]]:
        response = self.call("rea_query", capability, name)
        assert response.status == "ok", response.error
        return [json.loads(f.text) for f in response.fragments]

    def write(self, capability: str, name: str, **args: object) -> tuple[dict[str, object], list[dict[str, object]], Path]:
        response = self.call("rea_mutate", capability, name, **args)
        assert response.status == "ok", response.error
        rows = [json.loads(f.text) for f in response.fragments]
        job = rows[0]
        assert job["kind"] == "job", job
        return job, rows[1:], Path(str(job["files_dir"]))

    def containers(self) -> list[str]:
        done = subprocess.run([self.podman, "ps", "-a", "--filter", "name=rea-mg-", "--format", "{{.Names}}"],
                              capture_output=True, text=True, timeout=60, check=False, env={**os.environ, "PATH": _podman_path()})
        return done.stdout.split()


@pytest.fixture(scope="module")
def live(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Live]:
    podman = _require_sandbox()
    roots = tmp_path_factory.mktemp("managed") / "targets"
    roots.mkdir()
    (roots / "app").mkdir()
    (roots / "app" / "app.asar").write_bytes(electron_archive())
    (roots / "app.asar").write_bytes(electron_archive())
    for source, name in (("dotnet/Fixture.dll", "Fixture.dll"), ("jvm/fixture.jar", "fixture.jar"),
                         ("android/fixture.apk", "fixture.apk"), ("wasm/add.wasm", "add.wasm")):
        shutil.copy2(MANAGED / source, roots / name)
    extract = roots / "extracted"
    env = {
        "PATH": _podman_path(), "REA_GHIDRA_HEADLESS": "on", "REA_ALLOWED_ROOTS": str(roots),
        "REA_EXTRACT_DIR": str(extract), "REA_AUTO_GRANT_MUTATE": "1",
        **{k: os.environ[k] for k in ("SYSTEMROOT", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "TEMP", "TMP", "HOME") if k in os.environ},
    }
    loop = asyncio.new_event_loop()
    app = build_app(env)
    inputs = {p.name: _sha(p) for p in roots.iterdir() if p.is_file()}
    try:
        yield Live(app, loop, roots, extract, podman)
    finally:
        for backend in app.router._backends.values():
            closer = getattr(backend, "aclose", None)
            if closer is not None:
                loop.run_until_complete(closer())
        loop.close()
    assert {name: _sha(roots / name) for name in inputs} == inputs, "an input changed"  # the tests' own extras are not inputs


# --------------------------------------------------------------------------- #
# app_extract
# --------------------------------------------------------------------------- #


def test_app_extract_formats_main_js_and_never_runs_the_planted_script(live: Live) -> None:
    job, rows, files = live.write("app_extract", "app.asar")
    main = (files / "main.js").read_text(encoding="utf-8")
    assert main != UGLY_MAIN.decode() and main.count("\n") > 3 and "function f(x) {" in main  # Prettier formatted it
    assert (files / "evil.js").is_file()  # extracted as text ...
    assert not (live.extract / "PWNED").exists() and not list(live.extract.rglob("PWNED"))  # ... and never executed
    assert job["refused"] == 1 and [r for r in rows if r.get("path") == "icon.png"] == []
    assert (Path(str(job["job"])) / "manifest.json").is_file()
    assert {p.name for p in files.iterdir()} >= {"main.js", "evil.js", "package.json", "lib"}


def test_app_extract_takes_an_app_folder_with_its_asar_inside(live: Live) -> None:
    _, _, files = live.write("app_extract", "app")
    assert (files / "resources" / "app.asar" / "main.js").is_file() or list(files.rglob("main.js"))


def test_source_read_opens_what_app_extract_wrote(live: Live) -> None:
    _, _, files = live.write("app_extract", "app.asar")
    body = {"args": {"capability": "source_read", "target": {"kind": "file", "path": str(files / "main.js")},
                     "start_line": 1, "end_line": 3}}
    response = live.loop.run_until_complete(live.app.router.call("rea_query", "contract", json.dumps(body)))
    assert isinstance(response, ToolResponse) and response.status == "ok", response
    assert "function f(x)" in response.fragments[0].text


def test_a_hostile_asar_stays_inside_the_job_folder(live: Live, tmp_path: Path) -> None:
    hostile = asar({"ok.js": b"var a=1;"}, flat={"../escape.js": b"x", "a/../../escape2.js": b"x", "/abs.js": b"x"},
                   links={"shortcut.js": "/etc/passwd"})
    (live.roots / "hostile.asar").write_bytes(hostile)
    job, rows, files = live.write("app_extract", "hostile.asar")
    assert sorted(p.name for p in files.iterdir()) == ["ok.js"]
    assert not list(live.roots.rglob("escape*.js")) and not (live.roots / "abs.js").exists()
    assert int(str(job["refused"])) >= 4


# --------------------------------------------------------------------------- #
# .NET
# --------------------------------------------------------------------------- #


def test_dotnet_types_lists_the_fixture_class(live: Live) -> None:
    records = live.read("dotnet_types", "Fixture.dll")
    assert "Fixture.Greeter" in {f"{r.get('namespace')}.{r.get('name')}" for r in records}, records
    assert {r["type_kind"] for r in records if r["name"] == "Greeter"} == {"class"}


def test_dotnet_decompile_returns_the_source_with_the_hidden_method(live: Live) -> None:
    _, _, files = live.write("dotnet_decompile", "Fixture.dll")
    sources = "\n".join(p.read_text(encoding="utf-8") for p in files.rglob("*.cs"))
    assert "Reveal" in sources and "class Greeter" in sources


# --------------------------------------------------------------------------- #
# Java and Android
# --------------------------------------------------------------------------- #


def test_apk_info_names_the_package(live: Live) -> None:
    records = live.read("apk_info", "fixture.apk")
    assert any(r.get("package") == "com.example.fixture" or r.get("name") == "com.example.fixture" for r in records), records


def test_jvm_decompile_returns_java(live: Live) -> None:
    _, _, files = live.write("jvm_decompile", "fixture.jar")
    java = "\n".join(p.read_text(encoding="utf-8") for p in files.rglob("*.java"))
    assert "class Fixture" in java


def test_apk_resources_returns_smali_and_the_manifest(live: Live) -> None:
    _, _, files = live.write("apk_resources", "fixture.apk")
    assert list(files.rglob("*.smali")) and (files / "AndroidManifest.xml").is_file()
    assert "com.example.fixture" in (files / "AndroidManifest.xml").read_text(encoding="utf-8")


def _with_entries(source: Path, target: Path, entries: list[str]) -> None:
    with zipfile.ZipFile(source) as original, zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as copy:
        for item in original.infolist():
            copy.writestr(item, original.read(item.filename))
        for entry in entries:
            copy.writestr(zipfile.ZipInfo(entry), b"class Escaped {}\n")


# names whose suffixes the tools keep (.java, .smali, .xml), so a missing defence would show up as a written file
SLIPS = ["../../escape.java", "../escape.smali", "a/../../escape.xml", "C:\\evil.java", "CON.java", "dir/a:stream.xml", "Dup.java", "dup.java"]


@pytest.mark.parametrize(("capability", "source", "name"),
                         [("jvm_decompile", "jvm/fixture.jar", "slip.jar"), ("apk_resources", "android/fixture.apk", "slip.apk")])
def test_a_zip_with_path_entries_writes_nothing_outside_the_job(live: Live, capability: str, source: str, name: str) -> None:
    _with_entries(MANAGED / source, live.roots / name, SLIPS)
    response = live.call("rea_mutate", capability, name)  # may succeed or fail; it must not write outside the job
    assert response.status in {"ok", "error"}
    outside = [p for p in live.roots.parent.rglob("escape.*") if live.extract not in p.parents]
    assert outside == [] and not list(live.roots.rglob("evil.java")), outside
    if response.status == "ok":
        job = Path(json.loads(response.fragments[0].text)["job"])
        assert all(job in p.parents for p in job.rglob("*"))  # nothing the tool wrote is anywhere but inside its job folder


# --------------------------------------------------------------------------- #
# WebAssembly
# --------------------------------------------------------------------------- #


def test_wasm_text_returns_wat(live: Live) -> None:
    _, _, files = live.write("wasm_text", "add.wasm")
    wat = (files / "add.wat").read_text(encoding="utf-8")
    assert "(func (;0;)" in wat and "i32.add" in wat and '(export "add" (func 0))' in wat


# --------------------------------------------------------------------------- #
# A cancel leaves nothing running
# --------------------------------------------------------------------------- #


def test_cancel_leaves_no_container(live: Live) -> None:
    before_jobs = set(live.extract.iterdir()) if live.extract.is_dir() else set()
    body = {"args": {"capability": "dotnet_decompile", "input_path": str(live.roots / "Fixture.dll")}}

    async def go() -> None:
        task = asyncio.ensure_future(live.app.router.call("rea_mutate", "contract-cancel", json.dumps(body)))
        await asyncio.sleep(1.0)
        assert not task.done(), "the call finished before it could be cancelled"
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    live.loop.run_until_complete(go())
    assert live.containers() == []
    assert (set(live.extract.iterdir()) if live.extract.is_dir() else set()) == before_jobs
