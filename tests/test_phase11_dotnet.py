"""Phase 11 Task 5: ``dotnet_types`` and ``dotnet_decompile`` in the worker (ilspycmd played by a script, no container)."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

import pytest
from worker_fakes import FakeTools, ask, run, target

from rea_mcp.managed_worker import tools as real_tools
from rea_mcp.managed_worker.handler import WorkerError

# What ilspycmd 11.3 printed for tests/fixtures/managed/dotnet/Fixture.dll (run in the sandbox image).
LISTINGS = {
    "c": "Class <Module>\nClass Fixture.Greeter\nClass Fixture.Helper\n",
    "i": "Interface Fixture.IReveal\n",
    "s": "Struct Fixture.Point\n",
    "d": "Delegate Fixture.Notify\n",
    "e": "Enum Fixture.Mode\n",
}


def _ilspy(tools: FakeTools, args: Sequence[str]) -> str:
    if args[0] == "-l":
        return LISTINGS[args[1]]
    out = args[args.index("-o") + 1]
    tools.files[f"{out}/Fixture/Greeter.cs"] = b"public class Greeter { public string Reveal() => \"hi\"; }\n"
    tools.files[f"{out}/Fixture.csproj"] = b"<Project />"
    tools.files[f"{out}/notes.bin"] = b"\x00\x01"
    return ""


def _dll() -> FakeTools:
    tools = target({"Fixture.dll": b"MZ" + b"\0" * 50})
    tools.scripts["ilspycmd"] = _ilspy
    return tools


def test_dotnet_types_parses_ilspycmd_listing() -> None:
    reply = ask(_dll(), "dotnet_types", "Fixture.dll")
    assert reply["ok"] is True
    records = reply["records"]
    assert isinstance(records, list)
    seen = {(r["namespace"], r["name"], r["type_kind"]) for r in records}
    assert seen == {
        ("Fixture", "Greeter", "class"), ("Fixture", "Helper", "class"), ("Fixture", "IReveal", "interface"),
        ("Fixture", "Point", "struct"), ("Fixture", "Notify", "delegate"), ("Fixture", "Mode", "enum"),
    }
    assert all(r["kind"] == "type" for r in records)  # the compiler-made <Module> is not listed


def test_dotnet_types_text_is_capped_and_untrusted() -> None:
    tools = _dll()
    huge = "N" * 100_000
    tools.scripts["ilspycmd"] = lambda t, a: (
        f"Class {huge}.{huge}\nClass Evil\x1b[31m.Name\x00\n" if a[1] == "c" else ""
    )
    reply = ask(tools, "dotnet_types", "Fixture.dll")
    records = reply["records"]
    assert isinstance(records, list) and len(records) == 2
    for record in records:
        assert all(len(v) <= 1_000 for v in record.values() if isinstance(v, str))
        assert not any(ord(c) < 32 for v in record.values() if isinstance(v, str) for c in v)


def test_a_flood_of_types_is_cut_and_says_so() -> None:
    tools = _dll()
    tools.scripts["ilspycmd"] = lambda t, a: "".join(f"Class N.T{i}\n" for i in range(6_000)) if a[1] == "c" else ""
    records = ask(tools, "dotnet_types", "Fixture.dll")["records"]
    assert isinstance(records, list) and len(records) == 5_001
    assert records[-1]["kind"] == "truncated"


def test_dotnet_decompile_streams_cs_files() -> None:
    tools = _dll()
    out = run(tools, "Fixture.dll", op="dotnet_decompile")
    assert out.end["ok"] is True
    assert set(out.files) == {"Fixture/Greeter.cs", "Fixture.csproj"}
    assert b"Reveal" in out.files["Fixture/Greeter.cs"]
    program, args = tools.runs[0]
    assert program == "ilspycmd" and args[0] == "-p" and args[-1] == "/target/Fixture.dll"


def test_decompile_names_from_the_assembly_are_checked() -> None:
    tools = _dll()

    def hostile(t: FakeTools, args: Sequence[str]) -> str:
        out = args[args.index("-o") + 1]
        t.files[f"{out}/ok.cs"] = b"class A {}"
        t.files[f"{out}/CON.cs"] = b"class B {}"
        t.files[f"{out}/a:stream.cs"] = b"class C {}"
        t.links.add(f"{out}/link.cs")
        return ""

    tools.scripts["ilspycmd"] = hostile
    out = run(tools, "Fixture.dll", op="dotnet_decompile")
    assert set(out.files) == {"ok.cs"}
    assert {"CON.cs", "a:stream.cs", "link.cs"} <= set(out.refused)


def test_not_a_dotnet_file_gives_a_clean_error() -> None:
    tools = target({"junk.bin": bytes(range(200))})

    def fail(t: FakeTools, args: Sequence[str]) -> str:
        raise WorkerError("ilspycmd failed: System.BadImageFormatException: Unknown file format.")

    tools.scripts["ilspycmd"] = fail
    reply = ask(tools, "dotnet_types", "junk.bin")
    assert reply["ok"] is False and reply["kind"] == "error"
    assert "BadImageFormatException" in str(reply["error"])
    assert run(tools, "junk.bin", op="dotnet_decompile").end["ok"] is False


def test_a_folder_or_missing_file_is_not_a_dotnet_input() -> None:
    assert ask(target({"d/x.dll": b"MZ"}), "dotnet_types", "d")["ok"] is False
    assert ask(target({}), "dotnet_types", "nope.dll")["ok"] is False


def test_ilspycmd_runs_offline_with_a_small_environment() -> None:
    argv, env = real_tools.argv_for("ilspycmd", ["-l", "c", "/target/Fixture.dll"])
    assert argv[:2] == ["/opt/dotnet/dotnet", "/opt/ilspy/ilspycmd.dll"]
    assert env["DOTNET_CLI_TELEMETRY_OPTOUT"] == "1" and env["HOME"] == "/tmp"
    assert set(env) <= {"PATH", "HOME", "TMPDIR", "LANG", "DOTNET_ROOT", "DOTNET_CLI_TELEMETRY_OPTOUT",
                        "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT", "DOTNET_NOLOGO", "DOTNET_gcServer", "JAVA_HOME"}


def test_the_committed_fixture_is_a_dotnet_assembly() -> None:
    dll = Path(__file__).parent / "fixtures" / "managed" / "dotnet" / "Fixture.dll"
    data = dll.read_bytes()
    assert data[:2] == b"MZ" and b"Greeter" in data and b"Reveal" in data and len(data) < 16_384


def test_a_script_that_names_an_unscripted_program_fails_loudly() -> None:
    with pytest.raises(WorkerError):
        target({}).run("jadx", [], 1.0)


def test_dotnet_types_listings_share_one_time_limit() -> None:
    tools = _dll()

    def slow(t: FakeTools, args: Sequence[str]) -> str:
        t.now += 250.0  # each of the five listings takes 250 s of the 600 s the call has
        return _ilspy(t, args)

    tools.scripts["ilspycmd"] = slow
    reply = ask(tools, "dotnet_types", "Fixture.dll")
    assert reply["ok"] is False and "time" in str(reply["error"])
    assert tools.timeouts == [595.0, 345.0, 95.0]  # what is left of the budget, not 600 s each; the fourth never starts
