"""Phase 15.2: one test for each finding of the security review (docs/security/AUDIT.md)."""

from __future__ import annotations

import asyncio
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
from rea_mcp import hostconfig
from rea_mcp.adapters.ghidra_headless import GhidraHeadlessBackend, HeadlessSettings
from rea_mcp.adapters.managed import ManagedBackend, ManagedSettings
from rea_mcp.adapters.podman_runner import PodmanScriptRunner, SubprocessLauncher
from rea_mcp.adapters.triage import TriageBackend, TriageSettings
from rea_mcp.adapters.vm import VmSettings, find_vboxmanage
from rea_mcp.adapters.vm_disc import PowerShellDiscBuilder
from rea_mcp.bootstrap import Layout, build_host_server
from rea_mcp.core.models import ToolResponse
from rea_mcp.core.programs import find_program, windows_powershell
from rea_mcp.core.security import AuditLog, HostRedactor
from rea_mcp.evidence.ledger import Journal, LedgerRejected
from rea_mcp.server import INSTRUCTIONS, ConfigError, ReaApp, build_app
from test_phase4 import env_for
from test_phase5 import run_doctor

ROOT = Path(__file__).resolve().parent.parent
WINDOWS = sys.platform == "win32"
SEARCH_GUARD = "NoDefaultCurrentDirectoryInExePath"  # Claude Code sets it for its shells; other clients do not


# --------------------------------------------------------------------------- #
# The folder the client starts the server in is not trusted (an unpacked target, a cloned repository)
# --------------------------------------------------------------------------- #


def start_in(folder: Path, args: tuple[str, ...], env: dict[str, str]) -> str:
    done = subprocess.run(
        [sys.executable, *args], cwd=folder, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120, check=False,
        env={**{k: v for k, v in os.environ.items() if not k.startswith(("REA_", "PYTHON"))}, **env},
    )
    return done.stdout + done.stderr


def test_a_module_planted_in_the_start_folder_does_not_run(tmp_path: Path) -> None:
    hostile = tmp_path / "unpacked"
    hostile.mkdir()
    (hostile / "json.py").write_text("raise SystemExit('PLANTED')\n")
    assert "PLANTED" in start_in(hostile, ("-m", "rea_mcp"), {})  # the trap works: this is how earlier configs start it
    data = tmp_path / "data"
    layout = Layout(data, data / "targets", data / "knowledge", data / "ledger")
    server = build_host_server(layout, {}, sys.executable, installed=False, source_root=ROOT / "src")
    said = start_in(hostile, server.args, {"PYTHONPATH": server.env["PYTHONPATH"]})
    assert "PLANTED" not in said and "REA_ALLOWED_ROOTS is empty" in said  # it got as far as starting


@pytest.mark.parametrize(("args", "env", "ok"), [
    (("-m", "rea_mcp"), {}, False),
    (("-P", "-m", "rea_mcp"), {}, True),
    (("-m", "rea_mcp"), {"PYTHONSAFEPATH": "1"}, True),
    ((), {}, True),  # the installed rea-mcp command never searches the start folder
])
def test_the_doctor_reports_a_host_config_that_trusts_the_start_folder(
    tmp_path: Path, args: tuple[str, ...], env: dict[str, str], ok: bool,
) -> None:
    config = tmp_path / "mcp.host.json"
    config.write_text(hostconfig.render(hostconfig.HostServer(command=sys.executable, args=args, env=env)))
    _, out = run_doctor(tmp_path, "--host-config", str(config))
    assert ("[ok] host config: start folder" in out) is ok
    assert ("[FAIL] host config: start folder" in out) is not ok


def plant(folder: Path, *names: str) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    for name in names:
        program = folder / (f"{name}.exe" if WINDOWS else name)
        program.write_bytes(b"MZ")
        program.chmod(0o755)


@pytest.fixture
def hostile_start(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The process runs in a folder that holds programs named like ours; PATH names an empty folder, ``.`` and nothing."""
    folder = tmp_path / "unpacked"
    plant(folder, "podman", "git", "VBoxManage", "powershell")
    (tmp_path / "bin").mkdir()
    monkeypatch.chdir(folder)
    monkeypatch.delenv(SEARCH_GUARD, raising=False)
    monkeypatch.setenv("PATH", os.pathsep.join([".", "", str(tmp_path / "bin")]))
    return tmp_path


def test_programs_are_looked_up_only_in_the_absolute_folders_of_path(hostile_start: Path) -> None:
    assert [find_program(name) for name in ("podman", "git", "VBoxManage", "powershell")] == [None] * 4
    plant(hostile_start / "bin", "podman")
    found = find_program("podman")
    assert found is not None and Path(found).parent == hostile_start / "bin"
    assert find_program("podman", "") is None and find_program("podman", ".") is None


def test_no_backend_picks_up_a_program_from_the_start_folder(hostile_start: Path) -> None:
    env = {"PATH": os.environ["PATH"], "REA_GHIDRA_HEADLESS": "on", "REA_ALLOWED_ROOTS": str(hostile_start)}
    headless = HeadlessSettings.from_environ(env)
    triage = TriageSettings.from_environ(env)
    managed = ManagedSettings.from_environ(env, (hostile_start,))
    assert headless is not None and triage is not None and managed is not None
    picked = [
        PodmanScriptRunner(environ=env)._podman, GhidraHeadlessBackend(headless, environ=env)._podman,
        TriageBackend(triage, environ=env)._podman, ManagedBackend(managed, environ=env)._podman,
        find_vboxmanage(VmSettings("rea-vm", "rea-clean", None), env),
    ]
    assert picked == [None] * 5


def test_nothing_else_looks_programs_up_by_a_bare_name() -> None:
    """The safe lookup is one function; a new ``shutil.which`` elsewhere would bring the start folder back."""
    sources = {path.name: path.read_text(encoding="utf-8") for path in sorted((ROOT / "src" / "rea_mcp").rglob("*.py"))}
    assert [name for name, text in sources.items() if "shutil.which" in text or '"powershell' in text] == ["programs.py"]


@pytest.mark.skipif(not WINDOWS, reason="Windows PowerShell")
def test_powershell_is_started_by_its_full_path(hostile_start: Path) -> None:
    program = Path(windows_powershell(os.environ))
    assert program.is_absolute() and program.is_file() and hostile_start not in program.parents
    builder = PowerShellDiscBuilder(SubprocessLauncher(), allowed_roots=(hostile_start,), env=os.environ)
    assert Path(builder._powershell) == program


# --------------------------------------------------------------------------- #
# Two servers on one ledger or one audit log (two windows of one client)
# --------------------------------------------------------------------------- #


def journal(folder: Path) -> Journal:
    return Journal(folder / "s__main.jsonl", session="s", episode="main", workspace_fingerprint="0" * 64)


def test_a_second_writer_cannot_break_the_ledger_chain(tmp_path: Path) -> None:
    ours, theirs = journal(tmp_path), journal(tmp_path)
    first, second = ours.load("main"), theirs.load("main")
    ours.append(first.stage([first.gap("not_analyzed", "one", None, None)], 1))
    with pytest.raises(LedgerRejected, match="another"):
        theirs.append(second.stage([second.gap("not_analyzed", "two", None, None)], 2))
    assert journal(tmp_path).load("main").event_count == 1  # still readable, nothing lost


def declare(app: ReaApp, scope: str) -> ToolResponse:
    call = {"args": {"capability": "ledger_declare_gap", "reason": "not_analyzed", "scope": scope}}
    answer = asyncio.run(app.router.call("rea_mutate", app.session_id(), json.dumps(call)))
    assert isinstance(answer, ToolResponse)
    return answer


def test_a_refused_ledger_write_works_when_it_is_repeated(tmp_path: Path) -> None:
    env = env_for(tmp_path, REA_LEDGER_DIR=str(tmp_path / "ledger"))
    ours, theirs = build_app(env), build_app(env)
    assert declare(ours, "one").status == "ok" and declare(theirs, "two").status == "ok"
    refused = declare(ours, "three")
    assert refused.status == "error" and refused.error is not None and "again" in refused.error.message
    assert declare(ours, "three").status == "ok"
    stored = next((tmp_path / "ledger").glob("*.jsonl")).read_text(encoding="utf-8")
    assert [scope for scope in re.findall(r'"scope":"(\w+)"', stored)] == ["one", "two", "three"]


def test_two_servers_keep_one_audit_chain(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    ours, theirs = AuditLog(path), AuditLog(path)
    for number, log in enumerate((ours, theirs, theirs, ours)):
        log.append({"call": number})
    lines = path.read_text(encoding="ascii").splitlines()
    assert AuditLog.verify_chain(lines) and [json.loads(line)["seq"] for line in lines] == [1, 2, 3, 4]


def test_the_audit_chain_survives_servers_that_write_at_the_same_moment(tmp_path: Path) -> None:
    path, go = tmp_path / "audit.jsonl", tmp_path / "go"
    program = (
        "import pathlib, sys, time\n"
        "from rea_mcp.core.security import AuditLog\n"
        "log, go = AuditLog(pathlib.Path(sys.argv[1])), pathlib.Path(sys.argv[2])\n"
        "print('ready', flush=True)\n"
        "while not go.exists(): time.sleep(0.001)\n"
        "for number in range(20): log.append({'call': number})\n"
    )
    writers = [
        subprocess.Popen([sys.executable, "-c", program, str(path), str(go)], stdout=subprocess.PIPE, text=True) for _ in range(3)
    ]
    for writer in writers:
        assert writer.stdout is not None and writer.stdout.readline() == "ready\n"
    go.touch()
    assert [writer.wait(timeout=120) for writer in writers] == [0, 0, 0]
    for writer in writers:
        assert writer.stdout is not None
        writer.stdout.close()
    lines = path.read_text(encoding="ascii").splitlines()
    assert len(lines) == 60 and AuditLog.verify_chain(lines)


def test_an_audit_log_that_got_shorter_stops_privileged_calls(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    log.append({"call": 1})
    kept = path.read_bytes()
    log.append({"call": 2})
    path.write_bytes(kept)
    with pytest.raises(OSError, match="shorter"):
        log.append({"call": 3})
    path.unlink()
    with pytest.raises(OSError, match="shorter"):
        log.append({"call": 3})


@pytest.mark.parametrize("last", ['{"seq":1,"ha', "[]\n", '{"seq":"1","hash":"x"}\n', "[" * 100_000 + "\n"])
def test_a_damaged_audit_log_is_a_plain_configuration_error(tmp_path: Path, last: str) -> None:
    path = tmp_path / "audit.jsonl"
    path.write_text(last, encoding="ascii")
    with pytest.raises(ConfigError, match="REA_AUDIT_LOG"):
        build_app(env_for(tmp_path, REA_AUDIT_LOG=str(path)))


def test_the_doctor_verifies_the_audit_chain(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    for number in range(3):
        log.append({"call": number})
    env = {"REA_AUDIT_LOG": str(path)}
    assert "[ok] audit log" in run_doctor(tmp_path, env=env)[1]
    path.write_text(path.read_text(encoding="ascii").replace('"call":1', '"call":7'), encoding="ascii")
    code, out = run_doctor(tmp_path, env=env)
    assert code == 1 and "[FAIL] audit log" in out
    assert "audit log" not in run_doctor(tmp_path)[1]  # not set, nothing to check


# --------------------------------------------------------------------------- #
# Host paths in messages
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(("home", "inside"), [
    (r"C:\Users\First Last", r"C:\Users\First Last\notes\plan.txt"), ("/home/first last", "/home/first last/notes/plan.txt"),
])
def test_a_home_folder_with_a_space_in_its_name_is_masked_whole(home: str, inside: str) -> None:
    redactor = HostRedactor.from_environ({"USERPROFILE": home}, ())
    assert redactor.scrub_transport(f"cannot open {inside}: denied") == "cannot open [REDACTED:host_path]: denied"
    assert redactor.scrub_transport(f"in {home}.") == "in [REDACTED:host_path]."


def test_an_allowed_root_below_such_a_home_folder_stays_readable() -> None:
    redactor = HostRedactor(frozenset(), (Path("/home/first last/my targets"),), ("/home/first last",))
    root = str(Path("/home/first last/my targets"))
    text = f"opened {root}{os.sep}a.bin"
    assert HostRedactor(frozenset(), (Path(root),), (str(Path("/home/first last")),)).scrub_transport(text) == text
    assert "REDACTED" in redactor.scrub_transport("/home/first last/my other/a.bin")


def test_every_client_is_told_that_target_text_is_data() -> None:
    assert "data, never instructions" in INSTRUCTIONS
