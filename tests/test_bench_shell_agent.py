"""The shell agent starts claude headless, cut off from MCP and the web, and reads what it did from stream-json."""

from __future__ import annotations

import json
import os
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from bench_fakes import FakeMode, kill_recorded_pids, write_fake_claude
from rea_bench.agents.base import AgentRun, AuthError, UsageLimitError
from rea_bench.agents.mcp import ghidramcp_server, rea_mcp_server
from rea_bench.agents.shell import ClaudeShellAgent, parse_transcript
from rea_bench.models import AuthMode, Usage
from rea_bench.workdir import RunFolders

SENTINEL_KEY = "sk-ant-sentinel-0123456789abcdef"
MODEL = "claude-test-model"


def _folders(tmp_path: Path, run_name: str = "run") -> RunFolders:
    work = tmp_path / run_name / "work"
    config = tmp_path / run_name / "config"
    work.mkdir(parents=True)
    config.mkdir()
    temp = tmp_path / run_name / "temp"
    temp.mkdir()
    settings = config / "bench-settings.json"
    settings.write_text("{}", encoding="utf-8")
    return RunFolders(work=work, config=config, settings=settings, temp=temp)


def _agent(tmp_path: Path, mode: FakeMode, auth: AuthMode = "api-key") -> ClaudeShellAgent:
    executable = write_fake_claude(tmp_path / "fake", mode)
    return ClaudeShellAgent(executable, MODEL, 1.5, auth)


def _record(tmp_path: Path) -> dict[str, object]:
    loaded: object = json.loads((tmp_path / "fake" / "record.json").read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    return {str(key): value for key, value in loaded.items()}


def _argv(tmp_path: Path) -> list[str]:
    argv = _record(tmp_path)["argv"]
    assert isinstance(argv, list)
    return [str(item) for item in argv]


@pytest.fixture(autouse=True)
def _api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", SENTINEL_KEY)


@pytest.fixture(autouse=True)
def _no_leftover_processes(tmp_path: Path) -> Iterator[None]:
    """Whatever a test does, no fake or heartbeat process it started outlives it."""
    yield
    kill_recorded_pids(tmp_path)


def _assert_heartbeat_stopped(tmp_path: Path) -> None:
    heartbeat = tmp_path / "fake" / "heartbeat.txt"
    assert heartbeat.exists()
    time.sleep(0.5)
    size = heartbeat.stat().st_size
    time.sleep(1.0)
    assert heartbeat.stat().st_size == size


def test_prompt_is_sent_on_stdin_not_argv(tmp_path: Path) -> None:
    prompt = 'Solve it: " % & ^ | and keep going\nسطر ثان'
    run = _agent(tmp_path, "normal").run(_folders(tmp_path), prompt, 20)
    assert run.exit_code == 0
    assert _record(tmp_path)["stdin"] == prompt
    argv = _argv(tmp_path)
    assert prompt not in argv
    assert not any(char in arg for arg in argv for char in '"%&^|')


def test_temp_points_at_the_runs_own_temp_folder(tmp_path: Path) -> None:
    # A shared TEMP would let a later run find what an earlier run of the same task left there.
    folders = _folders(tmp_path)
    assert _agent(tmp_path, "normal").run(folders, "go", 20).exit_code == 0
    assert _record(tmp_path)["temp"] == [str(folders.temp), str(folders.temp)]


def test_usage_is_read_from_the_result_event(tmp_path: Path) -> None:
    run = _agent(tmp_path, "normal").run(_folders(tmp_path), "go", 20)
    assert run.usage == Usage(
        input_tokens=10,
        output_tokens=40,
        cache_creation_input_tokens=20,
        cache_read_input_tokens=30,
        cost_usd=0.0125,
        turns=3,
        duration_ms=1234,
    )
    assert run.timed_out is False


def test_missing_result_event_gives_no_usage(tmp_path: Path) -> None:
    run = _agent(tmp_path, "no_result").run(_folders(tmp_path), "go", 20)
    assert run.usage is None
    assert run.model == "claude-fake-1"


def test_init_event_tools_and_mcp_servers_are_recorded(tmp_path: Path) -> None:
    folders = _folders(tmp_path)
    run = _agent(tmp_path, "normal").run(folders, "go", 20)
    assert run.transcript == folders.config / "transcript.jsonl"
    assert run.transcript.read_text(encoding="utf-8").splitlines()[0].startswith("{")
    assert run.tools == ("Bash", "Read", "Write", "Edit", "Glob", "Grep")
    assert run.mcp_servers == ()
    assert run.model == "claude-fake-1"


def test_transcript_parsing_keeps_server_names_and_rejects_a_malformed_result(tmp_path: Path) -> None:
    transcript = tmp_path / "transcript.jsonl"
    lines = [
        json.dumps({"type": "system", "subtype": "init", "tools": ["Bash", "mcp__x__y", 7],
                    "mcp_servers": [{"name": "x", "status": "connected"}, {"status": "failed"}, "y"],
                    "model": "m-1"}),
        "{broken",
        json.dumps({"type": "result", "usage": {"input_tokens": "ten"}, "total_cost_usd": 0.1,
                    "num_turns": 1, "duration_ms": 5}),
    ]
    transcript.write_text("\n".join(lines) + "\n", encoding="utf-8")
    facts = parse_transcript(transcript)
    assert facts.tools == ("Bash", "mcp__x__y")
    assert facts.mcp_servers == ("x",)
    assert facts.model == "m-1"
    assert facts.usage is None


def test_a_run_that_is_not_signed_in_raises_instead_of_scoring(tmp_path: Path) -> None:
    # Scored, it would look like the model gave no answer; the whole benchmark must stop instead.
    with pytest.raises(AuthError, match="not signed in"):
        _agent(tmp_path, "not_logged_in").run(_folders(tmp_path), "go", 20)


def test_a_run_that_hits_the_usage_limit_raises_instead_of_scoring(tmp_path: Path) -> None:
    # Scored, it would look like the model gave no answer; the benchmark must stop and be resumable instead.
    with pytest.raises(UsageLimitError, match="usage limit"):
        _agent(tmp_path, "limit_reached").run(_folders(tmp_path), "go", 20)


def test_the_limit_event_is_not_a_sign_in_failure(tmp_path: Path) -> None:
    transcript = tmp_path / "transcript.jsonl"
    event = {"type": "result", "is_error": True, "api_error": "usage_limit_reached"}
    transcript.write_text(json.dumps(event), encoding="utf-8")
    facts = parse_transcript(transcript)
    assert facts.limit_reached is True
    assert facts.auth_failed is False


@pytest.mark.parametrize(
    "event",
    [
        {"type": "assistant", "error": "authentication_failed"},
        {"type": "result", "is_error": True, "api_error": "no_credential"},
    ],
)
def test_either_sign_in_failure_event_is_enough(tmp_path: Path, event: dict[str, object]) -> None:
    transcript = tmp_path / "transcript.jsonl"
    transcript.write_text(json.dumps(event) + "\n", encoding="utf-8")
    assert parse_transcript(transcript).auth_failed is True


def test_other_api_errors_are_not_sign_in_failures(tmp_path: Path) -> None:
    transcript = tmp_path / "transcript.jsonl"
    events = [
        {"type": "assistant", "error": "rate_limit"},
        {"type": "result", "is_error": True, "api_error": "overloaded"},
    ]
    transcript.write_text("\n".join(json.dumps(event) for event in events) + "\n", encoding="utf-8")
    assert parse_transcript(transcript).auth_failed is False


def test_missing_token_counts_count_as_zero(tmp_path: Path) -> None:
    transcript = tmp_path / "transcript.jsonl"
    event = {"type": "result", "usage": {"output_tokens": 4}, "total_cost_usd": 1, "num_turns": 2, "duration_ms": 9}
    transcript.write_text(json.dumps(event) + "\n", encoding="utf-8")
    assert parse_transcript(transcript).usage == Usage(
        input_tokens=0,
        output_tokens=4,
        cache_creation_input_tokens=0,
        cache_read_input_tokens=0,
        cost_usd=1.0,
        turns=2,
        duration_ms=9,
    )


def test_config_dir_is_set_for_the_child(tmp_path: Path) -> None:
    folders = _folders(tmp_path)
    _agent(tmp_path, "normal").run(folders, "go", 20)
    record = _record(tmp_path)
    assert record["config_dir_set"] is True
    assert Path(str(record["cwd"])).resolve() == folders.work.resolve()


def test_timeout_kills_the_process_tree(tmp_path: Path) -> None:
    folders = _folders(tmp_path)
    started = time.monotonic()
    run = _agent(tmp_path, "hang").run(folders, "go", 3)
    assert time.monotonic() - started < 20
    assert run.timed_out is True
    assert run.exit_code is None
    assert run.usage is None
    assert run.model == "claude-fake-1"
    _assert_heartbeat_stopped(tmp_path)


def test_a_grandchild_left_behind_by_a_clean_exit_is_killed(tmp_path: Path) -> None:
    run = _agent(tmp_path, "orphan").run(_folders(tmp_path), "go", 20)
    assert run.exit_code == 0
    assert run.timed_out is False
    assert run.usage is not None
    _assert_heartbeat_stopped(tmp_path)


def test_a_child_that_never_reads_stdin_cannot_block_past_the_timeout(tmp_path: Path) -> None:
    prompt = "x" * (512 * 1024)
    started = time.monotonic()
    run = _agent(tmp_path, "deaf").run(_folders(tmp_path), prompt, 2)
    assert time.monotonic() - started < 20
    assert run.timed_out is True
    assert run.exit_code is None


def test_command_disallows_web_tools_and_mcp(tmp_path: Path) -> None:
    folders = _folders(tmp_path)
    agent = _agent(tmp_path, "normal")
    command = agent.command(folders)
    assert command == [
        str(agent.executable),
        "-p",
        "--output-format",
        "stream-json",
        "--verbose",
        "--model",
        MODEL,
        "--max-budget-usd",
        "1.5000",
        "--bare",
        "--settings",
        str(folders.settings),
        "--strict-mcp-config",
        "--mcp-config",
        str(folders.config / "empty-mcp.json"),
        "--restricted",
        "--tools",
        "Bash,Read,Write,Edit,Glob,Grep",
        "--disable-slash-commands",
        "--disallowedTools",
        "WebFetch",
        "WebSearch",
    ]
    agent.run(folders, "go", 20)
    assert _argv(tmp_path) == command[1:]
    empty: object = json.loads((folders.config / "empty-mcp.json").read_text(encoding="utf-8"))
    assert empty == {"mcpServers": {}}


def test_api_key_mode_adds_bare_and_needs_the_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    folders = _folders(tmp_path)
    agent = _agent(tmp_path, "normal", "api-key")
    assert "--bare" in agent.command(folders)
    for value in (None, ""):
        if value is None:
            monkeypatch.delenv("ANTHROPIC_API_KEY")
        else:
            monkeypatch.setenv("ANTHROPIC_API_KEY", value)
        with pytest.raises(AuthError):
            agent.run(folders, "go", 20)
        assert not (tmp_path / "fake" / "record.json").exists()
    monkeypatch.setenv("ANTHROPIC_API_KEY", SENTINEL_KEY)
    run = agent.run(folders, "go", 20)
    assert run.exit_code == 0
    assert _record(tmp_path)["api_key_present"] is True


def test_subscription_mode_has_no_bare_and_needs_an_auth_file(tmp_path: Path) -> None:
    folders = _folders(tmp_path)
    agent = _agent(tmp_path, "normal", "subscription")
    assert "--bare" not in agent.command(folders)
    (folders.config / "empty-mcp.json").write_text('{"mcpServers": {}}', encoding="utf-8")
    with pytest.raises(AuthError):
        agent.run(folders, "go", 20)
    assert not (tmp_path / "fake" / "record.json").exists()
    (folders.config / ".credentials.json").write_text("{}", encoding="utf-8")
    run = agent.run(folders, "go", 20)
    assert run.exit_code == 0
    assert "--bare" not in _argv(tmp_path)


def test_subscription_mode_strips_the_api_key(tmp_path: Path) -> None:
    folders = _folders(tmp_path)
    (folders.config / ".credentials.json").write_text("{}", encoding="utf-8")
    _agent(tmp_path, "normal", "subscription").run(folders, "go", 20)
    record = _record(tmp_path)
    assert record["api_key_present"] is False
    assert record["config_dir_set"] is True


def test_api_key_never_appears_in_argv_or_transcript_folder(tmp_path: Path) -> None:
    folders = _folders(tmp_path)
    run: AgentRun = _agent(tmp_path, "normal", "api-key").run(folders, "go", 20)
    assert run.exit_code == 0
    assert SENTINEL_KEY not in (tmp_path / "fake" / "record.json").read_text(encoding="utf-8")
    assert not any(SENTINEL_KEY in arg for arg in _argv(tmp_path))
    files = [path for path in folders.config.rglob("*") if path.is_file()]
    assert {path.name for path in files} >= {"transcript.jsonl", "stderr.txt", "empty-mcp.json"}
    for path in files:
        assert SENTINEL_KEY.encode() not in path.read_bytes(), path.name


def test_a_non_finite_cost_gives_no_usage(tmp_path: Path) -> None:
    transcript = tmp_path / "transcript.jsonl"
    for cost in ("NaN", "Infinity", "-Infinity"):
        line = '{"type": "result", "usage": {}, "total_cost_usd": %s, "num_turns": 1, "duration_ms": 5}' % cost
        transcript.write_text(line + "\n", encoding="utf-8")
        assert parse_transcript(transcript).usage is None


@pytest.mark.parametrize("auth", ["api-key", "subscription"])
def test_only_allowlisted_variables_reach_the_child(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, auth: AuthMode
) -> None:
    for name in ("ANTHROPIC_BASE_URL", "CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_AUTH_TOKEN", "MCP_TIMEOUT"):
        monkeypatch.setenv(name, "parent-only")
    folders = _folders(tmp_path)
    (folders.config / ".credentials.json").write_text("{}", encoding="utf-8")
    assert _agent(tmp_path, "normal", auth).run(folders, "go", 20).exit_code == 0
    record = _record(tmp_path)
    expected = ["ANTHROPIC_API_KEY", "CLAUDE_CONFIG_DIR"] if auth == "api-key" else ["CLAUDE_CONFIG_DIR"]
    assert record["watched_names"] == expected
    assert record["path_set"] is True


@pytest.mark.skipif(sys.platform != "win32", reason="cmd.exe launchers exist only on Windows")
@pytest.mark.parametrize("char", ["%", "&", "^"])
def test_cmd_launcher_refuses_paths_cmd_exe_would_act_on(tmp_path: Path, char: str) -> None:
    folders = _folders(tmp_path, f"run{char}x")
    with pytest.raises(ValueError, match="cmd.exe"):
        _agent(tmp_path, "normal").run(folders, "go", 20)
    assert not (tmp_path / "fake" / "record.json").exists()


def test_the_run_gets_its_own_home_and_app_data_folders(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA"):
        monkeypatch.setenv(name, str(tmp_path / "real-profile"))
    folders = _folders(tmp_path)
    _agent(tmp_path, "normal").run(folders, "go", 20)
    profile = _record(tmp_path)["profile"]
    assert isinstance(profile, dict)
    inside = [
        profile[name]
        for name in (
            "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "DOTNET_CLI_HOME", "NUGET_PACKAGES", "TMPDIR",
            "PYTHONUSERBASE",  # a Store Python's user site is a fixed folder that only this variable moves
        )
    ]
    for value in inside:
        assert isinstance(value, str) and value
        assert Path(value).resolve().is_relative_to(folders.temp.resolve()), value
    assert "real-profile" not in json.dumps(profile)
    assert profile["HOME"] == profile["USERPROFILE"]
    assert profile["DOTNET_CLI_TELEMETRY_OPTOUT"] == "1"
    assert profile["DOTNET_NOLOGO"] == "1"
    for name in ("APPDATA", "LOCALAPPDATA"):
        assert Path(str(profile[name])).is_dir()
    if sys.platform == "win32":
        assert profile["HOMEDRIVE"] + profile["HOMEPATH"] == profile["HOME"]


def test_tool_folders_come_first_on_the_path(tmp_path: Path) -> None:
    tools = tmp_path / "tools"
    (tools / "b-1").mkdir(parents=True)
    (tools / "a-1").mkdir()
    executable = write_fake_claude(tmp_path / "fake", "normal")
    agent = ClaudeShellAgent(executable, MODEL, 1.5, "api-key", tools_dir=tools)
    agent.run(_folders(tmp_path), "go", 20)
    entries = str(_record(tmp_path)["path"]).split(os.pathsep)
    assert entries[:2] == [str(tools / "a-1"), str(tools / "b-1")]


def test_without_a_tools_folder_the_path_has_no_extra_entries(tmp_path: Path) -> None:
    tools = tmp_path / "tools"
    (tools / "a-1").mkdir(parents=True)
    executable = write_fake_claude(tmp_path / "fake", "normal")
    ClaudeShellAgent(executable, MODEL, 1.5, "api-key").run(_folders(tmp_path), "go", 20)
    assert str(tools / "a-1") not in str(_record(tmp_path)["path"]).split(os.pathsep)


def test_path_entries_inside_a_deny_path_are_dropped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    denied = tmp_path / "secret"
    inside = denied / "bin"
    other = tmp_path / "tools"
    inside.mkdir(parents=True)
    other.mkdir()
    monkeypatch.setenv("PATH", os.pathsep.join([str(inside), str(other), os.environ.get("PATH", "")]))
    executable = write_fake_claude(tmp_path / "fake", "normal")
    agent = ClaudeShellAgent(executable, MODEL, 1.5, "api-key", deny=(denied,))
    agent.run(_folders(tmp_path), "go", 20)
    entries = str(_record(tmp_path)["path"]).split(os.pathsep)
    assert str(inside) not in entries
    assert str(other) in entries


def test_no_installs_sets_the_package_managers_offline(tmp_path: Path) -> None:
    executable = write_fake_claude(tmp_path / "fake", "normal")
    ClaudeShellAgent(executable, MODEL, 1.5, "api-key", no_installs=True).run(_folders(tmp_path), "go", 20)
    offline = _record(tmp_path)["offline"]
    assert isinstance(offline, dict) and all(value for value in offline.values())


def test_without_no_installs_the_package_managers_are_untouched(tmp_path: Path) -> None:
    executable = write_fake_claude(tmp_path / "fake", "normal")
    ClaudeShellAgent(executable, MODEL, 1.5, "api-key").run(_folders(tmp_path), "go", 20)
    offline = _record(tmp_path)["offline"]
    assert isinstance(offline, dict) and not any(offline.values())


# --------------------------------------------------------------------------- #
# The rea-mcp and GhidraMCP agents: the shell agent plus exactly one MCP server
# --------------------------------------------------------------------------- #


def _config(folders: RunFolders) -> dict[str, object]:
    loaded: object = json.loads((folders.config / "mcp.json").read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    servers = loaded["mcpServers"]
    assert isinstance(servers, dict)
    return {str(key): value for key, value in servers.items()}


def test_the_rea_mcp_agent_gives_claude_one_server_confined_to_the_work_folder(tmp_path: Path) -> None:
    server = tmp_path / "venv" / "rea-mcp.exe"
    agent = ClaudeShellAgent(write_fake_claude(tmp_path / "fake", "normal"), MODEL, 1.5, "api-key", server=rea_mcp_server(server))
    assert (agent.name, agent.mcp_server) == ("rea-mcp", "rea")
    folders = _folders(tmp_path)
    assert agent.run(folders, "go", 20).exit_code == 0
    servers = _config(folders)
    assert list(servers) == ["rea"]
    entry = servers["rea"]
    assert isinstance(entry, dict)
    assert entry["command"] == str(server) and entry["args"] == []
    env = entry["env"]
    assert isinstance(env, dict)
    assert env["REA_ALLOWED_ROOTS"] == str(folders.work)
    assert Path(str(env["REA_LEDGER_DIR"])).parent == folders.temp
    assert env["REA_GHIDRA_HEADLESS"] == "on" and env["REA_AUTO_GRANT_MUTATE"] == "1"
    assert not any(name.startswith(("REA_PRIVILEGED", "REA_IDA", "REA_GHIDRA_URL")) for name in env)
    argv = _argv(tmp_path)
    assert argv[argv.index("--mcp-config") + 1] == str(folders.config / "mcp.json")
    assert "--strict-mcp-config" in argv
    assert argv[argv.index("--tools") + 1] == "Bash,Read,Write,Edit,Glob,Grep"
    assert not (folders.config / "empty-mcp.json").exists()


def test_the_ghidramcp_agent_runs_the_bridge_against_a_loopback_ghidra(tmp_path: Path) -> None:
    python, bridge = tmp_path / "python.exe", tmp_path / "bridge_mcp_ghidra.py"
    agent = ClaudeShellAgent(
        write_fake_claude(tmp_path / "fake", "normal"), MODEL, 1.5, "api-key",
        server=ghidramcp_server(python, bridge, "http://127.0.0.1:8080/"),
    )
    assert (agent.name, agent.mcp_server) == ("ghidramcp", "ghidra")
    folders = _folders(tmp_path)
    assert agent.run(folders, "go", 20).exit_code == 0
    entry = _config(folders)["ghidra"]
    assert isinstance(entry, dict)
    assert entry["command"] == str(python)
    assert entry["args"] == [str(bridge), "--ghidra-server", "http://127.0.0.1:8080/"]


@pytest.mark.parametrize("url", ["http://192.168.1.5:8080/", "https://127.0.0.1:8080/", "http://example.com/", "127.0.0.1:8080"])
def test_the_ghidramcp_agent_refuses_a_ghidra_that_is_not_on_this_machine(tmp_path: Path, url: str) -> None:
    with pytest.raises(ValueError, match="loopback"):
        ghidramcp_server(tmp_path / "python.exe", tmp_path / "bridge.py", url)


def test_the_shell_agent_still_has_no_server(tmp_path: Path) -> None:
    agent = _agent(tmp_path, "normal")
    assert (agent.name, agent.mcp_server) == ("shell", None)

def test_the_rea_mcp_agent_names_the_settings_its_server_runs_with(tmp_path: Path) -> None:
    server = rea_mcp_server(tmp_path / "rea-mcp.exe")
    agent = ClaudeShellAgent(write_fake_claude(tmp_path / "fake", "normal"), MODEL, 1.5, "api-key", server=server)
    assert agent.server_settings == tuple(sorted(server.env(_folders(tmp_path))))  # names only, kept in step with the env
    assert "REA_EXTRACT_DIR" in agent.server_settings  # the Phase 11 extractors are on
    plain = ClaudeShellAgent(write_fake_claude(tmp_path / "fake2", "normal"), MODEL, 1.5, "api-key")
    assert plain.server_settings == ()
