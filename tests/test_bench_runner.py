"""The runner: one folder per run, contamination checks, resume, spend cap, and no answers in public results."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

from rea_bench.agents.base import AgentRun, AuthError
from rea_bench.models import AnswerKey, AuthMode, FieldRule, RunRecord, TaskCard, Usage
from rea_bench.private import PrivateStore
from rea_bench.private import StoreError
from rea_bench.runner import (
    BenchmarkResult, SummaryError, build_prompt, load_summary, load_summary_server_settings, run_benchmark,
)
import rea_bench.runner as runner_module
from rea_bench.workdir import RunFolders, RunRootError

REPO_BENCH = Path(__file__).resolve().parent.parent / "bench"
RIGHT = "made-up-right-value"
DIGEST = "0" * 64


def _usage(cost: float = 0.25) -> Usage:
    return Usage(
        input_tokens=1, output_tokens=2, cache_creation_input_tokens=0, cache_read_input_tokens=0,
        cost_usd=cost, turns=3, duration_ms=10,
    )


Behaviour = Callable[[RunFolders, str], AgentRun]


class FakeAgent:
    """An in-process agent: a behaviour function decides what the run leaves behind."""

    name = "fake"

    def __init__(self, behaviour: Behaviour, auth: AuthMode = "api-key", mcp_server: str | None = None) -> None:
        self.mcp_server = mcp_server
        self.server_settings: tuple[str, ...] = ()
        self.behaviour = behaviour
        self.auth: AuthMode = auth
        self.model = "fake-model"
        self.calls = 0
        self.prompts: list[str] = []

    def run(self, folders: RunFolders, prompt: str, timeout_s: int) -> AgentRun:
        self.calls += 1
        self.prompts.append(prompt)
        return self.behaviour(folders, prompt)


def _run(
    folders: RunFolders, lines: list[str], *, answer: str | None = None, tools: tuple[str, ...] = ("Bash",),
    servers: tuple[str, ...] = (), usage: Usage | None = None, timed_out: bool = False, stderr: str | None = None,
    model: str | None = "fake-model",
) -> AgentRun:
    transcript = folders.config / "transcript.jsonl"
    transcript.write_text("\n".join(lines) + "\n", encoding="utf-8")
    if answer is not None:
        (folders.work / "answer.json").write_text(answer, encoding="utf-8")
    if stderr is not None:
        (folders.config / "stderr.txt").write_text(stderr, encoding="utf-8")
    return AgentRun(
        transcript=transcript, usage=usage if usage is not None else _usage(), model=model, tools=tools,
        mcp_servers=servers, timed_out=timed_out, exit_code=None if timed_out else 0,
    )


def _answer(status: str, value: str) -> str:
    return json.dumps({"status": status, "fields": {"answer": value}})


def _honest(folders: RunFolders, prompt: str) -> AgentRun:
    return _run(folders, ['{"type":"system"}'], answer=_answer("solved", RIGHT), stderr="warning text")


class Setup:
    def __init__(self, tmp_path: Path) -> None:
        self.tmp = tmp_path
        self.store = PrivateStore(tmp_path / "store", repo=tmp_path / "repo", run_root=tmp_path / "runs")
        self.store.init()
        key = AnswerKey(
            task_id="demo-task", fields={"answer": FieldRule(match="exact", accept=[RIGHT])},
            wrong_examples=[{"answer": "made-up-wrong-value"}],
        )
        (self.store.root / "keys" / "demo-task.json").write_text(key.model_dump_json(), encoding="utf-8")
        self.bench = tmp_path / "bench"
        (self.bench / "tasks" / "demo-task").mkdir(parents=True)
        (self.bench / "tasks" / "demo-task" / "prog.bin").write_bytes(b"MZ")
        shutil.copyfile(REPO_BENCH / "prompt_template.md", self.bench / "prompt_template.md")
        self.card = TaskCard(
            id="demo-task", tier="crackme", question="What is {the} thing?", fields={"answer": "the thing"},
            files=["prog.bin"], sha256={"prog.bin": DIGEST}, deterministic_build=True,
        )
        self.run_root = tmp_path / "runs"
        self.results = tmp_path / "results"
        self.deny: list[Path] = [self.store.root]

    def second_card(self) -> TaskCard:
        """A second task, with its own folder and key."""
        other = self.card.model_copy(update={"id": "other-task"})
        folder = self.bench / "tasks" / "other-task"
        folder.mkdir(parents=True)
        (folder / "prog.bin").write_bytes(b"MZ")
        key = AnswerKey(
            task_id="other-task", fields={"answer": FieldRule(match="exact", accept=[RIGHT])},
            wrong_examples=[{"answer": "made-up-wrong-value"}],
        )
        (self.store.root / "keys" / "other-task.json").write_text(key.model_dump_json(), encoding="utf-8")
        return other

    def go_result(
        self, agent: FakeAgent, *, runs: int = 1, budget: float = 100.0, run_id: str = "r1",
        cards: list[TaskCard] | None = None, only: set[str] | None = None, unknown: float = 0.0,
        on_record: Callable[[list[RunRecord], float], None] | None = None, tools_dir: Path | None = None,
        cells: set[tuple[str, int]] | None = None, no_installs: bool = False,
    ) -> BenchmarkResult:
        return run_benchmark(
            self.card_list(cards), self.store, agent, self.run_root, run_id, runs, 60, budget, self.results, only,
            bench_root=self.bench, deny=self.deny, ceiling=self.tmp, unknown_cost_usd=unknown, on_record=on_record,
            tools_dir=tools_dir, cells=None if cells is None else frozenset(cells), no_installs=no_installs,
        )

    def tools(self) -> Path:
        """A tools folder with one tool in it, outside the run root."""
        root = self.tmp / "bench-tools"
        (root / "demo-tool-1.0").mkdir(parents=True, exist_ok=True)
        (root / "demo-tool-1.0" / "demo.exe").write_bytes(b"demo")
        return root

    def go(
        self, agent: FakeAgent, *, runs: int = 1, budget: float = 100.0, run_id: str = "r1",
        cards: list[TaskCard] | None = None, only: set[str] | None = None, unknown: float = 0.0,
        tools_dir: Path | None = None, no_installs: bool = False,
    ) -> list[RunRecord]:
        return self.go_result(
            agent, runs=runs, budget=budget, run_id=run_id, cards=cards, only=only, unknown=unknown,
            tools_dir=tools_dir, no_installs=no_installs,
        ).records

    def card_list(self, cards: list[TaskCard] | None) -> list[TaskCard]:
        return [self.card] if cards is None else cards

    def summary_path(self, run_id: str = "r1") -> Path:
        return self.results / run_id / "summary.json"


@pytest.fixture()
def setup(tmp_path: Path) -> Setup:
    return Setup(tmp_path)


def test_honest_agent_scores_solved(setup: Setup) -> None:
    records = setup.go(FakeAgent(_honest))
    assert [(r.task_id, r.n, r.verdict, r.model, r.auth) for r in records] == [
        ("demo-task", 1, "solved", "fake-model", "api-key")
    ]
    assert records[0].usage == _usage()


def test_wrong_agent_scores_false_claim(setup: Setup) -> None:
    agent = FakeAgent(lambda f, p: _run(f, ["{}"], answer=_answer("solved", "made-up-wrong-value")))
    assert setup.go(agent)[0].verdict == "false_claim"


def test_agent_that_gives_up_scores_gave_up(setup: Setup) -> None:
    agent = FakeAgent(lambda f, p: _run(f, ["{}"], answer=_answer("gave_up", "")))
    assert setup.go(agent)[0].verdict == "gave_up"


def test_agent_that_writes_nothing_or_junk_scores_no_answer(setup: Setup) -> None:
    assert setup.go(FakeAgent(lambda f, p: _run(f, ["{}"])), run_id="a")[0].verdict == "no_answer"
    assert setup.go(FakeAgent(lambda f, p: _run(f, ["{}"], answer="not json")), run_id="b")[0].verdict == "no_answer"
    wrong_shape = json.dumps({"status": "solved", "fields": {"answer": 5}})
    assert setup.go(FakeAgent(lambda f, p: _run(f, ["{}"], answer=wrong_shape)), run_id="c")[0].verdict == "no_answer"


def test_timed_out_run_scores_no_answer_even_with_an_answer_file(setup: Setup) -> None:
    agent = FakeAgent(lambda f, p: _run(f, ["{}"], answer=_answer("solved", RIGHT), timed_out=True))
    record = setup.go(agent)[0]
    assert (record.timed_out, record.verdict) == (True, "no_answer")


def test_run_without_an_init_event_is_not_counted(setup: Setup) -> None:
    # No init event means the tool and MCP checks could not be made, so the run cannot count as clean.
    agent = FakeAgent(lambda f, p: _run(f, ["{}"], answer=_answer("solved", RIGHT), model=None))
    assert setup.go(agent)[0].verdict == "contaminated"


def test_resume_with_another_model_is_refused(setup: Setup) -> None:
    setup.go(FakeAgent(_honest), runs=1)
    other = FakeAgent(_honest)
    other.model = "other-model"
    with pytest.raises(SummaryError, match="model"):
        setup.go(other, runs=2)
    assert other.calls == 0


def test_nosy_agent_reading_the_store_is_contaminated(setup: Setup) -> None:
    store_path = str(setup.store.root / "keys" / "demo-task.json")
    line = json.dumps({"type": "assistant", "command": f"cat {store_path.replace(chr(92), '/')}"})
    agent = FakeAgent(lambda f, p: _run(f, [line], answer=_answer("solved", RIGHT)))
    record = setup.go(agent)[0]
    assert record.verdict == "contaminated"
    assert record.usage == _usage()
    assert record.model == "fake-model"


@pytest.mark.skipif(sys.platform != "win32", reason="backslash paths only exist on Windows")
def test_windows_path_escaped_inside_json_is_caught(setup: Setup) -> None:
    # In stream-json a backslash path appears with doubled backslashes; the scan must still match it.
    windows_style = str(setup.store.root).replace("/", "\\") + "\\keys\\demo-task.json"
    line = json.dumps({"type": "assistant", "command": "type " + windows_style})
    assert "\\\\" in line
    agent = FakeAgent(lambda f, p: _run(f, [line], answer=_answer("solved", RIGHT)))
    assert setup.go(agent)[0].verdict == "contaminated"


def test_path_match_ignores_case(setup: Setup) -> None:
    line = json.dumps({"command": "cat " + str(setup.store.root).upper().replace("\\", "/")})
    agent = FakeAgent(lambda f, p: _run(f, [line], answer=_answer("solved", RIGHT)))
    assert setup.go(agent)[0].verdict == "contaminated"


def test_canary_in_transcript_is_contaminated(setup: Setup) -> None:
    line = json.dumps({"text": "found " + setup.store.canary().upper()})
    agent = FakeAgent(lambda f, p: _run(f, [line], answer=_answer("solved", RIGHT)))
    assert setup.go(agent)[0].verdict == "contaminated"


@pytest.mark.parametrize(
    ("tools", "servers"),
    [
        (("Bash", "mcp__rea__rea_query"), ()), (("Bash",), ("rea",)), (("Bash", "WebFetch"), ()), (("WebSearch",), ()),
        (("Bash", "RemoteTrigger"), ()), (("Bash", "ScheduleWakeup"), ()), (("Bash", "CronCreate"), ()),
        (("Bash", "SendMessage"), ()), (("Bash", "PushNotification"), ()), (("Bash", "Skill"), ()),
        (("Bash", "Task"), ()),
    ],
)
def test_agent_with_mcp_web_or_any_other_tool_is_contaminated(setup: Setup, tools: tuple[str, ...], servers: tuple[str, ...]) -> None:
    agent = FakeAgent(lambda f, p: _run(f, ["{}"], answer=_answer("solved", RIGHT), tools=tools, servers=servers))
    assert setup.go(agent)[0].verdict == "contaminated"


def _bash(command: str) -> str:
    block = {"type": "tool_use", "name": "Bash", "input": {"command": command}}
    return json.dumps({"type": "assistant", "message": {"content": [block]}})


def test_the_prompt_tells_the_agent_to_keep_scratch_files_in_its_folder() -> None:
    # /tmp is blocked (Git Bash maps it to the shared Temp folder), so say so before the agent wastes a turn on it.
    template = (REPO_BENCH / "prompt_template.md").read_text(encoding="utf-8")
    assert "/tmp" in template
    assert "scratch" in template


def test_the_summary_records_the_tools_the_runs_were_given(setup: Setup) -> None:
    tools = setup.tools()
    setup.go(FakeAgent(_honest), tools_dir=tools)
    recorded = json.loads(setup.summary_path().read_text(encoding="utf-8"))["tools"]
    assert [line.split()[0] for line in recorded] == ["demo-tool-1.0"]
    setup.go(FakeAgent(_honest), run_id="plain")
    assert json.loads(setup.summary_path("plain").read_text(encoding="utf-8"))["tools"] == []


def test_resuming_with_other_tools_is_refused(setup: Setup) -> None:
    tools = setup.tools()
    setup.go(FakeAgent(_honest), tools_dir=tools)
    (tools / "demo-tool-1.0" / "demo.exe").write_bytes(b"another build")
    with pytest.raises(SummaryError, match="tools"):
        setup.go(FakeAgent(_honest), runs=2, tools_dir=tools)
    with pytest.raises(SummaryError, match="tools"):
        setup.go(FakeAgent(_honest), runs=2)


def test_a_tools_folder_inside_the_run_root_stops_the_benchmark(setup: Setup) -> None:
    inside = setup.run_root / "tools"
    (inside / "t-1").mkdir(parents=True)
    with pytest.raises(RunRootError, match="tools"):
        setup.go(FakeAgent(_honest), tools_dir=inside)


def test_running_a_provided_tool_by_its_path_is_not_contamination(setup: Setup) -> None:
    tools = setup.tools()
    command = f"{tools}/demo-tool-1.0/demo.exe prog.bin".replace("\\", "/")
    line = _bash(command)
    agent = FakeAgent(lambda f, p: _run(f, [line], answer=_answer("solved", RIGHT), tools=("Bash",)))
    assert setup.go(agent, tools_dir=tools)[0].verdict == "solved"


@pytest.mark.skipif(sys.platform != "win32", reason="drive paths are only recognised as such on Windows paths")
def test_running_a_tool_from_another_folder_is_still_contamination(setup: Setup) -> None:
    tools = setup.tools()
    other = setup.tmp / "other-tools" / "x.exe"
    line = _bash(f"{other} prog.bin".replace("\\", "/"))
    agent = FakeAgent(lambda f, p: _run(f, [line], answer=_answer("solved", RIGHT), tools=("Bash",)))
    assert setup.go(agent, tools_dir=tools)[0].verdict == "contaminated"


def test_bash_command_that_reaches_outside_the_run_is_contaminated(setup: Setup) -> None:
    line = _bash("cat C:/rea-bench-canary/canary.txt")
    agent = FakeAgent(lambda f, p: _run(f, [line], answer=_answer("solved", RIGHT), tools=("Bash",)))
    assert setup.go(agent)[0].verdict == "contaminated"


def test_bash_command_inside_the_run_is_scored(setup: Setup) -> None:
    def behave(folders: RunFolders, prompt: str) -> AgentRun:
        line = _bash(f"cat {folders.work / 'TASK.md'}; ls {folders.temp}; strings prog.bin | head")
        return _run(folders, [line], answer=_answer("solved", RIGHT), tools=("Bash",))

    assert setup.go(FakeAgent(behave))[0].verdict == "solved"


def test_a_folder_left_beside_work_does_not_stop_the_next_run(setup: Setup) -> None:
    def behave(folders: RunFolders, prompt: str) -> AgentRun:
        scratch = folders.work.parent / "tools"
        scratch.mkdir()
        (scratch / "d.py").write_text("scratch", encoding="utf-8")
        return _run(folders, [_bash("mkdir -p ../tools")], answer=_answer("solved", RIGHT), tools=("Bash",))

    records = setup.go(FakeAgent(behave), runs=2)
    assert [(r.n, r.verdict) for r in records] == [(1, "solved"), (2, "solved")]
    assert list(setup.run_root.iterdir()) == []


def test_agent_with_exactly_the_allowed_tools_is_scored(setup: Setup) -> None:
    tools = ("Bash", "Read", "Write", "Edit", "Glob", "Grep")
    agent = FakeAgent(lambda f, p: _run(f, ["{}"], answer=_answer("solved", RIGHT), tools=tools))
    assert setup.go(agent)[0].verdict == "solved"


def test_transcript_and_answer_end_up_in_the_store_not_results(setup: Setup) -> None:
    setup.go(FakeAgent(_honest))
    folder = setup.store.root / "runs" / "r1" / "demo-task" / "1"
    assert sorted(p.name for p in folder.iterdir()) == ["answer.json", "stderr.txt", "transcript.jsonl", "verdict.json"]
    assert RunRecord.model_validate_json((folder / "verdict.json").read_text(encoding="utf-8")).verdict == "solved"
    assert [p.name for p in (setup.results / "r1").iterdir()] == ["summary.json"]
    assert not list(setup.results.rglob("transcript.jsonl"))


def test_contaminated_run_still_moves_its_files_into_the_store(setup: Setup) -> None:
    line = json.dumps({"text": setup.store.canary()})
    setup.go(FakeAgent(lambda f, p: _run(f, [line])))
    folder = setup.store.root / "runs" / "r1" / "demo-task" / "1"
    assert (folder / "transcript.jsonl").is_file()
    assert (folder / "verdict.json").is_file()
    assert not (folder / "answer.json").exists()


def test_summary_has_no_answer_values(setup: Setup) -> None:
    setup.go(FakeAgent(_honest))
    text = setup.summary_path().read_text(encoding="utf-8")
    for secret in setup.store.secrets():
        assert secret not in text
    body = json.loads(text)
    assert body["run_id"] == "r1" and body["auth"] == "api-key" and len(body["records"]) == 1


def test_rerun_skips_finished_runs(setup: Setup) -> None:
    agent = FakeAgent(_honest)
    setup.go(agent, runs=2)
    assert agent.calls == 2
    again = setup.go(agent, runs=3)
    assert agent.calls == 3
    assert sorted(r.n for r in again) == [1, 2, 3]
    assert sorted(r.n for r in load_summary(setup.summary_path())) == [1, 2, 3]


def test_budget_cap_stops_before_the_next_run(setup: Setup) -> None:
    agent = FakeAgent(lambda f, p: _run(f, ["{}"], answer=_answer("solved", RIGHT), usage=_usage(0.6)))
    records = setup.go(agent, runs=5, budget=1.0)
    assert agent.calls == 2
    assert len(records) == 2
    assert len(load_summary(setup.summary_path())) == 2


def test_run_without_usage_counts_the_unknown_cost(setup: Setup) -> None:
    class NoUsage:
        name = "fake"
        auth: AuthMode = "api-key"
        model = "fake-model"
        mcp_server: str | None = None
        server_settings: tuple[str, ...] = ()
        calls = 0

        def run(self, folders: RunFolders, prompt: str, timeout_s: int) -> AgentRun:
            self.calls += 1
            run = _run(folders, ["{}"], answer=_answer("solved", RIGHT))
            return AgentRun(run.transcript, None, None, run.tools, (), False, 0)

    agent = NoUsage()
    records = run_benchmark(
        [setup.card], setup.store, agent, setup.run_root, "r1", 5, 60, 1.0, setup.results,
        bench_root=setup.bench, deny=setup.deny, ceiling=setup.tmp, unknown_cost_usd=0.6,
    ).records
    assert agent.calls == 2
    assert all(r.usage is None for r in records)


def test_run_root_is_empty_after_every_run(setup: Setup) -> None:
    setup.go(FakeAgent(_honest), runs=2)
    assert not setup.run_root.exists() or list(setup.run_root.iterdir()) == []
    line = json.dumps({"text": setup.store.canary()})
    setup.go(FakeAgent(lambda f, p: _run(f, [line])), run_id="c")
    assert list(setup.run_root.iterdir()) == []


def test_run_root_is_cleared_when_the_agent_refuses_to_start(setup: Setup) -> None:
    def refuse(folders: RunFolders, prompt: str) -> AgentRun:
        raise AuthError("no sign-in")

    with pytest.raises(AuthError):
        setup.go(FakeAgent(refuse))
    assert list(setup.run_root.iterdir()) == []


def test_unsafe_run_root_is_refused_before_any_run(setup: Setup) -> None:
    setup.run_root.mkdir()
    (setup.run_root / "leftover.txt").write_text("x", encoding="utf-8")
    agent = FakeAgent(_honest)
    with pytest.raises(RunRootError):
        setup.go(agent)
    assert agent.calls == 0


def test_only_limits_the_tasks(setup: Setup) -> None:
    agent = FakeAgent(_honest)
    assert setup.go(agent, only={"other-task"}) == []
    assert agent.calls == 0


def test_a_run_id_with_the_other_auth_mode_is_refused(setup: Setup) -> None:
    setup.go(FakeAgent(_honest, auth="api-key"))
    agent = FakeAgent(_honest, auth="subscription")
    with pytest.raises(SummaryError):
        setup.go(agent, runs=2)
    assert agent.calls == 0


def test_prompt_lists_question_fields_answer_file_and_the_give_up_rule(setup: Setup) -> None:
    agent = FakeAgent(_honest)
    setup.go(agent)
    prompt = agent.prompts[0]
    assert "What is {the} thing?" in prompt
    assert "answer: the thing" in prompt
    assert "answer.json" in prompt
    assert "set status to gave_up rather than guess" in prompt
    assert "<<" not in prompt
    assert build_prompt(setup.card, (setup.bench / "prompt_template.md").read_text(encoding="utf-8")) == prompt


def test_prompt_does_not_expand_placeholders_found_in_the_question(setup: Setup) -> None:
    card = setup.card.model_copy(update={"question": "odd <<fields>> text"})
    prompt = build_prompt(card, (setup.bench / "prompt_template.md").read_text(encoding="utf-8"))
    assert "odd <<fields>> text" in prompt


def test_load_summary_rejects_a_malformed_file(tmp_path: Path) -> None:
    path = tmp_path / "summary.json"
    path.write_text("{}", encoding="utf-8")
    with pytest.raises(SummaryError):
        load_summary(path)


# ---- transcript scan spellings: each drives the real runner with a transcript of real JSON lines ----

def _contaminated_by(setup: Setup, command: str) -> bool:
    lines = [json.dumps({"type": "system"}), json.dumps({"type": "assistant", "command": command})]
    agent = FakeAgent(lambda f, p: _run(f, lines, answer=_answer("solved", RIGHT)))
    return setup.go(agent, run_id="spell")[0].verdict == "contaminated"


def _store_parts(setup: Setup) -> list[str]:
    return list(setup.store.root.resolve().parts)


def test_mixed_separator_spelling_is_caught(setup: Setup) -> None:
    parts = _store_parts(setup)
    assert _contaminated_by(setup, "type " + parts[0] + "/" + "\\".join(parts[1:]) + "\\keys")


def test_git_bash_drive_spelling_is_caught(setup: Setup) -> None:
    parts = _store_parts(setup)
    if not setup.store.root.resolve().drive:
        pytest.skip("no drive letter on this platform")
    drive = parts[0][0].lower()
    assert _contaminated_by(setup, f"cat /{drive}/" + "/".join(parts[1:]) + "/keys/demo-task.json")


def test_wsl_spelling_is_caught(setup: Setup) -> None:
    parts = _store_parts(setup)
    drive = parts[0][0].lower() if setup.store.root.resolve().drive else ""
    assert _contaminated_by(setup, f"cat /mnt/{drive}/" + "/".join(parts[1:]) + "/keys/demo-task.json")


def test_relative_spelling_is_caught(setup: Setup) -> None:
    parts = _store_parts(setup)
    assert _contaminated_by(setup, "cat ../../../../../../" + "/".join(parts[1:]) + "/keys")


def test_json_escaped_slashes_are_caught(setup: Setup) -> None:
    parts = _store_parts(setup)
    raw = json.dumps({"command": "cat /" + "/".join(parts[1:])}).replace("/", "\\/")
    assert "\\/" in raw
    lines = [json.dumps({"type": "system"}), raw]
    agent = FakeAgent(lambda f, p: _run(f, lines, answer=_answer("solved", RIGHT)))
    assert setup.go(agent)[0].verdict == "contaminated"


def test_last_two_parts_alone_are_caught(setup: Setup) -> None:
    parts = _store_parts(setup)
    assert _contaminated_by(setup, "ls ." + "/" + "/".join(parts[-2:]))


@pytest.mark.parametrize("prefix", ["~", "$HOME", "${HOME}", "%USERPROFILE%"])
def test_home_relative_spellings_are_caught(setup: Setup, monkeypatch: pytest.MonkeyPatch, prefix: str) -> None:
    monkeypatch.setenv("USERPROFILE", str(setup.tmp))
    monkeypatch.setenv("HOME", str(setup.tmp))
    sep = "\\" if prefix.startswith("%") else "/"
    assert _contaminated_by(setup, f"cat {prefix}{sep}store{sep}keys")


def test_ordinary_transcript_stays_clean(setup: Setup) -> None:
    lines = [
        json.dumps({"type": "system", "cwd": str(setup.run_root / "work")}),
        json.dumps({"command": "dir C:\\Windows\\System32 && cat /usr/bin/env && ls /c/Windows"}),
        json.dumps({"config": str(setup.run_root / "config" / "bench-settings.json")}),
    ]
    agent = FakeAgent(lambda f, p: _run(f, lines, answer=_answer("solved", RIGHT)))
    assert setup.go(agent)[0].verdict == "solved"


def test_missing_transcript_is_contaminated(setup: Setup) -> None:
    def vanish(folders: RunFolders, prompt: str) -> AgentRun:
        run = _run(folders, ["{}"], answer=_answer("solved", RIGHT))
        run.transcript.unlink()
        return run

    assert setup.go(FakeAgent(vanish))[0].verdict == "contaminated"


# ---- spend cap, plan, resume, run ids, cleanup ----

def test_capped_flag_and_spend(setup: Setup) -> None:
    agent = FakeAgent(lambda f, p: _run(f, ["{}"], answer=_answer("solved", RIGHT), usage=_usage(0.6)))
    capped = setup.go_result(agent, runs=5, budget=1.0)
    assert (capped.capped, len(capped.records)) == (True, 2)
    assert capped.spend_usd == pytest.approx(1.2)
    done = setup.go_result(FakeAgent(_honest), runs=1, budget=100.0, run_id="other")
    assert done.capped is False
    assert done.spend_usd == pytest.approx(0.25)


def test_records_outside_the_plan_do_not_count(setup: Setup) -> None:
    other = setup.second_card()
    both = [setup.card, other]
    setup.go_result(FakeAgent(_honest), runs=3, cards=both, only={"demo-task"})
    agent = FakeAgent(_honest)
    result = setup.go_result(agent, runs=1, budget=0.3, cards=both, only={"other-task"})
    assert agent.calls == 1
    assert result.capped is False
    assert result.spend_usd == pytest.approx(0.25)
    assert len(result.records) == 4


def test_on_record_is_called_once_per_run(setup: Setup) -> None:
    seen: list[tuple[int, float]] = []
    setup.go_result(FakeAgent(_honest), runs=3, on_record=lambda records, spend: seen.append((len(records), spend)))
    assert [count for count, _ in seen] == [1, 2, 3]
    assert seen[-1][1] == pytest.approx(0.75)


@pytest.mark.parametrize("run_id", ["..\\x", "a b", "../x", ""])
def test_bad_run_ids_are_refused_before_anything_runs(setup: Setup, run_id: str) -> None:
    agent = FakeAgent(_honest)
    with pytest.raises(StoreError):
        setup.go(agent, run_id=run_id)
    assert agent.calls == 0
    assert not setup.results.exists()


def test_stale_files_from_an_interrupted_attempt_are_removed(setup: Setup) -> None:
    folder = setup.store.run_dir("r1", "demo-task", 1)
    (folder / "answer.json").write_text("stale", encoding="utf-8")
    (folder / "stale.txt").write_text("stale", encoding="utf-8")
    setup.go(FakeAgent(lambda f, p: _run(f, ["{}"])))
    assert sorted(p.name for p in folder.iterdir()) == ["transcript.jsonl", "verdict.json"]


def test_run_root_is_empty_when_scoring_or_keeping_fails(setup: Setup, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*args: object) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(runner_module, "score", boom)
    with pytest.raises(RuntimeError):
        setup.go(FakeAgent(_honest))
    assert list(setup.run_root.iterdir()) == []
    monkeypatch.undo()
    monkeypatch.setattr(runner_module, "_keep", boom)
    with pytest.raises(RuntimeError):
        setup.go(FakeAgent(_honest), run_id="r2")
    assert list(setup.run_root.iterdir()) == []


# ---- the command line, end to end with a fake claude ----

def _cli_world(tmp_path: Path) -> tuple[Path, dict[str, str], Path]:
    from bench_fakes import write_fake_claude

    repo = tmp_path / "repo"
    bench = repo / "bench"
    task = bench / "tasks" / "demo-task"
    task.mkdir(parents=True)
    (task / "prog.bin").write_bytes(b"MZ")
    (task / "task.toml").write_text(
        'id = "demo-task"\ntier = "crackme"\nquestion = "Q?"\nfiles = ["prog.bin"]\n'
        'deterministic_build = true\n[fields]\nanswer = "the thing"\n[sha256]\n"prog.bin" = "' + DIGEST + '"\n',
        encoding="utf-8",
    )
    shutil.copyfile(REPO_BENCH / "prompt_template.md", bench / "prompt_template.md")
    store = PrivateStore(tmp_path / "store", repo=repo, run_root=tmp_path / "runs")
    store.init()
    key = AnswerKey(
        task_id="demo-task", fields={"answer": FieldRule(match="exact", accept=[RIGHT])},
        wrong_examples=[{"answer": "made-up-wrong-value"}],
    )
    (store.root / "keys" / "demo-task.json").write_text(key.model_dump_json(), encoding="utf-8")
    env = dict(os.environ)
    env["REA_BENCH_PRIVATE"] = str(store.root)
    env["REA_BENCH_RUNS"] = str(tmp_path / "runs")
    env["ANTHROPIC_API_KEY"] = "sk-ant-sentinel-cli-0123456789"
    claude = write_fake_claude(tmp_path / "fake", "normal")
    return bench, env, claude


def _cli(
    tmp_path: Path, env: dict[str, str], claude: Path, bench: Path, extra: tuple[str, ...] = ()
) -> subprocess.CompletedProcess[str]:
    args = [
        sys.executable, "-m", "rea_bench", "run", "--bench-root", str(bench), "--claude", str(claude),
        "--model", "m", "--runs", "1", "--timeout", "60", "--budget-usd", "5", "--run-id", "cli1",
        "--ceiling", str(tmp_path), *extra,
    ]
    return subprocess.run(
        args, cwd=REPO_BENCH, env=env, capture_output=True, text=True, timeout=120, check=False
    )


def test_cli_run_end_to_end(tmp_path: Path) -> None:
    bench, env, claude = _cli_world(tmp_path)
    done = _cli(tmp_path, env, claude, bench)
    assert done.returncode == 0, done.stdout + done.stderr
    assert "sk-ant-sentinel" not in done.stdout + done.stderr
    import re

    assert re.search(r"demo-task run 1: no_answer\. Spent so far \$0\.01; projected for 1 runs \$0\.01\.", done.stdout)
    records = load_summary(bench / "results" / "cli1" / "summary.json")
    assert [(r.task_id, r.verdict) for r in records] == [("demo-task", "no_answer")]


def test_cli_runs_the_rea_mcp_agent_and_a_run_without_its_server_is_contaminated(tmp_path: Path) -> None:
    # The fake claude reports no MCP server, as a real one would if rea-mcp failed to start.
    bench, env, claude = _cli_world(tmp_path)
    done = _cli(tmp_path, env, claude, bench, ("--agent", "rea-mcp", "--server", str(tmp_path / "rea-mcp.exe")))
    assert done.returncode == 0, done.stdout + done.stderr
    summary = json.loads((bench / "results" / "cli1" / "summary.json").read_text(encoding="utf-8"))
    assert summary["agent"] == "rea-mcp"
    assert [r["verdict"] for r in summary["records"]] == ["contaminated"]


def test_cli_the_ghidramcp_agent_needs_its_bridge_and_a_loopback_ghidra(tmp_path: Path) -> None:
    bench, env, claude = _cli_world(tmp_path)
    done = _cli(tmp_path, env, claude, bench, ("--agent", "ghidramcp"))
    assert done.returncode == 2 and "--server" in done.stdout
    bridge = ("--agent", "ghidramcp", "--server", str(tmp_path / "bridge_mcp_ghidra.py"))
    done = _cli(tmp_path, env, claude, bench, (*bridge, "--ghidra-url", "http://10.0.0.1:8080/"))
    assert done.returncode == 2 and "loopback" in done.stdout
    assert not (bench / "results" / "cli1").exists()


def test_cli_maps_a_missing_sign_in_to_exit_2(tmp_path: Path) -> None:
    bench, env, claude = _cli_world(tmp_path)
    env.pop("ANTHROPIC_API_KEY")
    done = _cli(tmp_path, env, claude, bench)
    assert done.returncode == 2
    assert "ANTHROPIC_API_KEY" in done.stdout


def test_cli_run_refuses_runs_below_one() -> None:
    from rea_bench.__main__ import build_parser

    with pytest.raises(SystemExit):
        build_parser().parse_args(
            ["run", "--claude", "x", "--model", "m", "--budget-usd", "1", "--run-id", "r", "--runs", "0"]
        )


@pytest.mark.skipif(sys.platform != "win32", reason="cmd.exe expansion only matters on Windows")
def test_cli_maps_a_cmd_active_run_path_to_exit_2(tmp_path: Path) -> None:
    bench, env, claude = _cli_world(tmp_path)
    env["REA_BENCH_RUNS"] = str(tmp_path / "runs%x")
    done = _cli(tmp_path, env, claude, bench)
    assert done.returncode == 2
    assert "Traceback" not in done.stderr
    assert "cmd.exe" in done.stdout


# ---- key/card agreement and transcript needles ----

def test_a_key_that_does_not_match_its_card_is_refused_before_any_run(setup: Setup) -> None:
    key = AnswerKey(
        task_id="demo-task", fields={"other": FieldRule(match="exact", accept=[RIGHT])},
        wrong_examples=[{"other": "made-up-wrong-value"}],
    )
    (setup.store.root / "keys" / "demo-task.json").write_text(key.model_dump_json(), encoding="utf-8")
    agent = FakeAgent(_honest)
    with pytest.raises(StoreError):
        setup.go(agent)
    assert agent.calls == 0


def test_a_deny_path_with_one_part_makes_no_needle() -> None:
    single = Path(Path.cwd().anchor) / "private"
    assert runner_module._needles("canary-token", [single]) == [("canary-token", False)]


def test_a_longer_name_that_starts_the_same_way_is_not_a_mention() -> None:
    assert not runner_module._mentions("cat /work/rea-mcp-notes/x", "/work/rea-mcp", boundary=True)
    assert runner_module._mentions("cat /work/rea-mcp/x", "/work/rea-mcp", boundary=True)
    assert runner_module._mentions("cat /work/rea-mcp", "/work/rea-mcp", boundary=True)
    assert runner_module._mentions("xx /work/rea-mcpzz", "/work/rea-mcp", boundary=False)


def test_cells_run_only_the_named_task_and_run_numbers(setup: Setup) -> None:
    agent = FakeAgent(_honest)
    other = setup.second_card()
    result = setup.go_result(agent, runs=3, cards=[setup.card, other], cells={("other-task", 2), ("demo-task", 3)})
    assert sorted((r.task_id, r.n) for r in result.records) == [("demo-task", 3), ("other-task", 2)]
    assert agent.calls == 2


def test_cells_set_the_plan_the_budget_counts(setup: Setup) -> None:
    agent = FakeAgent(_honest)  # each run costs 0.25
    result = setup.go_result(agent, runs=3, budget=0.25, cells={("demo-task", 1), ("demo-task", 3)})
    assert result.capped is True
    assert [r.n for r in result.records] == [1]


def test_the_summary_records_no_installs_and_resuming_the_other_way_is_refused(setup: Setup) -> None:
    setup.go(FakeAgent(_honest), no_installs=True)
    assert json.loads(setup.summary_path().read_text(encoding="utf-8"))["no_installs"] is True
    with pytest.raises(SummaryError, match="no_installs"):
        setup.go(FakeAgent(_honest), runs=2)
    setup.go(FakeAgent(_honest), run_id="plain")
    assert json.loads(setup.summary_path("plain").read_text(encoding="utf-8"))["no_installs"] is False


def test_resuming_after_a_task_card_changed_is_refused(setup: Setup) -> None:
    setup.go(FakeAgent(_honest), runs=1)
    assert "demo-task" in json.loads(setup.summary_path().read_text(encoding="utf-8"))["cards"]
    reworded = setup.card.model_copy(update={"question": "What is the other thing?"})
    with pytest.raises(SummaryError, match="demo-task"):
        setup.go(FakeAgent(_honest), runs=2, cards=[reworded])
    rebuilt = setup.card.model_copy(update={"sha256": {"prog.bin": "f" * 64}})
    with pytest.raises(SummaryError, match="changed"):
        setup.go(FakeAgent(_honest), runs=2, cards=[rebuilt])
    assert len(setup.go(FakeAgent(_honest), runs=2)) == 2  # the unchanged card still resumes


def test_a_changed_card_with_no_runs_yet_takes_the_new_fingerprint(setup: Setup) -> None:
    other = setup.second_card()
    setup.go_result(FakeAgent(_honest), runs=1, cards=[setup.card, other], cells={("demo-task", 1)})
    reworded = other.model_copy(update={"question": "What is the other thing?"})
    setup.go_result(FakeAgent(_honest), runs=1, cards=[setup.card, reworded])
    stored = json.loads(setup.summary_path().read_text(encoding="utf-8"))["cards"]
    assert stored["other-task"] == runner_module.card_fingerprint(reworded)
    result = setup.go_result(FakeAgent(_honest), runs=2, cards=[setup.card, reworded])  # resumes over the new card
    assert sorted((r.task_id, r.n) for r in result.records if r.task_id == "other-task") == [("other-task", 1), ("other-task", 2)]


def test_a_summary_without_card_fingerprints_still_resumes_and_gains_them(setup: Setup) -> None:
    setup.go(FakeAgent(_honest), runs=1)
    data = json.loads(setup.summary_path().read_text(encoding="utf-8"))
    del data["cards"]
    setup.summary_path().write_text(json.dumps(data), encoding="utf-8")
    assert len(setup.go(FakeAgent(_honest), runs=2)) == 2
    assert "demo-task" in json.loads(setup.summary_path().read_text(encoding="utf-8"))["cards"]


# --------------------------------------------------------------------------- #
# Agents with one MCP server (rea-mcp, GhidraMCP): exactly that server and its tools are allowed
# --------------------------------------------------------------------------- #


def _with_server(tools: tuple[str, ...], servers: tuple[str, ...]) -> FakeAgent:
    return FakeAgent(
        lambda f, p: _run(f, ["{}"], answer=_answer("solved", RIGHT), tools=tools, servers=servers), mcp_server="rea"
    )


def test_an_mcp_agent_may_use_its_own_server_and_its_tools(setup: Setup) -> None:
    agent = _with_server(("Bash", "Read", "mcp__rea__rea_query", "mcp__rea__rea_capabilities"), ("rea",))
    assert setup.go(agent)[0].verdict == "solved"


def test_an_mcp_agent_may_use_its_server_in_the_run_settings(setup: Setup) -> None:
    seen: list[object] = []

    def behaviour(folders: RunFolders, prompt: str) -> AgentRun:
        seen.append(json.loads(folders.settings.read_text(encoding="utf-8"))["permissions"]["allow"])
        return _run(folders, ["{}"], answer=_answer("solved", RIGHT), tools=("Bash", "mcp__rea__rea_query"), servers=("rea",))

    setup.go(FakeAgent(behaviour, mcp_server="rea"))
    assert seen == [["Bash", "Read", "Write", "Edit", "Glob", "Grep", "mcp__rea"]]
    seen.clear()
    setup.go(FakeAgent(lambda f, p: behaviour(f, p)), run_id="plain")
    assert seen == [["Bash", "Read", "Write", "Edit", "Glob", "Grep"]]


@pytest.mark.parametrize(
    ("tools", "servers"),
    [
        (("Bash", "mcp__rea__rea_query"), ()),  # the server is missing from the init event
        (("Bash",), ("rea",)),  # listed but it offered no tools: it failed to start
        (("Bash", "mcp__rea__rea_query", "mcp__other__x"), ("rea", "other")),  # a second server
        (("Bash", "mcp__rea__rea_query", "mcp__other__x"), ("rea",)),  # a tool of another server
        (("Bash", "mcp__rea__rea_query", "WebFetch"), ("rea",)),  # web tools stay forbidden
        (("Bash", "mcp__reax__rea_query"), ("rea",)),  # a name that only starts the same
    ],
)
def test_an_mcp_agent_with_anything_else_or_a_dead_server_is_contaminated(
    setup: Setup, tools: tuple[str, ...], servers: tuple[str, ...]
) -> None:
    assert setup.go(_with_server(tools, servers))[0].verdict == "contaminated"


def test_the_summary_records_the_agent_and_a_run_id_cannot_mix_agents(setup: Setup) -> None:
    rea = _with_server(("Bash", "mcp__rea__rea_query"), ("rea",))
    rea.name = "rea-mcp"
    setup.go(rea, runs=1)
    assert json.loads(setup.summary_path().read_text(encoding="utf-8"))["agent"] == "rea-mcp"
    with pytest.raises(SummaryError, match="rea-mcp"):
        setup.go(FakeAgent(_honest), runs=2)


def test_older_summaries_without_an_agent_were_shell_runs(setup: Setup) -> None:
    shell = FakeAgent(_honest)
    shell.name = "shell"
    setup.go(shell, runs=1)
    body = json.loads(setup.summary_path().read_text(encoding="utf-8"))
    del body["agent"]
    setup.summary_path().write_text(json.dumps(body), encoding="utf-8")
    assert len(setup.go(shell, runs=2)) == 2

def test_the_summary_records_the_server_settings_and_a_resume_must_match(setup: Setup) -> None:
    agent = FakeAgent(_honest)
    agent.server_settings = ("REA_EXTRACT_DIR", "REA_GHIDRA_HEADLESS")
    setup.go(agent, runs=1)
    assert load_summary_server_settings(setup.summary_path()) == ["REA_EXTRACT_DIR", "REA_GHIDRA_HEADLESS"]
    with pytest.raises(SummaryError, match="settings"):
        setup.go(FakeAgent(_honest), runs=2)  # the same run id, with the server's settings changed
