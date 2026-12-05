"""The runner: one folder per run, contamination checks, resume, spend cap, and no answers in public results."""

from __future__ import annotations

import json
import shutil
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

from rea_bench.agents.base import AgentRun, AuthError
from rea_bench.models import AnswerKey, AuthMode, FieldRule, RunRecord, TaskCard, Usage
from rea_bench.private import PrivateStore
from rea_bench.runner import SummaryError, build_prompt, load_summary, run_benchmark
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

    def __init__(self, behaviour: Behaviour, auth: AuthMode = "api-key") -> None:
        self.behaviour = behaviour
        self.auth: AuthMode = auth
        self.calls = 0
        self.prompts: list[str] = []

    def run(self, folders: RunFolders, prompt: str, timeout_s: int) -> AgentRun:
        self.calls += 1
        self.prompts.append(prompt)
        return self.behaviour(folders, prompt)


def _run(
    folders: RunFolders, lines: list[str], *, answer: str | None = None, tools: tuple[str, ...] = ("Bash",),
    servers: tuple[str, ...] = (), usage: Usage | None = None, timed_out: bool = False, stderr: str | None = None,
) -> AgentRun:
    transcript = folders.config / "transcript.jsonl"
    transcript.write_text("\n".join(lines) + "\n", encoding="utf-8")
    if answer is not None:
        (folders.work / "answer.json").write_text(answer, encoding="utf-8")
    if stderr is not None:
        (folders.config / "stderr.txt").write_text(stderr, encoding="utf-8")
    return AgentRun(
        transcript=transcript, usage=usage if usage is not None else _usage(), model="fake-model", tools=tools,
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

    def go(
        self, agent: FakeAgent, *, runs: int = 1, budget: float = 100.0, run_id: str = "r1",
        cards: list[TaskCard] | None = None, only: set[str] | None = None, unknown: float = 0.0,
    ) -> list[RunRecord]:
        return run_benchmark(
            self.card_list(cards), self.store, agent, self.run_root, run_id, runs, 60, budget, self.results, only,
            bench_root=self.bench, deny=self.deny, ceiling=self.tmp, unknown_cost_usd=unknown,
        )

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


def test_timed_out_run_is_still_scored_from_its_answer_file(setup: Setup) -> None:
    agent = FakeAgent(lambda f, p: _run(f, ["{}"], answer=_answer("solved", RIGHT), timed_out=True))
    record = setup.go(agent)[0]
    assert (record.timed_out, record.verdict) == (True, "solved")
    assert setup.go(FakeAgent(lambda f, p: _run(f, ["{}"], timed_out=True)), run_id="x")[0].verdict == "no_answer"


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
    [(("Bash", "mcp__rea__rea_query"), ()), (("Bash",), ("rea",)), (("Bash", "WebFetch"), ()), (("WebSearch",), ())],
)
def test_agent_with_mcp_or_web_tools_is_contaminated(setup: Setup, tools: tuple[str, ...], servers: tuple[str, ...]) -> None:
    agent = FakeAgent(lambda f, p: _run(f, ["{}"], answer=_answer("solved", RIGHT), tools=tools, servers=servers))
    assert setup.go(agent)[0].verdict == "contaminated"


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
        calls = 0

        def run(self, folders: RunFolders, prompt: str, timeout_s: int) -> AgentRun:
            self.calls += 1
            run = _run(folders, ["{}"], answer=_answer("solved", RIGHT))
            return AgentRun(run.transcript, None, None, run.tools, (), False, 0)

    agent = NoUsage()
    records = run_benchmark(
        [setup.card], setup.store, agent, setup.run_root, "r1", 5, 60, 1.0, setup.results,
        bench_root=setup.bench, deny=setup.deny, ceiling=setup.tmp, unknown_cost_usd=0.6,
    )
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
