"""Run every task N times against an agent, catch contaminated runs, and keep answers out of public results."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from pydantic import BaseModel, ConfigDict, ValidationError

from rea_bench.agents.base import Agent, AgentRun
from rea_bench.checker import score
from rea_bench.models import AgentAnswer, AuthMode, RunRecord, TaskCard, VerdictKind
from rea_bench.outside import transcript_leaves_folder
from rea_bench.private import PrivateStore, StoreError, check_run_id
from rea_bench.tasks import CardError, check_key_matches_card
from rea_bench.toolsdir import check_tools_dir, describe_tools
from rea_bench.workdir import ALLOWED_TOOLS, NO_INSTALL_RULES, RunFolders, RunRootError, check_run_root, clear_run_root, prepare_run

SUMMARY_NAME = "summary.json"
ANSWER_NAME = "answer.json"
TEMPLATE_NAME = "prompt_template.md"
_PLACEHOLDER = re.compile(r"<<(question|fields)>>")


@dataclass(frozen=True)
class BenchmarkResult:
    """What run_benchmark returns: every record of the run id, whether the spend cap stopped it, and the plan's spend."""

    records: list[RunRecord]
    capped: bool
    spend_usd: float


class SummaryError(RuntimeError):
    """summary.json is unreadable, or belongs to a run made with the other sign-in mode."""


class _Summary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str
    agent: str = "shell"  # which agent made the runs; summaries written before it was recorded hold shell runs
    auth: AuthMode
    model: str | None = None  # the model asked for; None in summaries written before it was recorded
    tools: list[str] = []  # the tools the runs were given (name and fingerprint); empty when none were
    server_settings: list[str] = []  # names of the settings the agent's MCP server ran with; empty in older summaries
    no_installs: bool = False  # installs and downloads were denied to the runs
    cards: dict[str, str] = {}  # task id -> fingerprint of the card the runs saw (question, files, hashes); empty in older summaries
    records: list[RunRecord]


def build_prompt(card: TaskCard, template: str) -> str:
    """The template filled with the card's question and field list (one pass, so text in a question stays as it is)."""
    fields = "\n".join(f"- {name}: {description}" for name, description in card.fields.items())
    values = {"question": card.question, "fields": fields}
    return _PLACEHOLDER.sub(lambda match: values[match.group(1)], template)


def card_fingerprint(card: TaskCard) -> str:
    """A short hash of everything in a card (question, fields, file list and file hashes), so a task that was
    rebuilt or reworded under the same id is not mistaken for the one an earlier run saw."""
    return hashlib.sha256(card.model_dump_json().encode("utf-8")).hexdigest()[:16]


def _read_summary(path: Path) -> _Summary:
    try:
        return _Summary.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValidationError) as error:
        raise SummaryError(f"{path} is not a readable summary") from error


def load_summary(path: Path) -> list[RunRecord]:
    """The run records in a summary.json."""
    return _read_summary(path).records


def load_summary_auth(path: Path) -> AuthMode:
    """The sign-in mode a summary.json was made with."""
    return _read_summary(path).auth


def load_summary_model(path: Path) -> str | None:
    """The model a summary.json was made with; None in summaries written before it was recorded."""
    return _read_summary(path).model


def load_summary_agent(path: Path) -> str:
    """The agent a summary.json's runs used; "shell" in summaries written before it was recorded."""
    return _read_summary(path).agent


def load_summary_server_settings(path: Path) -> list[str]:
    """The names of the settings the agent's MCP server ran with (for rea-mcp, which extra tools were on); empty when none."""
    return _read_summary(path).server_settings


def load_summary_tools(path: Path) -> list[str]:
    """The tools folder entries (name and fingerprint) a summary.json's runs were given; empty when none."""
    return _read_summary(path).tools


def _write_summary(path: Path, summary: _Summary) -> None:
    """Write the summary to a temporary file in the same folder, then swap it in."""
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temp_name = tempfile.mkstemp(dir=path.parent, prefix=".summary-", suffix=".tmp")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(summary.model_dump_json(indent=2))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_name, path)
    except BaseException:
        Path(temp_name).unlink(missing_ok=True)
        raise


def _squash(text: str) -> str:
    """Lower-case, with every run of backslashes and slashes turned into one slash (JSON escapes included)."""
    return re.sub(r"[\\/]+", "/", text.lower())


def _parts(path: Path) -> list[str]:
    resolved = path.resolve()
    parts = list(resolved.parts)
    return parts[1:] if resolved.anchor else parts


def _needles(canary: str, deny: list[Path]) -> list[tuple[str, bool]]:
    """What must never appear in a transcript, in squashed form: the canary (plain substring), and for each
    forbidden path its path without the drive, its last two parts, and (under the home folder) the home-relative
    spellings. Path needles are matched on a path boundary, so a longer name that merely starts the same way does
    not count; a path with fewer than two parts is skipped because its needle would be a bare word."""
    found: list[tuple[str, bool]] = [(_squash(canary), False)]
    home = _parts(Path.home())
    for path in deny:
        parts = _parts(path)
        if len(parts) < 2:
            continue
        spellings = ["/" + "/".join(parts), "/".join(parts[-2:])]
        lowered = [part.lower() for part in parts]
        if len(parts) > len(home) and lowered[: len(home)] == [part.lower() for part in home]:
            rest = "/".join(parts[len(home):])
            spellings.extend(f"{prefix}/{rest}" for prefix in ("~", "$home", "${home}", "%userprofile%"))
        found.extend((_squash(item), True) for item in spellings if item)
    return list(dict.fromkeys(found))


def _carries_forbidden_tools(run: AgentRun, server: str | None) -> bool:
    """True when the run had a tool outside ALLOWED_TOOLS (web, scheduling, messaging, skills...) or an MCP server
    other than the agent's own. An agent given a server must also show it started: listed, with tools of its own."""
    if server is None:
        return bool(run.mcp_servers) or any(tool not in ALLOWED_TOOLS for tool in run.tools)
    prefix = f"mcp__{server}__"
    if run.mcp_servers != (server,) or not any(tool.startswith(prefix) for tool in run.tools):
        return True
    return any(tool not in ALLOWED_TOOLS and not tool.startswith(prefix) for tool in run.tools)


_PATH_NAME_CHAR = re.compile(r"[0-9a-z._-]")


def _mentions(text: str, needle: str, *, boundary: bool) -> bool:
    """Whether text holds needle; with boundary, the match must not run on into a longer path name."""
    start = text.find(needle)
    while start != -1:
        end = start + len(needle)
        if not boundary or end == len(text) or not _PATH_NAME_CHAR.match(text[end]):
            return True
        start = text.find(needle, start + 1)
    return False


def _transcript_leaks(run: AgentRun, needles: list[tuple[str, bool]]) -> bool:
    """True when the transcript mentions a forbidden place. A transcript that cannot be read counts as a leak."""
    try:
        text = _squash(run.transcript.read_bytes().decode("utf-8", errors="replace"))
    except OSError:
        return True
    return any(_mentions(text, needle, boundary=boundary) for needle, boundary in needles)


def _read_answer(work: Path) -> AgentAnswer | None:
    try:
        return AgentAnswer.model_validate_json((work / ANSWER_NAME).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValidationError):
        return None


def _keep(folders: RunFolders, run: AgentRun, record: RunRecord, target: Path) -> None:
    """Move the run's evidence into the private store folder."""
    for source in (run.transcript, folders.work / ANSWER_NAME, folders.config / "stderr.txt"):
        if source.is_symlink():
            source.unlink()
            continue
        if source.is_file():
            shutil.move(str(source), target / source.name)
    (target / "verdict.json").write_text(record.model_dump_json(indent=2), encoding="utf-8")


def _spend(records: list[RunRecord], unknown_cost_usd: float) -> float:
    return sum(r.usage.cost_usd if r.usage is not None else unknown_cost_usd for r in records)


def _clear_folder(folder: Path) -> None:
    """Empty a store run folder, so files of an interrupted attempt cannot sit next to the new verdict."""
    for entry in folder.iterdir():
        if entry.is_dir():
            shutil.rmtree(entry)
        else:
            entry.unlink()


def run_benchmark(
    cards: list[TaskCard],
    store: PrivateStore,
    agent: Agent,
    run_root: Path,
    run_id: str,
    runs: int,
    timeout_s: int,
    budget_usd: float,
    results_dir: Path,
    only: set[str] | None = None,
    *,
    bench_root: Path,
    deny: list[Path],
    auth_dir: Path | None = None,
    ceiling: Path | None = None,
    unknown_cost_usd: float = 0.0,
    on_record: Callable[[list[RunRecord], float], None] | None = None,
    tools_dir: Path | None = None,
    cells: frozenset[tuple[str, int]] | None = None,
    no_installs: bool = False,
) -> BenchmarkResult:
    """Run each selected task `runs` times; return every record of this run id (earlier ones included).

    Runs already in summary.json are skipped. The summary is rewritten after every run. Stops before a run when the
    spend on this plan's runs (the selected tasks, runs 1..runs) has reached `budget_usd`; records outside the plan
    stay in the summary but do not count. A contaminated run is recorded and not scored. on_record is called after
    each run with the plan's records and the plan's spend. `tools_dir` is the folder of tools every run is given
    (the agent puts it on PATH); it is recorded in the summary, and a run id cannot be resumed with other tools.
    `no_installs` denies the runs installs and downloads; it is recorded, and a run id cannot be resumed the other way.
    `cells` limits the plan to those (task id, run number) pairs, for re-running only some runs of a task.
    """
    check_run_id(run_id)
    summary_path = results_dir / run_id / SUMMARY_NAME
    tools: list[str] = []
    if tools_dir is not None:
        problems = check_tools_dir(tools_dir, run_root, deny)
        if problems:
            raise RunRootError("; ".join(problems))
        tools = describe_tools(tools_dir)
    records: list[RunRecord] = []
    if summary_path.exists():
        existing = _read_summary(summary_path)
        if existing.agent != agent.name:
            raise SummaryError(f"run id {run_id} holds runs of agent {existing.agent}; this agent is {agent.name}")
        if existing.auth != agent.auth:
            raise SummaryError(f"run id {run_id} holds {existing.auth} runs; this agent uses {agent.auth}")
        if existing.model is not None and existing.model != agent.model:
            raise SummaryError(f"run id {run_id} holds runs of model {existing.model}; this agent uses {agent.model}")
        if existing.server_settings != list(agent.server_settings):
            raise SummaryError(
                f"run id {run_id} holds runs whose server had settings {existing.server_settings or 'none recorded'}; "
                f"this agent's are {list(agent.server_settings)}: runs with other server settings are not mixed"
            )
        if existing.tools != tools:
            raise SummaryError(
                f"run id {run_id} holds runs made with tools {existing.tools or 'none'}; these runs use {tools or 'none'}"
            )
        if existing.no_installs != no_installs:
            raise SummaryError(f"run id {run_id} was made with no_installs={existing.no_installs}; this run uses {no_installs}")
        records = list(existing.records)
        prints = existing.cards
    else:
        prints = {}
    template = (bench_root / TEMPLATE_NAME).read_text(encoding="utf-8")
    needles = _needles(store.canary(), deny)
    selected = [card for card in cards if only is None or card.id in only]
    for card in selected:
        try:
            check_key_matches_card(card, store.key(card.id))
        except CardError as error:
            raise StoreError(str(error)) from error
    for card in selected:
        now = card_fingerprint(card)
        has_runs = any(r.task_id == card.id for r in records)
        if prints.get(card.id, now) != now and has_runs:
            raise SummaryError(
                f"run id {run_id} holds runs of an earlier version of task {card.id} (its card has changed); use a new run id"
            )
        if not has_runs:
            prints[card.id] = now  # no run used the earlier card yet, so the summary takes the current one
        prints.setdefault(card.id, now)
    plan = {(card.id, n) for card in selected for n in range(1, runs + 1) if cells is None or (card.id, n) in cells}

    def in_plan() -> list[RunRecord]:
        return [r for r in records if (r.task_id, r.n) in plan]

    for card in selected:
        key = store.key(card.id)
        prompt = build_prompt(card, template)
        for n in range(1, runs + 1):
            if (card.id, n) not in plan or any(r.task_id == card.id and r.n == n for r in records):
                continue
            if _spend(in_plan(), unknown_cost_usd) >= budget_usd:
                return BenchmarkResult(records, True, _spend(in_plan(), unknown_cost_usd))
            problems = check_run_root(run_root, deny, ceiling=ceiling)
            if problems:
                raise RunRootError("; ".join(problems))
            folders = prepare_run(
                run_root, card, bench_root, prompt, deny, auth_dir, NO_INSTALL_RULES if no_installs else (),
                extra_allow=() if agent.mcp_server is None else (f"mcp__{agent.mcp_server}",),
            )
            try:
                run = agent.run(folders, prompt, timeout_s)
                verdict: VerdictKind
                if (
                    run.model is None
                    or _carries_forbidden_tools(run, agent.mcp_server)
                    or _transcript_leaks(run, needles)
                    or transcript_leaves_folder(run.transcript, folders.work, folders.temp, tools_dir)
                ):
                    verdict = "contaminated"  # no init event: the tool and MCP checks could not be made
                elif run.timed_out:
                    verdict = "no_answer"
                else:
                    verdict = score(_read_answer(folders.work), key)
                record = RunRecord(
                    task_id=card.id, tier=card.tier, n=n, verdict=verdict, timed_out=run.timed_out,
                    usage=run.usage, model=run.model, auth=agent.auth,
                )
                target = store.run_dir(run_id, card.id, n)
                _clear_folder(target)
                _keep(folders, run, record, target)
            finally:
                clear_run_root(run_root)
            records.append(record)
            _write_summary(
                summary_path, _Summary(run_id=run_id, agent=agent.name, auth=agent.auth, model=agent.model, tools=tools, server_settings=list(agent.server_settings), no_installs=no_installs, cards=prints, records=records)
            )
            if on_record is not None:
                on_record(in_plan(), _spend(in_plan(), unknown_cost_usd))
    return BenchmarkResult(records, False, _spend(in_plan(), unknown_cost_usd))
