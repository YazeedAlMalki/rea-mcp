"""Run every task N times against an agent, catch contaminated runs, and keep answers out of public results."""

from __future__ import annotations

import os
import re
import shutil
import tempfile
from collections.abc import Callable
from pathlib import Path

from pydantic import BaseModel, ConfigDict, ValidationError

from rea_bench.agents.base import Agent, AgentRun
from rea_bench.checker import score
from rea_bench.models import AgentAnswer, AuthMode, RunRecord, TaskCard, VerdictKind
from rea_bench.private import PrivateStore
from rea_bench.workdir import RunFolders, RunRootError, check_run_root, clear_run, prepare_run

SUMMARY_NAME = "summary.json"
ANSWER_NAME = "answer.json"
TEMPLATE_NAME = "prompt_template.md"
_FORBIDDEN_TOOL_PREFIXES = ("mcp__",)
_FORBIDDEN_TOOLS = frozenset({"WebFetch", "WebSearch"})
_PLACEHOLDER = re.compile(r"<<(question|fields)>>")


class SummaryError(RuntimeError):
    """summary.json is unreadable, or belongs to a run made with the other sign-in mode."""


class _Summary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str
    auth: AuthMode
    records: list[RunRecord]


def build_prompt(card: TaskCard, template: str) -> str:
    """The template filled with the card's question and field list (one pass, so text in a question stays as it is)."""
    fields = "\n".join(f"- {name}: {description}" for name, description in card.fields.items())
    values = {"question": card.question, "fields": fields}
    return _PLACEHOLDER.sub(lambda match: values[match.group(1)], template)


def _read_summary(path: Path) -> _Summary:
    try:
        return _Summary.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValidationError) as error:
        raise SummaryError(f"{path} is not a readable summary") from error


def load_summary(path: Path) -> list[RunRecord]:
    """The run records in a summary.json."""
    return _read_summary(path).records


def _write_summary(path: Path, summary: _Summary) -> None:
    """Write the summary to a temporary file in the same folder, then swap it in."""
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temp_name = tempfile.mkstemp(dir=path.parent, prefix=".summary-", suffix=".tmp")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(summary.model_dump_json(indent=2))
        os.replace(temp_name, path)
    except BaseException:
        Path(temp_name).unlink(missing_ok=True)
        raise


def _needles(canary: str, deny: list[Path]) -> list[str]:
    """What must never appear in a transcript: the canary and each forbidden path in three spellings, lower-cased."""
    found: list[str] = [canary]
    for path in deny:
        for candidate in (path, path.resolve()):
            native = str(candidate)
            found.extend([native, native.replace("\\", "/"), native.replace("\\", "\\\\")])
    return list(dict.fromkeys(item.lower() for item in found if item))


def _carries_forbidden_tools(run: AgentRun) -> bool:
    return bool(run.mcp_servers) or any(
        tool in _FORBIDDEN_TOOLS or tool.startswith(_FORBIDDEN_TOOL_PREFIXES) for tool in run.tools
    )


def _transcript_leaks(run: AgentRun, needles: list[str]) -> bool:
    try:
        text = run.transcript.read_bytes().decode("utf-8", errors="replace").lower()
    except OSError:
        return False
    return any(needle in text for needle in needles)


def _read_answer(work: Path) -> AgentAnswer | None:
    try:
        return AgentAnswer.model_validate_json((work / ANSWER_NAME).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValidationError):
        return None


def _keep(folders: RunFolders, run: AgentRun, record: RunRecord, target: Path) -> None:
    """Move the run's evidence into the private store folder."""
    for source in (run.transcript, folders.work / ANSWER_NAME, folders.config / "stderr.txt"):
        if source.is_file():
            shutil.move(str(source), target / source.name)
    (target / "verdict.json").write_text(record.model_dump_json(indent=2), encoding="utf-8")


def _spend(records: list[RunRecord], unknown_cost_usd: float) -> float:
    return sum(r.usage.cost_usd if r.usage is not None else unknown_cost_usd for r in records)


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
    on_record: Callable[[list[RunRecord]], None] | None = None,
) -> list[RunRecord]:
    """Run each selected task `runs` times; return every record of this run id (earlier ones included).

    Runs already in summary.json are skipped. The summary is rewritten after every run. Stops before a run when the
    spend so far has reached `budget_usd`. A run that is contaminated is recorded and not scored.
    """
    summary_path = results_dir / run_id / SUMMARY_NAME
    records: list[RunRecord] = []
    if summary_path.exists():
        existing = _read_summary(summary_path)
        if existing.auth != agent.auth:
            raise SummaryError(f"run id {run_id} holds {existing.auth} runs; this agent uses {agent.auth}")
        records = list(existing.records)
    template = (bench_root / TEMPLATE_NAME).read_text(encoding="utf-8")
    needles = _needles(store.canary(), deny)
    selected = [card for card in cards if only is None or card.id in only]
    for card in selected:
        key = store.key(card.id)
        prompt = build_prompt(card, template)
        for n in range(1, runs + 1):
            if any(r.task_id == card.id and r.n == n for r in records):
                continue
            if _spend(records, unknown_cost_usd) >= budget_usd:
                return records
            problems = check_run_root(run_root, deny, ceiling=ceiling)
            if problems:
                raise RunRootError("; ".join(problems))
            folders = prepare_run(run_root, card, bench_root, prompt, deny, auth_dir)
            try:
                run = agent.run(folders, prompt, timeout_s)
                verdict: VerdictKind
                if _carries_forbidden_tools(run) or _transcript_leaks(run, needles):
                    verdict = "contaminated"
                else:
                    verdict = score(_read_answer(folders.work), key)
                record = RunRecord(
                    task_id=card.id, tier=card.tier, n=n, verdict=verdict, timed_out=run.timed_out,
                    usage=run.usage, model=run.model, auth=agent.auth,
                )
                _keep(folders, run, record, store.run_dir(run_id, card.id, n))
            finally:
                clear_run(run_root)
            records.append(record)
            _write_summary(summary_path, _Summary(run_id=run_id, auth=agent.auth, records=records))
            if on_record is not None:
                on_record(records)
    return records
