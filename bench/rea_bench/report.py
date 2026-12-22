"""Summarise benchmark runs, check the useful spread and apply the "holds" rule."""

from __future__ import annotations

import statistics
from dataclasses import dataclass

from rea_bench.models import RunRecord

SPREAD_LOW = 0.20
SPREAD_HIGH = 0.60
DYNAMIC_TIER = "dynamic"  # Phase 12: needs the debugger VM, so it is reported alone and never counts toward the spread or the G7 median


class IncompleteError(RuntimeError):
    """A summary has contaminated or missing runs, so it cannot be compared."""


@dataclass(frozen=True)
class Summary:
    """The headline numbers of one run id."""

    tasks: int
    runs: int
    solved_per_run: tuple[int, ...]
    false_claims_per_run: tuple[int, ...]
    contaminated: int
    median_solved: float
    median_false_claims: float
    median_solve_rate: float
    by_tier: dict[str, float]
    tokens_total: int
    cost_total_usd: float
    incomplete: tuple[str, ...] = ()
    task_ids: tuple[str, ...] = ()
    unknown_cost_runs: int = 0
    dynamic_tasks: int = 0  # tasks of the dynamic tier that have records; kept out of every number above
    dynamic_solved_per_run: tuple[int, ...] = ()
    dynamic_contaminated: int = 0
    tokens_per_solve: float | None = None  # None: incomplete, nothing solved, or a run's usage is unknown


def _count(records: list[RunRecord], n: int, verdict: str) -> int:
    return sum(1 for r in records if r.n == n and r.verdict == verdict)


def _tokens(records: list[RunRecord]) -> int:
    return sum(
        u.input_tokens + u.output_tokens + u.cache_creation_input_tokens + u.cache_read_input_tokens
        for u in (r.usage for r in records)
        if u is not None
    )


def _tokens_per_solve(records: list[RunRecord]) -> float | None:
    """Tokens of every run, failed ones included, for each solved run. A run of unknown usage makes it unknown."""
    solves = sum(1 for r in records if r.verdict == "solved")
    if solves == 0 or any(r.usage is None for r in records):
        return None
    return _tokens(records) / solves


def summarise(all_records: list[RunRecord], tasks: int, *, runs: int = 3) -> Summary:
    """Median solves, false claims and solve rate over the runs, overall and per tier.

    ``tasks`` is the number of scored tasks: every task outside the dynamic tier. The dynamic tier's records are
    kept out of the medians, the spread, the per-tier rates and the completeness checks (a baseline made before
    the tier existed stays comparable); they are counted on their own in the ``dynamic_*`` fields. Total tokens
    and cost cover every record, because that money was spent; tokens per solve covers the scored tiers only.
    """
    if runs < 1:
        raise ValueError("runs must be at least 1")
    records = [r for r in all_records if r.tier != DYNAMIC_TIER]
    dynamic = [r for r in all_records if r.tier == DYNAMIC_TIER]
    numbers = range(1, runs + 1)
    solved = tuple(_count(records, n, "solved") for n in numbers)
    false_claims = tuple(_count(records, n, "false_claim") for n in numbers)
    median_solved = float(statistics.median(solved)) if solved else 0.0
    median_false = float(statistics.median(false_claims)) if false_claims else 0.0

    tier_tasks: dict[str, set[str]] = {}
    for r in records:
        tier_tasks.setdefault(r.tier, set()).add(r.task_id)
    by_tier: dict[str, float] = {}
    for tier, ids in tier_tasks.items():
        in_tier = [r for r in records if r.tier == tier]
        rates = [_count(in_tier, n, "solved") / len(ids) for n in numbers]
        by_tier[tier] = float(statistics.median(rates)) if rates else 0.0

    seen: dict[str, set[int]] = {}
    for r in records:
        seen.setdefault(r.task_id, set()).add(r.n)
    short = sum(1 for got in seen.values() if not set(numbers) <= got)
    contaminated = sum(1 for r in records if r.verdict == "contaminated")
    incomplete: list[str] = []
    if not records:
        incomplete.append("there are no records")
    if tasks == 0:
        incomplete.append("there are no tasks")
    elif tasks > len(seen):
        incomplete.append(f"{tasks - len(seen)} tasks have no records")
    duplicates = len(records) - len({(r.task_id, r.n) for r in records})
    if duplicates:
        incomplete.append(f"{duplicates} duplicate (task, run) record(s)")
    outside = sum(1 for r in records if r.n not in numbers)
    if outside:
        incomplete.append(f"{outside} record(s) have a run number outside 1..{runs}")
    if contaminated:
        incomplete.append(f"{contaminated} run(s) are contaminated")
    if short:
        incomplete.append(f"{short} task(s) lack a record for some of the {runs} runs")

    used = [r.usage for r in all_records if r.usage is not None]
    return Summary(
        tasks=tasks,
        runs=runs,
        solved_per_run=solved,
        false_claims_per_run=false_claims,
        contaminated=contaminated,
        median_solved=median_solved,
        median_false_claims=median_false,
        median_solve_rate=median_solved / tasks if tasks else 0.0,
        by_tier=by_tier,
        tokens_total=_tokens(all_records),
        cost_total_usd=sum(u.cost_usd for u in used),
        incomplete=tuple(incomplete),
        task_ids=tuple(sorted(seen)),
        unknown_cost_runs=sum(1 for r in all_records if r.usage is None),
        dynamic_tasks=len({r.task_id for r in dynamic}),
        dynamic_solved_per_run=tuple(_count(dynamic, n, "solved") for n in numbers) if dynamic else (),
        dynamic_contaminated=sum(1 for r in dynamic if r.verdict == "contaminated"),
        tokens_per_solve=None if incomplete else _tokens_per_solve(records),  # another set of work: not comparable
    )


def fill_contaminated(base: list[RunRecord], redo: list[RunRecord]) -> list[RunRecord]:
    """The base records, with each contaminated one replaced by the re-run of the same task and run number.

    A re-run may only stand in for a contaminated record: a replacement for a clean record, or for a run the base
    does not have, is refused, so a good result cannot be swapped for a better one.
    """
    if len({(r.task_id, r.n) for r in redo}) != len(redo):
        raise IncompleteError("the re-run has the same task and run number more than once")
    redone = {(r.task_id, r.n): r for r in redo}
    known = {(r.task_id, r.n): r for r in base}
    for (task, n), _ in redone.items():
        old = known.get((task, n))
        if old is None or old.verdict != "contaminated":
            raise IncompleteError(f"the re-run has {task} run {n}, which is not a contaminated run of the base")
    return [redone.get((r.task_id, r.n), r) for r in base]


def spread_ok(s: Summary) -> tuple[bool, list[str]]:
    """True when the median solve rate is 20-60% (both ends included), with notes on tiers at 0% or 100%."""
    if s.incomplete:
        return False, list(s.incomplete)
    notes = [
        f"tier {tier} is at {'0%' if rate == 0.0 else '100%'}"
        for tier, rate in sorted(s.by_tier.items())
        if rate in (0.0, 1.0)
    ]
    ok = SPREAD_LOW <= s.median_solve_rate <= SPREAD_HIGH
    if not ok:
        notes.append(f"median solve rate {s.median_solve_rate * 100:.1f}% is outside 20-60%")
    return ok, notes


def holds(baseline: Summary, candidate: Summary) -> bool:
    """The candidate keeps within one solved task of the baseline and makes no more false claims."""
    for name, summary in (("baseline", baseline), ("candidate", candidate)):
        if summary.incomplete:
            raise IncompleteError(f"the {name} summary is incomplete: {'; '.join(summary.incomplete)}")
    if baseline.task_ids != candidate.task_ids:
        raise IncompleteError("the two runs cover different task sets")
    return (
        candidate.median_solved >= baseline.median_solved - 1
        and candidate.median_false_claims <= baseline.median_false_claims
    )
