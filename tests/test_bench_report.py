"""The report summarises runs, checks the useful spread and applies the holds rule."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest
from rea_bench.models import AuthMode, RunRecord, Tier, Usage, VerdictKind
from rea_bench.report import IncompleteError, Summary, fill_contaminated, holds, spread_ok, summarise
from rea_bench.runner import _Summary, _write_summary

ROOT = Path(__file__).resolve().parent.parent
USAGE = Usage(
    input_tokens=10, output_tokens=5, cache_creation_input_tokens=2, cache_read_input_tokens=3,
    cost_usd=0.25, turns=4, duration_ms=100,
)


def _rec(task: str, n: int, verdict: VerdictKind, tier: Tier = "crackme", usage: Usage | None = USAGE) -> RunRecord:
    return RunRecord(
        task_id=task, tier=tier, n=n, verdict=verdict, timed_out=False, usage=usage, model="m", auth="api-key"
    )


def _grid(solved_by_run: list[int], tasks: int = 30, false_by_run: list[int] | None = None) -> list[RunRecord]:
    """tasks tasks, one record per run; the first solved_by_run[i] tasks solved in run i+1."""
    false_by_run = false_by_run or [0] * len(solved_by_run)
    out: list[RunRecord] = []
    for i, solved in enumerate(solved_by_run):
        for t in range(tasks):
            if t < solved:
                verdict: VerdictKind = "solved"
            elif t < solved + false_by_run[i]:
                verdict = "false_claim"
            else:
                verdict = "gave_up"
            out.append(_rec(f"task-{t}", i + 1, verdict))
    return out


def test_median_of_three_runs() -> None:
    s = summarise(_grid([5, 9, 7], false_by_run=[1, 3, 2]), 30)
    assert s.solved_per_run == (5, 9, 7)
    assert s.median_solved == 7
    assert s.median_false_claims == 2
    assert s.median_solve_rate == pytest.approx(7 / 30)
    assert s.tokens_total == 30 * 3 * 20
    assert s.cost_total_usd == pytest.approx(30 * 3 * 0.25)
    assert s.incomplete == ()


def test_spread_lower_bound_is_inclusive() -> None:
    assert spread_ok(summarise(_grid([6, 6, 6]), 30))[0] is True


def test_spread_upper_bound_is_inclusive() -> None:
    assert spread_ok(summarise(_grid([18, 18, 18]), 30))[0] is True


def test_spread_outside_is_not_ok() -> None:
    low, notes_low = spread_ok(summarise(_grid([5, 5, 5]), 30))
    high, notes_high = spread_ok(summarise(_grid([19, 19, 19]), 30))
    assert low is False and notes_low
    assert high is False and notes_high


def test_tier_at_zero_is_noted() -> None:
    records = [_rec(f"a-{t}", n, "solved" if t < 2 else "gave_up", "crackme") for t in range(4) for n in (1, 2, 3)]
    records += [_rec(f"b-{t}", n, "gave_up", "packed") for t in range(4) for n in (1, 2, 3)]
    s = summarise(records, 8)
    assert s.by_tier == {"crackme": 0.5, "packed": 0.0}
    ok, notes = spread_ok(s)
    assert ok is True
    assert any("packed" in note for note in notes)
    assert not any("crackme" in note for note in notes)


def _summary(median_solved: int, median_false: int, incomplete: tuple[str, ...] = ()) -> Summary:
    return Summary(
        tasks=30, runs=3, solved_per_run=(median_solved,) * 3, false_claims_per_run=(median_false,) * 3,
        contaminated=0, median_solved=median_solved, median_false_claims=median_false,
        median_solve_rate=median_solved / 30, by_tier={}, tokens_total=0, cost_total_usd=0.0,
        incomplete=incomplete,
        task_ids=tuple(f"t{i}" for i in range(30)),
    )


def test_holds_allows_one_task_drop() -> None:
    assert holds(_summary(10, 2), _summary(9, 2)) is True


def test_holds_fails_on_two_task_drop() -> None:
    assert holds(_summary(10, 2), _summary(8, 2)) is False


def test_holds_fails_when_false_claims_rise() -> None:
    assert holds(_summary(10, 2), _summary(12, 3)) is False


def test_contaminated_run_makes_summary_incomplete() -> None:
    records = _grid([6, 6, 6])
    records[0] = _rec("task-0", 1, "contaminated")
    s = summarise(records, 30)
    assert s.contaminated == 1 and s.incomplete
    with pytest.raises(IncompleteError):
        holds(s, _summary(10, 0))
    with pytest.raises(IncompleteError):
        holds(_summary(10, 0), s)


def test_missing_run_makes_summary_incomplete() -> None:
    s = summarise(_grid([6, 6, 6])[:-1], 30)
    assert s.incomplete == ("1 task(s) lack a record for some of the 3 runs",)
    with pytest.raises(IncompleteError):
        holds(s, _summary(10, 0))


def test_runs_below_one_is_refused() -> None:
    with pytest.raises(ValueError):
        summarise(_grid([6]), 30, runs=0)


def test_task_ids_are_sorted_and_distinct() -> None:
    assert summarise(_grid([6, 6, 6], tasks=3), 3).task_ids == ("task-0", "task-1", "task-2")


def test_empty_records_are_incomplete() -> None:
    s = summarise([], 0)
    assert "there are no records" in s.incomplete
    assert "there are no tasks" in s.incomplete
    with pytest.raises(IncompleteError):
        holds(s, s)


def test_more_tasks_than_records_are_incomplete() -> None:
    s = summarise(_grid([6, 6, 6], tasks=30), 32)
    assert s.incomplete == ("2 tasks have no records",)


def test_duplicate_run_is_incomplete() -> None:
    records = _grid([6, 6, 6])
    records.append(records[0])
    assert summarise(records, 30).incomplete == ("1 duplicate (task, run) record(s)",)


def test_run_number_out_of_range_is_incomplete() -> None:
    records = _grid([6, 6, 6])
    records.append(_rec("task-0", 4, "solved"))
    assert summarise(records, 30).incomplete == ("1 record(s) have a run number outside 1..3",)


def test_holds_refuses_different_task_sets() -> None:
    a = summarise(_grid([10, 10, 10], tasks=30), 30)
    b = summarise([_rec(f"other-{t}", n, "solved") for t in range(30) for n in (1, 2, 3)], 30)
    with pytest.raises(IncompleteError, match="different task sets"):
        holds(a, b)


def test_spread_not_ok_for_incomplete_summary() -> None:
    s = summarise(_grid([6, 6, 6])[:-1], 30)
    assert spread_ok(s) == (False, list(s.incomplete))


def test_tier_at_one_is_noted() -> None:
    records = [_rec(f"a-{t}", n, "solved", "crackme") for t in range(2) for n in (1, 2, 3)]
    records += [_rec(f"b-{t}", n, "solved" if t == 0 else "gave_up", "packed") for t in range(2) for n in (1, 2, 3)]
    ok, notes = spread_ok(summarise(records, 4))
    assert any("crackme" in note and "100%" in note for note in notes)


def test_holds_fails_on_one_more_false_claim() -> None:
    assert holds(_summary(10, 2), _summary(10, 3)) is False


def _write(folder: Path, records: list[RunRecord], auth: AuthMode = "api-key") -> Path:
    _write_summary(folder / "summary.json", _Summary(run_id="r", auth=auth, records=records))
    return folder


def _cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, "-m", "rea_bench", *args], cwd=ROOT / "bench", capture_output=True, text=True)


def test_cli_report_counts_tasks_from_the_cards_not_the_records(tmp_path: Path) -> None:
    # A spend cap can stop a run after 25 of the 30 tasks; the report must not pass it as complete.
    out = _cli("report", str(_write(tmp_path / "short", _grid([6, 6, 6], tasks=25))))
    assert out.returncode == 2 and "5 tasks have no records" in out.stdout


def test_cli_report_exit_codes(tmp_path: Path) -> None:
    ok = _write(tmp_path / "ok", _grid([6, 6, 6]))
    out = _cli("report", str(ok))
    assert out.returncode == 0 and "SPREAD OK" in out.stdout and "20.0%" in out.stdout
    bad = _write(tmp_path / "bad", _grid([1, 1, 1]))
    out = _cli("report", str(bad))
    assert out.returncode == 1 and "SPREAD OUT OF RANGE" in out.stdout
    partial = _write(tmp_path / "partial", _grid([6, 6, 6])[:-1])
    out = _cli("report", str(partial))
    assert out.returncode == 2 and "INCOMPLETE" in out.stdout
    out = _cli("report", str(tmp_path / "missing"))
    assert out.returncode == 2


def test_cli_holds_and_refusals(tmp_path: Path) -> None:
    base = _write(tmp_path / "base", _grid([10, 10, 10]))
    good = _write(tmp_path / "good", _grid([9, 9, 9]))
    worse = _write(tmp_path / "worse", _grid([8, 8, 8]))
    other = _write(tmp_path / "other", _grid([10, 10, 10]), auth="subscription")
    out = _cli("holds", str(base), str(good))
    assert out.returncode == 0 and "HOLDS" in out.stdout and "DOES NOT" not in out.stdout
    out = _cli("holds", str(base), str(worse))
    assert out.returncode == 1 and "DOES NOT HOLD" in out.stdout
    out = _cli("holds", str(base), str(other))
    assert out.returncode == 2 and "not mixed" in out.stdout


def test_cli_report_contaminated_is_incomplete(tmp_path: Path) -> None:
    records = _grid([6, 6, 6])
    records[0] = _rec("task-0", 1, "contaminated")
    out = _cli("report", str(_write(tmp_path / "c", records)))
    assert out.returncode == 2 and "INCOMPLETE" in out.stdout


def test_cli_holds_incomplete_side_exits_2(tmp_path: Path) -> None:
    base = _write(tmp_path / "base", _grid([10, 10, 10]))
    partial = _write(tmp_path / "partial", _grid([10, 10, 10])[:-1])
    assert _cli("holds", str(base), str(partial)).returncode == 2


def test_cli_holds_different_task_sets(tmp_path: Path) -> None:
    base = _write(tmp_path / "base", _grid([10, 10, 10]))
    other = _write(
        tmp_path / "other", [_rec(f"other-{t}", n, "solved") for t in range(30) for n in (1, 2, 3)]
    )
    out = _cli("holds", str(base), str(other))
    assert out.returncode == 2 and "different task sets" in out.stdout


def test_cli_rejects_runs_below_one(tmp_path: Path) -> None:
    ok = _write(tmp_path / "ok", _grid([6, 6, 6]))
    assert _cli("report", str(ok), "--runs", "0").returncode == 2
    assert _cli("holds", str(ok), str(ok), "--runs", "-1").returncode == 2


def test_runs_without_usage_are_counted_apart_from_the_known_cost() -> None:
    records = _grid([6, 6, 6])
    records[0] = _rec("task-0", 1, "solved", usage=None)
    s = summarise(records, 30)
    assert s.unknown_cost_runs == 1
    assert s.cost_total_usd == pytest.approx(0.25 * (len(records) - 1))


def test_cli_report_notes_runs_without_usage(tmp_path: Path) -> None:
    records = _grid([6, 6, 6])
    records[0] = _rec("task-0", 1, "solved", usage=None)
    out = _cli("report", str(_write(tmp_path / "u", records)))
    assert out.returncode == 0
    assert "1 run(s) with no usage event" in out.stdout


def test_fill_replaces_only_contaminated_records() -> None:
    base = [_rec("a", 1, "solved"), _rec("a", 2, "contaminated"), _rec("b", 1, "contaminated")]
    redo = [_rec("a", 2, "false_claim"), _rec("b", 1, "solved")]
    merged = fill_contaminated(base, redo)
    assert [(r.task_id, r.n, r.verdict) for r in merged] == [("a", 1, "solved"), ("a", 2, "false_claim"), ("b", 1, "solved")]


def test_fill_refuses_a_replacement_for_a_clean_record() -> None:
    with pytest.raises(IncompleteError, match="a run 1"):
        fill_contaminated([_rec("a", 1, "solved")], [_rec("a", 1, "gave_up")])


def test_fill_refuses_a_replacement_for_a_run_the_base_lacks() -> None:
    with pytest.raises(IncompleteError, match="z run 1"):
        fill_contaminated([_rec("a", 1, "solved")], [_rec("z", 1, "solved")])


def test_fill_keeps_a_record_that_is_still_contaminated_visible() -> None:
    merged = fill_contaminated([_rec("a", 1, "contaminated")], [_rec("a", 1, "contaminated")])
    assert [r.verdict for r in merged] == ["contaminated"]


def test_cli_report_fill_replaces_contaminated_runs(tmp_path: Path) -> None:
    records = _grid([6, 6, 6])
    records[0] = _rec("task-0", 1, "contaminated")
    base = _write(tmp_path / "base", records)
    assert _cli("report", str(base)).returncode == 2
    redo = _write(tmp_path / "redo", [_rec("task-0", 1, "solved")])
    out = _cli("report", str(base), "--fill", str(redo))
    assert out.returncode == 0 and "SPREAD OK" in out.stdout
    clean = _write(tmp_path / "clean", [_rec("task-1", 1, "solved")])
    assert _cli("report", str(base), "--fill", str(clean)).returncode == 2


def test_parse_cells() -> None:
    from rea_bench.__main__ import parse_cells

    assert parse_cells("a-1:1, b-2:3", {"a-1", "b-2"}, 3) == {("a-1", 1), ("b-2", 3)}
    for bad in ("a-1", "a-1:0", "a-1:4", "zzz:1", "a-1:x"):
        with pytest.raises(ValueError, match="--cells"):
            parse_cells(bad, {"a-1"}, 3)


def test_cli_report_fill_refuses_runs_of_another_auth_mode(tmp_path: Path) -> None:
    records = _grid([6, 6, 6])
    records[0] = _rec("task-0", 1, "contaminated")
    base = _write(tmp_path / "base", records)
    redo = _write(tmp_path / "redo", [_rec("task-0", 1, "solved")], auth="subscription")
    out = _cli("report", str(base), "--fill", str(redo))
    assert out.returncode == 2 and "not mixed" in out.stdout


def test_cli_run_refuses_a_tools_folder_that_is_not_a_folder(tmp_path: Path) -> None:
    out = _cli(
        "run", "--claude", str(tmp_path / "claude.cmd"), "--model", "m", "--budget-usd", "1", "--run-id", "x",
        "--tools-dir", str(tmp_path / "missing"),
    )
    assert out.returncode == 2 and "is not a folder" in out.stdout


def test_fill_refuses_the_same_cell_twice() -> None:
    with pytest.raises(IncompleteError, match="more than once"):
        fill_contaminated([_rec("a", 1, "contaminated")], [_rec("a", 1, "solved"), _rec("a", 1, "gave_up")])


def test_cli_report_fill_refuses_another_model(tmp_path: Path) -> None:
    records = _grid([6, 6, 6])
    records[0] = _rec("task-0", 1, "contaminated")
    base = _write(tmp_path / "base", records)
    _write_summary(tmp_path / "redo" / "summary.json", _Summary(run_id="r", auth="api-key", model="other-model", records=[_rec("task-0", 1, "solved")]))
    _write_summary(base / "summary.json", _Summary(run_id="r", auth="api-key", model="m", records=records))
    out = _cli("report", str(base), "--fill", str(tmp_path / "redo"))
    assert out.returncode == 2 and "different models" in out.stdout


def test_cli_report_fill_refuses_runs_of_another_agent(tmp_path: Path) -> None:
    records = _grid([6, 6, 6])
    records[0] = _rec("task-0", 1, "contaminated")
    base = _write(tmp_path / "base", records)
    _write_summary(tmp_path / "redo" / "summary.json", _Summary(run_id="r", auth="api-key", agent="rea-mcp", records=[_rec("task-0", 1, "solved")]))
    _write_summary(base / "summary.json", _Summary(run_id="r", auth="api-key", records=records))
    out = _cli("report", str(base), "--fill", str(tmp_path / "redo"))
    assert out.returncode == 2 and "different agents" in out.stdout


# --------------------------------------------------------------------------- #
# Phase 12: the dynamic tier is reported alone
# --------------------------------------------------------------------------- #


def _with_dynamic(core: list[RunRecord], verdicts: tuple[VerdictKind, VerdictKind, VerdictKind]) -> list[RunRecord]:
    return core + [_rec("dynamic-01", n, verdicts[n - 1], "dynamic") for n in (1, 2, 3)]


def test_the_dynamic_tier_is_outside_the_spread_rule_and_the_g7_median() -> None:
    core = _grid([9, 9, 9])  # 9 of 30 in every run: 30%, inside 20-60%
    plain = summarise(core, 30)
    cases: list[tuple[VerdictKind, VerdictKind, VerdictKind]] = [
        ("solved", "solved", "solved"), ("gave_up", "gave_up", "gave_up"), ("false_claim", "solved", "contaminated"),
    ]
    for verdicts in cases:
        s = summarise(_with_dynamic(core, verdicts), 30)
        assert s.median_solved == plain.median_solved == 9
        assert s.median_solve_rate == plain.median_solve_rate
        assert s.solved_per_run == plain.solved_per_run
        assert s.false_claims_per_run == plain.false_claims_per_run
        assert s.contaminated == 0 and s.incomplete == ()
        assert "dynamic" not in s.by_tier and s.by_tier == plain.by_tier
        assert s.task_ids == plain.task_ids
        assert spread_ok(s) == spread_ok(plain) == (True, [])
        assert holds(plain, s) and holds(s, plain)  # a 30-task baseline still compares with a 31-task run
    solved = summarise(_with_dynamic(core, ("solved", "solved", "gave_up")), 30)
    assert solved.dynamic_tasks == 1 and solved.dynamic_solved_per_run == (1, 1, 0) and solved.dynamic_contaminated == 0


def test_the_dynamic_tier_cannot_push_a_run_in_or_out_of_the_spread() -> None:
    low = _grid([5, 5, 5])  # 16.7%: out of range
    with_win = summarise(_with_dynamic(low, ("solved", "solved", "solved")), 30)
    assert spread_ok(with_win)[0] is False
    high = _grid([19, 19, 19])  # 63.3%: out of range
    with_loss = summarise(_with_dynamic(high, ("gave_up", "gave_up", "gave_up")), 30)
    assert spread_ok(with_loss)[0] is False


def test_a_contaminated_dynamic_run_is_counted_on_its_own_and_cost_covers_every_run() -> None:
    core = _grid([9, 9, 9])
    s = summarise(_with_dynamic(core, ("contaminated", "solved", "solved")), 30)
    assert s.dynamic_contaminated == 1 and s.contaminated == 0
    assert s.cost_total_usd == pytest.approx((30 * 3 + 3) * 0.25)
    assert s.tokens_total == (30 * 3 + 3) * 20
    assert summarise(core, 30).dynamic_tasks == 0 and summarise(core, 30).dynamic_solved_per_run == ()


# --------------------------------------------------------------------------- #
# Tokens per solved task (Phase 14, OWED row 12)
# --------------------------------------------------------------------------- #


def test_tokens_per_solve_divides_the_tokens_of_every_run_by_the_solved_runs() -> None:
    s = summarise(_grid([5, 9, 7]), 30)  # 90 runs of 20 tokens, 21 of them solved: failed runs cost tokens too
    assert s.tokens_per_solve == pytest.approx(90 * 20 / 21)


def test_tokens_per_solve_leaves_the_dynamic_tier_out() -> None:
    core = _grid([5, 9, 7])
    s = summarise(_with_dynamic(core, ("solved", "solved", "gave_up")), 30)
    assert s.tokens_per_solve == summarise(core, 30).tokens_per_solve


def test_tokens_per_solve_is_unknown_without_a_solve_or_with_a_run_of_unknown_usage() -> None:
    assert summarise(_grid([0, 0, 0]), 30).tokens_per_solve is None
    records = _grid([6, 6, 6])
    records[-1] = _rec("task-29", 3, "gave_up", usage=None)  # its tokens were spent but not recorded
    assert summarise(records, 30).tokens_per_solve is None


def test_tokens_per_solve_is_unknown_for_an_incomplete_or_contaminated_set() -> None:
    records = _grid([6, 6, 6])
    assert summarise(records[:-1], 30).tokens_per_solve is None  # a run is missing: not the same set of work
    records[-1] = _rec("task-29", 3, "contaminated")  # its tokens would count, and it can never be a solve
    assert summarise(records, 30).tokens_per_solve is None


def test_cli_report_prints_tokens_per_solved_task(tmp_path: Path) -> None:
    out = _cli("report", str(_write(tmp_path / "ok", _grid([6, 6, 6]))))
    assert "Tokens per solved task: 100\n" in out.stdout  # 90 x 20 / 18
    none = _cli("report", str(_write(tmp_path / "none", _grid([0, 0, 0]))))
    assert "Tokens per solved task: unknown" in none.stdout
