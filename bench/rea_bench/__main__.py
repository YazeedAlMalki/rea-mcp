"""Command line for the benchmark harness: ``python -m rea_bench <subcommand>``."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

from rea_bench.agents.base import AuthError, UsageLimitError
from rea_bench.agents.mcp import McpServer, ghidramcp_server, rea_mcp_server
from rea_bench.agents.shell import ClaudeShellAgent
from rea_bench.build import rebuild
from rea_bench.models import AuthMode, RunRecord, TaskCard
from rea_bench.private import PrivateStore, StoreError, default_run_root
from rea_bench.report import DYNAMIC_TIER, IncompleteError, Summary, fill_contaminated, holds, spread_ok, summarise
from rea_bench.runner import (
    SummaryError, load_summary, load_summary_agent, load_summary_auth, load_summary_model, load_summary_tools,
    run_benchmark,
)
from rea_bench.selftest import run_selftest
from rea_bench.tasks import load_cards, validate_tree
from rea_bench.toolsdir import describe_tools
from rea_bench.workdir import RunRootError

SUBCOMMANDS: dict[str, str] = {
    "validate": "check the public task cards and the private store agree",
    "init-private": "create the private store for answers and sources",
    "selftest": "check the harness itself without calling any assistant",
    "rebuild": "rebuild the task binaries from the private sources",
    "run": "run the tasks against an assistant",
    "report": "summarise the results of earlier runs",
    "holds": "say whether a candidate holds against the baseline",
}


_DEFAULT_ROOT = Path(__file__).resolve().parent.parent
_TOOLS_ENV = "REA_BENCH_TOOLS"
_NO_STORE = "No private store: set REA_BENCH_PRIVATE to its folder (outside the repo and the run root)."


def _validate(root: Path, complete: bool) -> int:
    problems = validate_tree(root, complete=complete)
    if problems:
        for problem in problems:
            print(problem)
        return 1
    print(f"OK ({len(load_cards(root))} tasks)")
    return 0


def _init_private(root: Path | None) -> int:
    try:
        store = PrivateStore(root) if root is not None else PrivateStore.from_env()
        if store is None:
            print(_NO_STORE)
            return 2
        store.init()
        store.canary()
    except StoreError as error:
        print(f"init-private: {error}")
        return 2
    print(f"Private store ready at {store.root}")
    return 0


def _selftest(bench_root: Path, repo: Path) -> int:
    try:
        store = PrivateStore.from_env(repo=repo)
    except StoreError as error:
        print(f"selftest: {error}")
        return 2
    if store is None:
        print(_NO_STORE)
        return 2
    ok, lines = run_selftest(store, repo, bench_root)
    for line in lines:
        print(line)
    return 0 if ok else 1


def _rebuild(bench_root: Path, repo: Path, only: list[str]) -> int:
    try:
        store = PrivateStore.from_env(repo=repo)
    except StoreError as error:
        print(f"rebuild: {error}")
        return 2
    if store is None:
        print(_NO_STORE)
        return 2
    cards = load_cards(bench_root)
    unknown = sorted(set(only) - {card.id for card in cards})
    if unknown:
        print(f"rebuild: unknown task ids: {', '.join(unknown)}")
        return 2
    failed = False
    for card in cards:
        if only and card.id not in only:
            continue
        try:
            problems = rebuild(card, store, bench_root)
        except (OSError, subprocess.SubprocessError, ValueError, StoreError) as error:
            reason = (str(error).splitlines() or [""])[0]
            problems = [f"could not rebuild ({type(error).__name__}: {reason})"]
        print(f"{card.id}: {'FAIL' if problems else 'OK'}")
        for problem in problems:
            print(f"  {problem}")
        failed = failed or bool(problems)
    return 1 if failed else 0


def _print_progress(plan_records: list[RunRecord], spend: float, planned: int) -> None:
    """After a run: the spend so far and what the whole plan would cost at the average so far."""
    costs = [r.usage.cost_usd for r in plan_records if r.usage is not None]
    projection = sum(costs) / len(costs) * planned if costs else 0.0
    last = plan_records[-1]
    print(
        f"{last.task_id} run {last.n}: {last.verdict}. Spent so far ${spend:.2f}; "
        f"projected for {planned} runs ${projection:.2f}."
    )


def parse_cells(text: str, known: set[str], runs: int) -> frozenset[tuple[str, int]]:
    """`task-id:n,task-id:n` as a set of (task id, run number); raises ValueError on a bad or unknown entry."""
    found: set[tuple[str, int]] = set()
    for part in (p.strip() for p in text.split(",") if p.strip()):
        task, _, number = part.rpartition(":")
        if task not in known or not number.isdigit() or not 1 <= int(number) <= runs:
            raise ValueError(f"bad --cells entry {part!r}: expected <task id>:<1..{runs}> with a known task id")
        found.add((task, int(number)))
    return frozenset(found)


def _tools_dir(args: argparse.Namespace) -> Path | None:
    """The tools folder: --tools-dir, else the REA_BENCH_TOOLS variable, else none."""
    if args.tools_dir is not None:
        return Path(str(args.tools_dir))
    named = os.environ.get(_TOOLS_ENV)
    return Path(named) if named else None


def _knowledge_dir(args: argparse.Namespace) -> Path | None:
    """The corpus folder for the rea-mcp agent: --knowledge-dir, else the REA_KNOWLEDGE_DIR variable, else none."""
    if args.knowledge_dir is not None:
        return Path(str(args.knowledge_dir))
    named = os.environ.get("REA_KNOWLEDGE_DIR")
    return Path(named) if named else None


def _server(args: argparse.Namespace) -> McpServer | None:
    """The agent's one MCP server from --agent, --server and --ghidra-url; raises ValueError when they do not fit."""
    if args.agent == "shell":
        return None
    if args.agent == "rea-mcp":
        default = Path(sys.executable).with_name("rea-mcp.exe" if sys.platform == "win32" else "rea-mcp")
        return rea_mcp_server(Path(str(args.server)) if args.server else default, _knowledge_dir(args))
    if not args.server:
        raise ValueError("--agent ghidramcp needs --server, the path to GhidraMCP's bridge_mcp_ghidra.py")
    return ghidramcp_server(Path(sys.executable), Path(str(args.server)), str(args.ghidra_url))


def _run(args: argparse.Namespace, bench_root: Path) -> int:
    try:
        server = _server(args)
    except ValueError as error:
        print(f"run: {error}")
        return 2
    claude = Path(str(args.claude))
    if claude.suffix.lower() == ".ps1":
        print(f"run: {claude.name} is a PowerShell script and cannot be started; pass {claude.with_suffix('.cmd')}")
        return 2
    if args.question and (bench_root / "results" / str(args.run_id)).exists():
        print(f"run: the isolation probe needs a run id of its own; {args.run_id} is already used")
        return 2
    tools_dir = _tools_dir(args)
    if tools_dir is not None and not tools_dir.is_dir():
        print(f"run: tools folder {tools_dir} is not a folder")
        return 2
    repo = bench_root.parent
    try:
        store = PrivateStore.from_env(repo=repo)
    except StoreError as error:
        print(f"run: {error}")
        return 2
    if store is None:
        print(_NO_STORE)
        return 2
    auth: AuthMode = "subscription" if args.auth == "subscription" else "api-key"
    run_budget = float(args.run_budget_usd)
    cards = load_cards(bench_root)
    only = {name for name in str(args.tasks).split(",") if name} if args.tasks else None
    if only is not None and not only <= {card.id for card in cards}:
        print(f"run: unknown task ids: {', '.join(sorted(only - {card.id for card in cards}))}")
        return 2
    if args.question:
        try:
            cards = probe_cards(cards, only, str(args.question))
        except ValueError as error:
            print(f"run: {error}")
            return 2
        print("probe: only contamination matters here; the answer score is not meaningful")
    runs = int(args.runs)
    cells: frozenset[tuple[str, int]] | None = None
    if args.cells:
        try:
            cells = parse_cells(str(args.cells), {card.id for card in cards}, runs)
        except ValueError as error:
            print(f"run: {error}")
            return 2
    planned = len(cells) if cells is not None else len([card for card in cards if only is None or card.id in only]) * runs
    deny = [store.root, repo, Path.home() / ".claude"]
    agent = ClaudeShellAgent(
        claude, str(args.model), run_budget, auth, deny=tuple(deny), tools_dir=tools_dir,
        no_installs=bool(args.no_installs), server=server,
    )
    budget = float(args.budget_usd)
    try:
        if args.no_installs:
            print("installs and downloads are denied to every run (--no-installs)")
        if tools_dir is not None:
            print("tools given to every run: " + "; ".join(describe_tools(tools_dir)))
        result = run_benchmark(
            cards, store, agent, default_run_root(), str(args.run_id), runs, int(args.timeout), budget,
            bench_root / "results", only,
            bench_root=bench_root,
            deny=deny,
            ceiling=None if args.ceiling is None else Path(str(args.ceiling)),
            auth_dir=store.root / "auth" if auth == "subscription" else None,
            unknown_cost_usd=run_budget,
            on_record=lambda done, spend: _print_progress(done, spend, planned),
            tools_dir=tools_dir, cells=cells, no_installs=bool(args.no_installs),
        )
    except (AuthError, UsageLimitError, RunRootError, StoreError, SummaryError, ValueError) as error:
        print(f"run: {error}")
        return 2
    if result.capped:
        print(
            f"Budget cap of ${budget:.2f} reached after spending ${result.spend_usd:.2f}; "
            "raise --budget-usd to continue."
        )
    return 0


def _positive_int(text: str) -> int:
    try:
        value = int(text)
    except ValueError as error:
        raise argparse.ArgumentTypeError(f"{text!r} is not a whole number") from error
    if value < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return value


def _load_report(folder: Path, runs: int, fill: Path | None = None) -> Summary:
    records = load_summary(folder / "summary.json")
    if fill is not None:
        if load_summary_auth(folder / "summary.json") != load_summary_auth(fill / "summary.json"):
            raise SummaryError("runs with different auth modes are reported, not mixed")
        if load_summary_model(folder / "summary.json") != load_summary_model(fill / "summary.json"):
            raise SummaryError("runs of different models are reported, not mixed")
        if load_summary_agent(folder / "summary.json") != load_summary_agent(fill / "summary.json"):
            raise SummaryError("runs of different agents are reported, not mixed")
        records = fill_contaminated(records, load_summary(fill / "summary.json"))
        print(
            f"Filled from {fill.name}; tools given to the base runs: {load_summary_tools(folder / 'summary.json') or 'none recorded'}; "
            f"to the re-runs: {load_summary_tools(fill / 'summary.json') or 'none recorded'}"
        )
    scored = sum(1 for card in load_cards(_DEFAULT_ROOT) if card.tier != DYNAMIC_TIER)
    return summarise(records, scored, runs=runs)


def _report(folder: Path, runs: int, fill: Path | None = None) -> int:
    try:
        s = _load_report(folder, runs, fill)
    except (SummaryError, IncompleteError) as error:
        print(f"INCOMPLETE: {error}")
        return 2
    print(f"Tasks: {s.tasks}, runs per task: {s.runs}")
    print(f"Solved per run: {', '.join(str(n) for n in s.solved_per_run)}")
    print(f"Median solve rate: {s.median_solve_rate * 100:.1f}%")
    for tier, rate in sorted(s.by_tier.items()):
        print(f"  {tier}: {rate * 100:.1f}%")
    print(f"False claims per run: {', '.join(str(n) for n in s.false_claims_per_run)}")
    print(f"Contaminated runs: {s.contaminated}")
    if s.dynamic_tasks:
        solved = ", ".join(str(n) for n in s.dynamic_solved_per_run)
        print(f"Dynamic tier (reported alone, outside the spread and the median): {s.dynamic_tasks} task(s), solved per run: {solved}; contaminated: {s.dynamic_contaminated}")
    cost = f"Total tokens: {s.tokens_total}; cost: ${s.cost_total_usd:.2f}"
    if s.unknown_cost_runs:
        cost += f" (plus {s.unknown_cost_runs} run(s) with no usage event)"
    print(cost)
    per_solve = "unknown (incomplete, nothing solved, or a run has no usage)" if s.tokens_per_solve is None else f"{s.tokens_per_solve:.0f}"
    print(f"Tokens per solved task: {per_solve}")
    if s.incomplete:
        print("INCOMPLETE")
        for reason in s.incomplete:
            print(f"  {reason}")
        return 2
    ok, notes = spread_ok(s)
    for note in notes:
        print(f"  note: {note}")
    print("SPREAD OK" if ok else "SPREAD OUT OF RANGE")
    return 0 if ok else 1


def _holds(baseline: Path, candidate: Path, runs: int) -> int:
    try:
        if load_summary_auth(baseline / "summary.json") != load_summary_auth(candidate / "summary.json"):
            print("runs with different auth modes are reported, not mixed")
            return 2
        base = _load_report(baseline, runs)
        cand = _load_report(candidate, runs)
        verdict = holds(base, cand)
    except (SummaryError, IncompleteError) as error:
        print(f"holds: {error}")
        return 2
    print(f"Baseline: median solved {base.median_solved:g}, median false claims {base.median_false_claims:g}")
    print(f"Candidate: median solved {cand.median_solved:g}, median false claims {cand.median_false_claims:g}")
    print("HOLDS" if verdict else "DOES NOT HOLD")
    return 0 if verdict else 1


def probe_cards(cards: list[TaskCard], only: set[str] | None, question: str) -> list[TaskCard]:
    """Isolation probe: the one selected task, with its question replaced. The answer key is not touched."""
    if only is None or len(only) != 1:
        raise ValueError("--question needs exactly one task in --tasks")
    (task_id,) = only
    return [card.model_copy(update={"question": question}) if card.id == task_id else card for card in cards]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="rea_bench", description="The rea-mcp benchmark harness.")
    subparsers = parser.add_subparsers(dest="command", required=True)
    for name, summary in SUBCOMMANDS.items():
        sub = subparsers.add_parser(name, help=summary, description=summary)
        if name == "validate":
            sub.add_argument("--complete", action="store_true", help="also require the full task count per tier")
            sub.add_argument("--bench-root", type=Path, default=_DEFAULT_ROOT, help="the bench folder to check")
        if name == "init-private":
            sub.add_argument("--root", type=Path, default=None, help="the store folder (default: REA_BENCH_PRIVATE)")
        if name == "selftest":
            sub.add_argument("--bench-root", type=Path, default=_DEFAULT_ROOT, help="the bench folder to check")
            sub.add_argument("--repo", type=Path, default=None, help="the repo to scan (default: the bench folder's parent)")
        if name == "rebuild":
            sub.add_argument("--bench-root", type=Path, default=_DEFAULT_ROOT, help="the bench folder")
            sub.add_argument("--repo", type=Path, default=None, help="the repo (default: the bench folder's parent)")
            sub.add_argument("--task", action="append", default=[], help="a task id to rebuild (repeatable; default: all)")
        if name == "run":
            sub.add_argument("--bench-root", type=Path, default=_DEFAULT_ROOT, help="the bench folder")
            sub.add_argument(
                "--agent", choices=["shell", "rea-mcp", "ghidramcp"], default="shell",
                help="which agent to run: plain shell, or shell plus one MCP server (rea-mcp or GhidraMCP)",
            )
            sub.add_argument(
                "--server", type=Path, default=None,
                help="rea-mcp: its executable (default: rea-mcp beside this python); ghidramcp: bridge_mcp_ghidra.py",
            )
            sub.add_argument(
                "--knowledge-dir", type=Path, default=None,
                help="rea-mcp: the Markdown corpus for knowledge_search (default: REA_KNOWLEDGE_DIR if set, else built-ins only)",
            )
            sub.add_argument(
                "--ghidra-url", default="http://127.0.0.1:8080/", help="ghidramcp: the GhidraMCP plugin (loopback only)",
            )
            sub.add_argument("--claude", type=Path, required=True, help="path to the claude executable")
            sub.add_argument("--model", required=True, help="model id")
            sub.add_argument("--auth", choices=["api-key", "subscription"], default="api-key")
            sub.add_argument("--runs", type=_positive_int, default=3)
            sub.add_argument("--timeout", type=int, default=900, help="seconds per run (default 15 minutes)")
            sub.add_argument("--budget-usd", type=float, required=True, help="stop starting runs once this much is spent")
            sub.add_argument("--run-budget-usd", type=float, default=2.0, help="cap for one run")
            sub.add_argument("--tasks", default="", help="comma-separated task ids (default: all)")
            sub.add_argument("--run-id", required=True)
            sub.add_argument("--ceiling", type=Path, default=None, help="stop the CLAUDE.md/.claude check at this folder")
            sub.add_argument(
                "--tools-dir", type=Path, default=None,
                help=f"tools every run is given: each subfolder goes on PATH (default: {_TOOLS_ENV} if set, else none)",
            )
            sub.add_argument(
                "--no-installs", action="store_true",
                help="deny the runs installs and downloads (pip, npm, winget, curl, URLs) and set the package managers offline",
            )
            sub.add_argument(
                "--cells", default="",
                help="run only these runs: comma-separated <task id>:<run number> (default: every run of the tasks)",
            )
            sub.add_argument(
                "--question", default="",
                help="isolation probe: replace the question of the one task in --tasks (the score is then meaningless)",
            )
        if name == "report":
            sub.add_argument("folder", type=Path, help="the results/<run_id> folder")
            sub.add_argument("--runs", type=_positive_int, default=3, help="expected runs per task")
            sub.add_argument(
                "--fill", type=Path, default=None,
                help="a results folder whose runs stand in for the contaminated runs of the first (same task and run number)",
            )
        if name == "holds":
            sub.add_argument("baseline", type=Path, help="the baseline results folder")
            sub.add_argument("candidate", type=Path, help="the candidate results folder")
            sub.add_argument("--runs", type=_positive_int, default=3, help="expected runs per task")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    command = str(args.command)
    if command == "validate":
        return _validate(Path(str(args.bench_root)), bool(args.complete))
    if command == "init-private":
        return _init_private(None if args.root is None else Path(str(args.root)))
    if command == "selftest":
        bench_root = Path(str(args.bench_root))
        return _selftest(bench_root, bench_root.parent if args.repo is None else Path(str(args.repo)))
    if command == "rebuild":
        bench_root = Path(str(args.bench_root))
        repo = bench_root.parent if args.repo is None else Path(str(args.repo))
        return _rebuild(bench_root, repo, [str(name) for name in args.task])
    if command == "run":
        return _run(args, Path(str(args.bench_root)))
    if command == "report":
        return _report(Path(str(args.folder)), int(args.runs), None if args.fill is None else Path(str(args.fill)))
    if command == "holds":
        return _holds(Path(str(args.baseline)), Path(str(args.candidate)), int(args.runs))
    print(f"rea_bench {command}: not built yet", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
