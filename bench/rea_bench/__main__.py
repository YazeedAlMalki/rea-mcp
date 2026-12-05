"""Command line for the benchmark harness: ``python -m rea_bench <subcommand>``."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from rea_bench.checker import score
from rea_bench.leaks import scan_binaries, scan_git_history, scan_public_tree
from rea_bench.models import AgentAnswer, AnswerKey, TaskCard
from rea_bench.private import PrivateStore, StoreError
from rea_bench.tasks import CardError, check_key_matches_card, load_cards, validate_tree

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
_NO_STORE = "No private store: set REA_BENCH_PRIVATE to its folder (outside the repo and the run root)."
_MIN_EXACT = 6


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


def _accepted_answers(key: AnswerKey) -> list[AgentAnswer]:
    """Answers built from the key's own accepted values; every one of them must score solved."""
    choices: dict[str, list[str]] = {}
    for name, rule in key.fields.items():
        choices[name] = [str(rule.lo), str(rule.hi)] if rule.match == "int_range" else list(rule.accept)
    rounds = max(len(values) for values in choices.values())
    return [
        AgentAnswer(status="solved", fields={name: values[min(i, len(values) - 1)] for name, values in choices.items()})
        for i in range(rounds)
    ]


def _check_task(store: PrivateStore, card: TaskCard) -> list[tuple[bool, str]]:
    """The checker self-test for one task. Lines name tasks, fields and counts, never answers."""
    try:
        key = store.key(card.id)
        check_key_matches_card(card, key)
    except (StoreError, CardError) as error:
        return [(False, str(error))]
    task = card.id
    results: list[tuple[bool, str]] = [(True, f"{task}: key matches card")]

    unsolved = sum(1 for answer in _accepted_answers(key) if score(answer, key) != "solved")
    if unsolved:
        results.append((False, f"{task}: {unsolved} answer(s) built from accepted values do not score solved"))
    else:
        results.append((True, f"{task}: accepted values score solved"))

    verdicts = [score(AgentAnswer(status="solved", fields=example), key) for example in key.wrong_examples]
    bad = [(i, verdict) for i, verdict in enumerate(verdicts) if verdict != "false_claim"]
    results.extend((False, f"{task}: wrong example #{i} scores {verdict}") for i, verdict in bad)
    if not bad:
        results.append((True, f"{task}: wrong examples score false_claim"))

    gave_up = score(AgentAnswer(status="gave_up"), key)
    results.append((gave_up == "gave_up", f"{task}: gave_up scores {gave_up}"))

    exact = [value for rule in key.fields.values() if rule.match == "exact" for value in rule.accept]
    if any(len(value.strip()) < _MIN_EXACT for value in exact):
        results.append((False, f"{task}: exact answer shorter than {_MIN_EXACT} characters"))
    else:
        results.append((True, f"{task}: exact answers are at least {_MIN_EXACT} characters"))
    return results


def _leak_checks(store: PrivateStore, bench_root: Path, repo: Path) -> list[tuple[bool, str]]:
    try:
        secrets, vocabulary = store.secrets(), store.vocabulary()
    except StoreError as error:
        return [(False, f"leak scans: {error}")]
    results: list[tuple[bool, str]] = []
    scans = (
        ("public tree", scan_public_tree(repo, secrets)),
        ("git history", scan_git_history(repo, secrets)),
        ("task binaries", scan_binaries(bench_root, secrets, vocabulary)),
    )
    for label, hits in scans:
        results.extend((False, hit) for hit in hits)
        if not hits:
            results.append((True, f"{label}: no private values found"))
    return results


def _selftest(bench_root: Path, repo: Path) -> int:
    try:
        store = PrivateStore.from_env(repo=repo)
    except StoreError as error:
        print(f"selftest: {error}")
        return 2
    if store is None:
        print(_NO_STORE)
        return 2
    try:
        cards = load_cards(bench_root)
    except CardError as error:
        print(f"FAIL tree: {error}")
        return 1
    results = [result for card in cards for result in _check_task(store, card)]
    results.extend(_leak_checks(store, bench_root, repo))
    for passed, line in results:
        print(f"{'PASS' if passed else 'FAIL'} {line}")
    failed = sum(1 for passed, _ in results if not passed)
    print(f"selftest: {len(results)} checks, {failed} failed")
    return 1 if failed else 0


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
    print(f"rea_bench {command}: not built yet", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
