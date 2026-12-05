"""Command line for the benchmark harness: ``python -m rea_bench <subcommand>``."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from rea_bench.tasks import load_cards, validate_tree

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


def _validate(root: Path, complete: bool) -> int:
    problems = validate_tree(root, complete=complete)
    if problems:
        for problem in problems:
            print(problem)
        return 1
    print(f"OK ({len(load_cards(root))} tasks)")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="rea_bench", description="The rea-mcp benchmark harness.")
    subparsers = parser.add_subparsers(dest="command", required=True)
    for name, summary in SUBCOMMANDS.items():
        sub = subparsers.add_parser(name, help=summary, description=summary)
        if name == "validate":
            sub.add_argument("--complete", action="store_true", help="also require the full task count per tier")
            sub.add_argument("--bench-root", type=Path, default=_DEFAULT_ROOT, help="the bench folder to check")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    command = str(args.command)
    if command == "validate":
        return _validate(Path(str(args.bench_root)), bool(args.complete))
    print(f"rea_bench {command}: not built yet", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
