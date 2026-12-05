"""Command line for the benchmark harness: ``python -m rea_bench <subcommand>``."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

SUBCOMMANDS: dict[str, str] = {
    "validate": "check the public task cards and the private store agree",
    "init-private": "create the private store for answers and sources",
    "selftest": "check the harness itself without calling any assistant",
    "rebuild": "rebuild the task binaries from the private sources",
    "run": "run the tasks against an assistant",
    "report": "summarise the results of earlier runs",
    "holds": "say whether a candidate holds against the baseline",
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="rea_bench", description="The rea-mcp benchmark harness.")
    subparsers = parser.add_subparsers(dest="command", required=True)
    for name, summary in SUBCOMMANDS.items():
        subparsers.add_parser(name, help=summary, description=summary)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    command = str(args.command)
    print(f"rea_bench {command}: not built yet", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
