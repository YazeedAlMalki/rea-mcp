"""Measure the tool schemas the server publishes, and list the tests that guard its input checks.

    python scripts/measure_schema.py                        # characters and tokens of tools/list, per tool and in total
    python scripts/measure_schema.py --invalid-tests tests  # every server test that expects bad input to be refused

The same script gives the figure before and after a schema change. The size is that of the compact JSON a client
receives; tokens are the server's own ``estimate_tokens`` (3 bytes per token, rounded up). It reads the ``src`` folder
next to it, never an installed copy.
"""

from __future__ import annotations

import argparse
import ast
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import mcp_types as types  # noqa: E402

from rea_mcp.core.router import estimate_tokens  # noqa: E402
from rea_mcp.server import tool_definitions  # noqa: E402

REFUSAL_MARKS = ("INVALID_REQUEST", "invalid_request", "ValidationError")


def sizes() -> list[tuple[str, int, int]]:
    """(name, characters, tokens) of each tool, then of the whole list."""
    tools = tool_definitions()
    texts = [(tool.name, tool.model_dump_json(by_alias=True, exclude_none=True)) for tool in tools]
    listing = types.ListToolsResult(tools=list(tools)).model_dump_json(by_alias=True, exclude_none=True, include={"tools"})
    return [(name, len(text), estimate_tokens(text)) for name, text in [*texts, ("tools/list", listing)]]


def invalid_input_tests(folder: Path) -> list[str]:
    """``file::test`` for each server test whose code names a refusal of bad input (benchmark tests are left out)."""
    found: set[str] = set()
    for path in folder.glob("test_*.py"):
        if path.name.startswith("test_bench_"):
            continue
        text = path.read_text(encoding="utf-8")
        lines = text.splitlines()
        for node in ast.parse(text).body:
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and node.name.startswith("test_"):
                first = min([node.lineno, *(d.lineno for d in node.decorator_list)])
                code = "\n".join(lines[first - 1:node.end_lineno])
                if any(mark in code for mark in REFUSAL_MARKS):
                    found.add(f"{path.name}::{node.name}")
    return sorted(found)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Measure the published tool schemas.")
    parser.add_argument("--invalid-tests", type=Path, metavar="FOLDER", help="list the input-refusal tests instead")
    options = parser.parse_args(argv)
    folder: Path | None = options.invalid_tests
    if folder is not None:
        print("\n".join(invalid_input_tests(folder)))
        return 0
    print(f"{'tool':<18}{'chars':>8}{'tokens':>8}")
    for name, chars, tokens in sizes():
        print(f"{name:<18}{chars:>8}{tokens:>8}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
