"""``scripts/measure_schema.py``: the one ruler for the published tool schemas, used before and after Phase 14."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

from mcp.client.client import Client
from rea_mcp.core.router import estimate_tokens
from rea_mcp.server import TOOL_NAMES, build_app
from test_phase4 import env_for, run

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "measure_schema.py"
# Kept out of the test that uses it, so that test is not itself counted as an input-refusal test.
SAMPLE = """
def helper():
    ValidationError

def test_plain():
    pass

@parametrize([ErrorCategory.INVALID_REQUEST])
def test_in_the_decorator():
    pass

def test_text():
    assert 'invalid_request'

async def test_raises():
    raises(ValidationError)
"""


def measure(*args: str) -> str:
    done = subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stderr
    return done.stdout


def figures(output: str) -> dict[str, tuple[int, int]]:
    rows = re.findall(r"^(\S+) +(\d+) +(\d+)$", output, flags=re.MULTILINE)
    return {name: (int(chars), int(tokens)) for name, chars, tokens in rows}


def test_the_total_is_the_size_of_what_a_client_receives(tmp_path: Path) -> None:
    async def listing(client: Client) -> str:
        return (await client.list_tools()).model_dump_json(by_alias=True, exclude_none=True, include={"tools"})

    received = run(build_app(env_for(tmp_path)), listing)
    assert figures(measure())["tools/list"] == (len(received), estimate_tokens(received))


def test_every_tool_has_its_own_line_and_no_tool_is_missing() -> None:
    rows = figures(measure())
    assert set(rows) == {*TOOL_NAMES, "tools/list"}
    parts = sum(rows[name][0] for name in TOOL_NAMES)
    assert parts <= rows["tools/list"][0] <= parts + 40  # the list only adds its brackets, commas and key


def test_the_invalid_argument_tests_are_listed_by_file_and_name() -> None:
    names = measure("--invalid-tests", str(ROOT / "tests")).splitlines()
    assert names == sorted(set(names))
    assert "test_phase1.py::test_bad_inputs_rejected" in names
    assert all(re.fullmatch(r"test_\w+\.py::test_\w+", name) for name in names)
    assert not any(name.startswith("test_bench_") for name in names)  # the benchmark's own files are not server input


def test_only_tests_that_name_an_input_refusal_count(tmp_path: Path) -> None:
    (tmp_path / "test_x.py").write_text(SAMPLE, encoding="utf-8")
    assert measure("--invalid-tests", str(tmp_path)).splitlines() == [
        "test_x.py::test_in_the_decorator", "test_x.py::test_raises", "test_x.py::test_text",
    ]
