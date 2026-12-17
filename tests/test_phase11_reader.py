"""Phase 11 Task 8: ``source_read`` reads what the managed tools write (XML, smali, WAT, JSON, HTML ...) and big files."""

from __future__ import annotations

import asyncio
import json
import shutil
from collections.abc import Awaitable, Callable
from pathlib import Path

import pytest
from test_phase3 import Rig, err, fact_args, frag, target_file, text_of, write

from rea_mcp.core.models import ErrorCategory

FIXTURES = Path(__file__).parent / "fixtures"
MIB = 1 << 20


async def _await(pending: Awaitable[None]) -> None:
    await pending


def run(body: Callable[[], Awaitable[None]]) -> None:
    asyncio.run(_await(body()))


def lines_file(count: int, width: int = 60) -> str:
    return "".join(f"line {i:07d} " + "x" * (width - 13) + "\n" for i in range(1, count + 1))


@pytest.mark.parametrize("suffix", [".xml", ".smali", ".wat", ".json", ".html", ".yml", ".csproj", ".htm", ".css", ".map", ".txt", ".md"])
def test_each_new_suffix_reads_by_line_range(tmp_path: Path, suffix: str) -> None:
    async def scenario() -> None:
        rig = Rig(tmp_path)
        path = write(tmp_path, f"data{suffix}", "first\nsecond\nthird\n")
        response = await rig.q({"capability": "source_read", "target": target_file(path), "start_line": 2, "end_line": 3})
        assert response.status == "ok" and text_of(response) == "second\nthird"
        outline = await rig.q({"capability": "source_outline", "target": target_file(path)})
        assert outline.status == "ok" and "plain" in text_of(outline) and "no symbols recognised" in text_of(outline)

    run(scenario)


def test_an_unsupported_suffix_still_lists_what_is_supported(tmp_path: Path) -> None:
    async def scenario() -> None:
        rig = Rig(tmp_path)
        response = await rig.q({"capability": "source_read", "target": target_file(write(tmp_path, "a.bin", "x")),
                                "start_line": 1, "end_line": 1})
        assert err(response) is ErrorCategory.INVALID_REQUEST and ".smali" in (response.error.message if response.error else "")

    run(scenario)


def test_a_3_6_MB_js_returns_lines_1_to_400(tmp_path: Path) -> None:
    async def scenario() -> None:
        rig = Rig(tmp_path)
        body = lines_file(60_000)  # 3.66 MB
        path = write(tmp_path, "big.js", body)
        assert path.stat().st_size > 3 * MIB
        first = await rig.q({"capability": "source_read", "target": target_file(path), "start_line": 1, "end_line": 400},
                            token_budget=32_000)
        assert first.status == "ok" and text_of(first).splitlines()[0].startswith("line 0000001")
        assert text_of(first).splitlines()[-1].startswith("line 0000400")
        digest = first.fragments[0].label.rsplit("@", 1)[1]
        assert len(digest) == 12  # the label carries the hash of the whole file
        far = await rig.q({"capability": "source_read", "target": target_file(path), "start_line": 59_000, "end_line": 59_002})
        assert text_of(far).splitlines()[0].startswith("line 0059000") and far.fragments[0].label.endswith(digest)

    run(scenario)


def test_outline_of_a_file_over_2_MiB_says_so(tmp_path: Path) -> None:
    async def scenario() -> None:
        rig = Rig(tmp_path)
        path = write(tmp_path, "big.js", lines_file(60_000))
        response = await rig.q({"capability": "source_outline", "target": target_file(path)})
        message = response.error.message if response.error else ""
        assert err(response) is ErrorCategory.INVALID_REQUEST and "2 MiB" in message and "source_read" in message

    run(scenario)


def test_symbol_read_over_2_MiB_says_use_a_line_range(tmp_path: Path) -> None:
    async def scenario() -> None:
        rig = Rig(tmp_path)
        path = write(tmp_path, "big.js", lines_file(60_000))
        response = await rig.q({"capability": "source_read", "target": target_file(path), "symbol": "main"})
        message = response.error.message if response.error else ""
        assert err(response) is ErrorCategory.INVALID_REQUEST and "line range" in message

    run(scenario)


def test_a_file_over_32_MiB_is_refused_clearly(tmp_path: Path) -> None:
    async def scenario() -> None:
        rig = Rig(tmp_path)
        path = tmp_path / "huge.xml"
        with path.open("wb") as handle:
            handle.truncate(33 * MIB)
        response = await rig.q({"capability": "source_read", "target": target_file(path), "start_line": 1, "end_line": 5})
        message = response.error.message if response.error else ""
        assert err(response) is ErrorCategory.INVALID_REQUEST and "32 MiB" in message

    run(scenario)


def test_a_file_of_millions_of_newlines_is_refused_not_indexed(tmp_path: Path) -> None:
    async def scenario() -> None:
        rig = Rig(tmp_path)
        path = write(tmp_path, "newlines.xml", b"\n" * 3_000_000)
        response = await rig.q({"capability": "source_read", "target": target_file(path), "start_line": 1, "end_line": 5})
        message = response.error.message if response.error else ""
        assert err(response) is ErrorCategory.INVALID_REQUEST and "lines" in message

    run(scenario)


def test_a_one_line_3_6_MB_file_is_cut_by_the_token_budget(tmp_path: Path) -> None:
    async def scenario() -> None:
        rig = Rig(tmp_path)
        path = write(tmp_path, "min.js", "var a=" + "1+" * 1_800_000 + "1;")
        response = await rig.q({"capability": "source_read", "target": target_file(path), "start_line": 1, "end_line": 1},
                               token_budget=32_000)
        assert response.status == "ok" and len(response.fragments) == 1
        text = text_of(response)
        assert text.startswith("var a=1+1+") and "[cut:" in text and len(text) < 100_000
        small = await rig.q({"capability": "source_read", "target": target_file(path), "start_line": 1, "end_line": 1})
        assert err(small) is ErrorCategory.BUDGET_TOO_SMALL  # the default budget says so; it does not crash

    run(scenario)


def test_existing_languages_still_index_symbols(tmp_path: Path) -> None:
    async def scenario() -> None:
        rig = Rig(tmp_path)
        path = write(tmp_path, "small.js", "function alpha() {\n  return 1;\n}\nfunction beta() {\n  return 2;\n}\n")
        outline = await rig.q({"capability": "source_outline", "target": target_file(path)})
        assert "alpha" in text_of(outline) and "beta" in text_of(outline) and "c_like" in text_of(outline)
        one = await rig.q({"capability": "source_read", "target": target_file(path), "symbol": "beta"})
        assert "return 2" in text_of(one)

    run(scenario)


def test_a_normal_slice_is_still_one_fragment(tmp_path: Path) -> None:
    async def scenario() -> None:
        rig = Rig(tmp_path)
        path = write(tmp_path, "a.smali", lines_file(200))
        response = await rig.q({"capability": "source_read", "target": target_file(path), "start_line": 1, "end_line": 200},
                               token_budget=32_000)
        assert response.status == "ok" and len(response.fragments) == 1 and response.meta is not None and response.meta.truncated is False

    run(scenario)


def test_a_fact_citing_a_new_suffix_fragment_is_recorded(tmp_path: Path) -> None:
    async def scenario() -> None:
        rig = Rig(tmp_path, ledger_dir=tmp_path / "ledgers")
        path = write(tmp_path, "AndroidManifest.xml", '<manifest package="com.example"/>\n')
        fragment = await rig.q({"capability": "source_read", "target": target_file(path), "start_line": 1, "end_line": 1})
        fact = await rig.m(fact_args("the package is com.example", frag(fragment.fragments[0].hash)))
        assert fact.status == "ok", fact

    run(scenario)


def test_old_ledger_journal_still_loads(tmp_path: Path) -> None:
    """A journal written by the Phase 10 code (before this change) verifies and lists under this one."""
    ledgers = tmp_path / "ledgers"
    ledgers.mkdir()
    shutil.copy(FIXTURES / "ledger" / "phase10_default__main.jsonl", ledgers / "default__main.jsonl")
    first = json.loads((ledgers / "default__main.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert first["type"] == "journal"

    async def scenario() -> None:
        rig = Rig(tmp_path, ledger_dir=ledgers, extra_env={"REA_LEDGER_ALLOW_WORKSPACE_MISMATCH": "1"})  # another folder wrote it
        response = await rig.send("rea_query", {"capability": "ledger_list"}, session="default")
        assert response.status == "ok" and "parse copies its input into an 8 byte buffer" in text_of(response), response

    run(scenario)
