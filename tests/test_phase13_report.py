"""Phase 13.5: ``rea-mcp-report`` turns one episode's ledger into Markdown plus an ``evidence/`` folder of cited slices."""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import Mapping
from pathlib import Path

import pytest
from platform_support import dir_link
from test_phase3 import C_SOURCE, Rig, fact_args, first_hash, frag, text_of, write

from rea_mcp import report
from rea_mcp.core import fsafe
from rea_mcp.core.models import SourceLocator
from rea_mcp.core.security import LEDGER_DIR_ENV, ROOTS_ENV

LINK = re.compile(r"\]\(([^)\s]+)\)")
EXE = {"name": "app.exe", "sha256": "ab" * 32}
DLL = {"name": "plugin.dll", "sha256": "cd" * 32}


def environment(root: Path, ledgers: Path, **extra: str) -> dict[str, str]:
    return {ROOTS_ENV: str(root), LEDGER_DIR_ENV: str(ledgers), **extra}


async def record(rig: Rig, path: Path, *, lines: tuple[int, int] = (8, 10), claim: str = "parse copies its input") -> str:
    read = await rig.q({"capability": "source_read", "target": {"kind": "file", "path": str(path)}, "start_line": lines[0], "end_line": lines[1]})
    out = await rig.m(fact_args(claim, frag(first_hash(read))) | {"binaries": [EXE, DLL]})
    assert out.status == "ok", out
    return text_of(out)


def make(tmp_path: Path, *, source: str = C_SOURCE) -> tuple[Path, Path, Path]:
    """A root with one source file, a ledger folder holding one episode with one fact, a hypothesis and a gap."""
    root, ledgers = tmp_path / "src", tmp_path / "ledgers"
    path = write(root / "sub", "a.c", source)

    async def scenario() -> None:
        rig = Rig(root, ledger_dir=ledgers)
        await record(rig, path)
        await rig.m({"capability": "ledger_record_hypothesis", "claim": "the key is folded", "required_evidence": [{"description": "show the loop"}]})
        await rig.m({"capability": "ledger_declare_gap", "reason": "not_analyzed", "scope": "the DLL was never opened"})

    asyncio.run(scenario())
    return root, ledgers, path


def run(tmp_path: Path, root: Path, ledgers: Path, *extra: str, out: str = "out", env: Mapping[str, str] | None = None) -> tuple[int, Path, list[str]]:
    said: list[str] = []
    target = tmp_path / out
    code = report.main(["--episode", "main", "--out", str(target), *extra], environ=env or environment(root, ledgers), emit=said.append)
    return code, target, said


def test_the_report_has_one_section_per_kind_and_never_mixes_them(tmp_path: Path) -> None:
    root, ledgers, _ = make(tmp_path)
    code, out, said = run(tmp_path, root, ledgers)
    assert code == 0, said
    text = (out / "report.md").read_text(encoding="utf-8")
    facts, hypotheses, gaps = (text.index(h) for h in ("## Confirmed facts", "## Hypotheses", "## Unanalyzed gaps"))
    assert facts < hypotheses < gaps
    assert "parse copies its input" in text[facts:hypotheses] and "the key is folded" not in text[facts:hypotheses]
    assert "the key is folded" in text[hypotheses:gaps] and "NOT a fact" in text[hypotheses:gaps]
    assert "the DLL was never opened" in text[gaps:]
    assert "has open gaps" in text.lower()


def test_every_link_resolves_and_no_path_leaves_the_report_folder(tmp_path: Path) -> None:
    root, ledgers, _ = make(tmp_path)
    code, out, _ = run(tmp_path, root, ledgers)
    assert code == 0
    text = (out / "report.md").read_text(encoding="utf-8")
    links = LINK.findall(text)
    assert links, "the fact cites a slice, so there is at least one link"
    for link in links:
        assert not link.startswith(("/", "\\")) and ":" not in link and ".." not in link, link
        assert (out / link).is_file(), link
    everything = text + "".join(p.read_text(encoding="utf-8") for p in (out / "evidence").iterdir())
    assert str(root) not in everything and str(tmp_path) not in everything


def test_the_evidence_file_holds_the_cited_lines_and_says_the_file_is_unchanged(tmp_path: Path) -> None:
    root, ledgers, _ = make(tmp_path)
    _, out, _ = run(tmp_path, root, ledgers)
    text = (out / "report.md").read_text(encoding="utf-8")
    slice_file = out / LINK.findall(text)[0]
    body = slice_file.read_text(encoding="utf-8")
    cited = "\n".join(C_SOURCE.splitlines()[7:10])
    assert cited in body and "sub/a.c" in body and "lines 8-10" in body
    assert "unchanged since recorded" in text and "changed since recorded" not in text.replace("unchanged since recorded", "")


def test_a_source_file_that_changed_is_marked_in_the_report_and_the_slice(tmp_path: Path) -> None:
    root, ledgers, path = make(tmp_path)
    path.write_text(C_SOURCE.replace("strcpy", "strncpy"), encoding="utf-8")
    code, out, said = run(tmp_path, root, ledgers)
    assert code == 0 and any("changed" in line for line in said)
    text = (out / "report.md").read_text(encoding="utf-8")
    assert "changed since recorded" in text and "unchanged since recorded" not in text
    body = (out / LINK.findall(text)[0]).read_text(encoding="utf-8")
    assert "changed since recorded" in body and "as it is now" in body


def test_a_source_file_that_is_gone_is_said_so_and_has_no_link(tmp_path: Path) -> None:
    root, ledgers, path = make(tmp_path)
    path.unlink()
    code, out, _ = run(tmp_path, root, ledgers)
    assert code == 0
    text = (out / "report.md").read_text(encoding="utf-8")
    assert "source file not found" in text and not LINK.findall(text)
    assert not list((out / "evidence").iterdir())


def test_the_binaries_a_fact_names_are_listed_with_their_full_hashes(tmp_path: Path) -> None:
    root, ledgers, _ = make(tmp_path)
    _, out, _ = run(tmp_path, root, ledgers)
    text = (out / "report.md").read_text(encoding="utf-8")
    assert "app.exe" in text and "plugin.dll" in text and EXE["sha256"] in text and DLL["sha256"] in text


def test_a_slice_with_code_fences_cannot_break_out_of_its_block(tmp_path: Path) -> None:
    source = "line one\n```\nline three\n````\nline five\n"
    root, ledgers = tmp_path / "src", tmp_path / "ledgers"
    path = write(root, "notes.md", source)

    async def scenario() -> None:
        await record(Rig(root, ledger_dir=ledgers), path, lines=(1, 5), claim="the notes contain fences")

    asyncio.run(scenario())
    _, out, _ = run(tmp_path, root, ledgers)
    link = LINK.findall((out / "report.md").read_text(encoding="utf-8"))[0]
    body = (out / link).read_text(encoding="utf-8")
    opening = next(line for line in body.splitlines() if line.endswith("text") and line.startswith("`")).removesuffix("text")
    assert len(opening) >= 5  # longer than the longest run inside the slice
    closing = [line for line in body.splitlines() if line == opening]
    assert len(closing) == 1 and body.count(opening) == 2  # opened once, closed once, nothing inside matches


def test_secrets_in_a_slice_are_masked_only_when_the_operator_asked_for_redaction(tmp_path: Path) -> None:
    source = "int a;\nchar *k = \"AKIAABCDEFGHIJKLMNOP\";\nint b;\n"
    root, ledgers = tmp_path / "src", tmp_path / "ledgers"
    path = write(root, "k.c", source)
    asyncio.run(record(Rig(root, ledger_dir=ledgers), path, lines=(1, 3), claim="a key is embedded"))
    _, plain, _ = run(tmp_path, root, ledgers, out="plain")
    _, masked, _ = run(tmp_path, root, ledgers, out="masked", env=environment(root, ledgers, REA_REDACT_ARTIFACTS="on"))
    assert "AKIAABCDEFGHIJKLMNOP" in "".join(p.read_text(encoding="utf-8") for p in (plain / "evidence").iterdir())
    assert "AKIAABCDEFGHIJKLMNOP" not in "".join(p.read_text(encoding="utf-8") for p in (masked / "evidence").iterdir())


def test_an_output_folder_that_has_anything_in_it_is_refused_and_nothing_is_overwritten(tmp_path: Path) -> None:
    root, ledgers, _ = make(tmp_path)
    taken = tmp_path / "out"
    taken.mkdir()
    keep = taken / "report.md"
    keep.write_text("mine", encoding="utf-8")
    code, _, said = run(tmp_path, root, ledgers)
    assert code == 2 and keep.read_text(encoding="utf-8") == "mine" and any("not empty" in line for line in said)
    keep.unlink()
    assert run(tmp_path, root, ledgers)[0] == 0  # an empty existing folder is fine
    assert run(tmp_path, root, ledgers)[0] == 2  # a second run does not overwrite the first


def test_a_tampered_journal_is_refused_and_writes_nothing(tmp_path: Path) -> None:
    root, ledgers, _ = make(tmp_path)
    journal = next(ledgers.glob("*.jsonl"))
    journal.write_text(journal.read_text(encoding="utf-8").replace("parse copies its input", "parse copies its inpuX"), encoding="utf-8")
    code, out, said = run(tmp_path, root, ledgers)
    assert code == 2 and not out.exists() and any("journal" in line for line in said)


def test_an_unknown_episode_or_a_missing_ledger_folder_is_an_error_not_an_empty_report(tmp_path: Path) -> None:
    root, ledgers, _ = make(tmp_path)
    said: list[str] = []
    assert report.main(["--episode", "nope", "--out", str(tmp_path / "o1")], environ=environment(root, ledgers), emit=said.append) == 2
    assert report.main(["--episode", "main", "--out", str(tmp_path / "o2")], environ={ROOTS_ENV: str(root)}, emit=said.append) == 2
    assert not (tmp_path / "o1").exists() and not (tmp_path / "o2").exists()


def test_two_sessions_for_one_episode_need_a_choice(tmp_path: Path) -> None:
    root, ledgers = tmp_path / "src", tmp_path / "ledgers"
    path = write(root, "a.c", C_SOURCE)

    async def scenario() -> None:
        for session in ("sess-0001", "sess-0002"):
            rig = Rig(root, ledger_dir=ledgers)
            read = await rig.send("rea_query", {"capability": "source_read", "target": {"kind": "file", "path": str(path)}, "symbol": "parse"}, session=session)
            await rig.send("rea_mutate", fact_args(f"claim from {session}", frag(first_hash(read))), session=session)

    asyncio.run(scenario())
    code, out, said = run(tmp_path, root, ledgers)
    assert code == 2 and not out.exists() and any("--session" in line for line in said)
    code, out, _ = run(tmp_path, root, ledgers, "--session", "sess-0002")
    assert code == 0 and "claim from sess-0002" in (out / "report.md").read_text(encoding="utf-8")
    assert "claim from sess-0001" not in (out / "report.md").read_text(encoding="utf-8")


def test_a_fact_from_a_receipt_or_a_decompiler_has_no_slice_and_says_why(tmp_path: Path) -> None:
    root, ledgers = tmp_path / "src", tmp_path / "ledgers"
    root.mkdir()

    async def scenario() -> None:
        rig = Rig(root, ledger_dir=ledgers)
        out = await rig.q({"capability": "source_read", "target": {"kind": "decompile", "address": 0x401000}, "start_line": 1, "end_line": 2})
        assert (await rig.m(fact_args("it adds one", frag(first_hash(out))))).status == "ok"

    asyncio.run(scenario())
    code, out, _ = run(tmp_path, root, ledgers)
    text = (out / "report.md").read_text(encoding="utf-8")
    assert code == 0 and "it adds one" in text and "no source file" in text and not LINK.findall(text)


def test_the_report_names_the_journal_head_so_it_can_be_matched_to_the_ledger(tmp_path: Path) -> None:
    root, ledgers, _ = make(tmp_path)
    _, out, _ = run(tmp_path, root, ledgers)
    head = json.loads(next(ledgers.glob("*.jsonl")).read_text(encoding="utf-8").splitlines()[-1])["hash"]
    assert head in (out / "report.md").read_text(encoding="utf-8")


def test_the_command_is_installed_as_rea_mcp_report() -> None:
    pyproject = (Path(__file__).resolve().parent.parent / "pyproject.toml").read_text(encoding="utf-8")
    assert 'rea-mcp-report = "rea_mcp.report:main"' in pyproject


@pytest.mark.parametrize("episode", ["../x", "a b", "", "x" * 40])
def test_a_bad_episode_name_is_refused(tmp_path: Path, episode: str) -> None:
    said: list[str] = []
    code = report.main(["--episode", episode, "--out", str(tmp_path / "o")], environ=environment(tmp_path, tmp_path), emit=said.append)
    assert code == 2 and not (tmp_path / "o").exists()


def test_analyst_text_keeps_plain_punctuation_and_cannot_make_links_or_html(tmp_path: Path) -> None:
    root, ledgers = tmp_path / "src", tmp_path / "ledgers"
    path = write(root, "a.c", C_SOURCE)
    claim = "copy (unchecked) at [x](evil.md) <b>bold</b> *star*"
    asyncio.run(record(Rig(root, ledger_dir=ledgers), path, lines=(8, 8), claim=claim))
    _, out, _ = run(tmp_path, root, ledgers)
    text = (out / "report.md").read_text(encoding="utf-8")
    assert "copy (unchecked)" in text and "line 8" in text and "lines 8-8" not in text
    assert "evil.md" in text and "](evil.md)" not in text.replace("\\](evil.md)", "")
    assert "<b>" not in text and "\\<b\\>" in text
    assert all((out / link).is_file() for link in LINK.findall(text) if link != "evil.md")


def test_the_report_folder_and_every_file_in_it_are_private_to_the_owner(tmp_path: Path) -> None:
    root, ledgers, _ = make(tmp_path)
    code, out, said = run(tmp_path, root, ledgers)
    assert code == 0, said
    paths = [out, out / "evidence", out / "report.md", *(out / "evidence").iterdir()]
    assert len(paths) > 3
    assert all(fsafe.is_private(path) for path in paths), [str(p) for p in paths if not fsafe.is_private(p)]


def test_a_link_as_the_output_folder_is_refused_and_its_target_is_left_alone(tmp_path: Path) -> None:
    root, ledgers, _ = make(tmp_path)
    real = tmp_path / "real"
    real.mkdir()
    dir_link(tmp_path / "out", real)
    code, _, said = run(tmp_path, root, ledgers)
    assert code == 2 and any("link" in line for line in said) and not list(real.iterdir())


def test_a_backtick_in_a_binary_name_or_a_path_cannot_end_the_code_span(tmp_path: Path) -> None:
    root, ledgers = tmp_path / "src", tmp_path / "ledgers"
    path = write(root, "a`b.c", C_SOURCE)

    async def scenario() -> None:
        rig = Rig(root, ledger_dir=ledgers)
        read = await rig.q({"capability": "source_read", "target": {"kind": "file", "path": str(path)}, "start_line": 8, "end_line": 10})
        out = await rig.m(fact_args("odd names", frag(first_hash(read))) | {"binaries": [{"name": "x`y.exe", "sha256": "ab" * 32}]})
        assert out.status == "ok", out

    asyncio.run(scenario())
    code, out, _ = run(tmp_path, root, ledgers)
    text = (out / "report.md").read_text(encoding="utf-8")
    assert code == 0 and "`` x`y.exe ``" in text
    body = next((out / "evidence").iterdir()).read_text(encoding="utf-8")
    assert "`` a`b.c ``" in body


def test_the_same_text_cited_from_two_places_gets_two_evidence_files() -> None:
    first = SourceLocator(path="one.c", file_hash="a" * 64, start_line=1, end_line=3)
    second = SourceLocator(path="two.c", file_hash="a" * 64, start_line=1, end_line=3)
    lower = SourceLocator(path="one.c", file_hash="a" * 64, start_line=5, end_line=7)
    names = {report.evidence_name("f" * 64, s) for s in (first, second, lower)}
    assert len(names) == 3 and report.evidence_name("f" * 64, first) == report.evidence_name("f" * 64, first)
    assert all(re.fullmatch(r"[0-9a-f]{16}\.md", name) for name in names)


def test_a_failed_write_leaves_nothing_behind(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root, ledgers, _ = make(tmp_path)
    real = report._write_new
    calls: list[Path] = []

    def flaky(path: Path, text: str) -> None:
        calls.append(path)
        if len(calls) == 2:
            raise OSError("disk full")
        real(path, text)

    monkeypatch.setattr(report, "_write_new", flaky)
    code, out, said = run(tmp_path, root, ledgers)
    assert code == 2 and len(calls) == 2 and any("disk full" in line for line in said)
    assert not out.exists()
    out.mkdir()  # an existing empty folder stays, empty
    calls.clear()
    assert run(tmp_path, root, ledgers)[0] == 2 and out.is_dir() and not list(out.iterdir())
