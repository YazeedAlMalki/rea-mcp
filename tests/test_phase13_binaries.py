"""Phase 13.4: a fact can name the binaries it is about, and a fragment proof keeps where its text came from.

Both additions are optional and are left out of the stored JSON when empty, so a journal written before Phase 13
(``tests/data/journal_pre_phase13.jsonl``, written by the Phase 12 code) still loads and still verifies.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest
from blake3 import blake3
from pydantic import ValidationError
from test_phase3 import C_SOURCE, Rig, err, fact_args, first_hash, frag, read_symbol, text_of, write

from rea_mcp.core.models import BinaryRef, Capability, ErrorCategory, MutateRequest, RecordFactArgs, SourceLocator
from rea_mcp.evidence.ledger import EpisodeLedger, FactView, FragmentProof, Journal, LedgerRejected

DATA = Path(__file__).parent / "data" / "journal_pre_phase13.jsonl"
OLD_HEAD = "361ae2897e54e035dcc4d3aa301a40f6de032eac0b2a727606a5b0b7edc80d7b"  # printed by the Phase 12 code that wrote it
EXE = {"name": "app.exe", "sha256": "ab" * 32}
DLL = {"name": "plugin.dll", "sha256": "cd" * 32}


def load_old(path: Path) -> EpisodeLedger:
    journal = Journal(path, session="sess-fixture", episode="main", workspace_fingerprint="ab" * 32)
    return journal.load("main")


# --------------------------------------------------------------------------- #
# The argument
# --------------------------------------------------------------------------- #


def parse(binaries: object) -> RecordFactArgs:
    args = fact_args("both files agree on the key", {"kind": "range", "start": 1, "end": 2}) | {"binaries": binaries}
    request = MutateRequest.model_validate_json(json.dumps({"args": args}))
    assert isinstance(request.args, RecordFactArgs)
    return request.args


def test_a_fact_may_name_an_exe_and_a_dll() -> None:
    assert [b.name for b in parse([EXE, DLL]).binaries] == ["app.exe", "plugin.dll"]


@pytest.mark.parametrize("bad", [
    [{"name": "a.exe", "sha256": "AB" * 32}],  # upper case
    [{"name": "a.exe", "sha256": "ab" * 31}],  # too short
    [{"name": "a.exe", "sha256": "ab" * 33}],  # too long
    [{"name": "", "sha256": "ab" * 32}],
    [{"name": "..\\a.exe", "sha256": "ab" * 32}],  # a name, not a path
    [{"name": "dir/a.exe", "sha256": "ab" * 32}],
    [{"name": "a.exe", "sha256": "ab" * 32, "path": "x"}],  # no extra keys
    [{"name": f"b{i}.exe", "sha256": "ab" * 32} for i in range(9)],  # at most 8
    [EXE, EXE],  # no duplicates
    "app.exe",
])
def test_bad_binaries_are_refused_before_anything_runs(bad: object) -> None:
    with pytest.raises(ValidationError):
        parse(bad)


def test_binaries_default_to_none_and_the_model_is_exported() -> None:
    assert BinaryRef.model_validate(EXE).sha256 == "ab" * 32
    request = MutateRequest.model_validate_json(json.dumps({"args": fact_args("x is y", {"kind": "range", "start": 1, "end": 2})}))
    assert isinstance(request.args, RecordFactArgs) and request.args.binaries == ()


# --------------------------------------------------------------------------- #
# Through the server and the journal
# --------------------------------------------------------------------------- #


def test_one_fact_names_an_exe_and_a_dll_and_survives_a_restart(tmp_path: Path) -> None:
    root, journal_dir = tmp_path / "src", tmp_path / "ledgers"
    path = write(root, "a.c", C_SOURCE)

    async def first() -> str:
        rig = Rig(root, ledger_dir=journal_dir)
        proof = first_hash(await read_symbol(rig, path))
        out = await rig.m(fact_args("app.exe loads plugin.dll and hands it the key", frag(proof)) | {"binaries": [EXE, DLL]})
        assert out.status == "ok", out
        return text_of(await rig.q({"capability": "ledger_list", "view": "facts"}))

    shown = asyncio.run(first())
    assert "app.exe" in shown and "plugin.dll" in shown and ("ab" * 6) in shown and ("cd" * 6) in shown

    async def second() -> str:  # a fresh process replays and verifies the journal
        return text_of(await Rig(root, ledger_dir=journal_dir).q({"capability": "ledger_list", "view": "facts"}))

    assert asyncio.run(second()) == shown
    file = next(journal_dir.glob("*.jsonl"))
    fact = next(ev for ev in (json.loads(x)["event"] for x in file.read_text().splitlines()[1:]) if ev["type"] == "fact")
    assert fact["binaries"] == [EXE, DLL]


def test_a_fact_without_binaries_is_stored_exactly_as_before(tmp_path: Path) -> None:
    root, journal_dir = tmp_path / "src", tmp_path / "ledgers"
    path = write(root, "a.c", C_SOURCE)

    async def scenario() -> None:
        rig = Rig(root, ledger_dir=journal_dir)
        proof = first_hash(await read_symbol(rig, path))
        assert (await rig.m(fact_args("parse copies without a check", frag(proof)))).status == "ok"

    asyncio.run(scenario())
    stored = next(journal_dir.glob("*.jsonl")).read_text().splitlines()[1]
    assert '"binaries"' not in stored


def test_a_fact_that_names_a_binary_cannot_be_backed_by_a_range_alone(tmp_path: Path) -> None:
    async def scenario() -> None:
        rig = Rig(tmp_path)
        out = await rig.m(fact_args("it is there", {"kind": "range", "start": 1, "end": 2}) | {"binaries": [EXE]})
        assert err(out) is ErrorCategory.EVIDENCE_REJECTED

    asyncio.run(scenario())


# --------------------------------------------------------------------------- #
# A journal written before Phase 13
# --------------------------------------------------------------------------- #


def test_a_pre_phase_13_journal_still_loads_and_verifies() -> None:
    ledger = load_old(DATA)
    assert ledger.head == OLD_HEAD and ledger.event_count == 4
    facts = ledger.entries("facts", "any")
    assert len(facts) == 2  # the recorded fact and the one a promotion made
    assert all(isinstance(f, FactView) and f.binaries == () for f in facts)


def test_every_line_of_the_old_journal_dumps_to_the_bytes_it_was_hashed_from() -> None:
    for raw in DATA.read_text().splitlines()[1:]:
        line = json.loads(raw)
        again = json.loads(json.dumps(line))
        assert again == line
    ledger = load_old(DATA)
    stored = DATA.read_text().splitlines()[1:]
    assert [line.model_dump_json() for line in ledger.lines] == stored


def test_the_old_journal_can_be_appended_to_with_the_new_code(tmp_path: Path) -> None:
    copy = tmp_path / "j.jsonl"
    copy.write_bytes(DATA.read_bytes())
    journal = Journal(copy, session="sess-fixture", episode="main", workspace_fingerprint="ab" * 32)
    ledger = journal.load("main")
    proof = FragmentProof(
        kind="fragment", hash="44" * 32, label="x.c:L1-1@0123456789ab", capability=Capability.SOURCE_READ, generation=1,
        source=SourceLocator(path="x.c", file_hash="55" * 32, start_line=1, end_line=1),
    )
    fact = ledger.fact("new claim after the upgrade", (proof,), binaries=(BinaryRef.model_validate(EXE),))
    staged = ledger.stage([fact], 1_700_000_400)
    journal.append(staged)
    ledger.commit(staged)
    reloaded = journal.load("main")
    assert reloaded.head == ledger.head and reloaded.event_count == 5
    newest = reloaded.entries("facts", "any")[-1]
    assert isinstance(newest, FactView) and newest.binaries[0].name == "app.exe"


def test_a_changed_old_line_is_still_refused(tmp_path: Path) -> None:
    copy = tmp_path / "j.jsonl"
    copy.write_text(DATA.read_text().replace("main calls strcpy", "main calls strcat"))
    with pytest.raises(LedgerRejected):
        load_old(copy)


# --------------------------------------------------------------------------- #
# Fragment proofs keep where the text came from
# --------------------------------------------------------------------------- #


def stored_facts(journal_dir: Path) -> list[dict[str, object]]:
    file = next(journal_dir.glob("*.jsonl"))
    events = [json.loads(x)["event"] for x in file.read_text().splitlines()[1:]]
    return [ev for ev in events if ev["type"] == "fact"]


def stored_fact(journal_dir: Path) -> dict[str, object]:
    return stored_facts(journal_dir)[0]


def test_a_source_read_proof_keeps_the_relative_path_the_full_hash_and_the_lines(tmp_path: Path) -> None:
    root, journal_dir = tmp_path / "src", tmp_path / "ledgers"
    path = write(root / "sub", "a.c", C_SOURCE)

    async def scenario() -> None:
        rig = Rig(root, ledger_dir=journal_dir)
        read = await rig.q({"capability": "source_read", "target": {"kind": "file", "path": str(path)}, "start_line": 8, "end_line": 10})
        assert (await rig.m(fact_args("parse copies its input", frag(first_hash(read))))).status == "ok"

    asyncio.run(scenario())
    proofs = stored_fact(journal_dir)["proofs"]
    assert isinstance(proofs, list) and len(proofs) == 1
    source = proofs[0]["source"]
    assert source["path"] == "sub/a.c"  # relative to the root, with forward slashes, never absolute
    assert str(root) not in json.dumps(proofs)
    assert source["start_line"] == 8 and source["end_line"] == 10
    assert source["file_hash"] == blake3(path.read_bytes()).hexdigest()  # the whole file, not a 12-character prefix
    assert len(source["file_hash"]) == 64


def test_a_proof_from_decompiled_text_has_no_source(tmp_path: Path) -> None:
    async def scenario() -> None:
        rig = Rig(tmp_path / "src", ledger_dir=tmp_path / "ledgers")
        out = await rig.q({"capability": "source_read", "target": {"kind": "decompile", "address": 0x401000}, "start_line": 1, "end_line": 2})
        assert out.status == "ok", out
        assert (await rig.m(fact_args("it adds one", frag(first_hash(out))))).status == "ok"

    (tmp_path / "src").mkdir()
    asyncio.run(scenario())
    proofs = stored_fact(tmp_path / "ledgers")["proofs"]
    assert isinstance(proofs, list) and proofs and all("source" not in proof for proof in proofs)


def test_text_that_was_read_from_two_files_names_neither(tmp_path: Path) -> None:
    root, journal_dir = tmp_path / "src", tmp_path / "ledgers"
    one, two = write(root, "one.c", C_SOURCE), write(root, "two.c", C_SOURCE)

    async def scenario() -> None:
        rig = Rig(root, ledger_dir=journal_dir)
        await read_symbol(rig, one)
        later = await read_symbol(rig, two)  # same text, same fragment hash: it cannot be said which file it was
        assert (await rig.m(fact_args("same code twice", frag(first_hash(later))))).status == "ok"
        again = await read_symbol(rig, one)  # and reading one of them again does not decide it
        assert (await rig.m(fact_args("same code, third read", frag(first_hash(again))))).status == "ok"

    asyncio.run(scenario())
    for fact in stored_facts(journal_dir):
        proofs = fact["proofs"]
        assert isinstance(proofs, list) and proofs and all("source" not in proof for proof in proofs)


def test_the_same_place_read_again_keeps_the_newest_file_hash(tmp_path: Path) -> None:
    root, journal_dir = tmp_path / "src", tmp_path / "ledgers"
    path = write(root, "one.c", C_SOURCE)

    async def scenario() -> None:
        rig = Rig(root, ledger_dir=journal_dir)
        await read_symbol(rig, path)
        path.write_text(C_SOURCE + "// a later edit elsewhere in the file\n", encoding="utf-8")
        later = await read_symbol(rig, path)  # same lines, same text, a different whole-file hash
        assert (await rig.m(fact_args("same place", frag(first_hash(later))))).status == "ok"

    asyncio.run(scenario())
    proofs = stored_fact(journal_dir)["proofs"]
    assert isinstance(proofs, list) and proofs[0]["source"]["path"] == "one.c"
    assert proofs[0]["source"]["file_hash"] == blake3(path.read_bytes()).hexdigest()
