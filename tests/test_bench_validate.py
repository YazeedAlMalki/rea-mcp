"""validate_tree reports every way a public task folder can be wrong, and never prints the offending text."""

from __future__ import annotations

import hashlib
import struct
import subprocess
import sys
from pathlib import Path

from bench_fakes import make_pe
from rea_bench.tasks import validate_tree

ROOT = Path(__file__).resolve().parent.parent
CLEAN = make_pe(debug_pdb=None, sections=[".text"], payload=b"hello world")


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _task(
    root: Path,
    task_id: str,
    data: bytes = CLEAN,
    *,
    tier: str = "crackme",
    declared: bytes | None = None,
    write: bool = True,
    packer: str | None = None,
) -> None:
    folder = root / "tasks" / task_id
    folder.mkdir(parents=True, exist_ok=True)
    if write:
        (folder / "a.exe").write_bytes(data)
    digest = _digest(data if declared is None else declared)
    extra = f'packer = "{packer}"\n' if packer else ""
    (folder / "task.toml").write_text(
        f'id = "{task_id}"\ntier = "{tier}"\nquestion = "What is it?"\n'
        f'files = ["a.exe"]\ndeterministic_build = true\n{extra}'
        f'[fields]\nx = "a value"\n[sha256]\n"a.exe" = "{digest}"\n',
        encoding="utf-8",
    )


def test_clean_tree_has_no_problems(tmp_path: Path) -> None:
    _task(tmp_path, "one")
    assert validate_tree(tmp_path) == []


def test_empty_tree_has_no_problems(tmp_path: Path) -> None:
    assert validate_tree(tmp_path) == []


def test_hash_mismatch_is_reported(tmp_path: Path) -> None:
    _task(tmp_path, "one", declared=b"something else")
    problems = validate_tree(tmp_path)
    assert len(problems) == 1
    assert problems[0].startswith("one") and "sha256" in problems[0]


def test_missing_file_is_reported(tmp_path: Path) -> None:
    _task(tmp_path, "one", write=False)
    problems = validate_tree(tmp_path)
    assert len(problems) == 1
    assert problems[0].startswith("one") and "missing" in problems[0]


def test_codeview_debug_entry_is_reported(tmp_path: Path) -> None:
    _task(tmp_path, "one", make_pe(debug_pdb="x.pdb", sections=[".text"], payload=b"abc"))
    problems = validate_tree(tmp_path)
    assert problems
    assert all(p.startswith("one") for p in problems)
    assert any("debug entry of type 2" in p for p in problems)


def test_repro_only_debug_entry_is_allowed(tmp_path: Path) -> None:
    for index, kinds in enumerate([[16], [13], [12], [14], [20], [12, 13, 14, 16, 20]]):
        _task(tmp_path, f"t{index}", make_pe(debug_pdb=None, sections=[".text"], payload=b"abc", debug_types=kinds))
    assert validate_tree(tmp_path) == []


def test_one_line_per_distinct_disallowed_type(tmp_path: Path) -> None:
    _task(tmp_path, "one", make_pe(debug_pdb=None, sections=[".text"], payload=b"abc", debug_types=[16, 9, 9, 2]))
    problems = validate_tree(tmp_path)
    assert [p.rsplit(" ", 1)[1] for p in problems] == ["2", "9"]


def test_all_zero_debug_entry_is_allowed(tmp_path: Path) -> None:
    _task(tmp_path, "one", make_pe(debug_pdb=None, sections=[".text"], payload=b"abc", debug_types=[0]))
    assert validate_tree(tmp_path) == []


def test_nonzero_type_zero_entry_is_reported(tmp_path: Path) -> None:
    image = bytearray(make_pe(debug_pdb=None, sections=[".text"], payload=b"abc", debug_types=[0]))
    image[0x600 + 4 : 0x600 + 8] = b"\x01\x00\x00\x00"
    _task(tmp_path, "one", bytes(image))
    problems = validate_tree(tmp_path)
    assert len(problems) == 1 and "debug entry of type 0" in problems[0]


def test_unreadable_debug_directory_is_reported(tmp_path: Path) -> None:
    image = bytearray(make_pe(debug_pdb=None, sections=[".text"], payload=b"abc", debug_types=[16]))
    struct.pack_into("<I", image, 0x138, 0x90000)
    _task(tmp_path, "one", bytes(image))
    problems = validate_tree(tmp_path)
    assert len(problems) == 1 and "cannot be read" in problems[0]


def test_debug_directory_size_that_is_not_whole_entries_is_unreadable(tmp_path: Path) -> None:
    for index, size in enumerate((8, 30)):
        image = bytearray(make_pe(debug_pdb=None, sections=[".text"], payload=b"abc", debug_types=[16]))
        struct.pack_into("<I", image, 0x13C, size)
        _task(tmp_path, f"t{index}", bytes(image))
    problems = validate_tree(tmp_path)
    assert sorted(p.split(":")[0] for p in problems) == ["t0", "t1"]
    assert all("cannot be read" in p for p in problems)


def test_non_pe_file_is_scanned_for_user_and_store_paths(tmp_path: Path) -> None:
    folder = tmp_path / "tasks" / "one"
    folder.mkdir(parents=True)
    data = b'{"a": "C:\\Users\\bob"}' + b"\x00\x01" + b'{"b": "rea-data"}'
    (folder / "app.asar").write_bytes(data)
    (folder / "task.toml").write_text(
        'id = "one"\ntier = "crackme"\nquestion = "What is it?"\nfiles = ["app.asar"]\n'
        'deterministic_build = true\n[fields]\nx = "a value"\n[sha256]\n'
        f'"app.asar" = "{_digest(data)}"\n',
        encoding="utf-8",
    )
    problems = validate_tree(tmp_path)
    assert len(problems) == 2
    assert any("a user-profile path" in p for p in problems)
    assert any("a private-store path" in p for p in problems)


def test_short_machine_code_run_is_not_a_source_name(tmp_path: Path) -> None:
    for name, text in [("p1", b"r.H"), ("p2", b"x.c"), ("p3", b"xy.cs")]:
        _task(tmp_path, name, make_pe(debug_pdb=None, sections=[".text"], payload=b"\x00" + text + b"\x00"))
    assert validate_tree(tmp_path) == []


def test_file_name_with_three_char_stem_is_reported(tmp_path: Path) -> None:
    for name, text in [("p1", b"abc.cpp"), ("p2", b"ABC.H"), ("p3", b"my-file_1.c")]:
        _task(tmp_path, name, make_pe(debug_pdb=None, sections=[".text"], payload=b"\x00" + text + b"\x00"))
    problems = validate_tree(tmp_path)
    assert sorted(p.split(":")[0] for p in problems) == ["p1", "p2", "p3"]


def test_path_with_separator_is_reported(tmp_path: Path) -> None:
    for name, text in [("p1", b"a/b.c"), ("p2", b"x" + chr(92).encode() + b"y.h")]:
        _task(tmp_path, name, make_pe(debug_pdb=None, sections=[".text"], payload=b"\x00" + text + b"\x00"))
    problems = validate_tree(tmp_path)
    assert sorted(p.split(":")[0] for p in problems) == ["p1", "p2"]


def test_a_plain_file_next_to_the_task_folders_is_not_a_task(tmp_path: Path) -> None:
    _task(tmp_path, "one")
    (tmp_path / "tasks" / ".gitattributes").write_text("* -text", encoding="utf-8")
    assert validate_tree(tmp_path) == []


def test_username_string_is_reported_without_echoing_it(tmp_path: Path) -> None:
    _task(tmp_path, "one", make_pe(debug_pdb=None, sections=[".text"], payload=b"see /home/YAZZ9/stuff"))
    problems = validate_tree(tmp_path)
    assert len(problems) == 1
    assert problems[0].startswith("one") and "a.exe" in problems[0]
    assert "yazz9" not in problems[0].lower()


def test_other_forbidden_strings_are_reported(tmp_path: Path) -> None:
    for name, text in [("p1", b"x rea-data y"), ("p2", b"bench-private"), ("p3", rb"C:\Users\bob"), ("p4", b"main.cpp"), ("p5", b"main.PDB")]:
        _task(tmp_path, name, make_pe(debug_pdb=None, sections=[".text"], payload=text))
    problems = validate_tree(tmp_path)
    assert sorted(p.split(":")[0] for p in problems) == ["p1", "p2", "p3", "p4", "p5"]


def test_complete_flag_checks_tier_counts(tmp_path: Path) -> None:
    _task(tmp_path, "one")
    assert validate_tree(tmp_path) == []
    problems = validate_tree(tmp_path, complete=True)
    assert len(problems) == 5  # four tiers short, plus the dynamic tier (Phase 12) that needs exactly one
    assert "tree: expected 1 dynamic tasks, found 0" in problems
    assert all(p.startswith("tree:") for p in problems)


def test_packed_task_without_upx_or_custom_is_reported(tmp_path: Path) -> None:
    _task(tmp_path, "one", tier="packed")
    problems = validate_tree(tmp_path)
    assert len(problems) == 1 and problems[0].startswith("one") and "pack" in problems[0]


def test_packed_task_with_upx_sections_or_custom_packer_passes(tmp_path: Path) -> None:
    _task(tmp_path, "one", make_pe(debug_pdb=None, sections=["UPX0", "UPX1"], payload=b"abc"), tier="packed")
    _task(tmp_path, "two", tier="packed", packer="custom")
    assert validate_tree(tmp_path) == []


def test_packer_on_unpacked_task_is_reported(tmp_path: Path) -> None:
    _task(tmp_path, "one", packer="upx")
    problems = validate_tree(tmp_path)
    assert len(problems) == 1 and problems[0].startswith("one")


def test_bad_card_becomes_a_problem(tmp_path: Path) -> None:
    folder = tmp_path / "tasks" / "one"
    folder.mkdir(parents=True)
    (folder / "task.toml").write_text("id = 3\n", encoding="utf-8")
    problems = validate_tree(tmp_path)
    assert len(problems) == 1 and problems[0].startswith("tree:")


def test_repository_bench_tree_validates() -> None:
    assert validate_tree(ROOT / "bench", complete=True) == []


def test_cli_reports_and_exits(tmp_path: Path) -> None:
    _task(tmp_path, "one")
    cli = [sys.executable, "-m", "rea_bench", "validate", "--bench-root", str(tmp_path)]
    good = subprocess.run(cli, cwd=ROOT / "bench", capture_output=True, text=True)
    assert good.returncode == 0 and good.stdout.strip() == "OK (1 tasks)"
    bad = subprocess.run([*cli, "--complete"], cwd=ROOT / "bench", capture_output=True, text=True)
    assert bad.returncode == 1 and "tree:" in bad.stdout
