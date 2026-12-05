"""validate_tree reports every way a public task folder can be wrong, and never prints the offending text."""

from __future__ import annotations

import hashlib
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


def test_debug_directory_is_reported(tmp_path: Path) -> None:
    _task(tmp_path, "one", make_pe(debug_pdb="x.pdb", sections=[".text"], payload=b"abc"))
    problems = validate_tree(tmp_path)
    assert problems
    assert all(p.startswith("one") for p in problems)
    assert any("debug" in p for p in problems)


def test_username_string_is_reported_without_echoing_it(tmp_path: Path) -> None:
    _task(tmp_path, "one", make_pe(debug_pdb=None, sections=[".text"], payload=b"see /home/YAZZ9/stuff"))
    problems = validate_tree(tmp_path)
    assert len(problems) == 1
    assert problems[0].startswith("one") and "a.exe" in problems[0]
    assert "yazz9" not in problems[0].lower()


def test_other_forbidden_strings_are_reported(tmp_path: Path) -> None:
    for name, text in [("p1", b"x rea-data y"), ("p2", b"bench-private"), ("p3", rb"C:\Users\bob"), ("p4", b"main.cpp"), ("p5", b"x.PDB")]:
        _task(tmp_path, name, make_pe(debug_pdb=None, sections=[".text"], payload=text))
    problems = validate_tree(tmp_path)
    assert sorted(p.split(":")[0] for p in problems) == ["p1", "p2", "p3", "p4", "p5"]


def test_complete_flag_checks_tier_counts(tmp_path: Path) -> None:
    _task(tmp_path, "one")
    assert validate_tree(tmp_path) == []
    problems = validate_tree(tmp_path, complete=True)
    assert len(problems) == 4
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
    assert validate_tree(ROOT / "bench") == []


def test_cli_reports_and_exits(tmp_path: Path) -> None:
    _task(tmp_path, "one")
    cli = [sys.executable, "-m", "rea_bench", "validate", "--bench-root", str(tmp_path)]
    good = subprocess.run(cli, cwd=ROOT / "bench", capture_output=True, text=True)
    assert good.returncode == 0 and good.stdout.strip() == "OK (1 tasks)"
    bad = subprocess.run([*cli, "--complete"], cwd=ROOT / "bench", capture_output=True, text=True)
    assert bad.returncode == 1 and "tree:" in bad.stdout
