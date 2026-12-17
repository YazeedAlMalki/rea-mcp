"""The tools folder: command-line tools every run is given on purpose, found by PATH and recorded in the summary."""

from __future__ import annotations

from pathlib import Path

import pytest

from rea_bench.toolsdir import check_tools_dir, describe_tools, tool_folders


def _tools(tmp_path: Path) -> Path:
    root = tmp_path / "tools"
    (root / "zeta-1.0").mkdir(parents=True)
    (root / "alpha-2.0").mkdir()
    (root / "alpha-2.0" / "alpha.exe").write_bytes(b"alpha")
    (root / "zeta-1.0" / "zeta.exe").write_bytes(b"zeta")
    (root / "notes.txt").write_text("not a tool", encoding="utf-8")
    return root


def test_tool_folders_are_the_subfolders_in_name_order(tmp_path: Path) -> None:
    root = _tools(tmp_path)
    assert tool_folders(root) == [root / "alpha-2.0", root / "zeta-1.0"]


def test_description_names_each_tool_and_fingerprints_its_files(tmp_path: Path) -> None:
    root = _tools(tmp_path)
    first = describe_tools(root)
    assert [line.split()[0] for line in first] == ["alpha-2.0", "zeta-1.0"]
    assert describe_tools(root) == first
    (root / "alpha-2.0" / "alpha.exe").write_bytes(b"changed")
    second = describe_tools(root)
    assert second[0] != first[0]
    assert second[1] == first[1]


def test_a_renamed_file_changes_the_fingerprint(tmp_path: Path) -> None:
    root = _tools(tmp_path)
    first = describe_tools(root)
    (root / "alpha-2.0" / "alpha.exe").rename(root / "alpha-2.0" / "beta.exe")
    assert describe_tools(root)[0] != first[0]


def test_a_good_tools_folder_has_no_problems(tmp_path: Path) -> None:
    assert check_tools_dir(_tools(tmp_path), tmp_path / "runs", [tmp_path / "store"]) == []


def test_a_missing_or_empty_folder_is_refused(tmp_path: Path) -> None:
    assert check_tools_dir(tmp_path / "nope", tmp_path / "runs", []) != []
    (tmp_path / "empty").mkdir()
    assert check_tools_dir(tmp_path / "empty", tmp_path / "runs", []) != []


def test_a_tools_folder_in_the_run_root_is_refused(tmp_path: Path) -> None:
    runs = tmp_path / "runs"
    root = runs / "tools"
    (root / "t-1").mkdir(parents=True)
    assert check_tools_dir(root, runs, []) != []
    assert check_tools_dir(tmp_path, runs, []) != []  # around the run root


def test_a_tools_folder_in_a_denied_place_is_refused(tmp_path: Path) -> None:
    store = tmp_path / "store"
    root = store / "tools"
    (root / "t-1").mkdir(parents=True)
    assert check_tools_dir(root, tmp_path / "runs", [store]) != []


def test_a_relative_tools_folder_gives_absolute_tool_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _tools(tmp_path)
    monkeypatch.chdir(tmp_path)
    found = tool_folders(Path(root.name))
    assert found and all(folder.is_absolute() for folder in found)
    assert [folder.name for folder in found] == [folder.name for folder in tool_folders(root)]
