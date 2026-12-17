"""Phase 11, tasks 2-3: writing extracted files into a job folder, and reading the worker's byte stream."""

from __future__ import annotations

from pathlib import Path

import pytest

from rea_mcp.core import extract
from rea_mcp.core.extract import UnsafePathError, safe_write
from tests.platform_support import dir_link, is_link


def _tree(path: Path) -> list[str]:
    return sorted(str(p.relative_to(path)) for p in path.rglob("*"))


def test_safe_write_returns_the_path_and_writes_exact_bytes(tmp_path: Path) -> None:
    data = bytes(range(256)) * 3
    written = safe_write(tmp_path, "src/app/main.js", data)
    assert written == tmp_path / "src" / "app" / "main.js" and written.read_bytes() == data


@pytest.mark.parametrize("name", ["..\\x", "../x", "a/../../b", "/abs", "C:\\x", "a:stream", "CON", "x.", "a//b", ""])
def test_safe_write_refuses_and_writes_nothing(tmp_path: Path, name: str) -> None:
    root = tmp_path / "job"
    root.mkdir()
    before = _tree(tmp_path)
    with pytest.raises(UnsafePathError):
        safe_write(root, name, b"x")
    assert _tree(tmp_path) == before


def test_two_names_differing_only_in_case_are_refused(tmp_path: Path) -> None:
    safe_write(tmp_path, "A/b.js", b"1")
    with pytest.raises(UnsafePathError, match="case"):
        safe_write(tmp_path, "a/B.js", b"2")
    with pytest.raises(UnsafePathError, match="case"):
        safe_write(tmp_path, "A/B.js", b"2")
    assert _tree(tmp_path) == ["A", str(Path("A") / "b.js")]
    assert (tmp_path / "A" / "b.js").read_bytes() == b"1"


def test_existing_file_is_not_overwritten(tmp_path: Path) -> None:
    safe_write(tmp_path, "x.js", b"first")
    with pytest.raises(FileExistsError):
        safe_write(tmp_path, "x.js", b"second")
    assert (tmp_path / "x.js").read_bytes() == b"first"


def test_a_file_cannot_become_a_folder_or_the_reverse(tmp_path: Path) -> None:
    safe_write(tmp_path, "a", b"file")
    with pytest.raises(UnsafePathError):
        safe_write(tmp_path, "a/b", b"x")
    safe_write(tmp_path, "d/e", b"x")
    with pytest.raises((UnsafePathError, FileExistsError, IsADirectoryError, PermissionError)):
        safe_write(tmp_path, "d", b"x")


def test_a_link_inside_root_is_not_followed(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "canary.txt").write_bytes(b"untouched")
    root = tmp_path / "job"
    root.mkdir()
    dir_link(root / "lnk", outside)
    assert is_link(root / "lnk")
    with pytest.raises(UnsafePathError):
        safe_write(root, "lnk/new.txt", b"escaped")
    with pytest.raises(UnsafePathError):
        safe_write(root, "lnk/canary.txt", b"escaped")
    assert sorted(p.name for p in outside.iterdir()) == ["canary.txt"]
    assert (outside / "canary.txt").read_bytes() == b"untouched"


def test_a_link_as_the_root_is_refused(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    dir_link(tmp_path / "root", real)
    with pytest.raises(UnsafePathError):
        safe_write(tmp_path / "root", "x.js", b"x")
    assert list(real.iterdir()) == []


def test_the_module_reexports_the_name_check_error() -> None:
    from rea_mcp.managed_worker.names import UnsafePathError as original

    assert extract.UnsafePathError is original
