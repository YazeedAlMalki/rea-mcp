"""Windows portability: the no-follow open, link detection, private files and read-only deletes.

Windows has no ``O_NOFOLLOW``. These tests remove it from ``os`` (where it exists) so the Windows branch
of ``open_nofollow`` runs on Linux too, against real symlinks. On native Windows the same tests run against
real Windows links: symlinks where the account may create them, junctions always (see ``platform_support``).
"""

from __future__ import annotations

import errno
import os
import stat
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

import pytest
from platform_support import WINDOWS, dir_link, drop_nofollow, file_symlink, is_link, junction, private

from rea_mcp.core import fsafe
from rea_mcp.core.fsafe import (
    binary_flag,
    copy_access,
    is_link_stat,
    is_private,
    make_private,
    open_nofollow,
    path_is_link,
    remove_link,
    rmtree_force,
    unlink_force,
)
from rea_mcp.evidence.leantoken_index import SourceSkipped, read_capped
from rea_mcp.registry.catalog import RegistryError, _read_bounded
from rea_mcp.registry.txt_converter import Rejected, read_text_strict

windows_only = pytest.mark.skipif(not WINDOWS, reason="junctions and DACLs exist on Windows only; the symlink and mode-bit tests cover POSIX")


@pytest.fixture
def windows_like(monkeypatch: pytest.MonkeyPatch) -> None:
    drop_nofollow(monkeypatch)


@dataclass(frozen=True)
class FakeStat:
    st_mode: int
    st_reparse_tag: int = 0


def test_regular_file_opens_without_the_posix_flag(tmp_path: Path, windows_like: None) -> None:
    target = tmp_path / "a.txt"
    target.write_bytes(b"hello")
    fd = open_nofollow(target, os.O_RDONLY)
    try:
        assert os.read(fd, 10) == b"hello"
    finally:
        os.close(fd)


def test_symlink_is_refused_without_the_posix_flag(tmp_path: Path, windows_like: None) -> None:
    real = tmp_path / "real.txt"
    real.write_bytes(b"secret")
    link = tmp_path / "link.txt"
    file_symlink(link, real)
    with pytest.raises(OSError) as raised:
        open_nofollow(link, os.O_RDONLY)
    assert raised.value.errno == errno.ELOOP


def test_dangling_symlink_is_not_created_through(tmp_path: Path, windows_like: None) -> None:
    link = tmp_path / "journal.jsonl"
    file_symlink(link, tmp_path / "victim.txt")
    with pytest.raises(OSError):
        open_nofollow(link, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    assert not (tmp_path / "victim.txt").exists()


def test_append_through_a_symlink_never_touches_the_target(tmp_path: Path, windows_like: None) -> None:
    victim = tmp_path / "victim.txt"
    victim.write_bytes(b"original")
    link = tmp_path / "journal.jsonl"
    file_symlink(link, victim)
    with pytest.raises(OSError):
        open_nofollow(link, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    assert victim.read_bytes() == b"original"


def test_a_file_swapped_in_after_the_open_is_refused(
    tmp_path: Path, windows_like: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "a.txt"
    target.write_bytes(b"first")
    real_open = os.open
    opened: list[int] = []

    def swapping_open(path: str | os.PathLike[str], flags: int, mode: int = 0o777) -> int:
        replacement = Path(path).with_name("replacement.txt")
        replacement.write_bytes(b"second")  # new file, new identity, same name
        if sys.platform == "win32":
            # Windows refuses to rename over a file that is open, so the race is played the other
            # way round: the name stays, and the descriptor handed back belongs to another file.
            fd = real_open(replacement, flags, mode)
        else:
            fd = real_open(path, flags, mode)
            os.replace(replacement, path)
        opened.append(fd)
        return fd

    monkeypatch.setattr(os, "open", swapping_open)
    with pytest.raises(OSError) as raised:
        open_nofollow(target, os.O_RDONLY)
    assert raised.value.errno == errno.ELOOP
    with pytest.raises(OSError):  # the descriptor was closed, not leaked
        os.fstat(opened[0])


def test_a_file_swapped_in_between_the_check_and_the_open_is_refused(
    tmp_path: Path, windows_like: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "a.txt"
    target.write_bytes(b"first")
    real_open = os.open

    def swap_then_open(path: str | os.PathLike[str], flags: int, mode: int = 0o777) -> int:
        replacement = Path(path).with_name("replacement.txt")
        replacement.write_bytes(b"second")  # allocated while the first file still exists: a new identity
        os.replace(replacement, path)  # replaced after lstat saw the first file
        return real_open(path, flags, mode)

    monkeypatch.setattr(os, "open", swap_then_open)
    with pytest.raises(OSError) as raised:
        open_nofollow(target, os.O_RDONLY)
    assert raised.value.errno == errno.ELOOP


def test_created_file_gets_the_requested_mode(tmp_path: Path, windows_like: None) -> None:
    target = tmp_path / "new.jsonl"
    fd = open_nofollow(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)
    assert private(target, 0o600)
    shared = tmp_path / "shared.txt"
    os.close(open_nofollow(shared, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644))
    assert not is_private(shared)  # only an owner-only mode asks for a private file


@pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW"), reason="POSIX-only: this platform has no O_NOFOLLOW kernel flag")
def test_posix_branch_uses_the_kernel_flag(tmp_path: Path) -> None:
    real = tmp_path / "real.txt"
    real.write_bytes(b"x")
    link = tmp_path / "link.txt"
    file_symlink(link, real)
    with pytest.raises(OSError) as raised:
        open_nofollow(link, os.O_RDONLY)
    assert raised.value.errno == errno.ELOOP


def test_binary_flag_is_applied_when_the_platform_has_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert binary_flag() == getattr(os, "O_BINARY", 0)  # 0x8000 on Windows, absent elsewhere
    monkeypatch.setattr(os, "O_BINARY", 0x8000, raising=False)
    assert binary_flag() == 0x8000
    seen: list[int] = []
    real_open = os.open

    def recording_open(path: str | os.PathLike[str], flags: int, mode: int = 0o777) -> int:
        seen.append(flags)
        return real_open(path, flags & ~0x8000, mode)

    monkeypatch.setattr(os, "open", recording_open)
    target = tmp_path / "a.txt"
    target.write_bytes(b"x")
    os.close(open_nofollow(target, os.O_RDONLY))
    assert seen and seen[0] & 0x8000


def test_a_junction_counts_as_a_link() -> None:
    mount_point = 0xA0000003
    assert is_link_stat(FakeStat(stat.S_IFDIR | 0o755, st_reparse_tag=mount_point))
    assert is_link_stat(FakeStat(stat.S_IFLNK | 0o777))
    assert not is_link_stat(FakeStat(stat.S_IFDIR | 0o755))
    cloud_placeholder = 0x9000001A  # OneDrive file on demand: a reparse point, but not a link
    assert not is_link_stat(FakeStat(stat.S_IFREG | 0o644, st_reparse_tag=cloud_placeholder))


def test_path_is_link_sees_symlinks_and_junctions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    folder = tmp_path / "d"
    folder.mkdir()
    link = tmp_path / "l"
    dir_link(link, folder)
    assert path_is_link(link)
    assert not path_is_link(folder)
    monkeypatch.setattr(Path, "is_junction", lambda self: self == folder)
    assert path_is_link(folder)


def test_remove_link_deletes_the_link_and_keeps_the_target(tmp_path: Path) -> None:
    folder = tmp_path / "d"
    folder.mkdir()
    (folder / "keep.txt").write_text("keep")
    link = tmp_path / "l"
    dir_link(link, folder)
    remove_link(link)
    assert not is_link(link) and not link.exists()
    assert (folder / "keep.txt").read_text() == "keep"


@windows_only
def test_a_real_junction_is_a_link_and_removing_it_keeps_the_target(tmp_path: Path) -> None:
    folder = tmp_path / "d"
    folder.mkdir()
    (folder / "keep.txt").write_text("keep")
    link = tmp_path / "j"
    junction(link, folder)
    assert link.is_junction() and not link.is_symlink() and path_is_link(link)
    assert is_link_stat(os.lstat(link))
    with os.scandir(tmp_path) as entries:
        assert {e.name for e in entries if fsafe.entry_is_link(e)} == {"j"}
    remove_link(link)
    assert not link.exists() and (folder / "keep.txt").read_text() == "keep"


@windows_only
def test_make_private_writes_an_owner_only_dacl_that_icacls_agrees_with(tmp_path: Path) -> None:
    folder = tmp_path / "ws"
    folder.mkdir()
    assert not is_private(folder)  # the temp folder inherits SYSTEM, Administrators and more
    make_private(folder)
    assert is_private(folder)
    shown = subprocess.run(["icacls", str(folder)], capture_output=True, text=True, check=True).stdout  # noqa: S603, S607
    grants = [line for line in shown.splitlines() if ":(" in line]
    assert len(grants) == 1 and "(OI)(CI)(F)" in grants[0], shown  # one user, full control, inherited by children
    child = folder / "inherits.txt"
    child.write_text("x")
    assert is_private(child)  # a file created inside a private folder is private without any call


@windows_only
def test_copy_access_carries_a_dacl_over(tmp_path: Path) -> None:
    source, destination = tmp_path / "a.json", tmp_path / "b.json"
    source.write_text("{}")
    destination.write_text("{}")
    make_private(source)
    assert not is_private(destination)
    copy_access(source, destination)
    assert is_private(destination)


def test_sddl_aliases_resolve_to_full_sids() -> None:
    if sys.platform != "win32":  # an explicit check, so mypy on Linux skips the Windows-only names below
        pytest.skip("SIDs exist on Windows only")
    # the CI runner account is the built-in Administrator, whose SID an ACL reads back as "LA"
    assert fsafe.canonical_sid("BU") == "S-1-5-32-545"
    assert fsafe.canonical_sid("LA").startswith("S-1-5-21-") and fsafe.canonical_sid("LA").endswith("-500")
    assert fsafe.canonical_sid(fsafe.current_user_sid()) == fsafe.current_user_sid()


def test_make_private_on_posix_sets_owner_only_modes(tmp_path: Path) -> None:
    folder, file = tmp_path / "d", tmp_path / "f"
    folder.mkdir(mode=0o755)
    file.write_text("x")
    make_private(folder)
    make_private(file)
    assert private(folder, 0o700) and private(file, 0o600) and is_private(folder) and is_private(file)


def test_unlink_force_clears_the_read_only_attribute_when_the_first_try_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "pack.idx"
    target.write_text("x")
    real_unlink = Path.unlink
    calls: list[str] = []

    def refuse_once(self: Path, missing_ok: bool = False) -> None:
        calls.append(self.name)
        if len(calls) == 1:
            raise PermissionError(errno.EACCES, "read-only")
        real_unlink(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", refuse_once)
    unlink_force(target)
    assert calls == ["pack.idx", "pack.idx"]
    assert not target.exists()


def test_rmtree_force_retries_after_making_the_path_writable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / ".git"
    (root / "objects").mkdir(parents=True)
    pack = root / "objects" / "pack.pack"
    pack.write_text("x")
    real_unlink = os.unlink
    refused: list[str] = []

    def refuse_pack_once(path: str | os.PathLike[str], *args: int, **kwargs: int) -> None:
        if str(path).endswith("pack.pack") and not refused:
            refused.append(str(path))
            raise PermissionError(errno.EACCES, "read-only")
        real_unlink(path, *args, **kwargs)

    monkeypatch.setattr(os, "unlink", refuse_pack_once)
    rmtree_force(root)
    assert refused
    assert not root.exists()


def test_corpus_and_source_readers_still_refuse_symlinks_on_windows(tmp_path: Path, windows_like: None) -> None:
    real = tmp_path / "real.c"
    real.write_bytes(b"int a;\n")  # bytes: write_text would store \r\n on Windows
    link = tmp_path / "link.c"
    file_symlink(link, real)
    with pytest.raises(SourceSkipped):
        read_capped(link)
    assert read_capped(real) == b"int a;\n"
    with pytest.raises(Rejected):
        read_text_strict(link)
    assert read_text_strict(real) == "int a;\n"
    notes = tmp_path / "n.md"
    notes.write_bytes(b"# hi\n")
    note_link = tmp_path / "nl.md"
    file_symlink(note_link, notes)
    assert _read_bounded(notes, tmp_path.resolve(), 1000) == b"# hi\n"
    with pytest.raises(RegistryError):
        _read_bounded(note_link, tmp_path.resolve(), 1000)
