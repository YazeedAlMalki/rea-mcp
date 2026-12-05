"""What the tests need to behave the same on Linux and Windows.

Links. On Windows a symlink needs ``SeCreateSymbolicLinkPrivilege`` (an administrator, or Developer Mode).
GitHub's Windows runners have it; an ordinary account does not. A *junction* needs no privilege, and the
code under test must refuse it exactly like a symlink, so:

* :func:`dir_link` makes a directory symlink, or a junction where symlinks are not allowed;
* :func:`hostile_link` is an attacker's link planted in a tree: a symlink, or a junction to a throwaway folder;
* :func:`file_symlink` has no unprivileged Windows equivalent, so a test that needs one is skipped only on an
  account without the privilege, with that reason. It still runs on Linux and on the Windows CI runner.

Privacy. POSIX checks the mode bits; Windows has none, so there "private" means the owner-only DACL that
:func:`rea_mcp.core.fsafe.make_private` writes, read back through the Win32 security API.
"""

from __future__ import annotations

import os
import stat
import sys
import tempfile
from pathlib import Path

import pytest

from rea_mcp.core import fsafe

WINDOWS = sys.platform == "win32"
NO_SYMLINK_PRIVILEGE = (
    "creating a file symlink on Windows needs administrator rights or Developer Mode; "
    "this case runs on Linux and on the Windows CI runner"
)
_PRIVILEGE_NOT_HELD = 1314


def _not_allowed(exc: OSError) -> bool:
    return getattr(exc, "winerror", None) == _PRIVILEGE_NOT_HELD


def junction(link: Path, target: Path) -> None:
    """A Windows directory junction (no privilege needed). The target must exist."""
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(target.absolute()), str(link))
    else:
        raise OSError("junctions exist on Windows only")


def file_symlink(link: Path, target: Path | str) -> None:
    try:
        link.symlink_to(target)
    except OSError as exc:
        if not _not_allowed(exc):
            raise
        pytest.skip(NO_SYMLINK_PRIVILEGE)


def try_file_symlink(link: Path, target: Path | str) -> bool:
    """A file symlink if this account may create one; False (nothing created) if it may not."""
    try:
        link.symlink_to(target)
    except OSError as exc:
        if not _not_allowed(exc):
            raise
        return False
    return True


def dir_link(link: Path, target: Path) -> None:
    try:
        link.symlink_to(target, target_is_directory=True)
    except OSError as exc:
        if not _not_allowed(exc):
            raise
        junction(link, target)


def hostile_link(link: Path, target: Path | str) -> None:
    """Plant a link that must never be followed. Without symlink rights: a junction to a decoy folder."""
    try:
        link.symlink_to(target)
    except OSError as exc:
        if not _not_allowed(exc):
            raise
        decoy = Path(tempfile.mkdtemp(prefix="rea-test-decoy-"))
        (decoy / "canary.md").write_text("# must never be read\n")
        junction(link, decoy)


def is_link(path: Path) -> bool:
    return fsafe.path_is_link(path)


def private(path: Path, posix_mode: int) -> bool:
    """``posix_mode`` exactly on POSIX; the owner-only DACL on Windows."""
    if WINDOWS:
        return fsafe.is_private(path)
    return stat.S_IMODE(path.lstat().st_mode) == posix_mode


def set_home(monkeypatch: pytest.MonkeyPatch, home: Path) -> None:
    """``Path.home()`` reads HOME on POSIX and USERPROFILE on Windows."""
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))


def drop_nofollow(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make ``os`` look like Windows' (no ``O_NOFOLLOW``), whatever this platform has."""
    monkeypatch.delattr(os, "O_NOFOLLOW", raising=False)
