"""Portable "never follow a link" file access.

POSIX has ``O_NOFOLLOW``. Windows does not, so there a file is opened only after ``lstat`` shows the
name is not a link, and the opened handle is then checked to be the same file that ``lstat`` saw (so a
link swapped in between is caught, and nothing is read or written through it). A Windows *junction* is
a link too: ``Path.is_symlink`` is False for it, so every walk here also asks ``is_junction``.

Everything that opens an untrusted path goes through :func:`open_nofollow`; everything that decides
whether to descend into a directory entry goes through :func:`entry_is_link` / :func:`path_is_link`.

"Private" means owner-only. On POSIX that is mode ``0700`` (directories) or ``0600`` (files). Windows has
no mode bits, so there :func:`make_private` writes a *protected* DACL (nothing inherited from the profile
folder) with one entry: full control for the current user. :func:`is_private` checks exactly that.
"""

from __future__ import annotations

import contextlib
import errno
import functools
import os
import re
import shutil
import stat
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Protocol

_LINK_TAGS = (
    getattr(stat, "IO_REPARSE_TAG_SYMLINK", 0xA000000C),
    getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003),
)
_ACE = re.compile(r"\(([^;()]*);([^;()]*);([^;()]*);([^;()]*);([^;()]*);([^;()]*)\)")

if sys.platform == "win32":
    import ctypes
    import msvcrt
    from ctypes import wintypes

    _ADVAPI = ctypes.WinDLL("advapi32", use_last_error=True)
    _KERNEL = ctypes.WinDLL("kernel32", use_last_error=True)
    _VOID_OUT = ctypes.POINTER(ctypes.c_void_p)
    _DWORD_OUT = ctypes.POINTER(wintypes.DWORD)
    _ADVAPI.OpenProcessToken.argtypes = (wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE))
    _ADVAPI.OpenProcessToken.restype = wintypes.BOOL
    _ADVAPI.GetTokenInformation.argtypes = (wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, _DWORD_OUT)
    _ADVAPI.GetTokenInformation.restype = wintypes.BOOL
    _ADVAPI.ConvertSidToStringSidW.argtypes = (ctypes.c_void_p, _VOID_OUT)
    _ADVAPI.ConvertSidToStringSidW.restype = wintypes.BOOL
    _ADVAPI.ConvertStringSidToSidW.argtypes = (wintypes.LPCWSTR, _VOID_OUT)
    _ADVAPI.ConvertStringSidToSidW.restype = wintypes.BOOL
    _ADVAPI.GetFileSecurityW.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, _DWORD_OUT)
    _ADVAPI.GetFileSecurityW.restype = wintypes.BOOL
    _ADVAPI.SetFileSecurityW.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p)
    _ADVAPI.SetFileSecurityW.restype = wintypes.BOOL
    _ADVAPI.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = (
        ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, _VOID_OUT, _DWORD_OUT,
    )
    _ADVAPI.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = wintypes.BOOL
    _ADVAPI.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = (
        wintypes.LPCWSTR, wintypes.DWORD, _VOID_OUT, _DWORD_OUT,
    )
    _ADVAPI.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    _KERNEL.GetCurrentProcess.argtypes = ()
    _KERNEL.GetCurrentProcess.restype = wintypes.HANDLE
    _KERNEL.CloseHandle.argtypes = (wintypes.HANDLE,)
    _KERNEL.LocalFree.argtypes = (ctypes.c_void_p,)

    _TOKEN_QUERY = 0x0008
    _TOKEN_USER = 1
    _SDDL_REVISION = 1
    _DACL_INFO = 0x00000004
    _PROTECTED_DACL = 0x80000000
    _UNPROTECTED_DACL = 0x20000000

    def _check(ok: bool, what: str) -> None:
        if not ok:
            raise ctypes.WinError(ctypes.get_last_error(), what)

    @functools.cache
    def current_user_sid() -> str:
        """String SID of the account this process runs as (``S-1-5-21-...``)."""
        token = wintypes.HANDLE()
        _check(_ADVAPI.OpenProcessToken(_KERNEL.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(token)), "OpenProcessToken")
        try:
            size = wintypes.DWORD(0)
            _ADVAPI.GetTokenInformation(token, _TOKEN_USER, None, 0, ctypes.byref(size))  # asks for the size
            buffer = ctypes.create_string_buffer(size.value)
            _check(_ADVAPI.GetTokenInformation(token, _TOKEN_USER, buffer, size, ctypes.byref(size)), "GetTokenInformation")
            return _sid_text(ctypes.c_void_p.from_buffer(buffer))  # TOKEN_USER starts with the SID pointer
        finally:
            _KERNEL.CloseHandle(token)

    def _sid_text(sid: ctypes.c_void_p) -> str:
        text = ctypes.c_void_p()
        _check(_ADVAPI.ConvertSidToStringSidW(sid, ctypes.byref(text)), "ConvertSidToStringSidW")
        try:
            return ctypes.wstring_at(text)
        finally:
            _KERNEL.LocalFree(text)

    @functools.cache
    def canonical_sid(text: str) -> str:
        """``S-1-...`` form of an SDDL SID, which may be an alias: the built-in Administrator reads back as ``LA``."""
        sid = ctypes.c_void_p()
        _check(_ADVAPI.ConvertStringSidToSidW(text, ctypes.byref(sid)), f"ConvertStringSidToSidW {text}")
        try:
            return _sid_text(sid)
        finally:
            _KERNEL.LocalFree(sid)

    def windows_dacl(path: Path) -> str:
        """The DACL of ``path`` in SDDL form, for example ``D:P(A;OICI;FA;;;S-1-5-21-...)``."""
        needed = wintypes.DWORD(0)
        _ADVAPI.GetFileSecurityW(str(path), _DACL_INFO, None, 0, ctypes.byref(needed))  # asks for the size
        buffer = ctypes.create_string_buffer(max(needed.value, 1))
        _check(_ADVAPI.GetFileSecurityW(str(path), _DACL_INFO, buffer, needed, ctypes.byref(needed)), f"GetFileSecurityW {path}")
        text = ctypes.c_void_p()
        _check(
            _ADVAPI.ConvertSecurityDescriptorToStringSecurityDescriptorW(buffer, _SDDL_REVISION, _DACL_INFO, ctypes.byref(text), None),
            "ConvertSecurityDescriptorToStringSecurityDescriptorW",
        )
        try:
            return ctypes.wstring_at(text)
        finally:
            _KERNEL.LocalFree(text)

    def set_windows_dacl(path: Path, sddl: str) -> None:
        """Replace the DACL of ``path`` (``D:P...`` also stops inheritance from the parent folder)."""
        descriptor = ctypes.c_void_p()
        _check(
            _ADVAPI.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, _SDDL_REVISION, ctypes.byref(descriptor), None),
            "ConvertStringSecurityDescriptorToSecurityDescriptorW",
        )
        try:
            protection = _PROTECTED_DACL if sddl.startswith("D:P") else _UNPROTECTED_DACL
            _check(_ADVAPI.SetFileSecurityW(str(path), _DACL_INFO | protection, descriptor), f"SetFileSecurityW {path}")
        finally:
            _KERNEL.LocalFree(descriptor)


def _is_dir_entry(path: Path) -> bool:
    return stat.S_ISDIR(path.lstat().st_mode)


def make_private(path: Path) -> None:
    """Owner-only access: ``0700``/``0600`` on POSIX, a protected current-user-only DACL on Windows.

    Callers pass a path they have already checked is not a link.
    """
    if sys.platform == "win32":
        inherit = "OICI" if _is_dir_entry(path) else ""  # new children of a private folder are private too
        set_windows_dacl(path, f"D:P(A;{inherit};FA;;;{current_user_sid()})")
    else:
        path.chmod(0o700 if _is_dir_entry(path) else 0o600)


def is_private(path: Path) -> bool:
    """True when only the owner can reach ``path`` (POSIX: no group/other bits; Windows: every ACE allows the current user only)."""
    if sys.platform == "win32":
        entries = _ACE.findall(windows_dacl(path))
        return bool(entries) and all(kind == "A" and canonical_sid(sid) == current_user_sid() for kind, _, _, _, _, sid in entries)
    return stat.S_IMODE(path.lstat().st_mode) & 0o077 == 0


def copy_access(source: Path, destination: Path) -> None:
    """Give ``destination`` the same access as ``source`` (its mode bits, or on Windows its DACL)."""
    if sys.platform == "win32":
        set_windows_dacl(destination, windows_dacl(source))
    else:
        destination.chmod(stat.S_IMODE(source.stat().st_mode))


def binary_flag() -> int:
    """``O_BINARY`` on Windows (no newline translation, no Ctrl-Z end of file), 0 elsewhere."""
    return int(getattr(os, "O_BINARY", 0))


class _HasMode(Protocol):
    @property
    def st_mode(self) -> int: ...


def is_link_stat(info: _HasMode) -> bool:
    """True for a symlink, and on Windows for a junction (mount point)."""
    if stat.S_ISLNK(info.st_mode):
        return True
    tag = getattr(info, "st_reparse_tag", 0)
    return isinstance(tag, int) and tag in _LINK_TAGS


def path_is_link(path: Path) -> bool:
    return path.is_symlink() or path.is_junction()


def entry_is_link(entry: os.DirEntry[str]) -> bool:
    return entry.is_symlink() or entry.is_junction()


class _Retry(Protocol):
    def __call__(self, target: str, /) -> object: ...


def _make_writable_and_retry(function: _Retry, target: str, error: BaseException) -> None:
    """``shutil.rmtree`` hook: Windows refuses to delete read-only files (git packfiles are)."""
    del error
    try:
        os.chmod(target, stat.S_IWRITE)
        function(target)
    except OSError:
        pass


def rmtree_force(path: Path) -> None:
    """Delete a tree, including read-only files. Never follows links out of it; errors are ignored."""
    shutil.rmtree(path, onexc=_make_writable_and_retry)


def unlink_force(path: Path) -> None:
    """Delete one file, clearing the read-only attribute first if the platform insists."""
    try:
        path.unlink()
    except PermissionError:
        os.chmod(path, stat.S_IWRITE)
        path.unlink()


def remove_link(path: Path) -> None:
    """Delete a symlink or junction itself (a Windows directory link needs ``rmdir``), never its target."""
    try:
        path.unlink()
    except (IsADirectoryError, PermissionError):
        os.rmdir(path)


def _same_file(a: os.stat_result, b: os.stat_result) -> bool:
    return (a.st_ino, a.st_dev) == (b.st_ino, b.st_dev)


def _refuse(path: str | os.PathLike[str]) -> OSError:
    return OSError(errno.ELOOP, "refusing to follow a link", os.fspath(path))


def open_nofollow(path: str | os.PathLike[str], flags: int, mode: int = 0o777) -> int:
    """``os.open`` that raises ``OSError(ELOOP)`` when the final component is a link.

    A file it creates with an owner-only ``mode`` (no group/other bits) is made private on Windows too.
    """
    flags |= binary_flag()
    nofollow = getattr(os, "O_NOFOLLOW", None)
    if isinstance(nofollow, int):
        return os.open(path, flags | nofollow, mode)
    try:
        before = os.lstat(path)
    except FileNotFoundError:
        before = None
    if before is not None and is_link_stat(before):
        raise _refuse(path)
    fd = os.open(path, flags, mode)
    try:
        opened = os.fstat(fd)
        after = os.lstat(path)
        if is_link_stat(after) or not _same_file(opened, after):
            raise _refuse(path)
        if before is not None and not _same_file(before, opened):
            raise _refuse(path)
        if before is None and flags & os.O_CREAT and not mode & 0o077:
            # ponytail: the file exists with its folder's inherited ACL for a moment before this; a CreateFileW
            # with a security descriptor would close that gap. Private folders (bootstrap) already inherit owner-only.
            make_private(Path(os.fsdecode(path)))
    except BaseException:
        os.close(fd)
        raise
    return fd


# --------------------------------------------------------------------------- #
# Files several server processes append to (the ledger journal, the audit log)
# --------------------------------------------------------------------------- #

if sys.platform == "win32":
    _LOCK_AT = 0x7FFF_0000  # one byte far past the end: a Windows lock stops others from reading what it covers

    def _lock(fd: int) -> None:
        os.lseek(fd, _LOCK_AT, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_LOCK, 1)  # tries for about 10 s, then OSError

    def _unlock(fd: int) -> None:
        os.lseek(fd, _LOCK_AT, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)

else:
    import fcntl

    def _lock(fd: int) -> None:
        fcntl.flock(fd, fcntl.LOCK_EX)

    def _unlock(fd: int) -> None:
        fcntl.flock(fd, fcntl.LOCK_UN)


@contextlib.contextmanager
def locked_append(path: Path) -> Iterator[int]:
    """``path`` open for appending (created owner-only, never through a link) while no other server process appends."""
    fd = open_nofollow(path, os.O_RDWR | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        _lock(fd)
        try:
            yield fd
        finally:
            _unlock(fd)
    finally:
        os.close(fd)


def last_line(fd: int) -> bytes:
    """The last line without its newline, ``b""`` for an empty file. A line cut off by a crash raises ``OSError``."""
    size, window = os.fstat(fd).st_size, 65_536
    while size:
        start = max(0, size - window)
        os.lseek(fd, start, os.SEEK_SET)
        data = b""
        while len(data) < size - start and (chunk := os.read(fd, size - start - len(data))):
            data += chunk
        if not data.endswith(b"\n"):
            raise OSError(errno.EIO, "the last record is incomplete")
        cut = data.rfind(b"\n", 0, -1)
        if cut >= 0 or start == 0:
            return data[cut + 1 : -1].rstrip(b"\r")
        window *= 4
    return b""
