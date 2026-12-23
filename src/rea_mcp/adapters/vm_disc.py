"""Phase 12: the target reaches the analysis VM on a read-only disc, and this process never opens the target.

``PowerShellDiscBuilder`` runs a packaged PowerShell helper (``vm_helper/make_disc.ps1``) in a separate process. The helper
opens the target, hashes it, and writes an ISO 9660 image holding exactly one file, ``target.bin``, with the volume label
``REA_TARGET``. The server only looks at metadata (``lstat``) and at the helper's one-line reply.

Three things are checked here, before the helper starts:

* the helper itself: it is read, its SHA-256 compared with ``HELPER_SHA256``, written to a private scratch folder, and the
  copy is hashed again. The copy is what runs, so a change to the installed file after that point changes nothing;
* the name, and the path: the name is plain, short and not a device name; the path is absolute, has no ``..``, lies inside
  ``REA_ALLOWED_ROOTS``, and no component below the root is a symlink, a junction or any other reparse point;
* the size, from ``lstat`` alone, against a cap.

The reply is untrusted: exactly one line of JSON with a 64-hex ``sha256`` and a ``size`` that equals the file's size, and
the image must exist and be at least as large as the file. Anything else deletes the image and raises ``DiscError``.

The tools disc (Python, wheels, debugger; label ``REA_TOOLS``) is built the same way from a folder the operator owns
(``build_folder``). The caller compares the listing the helper returns with the pins in ``vm_inputs``.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import secrets
import stat
import tempfile
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Protocol

from rea_mcp.adapters.podman_runner import ProcessLauncher, forwarded_environment
from rea_mcp.core import fsafe
from rea_mcp.core.programs import windows_powershell
from rea_mcp.core.router import SandboxUnavailableError

__all__ = [
    "HELPER_PATH", "HELPER_SHA256", "Disc", "DiscBuilder", "DiscError", "DiscFile", "FolderDisc", "PowerShellDiscBuilder",
    "UnsafeTargetName", "private_scratch", "safe_target_name",
]

HELPER_PATH: Final = Path(__file__).resolve().parent.parent / "vm_helper" / "make_disc.ps1"
HELPER_SHA256: Final = "594df48bd0a205aa088c9b0f4eb20429386bf5a821757f4bd18cdc159dcd57fe"
HELPER_NAME: Final = "make_disc.ps1"
TARGET_ISO: Final = "target.iso"
TOOLS_ISO: Final = "tools.iso"
DEFAULT_MAX_TARGET_BYTES: Final = 512 * 1024 * 1024
MAX_FOLDER_FILES: Final = 5_000
_HELPER_TIMEOUT_S: Final = 900.0
_REPLY_LIMIT: Final = 1_048_576
_FIRST_LINE: Final = 160

_NAME_OK: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}")
_SHA256: Final = re.compile(r"[0-9a-f]{64}")
_DEVICE_NAMES: Final = frozenset({"CON", "PRN", "AUX", "NUL", *(f"COM{n}" for n in range(10)), *(f"LPT{n}" for n in range(10))})


class UnsafeTargetName(ValueError):
    """The file name could be read as a path, a stream, a device or an option."""


class DiscError(RuntimeError):
    """The disc could not be built safely. The message says why, in one line."""


def safe_target_name(name: str) -> str:
    """The name unchanged, or ``UnsafeTargetName``. 1-100 of letters, digits, ``.``, ``_``, ``-``; not a Windows device name."""
    try:
        name.encode("utf-8")
    except UnicodeEncodeError:
        raise UnsafeTargetName("the file name is not valid UTF-8") from None
    if _NAME_OK.fullmatch(name) is None or name.endswith("."):
        raise UnsafeTargetName("the file name must be 1-100 letters, digits, '.', '_' or '-', starting with a letter or digit")
    if name.split(".")[0].upper() in _DEVICE_NAMES:
        raise UnsafeTargetName("the file name is a Windows device name")
    return name


@dataclass(frozen=True, slots=True)
class Disc:
    """The image, and the SHA-256 and size of the one file on it (the target), as the helper measured them."""

    iso: Path
    sha256: str
    size: int


@dataclass(frozen=True, slots=True)
class DiscFile:
    path: str
    sha256: str
    size: int


@dataclass(frozen=True, slots=True)
class FolderDisc:
    iso: Path
    files: tuple[DiscFile, ...]


class DiscBuilder(Protocol):
    async def build(self, target: Path, scratch: Path) -> Disc: ...


@contextlib.contextmanager
def private_scratch(base: Path | None = None) -> Iterator[Path]:
    """A new owner-only folder for one session's helper copy and images; removed on exit, whatever happens."""
    parent = Path(tempfile.gettempdir()) if base is None else base
    parent.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix="rea-vm-", dir=parent))
    try:
        fsafe.make_private(folder)
        yield folder
    finally:
        fsafe.rmtree_force(folder)


def _first_line(text: str) -> str:
    lines = text.strip().splitlines()[:1]
    return lines[0][:_FIRST_LINE] if lines else "no message"


def _is_reparse(info: os.stat_result) -> bool:
    return fsafe.is_link_stat(info) or bool(getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


class PowerShellDiscBuilder:
    def __init__(
        self,
        launcher: ProcessLauncher,
        *,
        allowed_roots: tuple[Path, ...],
        env: Mapping[str, str],
        powershell: str | None = None,
        helper: Path = HELPER_PATH,
        helper_sha256: str = HELPER_SHA256,
        max_target_bytes: int = DEFAULT_MAX_TARGET_BYTES,
        timeout_s: float = _HELPER_TIMEOUT_S,
    ) -> None:
        self._launcher = launcher
        self._roots = allowed_roots
        self._env = forwarded_environment(env)
        self._powershell = powershell or windows_powershell(env)
        self._helper = helper
        self._helper_sha256 = helper_sha256
        self._max_target_bytes = max_target_bytes
        self._timeout_s = timeout_s

    # -- the target -------------------------------------------------------- #

    async def build(self, target: Path, scratch: Path) -> Disc:
        safe_target_name(target.name)
        size = self._check_target(target)
        self._check_scratch(scratch)
        iso = scratch / TARGET_ISO
        script = self._copy_helper(scratch)
        output = await self._run(script, ("-Source", str(target)), iso, max_output=4096)
        try:
            reply = self._parse_target_reply(output, size)
            self._check_image(iso, size)
        except DiscError:
            self._discard(iso)
            raise
        return Disc(iso, reply[0], reply[1])

    def _check_target(self, target: Path) -> int:
        if not target.is_absolute():
            raise DiscError("the target must be given by its absolute path")
        if ".." in target.parts:
            raise DiscError("the target path must not contain '..'")
        root = next((r for r in self._roots if target.is_relative_to(r)), None)
        if root is None or target == root:
            raise DiscError("the target is outside REA_ALLOWED_ROOTS")
        current = root
        info: os.stat_result | None = None
        for part in target.relative_to(root).parts:
            current = current / part
            try:
                info = current.lstat()
            except OSError as exc:
                raise DiscError(f"the target cannot be found ({type(exc).__name__})") from exc
            if _is_reparse(info):
                raise DiscError(f"refusing a link or reparse point in the target path: {current.name}")
        if info is None or not stat.S_ISREG(info.st_mode):
            raise DiscError("the target is not a regular file")
        if info.st_size > self._max_target_bytes:
            raise DiscError(f"the target is larger than the {self._max_target_bytes}-byte limit ({info.st_size} bytes)")
        try:
            resolved = target.resolve(strict=True)
            resolved_root = root.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise DiscError("the target path cannot be resolved") from exc
        if not resolved.is_relative_to(resolved_root):
            raise DiscError("the target resolves to somewhere outside REA_ALLOWED_ROOTS")
        return info.st_size

    def _parse_target_reply(self, output: bytes, size: int) -> tuple[str, int]:
        body = _single_json_line(output)
        if not isinstance(body, dict) or set(body) != {"sha256", "size"}:
            raise DiscError('the helper must answer {"sha256": ..., "size": ...}')
        digest, reported = body["sha256"], body["size"]
        if not isinstance(digest, str) or _SHA256.fullmatch(digest) is None:
            raise DiscError("the helper's sha256 is not 64 lower-case hex digits")
        if not isinstance(reported, int) or isinstance(reported, bool) or reported < 0:
            raise DiscError("the helper's size is not a whole number")
        if reported != size:
            raise DiscError(f"the file changed while the disc was built (it is {size} bytes, the helper read {reported})")
        return digest, reported

    def _check_image(self, iso: Path, minimum: int) -> None:
        try:
            info = iso.lstat()
        except OSError:
            raise DiscError("the helper reported success but wrote no image") from None
        if not stat.S_ISREG(info.st_mode) or info.st_size < minimum:
            raise DiscError(f"the image is missing or short ({info.st_size} bytes for a {minimum}-byte file)")

    # -- the tools disc ---------------------------------------------------- #

    async def build_folder(self, folder: Path, scratch: Path) -> FolderDisc:
        expected = _walk_folder(folder)
        self._check_scratch(scratch)
        iso = scratch / TOOLS_ISO
        script = self._copy_helper(scratch)
        output = await self._run(script, ("-SourceDir", str(folder)), iso, max_output=_REPLY_LIMIT)
        try:
            files = _parse_folder_reply(output, expected)
            self._check_image(iso, sum(expected.values()))
        except DiscError:
            self._discard(iso)
            raise
        return FolderDisc(iso, files)

    # -- shared ------------------------------------------------------------ #

    def _check_scratch(self, scratch: Path) -> None:
        try:
            info = scratch.lstat()
        except OSError:
            raise DiscError("the scratch folder does not exist") from None
        if not stat.S_ISDIR(info.st_mode) or _is_reparse(info) or not fsafe.is_private(scratch):
            raise DiscError("the scratch folder must be a private (owner-only) folder that is not a link")

    def _copy_helper(self, scratch: Path) -> Path:
        data = self._helper.read_bytes()
        if hashlib.sha256(data).hexdigest() != self._helper_sha256:
            raise DiscError("the disc helper does not match its pinned SHA-256; refusing to run it")
        copy = scratch / f"{secrets.token_hex(4)}-{HELPER_NAME}"  # a new name each run: never an old copy
        with open(copy, "xb") as handle:
            handle.write(data)
        fsafe.make_private(copy)
        if hashlib.sha256(copy.read_bytes()).hexdigest() != self._helper_sha256:
            raise DiscError("the private copy of the disc helper does not match its pinned SHA-256; refusing to run it")
        return copy

    async def _run(self, script: Path, source: tuple[str, str], iso: Path, *, max_output: int) -> bytes:
        argv = (
            self._powershell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script),
            *source, "-Out", str(iso),
        )
        try:
            done = await self._launcher.run(argv, env=self._env, timeout_s=self._timeout_s, max_output=max_output)
        except SandboxUnavailableError as exc:
            raise DiscError(f"cannot run {self._powershell}") from exc
        if done.timed_out:
            self._discard(iso)
            raise DiscError(f"the disc helper did not finish within {self._timeout_s:g} s")
        if done.exit_code != 0:
            self._discard(iso)
            raise DiscError(f"the disc helper failed: {_first_line(done.stderr.decode('utf-8', errors='replace') or done.stdout.decode('utf-8', errors='replace'))}")
        return done.stdout

    @staticmethod
    def _discard(iso: Path) -> None:
        with contextlib.suppress(FileNotFoundError):
            fsafe.unlink_force(iso)


def _single_json_line(output: bytes) -> object:
    lines = [line for line in output.decode("utf-8", errors="replace").splitlines() if line.strip()]
    if len(lines) != 1:
        raise DiscError(f"the helper must answer with exactly one line; it gave {len(lines)}")
    try:
        parsed: object = json.loads(lines[0])
    except (ValueError, RecursionError):
        raise DiscError("the helper's answer is not JSON") from None
    return parsed


def _walk_folder(folder: Path) -> dict[str, int]:
    """Relative path (with ``/``) to size for every file under ``folder``; refuses links. Metadata only: nothing is opened."""
    if not folder.is_absolute():
        raise DiscError("the folder must be given by its absolute path")
    try:
        top = folder.lstat()
    except OSError:
        raise DiscError("the folder does not exist") from None
    if not stat.S_ISDIR(top.st_mode) or _is_reparse(top):
        raise DiscError("the folder is not a plain folder (refusing a link)")
    found: dict[str, int] = {}
    pending = [folder]
    while pending:
        current = pending.pop()
        try:
            listing = os.scandir(current)
        except OSError as exc:
            raise DiscError(f"cannot read the folder {current.name}: {exc.strerror or 'no access'}") from None
        with listing as entries:
            for entry in entries:
                info = entry.stat(follow_symlinks=False)
                if _is_reparse(info):
                    raise DiscError(f"refusing a link or reparse point in the folder: {entry.name}")
                if stat.S_ISDIR(info.st_mode):
                    pending.append(Path(entry.path))
                elif stat.S_ISREG(info.st_mode):
                    found[Path(entry.path).relative_to(folder).as_posix()] = info.st_size
                else:
                    raise DiscError(f"the folder holds something that is not a plain file: {entry.name}")
                if len(found) > MAX_FOLDER_FILES:
                    raise DiscError(f"the folder holds more than {MAX_FOLDER_FILES} files")
    if not found:
        raise DiscError("the folder holds no files")
    return found


def _parse_folder_reply(output: bytes, expected: Mapping[str, int]) -> tuple[DiscFile, ...]:
    body = _single_json_line(output)
    if not isinstance(body, dict) or set(body) != {"files"} or not isinstance(body["files"], list):
        raise DiscError('the helper must answer {"files": [...]}')
    files: list[DiscFile] = []
    for entry in body["files"]:
        if not isinstance(entry, dict) or set(entry) != {"path", "sha256", "size"}:
            raise DiscError("a file entry must have exactly path, sha256 and size")
        path, digest, size = entry["path"], entry["sha256"], entry["size"]
        if not isinstance(path, str) or not isinstance(digest, str) or _SHA256.fullmatch(digest) is None:
            raise DiscError("a file entry has a bad path or a sha256 that is not 64 lower-case hex digits")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise DiscError("a file entry has a size that is not a whole number")
        files.append(DiscFile(path, digest, size))
    listed = [f.path for f in files]
    if len(set(listed)) != len(listed) or set(listed) != set(expected):
        raise DiscError("the helper's file list does not match the folder")
    for item in files:
        if item.size != expected[item.path]:
            raise DiscError(f"the file {item.path} changed while the disc was built")
    return tuple(sorted(files, key=lambda f: f.path))
