"""Writing what a managed-target worker extracts (Phase 11).

The worker runs in a sandbox and reads hostile data, so the server treats every name it sends as untrusted:
:func:`safe_write` checks the name with the same pure function the worker used, then writes it one folder at a time
without following a link, never over an existing file, and refuses a name that differs from an existing sibling only
in case (two such names would be one file on Windows and macOS).
"""

from __future__ import annotations

import asyncio
import errno
import hashlib
import inspect
import json
import os
import secrets
import time
import unicodedata
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Final, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field, JsonValue, TypeAdapter, ValidationError

from rea_mcp.core import fsafe
from rea_mcp.managed_worker.names import UnsafePathError, check_relative

__all__ = ["UnsafePathError", "safe_write"]  # the job folder and stream below are used by name


def _fold(name: str) -> str:
    return unicodedata.normalize("NFC", name).casefold()


NameIndex = dict[Path, dict[str, str]]  # folder -> {folded name: spelled name}, kept per job so a folder is read once


def _clash(folder: Path, name: str, index: NameIndex | None = None) -> str | None:
    """A sibling in ``folder`` with the same folded name but different spelling, or None."""
    folded = _fold(name)
    if index is None:
        with os.scandir(folder) as entries:
            for entry in entries:
                if entry.name != name and _fold(entry.name) == folded:
                    return entry.name
        return None
    known = index.get(folder)
    if known is None:
        with os.scandir(folder) as entries:
            known = {_fold(entry.name): entry.name for entry in entries}
        index[folder] = known
    seen = known.get(folded)
    return seen if seen is not None and seen != name else None


def safe_write(root: Path, relative: str, data: bytes, names: NameIndex | None = None) -> Path:
    """Write ``data`` to ``relative`` under ``root`` (an existing real folder) and return the file's path."""
    segments = check_relative(relative)
    if fsafe.path_is_link(root) or not root.is_dir():
        raise UnsafePathError(f"the job folder {root.name!r} is not a plain folder")
    here = root
    for segment in segments[:-1]:
        clash = _clash(here, segment, names)
        if clash is not None:
            raise UnsafePathError(f"{segment!r} differs from the existing {clash!r} only in case")
        parent, here = here, here / segment
        if fsafe.path_is_link(here):
            raise UnsafePathError(f"{segment!r} is a link, not a folder")
        if here.is_dir():
            continue
        if os.path.lexists(here):
            raise UnsafePathError(f"{segment!r} is a file, not a folder")
        os.mkdir(here)
        if names is not None:
            names[parent][_fold(segment)] = segment
            names[here] = {}
    leaf = segments[-1]
    clash = _clash(here, leaf, names)
    if clash is not None:
        raise UnsafePathError(f"{leaf!r} differs from the existing {clash!r} only in case")
    target = here / leaf
    try:
        fd = fsafe.open_nofollow(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as exc:
        raise UnsafePathError(f"{leaf!r} was sent twice") from exc
    except PermissionError as exc:  # how Windows answers when the name is a folder's
        if target.is_dir():
            raise UnsafePathError(f"{leaf!r} is a folder, not a file") from exc
        raise
    if names is not None:
        names[here][_fold(leaf)] = leaf
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
    return target


# --------------------------------------------------------------------------- #
# The job folder and the worker's byte stream
# --------------------------------------------------------------------------- #

HEADER_MAX_BYTES: Final = 4_096
NOTES_KEPT: Final = 20_000
REFUSED_KEPT: Final = 1_000  # refusals listed by name; more are only counted
_TEXT_CAP: Final = 300


@dataclass(frozen=True, slots=True)
class ExtractLimits:
    """Fixed limits (Yazeed's decision P2, 2026-12-17): not settings, so a host cannot be told to unpack a bomb."""

    max_files: int = 20_000
    max_bytes: int = 512 << 20
    max_file_bytes: int = 32 << 20
    max_seconds: float = 600.0


TruncationReason = Literal["files", "bytes", "file_size", "time"]


@dataclass(frozen=True, slots=True)
class Truncation:
    reason: TruncationReason
    kept: int  # files written before the limit was hit

    def to_json(self) -> dict[str, JsonValue]:
        return {"kind": "truncated", "reason": self.reason, "kept": self.kept}


@dataclass(frozen=True, slots=True)
class ManifestEntry:
    path: str  # relative to the job's ``files`` folder
    size: int
    sha256: str  # computed here from the bytes written, never taken from the worker
    note: str | None = None  # the worker's remark about the file ("not formatted: ..."): untrusted text, capped

    def to_json(self) -> dict[str, JsonValue]:
        record: dict[str, JsonValue] = {"path": self.path, "size": self.size, "sha256": self.sha256}
        if self.note is not None:
            record["note"] = self.note
        return record


@dataclass(frozen=True, slots=True)
class Refusal:
    path: str
    why: str

    def to_json(self) -> dict[str, JsonValue]:
        return {"kind": "refused", "path": self.path, "why": self.why}


class StreamError(ValueError):
    """The worker's stream is malformed or ended early. The worker read hostile data: its words are never trusted."""


class JobFolder:
    """One new folder per job: ``<base>/<capability>-<time>-<token>/{files/..., manifest.json}``.

    The extracted files live under ``files/`` so that a target's own ``manifest.json`` cannot clash with ours.
    """

    def __init__(self, root: Path, capability: str) -> None:
        self.root = root
        self.files = root / "files"
        self.manifest_path = root / "manifest.json"
        self.capability = capability
        self.entries: list[ManifestEntry] = []
        self.refused: list[Refusal] = []
        self.refused_count = 0
        self._notes: dict[str, str] = {}
        self.truncated: Truncation | None = None
        self.input_sha256: str | None = None
        self._finished = False
        self._names: NameIndex = {}

    @classmethod
    def create(cls, base: Path, capability: str) -> JobFolder:
        if fsafe.path_is_link(base):
            raise UnsafePathError("the extraction folder is a link")
        base.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        root = base / f"{capability}-{stamp}-{secrets.token_hex(4)}"
        os.mkdir(root)
        fsafe.make_private(root)
        os.mkdir(root / "files")
        return cls(root, capability)

    def write(self, relative: str, data: bytes) -> ManifestEntry:
        safe_write(self.files, relative, data, self._names)
        entry = ManifestEntry(relative, len(data), hashlib.sha256(data).hexdigest())
        self.entries.append(entry)
        return entry

    def refuse(self, path: str, why: str) -> None:
        self.refused_count += 1
        if len(self.refused) < REFUSED_KEPT:
            self.refused.append(Refusal(path[:_TEXT_CAP], why[:_TEXT_CAP]))

    def note(self, path: str, text: str) -> None:
        """Attach the worker's remark to the file it names (kept for the manifest; a note for an unknown path is dropped)."""
        if len(self._notes) < NOTES_KEPT:
            self._notes[path] = text[:_TEXT_CAP]

    def finish(self, truncated: Truncation | None, input_sha256: str | None) -> None:
        self.truncated, self.input_sha256 = truncated, input_sha256
        self.entries = [
            ManifestEntry(e.path, e.size, e.sha256, self._notes.get(e.path)) for e in self.entries
        ]
        # One entry per line, so source_read's line ranges page through even a 20,000-file manifest.
        lines = ["{"]
        lines.append(f'"capability":{json.dumps(self.capability)},')
        lines.append(f'"input_sha256":{json.dumps(input_sha256)},')
        lines.append('"input_sha256_from":"the sandbox worker (the server never opens the target)",')
        lines.append(f'"truncated":{json.dumps(truncated.to_json() if truncated is not None else None)},')
        lines.append(f'"refused_count":{self.refused_count},')
        lines.append('"refused":[')
        lines += [json.dumps(r.to_json()) + ("," if i < len(self.refused) - 1 else "") for i, r in enumerate(self.refused)]
        lines.append('],')
        lines.append('"files":[')
        lines += [json.dumps(e.to_json()) + ("," if i < len(self.entries) - 1 else "") for i, e in enumerate(self.entries)]
        lines += [']', '}']
        data = ("\n".join(lines) + "\n").encode()
        fd = fsafe.open_nofollow(self.manifest_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        self._finished = True

    def discard(self) -> None:
        if self.root.exists():
            fsafe.rmtree_force(self.root)


class ByteSource(Protocol):
    async def readline(self) -> bytes: ...
    async def readexactly(self, n: int) -> bytes: ...


class _FileFrame(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    t: Literal["file"]
    path: str
    size: Annotated[int, Field(strict=True, ge=0, le=1 << 40)]


class _RefusedFrame(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    t: Literal["refused"]
    path: str
    why: str


class _NoteFrame(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    t: Literal["note"]
    path: str
    note: str


class _EndFrame(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    t: Literal["end"]
    ok: bool
    input_sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")] | None = None
    error: str | None = None


_FRAME: Final[TypeAdapter[_FileFrame | _RefusedFrame | _NoteFrame | _EndFrame]] = TypeAdapter(
    Annotated[_FileFrame | _RefusedFrame | _NoteFrame | _EndFrame, Field(discriminator="t")]
)


@dataclass(frozen=True, slots=True)
class StreamOutcome:
    ok: bool
    error: str | None  # the worker's own words: untrusted
    input_sha256: str | None
    truncated: Truncation | None


class _OutOfTime(Exception):
    pass


async def _within(awaitable: Awaitable[bytes], deadline: float, clock: Callable[[], float]) -> bytes:
    remaining = deadline - clock()
    if remaining <= 0:
        _close(awaitable)
        raise _OutOfTime
    try:
        return await asyncio.wait_for(awaitable, remaining)
    except TimeoutError as exc:
        raise _OutOfTime from exc


def _close(awaitable: Awaitable[bytes]) -> None:
    if inspect.iscoroutine(awaitable):
        awaitable.close()


async def read_job_stream(
    source: ByteSource, job: JobFolder, limits: ExtractLimits, clock: Callable[[], float] = time.monotonic
) -> StreamOutcome:
    """Write every file the worker streams into ``job``, stopping at the first limit with a truncation record.

    Raises ``UnsafePathError`` for a hostile name and ``StreamError`` for a malformed stream; the job folder is
    removed in both cases (and on cancel), so a bad worker leaves nothing behind.
    """
    try:
        return await _read(source, job, limits, clock)
    except BaseException:
        job.discard()
        raise


async def _read(source: ByteSource, job: JobFolder, limits: ExtractLimits, clock: Callable[[], float]) -> StreamOutcome:
    deadline = clock() + limits.max_seconds
    total = 0

    def cut(reason: TruncationReason) -> StreamOutcome:
        return StreamOutcome(True, None, None, Truncation(reason, len(job.entries)))

    while True:
        try:
            line = await _within(source.readline(), deadline, clock)
        except _OutOfTime:
            return cut("time")
        except ValueError as exc:  # the reader's own cap on a line
            raise StreamError("a header line from the worker is too long") from exc
        if not line.endswith(b"\n") or len(line) > HEADER_MAX_BYTES:
            raise StreamError("the worker's stream ended or sent a header that is too long")
        try:
            frame = _FRAME.validate_json(line)
        except ValidationError as exc:
            raise StreamError("the worker sent a header that is not one of file, refused, note or end") from exc
        if isinstance(frame, _EndFrame):
            return StreamOutcome(frame.ok, frame.error, frame.input_sha256, None)
        if isinstance(frame, _RefusedFrame):
            job.refuse(frame.path, frame.why)
            continue
        if isinstance(frame, _NoteFrame):
            job.note(frame.path, frame.note)
            continue
        check_relative(frame.path)  # before reading the bytes: a hostile name ends the job at once
        if frame.size > limits.max_file_bytes:
            return cut("file_size")
        if len(job.entries) >= limits.max_files:
            return cut("files")
        if total + frame.size > limits.max_bytes:
            return cut("bytes")
        try:
            data = await _within(source.readexactly(frame.size), deadline, clock)
        except _OutOfTime:
            return cut("time")
        except asyncio.IncompleteReadError as exc:
            raise StreamError("the worker's stream ended in the middle of a file") from exc
        try:
            job.write(frame.path, data)
        except OSError as exc:
            # A name this host cannot hold must not end the job: a path too long for Windows (FileNotFoundError), or a
            # name over 255 bytes on Linux (ENAMETOOLONG; the 255-character check in names allows multibyte names that
            # long). Anything else (a full disk, no permission) is the host failing, and still ends the job.
            if not isinstance(exc, FileNotFoundError) and exc.errno != errno.ENAMETOOLONG:
                raise
            job.refuse(frame.path, f"could not be written on this host ({exc.strerror or 'error'}); the path may be too long")
            continue
        total += frame.size
