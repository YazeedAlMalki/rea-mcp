"""Phase 11, tasks 2-3: writing extracted files into a job folder, and reading the worker's byte stream."""

from __future__ import annotations

import asyncio
import errno
import hashlib
import itertools
import json
import os
from collections.abc import Callable
from pathlib import Path

import pytest
from managed_fakes import FakeStream, end_frame, file_frame, refused_frame
from platform_support import dir_link, is_link

from rea_mcp.core import extract
from rea_mcp.core.extract import (
    ExtractLimits,
    JobFolder,
    StreamError,
    StreamOutcome,
    Truncation,
    UnsafePathError,
    read_job_stream,
    safe_write,
)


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
    with pytest.raises(UnsafePathError, match="sent twice"):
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


# --------------------------------------------------------------------------- #
# The job folder and the worker's byte stream
# --------------------------------------------------------------------------- #

NOW = itertools.count(0.0, 0.001)  # a clock that never reaches the time limit by itself


def _read(
    stream: bytes, base: Path, limits: ExtractLimits | None = None, clock: Callable[[], float] | None = None
) -> tuple[JobFolder, StreamOutcome]:
    job = JobFolder.create(base, "app_extract")
    outcome = asyncio.run(read_job_stream(FakeStream(stream), job, limits or ExtractLimits(), clock or NOW.__next__))
    return job, outcome


def test_job_folder_is_new_and_manifest_lists_every_file(tmp_path: Path) -> None:
    stream = file_frame("src/a.js", b"alpha") + file_frame("b.json", b"{}") + refused_frame("link", "a link") + end_frame()
    job, outcome = _read(stream, tmp_path)
    assert outcome.ok and outcome.truncated is None and outcome.input_sha256 == "a" * 64
    assert [e.path for e in job.entries] == ["src/a.js", "b.json"]
    assert job.entries[0].sha256 == hashlib.sha256(b"alpha").hexdigest() and job.entries[0].size == 5
    job.finish(outcome.truncated, outcome.input_sha256)
    manifest = json.loads(job.manifest_path.read_text(encoding="utf-8"))
    assert [f["path"] for f in manifest["files"]] == ["src/a.js", "b.json"]
    assert manifest["refused"] == [{"kind": "refused", "path": "link", "why": "a link"}]
    assert manifest["truncated"] is None and "never opens the target" in manifest["input_sha256_from"]
    assert (job.files / "src" / "a.js").read_bytes() == b"alpha"
    assert job.root.parent == tmp_path and job.root.name.startswith("app_extract-")


def test_two_jobs_get_two_folders(tmp_path: Path) -> None:
    first = JobFolder.create(tmp_path, "app_extract")
    second = JobFolder.create(tmp_path, "app_extract")
    assert first.root != second.root and first.root.is_dir() and second.root.is_dir()


def test_a_target_file_called_manifest_json_does_not_clash_with_ours(tmp_path: Path) -> None:
    job, outcome = _read(file_frame("manifest.json", b"{}") + end_frame(), tmp_path)
    job.finish(outcome.truncated, outcome.input_sha256)
    assert (job.files / "manifest.json").read_bytes() == b"{}" and job.manifest_path.is_file()


LIMITS = {
    "files": ExtractLimits(max_files=2),
    "bytes": ExtractLimits(max_bytes=10),
    "file_size": ExtractLimits(max_file_bytes=4),
}


@pytest.mark.parametrize("reason", ["files", "bytes", "file_size"])
def test_stream_over_each_limit_ends_in_a_truncation_record(reason: str, tmp_path: Path) -> None:
    stream = file_frame("a", b"123456") + file_frame("b", b"1") + file_frame("c", b"1") + file_frame("d", b"12345") + end_frame()
    job, outcome = _read(stream, tmp_path, LIMITS[reason])
    assert outcome.truncated is not None and outcome.truncated.reason == reason
    assert outcome.truncated.kept == len(job.entries)
    job.finish(outcome.truncated, None)
    manifest = json.loads(job.manifest_path.read_text(encoding="utf-8"))
    assert manifest["truncated"] == {"kind": "truncated", "reason": reason, "kept": len(job.entries)}
    assert len(job.entries) < 4  # it stopped reading; it did not carry on past the limit


def test_stream_over_the_time_limit_ends_in_a_truncation_record(tmp_path: Path) -> None:
    clock = itertools.count(0.0, 6.0).__next__  # every read costs six seconds
    stream = file_frame("a", b"1") + file_frame("b", b"1") + file_frame("c", b"1") + end_frame()
    job, outcome = _read(stream, tmp_path, ExtractLimits(max_seconds=10.0), clock)
    assert outcome.truncated == Truncation("time", len(job.entries)) and len(job.entries) < 3


def test_the_stream_stops_being_read_once_a_limit_is_hit(tmp_path: Path) -> None:
    job = JobFolder.create(tmp_path, "app_extract")
    source = FakeStream(file_frame("a", b"1") + file_frame("b", b"1") + file_frame("c", b"1") + end_frame())
    outcome = asyncio.run(read_job_stream(source, job, ExtractLimits(max_files=1), NOW.__next__))
    assert outcome.truncated is not None and source.reads == 3  # header, bytes, then the header that was over the limit


@pytest.mark.parametrize("name", ["../../x", "..\\x", "C:\\x", "a:stream", "CON", "/abs"])
def test_stream_with_a_hostile_path_aborts_and_removes_the_folder(name: str, tmp_path: Path) -> None:
    job = JobFolder.create(tmp_path, "app_extract")
    stream = file_frame("ok.js", b"1") + file_frame(name, b"evil") + end_frame()
    with pytest.raises(UnsafePathError):
        asyncio.run(read_job_stream(FakeStream(stream), job, ExtractLimits(), NOW.__next__))
    assert not job.root.exists() and list(tmp_path.iterdir()) == []


def test_stream_header_line_over_4_KiB_is_refused(tmp_path: Path) -> None:
    job = JobFolder.create(tmp_path, "app_extract")
    long_name = "a" * 5_000
    stream = json.dumps({"t": "refused", "path": long_name, "why": "x"}).encode() + b"\n" + end_frame()
    with pytest.raises(StreamError, match="too long"):
        asyncio.run(read_job_stream(FakeStream(stream), job, ExtractLimits(), NOW.__next__))
    assert not job.root.exists()


def test_a_file_longer_than_its_declared_size_is_refused(tmp_path: Path) -> None:
    job = JobFolder.create(tmp_path, "app_extract")
    stream = file_frame("a", b"12345678", declared=3) + end_frame()  # the extra bytes arrive where a header belongs
    with pytest.raises(StreamError):
        asyncio.run(read_job_stream(FakeStream(stream), job, ExtractLimits(), NOW.__next__))
    assert not job.root.exists()


def test_a_stream_that_ends_inside_a_file_or_without_an_end_record_is_refused(tmp_path: Path) -> None:
    for stream in (file_frame("a", b"123", declared=10), file_frame("a", b"1"), b"", b"not json\n",
                   b'{"t":"mystery"}\n', b'{"t":"file","path":"a","size":-1}\n'):
        job = JobFolder.create(tmp_path, "app_extract")
        with pytest.raises(StreamError):
            asyncio.run(read_job_stream(FakeStream(stream), job, ExtractLimits(), NOW.__next__))
        assert not job.root.exists()


def test_a_cancel_removes_the_job_folder(tmp_path: Path) -> None:
    from managed_fakes import HangingStream

    async def go() -> JobFolder:
        job = JobFolder.create(tmp_path, "app_extract")
        task = asyncio.create_task(read_job_stream(HangingStream(), job, ExtractLimits()))
        await asyncio.sleep(0.05)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        return job

    assert not asyncio.run(go()).root.exists()


def test_refusals_are_listed_up_to_a_cap_and_counted_beyond_it(tmp_path: Path) -> None:
    stream = b"".join(refused_frame(f"p{i}", "no") for i in range(1_200)) + end_frame()
    job, _ = _read(stream, tmp_path)
    assert len(job.refused) == 1_000 and job.refused_count == 1_200


def test_many_files_in_one_folder_do_not_rescan_the_folder_each_time(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    scans: list[Path] = []
    real_scandir = os.scandir

    def counting(path: Path) -> object:
        scans.append(Path(path))
        return real_scandir(path)

    job = JobFolder.create(tmp_path, "app_extract")
    monkeypatch.setattr(os, "scandir", counting)
    for n in range(300):
        job.write(f"big/f{n}.js", b"x")
    assert len(scans) <= 3  # one look at the folder, not one per file
    with pytest.raises(UnsafePathError, match="case"):
        job.write("big/F1.JS", b"x")  # the index still catches a case-only clash


def test_a_file_the_host_cannot_write_is_refused_and_the_job_goes_on(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real = extract.safe_write

    def picky(root: Path, relative: str, data: bytes, names: dict[Path, dict[str, str]] | None = None) -> Path:
        if relative.startswith("deep/"):
            raise FileNotFoundError(3, "The system cannot find the path specified")
        return real(root, relative, data, names)

    monkeypatch.setattr(extract, "safe_write", picky)
    stream = file_frame("deep/x.js", b"1") + file_frame("ok.js", b"2") + end_frame()
    job = JobFolder.create(tmp_path, "app_extract")
    outcome = asyncio.run(read_job_stream(FakeStream(stream), job, ExtractLimits()))
    assert outcome.ok and [e.path for e in job.entries] == ["ok.js"]
    assert job.refused_count == 1 and "could not be written" in job.refused[0].why


def test_a_name_over_the_hosts_byte_limit_is_refused_and_the_job_goes_on(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """100 CJK characters pass the 255-character segment check but are 300 bytes: Linux says ENAMETOOLONG, not "not found"."""
    real = extract.safe_write
    long_name = "\u754c" * 100 + ".js"

    def picky(root: Path, relative: str, data: bytes, names: dict[Path, dict[str, str]] | None = None) -> Path:
        if relative == long_name:
            raise OSError(errno.ENAMETOOLONG, "File name too long")
        return real(root, relative, data, names)

    monkeypatch.setattr(extract, "safe_write", picky)
    stream = file_frame("first.js", b"0") + file_frame(long_name, b"1") + file_frame("ok.js", b"2") + end_frame()
    job = JobFolder.create(tmp_path, "app_extract")
    outcome = asyncio.run(read_job_stream(FakeStream(stream), job, ExtractLimits()))
    assert outcome.ok and [e.path for e in job.entries] == ["first.js", "ok.js"]  # the earlier file is kept
    assert job.refused_count == 1 and "could not be written" in job.refused[0].why


def test_a_long_multibyte_name_never_ends_the_job_on_this_host(tmp_path: Path) -> None:
    long_name = "\u754c" * 100 + ".js"  # refused on Linux (255 bytes), written on Windows (255 characters)
    stream = file_frame("first.js", b"0") + file_frame(long_name, b"1") + file_frame("ok.js", b"2") + end_frame()
    job = JobFolder.create(tmp_path, "app_extract")
    outcome = asyncio.run(read_job_stream(FakeStream(stream), job, ExtractLimits()))
    paths = [e.path for e in job.entries]
    assert outcome.ok and "first.js" in paths and "ok.js" in paths


def test_a_full_disk_still_ends_the_job(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Only a name the host cannot hold is a per-file refusal; running out of space is not."""

    def full(root: Path, relative: str, data: bytes, names: dict[Path, dict[str, str]] | None = None) -> Path:
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(extract, "safe_write", full)
    job = JobFolder.create(tmp_path, "app_extract")
    with pytest.raises(OSError, match="No space"):
        asyncio.run(read_job_stream(FakeStream(file_frame("a.js", b"1") + end_frame()), job, ExtractLimits()))
