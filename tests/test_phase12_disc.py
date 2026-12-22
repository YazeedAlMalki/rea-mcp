"""Phase 12, task 3: the target reaches the VM as a read-only disc built by a separate helper; this process never opens it."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tomllib
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

import pytest
from platform_support import dir_link, file_symlink
from test_phase12_vm import FakeVBox, controller

from rea_mcp.adapters.podman_runner import ProcessOutput, SubprocessLauncher
from rea_mcp.adapters.vm_disc import (
    HELPER_PATH,
    HELPER_SHA256,
    Disc,
    DiscError,
    FolderDisc,
    PowerShellDiscBuilder,
    UnsafeTargetName,
    private_scratch,
    safe_target_name,
)
from rea_mcp.core import fsafe

ROOT = Path(__file__).resolve().parent.parent
SENTINEL = b"REA-DISC-SENTINEL-0123456789"
CONTENT = b"MZ" + SENTINEL + bytes(64)
SECRET_ENV = {"PATH": "p", "SYSTEMROOT": "s", "AWS_SECRET_ACCESS_KEY": "do-not-forward", "REA_VM_NAME": "rea-vm"}
HELPER_RUNNING = [False]  # true while the fake plays the separate helper process: its file work is not this process's
WATCHED: set[str] = set()
OPENED: list[str] = []


def normal(path: str | os.PathLike[str]) -> str:
    """One spelling per file: absolute, case folded where the file system folds it (no disk access)."""
    return os.path.normcase(os.path.abspath(path))


def watch(*paths: Path) -> None:
    WATCHED.update(normal(p) for p in paths)


def _audit(event: str, args: tuple[object, ...]) -> None:
    if event == "open" and WATCHED and not HELPER_RUNNING[0] and args and isinstance(args[0], str | os.PathLike):
        name = os.fspath(args[0])
        if isinstance(name, str) and normal(name) in WATCHED:
            OPENED.append(name)


sys.addaudithook(_audit)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --------------------------------------------------------------------------- #
# A fake PowerShell: records the command, plays the helper, answers one line
# --------------------------------------------------------------------------- #


@dataclass
class Call:
    argv: tuple[str, ...]
    env: dict[str, str]
    timeout_s: float
    max_output: int

    def flag(self, name: str) -> str:
        return self.argv[self.argv.index(name) + 1]


@dataclass
class FakeHelper:
    reply: bytes | None = None
    exit_code: int = 0
    stderr: bytes = b""
    timed_out: bool = False
    iso_bytes: bytes | None = None
    skip_iso: bool = False
    on_run: Callable[[Call], None] | None = None
    calls: list[Call] = field(default_factory=list)

    async def run(self, argv: Sequence[str], *, env: Mapping[str, str], timeout_s: float, max_output: int) -> ProcessOutput:
        call = Call(tuple(argv), dict(env), timeout_s, max_output)
        self.calls.append(call)
        HELPER_RUNNING[0] = True
        try:
            if self.on_run is not None:
                self.on_run(call)
            if self.exit_code != 0 or self.timed_out:
                return ProcessOutput(self.exit_code, b"", self.stderr, self.timed_out, False)
            out = Path(call.flag("-Out"))
            if "-Source" in call.argv:
                data = Path(call.flag("-Source")).read_bytes()
                if not self.skip_iso:
                    out.write_bytes(self.iso_bytes if self.iso_bytes is not None else b"ISO" + data)
                body = json.dumps({"sha256": sha(data), "size": len(data)}).encode()
            else:
                folder = Path(call.flag("-SourceDir"))
                files = [
                    {"path": p.relative_to(folder).as_posix(), "sha256": sha(p.read_bytes()), "size": p.stat().st_size}
                    for p in sorted(folder.rglob("*")) if p.is_file()
                ]
                out.write_bytes(b"ISO" + b"".join(p.read_bytes() for p in sorted(folder.rglob("*")) if p.is_file()))
                body = json.dumps({"files": files}).encode()
            return ProcessOutput(0, self.reply if self.reply is not None else body + b"\n", self.stderr, False, False)
        finally:
            HELPER_RUNNING[0] = False


@pytest.fixture
def scratch(tmp_path: Path) -> Iterator[Path]:
    with private_scratch(tmp_path / "scratch-base") as folder:
        yield folder


@dataclass
class Rig:
    roots: Path
    target: Path
    helper: FakeHelper
    builder: PowerShellDiscBuilder


def make_rig(tmp_path: Path, fake: FakeHelper | None = None, **options: object) -> Rig:
    roots = tmp_path / "targets"
    roots.mkdir(parents=True)
    target = roots / "sample.exe"
    target.write_bytes(CONTENT)
    fake = fake if fake is not None else FakeHelper()
    builder = make_builder(roots, fake, **options)
    return Rig(roots, target, fake, builder)


def make_builder(roots: Path, fake: FakeHelper, **options: object) -> PowerShellDiscBuilder:
    max_bytes = options.get("max_target_bytes")
    helper_path = options.get("helper")
    helper_hash = options.get("helper_sha256")
    return PowerShellDiscBuilder(
        fake, allowed_roots=(roots,), env=SECRET_ENV,
        helper=helper_path if isinstance(helper_path, Path) else HELPER_PATH,
        helper_sha256=helper_hash if isinstance(helper_hash, str) else HELPER_SHA256,
        max_target_bytes=max_bytes if isinstance(max_bytes, int) else 512 * 1024 * 1024,
    )


def build(rig: Rig, scratch: Path, target: Path | None = None) -> Disc:
    return asyncio.run(rig.builder.build(rig.target if target is None else target, scratch))


# --------------------------------------------------------------------------- #
# Names
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "name",
    [r"..\x", "../x", r"C:\x", "CON", "con.txt", "NUL", "COM1.exe", "lpt9", "a:stream", "x" * 101, "\udcff.exe", "", " lead.exe", "trail.", "-opt", "a b.exe", "a/b"],
)
def test_target_names_with_tricks_are_refused_before_the_helper_runs(name: str, tmp_path: Path, scratch: Path) -> None:
    with pytest.raises(UnsafeTargetName):
        safe_target_name(name)
    rig = make_rig(tmp_path)
    candidate = rig.roots / name
    if candidate.name == name:  # a name that can be a file name on this platform: the builder must refuse it unseen
        with pytest.raises(UnsafeTargetName):
            build(rig, scratch, candidate)
    assert rig.helper.calls == []


@pytest.mark.parametrize("name", ["sample.exe", "my-tool_2.dll", "a", "Setup.1.0.msi", "x" * 100])
def test_plain_names_are_kept_as_they_are(name: str) -> None:
    assert safe_target_name(name) == name


# --------------------------------------------------------------------------- #
# The helper
# --------------------------------------------------------------------------- #


def test_the_helper_script_matches_its_pinned_hash() -> None:
    data = HELPER_PATH.read_bytes()
    assert hashlib.sha256(data).hexdigest() == HELPER_SHA256
    assert b"\r" not in data and data.isascii()  # same bytes on every checkout, and no encoding for PowerShell 5.1 to guess


def test_the_helper_is_package_data_and_kept_byte_exact() -> None:
    config = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert "vm_helper/*.ps1" in config["tool"]["setuptools"]["package-data"]["rea_mcp"]
    attributes = (ROOT / ".gitattributes").read_text(encoding="utf-8")
    assert any(line.startswith("src/rea_mcp/vm_helper/*.ps1") and "eol=lf" in line for line in attributes.splitlines())


def test_a_changed_helper_is_refused_before_running(tmp_path: Path, scratch: Path) -> None:
    installed = tmp_path / "make_disc.ps1"
    installed.write_bytes(b"# tampered\n")
    rig = make_rig(tmp_path, helper=installed)  # the pinned hash is the real helper's
    with pytest.raises(DiscError, match="helper"):
        build(rig, scratch)
    assert rig.helper.calls == [] and list(scratch.iterdir()) == []


def test_the_helper_that_runs_is_the_copy_that_was_hashed(tmp_path: Path, scratch: Path) -> None:
    installed = tmp_path / "installed_make_disc.ps1"
    original = b"# the real helper\n"
    installed.write_bytes(original)
    seen: list[bytes] = []

    def during_run(call: Call) -> None:
        running = Path(call.flag("-File"))
        installed.write_bytes(b"# swapped after the copy was made\n")  # a race on the installed file changes nothing
        seen.append(running.read_bytes())

    rig = make_rig(tmp_path, FakeHelper(on_run=during_run), helper=installed, helper_sha256=sha(original))
    build(rig, scratch)
    call = rig.helper.calls[0]
    running = Path(call.flag("-File"))
    assert running != installed and running.parent == scratch and seen == [original]
    assert fsafe.is_private(running)


def test_the_helper_gets_the_target_only_as_an_argument(tmp_path: Path, scratch: Path) -> None:
    rig = make_rig(tmp_path)
    disc = build(rig, scratch)
    (call,) = rig.helper.calls
    assert call.argv[1:6] == ("-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File")
    assert call.flag("-Source") == str(rig.target) and call.flag("-Out") == str(scratch / "target.iso")
    assert call.argv[-4:] == ("-Source", str(rig.target), "-Out", str(scratch / "target.iso"))
    assert call.env == {"PATH": "p", "SYSTEMROOT": "s"}  # no host secrets, no REA_* settings
    assert disc == Disc(scratch / "target.iso", sha(CONTENT), len(CONTENT))


def test_the_server_process_never_opens_the_target_or_the_disc(tmp_path: Path, scratch: Path) -> None:
    rig = make_rig(tmp_path)
    iso = scratch / "target.iso"
    watch(rig.target, iso)
    OPENED.clear()
    try:
        disc = build(rig, scratch)
        fake = FakeVBox()
        asyncio.run(controller(fake).attach_disc(disc.iso))
        asyncio.run(controller(fake).detach_disc())
        assert disc.iso == iso and iso.is_file()
        assert OPENED == []
    finally:
        WATCHED.clear()


def test_the_original_is_unchanged(tmp_path: Path, scratch: Path) -> None:
    rig = make_rig(tmp_path)
    before = (sha(rig.target.read_bytes()), rig.target.stat().st_mtime_ns)
    build(rig, scratch)
    assert (sha(rig.target.read_bytes()), rig.target.stat().st_mtime_ns) == before


# --------------------------------------------------------------------------- #
# Paths: links, roots, size
# --------------------------------------------------------------------------- #


def test_a_target_through_a_file_symlink_is_refused(tmp_path: Path, scratch: Path) -> None:
    outside = tmp_path / "outside.exe"
    outside.write_bytes(CONTENT)
    rig = make_rig(tmp_path)
    link = rig.roots / "link.exe"
    file_symlink(link, outside)
    with pytest.raises(DiscError, match="link"):
        build(rig, scratch, link)
    assert rig.helper.calls == []


def test_a_target_below_a_junction_or_directory_link_is_refused(tmp_path: Path, scratch: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "x.exe").write_bytes(CONTENT)
    rig = make_rig(tmp_path)
    dir_link(rig.roots / "jct", outside)
    with pytest.raises(DiscError, match="link"):
        build(rig, scratch, rig.roots / "jct" / "x.exe")
    assert rig.helper.calls == []


def test_a_link_in_the_middle_of_the_path_is_refused(tmp_path: Path, scratch: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "x.exe").write_bytes(CONTENT)
    rig = make_rig(tmp_path)
    (rig.roots / "a").mkdir()
    dir_link(rig.roots / "a" / "jct", outside)
    with pytest.raises(DiscError, match="link"):
        build(rig, scratch, rig.roots / "a" / "jct" / "x.exe")
    assert rig.helper.calls == []


def test_a_target_outside_the_allowed_roots_or_with_dotdot_is_refused(tmp_path: Path, scratch: Path) -> None:
    rig = make_rig(tmp_path)
    elsewhere = tmp_path / "elsewhere.exe"
    elsewhere.write_bytes(CONTENT)
    with pytest.raises(DiscError, match="REA_ALLOWED_ROOTS"):
        build(rig, scratch, elsewhere)
    with pytest.raises(DiscError, match="REA_ALLOWED_ROOTS|\\.\\."):
        build(rig, scratch, rig.roots / ".." / "elsewhere.exe")
    with pytest.raises(DiscError, match="absolute"):
        build(rig, scratch, Path("sample.exe"))
    assert rig.helper.calls == []


def test_a_missing_target_or_a_folder_is_refused(tmp_path: Path, scratch: Path) -> None:
    rig = make_rig(tmp_path)
    (rig.roots / "dir.exe").mkdir()
    for bad in (rig.roots / "missing.exe", rig.roots / "dir.exe"):
        with pytest.raises(DiscError):
            build(rig, scratch, bad)
    assert rig.helper.calls == []


def test_a_target_over_the_size_cap_is_refused_from_its_size_alone(tmp_path: Path, scratch: Path) -> None:
    rig = make_rig(tmp_path, max_target_bytes=len(CONTENT) - 1)
    iso = scratch / "target.iso"
    watch(rig.target, iso)
    OPENED.clear()
    try:
        with pytest.raises(DiscError, match="larger than"):
            build(rig, scratch)
        assert OPENED == [] and rig.helper.calls == []
    finally:
        WATCHED.clear()
    assert build(make_rig(tmp_path / "again", max_target_bytes=len(CONTENT)), scratch).size == len(CONTENT)


# --------------------------------------------------------------------------- #
# The reply and the image
# --------------------------------------------------------------------------- #

GOOD = {"sha256": sha(CONTENT), "size": len(CONTENT)}


def line(value: object) -> bytes:
    return json.dumps(value).encode() + b"\n"


@pytest.mark.parametrize(
    "reply",
    [
        line(GOOD) + line(GOOD),
        line(GOOD) + b"extra text\n",
        b"",
        b"\n",
        b"not json\n",
        line([GOOD]),
        line({"sha256": GOOD["sha256"]}),
        line({**GOOD, "extra": 1}),
        line({"hash": GOOD["sha256"], "size": GOOD["size"]}),
        line({"sha256": str(GOOD["sha256"])[:63], "size": GOOD["size"]}),
        line({"sha256": str(GOOD["sha256"]).upper(), "size": GOOD["size"]}),
        line({"sha256": "g" * 64, "size": GOOD["size"]}),
        line({"sha256": GOOD["sha256"], "size": -1}),
        line({"sha256": GOOD["sha256"], "size": str(GOOD["size"])}),
        line({"sha256": GOOD["sha256"], "size": True}),
        line({"sha256": GOOD["sha256"], "size": len(CONTENT) + 1}),  # the file changed under the helper
    ],
)
def test_helper_output_must_be_one_json_line_with_a_64_hex_hash(reply: bytes, tmp_path: Path, scratch: Path) -> None:
    rig = make_rig(tmp_path, FakeHelper(reply=reply))
    with pytest.raises(DiscError):
        build(rig, scratch)
    assert not (scratch / "target.iso").exists()  # a disc that was not vouched for is not left behind


def test_a_helper_that_fails_or_times_out_is_reported_with_its_first_line(tmp_path: Path, scratch: Path) -> None:
    failing = make_rig(tmp_path / "f", FakeHelper(exit_code=1, stderr=b"Exception: refusing a link or reparse point: x\nat line 5\n"))
    with pytest.raises(DiscError, match="reparse point") as caught:
        build(failing, scratch)
    assert "line 5" not in str(caught.value)
    slow = make_rig(tmp_path / "s", FakeHelper(timed_out=True))
    with pytest.raises(DiscError, match="did not finish"):
        build(slow, scratch)


def test_a_missing_or_short_image_is_refused_and_removed(tmp_path: Path, scratch: Path) -> None:
    short = make_rig(tmp_path / "a", FakeHelper(iso_bytes=b"IS"))  # smaller than the file it holds
    with pytest.raises(DiscError, match="image"):
        build(short, scratch)
    assert not (scratch / "target.iso").exists()
    gone = make_rig(tmp_path / "b", FakeHelper(skip_iso=True))
    with pytest.raises(DiscError, match="image"):
        build(gone, scratch)


# --------------------------------------------------------------------------- #
# Folder mode (the tools disc)
# --------------------------------------------------------------------------- #


def tools_folder(base: Path) -> Path:
    folder = base / "tools"
    (folder / "wheels").mkdir(parents=True)
    (folder / "wheels" / "a.whl").write_bytes(b"wheel-a")
    (folder / "python.exe").write_bytes(b"python")
    (folder / "requirements.txt").write_bytes(b"x==1\n")
    return folder


def test_the_folder_mode_lists_every_file_with_its_hash(tmp_path: Path, scratch: Path) -> None:
    rig = make_rig(tmp_path)
    folder = tools_folder(tmp_path)
    disc = asyncio.run(rig.builder.build_folder(folder, scratch))
    assert isinstance(disc, FolderDisc) and disc.iso == scratch / "tools.iso"
    assert {f.path: (f.sha256, f.size) for f in disc.files} == {
        "python.exe": (sha(b"python"), 6),
        "requirements.txt": (sha(b"x==1\n"), 5),
        "wheels/a.whl": (sha(b"wheel-a"), 7),
    }
    (call,) = rig.helper.calls
    assert call.flag("-SourceDir") == str(folder) and "-Source" not in call.argv


def test_the_folder_mode_refuses_links_before_the_helper_runs(tmp_path: Path, scratch: Path) -> None:
    rig = make_rig(tmp_path)
    folder = tools_folder(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_bytes(b"s")
    dir_link(folder / "wheels" / "jct", outside)
    with pytest.raises(DiscError, match="link"):
        asyncio.run(rig.builder.build_folder(folder, scratch))
    assert rig.helper.calls == []


def test_the_folder_listing_must_match_the_folder(tmp_path: Path, scratch: Path) -> None:
    folder = tools_folder(tmp_path)
    good = {"path": "python.exe", "sha256": sha(b"python"), "size": 6}
    other = {"path": "requirements.txt", "sha256": sha(b"x==1\n"), "size": 5}
    wheel = {"path": "wheels/a.whl", "sha256": sha(b"wheel-a"), "size": 7}
    bad_replies = [
        {"files": [good, other]},  # a file is missing
        {"files": [good, other, wheel, {"path": "extra.dll", "sha256": sha(b"e"), "size": 1}]},
        {"files": [good, other, {**wheel, "size": 8}]},
        {"files": [good, other, {**wheel, "sha256": "ab"}]},
        {"files": [good, other, wheel, wheel]},
        {"files": [good, other, {**wheel, "path": "../a.whl"}]},
        {"folder": "x"},
    ]
    for index, reply in enumerate(bad_replies):
        rig = make_rig(tmp_path / f"r{index}", FakeHelper(reply=line(reply)))
        with pytest.raises(DiscError):
            asyncio.run(rig.builder.build_folder(folder, scratch))
        assert not (scratch / "tools.iso").exists()


# --------------------------------------------------------------------------- #
# The scratch folder
# --------------------------------------------------------------------------- #


def test_the_scratch_folder_is_private_and_removed_after_the_session(tmp_path: Path) -> None:
    with private_scratch(tmp_path / "base") as folder:
        assert folder.is_dir() and fsafe.is_private(folder) and not fsafe.path_is_link(folder)
        (folder / "target.iso").write_bytes(b"x")
        seen = folder
    assert not seen.exists()
    with pytest.raises(RuntimeError, match="boom"), private_scratch(tmp_path / "base") as failing:
        seen = failing
        raise RuntimeError("boom")
    assert not seen.exists()


def test_a_scratch_folder_that_is_not_private_is_refused(tmp_path: Path) -> None:
    rig = make_rig(tmp_path)
    loose = tmp_path / "loose"
    loose.mkdir()
    if sys.platform != "win32":
        loose.chmod(0o755)
    if fsafe.is_private(loose):
        pytest.skip("this account's temporary folder is already owner-only")
    with pytest.raises(DiscError, match="private"):
        build(rig, loose)
    assert rig.helper.calls == []


# --------------------------------------------------------------------------- #
# The real helper in the real PowerShell (ym-dell: REA_VM_CONTRACT=1, pytest -m vm)
# --------------------------------------------------------------------------- #


def contract() -> None:
    if os.environ.get("REA_VM_CONTRACT") != "1":
        pytest.skip("real-PowerShell tests run on ym-dell with REA_VM_CONTRACT=1")
    assert sys.platform == "win32" and shutil.which("powershell") is not None, "REA_VM_CONTRACT=1 needs Windows PowerShell"


def real_builder(roots: Path) -> PowerShellDiscBuilder:
    return PowerShellDiscBuilder(SubprocessLauncher(), allowed_roots=(roots,), env=dict(os.environ))


@pytest.mark.vm
def test_the_real_helper_builds_a_disc_with_one_file_and_the_right_label(tmp_path: Path) -> None:
    contract()
    roots = tmp_path / "targets"
    roots.mkdir(parents=True)
    target = roots / "sample.exe"
    target.write_bytes(CONTENT)
    before = (sha(CONTENT), target.stat().st_mtime_ns)
    with private_scratch(tmp_path / "base") as folder:
        disc = asyncio.run(real_builder(roots).build(target, folder))
        image = disc.iso.read_bytes()
        assert disc.sha256 == sha(CONTENT) and disc.size == len(CONTENT)
        assert image[0x8001:0x8006] == b"CD001" and image[0x8028:0x8038].rstrip(b" ") == b"REA_TARGET"
        assert SENTINEL in image and b"TARGET.BIN" in image.upper()
    assert (sha(target.read_bytes()), target.stat().st_mtime_ns) == before


@pytest.mark.vm
def test_the_real_helper_refuses_to_overwrite_and_refuses_a_link_in_a_folder(tmp_path: Path) -> None:
    contract()
    roots = tmp_path / "targets"
    roots.mkdir(parents=True)
    target = roots / "sample.exe"
    target.write_bytes(CONTENT)
    with private_scratch(tmp_path / "base") as folder:
        (folder / "target.iso").write_bytes(b"already here")
        script = folder / "make_disc.ps1"
        script.write_bytes(HELPER_PATH.read_bytes())
        base = ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script)]
        done = subprocess.run([*base, "-Source", str(target), "-Out", str(folder / "target.iso")], capture_output=True, text=True, timeout=120)
        assert done.returncode != 0 and "overwrite" in done.stderr and (folder / "target.iso").read_bytes() == b"already here"

        tools = tools_folder(tmp_path)
        outside = tmp_path / "outside"
        outside.mkdir()
        dir_link(tools / "wheels" / "jct", outside)
        done = subprocess.run([*base, "-SourceDir", str(tools), "-Out", str(folder / "tools.iso")], capture_output=True, text=True, timeout=120)
        assert done.returncode != 0 and "reparse" in done.stderr and not (folder / "tools.iso").exists()


@pytest.mark.vm
def test_the_real_helper_refuses_a_link_anywhere_on_the_path_of_a_single_file(tmp_path: Path) -> None:
    """The server walks the path first, but the helper is the one that opens the file, so it checks every part too."""
    contract()
    real = tmp_path / "real"
    real.mkdir()
    (real / "sample.exe").write_bytes(CONTENT)
    via_junction = tmp_path / "via"
    dir_link(via_junction, real)
    with private_scratch(tmp_path / "base") as folder:
        script = folder / "make_disc.ps1"
        script.write_bytes(HELPER_PATH.read_bytes())
        base = ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script)]
        done = subprocess.run([*base, "-Source", str(via_junction / "sample.exe"), "-Out", str(folder / "a.iso")], capture_output=True, text=True, timeout=120)
        assert done.returncode != 0 and "reparse" in done.stderr and not (folder / "a.iso").exists()
        # a path that is not already in its resolved form is refused too (the check above must see the real path)
        spelled = str(real) + "\\.\\sample.exe"  # pathlib would drop the dot, so build the string by hand
        done = subprocess.run([*base, "-Source", spelled, "-Out", str(folder / "b.iso")], capture_output=True, text=True, timeout=120)
        assert done.returncode != 0 and "resolved" in done.stderr and not (folder / "b.iso").exists()
        done = subprocess.run([*base, "-Source", str(real / "sample.exe"), "-Out", str(folder / "c.iso")], capture_output=True, text=True, timeout=120)
        assert done.returncode == 0, done.stderr


@pytest.mark.vm
def test_the_real_helper_builds_the_tools_disc_listing(tmp_path: Path) -> None:
    contract()
    tools = tools_folder(tmp_path)
    roots = tmp_path / "unused"
    roots.mkdir(parents=True)
    with private_scratch(tmp_path / "base") as folder:
        disc = asyncio.run(real_builder(roots).build_folder(tools, folder))
        image = disc.iso.read_bytes()
        assert image[0x8028:0x8038].rstrip(b" ") == b"REA_TOOLS" and b"wheel-a" in image
        assert {f.path for f in disc.files} == {"python.exe", "requirements.txt", "wheels/a.whl"}
