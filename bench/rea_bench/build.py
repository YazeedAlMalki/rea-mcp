"""Rebuild each task's binaries from its private sources and prove the committed ones match."""

from __future__ import annotations

import hashlib
import os
import subprocess
import tempfile
from collections.abc import Callable, Sequence
from pathlib import Path

from rea_bench.models import BehaviourCase, TaskCard
from rea_bench.private import PrivateStore, StoreError

Builder = Callable[[Path, Path], None]
"""Takes (source_dir, out_dir) and writes the task's files into out_dir; raises OSError on failure."""

_BUILD_TIMEOUT = 15 * 60
_CASE_TIMEOUT = 10
_VSWHERE = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Microsoft Visual Studio" / "Installer" / "vswhere.exe"
_MSVC_CACHE: list[dict[str, str] | None] = []


def _find_vcvars() -> Path | None:
    """The vcvars64.bat of the newest Visual Studio with the C++ tools, or None."""
    if not _VSWHERE.is_file():
        return None
    try:
        found = subprocess.run(
            [
                str(_VSWHERE), "-latest", "-products", "*",
                "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
                "-find", r"VC\Auxiliary\Build\vcvars64.bat",
            ],
            capture_output=True, text=True, timeout=60, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    lines = [line.strip() for line in found.stdout.splitlines() if line.strip()]
    return Path(lines[0]) if lines and Path(lines[0]).is_file() else None


def msvc_environment() -> dict[str, str] | None:
    """The environment after vcvars64.bat, or None when the C++ tools are not installed. Cached per process."""
    if _MSVC_CACHE:
        return _MSVC_CACHE[0]
    result: dict[str, str] | None = None
    vcvars = _find_vcvars()
    if vcvars is not None:
        try:
            done = subprocess.run(
                ["cmd", "/d", "/c", f'call "{vcvars}" >nul && set'],
                capture_output=True, text=True, timeout=120, check=False,
            )
        except (OSError, subprocess.SubprocessError):
            done = None
        if done is not None and done.returncode == 0:
            captured: dict[str, str] = {}
            for line in done.stdout.splitlines():
                name, sep, value = line.partition("=")
                if sep and name:
                    captured[name] = value
            result = captured or None
    _MSVC_CACHE.append(result)
    return result


def _tail(text: str, lines: int = 20) -> str:
    return "\n".join(text.splitlines()[-lines:])


def default_builder(source_dir: Path, out_dir: Path) -> None:
    """Run <source_dir>/build.ps1 -Out <out_dir> in a child PowerShell (execution policy bypassed for it alone)."""
    script = source_dir / "build.ps1"
    if not script.is_file():
        raise OSError("build.ps1 is missing from the task's sources")
    env = msvc_environment()
    try:
        done = subprocess.run(
            [
                "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                "-File", str(script), "-Out", str(out_dir),
            ],
            cwd=source_dir, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True,
            errors="replace", timeout=_BUILD_TIMEOUT, check=False,
        )
    except subprocess.TimeoutExpired:
        raise OSError(f"the build timed out after {_BUILD_TIMEOUT // 60} minutes") from None
    if done.returncode != 0:
        raise OSError(f"the build exited with {done.returncode}:\n{_tail(done.stdout + done.stderr)}")


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _produced(out_dir: Path) -> set[str]:
    return {p.relative_to(out_dir).as_posix() for p in out_dir.rglob("*") if p.is_file()}


def _check_outputs(card: TaskCard, out_dir: Path) -> list[str]:
    wanted = {name.replace("\\", "/") for name in card.files}
    produced = _produced(out_dir)
    problems = [f"{name}: missing from the build output" for name in sorted(wanted - produced)]
    problems += [f"{name}: extra file in the build output" for name in sorted(produced - wanted)]
    return problems


def _default_file(card: TaskCard) -> str | None:
    return next((name for name in card.files if name.lower().endswith(".exe")), None)


def _passes(
    case: BehaviourCase, folder: Path, name: str, launcher: Sequence[str], timeout: float
) -> bool:
    target = folder / name
    if not target.is_file():
        return False
    try:
        done = subprocess.run(
            [*launcher, str(target), *case.args], input=case.stdin, capture_output=True, text=True,
            errors="replace", timeout=timeout, cwd=folder, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return case.expect_stdout_contains in done.stdout


def _behaviour_problems(
    card: TaskCard, store: PrivateStore, new_dir: Path, committed_dir: Path, launcher: Sequence[str], timeout: float
) -> list[str]:
    try:
        cases = store.key(card.id).behaviour
    except StoreError as error:
        return [str(error)]
    if not cases:
        return ["no behaviour cases in the key, and the build is not deterministic"]
    problems: list[str] = []
    runnable: list[tuple[int, BehaviourCase, str]] = []
    for index, case in enumerate(cases, start=1):
        name = case.file if case.file is not None else _default_file(card)
        if name is None or name not in card.files:
            problems.append(f"case {index}: file {name!r} is not one of the card's files")
            continue
        runnable.append((index, case, name))
    for index, case, name in runnable:
        for label, folder in (("new build", new_dir), ("committed binary", committed_dir)):
            if not _passes(case, folder, name, launcher, timeout):
                problems.append(f"{label}: case {index} failed")
    return problems


def rebuild(
    card: TaskCard,
    store: PrivateStore,
    bench_root: Path,
    *,
    builder: Builder | None = None,
    launcher: Sequence[str] = (),
    case_timeout: float = _CASE_TIMEOUT,
) -> list[str]:
    """Build the card's task from its private sources and compare with the committed files; empty means it passes.

    Deterministic cards must reproduce every file's SHA-256. Others must pass every behaviour case in the key,
    both for the new build and for the committed binary. Problems name files and case numbers, never expected
    text, arguments or input.
    """
    build = default_builder if builder is None else builder
    source_dir = store.root / "sources" / card.id
    with tempfile.TemporaryDirectory(prefix="rea-bench-build-") as temp:
        out_dir = Path(temp)
        try:
            build(source_dir, out_dir)
        except OSError as error:
            return [f"build failed: {error}"]
        problems = _check_outputs(card, out_dir)
        if problems:
            return problems
        if card.deterministic_build:
            return [f"{name}: rebuilt file differs from the committed hash" for name in card.files if _sha256(out_dir / name) != card.sha256[name]]
        return _behaviour_problems(card, store, out_dir, bench_root / "tasks" / card.id, launcher, case_timeout)

