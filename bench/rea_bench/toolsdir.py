"""The tools folder: command-line tools every run is given on purpose.

Each subfolder of the tools folder goes on the front of the run's PATH. Which tools were provided, and a fingerprint of
their files, is written into the run's summary, so a baseline and a later candidate can be shown to have had the same
tools. The folder must sit outside the run root (it is never emptied) and outside the denied paths.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from rea_bench.workdir import path_inside

_FINGERPRINT_CHARS = 16


def tool_folders(tools_dir: Path) -> list[Path]:
    """The tool folders (the immediate subfolders), in name order, as absolute paths (a run starts in its own work
    folder, so a relative PATH entry would not find them). Loose files are not tools."""
    base = tools_dir.absolute()
    return sorted((entry for entry in base.iterdir() if entry.is_dir()), key=lambda entry: entry.name)


def _fingerprint(folder: Path) -> str:
    """A hash over every file's relative path and bytes, so a renamed or changed file changes it."""
    digest = hashlib.sha256()
    for path in sorted(folder.rglob("*"), key=lambda entry: entry.relative_to(folder).as_posix()):
        if path.is_file():
            digest.update(path.relative_to(folder).as_posix().encode("utf-8") + b"\0")
            with open(path, "rb") as stream:
                for block in iter(lambda: stream.read(1 << 20), b""):
                    digest.update(block)
            digest.update(b"\0")
    return digest.hexdigest()[:_FINGERPRINT_CHARS]


def describe_tools(tools_dir: Path) -> list[str]:
    """One line per tool: its folder name and a fingerprint of its files (this is what the summary records)."""
    return [f"{folder.name} sha256:{_fingerprint(folder)}" for folder in tool_folders(tools_dir)]


def check_tools_dir(tools_dir: Path, run_root: Path, deny: list[Path]) -> list[str]:
    """Reasons this folder cannot be the tools folder. Empty means usable."""
    if not tools_dir.is_dir():
        return [f"tools folder {tools_dir} is not a folder"]
    problems: list[str] = []
    if not tool_folders(tools_dir):
        problems.append(f"tools folder {tools_dir} holds no tool folders")
    if path_inside(tools_dir, run_root) or path_inside(run_root, tools_dir):
        problems.append(f"tools folder {tools_dir} overlaps the run root {run_root}, which is emptied after every run")
    for path in deny:
        if path_inside(tools_dir, path) or path_inside(path, tools_dir):
            problems.append(f"tools folder {tools_dir} overlaps denied path {path}")
    return problems
