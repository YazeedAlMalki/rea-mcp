"""Isolated run folders: the agent sees only the task files, in a fresh work folder and a fresh config folder."""

from __future__ import annotations

import json
import os
import shutil
import stat
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from rea_bench.models import TaskCard

_PATH_TOOLS = ("Read", "Edit", "Write", "Glob", "Grep")
_ALLOWED_TOOLS = ["Bash", "Read", "Write", "Edit", "Glob", "Grep"]


class RunRootError(RuntimeError):
    """A run folder could not be prepared safely."""


@dataclass(frozen=True)
class RunFolders:
    """The folders of one run."""

    work: Path  # the agent's working folder: only the task files and TASK.md
    config: Path  # CLAUDE_CONFIG_DIR for this run only
    settings: Path  # config/bench-settings.json, passed with --settings


def _comparable(path: Path) -> Path:
    """The resolved path, lower-cased on Windows, so comparisons ignore case there."""
    return Path(os.path.normcase(path.resolve()))


def _inside(child: Path, parent: Path) -> bool:
    a, b = _comparable(child), _comparable(parent)
    return a == b or b in a.parents


def check_run_root(run_root: Path, forbidden: list[Path], *, ceiling: Path | None = None) -> list[str]:
    """Reasons this folder is not safe to run in. Empty means safe.

    The folder must be empty (or not exist yet), must not sit inside or around a forbidden path, and neither it nor
    any ancestor (up to `ceiling` inclusive, or the filesystem root) may hold a CLAUDE.md or a .claude folder.
    """
    problems: list[str] = []
    root = run_root.resolve()
    if root.exists() and any(root.iterdir()):
        problems.append(f"run folder {root} is not empty")
    for path in forbidden:
        if _inside(root, path) or _inside(path, root):
            problems.append(f"run folder {root} overlaps forbidden path {path.resolve()}")
    stop = _comparable(ceiling) if ceiling is not None else None
    for folder in (root, *root.parents):
        for name in ("CLAUDE.md", ".claude"):
            if (folder / name).exists():
                problems.append(f"{name} found in {folder}")
        if stop is not None and _comparable(folder) == stop:
            break
    return problems


def deny_rules(path: Path) -> list[str]:
    """Permission deny rules that keep the agent out of one path, for the path tools and for Bash."""
    resolved = path.resolve()
    native = str(resolved)
    forward = native.replace("\\", "/")
    if resolved.drive:
        bare = forward[0].lower() + forward[2:] if forward[1:2] == ":" else forward.lstrip("/")
        prefixes = [f"//{forward}", f"//{bare}"]
    else:
        prefixes = [f"/{forward}"]
    rules = [f"{tool}({prefix}/**)" for tool in _PATH_TOOLS for prefix in prefixes]
    rules.extend([f"Bash(*{native}*)", f"Bash(*{forward}*)"])
    return list(dict.fromkeys(rules))


def prepare_run(
    run_root: Path, card: TaskCard, bench_root: Path, prompt: str, deny: list[Path], auth_dir: Path | None
) -> RunFolders:
    """Create fresh work and config folders for one run and fill them."""
    work = run_root / "work"
    config = run_root / "config"
    if work.exists() or config.exists():
        raise RunRootError(f"{run_root} already has a work or config folder; clear it first")
    source = bench_root / "tasks" / card.id
    for name in card.files:
        if not (source / name).is_file():
            raise RunRootError(f"task file {name!r} is missing from {source}")
    work.mkdir(parents=True)
    config.mkdir()
    for name in card.files:
        target = work / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source / name, target)
    (work / "TASK.md").write_text(prompt, encoding="utf-8")
    if auth_dir is not None:
        for entry in auth_dir.iterdir():
            if entry.is_file():
                shutil.copyfile(entry, config / entry.name)
    deny_list = [rule for path in deny for rule in deny_rules(path)]
    settings = config / "bench-settings.json"
    body = {"permissions": {"allow": _ALLOWED_TOOLS, "deny": list(dict.fromkeys(deny_list))}}
    settings.write_text(json.dumps(body, indent=2), encoding="utf-8")
    return RunFolders(work=work, config=config, settings=settings)


def _make_writable_and_retry(function: Callable[[str], object], name: str, error: BaseException) -> None:
    """rmtree error handler: clear the read-only bit and try the same step again."""
    os.chmod(name, stat.S_IWRITE | stat.S_IREAD)
    function(name)


def clear_run(run_root: Path) -> None:
    """Remove the work and config folders (read-only files included); missing folders are fine."""
    for name in ("work", "config"):
        folder = run_root / name
        if folder.exists():
            shutil.rmtree(folder, onexc=_make_writable_and_retry)
