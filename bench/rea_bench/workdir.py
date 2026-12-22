"""Isolated run folders: the agent sees only the task files, in a fresh work folder and a fresh config folder.

Limit: the Bash deny rules are string matches on the command text, so another spelling of a forbidden path can get
past them. The transcript scan in the runner is the backstop for that.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from rea_bench.models import TaskCard

_PATH_TOOLS = ("Read", "Edit")
_SETUP_NAMES = ("CLAUDE.md", "CLAUDE.local.md", ".claude", ".mcp.json")
_AUTH_REFUSED = frozenset(n.lower() for n in ("CLAUDE.md", "CLAUDE.local.md", "settings.json", "settings.local.json", ".mcp.json"))
CONFIG_FOLDER = "config"  # the run folder that holds the sign-in file; outside.py keeps Bash away from it
_DELETE_RETRIES = 20
_DELETE_WAIT_S = 0.25
ALLOWED_TOOLS = ("Bash", "Read", "Write", "Edit", "Glob", "Grep")  # the only tools a run may have; see shell.py
# Git Bash maps /tmp to the user's real Temp folder (a `usertemp` mount that ignores TEMP, TMP and TMPDIR), which every
# run shares. Nothing can redirect it, so a Bash command that names it is denied; the prompt says to use work/ instead.
# Bash commands that install a tool or fetch something from the network. Denied when a benchmark runs with --no-installs,
# so the runs have the machine's own tools and the tools folder only. The rules match the command text, as the other Bash
# rules do; the agent's environment also switches pip, npm and uv to offline.
NO_INSTALL_RULES = tuple(
    f"Bash(*{text}*)"
    for text in (
        "pip install", "pip3 install", "pip download", "-m pip", "pip.exe", "ensurepip", "easy_install", "uv pip", "uvx",
        "npm install", "npm i ", "npm add", "npx ", "yarn add", "pnpm ", "winget", "choco ", "scoop ", "dotnet tool",
        "dotnet add package", "nuget", "curl", "wget", "Invoke-WebRequest", "Invoke-RestMethod", "iwr ", "Start-BitsTransfer",
        "bitsadmin", "certutil", "git clone", "urllib", "requests.get", "http://", "https://",
    )
)
SHARED_TEMP_RULES = ("Bash(*/tmp*)", "Bash(*AppData/Local/Temp*)", "Bash(*AppData\\Local\\Temp*)")


class RunRootError(RuntimeError):
    """A run folder could not be prepared safely."""


@dataclass(frozen=True)
class RunFolders:
    """The folders of one run."""

    work: Path  # the agent's working folder: only the task files and TASK.md
    config: Path  # CLAUDE_CONFIG_DIR for this run only
    settings: Path  # config/bench-settings.json, passed with --settings
    temp: Path  # TEMP and TMP for this run only, so nothing an earlier run left in a temp folder is visible
    task_id: str = ""  # the task this run is for; only the rea-mcp agent's server settings read it


def _comparable(path: Path) -> Path:
    """The resolved path, lower-cased on Windows, so comparisons ignore case there."""
    return Path(os.path.normcase(path.resolve()))


def _inside(child: Path, parent: Path) -> bool:
    a, b = _comparable(child), _comparable(parent)
    return a == b or b in a.parents


def path_inside(child: Path, parent: Path) -> bool:
    """Whether child is parent or lies below it (case-insensitive on Windows)."""
    return _inside(child, parent)


def check_run_root(run_root: Path, forbidden: list[Path], *, ceiling: Path | None = None) -> list[str]:
    """Reasons this folder is not safe to run in. Empty means safe.

    The folder must be empty (or not exist yet), must not sit inside or around a forbidden path, and neither it nor
    any ancestor (up to `ceiling` inclusive, or the filesystem root) may hold a CLAUDE.md or a .claude folder.
    """
    problems: list[str] = []
    root = run_root.resolve()
    if root.is_file():
        problems.append(f"run folder {root} is a file, not a folder")
    elif root.exists() and any(root.iterdir()):
        problems.append(f"run folder {root} is not empty")
    for path in forbidden:
        if _inside(root, path) or _inside(path, root):
            problems.append(f"run folder {root} overlaps forbidden path {path.resolve()}")
    stop = _comparable(ceiling) if ceiling is not None else None
    reached = stop is None
    for folder in (root, *root.parents):
        for name in _SETUP_NAMES:
            if (folder / name).exists():
                problems.append(f"{name} found in {folder}")
        if stop is not None and _comparable(folder) == stop:
            reached = True
            break
    if not reached:
        problems.append(f"ceiling {ceiling} is not an ancestor of the run folder")
    return problems


def deny_rules(path: Path) -> list[str]:
    """Permission deny rules that keep the agent out of one path, for the path tools and for Bash.

    The CLI matches path rules against Read and Edit only; a Read deny also covers Write, Glob and Grep. On
    Windows the CLI normalizes a path to `/c/...` before matching, so the drive-free lower-case form is the one
    that counts; the Bash rules match the raw command text, so they carry every spelling seen in a shell.
    """
    resolved = path.resolve()
    native = str(resolved)
    forward = native.replace("\\", "/")
    if resolved.drive:
        bare = forward[0].lower() + forward[2:] if forward[1:2] == ":" else forward.lstrip("/")
        prefixes = [f"//{bare}"]
        shell_forms = [native, forward, f"/{bare}"]
    else:
        prefixes = [f"/{forward}"]
        shell_forms = [native]
    rules = [f"{tool}({prefix}/**)" for tool in _PATH_TOOLS for prefix in prefixes]
    rules.extend(f"Bash(*{form}*)" for form in shell_forms)
    return list(dict.fromkeys(rules))


def prepare_run(
    run_root: Path, card: TaskCard, bench_root: Path, prompt: str, deny: list[Path], auth_dir: Path | None,
    extra_deny_rules: tuple[str, ...] = (), extra_allow: tuple[str, ...] = (),
) -> RunFolders:
    """Create fresh work and config folders for one run and fill them. extra_allow names the agent's MCP server."""
    work = run_root / "work"
    config = run_root / CONFIG_FOLDER
    temp = run_root / "temp"
    if work.exists() or config.exists() or temp.exists():
        raise RunRootError(f"{run_root} already has a work, config or temp folder; clear it first")
    if auth_dir is not None:
        entries = list(auth_dir.iterdir()) if auth_dir.is_dir() else []
        for entry in entries:
            if entry.name.lower() in _AUTH_REFUSED:
                raise RunRootError(f"auth folder holds {entry.name}, which would bring your own setup into the run")
        if not any(entry.is_file() for entry in entries):
            raise RunRootError(f"subscription mode needs a sign-in file in {auth_dir}")
    source = bench_root / "tasks" / card.id
    try:
        work.mkdir(parents=True)
        config.mkdir()
        temp.mkdir()
        for name in card.files:
            if not (source / name).is_file():
                raise RunRootError(f"task file {name!r} is missing from {source}")
            target = work / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source / name, target)
        (work / "TASK.md").write_text(prompt, encoding="utf-8")
        if auth_dir is not None:
            for entry in auth_dir.iterdir():
                if entry.is_file():
                    shutil.copyfile(entry, config / entry.name)
        deny_list = [rule for path in [*deny, config] for rule in deny_rules(path)] + list(SHARED_TEMP_RULES) + list(extra_deny_rules)
        settings = config / "bench-settings.json"
        body = {"permissions": {"allow": [*ALLOWED_TOOLS, *extra_allow], "deny": list(dict.fromkeys(deny_list))}}
        settings.write_text(json.dumps(body, indent=2), encoding="utf-8")
    except BaseException:
        clear_run(run_root)
        raise
    return RunFolders(work=work, config=config, settings=settings, temp=temp, task_id=card.id)


def _make_writable_and_retry(function: Callable[[str], object], name: str, error: BaseException) -> None:
    """rmtree error handler: clear the read-only bit and try the same step again.

    On Windows a process that is still dying can hold a file open for a moment, so a refused step is retried for a
    few seconds before the error is raised.
    """
    os.chmod(name, stat.S_IWRITE | stat.S_IREAD | stat.S_IEXEC)
    os.chmod(os.path.dirname(name), stat.S_IRWXU)
    for _ in range(_DELETE_RETRIES):
        try:
            function(name)
            return
        except PermissionError:
            time.sleep(_DELETE_WAIT_S)
    function(name)


def clear_run(run_root: Path) -> None:
    """Remove the work, config and temp folders (read-only files included); missing folders are fine."""
    for name in ("work", CONFIG_FOLDER, "temp"):
        folder = run_root / name
        if folder.exists():
            shutil.rmtree(folder, onexc=_make_writable_and_retry)


def clear_run_root(run_root: Path) -> None:
    """Remove everything in the run root, whatever the run left there (folders beside `work`, loose files).

    The runner only starts a run in an empty root, so whatever is in it afterwards was made by that run.
    """
    if not run_root.is_dir():
        return
    for entry in run_root.iterdir():
        if entry.is_symlink():
            entry.unlink()
        elif entry.is_dir():
            shutil.rmtree(entry, onexc=_make_writable_and_retry)
        else:
            os.chmod(entry, stat.S_IWRITE | stat.S_IREAD)
            entry.unlink()
