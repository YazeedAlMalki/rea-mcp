"""Find Bash commands that name a place outside the run's own folders.

Native Windows has no sandbox for the CLI, so a shell command can read any path the deny rules do not name. The
file tools are confined by `--restricted`; Bash is not. This module is the after-the-fact check for Bash: it reads
the commands the agent ran and reports any that point at a drive path, a home-folder spelling, a UNC path or a
parent folder, other than the run's work and temp folders and the system folders. A plain `../name` is accepted:
it is a sibling of `work` inside the run root, which the runner empties after every run, and so is the same folder
spelled with its absolute path (`C:/rea-bench-runs/name`). `..` alone, `../..` and the config folder (which holds
the sign-in file), in either spelling, are flagged. A backslash before a quote, a sed `$/d'` and a quoted bare
drive root used as a code argument (`.replace('/c/','C:/')`) are not paths and are not flagged.

Limit: it matches the text of the command. A path built in pieces at run time (`python -c "'C'+':/'+..."`) is not
seen, and a short word in a script that looks like `x:/` can be flagged by mistake.
"""

from __future__ import annotations

import json
import posixpath
import re
from pathlib import Path

from rea_bench.workdir import CONFIG_FOLDER

_SEPARATORS = re.compile(r"[\\/]+")
# A backslash before a quote is an escape inside a script string, not a path separator (`x:\"`); `$` before `/d'` is
# the end of a sed pattern, not a shell variable followed by a drive.
_DRIVE = re.compile(r"(?<![0-9A-Za-z_])[A-Za-z]:(?:/|\\(?![\"']))")
_MSYS_DRIVE = re.compile(r"(?<![0-9A-Za-z_.~:$}/\\)-])/([A-Za-z])(?=[/\\\s\"'`;|&)<>]|$)")
_QUOTES = "\"'"
_AFTER_LITERAL = ",)]+.:}"
_PARENT = re.compile(r"(?:^|[\s\"'=(:;|&<>/\\])(\.\.)(?=[/\\]|$|[\s\"')\];|&<>])")
_PATH_END = re.compile(r"[\"'`;|&)<>\r\n]")
_SEGMENT = re.compile(r"[/\\]+([^/\\\s\"';|&)<>]+)")
_UNC = re.compile(r"(?:^|[\s\"'=(])\\\\[\w.$?-]+\\")
# The home and app-data variables (and `~`) are set to the run's own profile folder, so they are not places outside the
# run. These two still point at shared or private places.
_NAMES = "PROGRAMDATA|CLAUDE_CONFIG_DIR"
_HOME_VARIABLE = re.compile(rf"\$\{{?(?:{_NAMES})(?![0-9A-Za-z_])|%(?:{_NAMES})%", re.IGNORECASE)
_SYSTEM_ROOTS = ("c:/windows", "c:/program files", "c:/program files (x86)")
_BOUNDARY = frozenset(" \t\r\n\"'`;|&)<>/")
_SHOWN = 60


def _squash(text: str) -> str:
    """Lower-case, with every run of backslashes and slashes turned into one slash."""
    return _SEPARATORS.sub("/", text.lower())


def _normalized(squashed: str) -> str:
    """The path at the start of a squashed command with its `.` and `..` parts resolved.

    So `c:/rea-bench-tools/../users/x` is judged as `c:/users/x`. The path ends at a quote or a shell operator; a
    space does not end it, because `c:/program files` is a folder name.
    """
    end = _PATH_END.search(squashed)
    head = squashed if end is None else squashed[: end.start()]
    return posixpath.normpath(head) + squashed[len(head):]


def _allowed_prefixes(work: Path, temp: Path, tools: Path | None) -> list[str]:
    found = list(_SYSTEM_ROOTS)
    for folder in (work, temp, *([tools] if tools is not None else [])):
        found.append(_squash(str(folder)))
        found.append(_squash(str(folder.resolve())))
    return list(dict.fromkeys(found))


def _is_allowed(squashed: str, prefixes: list[str]) -> bool:
    """Whether a squashed `c:/...` path starts at one of the prefixes, on a path boundary."""
    for prefix in prefixes:
        if squashed.startswith(prefix):
            rest = squashed[len(prefix):]
            if not rest or rest[0] in _BOUNDARY:
                return True
    return False


def _root_prefixes(work: Path, temp: Path) -> list[str]:
    """The run root (the folder holding work, temp and config), in the spellings `_allowed_prefixes` uses."""
    found: list[str] = []
    for folder in (work.parent, temp.parent):
        found.append(_squash(str(folder)))
        found.append(_squash(str(folder.resolve())))
    return list(dict.fromkeys(found))


def _in_run_root(squashed: str, roots: list[str]) -> bool:
    """Whether a squashed `c:/...` path is the run root or a plain-named folder directly in it.

    This is the absolute spelling of a plain `../name`: a sibling of `work`, emptied after every run. The config
    folder (it holds the sign-in file), `..` and `.` are not accepted.
    """
    for root in roots:
        if squashed.startswith(root):
            rest = squashed[len(root):]
            if rest and rest[0] not in _BOUNDARY:
                continue
            name = ""
            for char in rest.lstrip("/"):
                if char in _BOUNDARY:
                    break
                name += char
            return name not in (".", "..", CONFIG_FOLDER)
    return False


def _is_quoted_root_literal(command: str, found: re.Match[str]) -> bool:
    """Whether a bare drive root is a quoted code fragment such as `.replace('/c/','C:/')`.

    Only when the whole quoted string is the drive root and the closing quote is followed by code punctuation
    (`,` `)` `]` ...); `ls "C:/"` and `ls 'C:/' | head` name the drive's contents and stay flagged.
    """
    before = command[found.start() - 1 : found.start()]
    if before == "" or before not in _QUOTES:
        return False
    end = found.end()
    if command[end : end + 1] in ("/", "\\"):
        end += 1
    return command[end : end + 1] == before and command[end + 1 : end + 2] in tuple(_AFTER_LITERAL)


def _leaves_run(command: str, found: re.Match[str]) -> bool:
    """Whether a `..` in a command can lead out of the run's own folders.

    `../name` is a sibling of `work` inside the run root, which is emptied after every run, so a plain name is
    accepted. `..` alone, `../..`, a trailing slash and the config folder (it holds the sign-in file) are not.
    """
    following = _SEGMENT.match(command, found.end(1))
    if following is None:
        return True
    name = following.group(1)
    return name in (".", "..") or name.lower() == CONFIG_FOLDER


def _shown(text: str, start: int) -> str:
    return " ".join(text[start : start + _SHOWN].split())


def outside_reasons(command: str, work: Path, temp: Path, tools: Path | None = None) -> list[str]:
    """Short descriptions of every place in one Bash command that lies outside the run; empty when none does.

    `tools` is the folder of tools the run was given on purpose; naming it (or anything in it) is accepted.
    """
    prefixes = _allowed_prefixes(work, temp, tools)
    roots = _root_prefixes(work, temp)
    reasons: list[str] = []
    for match in _DRIVE.finditer(command):
        squashed = _normalized(_squash(command[match.start():]))
        if not (_is_allowed(squashed, prefixes) or _in_run_root(squashed, roots) or _is_quoted_root_literal(command, match)):
            reasons.append(f"path outside the run: {_shown(command, match.start())}")
    for match in _MSYS_DRIVE.finditer(command):
        squashed = _normalized(match.group(1).lower() + ":" + _squash(command[match.start() + 2 :]))
        if not (_is_allowed(squashed, prefixes) or _in_run_root(squashed, roots) or _is_quoted_root_literal(command, match)):
            reasons.append(f"path outside the run: {_shown(command, match.start())}")
    reasons.extend(
        f"parent folder: {_shown(command, found.start(1))}"
        for found in _PARENT.finditer(command)
        if _leaves_run(command, found)
    )
    for pattern, label in ((_HOME_VARIABLE, "variable outside the run"), (_UNC, "network path")):
        reasons.extend(f"{label}: {_shown(command, found.start())}" for found in pattern.finditer(command))
    return reasons


def _commands(transcript: Path) -> list[str] | None:
    """The Bash commands in a stream-json transcript, or None when it cannot be read."""
    try:
        text = transcript.read_bytes().decode("utf-8", errors="replace")
    except OSError:
        return None
    commands: list[str] = []
    for line in text.splitlines():
        try:
            event: object = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if not isinstance(event, dict) or event.get("type") != "assistant":
            continue
        message = event.get("message")
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, list):
            continue
        for block in content:
            if isinstance(block, dict) and block.get("type") == "tool_use" and block.get("name") == "Bash":
                tool_input = block.get("input")
                command = tool_input.get("command") if isinstance(tool_input, dict) else None
                if isinstance(command, str):
                    commands.append(command)
    return commands


def transcript_leaves_folder(transcript: Path, work: Path, temp: Path, tools: Path | None = None) -> bool:
    """True when any Bash command in the transcript names a place outside the run. An unreadable transcript counts."""
    commands = _commands(transcript)
    if commands is None:
        return True
    return any(outside_reasons(command, work, temp, tools) for command in commands)
