"""Find Bash commands that name a place outside the run's own folders.

Native Windows has no sandbox for the CLI, so a shell command can read any path the deny rules do not name. The
file tools are confined by `--restricted`; Bash is not. This module is the after-the-fact check for Bash: it reads
the commands the agent ran and reports any that point at a drive path, a home-folder spelling, a UNC path or a
parent folder, other than the run's work and temp folders and the system folders.

Limit: it matches the text of the command. A path built in pieces at run time (`python -c "'C'+':/'+..."`) is not
seen, and a short word in a script that looks like `x:/` can be flagged by mistake.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

_SEPARATORS = re.compile(r"[\\/]+")
_DRIVE = re.compile(r"(?<![0-9A-Za-z_])[A-Za-z]:[\\/]")
_MSYS_DRIVE = re.compile(r"(?<![0-9A-Za-z_.~:/\\-])/([A-Za-z])(?=[/\\\s\"'`;|&)<>]|$)")
_PARENT = re.compile(r"(?:^|[\s\"'=(:;|&<>/\\])\.\.(?:[/\\]|$|[\s\"')\];|&<>])")
_HOME_TILDE = re.compile(r"(?:^|[\s\"'=:(])~(?:[/\\]|$|[\s\"')])")
_UNC = re.compile(r"(?:^|[\s\"'=(])\\\\[\w.$?-]+\\")
_NAMES = "HOME|USERPROFILE|APPDATA|LOCALAPPDATA|HOMEDRIVE|HOMEPATH|PROGRAMDATA|CLAUDE_CONFIG_DIR"
_HOME_VARIABLE = re.compile(rf"\$\{{?(?:{_NAMES})(?![0-9A-Za-z_])|%(?:{_NAMES})%", re.IGNORECASE)
_SYSTEM_ROOTS = ("c:/windows", "c:/program files", "c:/program files (x86)")
_BOUNDARY = frozenset(" \t\r\n\"'`;|&)<>/")
_SHOWN = 60


def _squash(text: str) -> str:
    """Lower-case, with every run of backslashes and slashes turned into one slash."""
    return _SEPARATORS.sub("/", text.lower())


def _allowed_prefixes(work: Path, temp: Path) -> list[str]:
    found = list(_SYSTEM_ROOTS)
    for folder in (work, temp):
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


def _shown(text: str, start: int) -> str:
    return " ".join(text[start : start + _SHOWN].split())


def outside_reasons(command: str, work: Path, temp: Path) -> list[str]:
    """Short descriptions of every place in one Bash command that lies outside the run; empty when none does."""
    prefixes = _allowed_prefixes(work, temp)
    reasons: list[str] = []
    for match in _DRIVE.finditer(command):
        if not _is_allowed(_squash(command[match.start():]), prefixes):
            reasons.append(f"path outside the run: {_shown(command, match.start())}")
    for match in _MSYS_DRIVE.finditer(command):
        squashed = match.group(1).lower() + ":" + _squash(command[match.start() + 2 :])
        if not _is_allowed(squashed, prefixes):
            reasons.append(f"path outside the run: {_shown(command, match.start())}")
    for pattern, label in (
        (_PARENT, "parent folder"), (_HOME_TILDE, "home folder"), (_HOME_VARIABLE, "home variable"),
        (_UNC, "network path"),
    ):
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


def transcript_leaves_folder(transcript: Path, work: Path, temp: Path) -> bool:
    """True when any Bash command in the transcript names a place outside the run. An unreadable transcript counts."""
    commands = _commands(transcript)
    if commands is None:
        return True
    return any(outside_reasons(command, work, temp) for command in commands)
