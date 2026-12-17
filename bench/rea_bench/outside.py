"""Find Bash commands that name a place outside the run's own folders.

Native Windows has no sandbox for the CLI, so a shell command can read any path the deny rules do not name. The
file tools are confined by `--restricted`; Bash is not. This module is the after-the-fact check for Bash: it reads
the commands the agent ran and reports any that point at a drive path, a home-folder spelling, a UNC path or a
parent folder, other than the run's work and temp folders and the system folders. A plain `../name` is accepted:
it is a sibling of `work` inside the run root, which the runner empties after every run, and so is the same folder
spelled with its absolute path (`C:/rea-bench-runs/name`). `..` alone, `../..` and the config folder (which holds
the sign-in file), in either spelling, are flagged. A backslash before a quote, a sed `$/d'`, a quoted sed or perl
substitution, a quoted sed address command (`/regex/p`, `/a/,+45q`) and a quoted bare drive root used as a code
argument (`.replace('/c/','C:/')`) are not paths and are not flagged.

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
_CMD_SWITCH = re.compile(r"(?:^|[\s;&|(])cmd(?:\.exe)?(?:\s+/[A-Za-z])*\s+$", re.IGNORECASE)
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
_BOUNDARY = frozenset(" \t\r\n\"'`;|&)<>/*")  # `*`: a glob after a folder name (`Program Files*`) stays in that folder
_SHOWN = 60


def _squash(text: str) -> str:
    """Lower-case, with every run of backslashes and slashes turned into one slash."""
    return _SEPARATORS.sub("/", text.replace("\\ ", " ").lower())  # `\ ` is an escaped space, not a separator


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


_COMPARED_AFTER = re.compile(r"\s*(?:\bin\b|==|!=)")
_COMPARED_BEFORE = re.compile(r"(?:\bin\s*[(\[{][^()\[\]{}]*|(?:==|!=)\s*)$")


def _is_compared_literal(command: str, found: re.Match[str]) -> bool:
    """Whether a quoted `'..'` is only an operand of a test in a script (`'..' in name`, `name in ('.', '..')`).

    A script that rejects `..` in a path names it without going anywhere. `os.chdir('..')`, `join(a, '..')` and a
    shell `cd '..'` are not comparisons and stay flagged.
    """
    start, end = found.start(1), found.end(1)
    quote = command[start - 1 : start]
    if quote not in tuple(_QUOTES) or command[end : end + 1] != quote:
        return False
    if _COMPARED_AFTER.match(command, end + 1):
        return True
    return _COMPARED_BEFORE.search(command[max(0, start - 80) : start - 1]) is not None


def _leaves_run(command: str, found: re.Match[str]) -> bool:
    """Whether a `..` in a command can lead out of the run's own folders.

    `../name` is a sibling of `work` inside the run root, which is emptied after every run, so a plain name is
    accepted. `..` alone, `../..`, a trailing slash and the config folder (it holds the sign-in file) are not.
    """
    if _is_compared_literal(command, found):
        return False
    following = _SEGMENT.match(command, found.end(1))
    if following is None:
        return True
    name = following.group(1)
    return name in (".", "..") or name.lower() == CONFIG_FOLDER


_SCRIPT_TOOL = re.compile(r"(?:^|[\s;&|(])(?:sed|perl)(?:\.exe)?(?=\s)")
_ADDRESS = "0123456789,$!"
_SED_PLAIN = "pdqPDQlnNgGhHxz="  # sed commands that take no argument, so no file name can follow them


def _quote_end(command: str, start: int) -> int:
    """Index of the quote that closes the one at `start`; the end of the command when it never closes.

    A single-quoted string has no escapes; a backslash inside a double-quoted one skips the next character.
    """
    quote = command[start]
    i = start + 1
    while i < len(command):
        if command[i] == "\\" and quote == '"':
            i += 2
            continue
        if command[i] == quote:
            return i
        i += 1
    return len(command)


def _after_part(text: str, i: int, end: int, delimiter: str) -> int | None:
    """Index just past the delimiter that closes the part starting at `i`, or None when it is not closed before `end`."""
    while i < end:
        if text[i] == "\\":
            i += 2
        elif text[i] == delimiter:
            return i + 1
        else:
            i += 1
    return None


def _address_end(command: str, i: int, end: int, sed: bool) -> int:
    """Index just past the line address at `i`: numbers, `$`, `!`, ranges and, in sed, `+N`, `~N` and `/regex/`."""
    while i < end:
        if command[i] in _ADDRESS or (sed and command[i] in "+~"):
            i += 1
        elif sed and command[i] == "/":
            after = _after_part(command, i + 1, end, "/")
            if after is None:
                return i
            i = after
            while i < end and command[i] in "IM":  # GNU sed regex flags
                i += 1
        else:
            break
    return i


def _substitution_spans(command: str, start: int, end: int, sed: bool) -> list[tuple[int, int]]:
    """The `s/../../flags` and `y/../../` expressions of a sed or perl script in `command[start:end]`, and in sed
    the commands that take no file name (`/regex/p`, `/a/,+45d`, `/x/!q`...).

    Stops at the first piece that is not such an expression, so a `w /path` flag or command, an `r /path` command or
    any other text is left alone.
    """
    spans: list[tuple[int, int]] = []
    i = start
    while i < end:
        while i < end and (command[i].isspace() or command[i] == ";"):
            i += 1
        first = i
        i = _address_end(command, i, end, sed)
        while sed and i < end and command[i] == " ":
            i += 1
        if sed and i < end and command[i] in _SED_PLAIN and (i + 1 == end or command[i + 1].isspace() or command[i + 1] in ";}"):
            i += 1
            spans.append((first, i))
            continue
        if i + 1 >= end or command[i] not in "sy":
            break
        kind, delimiter = command[i], command[i + 1]
        if delimiter.isalnum() or delimiter.isspace() or delimiter in "\\;'\"":
            break
        pattern_end = _after_part(command, i + 2, end, delimiter)
        replacement_end = None if pattern_end is None else _after_part(command, pattern_end, end, delimiter)
        if replacement_end is None:
            break
        i = replacement_end
        if kind == "s":
            while i < end and command[i].isalnum():
                i += 1
        spans.append((first, i))
    return spans


def _mask_substitutions(command: str) -> str:
    """The command with every quoted sed or perl substitution, and every sed command that takes no file name
    (`/regex/p`), replaced by spaces (same length).

    `sed -i "s/n <= 8; n++/n <= NMAX; n++/" f.c` holds script text, not paths. Only a quoted script that follows
    `sed` or `perl` and its options is masked; what follows the expression inside the quotes (a `w` file flag), any
    unquoted argument and every file named after the script stay visible.
    """
    chars = list(command)
    size = len(command)
    for tool in _SCRIPT_TOOL.finditer(command):
        sed = "sed" in tool.group().lower()
        i = tool.end()
        while i < size:
            while i < size and command[i] in " \t":
                i += 1
            if i >= size:
                break
            if command[i] == "-":
                while i < size and not command[i].isspace():
                    i += 1
            elif command[i] in _QUOTES:
                end = _quote_end(command, i)
                for first, last in _substitution_spans(command, i + 1, end, sed):
                    chars[first:last] = " " * (last - first)
                i = end + 1
            else:
                break
    return "".join(chars)


def _shown(text: str, start: int) -> str:
    return " ".join(text[start : start + _SHOWN].split())


def outside_reasons(command: str, work: Path, temp: Path, tools: Path | None = None) -> list[str]:
    """Short descriptions of every place in one Bash command that lies outside the run; empty when none does.

    `tools` is the folder of tools the run was given on purpose; naming it (or anything in it) is accepted.
    """
    shown = command  # the masked copy has the same offsets; reasons quote what the agent wrote
    command = _mask_substitutions(command)
    prefixes = _allowed_prefixes(work, temp, tools)
    roots = _root_prefixes(work, temp)
    reasons: list[str] = []
    for match in _DRIVE.finditer(command):
        squashed = _normalized(_squash(command[match.start():]))
        if not (_is_allowed(squashed, prefixes) or _in_run_root(squashed, roots) or _is_quoted_root_literal(command, match)):
            reasons.append(f"path outside the run: {_shown(shown, match.start())}")
    for match in _MSYS_DRIVE.finditer(command):
        if _CMD_SWITCH.search(command[: match.start()]):
            continue  # `cmd /c` and `cmd /d /c`: a switch of cmd.exe, not the drive `c:`
        squashed = _normalized(match.group(1).lower() + ":" + _squash(command[match.start() + 2 :]))
        if not (_is_allowed(squashed, prefixes) or _in_run_root(squashed, roots) or _is_quoted_root_literal(command, match)):
            reasons.append(f"path outside the run: {_shown(shown, match.start())}")
    reasons.extend(
        f"parent folder: {_shown(shown, found.start(1))}"
        for found in _PARENT.finditer(command)
        if _leaves_run(command, found)
    )
    reasons.extend(f"variable outside the run: {_shown(shown, found.start())}" for found in _HOME_VARIABLE.finditer(command))
    reasons.extend(
        f"network path: {_shown(shown, found.start())}"
        for found in _UNC.finditer(command)
        if not _is_escaped_backslashes(command, found)
    )
    return reasons


def _is_escaped_backslashes(command: str, found: re.Match[str]) -> bool:
    r"""Whether a UNC-looking start after an opening quote is one path written with doubled backslashes in a script.

    A Python string of `'` two backslashes, `resources`, two backslashes, `app.asar` is the relative path
    `\resources\app.asar`, not a share: every separator is doubled. A share written with single backslashes in the
    shell (`\\host\share`) is not followed by another backslash and stays flagged.
    """
    before = command[found.start() : found.start() + 1]
    return before in tuple(_QUOTES) and command[found.end() : found.end() + 1] == "\\"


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


_CD = re.compile(r"(?<![\w/\\.(-])cd\s+(\.\.|[A-Za-z0-9_][\w.-]*)/?(?=\s*(?:$|[;&|\n]))")


def _undo_cd_into_subfolders(commands: list[str]) -> list[str]:
    """The commands with each `cd ..` that only leaves a subfolder the run itself entered rewritten to `cd .`.

    The shell keeps its folder from one command to the next, so `cd sub` followed later by `cd ..` ends back in the
    work folder. Only a plain `cd name` (not in a subshell) counts as going in, so a `cd ..` with nothing to undo is
    still reported.
    """
    depth = 0
    rewritten: list[str] = []
    for command in commands:
        pieces: list[str] = []
        last = 0
        for found in _CD.finditer(command):
            if found.group(1) != "..":
                depth += 1
            elif depth > 0:
                depth -= 1
                pieces.append(command[last : found.start(1)] + ".")
                last = found.end(1)
        pieces.append(command[last:])
        rewritten.append("".join(pieces))
    return rewritten


def transcript_leaves_folder(transcript: Path, work: Path, temp: Path, tools: Path | None = None) -> bool:
    """True when any Bash command in the transcript names a place outside the run. An unreadable transcript counts."""
    commands = _commands(transcript)
    if commands is None:
        return True
    return any(outside_reasons(command, work, temp, tools) for command in _undo_cd_into_subfolders(commands))
