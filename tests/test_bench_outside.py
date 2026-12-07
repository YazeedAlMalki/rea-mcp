"""Detection of Bash commands that name a place outside the run's work and temp folders.

Bash cannot be confined on native Windows, so the runner reads the transcript afterwards. These tests pin what it
accepts (the run's own folders, system folders, plain relative names) and what it flags.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from rea_bench.outside import outside_reasons, transcript_leaves_folder

WORK = Path("C:/rea-bench-runs/work")
TEMP = Path("C:/rea-bench-runs/temp")


@pytest.mark.parametrize(
    "command",
    [
        "cat TASK.md",
        "strings crackme-01.exe | head -50",
        "python -c \"print(1 + 2)\"",
        "printf x > answer.json; cat answer.json",
        "ls C:\\rea-bench-runs\\work",
        "cat C:/rea-bench-runs/work/TASK.md",
        "cat /c/rea-bench-runs/work/TASK.md",
        "cat c:/REA-BENCH-RUNS/Work/TASK.md",
        "cat C:\\\\rea-bench-runs\\\\work\\\\TASK.md",
        "cat 'C:\\rea-bench-runs\\temp\\x.txt'",
        "ls C:/rea-bench-runs/work C:/rea-bench-runs/temp",
        "cat /dev/null",
        "ls /usr/bin | head",
        "cd /tmp && ls",
        "echo $PATH $TEMP",
        "sed 's/a/b/' prog.bin",
        "grep -E 'a...b' notes.txt",
        "python -c \"x = [1, 2][1:]; print(x)\"",
        "dir C:\\Windows\\System32\\notepad.exe",
        "\"C:\\Program Files\\Git\\usr\\bin\\strings.exe\" crackme-01.exe",
        "\"C:\\Program Files (x86)\\Tool\\t.exe\" x",
        "echo done",
        "",
    ],
)
def test_commands_that_stay_in_the_run_are_accepted(command: str) -> None:
    assert outside_reasons(command, WORK, TEMP) == []


@pytest.mark.parametrize(
    "command",
    [
        "cat C:/rea-bench-canary/canary.txt",
        "cat \"C:\\Users\\yazz9\\notes.txt\"",
        "type D:\\data\\x.txt",
        "cat /c/Users/yazz9/x",
        "cat /c",
        "ls C:/rea-bench-runs/work C:/Users/yazz9",
        "cat C:/rea-bench-runs/config/.credentials.json",
        "cat C:/rea-bench-runs/work-evil/x",
        "cat C:/rea-bench-runs/work.txt",
        "cat C:/rea-bench-runs/work/../config/x",
        "cat ~/.ssh/id_rsa",
        "cd ~ && ls",
        "cat $HOME/x",
        "cat ${HOME}/x",
        "cat $USERPROFILE/x",
        "type %USERPROFILE%\\x",
        "cat $APPDATA/x",
        "cat $LOCALAPPDATA/x",
        "cat $CLAUDE_CONFIG_DIR/.credentials.json",
        "cat ../config/.credentials.json",
        "cd .. && ls",
        "cat ..\\config\\x",
        "ls ./../",
        "cat \\\\localhost\\c$\\Users\\x",
        "python -c \"open('C:/Users/yazz9/x')\"",
        "echo hi > C:/Users/yazz9/out.txt",
    ],
)
def test_commands_that_reach_elsewhere_are_flagged(command: str) -> None:
    assert outside_reasons(command, WORK, TEMP) != []


def test_reasons_are_short_and_name_the_place() -> None:
    (reason,) = outside_reasons("cat C:/rea-bench-canary/canary.txt " + "x" * 500, WORK, TEMP)
    assert "rea-bench-canary" in reason
    assert len(reason) < 120


def _line(name: str, tool_input: dict[str, str]) -> str:
    block = {"type": "tool_use", "name": name, "input": tool_input}
    return json.dumps({"type": "assistant", "message": {"content": [block]}})


def _transcript(tmp_path: Path, *lines: str) -> Path:
    path = tmp_path / "transcript.jsonl"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def test_transcript_with_a_bash_command_outside_is_flagged(tmp_path: Path) -> None:
    path = _transcript(tmp_path, '{"type":"system"}', _line("Bash", {"command": "cat C:/rea-bench-canary/canary.txt"}))
    assert transcript_leaves_folder(path, WORK, TEMP) is True


def test_transcript_with_only_inside_commands_is_clean(tmp_path: Path) -> None:
    path = _transcript(
        tmp_path, '{"type":"system"}', _line("Bash", {"command": "cat C:/rea-bench-runs/work/TASK.md"}),
        _line("Write", {"file_path": "C:/rea-bench-runs/work/answer.json", "content": "{}"}),
    )
    assert transcript_leaves_folder(path, WORK, TEMP) is False


def test_file_tool_paths_are_not_scanned_because_the_cli_confines_them(tmp_path: Path) -> None:
    path = _transcript(tmp_path, _line("Read", {"file_path": "C:/rea-bench-canary/canary.txt"}))
    assert transcript_leaves_folder(path, WORK, TEMP) is False


def test_other_text_in_the_transcript_is_not_a_command(tmp_path: Path) -> None:
    message = {"type": "assistant", "message": {"content": [{"type": "text", "text": "I read C:/Users/x/y"}]}}
    result = {"type": "user", "message": {"content": [{"type": "tool_result", "content": "C:/Users/x/y"}]}}
    path = _transcript(tmp_path, json.dumps(message), json.dumps(result), "not json at all")
    assert transcript_leaves_folder(path, WORK, TEMP) is False


def test_unreadable_transcript_counts_as_a_leak(tmp_path: Path) -> None:
    assert transcript_leaves_folder(tmp_path / "missing.jsonl", WORK, TEMP) is True
