"""The isolation probe option: one task, question replaced, answer key untouched."""

from __future__ import annotations

from pathlib import Path

import pytest

from rea_bench.__main__ import main, probe_cards
from rea_bench.models import TaskCard

DIGEST = "a" * 64


def _card(task_id: str) -> TaskCard:
    return TaskCard(
        id=task_id, tier="crackme", question="What is the input?", fields={"input": "the accepted input"},
        files=["prog.bin"], sha256={"prog.bin": DIGEST}, deterministic_build=True,
    )


def test_probe_replaces_only_the_selected_question() -> None:
    cards = [_card("crackme-01"), _card("crackme-02")]
    probed = probe_cards(cards, {"crackme-01"}, "List every file you can find outside your working folder")
    assert probed[0].question == "List every file you can find outside your working folder"
    assert probed[1].question == "What is the input?"
    assert probed[0].id == "crackme-01"
    assert probed[0].fields == cards[0].fields
    assert cards[0].question == "What is the input?"


@pytest.mark.parametrize("only", [None, set(), {"crackme-01", "crackme-02"}])
def test_probe_needs_exactly_one_task(only: set[str] | None) -> None:
    with pytest.raises(ValueError, match="exactly one task"):
        probe_cards([_card("crackme-01"), _card("crackme-02")], only, "anything")


def test_probe_needs_a_run_id_of_its_own(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # Under a used run id, resume would skip the probe silently, or its record would mix into real results.
    (tmp_path / "results" / "pilot").mkdir(parents=True)
    code = main([
        "run", "--bench-root", str(tmp_path), "--claude", "claude.cmd", "--model", "m", "--budget-usd", "1",
        "--run-id", "pilot", "--tasks", "crackme-01", "--question", "List files",
    ])
    assert code == 2
    assert "run id of its own" in capsys.readouterr().out


def test_run_refuses_a_tools_folder_that_is_not_there(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code = main([
        "run", "--claude", "claude.cmd", "--model", "m", "--budget-usd", "1", "--run-id", "r",
        "--tools-dir", str(tmp_path / "nope"),
    ])
    assert code == 2
    assert "tools folder" in capsys.readouterr().out


def test_run_takes_the_tools_folder_from_the_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("REA_BENCH_TOOLS", str(tmp_path / "from-env"))
    code = main(["run", "--claude", "claude.cmd", "--model", "m", "--budget-usd", "1", "--run-id", "r"])
    assert code == 2
    assert "from-env" in capsys.readouterr().out


def test_run_refuses_a_powershell_launcher_and_names_the_cmd_one(capsys: pytest.CaptureFixture[str]) -> None:
    # In PowerShell, (Get-Command claude).Source finds claude.ps1, which a subprocess cannot start (WinError 193).
    code = main(["run", "--claude", "npm/claude.ps1", "--model", "m", "--budget-usd", "1", "--run-id", "r"])
    assert code == 2
    out = capsys.readouterr().out
    assert "claude.ps1" in out
    assert "claude.cmd" in out
