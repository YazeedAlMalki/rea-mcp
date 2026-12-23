"""``scripts/fuzz.py``: rounds of the fuzz tests, each with a new seed, until the time is up or one fails."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

SPEC = importlib.util.spec_from_file_location("fuzz_script", Path(__file__).parents[1] / "scripts" / "fuzz.py")
assert SPEC is not None and SPEC.loader is not None
fuzz = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fuzz)


class Rounds:
    """Stands in for pytest: each round takes ten seconds and ends with the next exit code."""

    def __init__(self, *codes: int) -> None:
        self.codes, self.seeds, self.now = list(codes), list[int](), 0.0

    def run(self, seed: int) -> int:
        self.seeds.append(seed)
        self.now += 10
        return self.codes.pop(0) if self.codes else 0


def test_it_repeats_with_new_seeds_until_the_time_is_up(capsys: pytest.CaptureFixture[str]) -> None:
    rounds = Rounds()
    assert fuzz.repeat(25, 7, rounds.run, lambda: rounds.now) == 0
    assert rounds.seeds == [7, 8, 9]
    assert "3 rounds" in capsys.readouterr().out


@pytest.mark.parametrize("code", [1, 2, 5])
def test_it_stops_at_the_first_failing_round_and_says_how_to_repeat_it(code: int, capsys: pytest.CaptureFixture[str]) -> None:
    rounds = Rounds(0, code)
    assert fuzz.repeat(1_000, 41, rounds.run, lambda: rounds.now) == 1
    assert rounds.seeds == [41, 42]
    assert "--seed 42" in capsys.readouterr().out


def test_one_round_runs_even_when_no_time_is_given() -> None:
    rounds = Rounds()
    assert fuzz.repeat(0, 1, rounds.run, lambda: rounds.now) == 0
    assert rounds.seeds == [1]
