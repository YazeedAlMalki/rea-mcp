"""Repeat the fuzz tests with a new Hypothesis seed each round until the time is up; stop at the first failing round.

    python scripts/fuzz.py --seconds 300
    python scripts/fuzz.py --seconds 0 --seed 1234     # one round again, with the seed of a failure
"""

from __future__ import annotations

import argparse
import os
import secrets
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = "300"  # inputs per test and round


def run_round(seed: int) -> int:
    command = [sys.executable, "-m", "pytest", "-q", "-m", "fuzz", f"--hypothesis-seed={seed}", "tests/test_phase15_fuzz.py"]
    return subprocess.run(command, cwd=ROOT, env={**os.environ, "FUZZ_EXAMPLES": EXAMPLES}, check=False).returncode


def repeat(seconds: float, seed: int, run: Callable[[int], int], clock: Callable[[], float]) -> int:
    start, rounds = clock(), 0
    while rounds == 0 or clock() - start < seconds:
        code = run(seed + rounds)
        rounds += 1
        if code != 0:  # a failed test, or pytest found nothing to run
            print(f"round {rounds} failed (pytest exit code {code}); repeat it with: "
                  f"python scripts/fuzz.py --seconds 0 --seed {seed + rounds - 1}", flush=True)
            return 1
    print(f"{rounds} rounds in {clock() - start:.0f} s, first seed {seed}: nothing found", flush=True)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--seconds", type=float, required=True, help="start no new round after this long")
    parser.add_argument("--seed", type=int, default=None, help="seed of the first round (default: random)")
    options = parser.parse_args()
    seed = secrets.randbelow(2**31) if options.seed is None else options.seed
    return repeat(options.seconds, seed, run_round, time.monotonic)


if __name__ == "__main__":
    raise SystemExit(main())
