"""The benchmark package is importable, runnable, and inside the repository's hygiene scan."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

BENCH = Path(__file__).resolve().parents[1] / "bench"


def test_hygiene_scan_covers_bench() -> None:
    from test_phase4 import python_files

    assert any(p.parts[-3:] == ("bench", "rea_bench", "__init__.py") for p in python_files())


def test_cli_lists_every_subcommand() -> None:
    out = subprocess.run(
        [sys.executable, "-m", "rea_bench", "--help"], capture_output=True, text=True, check=True, cwd=BENCH
    ).stdout
    for name in ("validate", "init-private", "selftest", "rebuild", "run", "report", "holds"):
        assert name in out
