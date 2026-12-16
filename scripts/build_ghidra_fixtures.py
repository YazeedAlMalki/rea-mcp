"""Build the small Windows programs the Phase 9 contract tests open in real Ghidra.

The built files are committed (``tests/fixtures/ghidra/``) so the tests need no compiler; this script is how they
were made, with the Visual Studio C compiler found the same way the benchmark finds it. Run from the repository
root on Windows:  python scripts/build_ghidra_fixtures.py
"""

from __future__ import annotations

import hashlib
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "bench"))

from rea_bench.build import msvc_environment  # noqa: E402

FIXTURES = ROOT / "tests" / "fixtures" / "ghidra"
FLAGS = ["/nologo", "/O1", "/GS-", "/MD", "/Brepro"]


def run(command: list[str], env: dict[str, str], cwd: Path) -> None:
    program = shutil.which(command[0], path=env.get("PATH") or env.get("Path"))
    if program is None:
        raise SystemExit(f"{command[0]} is not on the Visual Studio PATH")
    done = subprocess.run([program, *command[1:]], env=env, cwd=cwd, capture_output=True, text=True, check=False)
    if done.returncode != 0:
        raise SystemExit(f"{' '.join(command)} failed:\n{done.stdout}\n{done.stderr}")


def main() -> int:
    env = msvc_environment()
    if env is None:
        print("Visual Studio with the C++ tools was not found", file=sys.stderr)
        return 2
    source = FIXTURES / "src"
    batch = FIXTURES / "batch"
    batch.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as scratch:
        work = Path(scratch)
        for name in ("fixture.c", "core.c", "net.c", "ui.c", "app.c"):
            shutil.copy(source / name, work / name)
        run(["cl", *FLAGS, "fixture.c", "/Fefixture.exe", "/link", "/Brepro"], env, work)
        for dll in ("core", "net", "ui"):
            run(["cl", *FLAGS, "/LD", f"{dll}.c", f"/Fe{dll}.dll", "/link", "/Brepro"], env, work)
        run(["cl", *FLAGS, "app.c", "/Feapp.exe", "/link", "/Brepro", "core.lib", "net.lib", "ui.lib"], env, work)
        shutil.copy(work / "fixture.exe", FIXTURES / "fixture.exe")
        for name in ("app.exe", "core.dll", "net.dll", "ui.dll"):
            shutil.copy(work / name, batch / name)
    for path in sorted([FIXTURES / "fixture.exe", *sorted(batch.iterdir())]):
        print(hashlib.sha256(path.read_bytes()).hexdigest(), path.relative_to(ROOT).as_posix())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
