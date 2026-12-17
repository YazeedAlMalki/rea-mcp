"""Rebuild the committed managed-target fixtures under ``tests/fixtures/managed`` (maintainers only; not run by tests).

    python scripts/build_managed_fixtures.py dotnet     # Fixture.dll from Fixture.cs, with the host .NET SDK
    python scripts/build_managed_fixtures.py jvm        # fixture.jar from Fixture.java, with the host JDK (--release 21)
    python scripts/build_managed_fixtures.py android    # fixture.apk from smali, with Apktool inside the sandbox image
    python scripts/build_managed_fixtures.py wasm       # add.wasm from add.wat, with wat2wasm inside the sandbox image

Each fixture is a few kilobytes and is committed with its source. Builds happen in a fresh temporary folder, never
inside the repository or inside a fixture folder.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "managed"
IMAGE = "localhost/rea-sandbox:1"

CSPROJ = """<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net10.0</TargetFramework>
    <AssemblyName>Fixture</AssemblyName>
    <Deterministic>true</Deterministic>
    <DebugType>none</DebugType>
    <ImplicitUsings>disable</ImplicitUsings>
    <Nullable>disable</Nullable>
    <GenerateAssemblyInfo>false</GenerateAssemblyInfo>
    <SatelliteResourceLanguages>en</SatelliteResourceLanguages>
  </PropertyGroup>
</Project>
"""


def run(argv: list[str], cwd: Path) -> None:
    done = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, check=False)
    if done.returncode != 0:
        sys.exit(f"{argv[0]} failed:\n{done.stdout[-1500:]}\n{done.stderr[-1500:]}")


def dotnet() -> None:
    with tempfile.TemporaryDirectory() as work_name:
        work = Path(work_name)
        (work / "Fixture.csproj").write_text(CSPROJ, encoding="utf-8")
        shutil.copy(FIXTURES / "dotnet" / "Fixture.cs", work / "Fixture.cs")
        run(["dotnet", "build", "-c", "Release", "-o", "out", "--nologo"], work)
        shutil.copy(work / "out" / "Fixture.dll", FIXTURES / "dotnet" / "Fixture.dll")


COMMANDS = {"dotnet": dotnet}


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[1] not in COMMANDS:
        print(__doc__)
        return 2
    COMMANDS[argv[1]]()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
