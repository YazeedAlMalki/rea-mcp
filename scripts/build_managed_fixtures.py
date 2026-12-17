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


def jvm() -> None:
    with tempfile.TemporaryDirectory() as work_name:
        work = Path(work_name)
        src = work / "src" / "fixture"
        src.mkdir(parents=True)
        shutil.copy(FIXTURES / "jvm" / "Fixture.java", src / "Fixture.java")
        (work / "classes").mkdir()
        run(["javac", "--release", "21", "-g:none", "-d", "classes", "src/fixture/Fixture.java"], work)
        run(["jar", "--create", "--file", "fixture.jar", "--date=2026-01-01T00:00:00Z", "--no-manifest", "-C", "classes", "."], work)
        shutil.copy(work / "fixture.jar", FIXTURES / "jvm" / "fixture.jar")


def in_image(script: str, mounts: list[tuple[Path, str]]) -> bytes:
    """Run a shell script in the sandbox image (no network, writable exec /tmp) and return what it printed to stdout."""
    argv = ["podman", "run", "--rm", "--network=none", "--user", "65534:65534", "--tmpfs", "/tmp:rw,exec,size=256m,mode=1777",
            "-e", "HOME=/tmp", "-e", "JAVA_TOOL_OPTIONS=-Duser.home=/tmp -Xmx2g"]
    for host, target in mounts:
        argv += ["-v", f"{host}:{target}:ro"]
    done = subprocess.run([*argv, IMAGE, "sh", "-c", script], capture_output=True, check=False)
    if done.returncode != 0:
        sys.exit(f"podman failed:\n{done.stderr.decode('utf-8', 'replace')[-1500:]}")
    return done.stdout


APKTOOL = "java -jar /opt/apktool/apktool.jar"


def android() -> None:
    """Apktool 3 builds with the Android framework it carries inside its own jar: install that first, offline."""
    script = (
        "cp -r /src /tmp/proj && cd /tmp && "
        "python3 -c 'import zipfile; open(\"/tmp/fw.apk\", \"wb\").write("
        "zipfile.ZipFile(\"/opt/apktool/apktool.jar\").read(\"prebuilt/android-framework.jar\"))' && "
        f"{APKTOOL} if /tmp/fw.apk >&2 && {APKTOOL} b proj -o /tmp/fixture.apk >&2 && cat /tmp/fixture.apk"
    )
    (FIXTURES / "android" / "fixture.apk").write_bytes(in_image(script, [(FIXTURES / "android", "/src")]))


def wasm() -> None:
    script = "wat2wasm /src/add.wat -o /tmp/add.wasm && cat /tmp/add.wasm"
    (FIXTURES / "wasm" / "add.wasm").write_bytes(in_image(script, [(FIXTURES / "wasm", "/src")]))


COMMANDS = {"dotnet": dotnet, "jvm": jvm, "android": android, "wasm": wasm}


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[1] not in COMMANDS:
        print(__doc__)
        return 2
    COMMANDS[argv[1]]()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
