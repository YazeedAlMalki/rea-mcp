"""The sandbox image (Phase 9, triage tools added in Phase 10, managed-target tools in Phase 11): pinned inputs, the build command, and the check the
server and doctor run.

One image, ``localhost/rea-sandbox``, holds headless Ghidra, the triage tools and the managed-target tools. It is built on the operator's
machine from these inputs, each pinned here (name, size, SHA-256) and nowhere else except the Containerfile's recheck:

* the base image, by digest (``BASE_IMAGE``); it must already be in podman's local store;
* ``ghidra_12.1.4.zip``, the official Ghidra release, and the Temurin 21 Linux x64 JDK tarball;
* Detect It Easy: ``diec`` 3.21 from the portable Linux build, run on the Qt and ICU libraries inside the 4.0.0
  AppImage (Debian 13 has no ICU 66; the AppImage itself is the GUI only);
* the capa and FLOSS standalone Linux builds (Mandiant);
* the LIEF and yara-python wheels for CPython 3.12 on manylinux x86_64 (PyPI);
* Phase 11, managed targets: Node.js, Prettier, the .NET 10 runtime, ``ilspycmd`` (the framework-dependent
  ``ilspycmd.any`` package; the plain ``ilspycmd`` package is only a pointer), jadx, Apktool and WABT, plus
  Debian's ``libatomic1`` (the one system library Node needs that the slim base image lacks; same gcc 14.2.0-19
  as the base image's own libraries).

``build`` checks every file against its pin before podman starts, and the Containerfile checks them again inside the
build, so a file that changed after the check is refused too. The build runs with ``--pull=never --network=none``:
it cannot fetch anything. PyGhidra and JPype come from the wheels inside the Ghidra zip; the two wheels above are
installed with ``--no-index``.

The finished image carries one label per pinned input (its SHA-256) plus the base digest. The backends and
``rea-mcp-doctor`` compare them with the pins in this file and refuse an image that is missing or was built from
anything else.

Usage::

    python -P -m rea_mcp.ghidra_image build --inputs C:\\path\\to\\sandbox-inputs
    python -P -m rea_mcp.ghidra_image check
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from pydantic import TypeAdapter, ValidationError

from rea_mcp.core.programs import find_program


@dataclass(frozen=True, slots=True)
class PinnedInput:
    name: str
    sha256: str
    size: int
    label: str  # the image label that records this input's SHA-256
    url: str  # where its publisher offers it (rea-mcp-setup downloads it there; the pin decides, not the address)


LABEL_GHIDRA: Final = "io.rea-mcp.ghidra.sha256"
LABEL_JDK: Final = "io.rea-mcp.jdk.sha256"
LABEL_BASE: Final = "io.rea-mcp.base"

GHIDRA_ZIP: Final = PinnedInput(
    "ghidra_12.1.4.zip", "ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db", 569_649_598, LABEL_GHIDRA,
    "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.1.4_build/ghidra_12.1.4_PUBLIC_20260921.zip",
)
JDK_TARBALL: Final = PinnedInput(
    "OpenJDK21U-jdk_x64_linux_hotspot_21.0.13.1_2.tar.gz",
    "bb8a93f9ae6e7a693b2b721e85dbeff26ae1a77447985a8d7afcdd9c7cf6222e",
    207_869_899,
    LABEL_JDK,
    "https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.13.1%2B2/OpenJDK21U-jdk_x64_linux_hotspot_21.0.13.1_2.tar.gz",
)
DIE_PORTABLE: Final = PinnedInput(
    "die_3.21_portable_Ubuntu_20.04_amd64.tar.gz",
    "4d85614dd169c0d23f52084f86e05a503c30429df5fb5ec14de50f23808bc2d4",
    27_429_929,
    "io.rea-mcp.die.sha256",
    "https://github.com/horsicq/DIE-engine/releases/download/3.21/die_3.21_portable_Ubuntu_20.04_amd64.tar.gz",
)
DIE_APPIMAGE: Final = PinnedInput(
    "Detect_It_Easy-4.0.0-x86_64.AppImage",
    "0191d4c5564dc6602130b9642e695abc0055c471a699d85b7bf03d3a63515a17",
    48_105_976,
    "io.rea-mcp.die-libs.sha256",
    "https://github.com/horsicq/DIE-engine/releases/download/4.0.0/Detect_It_Easy-4.0.0-x86_64.AppImage",
)
CAPA_ZIP: Final = PinnedInput(
    "capa-v10.0.0-linux.zip", "96cb5115f495024a478b0e9f9f77f9027058155589235fbd4c50e7382055fcca", 47_594_454,
    "io.rea-mcp.capa.sha256",
    "https://github.com/mandiant/capa/releases/download/v10.0.0/capa-v10.0.0-linux.zip",
)
FLOSS_ZIP: Final = PinnedInput(
    "floss-v3.2.0-linux.zip", "c449366960b688769b6510662cd6db6a3bf9edada4e8a8878056becd324df52c", 44_286_277,
    "io.rea-mcp.floss.sha256",
    "https://github.com/mandiant/flare-floss/releases/download/v3.2.0/floss-v3.2.0-linux.zip",
)
LIEF_WHEEL: Final = PinnedInput(
    "lief-1.0.0-cp312-abi3-manylinux_2_28_x86_64.whl",
    "41ff868f5328fc8e5237a9e1f4718590e0ee9180c1422b3e4948b7116ba4517c",
    3_674_893,
    "io.rea-mcp.lief.sha256",
    "https://files.pythonhosted.org/packages/cd/d7/6e8135da80a63d8ee413f169eda8c331817bf6f1496fc5647722b105aa19/lief-1.0.0-cp312-abi3-manylinux_2_28_x86_64.whl",
)
YARA_WHEEL: Final = PinnedInput(
    "yara_python-4.5.4-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl",
    "e5eae935b05a9f8dc71df55a79c38f52abd93f8840310fe4e0d75fbd78284f24",
    2_332_343,
    "io.rea-mcp.yara.sha256",
    "https://files.pythonhosted.org/packages/52/06/104c4daa22e34a7edb49051798126c37f6280d4f1ea7e8888b043314e72d/yara_python-4.5.4-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl",
)
NODE_TARBALL: Final = PinnedInput(
    "node-v26.15.0-linux-x64.tar.xz", "8cca2e7a67e8e7d21ba7929638b18c5ad1c77a3229c1105b687dd1522b7c3fc6", 34_798_980,
    "io.rea-mcp.node.sha256",
    "https://nodejs.org/dist/v26.15.0/node-v26.15.0-linux-x64.tar.xz",
)
PRETTIER_TGZ: Final = PinnedInput(
    "prettier-3.10.3.tgz", "ffa3b7561988ecf005bf73684c2a04364470f11c8c12834224bc8915d797467c", 3_320_483,
    "io.rea-mcp.prettier.sha256",
    "https://registry.npmjs.org/prettier/-/prettier-3.10.3.tgz",
)
DOTNET_RUNTIME: Final = PinnedInput(
    "dotnet-runtime-10.0.16-linux-x64.tar.gz", "44eba45968ab7c657bb4eed34de8833c0e682703ab86d0748bb837f0e349f123",
    36_689_690, "io.rea-mcp.dotnet-runtime.sha256",
    "https://builds.dotnet.microsoft.com/dotnet/Runtime/10.0.16/dotnet-runtime-10.0.16-linux-x64.tar.gz",
)
ILSPY_NUPKG: Final = PinnedInput(
    "ilspycmd.any.11.3.0.10298.nupkg", "5c4ca58e1ce27bcf7fc1b3b73afdf97e40a7132647e59f5d8577c4d0605663c4", 3_538_058,
    "io.rea-mcp.ilspycmd.sha256",
    "https://api.nuget.org/v3-flatcontainer/ilspycmd.any/11.3.0.10298/ilspycmd.any.11.3.0.10298.nupkg",
)
JADX_ZIP: Final = PinnedInput(
    "jadx-1.5.7.zip", "1755e4242ade71a077438723689f404079592ec7764a3a0572f98fef94ebcbf3", 74_766_896,
    "io.rea-mcp.jadx.sha256",
    "https://github.com/skylot/jadx/releases/download/v1.5.7/jadx-1.5.7.zip",
)
APKTOOL_JAR: Final = PinnedInput(
    "apktool_3.0.3.jar", "dbf930b076c6b9be08d57c449cacefc3bdd6b71ebd59b3066fc0e1f5b14f9423", 15_478_013,
    "io.rea-mcp.apktool.sha256",
    "https://github.com/iBotPeaches/Apktool/releases/download/v3.0.3/apktool_3.0.3.jar",
)
WABT_TGZ: Final = PinnedInput(
    "wabt-1.0.42-linux-x64.tar.gz", "84895407a6bbb80e918f33b16b2fb2206021c150b6bc9ff6f761263a745ab131", 4_761_911,
    "io.rea-mcp.wabt.sha256",
    "https://github.com/WebAssembly/wabt/releases/download/1.0.42/wabt-1.0.42-linux-x64.tar.gz",
)
LIBATOMIC_DEB: Final = PinnedInput(
    "libatomic1_14.2.0-19_amd64.deb", "212b399aae2f7299203d261a57e49372e09565a9a5ea971905f94a3960366c05", 9_308,
    "io.rea-mcp.libatomic.sha256",
    "https://deb.debian.org/debian/pool/main/g/gcc-14/libatomic1_14.2.0-19_amd64.deb",
)
PINNED_INPUTS: Final = (
    GHIDRA_ZIP, JDK_TARBALL, DIE_PORTABLE, DIE_APPIMAGE, CAPA_ZIP, FLOSS_ZIP, LIEF_WHEEL, YARA_WHEEL,
    NODE_TARBALL, PRETTIER_TGZ, DOTNET_RUNTIME, ILSPY_NUPKG, JADX_ZIP, APKTOOL_JAR, WABT_TGZ, LIBATOMIC_DEB,
)
BASE_IMAGE: Final = (
    "docker.io/library/python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"
)
IMAGE: Final = "localhost/rea-sandbox:1"
CONTAINERFILE: Final = Path(__file__).resolve().parent / "sandbox" / "Containerfile"
_CHUNK: Final = 1 << 20
_LABELS: Final[TypeAdapter[dict[str, str] | None]] = TypeAdapter(dict[str, str] | None)


class InputError(ValueError):
    """An input file is missing or is not the pinned one; nothing was built."""


def expected_labels() -> dict[str, str]:
    return {**{pin.label: pin.sha256 for pin in PINNED_INPUTS}, LABEL_BASE: BASE_IMAGE}


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def verify_inputs(folder: Path, pins: Sequence[PinnedInput] = PINNED_INPUTS) -> list[str]:
    """One problem per input that is missing, the wrong size, or has the wrong SHA-256. Empty means all good."""
    problems: list[str] = []
    for pin in pins:
        path = folder / pin.name
        if not path.is_file() or path.is_symlink():
            problems.append(f"{pin.name}: missing from {folder}")
            continue
        size = path.stat().st_size
        if size != pin.size:
            problems.append(f"{pin.name}: size is {size} bytes, expected {pin.size}")
            continue
        actual = _sha256(path)
        if actual != pin.sha256:
            problems.append(f"{pin.name}: SHA-256 is {actual}, expected {pin.sha256}")
    return problems


def build_argv(
    *, podman: str, inputs: Path, pins: Sequence[PinnedInput] = PINNED_INPUTS, containerfile: Path = CONTAINERFILE
) -> tuple[str, ...]:
    """The ``podman build`` command, or ``InputError`` if any input is not the pinned file."""
    problems = verify_inputs(inputs, pins)
    if problems:
        raise InputError("; ".join(problems))
    labels = [f"--label={key}={value}" for key, value in expected_labels().items()]
    return (
        podman, "build", "--pull=never", "--network=none", f"--file={containerfile}", f"--tag={IMAGE}",
        *labels, str(inputs),
    )


@dataclass(frozen=True, slots=True)
class ImageFacts:
    present: bool
    labels: Mapping[str, str]


def check_image(facts: ImageFacts) -> list[str]:
    """Problems with the local image: not built, or built from inputs other than the pinned ones."""
    if not facts.present:
        return [f"image {IMAGE} is not built (run: python -P -m rea_mcp.ghidra_image build --inputs <folder>)"]
    return [
        f"image label {key} is {facts.labels.get(key)!r}, expected {value!r}"
        for key, value in expected_labels().items()
        if facts.labels.get(key) != value
    ]


def parse_labels(stdout: str) -> dict[str, str]:
    """``podman image inspect --format '{{json .Labels}}'`` output; anything unexpected counts as no labels."""
    try:
        return _LABELS.validate_json(stdout.strip() or "null") or {}
    except ValidationError:
        return {}


def inspect_image(podman: str) -> ImageFacts:
    try:
        done = subprocess.run(
            [podman, "image", "inspect", "--format", "{{json .Labels}}", IMAGE],
            capture_output=True, text=True, errors="replace", timeout=60, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ImageFacts(present=False, labels={})
    if done.returncode != 0:
        return ImageFacts(present=False, labels={})
    return ImageFacts(present=True, labels=parse_labels(done.stdout))


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m rea_mcp.ghidra_image", description="Build or check the sandbox image.")
    sub = parser.add_subparsers(dest="command", required=True)
    build = sub.add_parser("build", help="check the pinned inputs, then build the image")
    build.add_argument("--inputs", type=Path, required=True, help="folder holding the pinned input files")
    sub.add_parser("check", help="check that the local image was built from the pinned inputs")
    args = parser.parse_args(argv)
    podman = find_program("podman")
    if podman is None:
        print("podman is not installed", file=sys.stderr)
        return 2
    if args.command == "check":
        problems = check_image(inspect_image(podman))
        print(json.dumps({"image": IMAGE, "ok": not problems, "problems": problems}, indent=2))
        return 0 if not problems else 1
    if not CONTAINERFILE.is_file():
        print(f"{CONTAINERFILE} not found: install rea-facade again", file=sys.stderr)
        return 2
    try:
        command = build_argv(podman=podman, inputs=args.inputs.resolve())
    except InputError as exc:
        print(f"refusing to build: {exc}", file=sys.stderr)
        return 1
    return subprocess.run(command, check=False).returncode


if __name__ == "__main__":
    raise SystemExit(main())
