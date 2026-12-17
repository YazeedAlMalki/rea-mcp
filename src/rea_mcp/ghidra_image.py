"""The Ghidra sandbox image (Phase 9): pinned inputs, the build command, and the check the server and doctor run.

The image is built on the operator's machine from three things, each pinned here and nowhere else:

* the base image, by digest (``BASE_IMAGE``); it must already be in podman's local store;
* ``ghidra_12.1.4.zip``, the official Ghidra release (SHA-256 published by the NSA on GitHub);
* the Temurin 21 Linux x64 JDK tarball (SHA-256 published by Adoptium).

``build`` checks both files against their pins before podman starts, and the Containerfile checks them again inside
the build, so a file that changed after the check is refused too. The build runs with ``--pull=never
--network=none``: it cannot fetch anything. PyGhidra and JPype come from the wheels inside the Ghidra zip.

The finished image carries the pinned hashes as labels. The headless backend and ``rea-mcp-doctor`` compare them
with the pins in this file and refuse an image that is missing or was built from anything else.

Usage (from a checkout of this repository)::

    python -m rea_mcp.ghidra_image build --inputs C:\\path\\to\\sandbox-inputs
    python -m rea_mcp.ghidra_image check
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from pydantic import TypeAdapter, ValidationError


@dataclass(frozen=True, slots=True)
class PinnedInput:
    name: str
    sha256: str
    size: int


GHIDRA_ZIP: Final = PinnedInput(
    "ghidra_12.1.4.zip", "ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db", 569_649_598
)
JDK_TARBALL: Final = PinnedInput(
    "OpenJDK21U-jdk_x64_linux_hotspot_21.0.13.1_2.tar.gz",
    "bb8a93f9ae6e7a693b2b721e85dbeff26ae1a77447985a8d7afcdd9c7cf6222e",
    207_869_899,
)
PINNED_INPUTS: Final = (GHIDRA_ZIP, JDK_TARBALL)
BASE_IMAGE: Final = (
    "docker.io/library/python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"
)
IMAGE: Final = "localhost/rea-ghidra:12.1.4"
LABEL_GHIDRA: Final = "io.rea-mcp.ghidra.sha256"
LABEL_JDK: Final = "io.rea-mcp.jdk.sha256"
LABEL_BASE: Final = "io.rea-mcp.base"
CONTAINERFILE: Final = Path(__file__).resolve().parents[2] / "sandbox" / "ghidra" / "Containerfile"
_CHUNK: Final = 1 << 20
_LABELS: Final[TypeAdapter[dict[str, str] | None]] = TypeAdapter(dict[str, str] | None)


class InputError(ValueError):
    """An input file is missing or is not the pinned one; nothing was built."""


def expected_labels() -> dict[str, str]:
    return {LABEL_GHIDRA: GHIDRA_ZIP.sha256, LABEL_JDK: JDK_TARBALL.sha256, LABEL_BASE: BASE_IMAGE}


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
        return [f"image {IMAGE} is not built (run: python -m rea_mcp.ghidra_image build --inputs <folder>)"]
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
    parser = argparse.ArgumentParser(prog="python -m rea_mcp.ghidra_image", description="Build or check the Ghidra sandbox image.")
    sub = parser.add_subparsers(dest="command", required=True)
    build = sub.add_parser("build", help="check the pinned inputs, then build the image")
    build.add_argument("--inputs", type=Path, required=True, help="folder holding the Ghidra zip and the JDK tarball")
    sub.add_parser("check", help="check that the local image was built from the pinned inputs")
    args = parser.parse_args(argv)
    podman = shutil.which("podman")
    if podman is None:
        print("podman is not installed", file=sys.stderr)
        return 2
    if args.command == "check":
        problems = check_image(inspect_image(podman))
        print(json.dumps({"image": IMAGE, "ok": not problems, "problems": problems}, indent=2))
        return 0 if not problems else 1
    if not CONTAINERFILE.is_file():
        print(f"{CONTAINERFILE} not found: build from a checkout of the rea-mcp repository", file=sys.stderr)
        return 2
    try:
        command = build_argv(podman=podman, inputs=args.inputs.resolve())
    except InputError as exc:
        print(f"refusing to build: {exc}", file=sys.stderr)
        return 1
    return subprocess.run(command, check=False).returncode


if __name__ == "__main__":
    raise SystemExit(main())
