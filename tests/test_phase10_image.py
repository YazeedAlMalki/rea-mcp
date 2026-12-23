"""Phase 10, task 1: the one sandbox image also carries the triage tools, each pinned and labelled."""

from __future__ import annotations

import re
from pathlib import Path

from rea_mcp import ghidra_image

ROOT = Path(__file__).resolve().parent.parent
CONTAINERFILE = ROOT / "src" / "rea_mcp" / "sandbox" / "Containerfile"

PUBLISHED = {  # name: (size, SHA-256) as published by each tool's maker (GitHub release digests, PyPI)
    # diec 3.21 (the command-line tool) runs on the Qt and ICU libraries of the 4.0.0 AppImage (Debian 13 has no ICU 66).
    "die_3.21_portable_Ubuntu_20.04_amd64.tar.gz": (
        27_429_929, "4d85614dd169c0d23f52084f86e05a503c30429df5fb5ec14de50f23808bc2d4"),
    "Detect_It_Easy-4.0.0-x86_64.AppImage": (
        48_105_976, "0191d4c5564dc6602130b9642e695abc0055c471a699d85b7bf03d3a63515a17"),
    "capa-v10.0.0-linux.zip": (47_594_454, "96cb5115f495024a478b0e9f9f77f9027058155589235fbd4c50e7382055fcca"),
    "floss-v3.2.0-linux.zip": (44_286_277, "c449366960b688769b6510662cd6db6a3bf9edada4e8a8878056becd324df52c"),
    "lief-1.0.0-cp312-abi3-manylinux_2_28_x86_64.whl": (
        3_674_893, "41ff868f5328fc8e5237a9e1f4718590e0ee9180c1422b3e4948b7116ba4517c"),
    "yara_python-4.5.4-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl": (
        2_332_343, "e5eae935b05a9f8dc71df55a79c38f52abd93f8840310fe4e0d75fbd78284f24"),
}


def test_the_triage_tools_are_pinned_to_their_published_size_and_hash() -> None:
    by_name = {p.name: (p.size, p.sha256) for p in ghidra_image.PINNED_INPUTS}
    for name, published in PUBLISHED.items():
        assert by_name.get(name) == published, name


def test_the_image_is_the_one_sandbox_image() -> None:
    assert ghidra_image.IMAGE == "localhost/rea-sandbox:1"


def test_every_pinned_input_has_its_own_image_label() -> None:
    labels = ghidra_image.expected_labels()
    for pin in ghidra_image.PINNED_INPUTS:
        assert labels.get(pin.label) == pin.sha256, pin.name
    assert len({pin.label for pin in ghidra_image.PINNED_INPUTS}) == len(ghidra_image.PINNED_INPUTS)
    assert labels[ghidra_image.LABEL_BASE] == ghidra_image.BASE_IMAGE


def test_the_wheels_are_installed_offline_and_the_tools_are_smoke_tested_at_build_time() -> None:
    text = CONTAINERFILE.read_text(encoding="utf-8")
    assert re.search(r"pip install --no-index[^\n]*\n?[^\n]*lief", text)
    for check in ("import lief, yara", "capa --version", "floss --version", "diec --version"):
        assert check in text, check


def test_the_tools_are_smoke_tested_as_the_unprivileged_sandbox_user() -> None:
    # A file readable by root only passes a root smoke test and fails in the sandbox (uid 65534).
    text = CONTAINERFILE.read_text(encoding="utf-8")
    user = text.index("USER 65534:65534")
    for check in ("import lief, yara", "diec --version", "capa --version", "floss --version"):
        assert text.index(check) > user, check
    assert "a+rX" in text
