"""Phase 9, task 1: the Ghidra sandbox image is built only from pinned, checked inputs and fetches nothing."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

import pytest

from rea_mcp import ghidra_image
from rea_mcp.ghidra_image import ImageFacts, PinnedInput, build_argv, check_image, verify_inputs

ROOT = Path(__file__).resolve().parent.parent
CONTAINERFILE = ROOT / "sandbox" / "ghidra" / "Containerfile"


def pin_for(path: Path) -> PinnedInput:
    data = path.read_bytes()
    return PinnedInput(path.name, hashlib.sha256(data).hexdigest(), len(data))


def test_inputs_with_the_pinned_hashes_pass(tmp_path: Path) -> None:
    (tmp_path / "a.zip").write_bytes(b"ghidra")
    (tmp_path / "b.tar.gz").write_bytes(b"jdk")
    pins = (pin_for(tmp_path / "a.zip"), pin_for(tmp_path / "b.tar.gz"))
    assert verify_inputs(tmp_path, pins) == []


def test_a_wrong_checksum_stops_the_build(tmp_path: Path) -> None:
    (tmp_path / "a.zip").write_bytes(b"ghidra")
    good = pin_for(tmp_path / "a.zip")
    (tmp_path / "a.zip").write_bytes(b"ghidrA")  # same size, different bytes
    problems = verify_inputs(tmp_path, (good,))
    assert len(problems) == 1 and "SHA-256" in problems[0] and "a.zip" in problems[0]


def test_a_missing_or_wrong_sized_input_stops_the_build(tmp_path: Path) -> None:
    (tmp_path / "a.zip").write_bytes(b"ghidra")
    pins = (PinnedInput("a.zip", "0" * 64, 99), PinnedInput("missing.tar.gz", "0" * 64, 1))
    problems = verify_inputs(tmp_path, pins)
    assert any("a.zip" in p and "size" in p for p in problems)
    assert any("missing.tar.gz" in p and "missing" in p for p in problems)


def test_the_real_pins_are_the_published_hashes() -> None:
    by_name = {p.name: p for p in ghidra_image.PINNED_INPUTS}
    assert by_name["ghidra_12.1.4.zip"].sha256 == "ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db"
    assert by_name["OpenJDK21U-jdk_x64_linux_hotspot_21.0.13.1_2.tar.gz"].sha256 == (
        "bb8a93f9ae6e7a693b2b721e85dbeff26ae1a77447985a8d7afcdd9c7cf6222e"
    )


def test_the_build_is_refused_before_podman_runs_when_an_input_is_wrong(tmp_path: Path) -> None:
    with pytest.raises(ghidra_image.InputError):
        build_argv(podman="podman", inputs=tmp_path, pins=(PinnedInput("x.zip", "0" * 64, 1),))


def test_the_build_command_never_pulls_and_labels_the_pinned_hashes(tmp_path: Path) -> None:
    (tmp_path / "a.zip").write_bytes(b"ghidra")
    pins = (pin_for(tmp_path / "a.zip"),)
    argv = build_argv(podman="podman", inputs=tmp_path, pins=pins)
    assert argv[:2] == ("podman", "build")
    assert "--pull=never" in argv and "--network=none" in argv
    assert f"--file={CONTAINERFILE}" in argv
    assert argv[-1] == str(tmp_path)
    assert f"--tag={ghidra_image.IMAGE}" in argv
    for key, value in ghidra_image.expected_labels().items():
        assert f"--label={key}={value}" in argv


def test_the_containerfile_starts_from_a_digest_and_fetches_nothing() -> None:
    text = CONTAINERFILE.read_text(encoding="utf-8")
    froms = re.findall(r"^FROM\s+(\S+)", text, re.MULTILINE)
    assert froms and all(f == ghidra_image.BASE_IMAGE or re.fullmatch(r"[a-z]+", f) for f in froms)
    assert re.fullmatch(r"docker\.io/library/python@sha256:[0-9a-f]{64}", ghidra_image.BASE_IMAGE)
    lowered = text.lower()
    for word in ("curl", "wget", "apt", "apk ", "http://", "https://", "git "):
        assert word not in lowered, word
    assert not re.search(r"^ADD\s", text, re.MULTILINE)  # ADD can fetch URLs; COPY cannot
    for line in re.findall(r"pip3? install[^\n]*", text):
        assert "--no-index" in line, line
    for pin in ghidra_image.PINNED_INPUTS:
        assert pin.name in text


def test_the_image_check_accepts_exactly_the_pinned_labels() -> None:
    good = ImageFacts(present=True, labels=ghidra_image.expected_labels())
    assert check_image(good) == []
    assert "not built" in check_image(ImageFacts(present=False, labels={}))[0]
    tampered = dict(ghidra_image.expected_labels())
    tampered[ghidra_image.LABEL_GHIDRA] = "1" * 64
    problems = check_image(ImageFacts(present=True, labels=tampered))
    assert len(problems) == 1 and ghidra_image.LABEL_GHIDRA in problems[0]
