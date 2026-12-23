"""Phase 9, task 1: the Ghidra sandbox image is built only from pinned, checked inputs and fetches nothing."""

from __future__ import annotations

import hashlib
import re
import shutil
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest
from test_phase5 import factories, no_sandbox

from rea_mcp import doctor, ghidra_image
from rea_mcp.ghidra_image import ImageFacts, PinnedInput, build_argv, check_image, verify_inputs
from rea_mcp.sandbox_check import Check

ROOT = Path(__file__).resolve().parent.parent
CONTAINERFILE = ROOT / "src" / "rea_mcp" / "sandbox" / "Containerfile"


def pin_for(path: Path) -> PinnedInput:
    data = path.read_bytes()
    return PinnedInput(path.name, hashlib.sha256(data).hexdigest(), len(data), f"io.test.{path.name}", "https://example.org/x")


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
    pins = (PinnedInput("a.zip", "0" * 64, 99, "io.test.a", "https://example.org/a"), PinnedInput("missing.tar.gz", "0" * 64, 1, "io.test.m", "https://example.org/m"))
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
        build_argv(podman="podman", inputs=tmp_path, pins=(PinnedInput("x.zip", "0" * 64, 1, "io.test.x", "https://example.org/x"),))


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


# --------------------------------------------------------------------------- #
# The doctor checks the image when headless Ghidra is on
# --------------------------------------------------------------------------- #


def _doctor(tmp_path: Path, env: dict[str, str], headless: doctor.HeadlessCheck) -> tuple[int, str]:
    lines: list[str] = []
    base = {"REA_ALLOWED_ROOTS": str(tmp_path), "REA_LEDGER_DIR": str(tmp_path / "ledger")}
    code = doctor.main([], emit=lines.append, environ={**base, **env}, factories=factories(), sandbox=no_sandbox,
                       headless=headless)
    return code, "\n".join(lines)


def _reporting(*checks: Check) -> doctor.HeadlessCheck:
    return lambda env: checks


def test_the_doctor_passes_a_headless_setup_whose_image_has_the_pinned_labels(tmp_path: Path) -> None:
    code, out = _doctor(tmp_path, {"REA_GHIDRA_HEADLESS": "on"}, _reporting(Check("headless ghidra: image", True, "pinned")))
    assert code == 0 and "[ok] headless ghidra: image" in out and "HEALTHY" in out
    assert "headless Ghidra is the disassembler backend" in out and "only source reading" not in out


def test_the_doctor_flags_a_missing_or_different_image(tmp_path: Path) -> None:
    bad = Check("headless ghidra: image", False, "image localhost/rea-ghidra:12.1.4 is not built")
    code, out = _doctor(tmp_path, {"REA_GHIDRA_HEADLESS": "on"}, _reporting(bad))
    assert code == 1 and "[FAIL] headless ghidra: image" in out and "UNHEALTHY" in out


def test_the_doctor_leaves_the_image_alone_when_headless_ghidra_is_off(tmp_path: Path) -> None:
    def never(env: Mapping[str, str]) -> Sequence[Check]:
        raise AssertionError("the image is checked only when REA_GHIDRA_HEADLESS=on")

    code, out = _doctor(tmp_path, {}, never)
    assert code == 0 and "headless ghidra" not in out


def test_the_live_check_reports_a_missing_podman_and_reads_the_image_labels(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    [missing] = doctor.live_headless({"PATH": str(tmp_path)})
    assert not missing.ok and "podman" in missing.detail
    monkeypatch.setattr(doctor, "inspect_image", lambda podman: ImageFacts(present=True, labels=ghidra_image.expected_labels()))
    monkeypatch.setattr(shutil, "which", lambda name, path=None: "podman")
    [image, _] = doctor.live_headless({"PATH": str(tmp_path)})
    assert image.ok and ghidra_image.IMAGE in image.detail
    monkeypatch.setattr(doctor, "inspect_image", lambda podman: ImageFacts(present=False, labels={}))
    [image, _] = doctor.live_headless({"PATH": str(tmp_path)})
    assert not image.ok

def test_the_containerfile_rechecks_exactly_the_pinned_inputs() -> None:
    # The pins are written twice (here and in the Containerfile's sha256sum check); a version bump must change both.
    checked = dict((name, digest) for digest, name in re.findall(r"([0-9a-f]{64}) /in/(\S+)", CONTAINERFILE.read_text(encoding="utf-8")))
    assert checked == {pin.name: pin.sha256 for pin in ghidra_image.PINNED_INPUTS}