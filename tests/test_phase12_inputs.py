"""Phase 12, task 12.1: the guest is built only from pinned inputs whose size and SHA-256 are checked first."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

import pytest

from rea_mcp.adapters.vm_inputs import (
    PINNED_GUEST_INPUTS,
    GuestInput,
    GuestInputError,
    InputKind,
    requirements_text,
    verify_guest_input,
)

ROOT = Path(__file__).resolve().parent.parent
SPIKE_REQUIREMENTS = ROOT / "docs" / "proof" / "phase-12" / "spike" / "requirements.txt"
HEX64 = re.compile(r"[0-9a-f]{64}")

# What each pinned wheel declares in its own METADATA (Requires-Dist), read on 2026-12-21 for the guest's
# Python 3.12 on Windows. Entries that do not apply there (an extra, or a marker for older Python) are left out.
# frida-tools 14.13.2 needs websockets 13.x: the first hand-made set took 17.4 and pip stopped in the guest.
DECLARED: dict[str, tuple[str, ...]] = {
    "frida-tools": ("colorama>=0.2.7,<1", "frida>=17.26.0,<18", "prompt-toolkit>=2,<4", "pygments>=2.0.2,<3", "websockets>=13,<14"),
    "prompt-toolkit": ("wcwidth>=0.1.4",),
    "frida": (),
}


def pin_for(path: Path, kind: InputKind = "tool") -> GuestInput:
    data = path.read_bytes()
    return GuestInput(path.name, "1", len(data), hashlib.sha256(data).hexdigest(), kind, "https://example.test/")


def wheels() -> tuple[GuestInput, ...]:
    return tuple(pin for pin in PINNED_GUEST_INPUTS if pin.kind == "wheel")


def distribution(pin: GuestInput) -> str:
    return pin.name.split("-")[0].replace("_", "-").lower()


def version_tuple(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in text.split("."))


def satisfies(version: str, spec: str) -> bool:
    for clause in spec.split(","):
        match = re.fullmatch(r"(>=|<)(\d+(?:\.\d+)*)", clause)
        assert match is not None, clause
        have, want = version_tuple(version), version_tuple(match.group(2))
        width = max(len(have), len(want))
        have, want = have + (0,) * (width - len(have)), want + (0,) * (width - len(want))
        if (match.group(1) == ">=" and have < want) or (match.group(1) == "<" and have >= want):
            return False
    return True


def test_verify_accepts_the_pinned_file(tmp_path: Path) -> None:
    target = tmp_path / "installer.exe"
    target.write_bytes(b"pretend installer")
    verify_guest_input(target, pin_for(target, "installer"))


def test_verify_refuses_a_wrong_hash(tmp_path: Path) -> None:
    target = tmp_path / "installer.exe"
    target.write_bytes(b"pretend installer")
    pin = pin_for(target, "installer")
    target.write_bytes(b"pretend instalLer")  # same size, one byte different
    with pytest.raises(GuestInputError, match="SHA-256"):
        verify_guest_input(target, pin)


def test_verify_refuses_a_wrong_size(tmp_path: Path) -> None:
    target = tmp_path / "installer.exe"
    target.write_bytes(b"pretend installer")
    pin = pin_for(target, "installer")
    target.write_bytes(b"pretend installer plus a tail")
    with pytest.raises(GuestInputError, match="size"):
        verify_guest_input(target, pin)


def test_verify_refuses_a_missing_file_and_a_folder(tmp_path: Path) -> None:
    pin = GuestInput("gone.exe", "1", 1, "0" * 64, "tool", "https://example.test/")
    with pytest.raises(GuestInputError, match="not a file"):
        verify_guest_input(tmp_path / "gone.exe", pin)
    with pytest.raises(GuestInputError, match="not a file"):
        verify_guest_input(tmp_path, pin)


def test_verify_reads_in_chunks_and_still_hashes_a_large_file(tmp_path: Path) -> None:
    target = tmp_path / "big.bin"
    target.write_bytes(b"\x5a" * (3 * 1024 * 1024 + 17))
    verify_guest_input(target, pin_for(target))


def test_every_pinned_input_has_a_64_hex_sha256() -> None:
    assert PINNED_GUEST_INPUTS
    for pin in PINNED_GUEST_INPUTS:
        assert HEX64.fullmatch(pin.sha256), pin.name
        assert pin.size > 0, pin.name
        assert pin.version, pin.name
        assert pin.source.startswith("https://"), pin.name


def test_the_pins_are_unique_by_name() -> None:
    names = [pin.name for pin in PINNED_GUEST_INPUTS]
    assert len(names) == len(set(names))


def test_the_pins_include_the_evaluation_iso_the_installer_and_the_debugger() -> None:
    kinds = sorted(pin.kind for pin in PINNED_GUEST_INPUTS if pin.kind != "wheel")
    assert kinds == ["installer", "iso", "tool"]
    iso = next(pin for pin in PINNED_GUEST_INPUTS if pin.kind == "iso")
    assert "CLIENTENTERPRISEEVAL" in iso.name
    tool = next(pin for pin in PINNED_GUEST_INPUTS if pin.kind == "tool")
    assert tool.name.endswith(".msixbundle")


def test_the_pins_include_the_full_python_installer_and_no_embeddable_zip() -> None:
    installers = [pin for pin in PINNED_GUEST_INPUTS if pin.kind == "installer"]
    assert [pin.name for pin in installers] == ["python-3.12.10-amd64.exe"]
    for pin in PINNED_GUEST_INPUTS:
        assert "embed" not in pin.name.lower(), pin.name
        assert not pin.name.lower().endswith(".zip"), pin.name


def test_the_pins_include_the_frida_wheel_and_every_wheel_it_depends_on() -> None:
    pinned = {distribution(pin): pin.version for pin in wheels()}
    assert "frida" in pinned and "frida-tools" in pinned
    for owner, requirements in DECLARED.items():
        assert owner in pinned, owner
        for requirement in requirements:
            name = re.split(r"[<>=]", requirement, maxsplit=1)[0]
            spec = requirement[len(name):]
            assert name in pinned, f"{owner} needs {name}, which is not pinned"
            assert satisfies(pinned[name], spec), f"{owner} needs {requirement}; pinned {name}=={pinned[name]}"


def test_every_wheel_is_for_windows_x64_python_312_or_pure_python() -> None:
    for pin in wheels():
        tag = pin.name.removesuffix(".whl").split("-", 2)[2]
        assert tag.endswith(("-any", "win_amd64")), pin.name
        assert "cp312" in tag or "abi3" in tag or "py3" in tag or "py2.py3" in tag, pin.name


def test_every_pinned_wheel_records_its_pypi_digest_source() -> None:
    for pin in wheels():
        assert pin.source == f"https://pypi.org/pypi/{distribution(pin)}/{pin.version}/json", pin.name


def test_the_requirements_text_lists_every_wheel_with_its_hash() -> None:
    lines = requirements_text().splitlines()
    assert requirements_text().endswith("\n")
    assert len(lines) == len(wheels())
    for pin, line in zip(sorted(wheels(), key=distribution), lines, strict=True):
        assert line == f"{distribution(pin)}=={pin.version} --hash=sha256:{pin.sha256}"


def test_the_requirements_text_is_the_set_that_installed_in_the_guest() -> None:
    tested = SPIKE_REQUIREMENTS.read_text(encoding="ascii").splitlines()
    assert sorted(requirements_text().splitlines()) == sorted(tested)
