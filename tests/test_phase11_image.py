"""Phase 11, task 1: the sandbox image also carries the managed-target tools, each pinned and labelled."""

from __future__ import annotations

from pathlib import Path

import pytest

from rea_mcp import ghidra_image
from rea_mcp.ghidra_image import ImageFacts, InputError, PinnedInput, build_argv, check_image

ROOT = Path(__file__).resolve().parent.parent
CONTAINERFILE = ROOT / "src" / "rea_mcp" / "sandbox" / "Containerfile"

# name: (size, SHA-256). Checked on 2026-12-17 against each maker's own hash:
#   node: SHASUMS256.txt; wabt: the release's .sha256 file; jadx and apktool: the GitHub release digest;
#   prettier: npm sha512-BTnIlluKDaNe...; dotnet runtime: release metadata SHA-512 b4cd850a1a2e...;
#   ilspycmd.any: NuGet x-ms-meta-SHA512 liIRla/bmTAz... (the pointer package "ilspycmd" holds no tool).
PUBLISHED = {
    "node-v26.15.0-linux-x64.tar.xz": (
        34_798_980, "8cca2e7a67e8e7d21ba7929638b18c5ad1c77a3229c1105b687dd1522b7c3fc6"),
    "prettier-3.10.3.tgz": (3_320_483, "ffa3b7561988ecf005bf73684c2a04364470f11c8c12834224bc8915d797467c"),
    "dotnet-runtime-10.0.16-linux-x64.tar.gz": (
        36_689_690, "44eba45968ab7c657bb4eed34de8833c0e682703ab86d0748bb837f0e349f123"),
    "ilspycmd.any.11.3.0.10298.nupkg": (
        3_538_058, "5c4ca58e1ce27bcf7fc1b3b73afdf97e40a7132647e59f5d8577c4d0605663c4"),
    "jadx-1.5.7.zip": (74_766_896, "1755e4242ade71a077438723689f404079592ec7764a3a0572f98fef94ebcbf3"),
    "apktool_3.0.3.jar": (15_478_013, "dbf930b076c6b9be08d57c449cacefc3bdd6b71ebd59b3066fc0e1f5b14f9423"),
    "wabt-1.0.42-linux-x64.tar.gz": (4_761_911, "84895407a6bbb80e918f33b16b2fb2206021c150b6bc9ff6f761263a745ab131"),
    # Debian trixie Packages index: SHA256 and MD5 ac6daa5a...; same gcc-14 build as the base image's libstdc++6.
    "libatomic1_14.2.0-19_amd64.deb": (
        9_308, "212b399aae2f7299203d261a57e49372e09565a9a5ea971905f94a3960366c05"),
}


def test_the_managed_tools_are_pinned_to_their_published_size_and_hash() -> None:
    by_name = {p.name: (p.size, p.sha256) for p in ghidra_image.PINNED_INPUTS}
    for name, published in PUBLISHED.items():
        assert by_name.get(name) == published, name
    assert len(ghidra_image.PINNED_INPUTS) == 8 + len(PUBLISHED)


def test_every_managed_pin_has_its_own_label_and_containerfile_entry() -> None:
    text = CONTAINERFILE.read_text(encoding="utf-8")
    labels = ghidra_image.expected_labels()
    by_name = {p.name: p for p in ghidra_image.PINNED_INPUTS}
    for name, (_, digest) in PUBLISHED.items():
        pin = by_name[name]
        assert pin.label.startswith("io.rea-mcp.") and labels[pin.label] == digest, name
        assert name in text and digest in text, name


@pytest.mark.parametrize("name", sorted(PUBLISHED))
def test_build_refuses_wrong_hash(name: str, tmp_path: Path) -> None:
    for pin in ghidra_image.PINNED_INPUTS:
        (tmp_path / pin.name).write_bytes(b"x" * min(pin.size, 8))
    pin = next(p for p in ghidra_image.PINNED_INPUTS if p.name == name)
    fixed = PinnedInput(pin.name, pin.sha256, 8, pin.label, pin.url)  # right size, wrong bytes: only the hash can catch it
    with pytest.raises(InputError, match=name):
        build_argv(podman="podman", inputs=tmp_path, pins=(fixed,))


@pytest.mark.parametrize("name", sorted(PUBLISHED))
def test_check_image_flags_a_missing_label(name: str) -> None:
    pin = next(p for p in ghidra_image.PINNED_INPUTS if p.name == name)
    labels = {k: v for k, v in ghidra_image.expected_labels().items() if k != pin.label}
    problems = check_image(ImageFacts(present=True, labels=labels))
    assert len(problems) == 1 and pin.label in problems[0]


def test_the_tools_are_smoke_tested_at_build_time_as_the_sandbox_user() -> None:
    text = CONTAINERFILE.read_text(encoding="utf-8")
    user = text.index("USER 65534:65534")
    for check in (
        "node --version", "prettier.cjs --version", "ilspycmd.dll --version", "jadx --version",
        "apktool.jar --version", "wasm2wat --version",
    ):
        assert check in text and text.index(check) > user, check


def test_node_gets_its_one_missing_system_library_from_the_pinned_debian_package() -> None:
    text = CONTAINERFILE.read_text(encoding="utf-8")
    assert "libatomic1_14.2.0-19_amd64.deb" in text and "libatomic.so.1" in text


def test_dotnet_runs_without_icu_because_nothing_can_be_installed_offline() -> None:
    assert "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1" in CONTAINERFILE.read_text(encoding="utf-8")


def test_the_unpack_steps_use_the_standard_library_not_a_package_manager() -> None:
    text = CONTAINERFILE.read_text(encoding="utf-8")
    assert "npm " not in text and "nuget " not in text and "dotnet tool" not in text
