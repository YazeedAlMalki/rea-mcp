"""Phase 15.3: the wheel ``rea-facade`` holds what a user needs, tells itself apart from the other project named
``rea-mcp``, and a 1.2.1 setup and every 1.2.1 call still work (``tests/data/compat-1.2.1`` was written by that version)."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
import zipfile
from collections.abc import Mapping
from pathlib import Path
from typing import TypedDict

import pytest
from pydantic import TypeAdapter, ValidationError

from rea_mcp import dist, doctor, hostconfig
from rea_mcp.core import models
from rea_mcp.sandbox_check import Check
from rea_mcp.server import INSTRUCTIONS, KNOWN_ENV, SERVER_NAME, build_app, tool_definitions

ROOT = Path(__file__).resolve().parent.parent
COMPAT = ROOT / "tests" / "data" / "compat-1.2.1"
APACHE_2 = "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"  # apache.org/licenses/LICENSE-2.0.txt
VERSION: str = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]


class _Call(TypedDict):
    tool: str
    request: dict[str, object]


class _Wire(TypedDict):
    source: str
    calls: list[_Call]
    reply_fields: dict[str, list[str]]
    error_categories: list[str]
    settings: list[str]


WIRE = TypeAdapter(_Wire).validate_json((COMPAT / "wire.json").read_text(encoding="utf-8"))

# --------------------------------------------------------------------------- #
# The wheel
# --------------------------------------------------------------------------- #


@pytest.fixture(scope="module")
def wheel(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Built from a copy of the sources (a build writes next to them), with the locked setuptools and no network."""
    tree = tmp_path_factory.mktemp("tree")
    for name in ("pyproject.toml", "LICENSE", "README.md"):
        shutil.copy2(ROOT / name, tree / name)
    shutil.copytree(ROOT / "src", tree / "src", ignore=shutil.ignore_patterns("__pycache__", "*.egg-info"))
    out = tmp_path_factory.mktemp("wheel")
    code = "import sys; from setuptools import build_meta; build_meta.build_wheel(sys.argv[1])"
    done = subprocess.run([sys.executable, "-c", code, str(out)], cwd=tree, capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr[-2000:]
    (built,) = out.iterdir()
    return built


@pytest.fixture(scope="module")
def installed(wheel: Path, tmp_path_factory: pytest.TempPathFactory) -> Path:
    """What an installer does with a pure Python wheel: unpack it into an empty folder that is on the module path."""
    folder = tmp_path_factory.mktemp("site")
    with zipfile.ZipFile(wheel) as archive:
        archive.extractall(folder)
    return folder


def _run_installed(installed: Path, cwd: Path, code: str) -> dict[str, str]:
    env = {**os.environ, "PYTHONPATH": str(installed), "PYTHONDONTWRITEBYTECODE": "1"}
    done = subprocess.run([sys.executable, "-P", "-c", code], cwd=cwd, env=env, capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr[-2000:]
    return TypeAdapter(dict[str, str]).validate_json(done.stdout)


def test_the_wheel_holds_what_a_user_needs(wheel: Path) -> None:
    assert wheel.name == f"rea_facade-{VERSION}-py3-none-any.whl"
    info = f"rea_facade-{VERSION}.dist-info/"
    with zipfile.ZipFile(wheel) as archive:
        names = set(archive.namelist())
        licence = archive.read(f"{info}licenses/LICENSE")
        metadata = archive.read(f"{info}METADATA").decode("utf-8")
    assert {"rea_mcp/sandbox/Containerfile", "rea_mcp/vm_helper/make_disc.ps1", "rea_mcp/py.typed"} <= names
    assert hashlib.sha256(licence.replace(b"\r\n", b"\n")).hexdigest() == APACHE_2
    assert "License-Expression: Apache-2.0" in metadata
    sources = {p.relative_to(ROOT / "src").as_posix() for p in (ROOT / "src" / "rea_mcp").rglob("*.py")}
    code = {name for name in names if not name.startswith(info)}
    # every module, the three data files, and nothing else: no tests, bench, docs, guest agent or keys
    assert code == sources | {"rea_mcp/sandbox/Containerfile", "rea_mcp/vm_helper/make_disc.ps1", "rea_mcp/py.typed"}


def test_an_installed_wheel_finds_its_containerfile(installed: Path, tmp_path: Path) -> None:
    found = _run_installed(installed, tmp_path, (
        "import json, pathlib; from rea_mcp import ghidra_image as g; "
        "argv = g.build_argv(podman='podman', inputs=pathlib.Path('.'), pins=()); "
        "print(json.dumps({'file': str(g.CONTAINERFILE), 'there': str(g.CONTAINERFILE.is_file()), "
        "'argv': next(a for a in argv if a.startswith('--file='))}))"
    ))
    assert found["there"] == "True"
    assert Path(found["file"]).is_relative_to(installed)
    assert found["argv"] == f"--file={found['file']}"


def test_the_containerfile_is_the_same_on_every_system() -> None:
    assert "src/rea_mcp/sandbox/Containerfile text eol=lf" in (ROOT / ".gitattributes").read_text(encoding="utf-8").splitlines()
    assert not (ROOT / "sandbox").exists()


# --------------------------------------------------------------------------- #
# The other project named rea-mcp
# --------------------------------------------------------------------------- #


def _distribution(folder: Path, name: str, version: str) -> None:
    info = folder / f"{name.replace('-', '_')}-{version}.dist-info"
    info.mkdir(parents=True)
    (info / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n", encoding="utf-8")


def test_our_version_is_reported_when_the_other_rea_mcp_is_installed(installed: Path, tmp_path: Path) -> None:
    site = tmp_path / "site"
    shutil.copytree(installed, site)
    _distribution(site, "rea-mcp", "0.1.76")
    found = _run_installed(site, tmp_path, (
        "import json; from rea_mcp import dist, server; "
        "print(json.dumps({'version': dist.version(), 'server': server.SERVER_VERSION, 'clash': dist.name_clash()}))"
    ))
    assert (found["version"], found["server"]) == (VERSION, VERSION)
    assert "0.1.76" in found["clash"] and "pip uninstall rea-mcp" in found["clash"]


def test_no_clash_and_no_version_when_nothing_is_installed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(sys, "path", [str(tmp_path)])
    assert dist.name_clash() is None
    assert dist.version() == "0+unknown"
    # another folder: Python remembers what a folder held until its time changes, and that can take 15 ms
    _distribution(tmp_path / "site", dist.DIST_NAME, "9.9")
    monkeypatch.setattr(sys, "path", [str(tmp_path / "site")])
    assert dist.name_clash() is None
    assert dist.version() == "9.9"


def _doctor(monkeypatch: pytest.MonkeyPatch, clash: str | None) -> tuple[int, str]:
    async def nothing() -> tuple[Check, ...]:
        return ()

    async def no_probe(endpoint: doctor.Endpoint, factories: doctor.Factories, timeout: float) -> doctor.EndpointReport:
        return doctor.EndpointReport(endpoint=endpoint, status="DOWN")

    monkeypatch.setattr(doctor, "name_clash", lambda: clash)
    monkeypatch.setattr(doctor, "probe_ida", no_probe)
    monkeypatch.setattr(doctor, "probe_ghidra", no_probe)
    lines: list[str] = []
    args: argparse.Namespace = doctor.build_parser().parse_args([])
    code = asyncio.run(doctor.run_checks({}, args, doctor.Factories(), nothing, lines.append))
    return code, "\n".join(lines)


def test_doctor_warns_about_the_shared_command_name(monkeypatch: pytest.MonkeyPatch) -> None:
    code, text = _doctor(monkeypatch, "another package named rea-mcp is installed")
    assert "warning: another package named rea-mcp is installed" in text
    assert code == 0  # our own server still works
    assert "warning: another" not in _doctor(monkeypatch, None)[1]


def test_the_command_and_server_names_stay() -> None:
    scripts = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["scripts"]
    assert dist.DIST_NAME == "rea-facade"
    assert SERVER_NAME == "rea-mcp" and scripts["rea-mcp"] == "rea_mcp.__main__:main"


# --------------------------------------------------------------------------- #
# What we say we are
# --------------------------------------------------------------------------- #


def test_no_description_offers_ida() -> None:
    skill = (ROOT / "skills" / "rea-mcp" / "SKILL.md").read_text(encoding="utf-8")
    plugin = json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"))
    texts: Mapping[str, str] = {
        "pyproject.toml": tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["description"],
        "plugin.json": plugin["description"],
        "instructions": INSTRUCTIONS,
        "skill header": skill.split("---")[1],
    }
    for where, text in texts.items():
        assert "Ghidra" in text, where
    others = {"keywords": " ".join(plugin["keywords"]), "tools": " ".join(t.description or "" for t in tool_definitions())}
    for where, text in {**texts, **others}.items():
        assert not re.search(r"\bida\b", text, re.IGNORECASE), where
    assert "**IDA is not supported.**" in (ROOT / "README.md").read_text(encoding="utf-8")


# --------------------------------------------------------------------------- #
# 1.2.1 setups and calls (the reason the next version may be called 1.3.0)
# --------------------------------------------------------------------------- #


def test_a_1_2_1_setup_still_starts(tmp_path: Path) -> None:
    workspace = tmp_path / "rea-data"
    for name in ("targets", "knowledge", "ledger"):
        (workspace / name).mkdir(parents=True)
    text = (COMPAT / hostconfig.HOST_CONFIG_NAME).read_text(encoding="utf-8")
    for token, value in (("@WORKSPACE@", workspace.as_posix()), ("@PYTHON@", Path(sys.executable).as_posix()), ("@PATHSEP@", os.pathsep)):
        text = text.replace(token, value)
    config = tmp_path / hostconfig.HOST_CONFIG_NAME
    config.write_text(text, encoding="utf-8")
    server = hostconfig.load(config)
    build_app(server.env)
    env = {**os.environ, **server.env, "PYTHONPATH": str(ROOT / "src"), "PYTHONDONTWRITEBYTECODE": "1"}
    done = subprocess.run(  # exactly the command a 1.2.1 client has; closing its input ends the server
        [server.command, *server.args], cwd=workspace, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60
    )
    assert done.returncode == 0, done.stderr[-2000:]


def test_every_1_2_1_call_is_still_accepted() -> None:
    requests: Mapping[str, type[models.QueryRequest] | type[models.MutateRequest] | type[models.PrivilegedRequest]] = {
        "rea_query": models.QueryRequest, "rea_mutate": models.MutateRequest, "rea_privileged": models.PrivilegedRequest,
    }
    seen: set[str] = set()
    refused: set[str] = set()
    for call in WIRE["calls"]:
        for body in (call["request"], {"args": call["request"]["args"]}):
            try:
                seen.add(requests[call["tool"]].model_validate_json(json.dumps(body)).args.capability)
            except ValidationError as exc:
                refused.add(exc.errors()[0]["msg"].removeprefix("Value error, "))
    assert len(seen) == 56  # every capability 1.2.1 had
    # 1.2.1 named debugger_control but no backend served it, so these never did anything there. Phase 12 built it: start
    # needs the file to run, and an address that would be ignored is refused.
    assert refused == {
        "start needs a target: the file to run inside the VM", "continue takes no address", "step_into takes no address",
        "step_over takes no address", "exit takes no address",
    }


def test_replies_and_settings_keep_what_1_2_1_had() -> None:
    now: Mapping[str, type[models.StrictModel]] = {
        "ToolResponse": models.ToolResponse, "ResponseMeta": models.ResponseMeta, "Fragment": models.Fragment,
        "FragmentRef": models.FragmentRef, "OmissionSummary": models.OmissionSummary, "ErrorInfo": models.ErrorInfo,
        "CapabilityEntry": models.CapabilityEntry, "CapabilityListing": models.CapabilityListing,
    }
    assert set(WIRE["reply_fields"]) == set(now)
    for name, fields in WIRE["reply_fields"].items():
        assert set(fields) <= set(now[name].model_fields), name
    assert set(WIRE["error_categories"]) <= {c.value for c in models.ErrorCategory}
    assert set(WIRE["settings"]) <= KNOWN_ENV
