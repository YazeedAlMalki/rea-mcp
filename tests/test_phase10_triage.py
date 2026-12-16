"""Phase 10: the triage layer. Six file checks run in a throwaway sandbox container each; the server never opens the file.

The container is played by ``TriageInProcessSpawner`` (tests/triage_fakes.py): it serves the real worker ``Handler``
with stand-in tools, so these tests cover the server, the request and reply, the worker's shaping and the paging.
The real tools are covered by tests/test_phase10_contract.py on ym-dell.
"""

from __future__ import annotations

import asyncio
import json
import math
import os
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath

import pytest
from ghidra_fakes import LocalRootlessMachine
from triage_fakes import TriageInProcessSpawner

from rea_mcp.adapters.ghidra_headless import TargetFile
from rea_mcp.adapters.triage import (
    TRIAGE_CAPABILITIES,
    TriageBackend,
    TriageLimits,
    TriageSettings,
    build_triage_argv,
)
from rea_mcp.core.models import BackendKind, Capability, CapabilityListing, ErrorCategory, ToolResponse
from rea_mcp.core.router import ToolName
from rea_mcp.server import ConfigError, ReaApp, build_app, load_config

IMAGE = "localhost/rea-sandbox:1"


@dataclass
class Rig:
    app: ReaApp
    spawner: TriageInProcessSpawner
    target: Path

    def call(self, body: dict[str, object], tool: ToolName = "rea_query") -> ToolResponse:
        outcome = asyncio.run(self.app.router.call(tool, "s1", json.dumps(body)))
        assert isinstance(outcome, ToolResponse)
        return outcome

    def ok(self, args: dict[str, object]) -> list[dict[str, object]]:
        response = self.call({"args": {"input_path": str(self.target), **args}})
        assert response.status == "ok", response.error
        return [json.loads(f.text) for f in response.fragments]


def make_rig(tmp_path: Path, *, rules: Path | None = None, content: bytes = b"MZ" + bytes(4094)) -> Rig:
    roots = tmp_path / "targets"
    roots.mkdir(parents=True)
    target = roots / "packed.exe"
    target.write_bytes(content)
    spawner = TriageInProcessSpawner()
    spawner.tools.files["/target/packed.exe"] = content
    backend = TriageBackend(
        TriageSettings(rules_dir=rules), environ={}, podman_path="podman", spawner=spawner,
        launcher=LocalRootlessMachine(), image_check=lambda podman: [], windows=sys.platform == "win32",
        geteuid=lambda: 1000,
    )
    env = {"REA_ALLOWED_ROOTS": str(roots)}
    return Rig(ReaApp(load_config(env), env, extra_backends=(backend,)), spawner, target)


def capabilities(app: ReaApp) -> dict[Capability, bool]:
    listing = asyncio.run(app.router.call("rea_capabilities", "s1", "{}"))
    assert isinstance(listing, CapabilityListing)
    return {e.capability: e.enabled for e in listing.entries}


# --------------------------------------------------------------------------- #
# The container command
# --------------------------------------------------------------------------- #


def triage_argv() -> tuple[str, ...]:
    return build_triage_argv(
        podman="podman", image=IMAGE, name="rea-tr-0001",
        target=TargetFile(PurePosixPath("/data/t/packed.exe"), "packed.exe"), rules_dir=None,
        worker_dir=PurePosixPath("/repo/src/rea_mcp/triage_worker"), limits=TriageLimits(), windows=False,
    )


def test_the_triage_container_gets_every_lock() -> None:
    argv = triage_argv()
    assert argv[:4] == ("podman", "run", "--rm", "-i")
    for flag in ("--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
                 "--pull=never", "--user=65534:65534", "--memory=3g", "--memory-swap=3g", "--cpus=2",
                 "--pids-limit=256", "--env=TMPDIR=/run/tools", "--env=HOME=/tmp"):
        assert flag in argv, flag
    assert "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=256m" in argv
    # decision 5: the one exec-capable scratch folder, for capa and FLOSS to unpack themselves into
    assert "--tmpfs=/run/tools:rw,exec,nosuid,nodev,size=512m" in argv
    assert not any("/project" in a for a in argv)  # no Ghidra project here
    assert argv[argv.index(IMAGE) + 1:][:2] == ("python3", "-I")


def test_the_target_and_the_worker_are_mounted_read_only_and_cannot_be_run() -> None:
    volumes = [a for a in triage_argv() if a.startswith("--volume=")]
    assert volumes == [
        "--volume=/data/t/packed.exe:/target/packed.exe:ro,noexec,Z",
        "--volume=/repo/src/rea_mcp/triage_worker:/opt/rea/triage_worker:ro,noexec,Z",
    ]


def test_on_windows_the_rules_folder_is_mounted_read_only_and_cannot_be_run() -> None:
    argv = build_triage_argv(
        podman="podman", image=IMAGE, name="rea-tr-0001",
        target=TargetFile(PureWindowsPath("C:/data/packed.exe"), "packed.exe"),
        rules_dir=PureWindowsPath("C:/data/rules"), worker_dir=PureWindowsPath("C:/repo/triage_worker"),
        limits=TriageLimits(), windows=True,
    )
    volumes = [a for a in argv if a.startswith("--volume=")]
    assert volumes == [  # inside the podman machine VM; Windows drive mounts cannot be SELinux-relabelled
        "--volume=/mnt/c/data/packed.exe:/target/packed.exe:ro,noexec",
        "--volume=/mnt/c/data/rules:/rules:ro,noexec",
        "--volume=/mnt/c/repo/triage_worker:/opt/rea/triage_worker:ro,noexec",
    ]


# --------------------------------------------------------------------------- #
# Switching it on
# --------------------------------------------------------------------------- #


def test_triage_is_off_unless_the_operator_turns_the_sandbox_on(tmp_path: Path) -> None:
    app = build_app({"REA_ALLOWED_ROOTS": str(tmp_path)})
    enabled = capabilities(app)
    assert not any(enabled[c] for c in TRIAGE_CAPABILITIES)
    assert load_config({"REA_ALLOWED_ROOTS": str(tmp_path), "REA_GHIDRA_HEADLESS": "on"}).triage is not None


def test_the_rules_folder_must_be_an_absolute_existing_folder(tmp_path: Path) -> None:
    base = {"REA_ALLOWED_ROOTS": str(tmp_path), "REA_GHIDRA_HEADLESS": "on"}
    for bad in ("relative/rules", str(tmp_path / "missing")):
        with pytest.raises(ConfigError, match="REA_YARA_RULES"):
            load_config({**base, "REA_YARA_RULES": bad})
    config = load_config({**base, "REA_YARA_RULES": str(tmp_path), "REA_YARA_MAX_FILES": "10", "REA_YARA_MAX_MB": "2"})
    assert config.triage is not None and config.triage.rules_dir == tmp_path
    assert (config.triage.rules_max_files, config.triage.rules_max_bytes) == (10, 2_000_000)
    defaults = load_config(base).triage
    assert defaults is not None and (defaults.rules_max_files, defaults.rules_max_bytes) == (5_000, 50_000_000)


def test_yara_scan_stays_off_until_a_rules_folder_is_set(tmp_path: Path) -> None:
    without = make_rig(tmp_path / "a")
    enabled = capabilities(without.app)
    assert not enabled[Capability.YARA_SCAN]
    assert all(enabled[c] for c in TRIAGE_CAPABILITIES - {Capability.YARA_SCAN})
    (tmp_path / "rules").mkdir()
    assert capabilities(make_rig(tmp_path / "b", rules=tmp_path / "rules").app)[Capability.YARA_SCAN]


# --------------------------------------------------------------------------- #
# The six file checks
# --------------------------------------------------------------------------- #


def test_file_identify_names_the_packer_and_hashes_the_file(tmp_path: Path) -> None:
    rig = make_rig(tmp_path)
    records = rig.ok({"capability": "file_identify"})
    head = records[0]
    assert head["kind"] == "file" and head["size"] == 4096 and head["magic"] == "MZ (DOS/PE)"
    assert isinstance(head["sha256"], str) and len(head["sha256"]) == 64
    packers = [r for r in records if r.get("type") == "packer"]
    assert packers and packers[0]["name"] == "UPX" and "Packer: UPX" in str(packers[0]["string"])
    assert ("diec", "/target/packed.exe") in rig.spawner.tools.calls


def test_pe_elf_info_lists_header_sections_and_imports(tmp_path: Path) -> None:
    records = make_rig(tmp_path).ok({"capability": "pe_elf_info"})
    assert records[0]["kind"] == "header" and records[0]["format"] == "PE"
    assert {r["name"] for r in records if r["kind"] == "section"} == {"UPX0", "UPX1"}
    assert any(r["kind"] == "import" and r["name"] == "LoadLibraryA" for r in records)


def test_entropy_map_measures_each_window(tmp_path: Path) -> None:
    random_like = bytes(range(256)) * 16  # every byte value equally often: 8 bits per byte
    rig = make_rig(tmp_path, content=bytes(4096) + random_like)
    records = rig.ok({"capability": "entropy_map", "window": 4096})
    # whole file: byte 0 is 4,112 of 8,192 bytes, each other value 16 -> 4.982 bits per byte
    assert records[0] == {"kind": "file", "size": 8192, "window": 4096, "entropy": 4.982}
    assert [(r["offset"], r["entropy"]) for r in records[1:]] == [("0x0", 0.0), ("0x1000", 8.0)]


def test_entropy_map_widens_the_window_for_a_large_file(tmp_path: Path) -> None:
    rig = make_rig(tmp_path, content=bytes(4096 * 300))
    head = rig.ok({"capability": "entropy_map", "window": 256})[0]
    assert head["window"] == 512 and math.ceil(4096 * 300 / 512) <= 4096  # 4,800 windows of 256 would not fit


def test_capa_scan_lists_capabilities_without_library_rules(tmp_path: Path) -> None:
    records = make_rig(tmp_path).ok({"capability": "capa_scan"})
    assert [r["rule"] for r in records] == ["encrypt data using RC4 PRGA", "parse PE header"]
    rc4 = records[0]
    assert rc4["attack"] == ["T1027"] and rc4["matches"] == 2 and str(rc4["namespace"]).startswith("data-manipulation")


def test_floss_strings_pages_without_running_floss_again(tmp_path: Path) -> None:
    rig = make_rig(tmp_path)
    first = rig.call({"args": {"capability": "floss_strings", "input_path": str(rig.target), "limit": 50}})
    assert first.status == "ok" and len(first.fragments) == 50
    assert first.meta is not None and first.meta.next_cursor is not None
    second = rig.call({"args": {"capability": "floss_strings", "input_path": str(rig.target), "limit": 50,
                                "cursor": first.meta.next_cursor}})
    assert second.status == "ok"
    kinds = [json.loads(f.text)["kind"] for f in second.fragments]
    assert kinds[-2:] == ["stack", "decoded"]
    assert len(rig.spawner.argvs) == 1  # the second page came from the server's cache
    assert ("floss", "/target/packed.exe", "6", "static", "stack", "tight", "decoded") in rig.spawner.tools.calls


def test_floss_strings_passes_the_chosen_kinds_and_length(tmp_path: Path) -> None:
    rig = make_rig(tmp_path)
    rig.ok({"capability": "floss_strings", "kinds": ["decoded", "stack"], "min_length": 8})
    assert ("floss", "/target/packed.exe", "8", "stack", "decoded") in rig.spawner.tools.calls


def test_yara_scan_matches_with_the_rules_folder_and_its_limits(tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    rig = make_rig(tmp_path / "r", rules=rules)
    records = rig.ok({"capability": "yara_scan"})
    assert records[0]["rule"] == "upx_stub" and records[0]["tags"] == ["packer"]
    assert ("yara", "/target/packed.exe", "5000", "50000000") in rig.spawner.tools.calls
    assert any(a.startswith("--volume=") and ":/rules:ro,noexec" in a for a in rig.spawner.argvs[0])


def test_a_changed_file_is_checked_again(tmp_path: Path) -> None:
    rig = make_rig(tmp_path)
    rig.ok({"capability": "file_identify"})
    rig.ok({"capability": "file_identify"})
    assert len(rig.spawner.argvs) == 1
    rig.target.write_bytes(b"MZ" + bytes(5000))
    os.utime(rig.target, ns=(1, 2))
    rig.ok({"capability": "file_identify"})
    assert len(rig.spawner.argvs) == 2


def test_every_container_is_stopped_after_its_one_request(tmp_path: Path) -> None:
    rig = make_rig(tmp_path)
    rig.ok({"capability": "capa_scan"})
    rig.ok({"capability": "pe_elf_info"})
    assert [len(w.requests) for w in rig.spawner.workers] == [1, 1]
    assert all(w.stopped for w in rig.spawner.workers)


# --------------------------------------------------------------------------- #
# Refusals
# --------------------------------------------------------------------------- #


def test_a_folder_or_a_path_outside_the_roots_is_refused(tmp_path: Path) -> None:
    rig = make_rig(tmp_path)
    folder = rig.call({"args": {"capability": "file_identify", "input_path": str(rig.target.parent)}})
    assert folder.error is not None and folder.error.category is ErrorCategory.DENIED_PATH
    outside = tmp_path / "elsewhere.exe"
    outside.write_bytes(b"MZ")
    refused = rig.call({"args": {"capability": "file_identify", "input_path": str(outside)}})
    assert refused.error is not None and refused.error.category is ErrorCategory.DENIED_PATH
    assert rig.spawner.argvs == []


@pytest.mark.parametrize("reply", [b"not json\n", b'{"id": 2, "ok": true, "records": []}\n',
                                   b'{"id": 1, "ok": true, "records": [], "extra": 1}\n'])
def test_bad_replies_from_the_container_are_refused(tmp_path: Path, reply: bytes) -> None:
    rig = make_rig(tmp_path)
    rig.spawner.tamper = reply
    response = rig.call({"args": {"capability": "file_identify", "input_path": str(rig.target)}})
    assert response.error is not None and response.error.category is ErrorCategory.BACKEND_ERROR
    assert rig.spawner.workers[0].stopped


def test_a_tool_failure_comes_back_as_a_backend_error(tmp_path: Path) -> None:
    rig = make_rig(tmp_path)
    rig.spawner.tamper = b'{"id": 1, "ok": false, "kind": "error", "error": "capa failed: file appears packed"}\n'
    response = rig.call({"args": {"capability": "capa_scan", "input_path": str(rig.target)}})
    assert response.error is not None and "appears packed" in response.error.message


def test_the_router_waits_longer_than_the_sandbox(tmp_path: Path) -> None:
    backend = TriageBackend(TriageSettings(), environ={}, podman_path="podman")
    assert backend.kind is BackendKind.TRIAGE
    assert backend.timeout_for(Capability.CAPA_SCAN) > TriageLimits().call_timeout_s


# --------------------------------------------------------------------------- #
# G6: the server process never opens a target
# --------------------------------------------------------------------------- #


_OPENED: list[str] = []


def _record_open(event: str, args: tuple[object, ...]) -> None:
    if event == "open" and args and isinstance(args[0], (str, bytes, Path)):
        _OPENED.append(str(args[0]))


sys.addaudithook(_record_open)  # audit hooks cannot be removed; this one only appends to a list


@pytest.fixture
def opened() -> Iterator[list[str]]:
    _OPENED.clear()
    yield _OPENED
    _OPENED.clear()


def test_the_server_never_opens_a_target_for_any_triage_check(tmp_path: Path, opened: list[str]) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    rig = make_rig(tmp_path / "r", rules=rules)
    opened.clear()  # from here on, only the server runs
    for capability in sorted(TRIAGE_CAPABILITIES):
        rig.ok({"capability": capability.value})
    targets = {str(rig.target), str(rig.target.resolve())}
    assert not [path for path in opened if path in targets]
    assert len(rig.spawner.argvs) == len(TRIAGE_CAPABILITIES)


# --------------------------------------------------------------------------- #
# signature_match: the library functions Ghidra's FunctionID recognised (headless Ghidra)
# --------------------------------------------------------------------------- #


def test_signature_match_lists_only_the_functions_function_id_named(tmp_path: Path) -> None:
    from test_phase9_headless import make_rig as headless_rig
    from test_phase9_headless import open_target

    rig = headless_rig(tmp_path)
    db = str(open_target(rig)[0]["database"])
    first = rig.ok("rea_query", {"database": db, "args": {"capability": "signature_match", "limit": 1}})
    assert [json.loads(f.text) for f in first.fragments] == [
        {"name": "_onexit", "address": "0x140000f00", "match": "Library Function - Single Match"},
    ]
    assert first.meta is not None and first.meta.next_cursor is not None
    rest = rig.ok("rea_query", {"database": db, "args": {
        "capability": "signature_match", "limit": 1, "cursor": first.meta.next_cursor}})
    assert [json.loads(f.text)["name"] for f in rest.fragments] == ["atexit"]


# --------------------------------------------------------------------------- #
# The sixth playbook: the first five minutes on an unknown file
# --------------------------------------------------------------------------- #


def test_the_first_five_minutes_playbook_starts_with_triage_before_any_database() -> None:
    from rea_mcp.registry.prompts import render_prompt

    text = render_prompt("first-five-minutes", {"target": "C:/samples/unknown.bin"})
    procedure = text.split("## Procedure", 1)[1]
    order = [procedure.index(f"`{c}`") for c in ("file_identify", "pe_elf_info", "entropy_map", "open_database")]
    assert order == sorted(order)  # identify, read the headers and entropy, and only then open it in Ghidra
    for capability in TRIAGE_CAPABILITIES | {Capability.SIGNATURE_MATCH}:
        assert f"`{capability.value}`" in procedure, capability
    assert "packed_or_encrypted" in procedure
