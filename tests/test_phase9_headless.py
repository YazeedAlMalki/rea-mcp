"""Phase 9: headless Ghidra in the Podman sandbox, through the real router, with Ghidra played by ``ghidra_fakes``."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import sys
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath

import pytest

from ghidra_fakes import InProcessSpawner, LocalRootlessMachine
from platform_support import dir_link, file_symlink
from rea_mcp.adapters.ghidra_headless import (
    DEADLINE_MARGIN_S,
    GhidraHeadlessBackend,
    HeadlessLimits,
    HeadlessSettings,
    PodmanWorkerSpawner,
    SettingsError,
    TargetFile,
    build_worker_argv,
    select_targets,
)
from rea_mcp.core.fsafe import is_private
from rea_mcp.core.models import BackendKind, Capability, CapabilityListing, ErrorCategory, ToolResponse
from rea_mcp.core.router import BackendError, RefusedError, SandboxUnavailableError, ToolName
from rea_mcp.ghidra_worker import BATCH_FILES_CEILING
from rea_mcp.ghidra_worker.handler import parse_byte_pattern
from rea_mcp.server import ReaApp, build_app, load_config

ROOT = Path(__file__).resolve().parent.parent


# --------------------------------------------------------------------------- #
# Harness
# --------------------------------------------------------------------------- #


@dataclass
class Rig:
    app: ReaApp
    backend: GhidraHeadlessBackend
    spawner: InProcessSpawner
    target: Path
    out: Path
    audit: Path

    def call(self, tool: ToolName, body: dict[str, object]) -> ToolResponse:
        outcome: ToolResponse | CapabilityListing = asyncio.run(self.app.router.call(tool, "s1", json.dumps(body)))
        assert isinstance(outcome, ToolResponse)
        return outcome

    def ok(self, tool: ToolName, body: dict[str, object]) -> ToolResponse:
        response = self.call(tool, body)
        assert response.status == "ok", response.error
        return response

    def texts(self, tool: ToolName, body: dict[str, object]) -> list[str]:
        return [f.text for f in self.ok(tool, body).fragments]


def make_rig(tmp_path: Path, *, env: dict[str, str] | None = None, settings: HeadlessSettings | None = None) -> Rig:
    roots = tmp_path / "targets"
    roots.mkdir()
    target = roots / "crackme.exe"
    target.write_bytes(b"MZ" + bytes(1000))
    out = tmp_path / "exports"
    audit = tmp_path / "audit.log"
    base_env = {"REA_ALLOWED_ROOTS": str(roots), "REA_AUTO_GRANT_MUTATE": "1", "REA_AUDIT_LOG": str(audit)}
    base_env.update(env or {})
    spawner = InProcessSpawner(str(tmp_path / "container-project"))
    (tmp_path / "container-project").mkdir()
    backend = GhidraHeadlessBackend(
        settings or HeadlessSettings(output_dir=out), environ={}, podman_path="podman", spawner=spawner,
        launcher=LocalRootlessMachine(), image_check=lambda podman: [],
        windows=sys.platform == "win32", geteuid=lambda: 1000,
    )
    app = ReaApp(load_config(base_env), base_env, extra_backends=(backend,))
    return Rig(app, backend, spawner, target, out, audit)


def open_target(rig: Rig, path: Path | None = None) -> list[dict[str, object]]:
    response = rig.ok("rea_mutate", {"args": {"capability": "open_database", "input_path": str(path or rig.target)}})
    return [json.loads(f.text) for f in response.fragments]


UNLOCKED = {
    "REA_PRIVILEGED_OVERRIDE": "enable-dangerous-ops",
    "REA_PRIVILEGED_ALLOW": "patch_bytes,patch_asm,save_database",
}


# --------------------------------------------------------------------------- #
# The container command
# --------------------------------------------------------------------------- #


def argv_for(windows: bool = False) -> tuple[str, ...]:
    return build_worker_argv(
        podman="podman", image="localhost/rea-ghidra:12.1.4", name="rea-gh-0001",
        targets=(TargetFile(PurePosixPath("/data/t/crackme.exe"), "crackme.exe"),),
        worker_dir=PurePosixPath("/repo/src/rea_mcp/ghidra_worker"), limits=HeadlessLimits(), windows=windows,
    )


def test_the_container_gets_every_sandbox_flag() -> None:
    argv = argv_for()
    for flag in (
        "--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pull=never",
        "--user=65534:65534", "--memory=3g", "--memory-swap=3g", "--cpus=2", "--pids-limit=512", "--rm", "-i",
    ):
        assert flag in argv, flag
    assert "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=256m" in argv
    assert "--tmpfs=/project:rw,noexec,nosuid,nodev,size=1g" in argv
    assert argv[argv.index("localhost/rea-ghidra:12.1.4") + 1:][:2] == ("python3", "-I")


def test_every_host_mount_is_read_only_and_nothing_else_is_shared() -> None:
    argv = argv_for()
    volumes = [a for a in argv if a.startswith(("--volume=", "-v", "--mount"))]
    assert volumes == [
        "--volume=/data/t/crackme.exe:/target/crackme.exe:ro,Z",
        "--volume=/repo/src/rea_mcp/ghidra_worker:/opt/rea/ghidra_worker:ro,Z",
    ]
    for forbidden in ("--privileged", "--network=host", "--net=", "-p", "--publish", "--add-host", "--device", "--env-file"):
        assert not any(a == forbidden or a.startswith(forbidden + "=") for a in argv), forbidden


def test_windows_mounts_use_the_machine_path_without_relabelling() -> None:
    argv = build_worker_argv(
        podman="podman", image="img", name="n", targets=(TargetFile(PureWindowsPath(r"C:\Users\me\t\a b.exe"), "a b.exe"),),
        worker_dir=PureWindowsPath(r"C:\repo\src\rea_mcp\ghidra_worker"), limits=HeadlessLimits(), windows=True,
    )
    assert "--volume=/mnt/c/Users/me/t/a b.exe:/target/a b.exe:ro" in argv
    assert "--volume=/mnt/c/repo/src/rea_mcp/ghidra_worker:/opt/rea/ghidra_worker:ro" in argv
    with pytest.raises(SandboxUnavailableError):  # a network share never reaches the VM
        build_worker_argv(
            podman="podman", image="img", name="n", targets=(TargetFile(PureWindowsPath(r"\\server\share\a.exe"), "a.exe"),),
            worker_dir=PureWindowsPath(r"C:\repo"), limits=HeadlessLimits(), windows=True,
        )


# --------------------------------------------------------------------------- #
# Off by default, and fail closed
# --------------------------------------------------------------------------- #


def test_headless_ghidra_is_off_unless_the_operator_turns_it_on(tmp_path: Path) -> None:
    app = build_app({})
    assert BackendKind.GHIDRA_HEADLESS not in app.router._backends
    with pytest.raises(SettingsError):
        HeadlessSettings.from_environ({"REA_GHIDRA_HEADLESS": "maybe"})
    on = build_app({"REA_GHIDRA_HEADLESS": "on", "REA_GHIDRA_OUTPUT_DIR": str(tmp_path)})
    assert BackendKind.GHIDRA_HEADLESS in on.router._backends


def test_a_missing_or_foreign_image_offers_nothing(tmp_path: Path) -> None:
    backend = GhidraHeadlessBackend(
        HeadlessSettings(output_dir=tmp_path), environ={}, podman_path="podman", spawner=InProcessSpawner(str(tmp_path)),
        image_check=lambda podman: ["image label io.rea-mcp.ghidra.sha256 is '1111', expected 'dd...'"],
        windows=False, geteuid=lambda: 1000,
    )
    asyncio.run(backend.start())
    assert not any(backend.supports(c) for c in Capability)
    assert "io.rea-mcp.ghidra.sha256" in backend.diagnostics()[0]


def test_root_is_refused(tmp_path: Path) -> None:
    backend = GhidraHeadlessBackend(
        HeadlessSettings(output_dir=tmp_path), environ={}, podman_path="podman", spawner=InProcessSpawner(str(tmp_path)),
        image_check=lambda podman: [], windows=False, geteuid=lambda: 0,
    )
    asyncio.run(backend.start())
    assert backend.diagnostics() == ("refusing to run as root: rootless podman is required",)


def test_new_edit_and_patch_capabilities_are_listed_with_their_gates(tmp_path: Path) -> None:
    rig = make_rig(tmp_path)
    asyncio.run(rig.app.router.start())
    entries = {e.capability.value: e for e in rig.app.router.capabilities().entries}
    for name in ("define_function", "define_code", "undefine", "declare_stack_var", "delete_stack_var",
                 "add_bookmark", "declare_type"):
        assert entries[name].reason == "requires per-session approval", name
    for name in ("patch_bytes", "patch_asm", "save_database"):
        assert not entries[name].enabled, name
        assert entries[name].reason.startswith("hard-disabled"), name
    for name in ("write_memory", "debugger_control"):
        assert not entries[name].enabled


# --------------------------------------------------------------------------- #
# Reads and edits through the router
# --------------------------------------------------------------------------- #


def test_open_then_read_list_and_decompile(tmp_path: Path) -> None:
    rig = make_rig(tmp_path)
    [program] = open_target(rig)
    assert program["database"] and str(program["database"]).startswith("gh-") and program["name"] == "crackme.exe"
    assert rig.spawner.sessions[0].analyzed is True
    [mount] = [a for a in rig.spawner.argvs[0] if a.startswith("--volume=") and "/target/" in a]
    assert mount.endswith(":/target/crackme.exe:ro") or mount.endswith(":/target/crackme.exe:ro,Z")

    functions = rig.ok("rea_query", {"args": {"capability": "list_functions", "limit": 2}})
    assert [f.label for f in functions.fragments] == ["main", "helper"] and functions.meta is not None
    assert functions.meta.next_cursor is not None
    rest = rig.ok("rea_query", {"args": {"capability": "list_functions", "limit": 2, "cursor": functions.meta.next_cursor}})
    assert [f.label for f in rest.fragments] == ["check_key"]

    [code] = rig.texts("rea_query", {"args": {"capability": "decompile", "name": "check_key"}})
    assert code.startswith("int check_key(void)")
    assert rig.texts("rea_query", {"args": {"capability": "get_bytes", "address": "0x140001000", "size": 4}}) == ["554889e5"]
    found = rig.texts("rea_query", {"args": {"capability": "find_bytes", "pattern": "55 48 ?? e5"}})
    assert json.loads(found[0])["address"] == "0x140001000"
    for capability in ("disasm", "xrefs_to", "xrefs_from", "callees", "basic_blocks", "stack_frame", "function_info"):
        assert rig.texts("rea_query", {"args": {"capability": capability, "address": "0x140001010"}}), capability
    assert rig.texts("rea_query", {"args": {"capability": "callgraph", "roots": ["0x140001000"]}})
    assert rig.texts("rea_query", {"args": {"capability": "read_struct", "name": "Header"}})
    listed = rig.texts("rea_query", {"args": {"capability": "list_databases"}})
    assert json.loads(listed[0])["database"] == program["database"]


def test_edits_change_the_project_and_close_never_saves(tmp_path: Path) -> None:
    rig = make_rig(tmp_path)
    [program] = open_target(rig)
    rig.ok("rea_mutate", {"args": {"capability": "rename_symbol", "address": "0x140001080", "new_name": "verify_serial"}})
    rig.ok("rea_mutate", {"args": {"capability": "set_comment", "address": "0x140001080", "comment": "checks the key", "kind": "decompiler"}})
    [code] = rig.texts("rea_query", {"args": {"capability": "decompile", "address": "0x140001080"}})
    assert "verify_serial" in code and "checks the key" in code
    for args in (
        {"capability": "define_function", "start": "0x140001100"},
        {"capability": "define_code", "address": "0x140001100"},
        {"capability": "undefine", "address": "0x140001100", "size": 4},
        {"capability": "declare_type", "declaration": "struct Header { int magic; };"},
        {"capability": "set_type", "address": "0x140001200", "declaration": "Header"},
        {"capability": "add_bookmark", "address": "0x140001000", "note": "entry"},
        {"capability": "declare_stack_var", "function_address": "0x140001000", "frame_offset": -8, "name": "key", "declaration": "int"},
        {"capability": "delete_stack_var", "function_address": "0x140001000", "name": "key"},
        {"capability": "rename_variable", "function_address": "0x140001000", "old_name": "local_10", "new_name": "count"},
    ):
        rig.ok("rea_mutate", {"args": args})
    closed = rig.texts("rea_mutate", {"database": program["database"], "args": {"capability": "close_database"}})
    assert "nothing was saved" in closed[0]
    assert rig.spawner.sessions[0].closed and rig.spawner.workers[0].stopped
    assert rig.call("rea_query", {"args": {"capability": "list_functions"}}).error is not None


def test_worker_errors_come_back_as_typed_errors(tmp_path: Path) -> None:
    rig = make_rig(tmp_path)
    open_target(rig)
    missing = rig.call("rea_query", {"args": {"capability": "decompile", "name": "nope"}})
    assert missing.error is not None and missing.error.category is ErrorCategory.NOT_FOUND
    bad = rig.call("rea_mutate", {"args": {"capability": "declare_type", "declaration": "garbage"}})
    assert bad.error is not None and bad.error.category is ErrorCategory.BACKEND_ERROR
    unknown = rig.call("rea_query", {"database": "gh-00000000", "args": {"capability": "list_functions"}})
    assert unknown.error is not None and unknown.error.category is ErrorCategory.NOT_FOUND


def test_queries_before_open_or_with_two_open_say_what_to_do(tmp_path: Path) -> None:
    rig = make_rig(tmp_path)
    first = rig.call("rea_query", {"args": {"capability": "list_functions"}})
    assert first.error is not None and "open_database" in first.error.message
    open_target(rig)
    open_target(rig)
    both = rig.call("rea_query", {"args": {"capability": "list_functions"}})
    assert both.error is not None and "list_databases" in both.error.message


# --------------------------------------------------------------------------- #
# The worker is untrusted: malformed, mismatched or oversized replies are refused
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("reply", [
    b"not json\n",
    b'{"id": 999, "ok": true, "text": "x"}\n',
    b'{"id": 3, "ok": true, "text": "x", "extra": 1}\n',
    b'{"id": 3, "ok": "yes"}\n',
])
def test_bad_replies_from_the_container_are_refused(tmp_path: Path, reply: bytes) -> None:
    rig = make_rig(tmp_path)
    open_target(rig)
    rig.spawner.workers[0].tamper = reply
    response = rig.call("rea_query", {"args": {"capability": "list_functions"}})
    assert response.error is not None and response.error.category is ErrorCategory.BACKEND_ERROR
    # the pipe can no longer be trusted to line up: the sandbox is stopped and the database closed
    assert rig.spawner.workers[0].stopped
    later = rig.call("rea_query", {"args": {"capability": "list_functions"}})
    assert later.error is not None and later.error.category is not ErrorCategory.BACKEND_ERROR


SLOW_ECHO = "import sys, time\nfor line in sys.stdin:\n    time.sleep(1.5)\n    sys.stdout.write(line)\n    sys.stdout.flush()\n"


def test_a_request_cancelled_from_outside_stops_the_sandbox_so_no_late_reply_is_read() -> None:
    # The router's own deadline cancels the request; the late reply must never answer the next request.
    async def scenario() -> None:
        env = {k: v for k, v in os.environ.items() if k.upper() in {"SYSTEMROOT", "PATH", "TEMP", "TMP"}}
        worker = await PodmanWorkerSpawner(1 << 20).spawn([sys.executable, "-I", "-c", SLOW_ECHO], env)
        with pytest.raises(TimeoutError):
            async with asyncio.timeout(0.3):
                await worker.request(b"first\n", 30)
        with pytest.raises(BackendError):
            await worker.request(b"second\n", 30)
        await worker.stop()

    asyncio.run(scenario())


def test_the_routers_deadline_leaves_room_for_the_sandboxs_own(tmp_path: Path) -> None:
    rig = make_rig(tmp_path)
    limits = HeadlessLimits()
    assert rig.backend.timeout_for(Capability.DECOMPILE) > limits.call_timeout_s
    assert rig.backend.timeout_for(Capability.OPEN_DATABASE) > limits.open_timeout_s
    # a save is several chunked calls, so it gets the long deadline
    assert rig.backend.timeout_for(Capability.SAVE_DATABASE) > limits.open_timeout_s


def test_a_changed_original_closes_the_database(tmp_path: Path) -> None:
    rig = make_rig(tmp_path)
    open_target(rig)
    rig.spawner.originals.hashes["/target/crackme.exe"] = "b" * 64
    response = rig.call("rea_mutate", {"args": {"capability": "rename_symbol", "address": "0x140001000", "new_name": "x"}})
    assert response.error is not None and "original file changed" in response.error.message
    assert rig.spawner.workers[0].stopped


def test_byte_patterns_are_parsed_strictly() -> None:
    assert parse_byte_pattern("4D 5a ?? 00") == (b"\x4d\x5a\x00\x00", b"\xff\xff\x00\xff")
    for bad in ("", "4", "4D5A", "?? ??", "ZZ"):
        with pytest.raises(Exception):
            parse_byte_pattern(bad)


# --------------------------------------------------------------------------- #
# Privileged: off and audited by default; when allowed, only a new copy is written
# --------------------------------------------------------------------------- #


def test_patch_bytes_is_refused_and_audited_without_the_allow_list(tmp_path: Path) -> None:
    rig = make_rig(tmp_path)
    open_target(rig)
    response = rig.call("rea_privileged", {"args": {
        "capability": "patch_bytes", "address": "0x140001000", "data": "90", "justification": "skip the key check"}})
    assert response.error is not None and response.error.category is ErrorCategory.DENIED_OVERRIDE
    audit = rig.audit.read_text(encoding="utf-8")
    assert "patch_bytes" in audit and "denied_override" in audit
    assert not rig.spawner.sessions[0].programs[0].patched


def test_allowed_patch_and_save_write_a_new_copy_and_leave_the_original(tmp_path: Path) -> None:
    rig = make_rig(tmp_path, env=UNLOCKED)
    before = hashlib.sha256(rig.target.read_bytes()).hexdigest()
    open_target(rig)
    rig.ok("rea_privileged", {"args": {
        "capability": "patch_bytes", "address": "0x140001000", "data": "9090", "justification": "skip the key check"}})
    rig.ok("rea_privileged", {"args": {
        "capability": "patch_asm", "address": "0x140001002", "asm": "NOP", "justification": "skip the key check"}})
    refused = rig.call("rea_privileged", {"args": {
        "capability": "save_database", "path": str(rig.target), "justification": "write over the original"}})
    assert refused.error is not None and refused.error.category is ErrorCategory.UNSUPPORTED_CAPABILITY
    [saved] = rig.texts("rea_privileged", {"args": {"capability": "save_database", "justification": "keep the patched copy"}})
    body = json.loads(saved)
    copy = Path(str(body["saved_copy"]))
    assert copy.parent == rig.out and copy.read_bytes().startswith(b"MZ-copy-\x90\x90\x90")
    assert body["sha256"] == hashlib.sha256(copy.read_bytes()).hexdigest()
    assert is_private(copy)  # a patched target can hold secrets: owner-only, like the server's other private files
    rig.ok("rea_privileged", {"args": {"capability": "save_database", "justification": "keep the patched copy"}})
    assert len(list(rig.out.iterdir())) == 2  # a second save is a second new file
    assert hashlib.sha256(rig.target.read_bytes()).hexdigest() == before
    assert "save_database" in rig.audit.read_text(encoding="utf-8")


# --------------------------------------------------------------------------- #
# Batch
# --------------------------------------------------------------------------- #


def batch_folder(tmp_path: Path) -> Path:
    folder = tmp_path / "targets" / "app"
    folder.mkdir(parents=True)
    for name in ("app.exe", "core.dll", "net.dll", "ui.dll"):
        (folder / name).write_bytes(b"MZ" + name.encode())
    (folder / ".hidden.dll").write_bytes(b"MZ")
    (folder / "plugins").mkdir()
    return folder


def test_a_folder_opens_the_exe_and_its_dlls_in_one_call(tmp_path: Path) -> None:
    rig = make_rig(tmp_path)
    folder = batch_folder(tmp_path)
    opened = open_target(rig, folder)
    programs = [p for p in opened if "database" in p]
    assert [p["name"] for p in programs] == ["app.exe", "core.dll", "net.dll", "ui.dll"]
    base = str(programs[0]["database"])
    assert [p["database"] for p in programs] == [base, f"{base}:1", f"{base}:2", f"{base}:3"]
    skipped = [p for p in opened if "skipped" in p][0]["skipped"]
    assert isinstance(skipped, list)
    assert {s["name"] for s in skipped} == {".hidden.dll", "plugins"}
    mounts = [a for a in rig.spawner.argvs[0] if "/target/" in a]
    assert len(mounts) == 4 and not any("hidden" in m for m in mounts)
    dll = rig.ok("rea_query", {"database": f"{base}:2", "args": {"capability": "list_functions"}})
    assert dll.fragments


def test_a_linked_folder_inside_a_batch_is_skipped(tmp_path: Path) -> None:
    folder = batch_folder(tmp_path)
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (outside / "secret.dll").write_bytes(b"MZ")
    dir_link(folder / "linked", outside)  # a symlink, or a junction where symlinks need privileges
    selection = select_targets(folder, HeadlessSettings(output_dir=tmp_path))
    assert ("linked", "link") in selection.skipped
    assert [f.name for f in selection.files] == ["app.exe", "core.dll", "net.dll", "ui.dll"]


def test_a_linked_file_inside_a_batch_is_skipped(tmp_path: Path) -> None:
    folder = batch_folder(tmp_path)
    outside = tmp_path / "secret.bin"
    outside.write_bytes(b"x")
    file_symlink(folder / "link.dll", outside)  # skipped only on an unprivileged Windows account
    selection = select_targets(folder, HeadlessSettings(output_dir=tmp_path))
    assert ("link.dll", "link") in selection.skipped


@pytest.mark.parametrize(("settings", "word"), [
    (lambda out: HeadlessSettings(output_dir=out, batch_max_files=3), "4 files, the limit is 3"),
    (lambda out: HeadlessSettings(output_dir=out, batch_max_bytes=10), "MB, the limit is 0 MB"),
])
def test_a_batch_over_a_limit_is_refused_before_any_container_starts(
    tmp_path: Path, settings: Callable[[Path], HeadlessSettings], word: str
) -> None:
    rig = make_rig(tmp_path, settings=settings(tmp_path / "exports"))
    response = rig.call("rea_mutate", {"args": {"capability": "open_database", "input_path": str(batch_folder(tmp_path))}})
    assert response.error is not None and word in response.error.message
    assert rig.spawner.argvs == []


def test_a_batch_at_the_highest_configurable_limit_opens(tmp_path: Path) -> None:
    rig = make_rig(tmp_path, settings=HeadlessSettings(output_dir=tmp_path / "exports", batch_max_files=BATCH_FILES_CEILING))
    folder = rig.target.parent / "big"
    folder.mkdir()
    (folder / "app.exe").write_bytes(b"MZ" + bytes(100))
    for i in range(1, BATCH_FILES_CEILING):
        (folder / f"m{i:04}.dll").write_bytes(b"MZ" + bytes(10))
    opened = [p for p in open_target(rig, folder) if "database" in p]
    assert opened[0]["name"] == "app.exe"
    assert len([a for a in rig.spawner.argvs[0] if "/target/" in a]) == BATCH_FILES_CEILING
    last = f"{opened[0]['database']}:{BATCH_FILES_CEILING - 1}"
    assert rig.ok("rea_query", {"database": last, "args": {"capability": "list_functions"}}).fragments
    over = {"REA_BATCH_MAX_FILES": str(BATCH_FILES_CEILING + 1)}
    with pytest.raises(SettingsError):
        HeadlessSettings.from_environ(over)


def test_batch_limits_come_from_the_config(tmp_path: Path) -> None:
    settings = HeadlessSettings.from_environ({"REA_BATCH_MAX_FILES": "7", "REA_BATCH_MAX_MB": "20"})
    assert (settings.batch_max_files, settings.batch_max_bytes) == (7, 20_000_000)
    defaults = HeadlessSettings.from_environ({})
    assert (defaults.batch_max_files, defaults.batch_max_bytes) == (50, 500_000_000)
    for bad in ({"REA_BATCH_MAX_FILES": "0"}, {"REA_BATCH_MAX_MB": "lots"}, {"REA_GHIDRA_OUTPUT_DIR": "relative"}):
        with pytest.raises(SettingsError):
            HeadlessSettings.from_environ(bad)


def test_other_backends_still_take_only_a_file(tmp_path: Path) -> None:
    from rea_mcp.adapters.base import semantic_args
    from rea_mcp.core.models import OpenDatabaseArgs
    from rea_mcp.core.router import UnsupportedOperationError
    with pytest.raises(UnsupportedOperationError):
        semantic_args(OpenDatabaseArgs(capability="open_database", input_path=str(tmp_path)), 0, tmp_path)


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


def test_the_server_never_opens_a_target_file(tmp_path: Path, opened: list[str]) -> None:
    rig = make_rig(tmp_path, env=UNLOCKED)
    folder = batch_folder(tmp_path)
    opened.clear()  # from here on, only the server runs
    open_target(rig)
    open_target(rig, folder)
    db = str(open_target(rig)[0]["database"])
    rig.ok("rea_query", {"database": db, "args": {"capability": "decompile", "address": "0x140001000"}})
    rig.ok("rea_mutate", {"database": db, "args": {"capability": "rename_symbol", "address": "0x140001000", "new_name": "m"}})
    rig.ok("rea_privileged", {"database": db, "args": {
        "capability": "patch_bytes", "address": "0x140001000", "data": "90", "justification": "skip the key check"}})
    rig.ok("rea_privileged", {"database": db, "args": {"capability": "save_database", "justification": "keep the copy"}})
    rig.ok("rea_mutate", {"database": db, "args": {"capability": "close_database"}})
    targets = {str(rig.target), str(rig.target.resolve()), *(str(p) for p in folder.iterdir()), *(str(p.resolve()) for p in folder.iterdir())}
    assert not [path for path in opened if path in targets]
    assert any(str(rig.out) in path for path in opened)  # the hook does see the server's own writes


def test_open_database_gets_the_backends_long_deadline(tmp_path: Path) -> None:
    rig = make_rig(tmp_path)
    assert rig.backend.timeout_for(Capability.OPEN_DATABASE) == 1_800.0 + DEADLINE_MARGIN_S
    asyncio.run(rig.app.router.start())
    rig.app.router._call_timeout = 0.000_001  # far too short for anything; open still succeeds on its own deadline
    assert open_target(rig)


def test_refused_error_reaches_the_caller_with_its_category() -> None:
    error = RefusedError(ErrorCategory.INVALID_REQUEST, "batch refused")
    assert error.category is ErrorCategory.INVALID_REQUEST
