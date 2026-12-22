"""Phase 14, task 4: progress reports and cancels, over the real MCP protocol (JSON-RPC, ``mode="legacy"`` of the SDK's
client; its default in-process mode skips JSON-RPC and delivers a cancel more gently than a real client's).

Podman is played by ``podman_fakes``; the same cancels against real containers are in ``test_phase14_contract.py``.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from collections.abc import Awaitable, Callable, Mapping
from pathlib import Path

import mcp_types as types
import pytest
from ghidra_fakes import LocalRootlessMachine
from managed_fakes import end_frame, file_frame
from mcp.client.client import Client
from podman_fakes import FakePodman, FakeProcess, install, never
from test_phase12_privileged import RecordingVBox
from test_phase12_privileged import Rig as VmRig

from rea_mcp.adapters import ghidra_headless, podman_runner
from rea_mcp.adapters.ghidra_headless import GhidraHeadlessBackend, HeadlessSettings
from rea_mcp.adapters.managed import ManagedBackend, ManagedSettings, PodmanStreamSpawner
from rea_mcp.adapters.podman_runner import PodmanScriptRunner, SubprocessLauncher
from rea_mcp.adapters.triage import TriageBackend, TriageSettings
from rea_mcp.adapters.vm import VBoxResult
from rea_mcp.core import progress
from rea_mcp.core.security import AuditLog
from rea_mcp.server import ReaApp, load_config

WHY = "look at how the sample decodes its config"
Body = Callable[[Client], Awaitable[None]]


@pytest.fixture(autouse=True)
def short_pauses(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(podman_runner, "REMOVE_PAUSES_S", (0.0, 0.1, 0.2))


def make_app(tmp_path: Path, **extra: str) -> ReaApp:
    """Every sandbox backend with its real spawner; only the checks of the machine and the image are played."""
    roots = tmp_path / "targets"
    roots.mkdir()
    (roots / "sample.exe").write_bytes(b"MZ" + bytes(1000))
    env = {
        "REA_ALLOWED_ROOTS": str(roots), "REA_AUTO_GRANT_MUTATE": "1", "REA_AUDIT_LOG": str(tmp_path / "audit.log"),
        "REA_PRIVILEGED_OVERRIDE": "enable-dangerous-ops", "REA_PRIVILEGED_ALLOW": "script_eval,debugger_control", **extra,
    }
    windows = sys.platform == "win32"
    machine = LocalRootlessMachine()
    app = ReaApp(load_config(env), env, extra_backends=(
        GhidraHeadlessBackend(
            HeadlessSettings(output_dir=tmp_path / "exports"), environ={}, podman_path="podman", launcher=machine,
            image_check=lambda podman: [], windows=windows, geteuid=lambda: 1000,
        ),
        TriageBackend(
            TriageSettings(), environ={}, podman_path="podman", launcher=machine, image_check=lambda podman: [],
            windows=windows, geteuid=lambda: 1000,
        ),
        ManagedBackend(
            ManagedSettings(extract_dir=roots / "extracted"), environ={}, podman_path="podman", launcher=machine,
            image_check=lambda podman: [], windows=windows, geteuid=lambda: 1000,
        ),
    ))
    runner = PodmanScriptRunner(podman_path="podman", environ={}, tmp_root=tmp_path, windows=windows, geteuid=lambda: 1000)
    runner._machine_checked = True
    app.router._runner = runner
    return app


def job(tmp_path: Path, capability: str) -> tuple[str, dict[str, object]]:
    tool = {"capa_scan": "rea_query", "dotnet_types": "rea_query", "script_eval": "rea_privileged"}.get(capability, "rea_mutate")
    if capability == "script_eval":
        return tool, {"args": {"capability": capability, "code": "print(1)", "justification": WHY}}
    return tool, {"args": {"capability": capability, "input_path": str(tmp_path / "targets" / "sample.exe")}}


def over_json_rpc(app: ReaApp, body: Body) -> None:
    async def go() -> None:
        async with Client(app.server, mode="legacy") as client:
            await body(client)

    asyncio.run(asyncio.wait_for(go(), 30))


async def cancel_when(client: Client, tool: str, arguments: dict[str, object], ready: Awaitable[None]) -> None:
    call = asyncio.create_task(client.call_tool(tool, arguments))
    await ready
    assert not call.done(), call.result()
    call.cancel()
    with pytest.raises(asyncio.CancelledError):
        await call


def ghidra(request: Mapping[str, object]) -> Mapping[str, object] | None:
    """A worker that opens at once and then never finishes a decompile."""
    if request["op"] == "hello":
        return {"text": "ready"}
    if request["op"] == "open":
        return {"records": [{"index": 0, "name": "sample.exe"}]}
    if request["op"] == "list_functions":
        return {"records": []}
    return None


# --------------------------------------------------------------------------- #
# Cancel: nothing is left behind
# --------------------------------------------------------------------------- #

JOBS = ["open_database", "capa_scan", "dotnet_types", "app_extract", "script_eval"]


@pytest.mark.parametrize("capability", JOBS)
@pytest.mark.parametrize("moment", ["podman is starting", "the container is being made", "the job is running"])
def test_a_cancelled_job_leaves_no_container(
    capability: str, moment: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    podman = install(monkeypatch, FakePodman(
        answer=never,
        program_delay=20.0 if moment == "podman is starting" else 0.0,
        create_delay=0.0 if moment == "the job is running" else 0.15,
    ))
    app = make_app(tmp_path)

    async def body(client: Client) -> None:
        ready = podman.until(lambda: bool(podman.containers if moment == "the job is running" else podman.started))
        await cancel_when(client, *job(tmp_path, capability), ready)
        await asyncio.sleep(0.8)
        assert len(podman.started) == 1 and podman.left == set()
        assert all(p.returncode is not None for p in podman.processes)  # and no podman program of ours
        await client.call_tool("rea_capabilities", {})  # the server is still there and answering

    over_json_rpc(app, body)
    extracted = tmp_path / "targets" / "extracted"
    assert not extracted.exists() or list(extracted.iterdir()) == []  # an extraction keeps no half-written folder
    assert list(tmp_path.glob("rea-sbx-*")) == []


def test_cancelling_a_call_on_an_open_database_stops_its_container_and_closes_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    podman = install(monkeypatch, FakePodman(answer=ghidra))
    app = make_app(tmp_path)

    async def body(client: Client) -> None:
        await client.call_tool(*job(tmp_path, "open_database"))
        assert len(podman.containers) == 1  # an open database keeps its container
        await client.call_tool("rea_query", {"args": {"capability": "list_functions"}})
        assert len(podman.containers) == 1
        running = podman.until(lambda: podman.asked[-1]["op"] == "decompile")
        await cancel_when(client, "rea_query", {"args": {"capability": "decompile", "address": "0x1000"}}, running)
        await asyncio.sleep(0.4)
        assert podman.containers == set()
        after = await client.call_tool("rea_query", {"args": {"capability": "list_functions"}})
        assert "no database is open" in json.dumps(after.structured_content)

    over_json_rpc(app, body)


def test_closing_a_database_removes_its_container(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    podman = install(monkeypatch, FakePodman(
        answer=lambda request: {"text": "closed"} if request["op"] == "close" else ghidra(request)
    ))
    app = make_app(tmp_path)

    async def body(client: Client) -> None:
        await client.call_tool(*job(tmp_path, "open_database"))
        assert len(podman.containers) == 1
        await client.call_tool("rea_mutate", {"args": {"capability": "close_database"}})
        assert podman.containers == set()

    over_json_rpc(app, body)


@pytest.mark.parametrize("busy", [False, True])
def test_when_the_client_goes_away_nothing_is_left(busy: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    podman = install(monkeypatch, FakePodman(answer=ghidra))
    app = make_app(tmp_path)
    seen: list[int] = []

    async def body(client: Client) -> None:
        await client.call_tool(*job(tmp_path, "open_database"))
        await client.call_tool(*job(tmp_path, "open_database"))
        calls: list[asyncio.Task[types.CallToolResult]] = []
        if busy:  # a job running in its own container as well
            calls.append(asyncio.create_task(client.call_tool(*job(tmp_path, "capa_scan"))))
            await podman.until(lambda: len(podman.containers) == 3)
        seen.append(len(podman.containers))
        for call in calls:
            call.add_done_callback(lambda done: done.cancelled() or done.exception())

    over_json_rpc(app, body)
    assert seen == [3 if busy else 2]
    assert podman.left == set()


@pytest.mark.parametrize("capability", JOBS)
def test_when_the_client_goes_away_while_a_container_starts_nothing_is_left(
    capability: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    podman = install(monkeypatch, FakePodman(create_delay=0.15))
    app = make_app(tmp_path)

    async def body(client: Client) -> None:
        call = asyncio.create_task(client.call_tool(*job(tmp_path, capability)))
        call.add_done_callback(lambda done: done.cancelled() or done.exception())
        await podman.until(lambda: bool(podman.started))

    over_json_rpc(app, body)
    assert len(podman.started) == 1 and podman.left == set()


@pytest.mark.parametrize("capability", JOBS)
def test_a_second_cancel_does_not_cut_the_clean_up_off(
    capability: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The router's deadline can fire just after the client's cancel, while the container is being removed."""
    podman = install(monkeypatch, FakePodman(create_delay=0.15, rm_delay=0.1))
    app = make_app(tmp_path)
    tool, arguments = job(tmp_path, capability)

    async def scenario() -> None:
        call = asyncio.create_task(app._run_call("rea_query" if tool == "rea_query" else (
            "rea_mutate" if tool == "rea_mutate" else "rea_privileged"), json.dumps(arguments)))
        await podman.until(lambda: bool(podman.started))
        (inner,) = app._calls
        call.cancel()
        for _ in range(4):
            await asyncio.sleep(0.06)
            inner.cancel()
        await asyncio.wait({inner}, timeout=5)
        assert inner.cancelled() and podman.left == set()

    asyncio.run(scenario())


def test_a_container_with_unread_output_is_stopped_and_removed(monkeypatch: pytest.MonkeyPatch) -> None:
    """A real program: asyncio reports its end only once its output is read, and a cancelled extraction reads no more."""
    removed: list[str] = []

    async def remove(podman: str, name: str, env: Mapping[str, str], *, may_still_appear: bool = False) -> None:
        removed.append(name)

    monkeypatch.setattr(ghidra_headless, "remove_container", remove)
    flood = "import sys; sys.stdout.buffer.write(bytes(5_000_000))"

    async def scenario() -> None:
        worker = await PodmanStreamSpawner().spawn([sys.executable, "-I", "-c", flood, "--name=rea-mg-1"], dict(os.environ))
        await worker.source.readexactly(10)
        await asyncio.sleep(0.5)  # the pipe and the reader's buffer are full now
        await asyncio.wait_for(worker.stop(), 10)

    asyncio.run(scenario())
    assert removed == ["rea-mg-1"]


def test_a_backend_that_fails_to_close_does_not_keep_the_others_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    podman = install(monkeypatch, FakePodman(answer=ghidra))
    app = make_app(tmp_path)

    async def broken() -> None:
        raise OSError("the pipe is gone")

    monkeypatch.setattr(next(b for b in app._backends if isinstance(b, TriageBackend)), "aclose", broken)
    app._backends = tuple(sorted(app._backends, key=lambda b: not isinstance(b, TriageBackend)))  # the broken one first

    async def body(client: Client) -> None:
        await client.call_tool(*job(tmp_path, "open_database"))
        assert len(podman.containers) == 1

    over_json_rpc(app, body)
    assert podman.left == set()


def test_a_cancelled_edit_is_closed_in_the_audit_log(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    podman = install(monkeypatch, FakePodman())
    app = make_app(tmp_path)

    async def body(client: Client) -> None:
        await cancel_when(client, *job(tmp_path, "script_eval"), podman.until(lambda: bool(podman.containers)))
        await asyncio.sleep(0.8)

    over_json_rpc(app, body)
    lines = (tmp_path / "audit.log").read_text(encoding="utf-8").splitlines()
    assert AuditLog.verify_chain(lines)
    last = json.loads(lines[-1])
    assert '"completed"' in lines[-1] and '"cancelled"' in lines[-1], last


def test_a_cancelled_command_does_not_keep_running() -> None:
    """The launcher behind script_eval, the disc builder and the checks: its program ends with the call."""
    processes: list[asyncio.subprocess.Process] = []
    real = asyncio.create_subprocess_exec

    async def scenario(monkeypatch: pytest.MonkeyPatch) -> None:
        async def spy(*argv: str, **options: int | Mapping[str, str]) -> asyncio.subprocess.Process:
            process = await real(argv[0], *argv[1:], stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            processes.append(process)
            return process

        monkeypatch.setattr(asyncio, "create_subprocess_exec", spy)
        running = asyncio.create_task(SubprocessLauncher().run(
            [sys.executable, "-I", "-c", "import time; time.sleep(30)"], env={}, timeout_s=60, max_output=100
        ))
        while not processes:
            await asyncio.sleep(0.02)
        await asyncio.sleep(0.1)
        running.cancel()
        with pytest.raises(asyncio.CancelledError):
            await running
        assert processes[0].returncode is not None

    with pytest.MonkeyPatch.context() as patch:
        asyncio.run(scenario(patch))


@pytest.mark.parametrize("capability", ["capa_scan", "dotnet_types", "app_extract", "script_eval"])
def test_podman_itself_ends_a_one_shot_container_if_the_server_is_killed(
    capability: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A killed server cleans up nothing, so the container carries its own time limit."""
    argvs: list[tuple[str, ...]] = []
    podman = FakePodman()

    async def spy(*argv: str, **options: object) -> FakeProcess:
        argvs.append(argv)
        return await podman.exec(*argv, **options)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", spy)
    app = make_app(tmp_path)

    async def body(client: Client) -> None:
        await cancel_when(client, *job(tmp_path, capability), podman.until(lambda: bool(podman.started)))

    over_json_rpc(app, body)
    limit = next(a for a in argvs[0] if a.startswith("--timeout="))
    assert 0 < int(limit.split("=")[1]) <= 3600


# --------------------------------------------------------------------------- #
# The VM
# --------------------------------------------------------------------------- #


def vm_app(rig: VmRig, tmp_path: Path) -> ReaApp:
    env = {
        "REA_ALLOWED_ROOTS": str(tmp_path), "REA_AUDIT_LOG": str(tmp_path / "audit.log"),
        "REA_PRIVILEGED_OVERRIDE": "enable-dangerous-ops", "REA_PRIVILEGED_ALLOW": "debugger_control",
    }
    return ReaApp(load_config(env), env, extra_backends=(rig.backend,))


def vm_start(rig: VmRig) -> tuple[str, dict[str, object]]:
    return "rea_privileged", {"args": {
        "capability": "debugger_control", "action": "start", "target": str(rig.target), "justification": WHY,
    }}


@pytest.mark.parametrize("step", ["snapshot", "startvm", "storageattach"])
def test_a_cancel_while_the_vm_starts_powers_it_off_with_an_empty_drive(
    step: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig = VmRig(tmp_path)
    reached = asyncio.Event()
    service: list[asyncio.Task[VBoxResult]] = []
    real = RecordingVBox.run

    async def slow(self: RecordingVBox, *args: str) -> VBoxResult:
        if args[0] == step and not reached.is_set():
            reached.set()

            async def later() -> VBoxResult:
                await asyncio.sleep(0.2)
                return await real(self, *args)

            service.append(asyncio.create_task(later()))  # VirtualBox finishes what it was asked, whoever still listens
            return await asyncio.shield(service[0])
        return await real(self, *args)

    monkeypatch.setattr(RecordingVBox, "run", slow)

    async def body(client: Client) -> None:
        async def ready() -> None:
            await reached.wait()

        await cancel_when(client, *vm_start(rig), ready())
        await asyncio.sleep(0.6)
        assert rig.vbox.values["VMState"] == '"poweroff"'
        assert rig.vbox.values['"SATA-1-0"'] == '"emptydrive"'
        assert not any(rig.scratch_base.glob("*"))

    over_json_rpc(vm_app(rig, tmp_path), body)


def test_a_cancel_while_the_session_ends_still_powers_the_vm_off(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = VmRig(tmp_path)
    asked = asyncio.Event()
    real = RecordingVBox.run

    async def slow(self: RecordingVBox, *args: str) -> VBoxResult:
        if args[0] == "showvminfo" and rig.agents and rig.agents[0].closed:  # "is it still on?", after the link was closed
            asked.set()
            await asyncio.sleep(0.2)
        return await real(self, *args)

    monkeypatch.setattr(RecordingVBox, "run", slow)

    async def body(client: Client) -> None:
        async def ready() -> None:
            await asked.wait()

        await client.call_tool(*vm_start(rig))
        assert rig.vbox.values["VMState"] == '"running"'
        leave: dict[str, object] = {"args": {"capability": "debugger_control", "action": "exit", "justification": WHY}}
        await cancel_when(client, "rea_privileged", leave, ready())
        await asyncio.sleep(0.6)
        assert rig.vbox.values["VMState"] == '"poweroff"'

    over_json_rpc(vm_app(rig, tmp_path), body)


# --------------------------------------------------------------------------- #
# Progress
# --------------------------------------------------------------------------- #


class Heard:
    def __init__(self) -> None:
        self.numbers: list[float] = []
        self.messages: list[str] = []

    async def __call__(self, progress: float, total: float | None, message: str | None) -> None:
        self.numbers.append(progress)
        self.messages.append(message or "")

    def said(self, *parts: str) -> bool:
        """Each part was reported, in this order; the numbers only ever go up (the protocol asks for that)."""
        assert self.numbers == sorted(set(self.numbers))
        at = -1
        for part in parts:
            at = next((i for i, m in enumerate(self.messages) if i > at and part in m), -2)
            if at == -2:
                return False
        return True


def test_opening_a_database_reports_each_stage_and_keeps_reporting(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(progress, "HEARTBEAT_S", 0.05)
    podman = install(monkeypatch, FakePodman(answer=lambda r: None if r["op"] == "open" else ghidra(r)))
    app, heard = make_app(tmp_path), Heard()

    async def body(client: Client) -> None:
        tool, arguments = job(tmp_path, "open_database")
        call = asyncio.create_task(client.call_tool(tool, arguments, progress_callback=heard))
        await podman.until(lambda: len(podman.asked) == 2)
        await podman.until(lambda: len(heard.messages) >= 5)
        podman.processes[0].stdout.feed_data(
            json.dumps({"id": 2, "ok": True, "records": [{"index": 0, "name": "sample.exe"}]}).encode() + b"\n"
        )
        await call
        count = len(heard.messages)
        await asyncio.sleep(0.2)
        assert len(heard.messages) == count  # nothing after the answer

    over_json_rpc(app, body)
    assert heard.said("starting the Ghidra sandbox", "reading and analysing", "reading and analysing the file (")
    assert "sample.exe" not in "".join(heard.messages)  # fixed words only, never a name from the input


def test_a_triage_run_reports_and_a_cached_one_does_not(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    install(monkeypatch, FakePodman(answer=lambda r: {"records": []}))
    app, first, second = make_app(tmp_path), Heard(), Heard()

    async def body(client: Client) -> None:
        tool, arguments = job(tmp_path, "capa_scan")
        await client.call_tool(tool, arguments, progress_callback=first)
        await client.call_tool(tool, arguments, progress_callback=second)
        await asyncio.sleep(0.1)

    over_json_rpc(app, body)
    assert first.said("capa_scan") and second.messages == []


def test_an_extraction_reports_how_many_files_it_has_written(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(progress, "HEARTBEAT_S", 0.05)
    podman = install(monkeypatch, FakePodman())
    app, heard = make_app(tmp_path), Heard()

    async def body(client: Client) -> None:
        tool, arguments = job(tmp_path, "app_extract")
        call = asyncio.create_task(client.call_tool(tool, arguments, progress_callback=heard))
        await podman.until(lambda: bool(podman.asked))
        out = podman.processes[0].stdout
        out.feed_data(file_frame("secret-name.js", b"1") + file_frame("b.js", b"2"))
        await podman.until(lambda: any("2 files" in m for m in heard.messages))
        out.feed_data(end_frame())
        assert (await call).is_error is False

    over_json_rpc(app, body)
    assert heard.said("app_extract", "2 files") and "secret-name" not in "".join(heard.messages)


def test_starting_the_vm_reports_each_stage(tmp_path: Path) -> None:
    rig, heard = VmRig(tmp_path), Heard()

    async def body(client: Client) -> None:
        tool, arguments = vm_start(rig)
        result = await client.call_tool(tool, arguments, progress_callback=heard)
        assert result.is_error is False, result.content

    over_json_rpc(vm_app(rig, tmp_path), body)
    assert heard.said("preparing the target disc", "starting the VM", "copying the target", "starting the target")


def test_a_client_that_did_not_ask_gets_no_progress_and_the_same_answer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    install(monkeypatch, FakePodman(answer=lambda r: {"records": [{"rule": "reads a file"}]}))
    app, heard = make_app(tmp_path), Heard()
    answers: list[object] = []
    sent: list[object] = []

    async def go() -> None:
        async def seen(message: object) -> None:
            sent.append(message)

        tool, arguments = job(tmp_path, "capa_scan")
        async with Client(app.server, mode="legacy", message_handler=seen) as client:
            answers.append((await client.call_tool(tool, arguments)).structured_content)
            await asyncio.sleep(0.1)
            assert not any("progress" in repr(m) for m in sent)
            answers.append((await client.call_tool(tool, arguments, progress_callback=heard)).structured_content)

    asyncio.run(asyncio.wait_for(go(), 30))
    data = [{k: v for k, v in a.items() if k != "meta"} for a in answers if isinstance(a, dict)]
    assert len(data) == 2 and data[0] == data[1] and "reads a file" in json.dumps(data[0])


def test_a_report_that_cannot_be_sent_never_fails_the_job() -> None:
    async def broken(number: float, total: float | None, message: str | None) -> None:
        raise ConnectionError("the client went away")

    async def scenario() -> str:
        with progress.reporting_to(broken):
            async with progress.stage("working"):
                return "done"

    assert asyncio.run(scenario()) == "done"

