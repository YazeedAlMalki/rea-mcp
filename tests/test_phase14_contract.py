"""Phase 14 contract tests: a real MCP client, the real server as its own process, and real containers or the real VM.

    $env:REA_GHIDRA_CONTRACT = "1"; pytest tests/test_phase14_contract.py -m ghidra -rs
    $env:REA_VM_CONTRACT = "1";     pytest tests/test_phase14_contract.py -m vm -rs

Podman needs the Windows hypervisor on and VirtualBox needs it off (docs/vm-setup.md), so the two never run together. With
the variable set, a test that cannot run fails instead of skipping. Only containers these tests started are looked at.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import sys
import time
from collections.abc import Awaitable, Callable
from pathlib import Path

import pytest
from mcp import StdioServerParameters
from mcp.client.client import Client
from test_phase12_contract import FIXTURE_EXE, VM_NAME, VBox, _hypervisor, _unavailable, vbox
from test_phase9_contract import _podman_path, _require_sandbox
from worker_fakes import asar

ROOT = Path(__file__).resolve().parent.parent
MANAGED = ROOT / "tests" / "fixtures" / "managed"
WHY = "phase 14 live contract test"
Body = Callable[[Client], Awaitable[None]]

__all__ = ["vbox"]  # the fixture, used by name


class Heard:
    def __init__(self) -> None:
        self.messages: list[str] = []

    async def __call__(self, progress: float, total: float | None, message: str | None) -> None:
        self.messages.append(message or "")

    async def until(self, part: str, within_s: float = 120) -> None:
        async with asyncio.timeout(within_s):
            while not any(part in m for m in self.messages):
                await asyncio.sleep(0.02)


def server(roots: Path, **extra: str) -> StdioServerParameters:
    env = {k: v for k, v in os.environ.items() if not k.startswith("REA_")}
    env |= {"PYTHONPATH": str(ROOT / "src"), "PATH": _podman_path(), "REA_ALLOWED_ROOTS": str(roots), **extra}
    return StdioServerParameters(command=sys.executable, args=["-m", "rea_mcp"], env=env)


def drive(parameters: StdioServerParameters, body: Body, within_s: float = 600) -> None:
    async def go() -> None:
        async with Client(parameters) as client:
            await body(client)

    asyncio.run(asyncio.wait_for(go(), within_s))


async def cancel(call: asyncio.Task[object]) -> None:
    assert not call.done(), "the call finished before it could be cancelled"
    call.cancel()
    with pytest.raises(asyncio.CancelledError):
        await call


# --------------------------------------------------------------------------- #
# Podman
# --------------------------------------------------------------------------- #

JOBS: dict[str, tuple[str, str]] = {  # capability -> tool, file
    "open_database": ("rea_mutate", "fixture.exe"),
    "capa_scan": ("rea_query", "fixture.exe"),
    "dotnet_types": ("rea_query", "Fixture.dll"),
    "dotnet_decompile": ("rea_mutate", "Fixture.dll"),
}


class Sandbox:
    def __init__(self, podman: str, roots: Path) -> None:
        self.podman = podman
        self.roots = roots
        self.before = self.names()

    def names(self) -> set[str]:
        done = subprocess.run([self.podman, "ps", "-a", "--format", "{{.Names}}"], capture_output=True, text=True,
                              timeout=60, check=True, env={**os.environ, "PATH": _podman_path()})
        return set(done.stdout.split())

    def ours(self) -> set[str]:
        """Containers of any state that appeared since the test began."""
        return self.names() - self.before

    async def gone(self, within_s: float) -> bool:
        """None left, and still none a moment later (one that was being made could appear late)."""
        deadline = time.monotonic() + within_s
        while time.monotonic() < deadline:
            if not await asyncio.to_thread(self.ours):
                await asyncio.sleep(3)
                return not await asyncio.to_thread(self.ours)
            await asyncio.sleep(0.5)
        return False

    async def running(self) -> None:
        async with asyncio.timeout(60):
            while not await asyncio.to_thread(self.ours):
                await asyncio.sleep(0.05)

    def job(self, capability: str) -> tuple[str, dict[str, object]]:
        tool, name = JOBS[capability]
        return tool, {"args": {"capability": capability, "input_path": str(self.roots / name)}}

    def server(self) -> StdioServerParameters:
        return server(self.roots, REA_GHIDRA_HEADLESS="on", REA_AUTO_GRANT_MUTATE="1",
                      REA_EXTRACT_DIR=str(self.roots / "extracted"))


@pytest.fixture
def sandbox(tmp_path: Path) -> Sandbox:
    podman = _require_sandbox()
    roots = tmp_path / "targets"
    roots.mkdir()
    shutil.copy2(FIXTURE_EXE, roots / "fixture.exe")
    shutil.copy2(MANAGED / "dotnet" / "Fixture.dll", roots / "Fixture.dll")
    return Sandbox(podman, roots)


@pytest.mark.ghidra
@pytest.mark.parametrize("capability", list(JOBS))
@pytest.mark.parametrize("wait_s", [0.0, 0.1, 0.3, 0.6, None], ids=["at once", "0.1 s", "0.3 s", "0.6 s", "running"])
def test_a_cancel_leaves_no_container(capability: str, wait_s: float | None, sandbox: Sandbox) -> None:
    """The first four hit different points of the container's start; the last waits until podman lists it."""
    heard = Heard()

    async def body(client: Client) -> None:
        tool, arguments = sandbox.job(capability)
        call: asyncio.Task[object] = asyncio.create_task(client.call_tool(tool, arguments, progress_callback=heard))
        await heard.until("sandbox")
        await (sandbox.running() if wait_s is None else asyncio.sleep(wait_s))
        await cancel(call)
        assert await sandbox.gone(20), sandbox.ours()
        await client.call_tool("rea_capabilities", {"capability": "get_bytes"})  # still answering

    drive(sandbox.server(), body)
    extracted = sandbox.roots / "extracted"
    assert not extracted.exists() or list(extracted.iterdir()) == []


@pytest.mark.ghidra
def test_a_cancel_in_the_middle_of_large_files_leaves_no_container(sandbox: Sandbox) -> None:
    """A real extraction cut off in a file. (That unread output cannot block the stop is shown in test_phase14_cancel.py.)"""
    (sandbox.roots / "big.asar").write_bytes(asar({f"big{i}.js": b"var a=1;\n" * 400_000 for i in range(12)}))
    extracted = sandbox.roots / "extracted"

    async def body(client: Client) -> None:
        arguments: dict[str, object] = {"args": {"capability": "app_extract", "input_path": str(sandbox.roots / "big.asar")}}
        call: asyncio.Task[object] = asyncio.create_task(client.call_tool("rea_mutate", arguments))
        async with asyncio.timeout(120):
            while not any(p.is_file() and p.stat().st_size for p in extracted.rglob("big*")):
                await asyncio.sleep(0.01)
        await cancel(call)
        assert await sandbox.gone(20), sandbox.ours()
        again = await client.call_tool("rea_mutate", {"args": {"capability": "close_database"}}, read_timeout_seconds=20)
        assert again.structured_content is not None  # the next change does not have to wait for the cancelled one

    drive(sandbox.server(), body)
    assert list(extracted.iterdir()) == []


@pytest.mark.ghidra
def test_an_open_database_keeps_its_container_until_it_is_closed(sandbox: Sandbox) -> None:
    heard = Heard()

    async def body(client: Client) -> None:
        tool, arguments = sandbox.job("open_database")
        opened = await client.call_tool(tool, arguments, progress_callback=heard, read_timeout_seconds=600)
        assert opened.is_error is False, opened.content
        assert len(sandbox.ours()) == 1
        closed = await client.call_tool("rea_mutate", {"args": {"capability": "close_database"}})
        assert closed.is_error is False, closed.content
        assert await sandbox.gone(20), sandbox.ours()

    drive(sandbox.server(), body)
    assert any("starting the Ghidra sandbox" in m for m in heard.messages)
    assert any("reading and analysing" in m for m in heard.messages)


@pytest.mark.ghidra
@pytest.mark.parametrize("state", ["a database is open", "a job is running", "a container is starting"])
def test_nothing_is_left_after_the_client_goes_away(state: str, sandbox: Sandbox) -> None:
    async def body(client: Client) -> None:
        tool, arguments = sandbox.job("open_database" if state == "a database is open" else "capa_scan")
        heard = Heard()
        call = asyncio.create_task(client.call_tool(tool, arguments, progress_callback=heard, read_timeout_seconds=600))
        call.add_done_callback(lambda done: done.cancelled() or done.exception())
        if state == "a database is open":
            assert (await call).is_error is False
        else:
            await heard.until("sandbox")
        if state != "a container is starting":
            await sandbox.running()

    drive(sandbox.server(), body)
    assert asyncio.run(sandbox.gone(30)), sandbox.ours()


@pytest.mark.ghidra
def test_nothing_is_left_after_the_server_is_killed_with_a_database_open(sandbox: Sandbox) -> None:
    """No clean-up runs in a killed server: the container must end because the other end of its pipe is gone."""
    parameters = sandbox.server()
    process = subprocess.Popen([parameters.command, *parameters.args], env=parameters.env, stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    assert process.stdin is not None and process.stdout is not None

    def send(message: dict[str, object]) -> None:
        assert process.stdin is not None
        process.stdin.write(json.dumps({"jsonrpc": "2.0", **message}).encode() + b"\n")
        process.stdin.flush()

    tool, arguments = sandbox.job("open_database")
    send({"id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "contract", "version": "1"}}})
    process.stdout.readline()
    send({"method": "notifications/initialized"})
    send({"id": 2, "method": "tools/call", "params": {"name": tool, "arguments": arguments}})
    answer = json.loads(process.stdout.readline())
    assert answer["result"]["isError"] is False, answer
    assert len(sandbox.ours()) == 1
    process.kill()  # this test's own server, by its handle
    process.wait(timeout=30)
    assert asyncio.run(sandbox.gone(60)), sandbox.ours()


# --------------------------------------------------------------------------- #
# The VM
# --------------------------------------------------------------------------- #


def _vm_server(tmp_path: Path) -> tuple[StdioServerParameters, dict[str, object]]:
    problem = _hypervisor(dict(os.environ))
    if problem is not None:
        _unavailable(f"the host hypervisor is in the way of VirtualBox: {problem}")
    roots = tmp_path / "roots"
    roots.mkdir()
    target = roots / "contract_target.exe"
    shutil.copyfile(FIXTURE_EXE, target)
    parameters = server(
        roots, REA_VM_NAME=VM_NAME, REA_AUDIT_LOG=str(tmp_path / "audit.log"),
        REA_PRIVILEGED_OVERRIDE="enable-dangerous-ops", REA_PRIVILEGED_ALLOW="debugger_control",
    )
    return parameters, {"args": {
        "capability": "debugger_control", "action": "start", "target": str(target), "justification": WHY,
    }}


def _settings(vbox: VBox) -> list[str]:
    """Without the system disk's file: every restore of the snapshot gives the VM a new, empty difference disk."""
    return [line for line in vbox.settings() if not line.startswith(('"SATA-0-0"=', '"SATA-ImageUUID-0-0"='))]


async def _state(vbox: VBox) -> str:
    try:
        return await asyncio.to_thread(vbox.state)
    except AssertionError:  # while VirtualBox launches the VM's process it answers nobody else, not even showvminfo
        return "launching"


async def _off(vbox: VBox, within_s: float) -> bool:
    deadline = time.monotonic() + within_s
    while time.monotonic() < deadline:
        if await _state(vbox) in {"poweroff", "aborted"}:
            await asyncio.sleep(5)  # and it stays off
            return await _state(vbox) in {"poweroff", "aborted"}
        await asyncio.sleep(1)
    return False


@pytest.mark.vm
@pytest.mark.parametrize("after", ["starting the VM", "the VM is booting", "copying the target into the VM"])
def test_a_cancel_while_the_vm_starts_powers_it_off(vbox: VBox, after: str, tmp_path: Path) -> None:
    parameters, arguments = _vm_server(tmp_path)
    before, heard = _settings(vbox), Heard()

    async def body(client: Client) -> None:
        call: asyncio.Task[object] = asyncio.create_task(
            client.call_tool("rea_privileged", arguments, progress_callback=heard, read_timeout_seconds=600)
        )
        await heard.until("starting the VM" if after == "the VM is booting" else after, within_s=400)
        if after == "the VM is booting":
            async with asyncio.timeout(120):
                while await _state(vbox) != "running":
                    await asyncio.sleep(0.5)
        await cancel(call)
        assert await _off(vbox, 90), await _state(vbox)

    drive(parameters, body)
    assert _settings(vbox) == before  # the drive is empty again, and nothing else changed


@pytest.mark.vm
def test_a_vm_start_reports_its_stages_and_ends_with_the_client(vbox: VBox, tmp_path: Path) -> None:
    parameters, arguments = _vm_server(tmp_path)
    before, heard = _settings(vbox), Heard()

    async def body(client: Client) -> None:
        result = await client.call_tool("rea_privileged", arguments, progress_callback=heard, read_timeout_seconds=600)
        assert result.is_error is False, result.content
        assert vbox.state() == "running"

    drive(parameters, body)
    print("\n".join(heard.messages))
    stages = ["preparing the target disc", "starting the VM", "copying the target into the VM", "starting the target"]
    first = [next(i for i, m in enumerate(heard.messages) if s in m) for s in stages]
    assert first == sorted(first)
    assert asyncio.run(_off(vbox, 60)), vbox.state()  # the client left without ending the session
    assert _settings(vbox) == before
