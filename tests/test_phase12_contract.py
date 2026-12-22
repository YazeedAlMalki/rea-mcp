"""Phase 12 contract tests: the real VirtualBox VM ``rea-vm``, its real serial pipe and the real guest agent.

They run only on ym-dell, and only when asked:

    $env:REA_VM_CONTRACT = "1"; pytest -m vm -rs

With ``REA_VM_CONTRACT=1`` a test that cannot run fails instead of skipping, so a green run means every one of them
ran. Without it they skip, with the reason below (GitHub CI runs the fake-backed tests only).

What a run does to the machine: it starts ``rea-vm`` twice (each time from the snapshot ``rea-clean``, headless, no
network), runs one small program in it, and powers it off. Two tests change a setting of the VM (a network adapter,
the serial port mode) and put it back in a ``finally``, checking that the VM's settings are as they were. Nothing here
touches any other VM.

The guest must have the agent installed and started at logon, with Python, Frida and cdb, inside the snapshot
(``docs/vm-setup.md`` section 6b).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path

import pytest
from pydantic import JsonValue

from rea_mcp import doctor
from rea_mcp.adapters.debugger import DebuggerBackend, GuestLink, LinkFactory, pipe_link_factory
from rea_mcp.adapters.vm import (
    PIPE_NAME,
    ProcessVBoxRunner,
    VmController,
    VmSettings,
    find_vboxmanage,
    host_hypervisor_problem,
)
from rea_mcp.adapters.vm_inputs import PINNED_GUEST_INPUTS
from rea_mcp.adapters.podman_runner import SubprocessLauncher
from rea_mcp.core.models import ErrorCategory, ToolResponse
from rea_mcp.server import ReaApp, load_config

pytestmark = pytest.mark.vm

ROOT = Path(__file__).resolve().parent.parent
FIXTURE_EXE = ROOT / "tests" / "fixtures" / "ghidra" / "fixture.exe"
CONTRACT_ENV = "REA_VM_CONTRACT"
VM_NAME = os.environ.get("REA_VM_NAME", "rea-vm")
TARGET_IMAGE = "rea_contract_target.exe"  # the name the target has on the host; the guest only ever sees target.bin
WHY = "phase 12 live contract test"
VOLATILE = ("VMStateChangeTime", "SessionName", "GuestMemoryBalloon")


def _unavailable(reason: str) -> None:
    if os.environ.get(CONTRACT_ENV) == "1":
        pytest.fail(f"{CONTRACT_ENV}=1 but the contract tests cannot run: {reason}")
    pytest.skip(f"real-VM contract tests run on ym-dell with {CONTRACT_ENV}=1 ({reason})")


# --------------------------------------------------------------------------- #
# One event loop for the whole module: the pipe link and the backend live across calls
# --------------------------------------------------------------------------- #


@pytest.fixture(scope="module")
def runner() -> Iterator[asyncio.Runner]:
    with asyncio.Runner() as made:
        yield made


class VBox:
    """The real VBoxManage, for the tests' own looking and (two tests) changing."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def run(self, *args: str) -> str:
        done = subprocess.run([str(self.path), *args], capture_output=True, text=True, timeout=120, check=False)
        assert done.returncode == 0, f"VBoxManage {args[0]} failed: {done.stderr.strip()[:200]}"
        return done.stdout

    def change(self, *args: str) -> None:
        self.run(*args)

    def settings(self) -> list[str]:
        """The VM's settings as VirtualBox prints them, without the lines that change by themselves."""
        lines = self.run("showvminfo", VM_NAME, "--machinereadable").splitlines()
        return sorted(line for line in lines if not line.startswith(VOLATILE))

    def state(self) -> str:
        for line in self.run("showvminfo", VM_NAME, "--machinereadable").splitlines():
            if line.startswith("VMState="):
                return line.split("=", 1)[1].strip('"')
        return "unknown"


@pytest.fixture(scope="module")
def vbox() -> Iterator[VBox]:
    if os.environ.get(CONTRACT_ENV) != "1":
        _unavailable("not requested")
    if sys.platform != "win32":
        _unavailable("this is not Windows")
    env = dict(os.environ)
    settings = VmSettings.from_environ({**env, "REA_VM_NAME": VM_NAME})
    assert settings is not None
    path = find_vboxmanage(settings, env)
    if path is None:
        _unavailable("VBoxManage was not found")
    assert path is not None
    box = VBox(path)
    yield box
    if box.state() == "running":  # a test failed half way: never leave the guest running
        box.run("controlvm", VM_NAME, "poweroff")


def _hypervisor(env: Mapping[str, str]) -> str | None:
    powershell = shutil.which("powershell") or "powershell.exe"

    async def ask() -> str | None:
        return await host_hypervisor_problem(SubprocessLauncher(), powershell, env, windows=True)

    return asyncio.run(ask())


# --------------------------------------------------------------------------- #
# The live server: the real backend and router, over the real pipe
# --------------------------------------------------------------------------- #


class OpenedFiles:
    """An audit hook on this (the server's) process: every path it opens, from the moment it is installed."""

    def __init__(self) -> None:
        self.active = False
        self.paths: list[str] = []
        sys.addaudithook(self._seen)

    def _seen(self, event: str, args: tuple[object, ...]) -> None:
        if self.active and event == "open" and args and isinstance(args[0], (str, bytes, os.PathLike)):
            self.paths.append(os.fsdecode(args[0]))


OPENED = OpenedFiles()


@dataclass
class Live:
    app: ReaApp
    backend: DebuggerBackend
    links: list[GuestLink]
    audit: Path
    root: Path
    target: Path
    runner: asyncio.Runner
    original_sha256: str
    hosts: list[str] = field(default_factory=list)

    def call(self, **args: JsonValue) -> ToolResponse:
        raw = json.dumps({"args": {"justification": WHY, **args}})
        outcome = self.runner.run(self.app.router.call("rea_privileged", "contract", raw))
        assert isinstance(outcome, ToolResponse)
        return outcome

    def guest(self, op: str, **fields: JsonValue) -> Mapping[str, JsonValue]:
        """One request on the link the session opened (the same one the debugger tools use)."""
        reply = self.runner.run(self.links[-1].request(op, **fields))
        return reply.value


def _host_addresses() -> list[str]:
    found = {str(info[4][0]) for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)}
    return sorted(found | {"10.0.2.2", "192.168.56.1"})[:12]


def make_live(
    tmp_path_factory: pytest.TempPathFactory, vbox: VBox, runner: asyncio.Runner, *, allow: str | None,
    image: Path = FIXTURE_EXE,
) -> Live:
    work = tmp_path_factory.mktemp("contract")
    root = work / "roots"
    root.mkdir()
    target = root / TARGET_IMAGE
    shutil.copyfile(image, target)
    audit = work / "audit.log"
    env = {**os.environ, "REA_ALLOWED_ROOTS": str(root), "REA_AUDIT_LOG": str(audit), "REA_VM_NAME": VM_NAME}
    env.pop("REA_PRIVILEGED_OVERRIDE", None)
    env.pop("REA_PRIVILEGED_ALLOW", None)
    if allow is not None:
        env |= {"REA_PRIVILEGED_OVERRIDE": "enable-dangerous-ops", "REA_PRIVILEGED_ALLOW": allow}
    config = load_config(env)
    assert config.vm is not None
    links: list[GuestLink] = []
    real = pipe_link_factory(300.0)

    async def recording() -> GuestLink:
        link = await real()
        links.append(link)
        return link

    factory: LinkFactory = recording
    backend = DebuggerBackend(config.vm, environ=env, link_factory=factory, allowed_roots=config.policy.allowed_roots)
    runner.run(backend.start())
    app = ReaApp(config, env, extra_backends=(backend,))
    return Live(app, backend, links, audit, root, target, runner, hashlib.sha256(image.read_bytes()).hexdigest(), _host_addresses())


@dataclass
class SessionOne:
    started: ToolResponse
    selftest: Mapping[str, JsonValue]
    tasklist: set[str]
    opened: list[str]
    live: Live


def _sample_tasklist(stop: threading.Event, seen: set[str]) -> None:
    while not stop.is_set():
        done = subprocess.run(["tasklist", "/fo", "csv", "/nh"], capture_output=True, text=True, check=False)
        seen.update(line.split('","')[0].strip('"').lower() for line in done.stdout.splitlines() if line)
        stop.wait(1.0)


@pytest.fixture(scope="module")
def session_one(vbox: VBox, runner: asyncio.Runner, tmp_path_factory: pytest.TempPathFactory) -> Iterator[SessionOne]:
    """The first real session: start the target under cdb, ask the guest about itself, end the session."""
    env = dict(os.environ)
    problem = _hypervisor(env)
    if problem is not None:
        _unavailable(f"the host hypervisor is in the way of VirtualBox: {problem}")
    live = make_live(tmp_path_factory, vbox, runner, allow="debugger_control,write_memory")
    assert live.backend.diagnostics() == (), live.backend.diagnostics()
    seen: set[str] = set()
    stop = threading.Event()
    sampler = threading.Thread(target=_sample_tasklist, args=(stop, seen), daemon=True)
    sampler.start()
    OPENED.paths.clear()
    OPENED.active = True
    try:
        started = live.call(capability="debugger_control", action="start", target=str(live.target))
        OPENED.active = False
        assert started.status == "ok", started.error
        selftest = dict(live.guest("selftest", hosts=list(live.hosts)))
        ended = live.call(capability="debugger_control", action="exit")
        assert ended.status == "ok", ended.error
    finally:
        OPENED.active = False
        stop.set()
        sampler.join(timeout=10)
        runner.run(live.backend.aclose())
        if vbox.state() == "running":
            vbox.run("controlvm", VM_NAME, "poweroff")
    yield SessionOne(started, selftest, seen, list(OPENED.paths), live)


# --------------------------------------------------------------------------- #
# The checks, each named for the line of the plan it proves
# --------------------------------------------------------------------------- #


def test_offline_from_inside_the_vm(session_one: SessionOne) -> None:
    value = session_one.selftest
    assert value["internet"] == {"1.1.1.1:443": False, "8.8.8.8:53": False, "9.9.9.9:443": False}
    assert value["dns"] is False
    hosts = value["hosts"]
    assert isinstance(hosts, dict) and hosts and not any(hosts.values()), hosts  # none of the host's addresses answers
    assert value["adapters"] == [], f"the guest lists network cards: {value['adapters']}"


def test_guest_python_and_frida_import_offline(session_one: SessionOne) -> None:
    python = next(pin.version for pin in PINNED_GUEST_INPUTS if pin.kind == "installer" and pin.name.startswith("python-"))
    frida = next(pin.version for pin in PINNED_GUEST_INPUTS if pin.name.startswith("frida-") and pin.kind == "wheel")
    assert session_one.selftest["python"] == python
    assert session_one.selftest["frida"] == frida
    assert session_one.selftest["cdb"] is True


def test_the_target_reaches_the_guest_unchanged(session_one: SessionOne) -> None:
    assert session_one.selftest["target_present"] is True
    assert session_one.selftest["target_sha256"] == session_one.live.original_sha256
    state = json.loads(session_one.started.fragments[0].text)
    assert state["state"] == "stopped"  # launched under cdb, waiting at its first instruction


def test_the_host_process_list_never_shows_the_target(session_one: SessionOne) -> None:
    assert len(session_one.tasklist) > 5, "the sampler saw no processes"
    names = {name for name in session_one.tasklist}
    assert TARGET_IMAGE not in names and "target.bin" not in names
    assert not any("rea_contract_target" in name for name in names)


def test_the_server_never_opens_the_target_in_a_live_session(session_one: SessionOne) -> None:
    live = session_one.live
    target = os.path.normcase(os.path.realpath(live.target))
    opened = {os.path.normcase(os.path.realpath(path)) for path in session_one.opened if path}
    assert target not in opened
    assert not any(path.endswith(".iso") for path in opened), "the server opened a disc image"
    assert session_one.opened, "the audit hook saw no file being opened at all: it is not working"


def test_a_marker_file_from_session_1_is_gone_in_session_2(
    session_one: SessionOne, vbox: VBox, runner: asyncio.Runner
) -> None:
    """Session 1 left a copy of the target in the guest (``target_present`` was true). The next session starts from the
    clean snapshot, so the same question must now say no."""
    assert session_one.selftest["target_present"] is True
    env = dict(os.environ)
    settings = VmSettings.from_environ({**env, "REA_VM_NAME": VM_NAME})
    assert settings is not None
    controller = VmController(settings, ProcessVBoxRunner(str(vbox.path), SubprocessLauncher(), env))
    opened: list[GuestLink] = []
    real = pipe_link_factory(controller.boot_timeout_s)

    async def ready() -> None:
        link = await real()
        opened.append(link)
        await link.request("hello")

    try:
        runner.run(controller.revert_and_start(ready))
        reply = runner.run(opened[-1].request("selftest", hosts=[]))
        assert reply.value["target_present"] is False
        assert reply.value["target_sha256"] is None
    finally:
        for link in opened:
            runner.run(link.close())
        runner.run(controller.stop())
    assert vbox.state() == "poweroff"


def test_write_or_resume_without_the_allow_list_is_refused_and_audited(
    vbox: VBox, runner: asyncio.Runner, tmp_path_factory: pytest.TempPathFactory
) -> None:
    live = make_live(tmp_path_factory, vbox, runner, allow=None)
    before = vbox.state()
    sent = [
        live.call(capability="debugger_control", action="continue"),
        live.call(capability="write_memory", address=4096, data="90", space="process"),
        live.call(capability="debugger_control", action="start", target=str(live.target)),
    ]
    assert all(r.status == "error" and r.error is not None and r.error.category is ErrorCategory.DENIED_OVERRIDE for r in sent)
    lines = live.audit.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3 and all("denied_override" in line for line in lines)
    assert vbox.state() == before == "poweroff"  # nothing started the VM
    assert TARGET_IMAGE not in live.audit.read_text(encoding="utf-8")


# --------------------------------------------------------------------------- #
# A VM that is not sealed: the doctor and the capabilities refuse it, and the settings are put back
# --------------------------------------------------------------------------- #


def _vm_checks(vbox: VBox) -> list[tuple[str, bool, str]]:
    env = {**os.environ, "REA_VM_NAME": VM_NAME}
    return [(check.name, check.ok, check.detail) for check in doctor.live_vm(env)]


def _debug_capabilities_enabled(runner: asyncio.Runner, tmp_path: Path) -> set[str]:
    env = {**os.environ, "REA_VM_NAME": VM_NAME, "REA_ALLOWED_ROOTS": str(tmp_path), "REA_AUDIT_LOG": str(tmp_path / "a.log")}
    env.pop("REA_PRIVILEGED_OVERRIDE", None)
    config = load_config(env)
    assert config.vm is not None
    backend = DebuggerBackend(config.vm, environ=env, allowed_roots=config.policy.allowed_roots)
    runner.run(backend.start())
    app = ReaApp(config, env, extra_backends=(backend,))
    names = {"debug_registers", "debug_memory", "debug_stack", "debug_modules", "debug_trace"}
    return {e.capability.value for e in app.router.capabilities().entries if e.enabled and e.capability.value in names}


def _refused_while_changed(
    vbox: VBox, runner: asyncio.Runner, tmp_path: Path, change: Callable[[], None], undo: Callable[[], None], what: str
) -> None:
    if vbox.state() != "poweroff":
        pytest.fail("the VM is not powered off: stop it before the contract tests")
    before = vbox.settings()
    assert all(ok for _, ok, _ in _vm_checks(vbox)), f"the VM is not clean before the test: {_vm_checks(vbox)}"
    assert _debug_capabilities_enabled(runner, tmp_path) == {"debug_registers", "debug_memory", "debug_stack", "debug_modules", "debug_trace"}
    try:
        change()
        checks = _vm_checks(vbox)
        assert any(not ok for _, ok, _ in checks), f"the doctor passed with {what}: {checks}"
        assert _debug_capabilities_enabled(runner, tmp_path) == set(), f"a debug capability stayed enabled with {what}"
    finally:
        undo()
    assert vbox.settings() == before, "the VM's settings are not back as they were"
    assert all(ok for _, ok, _ in _vm_checks(vbox))


def test_doctor_refuses_when_an_adapter_is_attached(vbox: VBox, runner: asyncio.Runner, tmp_path: Path) -> None:
    _refused_while_changed(
        vbox, runner, tmp_path,
        lambda: vbox.change("modifyvm", VM_NAME, "--nic1", "nat"),
        lambda: vbox.change("modifyvm", VM_NAME, "--nic1", "none"),
        "network adapter 1 attached",
    )


def test_doctor_refuses_when_the_serial_port_is_not_in_server_mode(vbox: VBox, runner: asyncio.Runner, tmp_path: Path) -> None:
    _refused_while_changed(
        vbox, runner, tmp_path,
        lambda: vbox.change("modifyvm", VM_NAME, "--uart-mode1", "client", PIPE_NAME),
        lambda: vbox.change("modifyvm", VM_NAME, "--uart-mode1", "server", PIPE_NAME),
        "serial port 1 in client mode",
    )


def test_the_saved_vm_info_shows_no_network_and_no_shared_folder(vbox: VBox) -> None:
    """The evidence for the packet: the VM's own report (the file is written by the run script into the proof folder)."""
    info = vbox.settings()
    assert all(f'nic{n}="none"' in info for n in range(1, 9))
    assert not any(line.startswith("SharedFolderName") for line in info)
