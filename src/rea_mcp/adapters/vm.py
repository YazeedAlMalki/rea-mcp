"""Phase 12: the VirtualBox virtual machine that dynamic analysis runs in (the controller only; nothing is analysed here).

The target never runs on the host. It runs in one VirtualBox guest (``REA_VM_NAME``) that is sealed from the host and
from the network: no network adapter, no shared folder, no clipboard, no drag and drop, no USB, no remote display, no
extra disk. The one channel is a single serial port (uart1, the standard COM1 resources) in server mode on the host
named pipe ``\\\\.\\pipe\\rea-vm``. The target comes in on the DVD drive as a read-only disc (``attach_disc``).

Two rules, both enforced here rather than trusted:

* ``problems()`` reads the VM's own report (``VBoxManage showvminfo --machinereadable``) and lists everything that is
  not sealed. It runs before a session touches the VM, and again after the snapshot is restored (a snapshot brings
  its own settings back, so one taken with an adapter would otherwise boot) and before ``startvm``.
* Every session starts from the snapshot (default ``rea-clean``): ``revert_and_start`` powers a VM that is not cleanly
  off down, restores the snapshot, re-checks, and only then starts the VM headless. Whatever the last session left
  behind (a running VM, a disc in the drive, a crash) is gone before the next target arrives.

The evaluation guest powers itself off one hour after it starts (a licence rule measured in the spike). The controller
does not hide that: a guest that is off when the session expected it running is a lost session, reported as such.

Commands are an argument list for one ``VBoxManage`` process, never a shell string.
"""

from __future__ import annotations

import asyncio
import re
import shutil
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Protocol

from rea_mcp.adapters.ghidra_headless import SettingsError
from rea_mcp.adapters.podman_runner import ProcessLauncher, forwarded_environment
from rea_mcp.core.router import SandboxUnavailableError

__all__ = [
    "DEFAULT_BOOT_TIMEOUT_S", "PIPE_NAME", "SETTINGS_ENV", "ProcessVBoxRunner", "SettingsError", "VBoxResult", "VBoxRunner", "VmController",
    "VmError", "VmSettings", "find_vboxmanage", "host_hypervisor_problem", "parse_machine_readable",
]

NAME_ENV: Final = "REA_VM_NAME"
SNAPSHOT_ENV: Final = "REA_VM_SNAPSHOT"
VBOXMANAGE_ENV: Final = "REA_VBOXMANAGE"
SETTINGS_ENV: Final = frozenset({NAME_ENV, SNAPSHOT_ENV, VBOXMANAGE_ENV})

PIPE_NAME: Final = r"\\.\pipe\rea-vm"
DEFAULT_SNAPSHOT: Final = "rea-clean"

_NAME_OK: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")  # never an option (leading '-') and never a path
_STORAGE_KEY: Final = re.compile(r"[A-Za-z0-9]+-\d+-\d+")
_SNAPSHOT_KEY: Final = re.compile(r"SnapshotName(-\d+)*")

_UART_RESOURCES: Final = "0x03f8,4"  # COM1
_UART_MODES: Final = frozenset({f"server,{PIPE_NAME}", "server," + PIPE_NAME.replace("\\", "\\\\")})
_SERIAL_PORTS: Final = (1, 2, 3, 4)
_NETWORK_ADAPTERS: Final = tuple(range(1, 9))
_DVD: Final = ("SATA", "1", "0")  # controller, port, device: the only drive that ever holds a disc
_BOOT_DISK_KEY: Final = "SATA-0-0"
_DVD_KEY: Final = "SATA-1-0"
_EMPTY_DRIVE: Final = "emptydrive"
_OFF_STATES: Final = frozenset({"poweroff", "aborted", "saved", "aborted-saved"})
_FIRST_LINE: Final = 160
_MAX_OUTPUT: Final = 1_048_576
_COMMAND_TIMEOUT_S: Final = 120.0
DEFAULT_BOOT_TIMEOUT_S: Final = 300.0  # measured 2026-12-22: the agent answers about 100 to 120 s after startvm; the first run with 120 s gave up
_HYPERVISOR_PROBE_S: Final = 30.0


class VmError(RuntimeError):
    """The VM could not be controlled safely. The message says what, in one line."""


@dataclass(frozen=True, slots=True)
class VmSettings:
    name: str
    snapshot: str
    vboxmanage: Path | None

    @staticmethod
    def from_environ(env: Mapping[str, str]) -> VmSettings | None:
        """None when ``REA_VM_NAME`` is not set (dynamic analysis is off)."""
        if NAME_ENV not in env:
            return None
        name = _checked_name(NAME_ENV, env[NAME_ENV])
        snapshot = _checked_name(SNAPSHOT_ENV, env.get(SNAPSHOT_ENV, DEFAULT_SNAPSHOT))
        raw = env.get(VBOXMANAGE_ENV)
        vboxmanage: Path | None = None
        if raw:
            vboxmanage = Path(raw)
            if not vboxmanage.is_absolute():
                raise SettingsError(f"{VBOXMANAGE_ENV}: must be an absolute path")
        return VmSettings(name, snapshot, vboxmanage)


def _checked_name(variable: str, value: str) -> str:
    if _NAME_OK.fullmatch(value) is None:
        raise SettingsError(f"{variable}: use 1-64 letters, digits, '.', '_' or '-', starting with a letter or digit")
    return value


def find_vboxmanage(settings: VmSettings, env: Mapping[str, str]) -> Path | None:
    """The configured path, else the one on PATH, else the installer's default folder on Windows."""
    if settings.vboxmanage is not None:
        return settings.vboxmanage if settings.vboxmanage.is_file() else None
    found = shutil.which("VBoxManage", path=env.get("PATH"))
    if found is not None:
        return Path(found)
    program_files = next((value for key, value in env.items() if key.lower() == "programfiles" and value), None)
    if program_files:
        candidate = Path(program_files) / "Oracle" / "VirtualBox" / "VBoxManage.exe"
        if candidate.is_file():
            return candidate
    return None


# --------------------------------------------------------------------------- #
# Running VBoxManage
# --------------------------------------------------------------------------- #


@dataclass(frozen=True, slots=True)
class VBoxResult:
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool


class VBoxRunner(Protocol):
    async def run(self, *args: str) -> VBoxResult: ...


class ProcessVBoxRunner:
    """One ``VBoxManage`` process per call, started directly (no shell) with only the few variables it needs."""

    def __init__(self, vboxmanage: str, launcher: ProcessLauncher, env: Mapping[str, str], timeout_s: float = _COMMAND_TIMEOUT_S) -> None:
        self._vboxmanage = vboxmanage
        self._launcher = launcher
        self._env = forwarded_environment(env)
        self._timeout_s = timeout_s

    async def run(self, *args: str) -> VBoxResult:
        try:
            output = await self._launcher.run((self._vboxmanage, *args), env=self._env, timeout_s=self._timeout_s, max_output=_MAX_OUTPUT)
        except SandboxUnavailableError as exc:
            raise VmError(f"cannot run VBoxManage at {self._vboxmanage}") from exc
        if output.timed_out:
            raise VmError(f"VBoxManage {args[0] if args else 'command'} did not finish within {self._timeout_s:g} s")
        return VBoxResult(
            output.exit_code,
            output.stdout.decode("utf-8", errors="replace"),
            output.stderr.decode("utf-8", errors="replace"),
            False,
        )


def _first_line(text: str) -> str:
    lines = text.strip().splitlines()[:1]
    return lines[0][:_FIRST_LINE] if lines else "no message"


def parse_machine_readable(text: str) -> dict[str, str]:
    """``key=value`` lines; quotes around a key or a value are dropped. Escapes inside values are left as printed."""
    values: dict[str, str] = {}
    for line in text.splitlines():
        key, separator, value = line.strip().partition("=")
        key = key.strip().strip('"')
        if not separator or not key:
            continue
        value = value.strip()
        if len(value) >= 2 and value.startswith('"') and value.endswith('"'):
            value = value[1:-1]
        values[key] = value
    return values


# --------------------------------------------------------------------------- #
# The seal
# --------------------------------------------------------------------------- #


def _unconfirmed(key: str) -> str:
    return f"{key} is not in VirtualBox's report, so it cannot be confirmed"


def _sealed_problems(info: Mapping[str, str], snapshot: str, *, include_disc: bool) -> list[str]:
    found: list[str] = []

    for adapter in _NETWORK_ADAPTERS:
        key = f"nic{adapter}"
        value = info.get(key)
        if value is None:
            found.append(_unconfirmed(key))
        elif value != "none":
            found.append(f'network adapter {adapter} is enabled ({key}="{value}")')

    shared = sorted(key for key in info if key.startswith("SharedFolder"))
    if shared:
        found.append(f"shared folder configured ({', '.join(shared)})")

    for key, label in (("clipboard", "clipboard sharing"), ("draganddrop", "drag and drop")):
        value = info.get(key)
        if value is None:
            found.append(_unconfirmed(key))
        elif value != "disabled":
            found.append(f'{label} is on ({key}="{value}")')

    for key in ("usb", "ehci", "xhci"):
        value = info.get(key)
        if value is None and key == "usb":
            found.append(_unconfirmed(key))
        elif value is not None and value != "off":
            found.append(f'USB is on ({key}="{value}")')

    remote = info.get("vrde")
    if remote is None:
        found.append(_unconfirmed("vrde"))
    elif remote != "off":
        found.append(f'remote display is on (vrde="{remote}")')

    found += _serial_problems(info)
    found += _storage_problems(info, include_disc=include_disc)

    names = {value for key, value in info.items() if _SNAPSHOT_KEY.fullmatch(key)}
    if snapshot not in names:
        found.append(f"snapshot '{snapshot}' does not exist")
    return found


def _serial_problems(info: Mapping[str, str]) -> list[str]:
    found: list[str] = []
    for port in _SERIAL_PORTS:
        key = f"uart{port}"
        value = info.get(key)
        if value is None:
            found.append(_unconfirmed(key))
        elif port != 1 and value != "off":
            found.append(f'serial port {port} is enabled ({key}="{value}"): only serial port 1 may be')
        elif port == 1 and value == "off":
            found.append(f'serial port 1 is off ({key}="off"): the channel to the guest agent is missing')
        elif port == 1 and value.lower() != _UART_RESOURCES:
            found.append(f'serial port 1 is at {value}, not {_UART_RESOURCES} (COM1)')
    if info.get("uart1", "off") != "off":
        mode = info.get("uartmode1")
        if mode is None:
            found.append(_unconfirmed("uartmode1"))
        elif mode not in _UART_MODES:
            found.append(f'serial port 1 mode is "{mode}", not "server,{PIPE_NAME}"')
    return found


def _storage_problems(info: Mapping[str, str], *, include_disc: bool) -> list[str]:
    found: list[str] = []
    dvd = info.get(_DVD_KEY)
    if dvd is None:
        found.append("the DVD drive (SATA port 1) is missing")
    elif dvd != _EMPTY_DRIVE and include_disc:
        found.append(f'a disc is left in the DVD drive ("{dvd}")')
    for key, value in sorted(info.items()):
        if _STORAGE_KEY.fullmatch(key) and key not in {_BOOT_DISK_KEY, _DVD_KEY} and value not in {"none", _EMPTY_DRIVE}:
            found.append(f'unexpected disk {key}: "{value}"')
    return found


# --------------------------------------------------------------------------- #
# The controller
# --------------------------------------------------------------------------- #

ReadyWait = Callable[[], Awaitable[None]]


class VmController:
    def __init__(self, settings: VmSettings, runner: VBoxRunner, *, boot_timeout_s: float = DEFAULT_BOOT_TIMEOUT_S) -> None:
        self._settings = settings
        self._runner = runner
        self._boot_timeout_s = boot_timeout_s

    @property
    def boot_timeout_s(self) -> float:
        return self._boot_timeout_s

    async def _show(self) -> dict[str, str]:
        result = await self._runner.run("showvminfo", self._settings.name, "--machinereadable")
        if result.exit_code != 0 or not result.stdout.strip():
            raise VmError(f"VM '{self._settings.name}' is not registered with VirtualBox: {_first_line(result.stderr)}")
        return parse_machine_readable(result.stdout)

    async def _run(self, *args: str) -> None:
        """A change to the VM. A cancel waits for it to finish: powering off a VM that is half started can fail."""
        change = asyncio.ensure_future(self._runner.run(*args))
        try:
            result = await asyncio.shield(change)
        except asyncio.CancelledError:
            await asyncio.wait({change})
            raise
        if result.exit_code != 0:
            raise VmError(f"VBoxManage {args[0]} failed: {_first_line(result.stderr or result.stdout)}")

    async def problems(self, *, include_disc: bool = True) -> list[str]:
        """Everything that is not sealed or not ready; empty when the VM may be used. Reads only; changes nothing.

        ``include_disc=False`` is for the moment before a session starts: a disc left by an earlier session (a crash, a
        failed start) is removed by the snapshot restore, and the settings are checked again, disc included, after it.
        """
        try:
            info = await self._show()
        except VmError as exc:
            return [str(exc)]
        return _sealed_problems(info, self._settings.snapshot, include_disc=include_disc)

    async def state(self) -> str:
        """VirtualBox's own word for it: ``poweroff``, ``running``, ``aborted``, ``saved`` ..."""
        return (await self._show()).get("VMState", "unknown")

    async def revert_and_start(self, wait_ready: ReadyWait | None = None) -> None:
        """Power off if needed, restore the snapshot, re-check, start headless; then wait for the guest agent (if given)."""
        name = self._settings.name
        info = await self._show()
        # a disc or a running VM left by the last session is what the restore removes: not a reason to refuse
        before = _sealed_problems(info, self._settings.snapshot, include_disc=False)
        if before:
            raise VmError("refusing to start the VM: " + "; ".join(before))
        if info.get("VMState", "unknown") not in _OFF_STATES:
            await self._run("controlvm", name, "poweroff")
        await self._run("snapshot", name, "restore", self._settings.snapshot)
        after = await self.problems()
        if after:
            raise VmError("refusing to start the restored VM: " + "; ".join(after))
        await self._run("startvm", name, "--type", "headless")
        if wait_ready is None:
            return
        try:
            async with asyncio.timeout(self._boot_timeout_s):
                await wait_ready()
        except TimeoutError:
            await self._run("controlvm", name, "poweroff")
            raise VmError(f"the guest agent did not answer within {self._boot_timeout_s:g} s: the VM was powered off") from None
        except Exception as exc:
            await self._run("controlvm", name, "poweroff")
            raise VmError(f"the guest agent could not be reached ({exc}): the VM was powered off") from exc

    async def stop(self) -> None:
        """Power the VM off (the guest ignores the ACPI button). Nothing happens when it is already off."""
        if (await self._show()).get("VMState", "unknown") not in _OFF_STATES:
            await self._run("controlvm", self._settings.name, "poweroff")

    async def attach_disc(self, iso: Path) -> None:
        if not iso.is_absolute() or iso.suffix.lower() != ".iso" or not iso.is_file():
            raise VmError("the target disc must be an existing .iso file given by its absolute path")
        await self._run(*self._dvd_command(str(iso)))

    async def detach_disc(self) -> None:
        await self._run(*self._dvd_command(_EMPTY_DRIVE))

    def _dvd_command(self, medium: str) -> tuple[str, ...]:
        controller, port, device = _DVD
        return (
            "storageattach", self._settings.name, "--storagectl", controller, "--port", port, "--device", device,
            "--type", "dvddrive", "--medium", medium,
        )


# --------------------------------------------------------------------------- #
# The host
# --------------------------------------------------------------------------- #


async def host_hypervisor_problem(launcher: ProcessLauncher, powershell: str, env: Mapping[str, str], *, windows: bool) -> str | None:
    """On Windows, VirtualBox is stable only with the Windows hypervisor off (the evaluation guest froze on it in the spike)."""
    if not windows:
        return None
    argv = (powershell, "-NoProfile", "-NonInteractive", "-Command", "(Get-CimInstance Win32_ComputerSystem).HypervisorPresent")
    try:
        output = await launcher.run(argv, env=forwarded_environment(env), timeout_s=_HYPERVISOR_PROBE_S, max_output=4096)
    except SandboxUnavailableError:
        return f"could not run {powershell} to ask whether the Windows hypervisor is on"
    answer = output.stdout.decode("utf-8", errors="replace").strip()
    if output.exit_code == 0 and not output.timed_out and answer.lower() == "false":
        return None
    if output.exit_code == 0 and not output.timed_out and answer.lower() == "true":
        return (
            "the Windows hypervisor is on: VirtualBox then runs on Hyper-V and the evaluation guest froze in the spike; "
            "turn it off as in docs/vm-setup.md section 1 (this stops Podman and WSL 2 until you turn it back on)"
        )
    return f"could not tell whether the Windows hypervisor is on (answer: {answer[:40] or 'none'})"
