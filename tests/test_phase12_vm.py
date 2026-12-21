"""Phase 12, task 2: the VM controller refuses any VM that is not sealed, and always starts from the clean snapshot."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest
from test_phase5 import factories, no_sandbox

from rea_mcp import doctor
from rea_mcp.adapters.podman_runner import ProcessOutput
from rea_mcp.adapters.vm import (
    PIPE_NAME,
    ProcessVBoxRunner,
    SettingsError,
    VBoxResult,
    VmController,
    VmError,
    VmSettings,
    find_vboxmanage,
    host_hypervisor_problem,
    parse_machine_readable,
)
from rea_mcp.sandbox_check import Check
from rea_mcp.server import KNOWN_ENV

NAME = "rea-vm"
PIPE = r"server,\\.\pipe\rea-vm"
DISK = r"C:\\Users\\x\\VirtualBox VMs\\rea-vm\\Snapshots/{4cad}.vdi"


def q(value: str) -> str:
    return f'"{value}"'


def clean_values() -> dict[str, str]:
    """What ``VBoxManage showvminfo rea-vm --machinereadable`` printed for the real VM on 2026-12-21 (the lines checked)."""
    values = {
        "name": q(NAME), "VMState": q("poweroff"),
        "uart1": q("0x03f8,4"), "uartmode1": q(PIPE), "uart2": q("off"), "uart3": q("off"), "uart4": q("off"),
        "clipboard": q("disabled"), "draganddrop": q("disabled"), "usb": q("off"), "ehci": q("off"), "xhci": q("off"),
        "vrde": q("off"),
        '"SATA-0-0"': q(DISK), '"SATA-1-0"': q("emptydrive"),
        "SnapshotName": q("rea-clean"), "CurrentSnapshotName": q("rea-clean"),
    }
    values.update({f"nic{n}": q("none") for n in range(1, 9)})
    return values


def render(values: Mapping[str, str]) -> str:
    return "\n".join(f"{key}={value}" for key, value in values.items()) + "\n"


class FakeVBox:
    """A VBoxManage that keeps the VM's settings in a dict; ``restoring`` is what a snapshot restore brings back."""

    def __init__(self, values: Mapping[str, str] | None = None, *, restoring: Mapping[str, str] | None = None) -> None:
        self.values = dict(clean_values() if values is None else values)
        self.restoring = dict(clean_values() if restoring is None else restoring)
        self.calls: list[tuple[str, ...]] = []
        self.refuse: dict[str, VBoxResult] = {}

    def verbs(self) -> list[str]:
        out: list[str] = []
        for call in self.calls:
            if call[0] == "controlvm":
                out.append(f"controlvm {call[2]}")
            elif call[0] == "snapshot":
                out.append(f"snapshot {call[2]}")
            else:
                out.append(call[0])
        return out

    async def run(self, *args: str) -> VBoxResult:
        self.calls.append(args)
        verb = " ".join(args[:1])
        if verb in self.refuse:
            return self.refuse[verb]
        if args[0] == "showvminfo":
            if "VMState" not in self.values:
                return VBoxResult(1, "", "VBoxManage: error: Could not find a registered machine named 'rea-vm'", False)
            return VBoxResult(0, render(self.values), "", False)
        if args[0] == "controlvm" and args[2] == "poweroff":
            self.values["VMState"] = q("poweroff")
        elif args[0] == "snapshot" and args[2] == "restore":
            self.values = {**self.restoring, "VMState": q("poweroff")}
        elif args[0] == "startvm":
            self.values["VMState"] = q("running")
        elif args[0] == "storageattach":
            self.values['"SATA-1-0"'] = q(args[-1] if args[-1] != "emptydrive" else "emptydrive")
        return VBoxResult(0, "", "", False)


def controller(fake: FakeVBox, *, boot_timeout_s: float = 5.0) -> VmController:
    return VmController(VmSettings(NAME, "rea-clean", None), fake, boot_timeout_s=boot_timeout_s)


def problems(fake: FakeVBox) -> list[str]:
    return asyncio.run(controller(fake).problems())


# --------------------------------------------------------------------------- #
# Settings
# --------------------------------------------------------------------------- #


def test_the_vm_is_off_unless_a_name_is_set() -> None:
    assert VmSettings.from_environ({}) is None


def test_the_snapshot_defaults_to_rea_clean_and_both_can_be_set() -> None:
    assert VmSettings.from_environ({"REA_VM_NAME": "rea-vm"}) == VmSettings("rea-vm", "rea-clean", None)
    chosen = VmSettings.from_environ({"REA_VM_NAME": "lab", "REA_VM_SNAPSHOT": "base", "REA_VBOXMANAGE": str(Path.cwd() / "VBoxManage")})
    assert chosen == VmSettings("lab", "base", Path.cwd() / "VBoxManage")


@pytest.mark.parametrize("name", ["", "-vm", "a b", "a;b", "a" * 65, "../x", "vm\n"])
def test_a_name_that_could_be_read_as_an_option_or_a_path_is_refused(name: str) -> None:
    with pytest.raises(SettingsError):
        VmSettings.from_environ({"REA_VM_NAME": name or " "})
    with pytest.raises(SettingsError):
        VmSettings.from_environ({"REA_VM_NAME": "rea-vm", "REA_VM_SNAPSHOT": name or " "})


def test_a_relative_vboxmanage_path_is_refused() -> None:
    with pytest.raises(SettingsError, match="REA_VBOXMANAGE"):
        VmSettings.from_environ({"REA_VM_NAME": "rea-vm", "REA_VBOXMANAGE": "VBoxManage"})


@pytest.mark.parametrize("variable", ["ProgramFiles", "PROGRAMFILES"])
def test_vboxmanage_is_found_in_the_installers_folder_whatever_the_case_of_the_variable(tmp_path: Path, variable: str) -> None:
    """On Windows a copy of os.environ has upper-case keys: the doctor's environment is such a copy."""
    folder = tmp_path / "Oracle" / "VirtualBox"
    folder.mkdir(parents=True)
    exe = folder / "VBoxManage.exe"
    exe.write_bytes(b"x")
    settings = VmSettings(NAME, "rea-clean", None)
    assert find_vboxmanage(settings, {variable: str(tmp_path), "PATH": ""}) == exe
    assert find_vboxmanage(settings, {"PATH": ""}) is None


def test_a_configured_vboxmanage_path_that_does_not_exist_is_not_replaced_by_another(tmp_path: Path) -> None:
    assert find_vboxmanage(VmSettings(NAME, "rea-clean", tmp_path / "nope.exe"), {"PATH": ""}) is None


def test_the_settings_are_known_to_the_server_and_the_pipe_name_is_fixed() -> None:
    assert {"REA_VM_NAME", "REA_VM_SNAPSHOT", "REA_VBOXMANAGE"} <= KNOWN_ENV
    assert PIPE_NAME == r"\\.\pipe\rea-vm"


def test_machine_readable_output_is_read_as_key_value_lines() -> None:
    parsed = parse_machine_readable('a="x y"\n"SATA-1-0"="emptydrive"\nmemory=8192\n\nnot a pair\n')
    assert parsed == {"a": "x y", "SATA-1-0": "emptydrive", "memory": "8192"}


# --------------------------------------------------------------------------- #
# problems(): the VM must be sealed
# --------------------------------------------------------------------------- #


def test_a_clean_vm_has_no_problems() -> None:
    assert problems(FakeVBox()) == []


def test_a_vm_that_is_not_registered_is_a_problem() -> None:
    found = problems(FakeVBox({}))
    assert len(found) == 1 and "rea-vm" in found[0] and "registered" in found[0]


@pytest.mark.parametrize("adapter", range(1, 9))
def test_any_network_adapter_is_a_problem(adapter: int) -> None:
    values = clean_values() | {f"nic{adapter}": q("nat")}
    found = problems(FakeVBox(values))
    assert len(found) == 1 and f"network adapter {adapter}" in found[0] and "nat" in found[0]


def test_a_shared_folder_is_a_problem() -> None:
    values = clean_values() | {"SharedFolderNameMachineMapping1": q("docs"), "SharedFolderPathMachineMapping1": q("C:\\\\docs")}
    found = problems(FakeVBox(values))
    assert found and all("shared folder" in item for item in found)


@pytest.mark.parametrize(
    ("key", "found_value", "words"),
    [
        ("clipboard", "bidirectional", "clipboard"),
        ("draganddrop", "hosttoguest", "drag and drop"),
        ("usb", "on", "USB"),
        ("ehci", "on", "USB"),
        ("xhci", "on", "USB"),
        ("vrde", "on", "remote display"),
    ],
)
def test_clipboard_drag_and_drop_usb_and_remote_display_must_be_off(key: str, found_value: str, words: str) -> None:
    found = problems(FakeVBox(clean_values() | {key: q(found_value)}))
    assert len(found) == 1 and words in found[0] and found_value in found[0]


@pytest.mark.parametrize("missing", ["nic5", "clipboard", "draganddrop", "usb", "vrde", "uart1", "uart3"])
def test_a_setting_that_the_report_does_not_show_cannot_be_confirmed(missing: str) -> None:
    values = clean_values()
    del values[missing]
    found = problems(FakeVBox(values))
    assert found and any(missing in item and "cannot be confirmed" in item for item in found)


def test_the_correct_serial_port_passes() -> None:
    assert problems(FakeVBox(clean_values() | {"uartmode1": q(PIPE)})) == []
    escaped = q(PIPE.replace("\\", "\\\\"))  # a VirtualBox that escapes backslashes in this field
    assert problems(FakeVBox(clean_values() | {"uartmode1": escaped})) == []


def test_exactly_one_serial_port_is_enabled() -> None:
    found = problems(FakeVBox(clean_values() | {"uart2": q("0x02f8,3")}))
    assert len(found) == 1 and "serial port 2" in found[0] and "0x02f8,3" in found[0]
    none_on = problems(FakeVBox(clean_values() | {"uart1": q("off")}))
    assert any("serial port 1" in item and "off" in item for item in none_on)


@pytest.mark.parametrize(
    ("changes", "found_value"),
    [
        ({"uart1": q("off")}, "off"),
        ({"uartmode1": q(r"client,\\.\pipe\rea-vm")}, "client"),
        ({"uartmode1": q("disconnected")}, "disconnected"),
        ({"uartmode1": q("hostdevice,COM1")}, "hostdevice,COM1"),
        ({"uartmode1": q(r"server,\\.\pipe\other")}, "other"),
        ({"uartmode1": q("file,C:\\\\log.txt")}, "file"),
        ({"uart1": q("0x02f8,3")}, "0x02f8,3"),
        ({"uart1": q("0x03f8,3")}, "0x03f8,3"),
    ],
)
def test_the_one_serial_port_must_be_uart1_in_server_mode_on_the_rea_vm_pipe(changes: dict[str, str], found_value: str) -> None:
    found = problems(FakeVBox(clean_values() | changes))
    assert found and any(found_value in item for item in found)


def test_a_disc_left_in_the_drive_is_a_problem() -> None:
    found = problems(FakeVBox(clean_values() | {'"SATA-1-0"': q(r"C:\\target.iso")}))
    assert len(found) == 1 and "disc" in found[0] and "target.iso" in found[0]


def test_a_missing_dvd_drive_or_an_extra_disk_is_a_problem() -> None:
    no_drive = clean_values()
    del no_drive['"SATA-1-0"']
    assert any("DVD drive" in item for item in problems(FakeVBox(no_drive)))
    extra = clean_values() | {'"SATA-2-0"': q(r"C:\\scratch.vdi")}
    assert any("scratch.vdi" in item for item in problems(FakeVBox(extra)))
    assert problems(FakeVBox(clean_values() | {'"SATA-2-0"': q("none")})) == []


def test_a_missing_snapshot_is_a_problem() -> None:
    values = clean_values()
    del values["SnapshotName"], values["CurrentSnapshotName"]
    found = problems(FakeVBox(values))
    assert len(found) == 1 and "rea-clean" in found[0]
    assert problems(FakeVBox(clean_values() | {"SnapshotName": q("other"), "SnapshotName-1": q("rea-clean")})) == []


def test_every_problem_is_reported_not_only_the_first() -> None:
    values = clean_values() | {"nic1": q("nat"), "usb": q("on"), "clipboard": q("bidirectional")}
    assert len(problems(FakeVBox(values))) == 3


# --------------------------------------------------------------------------- #
# A session starts from the clean snapshot, every time
# --------------------------------------------------------------------------- #


def test_revert_and_start_restores_the_snapshot_before_starting() -> None:
    fake = FakeVBox(clean_values() | {"VMState": q("running")})
    asyncio.run(controller(fake).revert_and_start())
    assert [v for v in fake.verbs() if v != "showvminfo"] == ["controlvm poweroff", "snapshot restore", "startvm"]
    restore = next(c for c in fake.calls if c[0] == "snapshot")
    assert restore == ("snapshot", NAME, "restore", "rea-clean")
    assert next(c for c in fake.calls if c[0] == "startvm") == ("startvm", NAME, "--type", "headless")
    assert fake.values["VMState"] == q("running")


def test_a_vm_that_is_already_off_is_not_powered_off_again() -> None:
    fake = FakeVBox()
    asyncio.run(controller(fake).revert_and_start())
    assert [v for v in fake.verbs() if v != "showvminfo"] == ["snapshot restore", "startvm"]


def test_a_session_after_a_crash_still_reverts_first() -> None:
    """The last session died with the VM running and a disc in the drive: the next one must not trust that state."""
    crashed = clean_values() | {"VMState": q("running"), '"SATA-1-0"': q(r"C:\\target.iso")}
    fake = FakeVBox(crashed)
    asyncio.run(controller(fake).revert_and_start())
    steps = [v for v in fake.verbs() if v != "showvminfo"]
    assert steps == ["controlvm poweroff", "snapshot restore", "startvm"]
    assert fake.values['"SATA-1-0"'] == q("emptydrive")


@pytest.mark.parametrize("state", ["aborted", "saved", "paused", "stuck", "gurumeditation"])
def test_every_state_other_than_a_clean_poweroff_ends_with_the_restore(state: str) -> None:
    fake = FakeVBox(clean_values() | {"VMState": q(state)})
    asyncio.run(controller(fake).revert_and_start())
    assert fake.verbs().index("snapshot restore") < fake.verbs().index("startvm")


def test_problems_run_before_every_session() -> None:
    fake = FakeVBox(clean_values() | {"nic1": q("nat"), "VMState": q("running")})
    with pytest.raises(VmError, match="network adapter 1"):
        asyncio.run(controller(fake).revert_and_start())
    assert fake.verbs() == ["showvminfo"]  # nothing was powered off, restored or started


def test_problems_run_again_after_the_restore_and_before_startvm() -> None:
    """The snapshot itself brings its settings back: one taken with an adapter must never boot."""
    fake = FakeVBox(restoring=clean_values() | {"nic2": q("intnet")})
    with pytest.raises(VmError, match="network adapter 2"):
        asyncio.run(controller(fake).revert_and_start())
    assert "startvm" not in fake.verbs() and "snapshot restore" in fake.verbs()
    assert fake.values["VMState"] == q("poweroff")


def test_a_failed_restore_stops_the_session_with_the_reason() -> None:
    fake = FakeVBox()
    fake.refuse["snapshot"] = VBoxResult(1, "", "VBoxManage: error: Snapshot 'rea-clean' not found", False)
    with pytest.raises(VmError, match="not found"):
        asyncio.run(controller(fake).revert_and_start())
    assert "startvm" not in fake.verbs()


def test_a_start_that_never_reaches_the_agent_powers_off_and_raises() -> None:
    fake = FakeVBox()

    async def never() -> None:
        await asyncio.sleep(30)

    with pytest.raises(VmError, match="did not answer"):
        asyncio.run(controller(fake, boot_timeout_s=0.05).revert_and_start(never))
    assert fake.verbs()[-1] == "controlvm poweroff" and fake.values["VMState"] == q("poweroff")


def test_a_start_where_the_wait_fails_powers_off_and_raises() -> None:
    fake = FakeVBox()

    async def broken() -> None:
        raise ConnectionError("pipe busy")

    with pytest.raises(VmError, match="pipe busy"):
        asyncio.run(controller(fake).revert_and_start(broken))
    assert fake.verbs()[-1] == "controlvm poweroff"


def test_a_start_that_reaches_the_agent_leaves_the_vm_running() -> None:
    fake = FakeVBox()
    seen: list[str] = []

    async def hello() -> None:
        seen.append("hello")

    asyncio.run(controller(fake).revert_and_start(hello))
    assert seen == ["hello"] and fake.values["VMState"] == q("running")


def test_stop_powers_a_running_vm_off_and_leaves_an_off_vm_alone() -> None:
    running = FakeVBox(clean_values() | {"VMState": q("running")})
    asyncio.run(controller(running).stop())
    assert running.verbs() == ["showvminfo", "controlvm poweroff"]
    off = FakeVBox()
    asyncio.run(controller(off).stop())
    assert off.verbs() == ["showvminfo"]


def test_a_guest_that_powered_itself_off_is_reported_as_off() -> None:
    """The evaluation licence shuts the guest down after one hour: the session is lost, not hung."""
    fake = FakeVBox()
    assert asyncio.run(controller(fake).state()) == "poweroff"
    fake.values["VMState"] = q("running")
    assert asyncio.run(controller(fake).state()) == "running"


# --------------------------------------------------------------------------- #
# Target disc
# --------------------------------------------------------------------------- #


def test_attach_disc_uses_storageattach_with_the_iso_and_detach_empties_the_drive(tmp_path: Path) -> None:
    iso = tmp_path / "target.iso"
    iso.write_bytes(b"x")
    fake = FakeVBox()
    asyncio.run(controller(fake).attach_disc(iso))
    asyncio.run(controller(fake).detach_disc())
    attach, detach = fake.calls
    assert attach == ("storageattach", NAME, "--storagectl", "SATA", "--port", "1", "--device", "0", "--type", "dvddrive", "--medium", str(iso))
    assert detach == ("storageattach", NAME, "--storagectl", "SATA", "--port", "1", "--device", "0", "--type", "dvddrive", "--medium", "emptydrive")


def test_attach_disc_refuses_anything_that_is_not_an_existing_absolute_iso(tmp_path: Path) -> None:
    not_iso = tmp_path / "target.exe"
    not_iso.write_bytes(b"x")
    for bad in (not_iso, tmp_path / "missing.iso", Path("relative.iso")):
        fake = FakeVBox()
        with pytest.raises(VmError):
            asyncio.run(controller(fake).attach_disc(bad))
        assert fake.calls == []


def test_a_vboxmanage_failure_becomes_a_vm_error_with_its_first_line(tmp_path: Path) -> None:
    iso = tmp_path / "t.iso"
    iso.write_bytes(b"x")
    fake = FakeVBox()
    fake.refuse["storageattach"] = VBoxResult(1, "", "VBoxManage: error: The medium is locked\nmore detail", False)
    with pytest.raises(VmError, match="medium is locked") as caught:
        asyncio.run(controller(fake).attach_disc(iso))
    assert "more detail" not in str(caught.value)


# --------------------------------------------------------------------------- #
# The real runner: one VBoxManage process per call, no shell, no host secrets
# --------------------------------------------------------------------------- #


class FakeLauncher:
    def __init__(self, output: ProcessOutput | None = None, *, raises: Exception | None = None) -> None:
        self.output = output or ProcessOutput(0, b"out", b"", False, False)
        self.raises = raises
        self.calls: list[tuple[tuple[str, ...], dict[str, str], float]] = []

    async def run(self, argv: Sequence[str], *, env: Mapping[str, str], timeout_s: float, max_output: int) -> ProcessOutput:
        self.calls.append((tuple(argv), dict(env), timeout_s))
        if self.raises is not None:
            raise self.raises
        return self.output


def test_the_runner_runs_vboxmanage_directly_with_only_the_few_variables_it_needs() -> None:
    launcher = FakeLauncher()
    runner = ProcessVBoxRunner("C:/VBox/VBoxManage.exe", launcher, {"PATH": "p", "USERPROFILE": "u", "AWS_SECRET_ACCESS_KEY": "s", "REA_VM_NAME": "n"})
    result = asyncio.run(runner.run("showvminfo", NAME))
    assert result == VBoxResult(0, "out", "", False)
    argv, env, _ = launcher.calls[0]
    assert argv == ("C:/VBox/VBoxManage.exe", "showvminfo", NAME)
    assert env == {"PATH": "p", "USERPROFILE": "u"}


def test_a_vboxmanage_that_cannot_start_or_times_out_is_a_vm_error() -> None:
    from rea_mcp.core.router import SandboxUnavailableError

    missing = ProcessVBoxRunner("VBoxManage", FakeLauncher(raises=SandboxUnavailableError("cannot execute podman: OSError")), {})
    with pytest.raises(VmError, match="VBoxManage"):
        asyncio.run(missing.run("list"))
    slow = ProcessVBoxRunner("VBoxManage", FakeLauncher(ProcessOutput(-1, b"", b"", True, False)), {})
    with pytest.raises(VmError, match="did not finish"):
        asyncio.run(slow.run("list"))


# --------------------------------------------------------------------------- #
# The Windows hypervisor: VirtualBox is stable only with it off (spike S1)
# --------------------------------------------------------------------------- #


def powershell_says(text: str, code: int = 0) -> FakeLauncher:
    return FakeLauncher(ProcessOutput(code, text.encode(), b"", False, False))


def test_a_windows_hypervisor_that_is_on_is_named_as_a_problem() -> None:
    found = asyncio.run(host_hypervisor_problem(powershell_says("True\r\n"), "powershell.exe", {}, windows=True))
    assert found is not None and "hypervisor" in found and "vm-setup" in found


def test_a_windows_hypervisor_that_is_off_is_no_problem_and_other_systems_are_not_asked() -> None:
    assert asyncio.run(host_hypervisor_problem(powershell_says("False\r\n"), "powershell.exe", {}, windows=True)) is None
    other = powershell_says("True")
    assert asyncio.run(host_hypervisor_problem(other, "powershell.exe", {}, windows=False)) is None and other.calls == []


def test_an_answer_that_is_neither_true_nor_false_is_reported_not_guessed() -> None:
    found = asyncio.run(host_hypervisor_problem(powershell_says("???"), "powershell.exe", {}, windows=True))
    assert found is not None and "could not" in found


# --------------------------------------------------------------------------- #
# rea-mcp-doctor --vm
# --------------------------------------------------------------------------- #


def run_doctor(tmp_path: Path, *args: str, env: Mapping[str, str] | None = None, vm: doctor.VmCheck | None = None) -> tuple[int, str]:
    lines: list[str] = []
    base = {"REA_ALLOWED_ROOTS": str(tmp_path), "REA_LEDGER_DIR": str(tmp_path / "ledger")}
    code = doctor.main(
        list(args), emit=lines.append, environ={**base, **(env or {})}, factories=factories(), sandbox=no_sandbox,
        vm=vm if vm is not None else doctor.live_vm,
    )
    return code, "\n".join(lines)


def refuse_to_run(env: Mapping[str, str]) -> Sequence[Check]:
    raise AssertionError("the VM check must only run with --vm")


def test_the_vm_check_runs_only_with_the_vm_flag(tmp_path: Path) -> None:
    code, out = run_doctor(tmp_path, vm=refuse_to_run)
    assert code == 0 and "vm:" not in out


def test_doctor_vm_passes_a_sealed_vm(tmp_path: Path) -> None:
    code, out = run_doctor(tmp_path, "--vm", vm=lambda env: (Check("vm: isolation", True, "rea-vm sealed"),))
    assert code == 0 and "[ok] vm: isolation" in out and "HEALTHY" in out


def test_doctor_vm_fails_with_an_adapter_and_names_it(tmp_path: Path) -> None:
    fake = FakeVBox(clean_values() | {"nic1": q("nat")})
    checks = doctor.vm_checks(VmSettings(NAME, "rea-clean", None), fake, hypervisor=None)
    code, out = run_doctor(tmp_path, "--vm", vm=lambda env: asyncio.run(checks))
    assert code == 1 and "[FAIL] vm: isolation" in out and "network adapter 1" in out and "UNHEALTHY" in out


def test_doctor_vm_reports_a_sealed_vm_with_its_state_and_snapshot() -> None:
    checks = asyncio.run(doctor.vm_checks(VmSettings(NAME, "rea-clean", None), FakeVBox(), hypervisor=None))
    assert all(check.ok for check in checks)
    text = " ".join(f"{check.name} {check.detail}" for check in checks)
    assert "rea-vm" in text and "poweroff" in text and "rea-clean" in text


def test_doctor_vm_lists_the_debugger_tools_as_on_only_when_the_vm_is_sealed() -> None:
    sealed = asyncio.run(doctor.vm_checks(VmSettings(NAME, "rea-clean", None), FakeVBox(), hypervisor=None))
    listing = next(check for check in sealed if check.name == "vm: debugger tools")
    assert listing.ok and all(name in listing.detail for name in ("debug_registers", "debugger_control", "write_memory"))
    assert "available" in listing.detail
    open_vm = asyncio.run(doctor.vm_checks(VmSettings(NAME, "rea-clean", None), FakeVBox(clean_values() | {"nic1": q("nat")}), hypervisor=None))
    off = next(check for check in open_vm if check.name == "vm: debugger tools")
    assert not off.ok and "unavailable" in off.detail


def test_doctor_vm_fails_when_the_windows_hypervisor_is_on() -> None:
    checks = asyncio.run(doctor.vm_checks(VmSettings(NAME, "rea-clean", None), FakeVBox(), hypervisor="the Windows hypervisor is on (see docs/vm-setup.md)"))
    bad = [check for check in checks if not check.ok]
    assert len(bad) == 1 and "hypervisor" in bad[0].name


def test_doctor_vm_without_a_configured_vm_fails_and_says_what_to_set(tmp_path: Path) -> None:
    code, out = run_doctor(tmp_path, "--vm")
    assert code == 1 and "REA_VM_NAME" in out


def test_doctor_vm_with_an_unusable_setting_fails_with_the_reason(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # the server's configuration check refuses it first, like every other bad setting (exit 2, the reason on stderr)
    code, out = run_doctor(tmp_path, "--vm", env={"REA_VM_NAME": "-bad"})
    assert code == 2 and out == "" and "REA_VM_NAME" in capsys.readouterr().err
