"""``rea-mcp-setup``: from an installed package to a working server, in one command.

    rea-mcp-setup --workspace ~/workspace/rea-data --register claude-desktop

It checks the machine, shows what it will do and asks once, downloads the pinned inputs, builds the sandbox image, prepares
the workspace (``rea-mcp-bootstrap``), checks the result (``rea-mcp-doctor --sandbox``) and adds the server to a client
(``rea-mcp-register``). The first step that fails stops it, and running it again goes on from there: what is already done is
not done twice.

It never runs a step that needs administrator rights. If one is missing it prints the exact steps, changes nothing and exits 3.
"""

from __future__ import annotations

import argparse
import os
import shutil
import sys
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Final, Protocol
from urllib.parse import urlsplit

from pydantic import TypeAdapter, ValidationError

from rea_mcp import bootstrap, doctor, ghidra_image, hostconfig
from rea_mcp.adapters.podman_runner import DEFAULT_IMAGE, is_local_connection, mount_source
from rea_mcp.bootstrap import BootstrapError, CommandResult, CommandRunner, SandboxVerifier, SubprocessCommands
from rea_mcp.core.programs import find_program, windows_powershell
from rea_mcp.core.router import SandboxUnavailableError
from rea_mcp.fetch import FetchError, Opener, fetch_input, https_opener
from rea_mcp.register import RegisterError, entries_written_before, register

DONE: Final = 0
FAILED: Final = 1
BAD_ARGUMENTS: Final = 2
NOT_READY: Final = 3

INPUTS_DIR: Final = "sandbox-inputs"
EXTRACT_DIR: Final = "extracted"
MIN_FREE_BYTES: Final = 15 * 10**9
_PROBE_S: Final = 60.0
_PULL_S: Final = 1_800.0
_BUILD_S: Final = 3_600.0
_ADMIN: Final = "in PowerShell as administrator: "


class SetupError(Exception):
    """A step failed; the message says which and why."""


@dataclass(frozen=True, slots=True)
class Problem:
    """Something on this computer that has to be there first, and the steps that put it there."""

    what: str
    steps: tuple[str, ...]


def _free_bytes(path: Path) -> int:
    while not path.exists():
        path = path.parent
    return shutil.disk_usage(path).free


class Doctor(Protocol):
    def __call__(self, argv: Sequence[str], *, emit: Callable[[str], None], environ: Mapping[str, str]) -> int: ...


@dataclass(slots=True)
class Machine:
    """Everything setup touches outside its own process, so the tests can stand in for it."""

    commands: CommandRunner = field(default_factory=SubprocessCommands)
    which: Callable[[str], str | None] = find_program
    environ: Mapping[str, str] = field(default_factory=lambda: dict(os.environ))
    windows: bool = sys.platform == "win32"
    home: Path = field(default_factory=Path.home)
    free_bytes: Callable[[Path], int] = _free_bytes
    opener: Opener = field(default_factory=https_opener)
    pins: Sequence[ghidra_image.PinnedInput] = ghidra_image.PINNED_INPUTS
    ask: Callable[[str], str] = input
    emit: Callable[[str], None] = print
    verifier: SandboxVerifier = bootstrap.live_sandbox_verifier
    doctor: Doctor = doctor.main

    def run(self, *argv: str, timeout_s: float = _PROBE_S) -> CommandResult:
        return self.commands.run(argv, env=bootstrap.podman_environment(self.environ), timeout_s=timeout_s)


# --------------------------------------------------------------------------- #
# Is the machine ready?
# --------------------------------------------------------------------------- #

_MACHINES: Final[TypeAdapter[list[dict[str, object]] | None]] = TypeAdapter(list[dict[str, object]] | None)


def _windows_problems(machine: Machine) -> list[Problem]:
    wsl = machine.which("wsl")
    if wsl is None or machine.run(wsl, "--status").returncode != 0:
        return [Problem("WSL 2 is not installed (Podman runs in it)", (f"{_ADMIN}wsl --install --no-distribution", "restart Windows"))]
    asked = machine.run(
        windows_powershell(machine.environ), "-NoProfile", "-NonInteractive", "-Command",
        "(Get-CimInstance Win32_ComputerSystem).HypervisorPresent",
    )
    if asked.returncode == 0 and asked.stdout.strip().lower() == "false":
        return [Problem("the Windows hypervisor is off, so WSL 2 cannot start", (
            f"{_ADMIN}bcdedit /set hypervisorlaunchtype auto",
            "restart Windows (if it is still off after that, turn on virtualization in the BIOS or UEFI settings)",
            "if you use the VirtualBox analysis VM: it needs the hypervisor off, so the two cannot run at the same time",
        ))]
    return []


def _podman_machine_problem(machine: Machine, podman: str, error: str) -> Problem:
    listing = machine.run(podman, "machine", "list", "--format", "json")
    try:
        machines = _MACHINES.validate_json(listing.stdout.strip() or "null") or []
    except ValidationError:
        machines = []
    if listing.returncode == 0 and not machines:
        return Problem("Podman has no machine yet", ("podman machine init", "podman machine start"))
    if machines and not any(m.get("Running") is True for m in machines):
        return Problem("the Podman machine is not running", ("podman machine start",))
    return Problem(f"Podman does not answer ({error})", ("podman machine stop", "podman machine start"))


def _podman_problems(machine: Machine) -> list[Problem]:
    podman = machine.which("podman")
    if podman is None:
        steps: tuple[str, ...] = (
            ("winget install -e --id RedHat.Podman", "open a new PowerShell", "podman machine init", "podman machine start")
            if machine.windows else ("install Podman with your package manager, for example: sudo apt install podman",)
        )
        return [Problem("Podman is not installed", steps)]
    info = machine.run(podman, "info", "--format", "{{.Host.Security.Rootless}}")
    if info.returncode != 0:
        error = bootstrap.first_line(info.stderr)
        return [_podman_machine_problem(machine, podman, error) if machine.windows
                else Problem(f"Podman does not answer ({error})", ("run `podman info` and fix what it reports",))]
    if info.stdout.strip().lower() != "true":
        steps = (
            ("podman machine stop", "podman machine set --rootful=false", "podman machine start")
            if machine.windows else ("run this as your own user, not as root or with sudo",)
        )
        return [Problem("Podman runs with root rights; only a rootless Podman is used", steps)]
    if machine.windows:
        listing = machine.run(podman, "system", "connection", "list", "--format", "{{.Default}} {{.URI}}")
        default = [line[5:].strip() for line in listing.stdout.splitlines() if line.startswith("true ")]
        if len(default) != 1 or not is_local_connection(default[0]):
            return [Problem("Podman's default connection is not a machine on this computer", (
                "podman system connection list", "podman system connection default <the name of your podman machine>",
            ))]
    return []


def claude_desktop_configs(environ: Mapping[str, str]) -> list[Path]:
    """The config file of each Claude Desktop found: the normal install, the Microsoft Store one, and its newer data folder."""
    name = "claude_desktop_config.json"
    folders: list[Path] = []
    if roaming := environ.get("APPDATA"):
        folders.append(Path(roaming) / "Claude")
    if local := environ.get("LOCALAPPDATA"):
        folders += sorted((Path(local) / "Packages").glob("Claude_*/LocalCache/Roaming/Claude"))
        folders += sorted((Path(local) / "Claude-Data").glob("claude_*"))
    if not folders and (home := environ.get("HOME")):
        folders += [Path(home) / "Library" / "Application Support" / "Claude", Path(home) / ".config" / "Claude"]
    found = [folder / name for folder in folders if folder.is_dir()]
    return [path for path in found if path.is_file()] or found  # the ones in use, if any is


def client_configs(target: str | None, machine: Machine) -> tuple[list[Path], list[Problem]]:
    if target is None:
        return [], []
    if target == "claude-desktop":
        found = claude_desktop_configs(machine.environ)
        return found, [] if found else [Problem("Claude Desktop was not found", ("install it and start it once, or give --register the path of the config file",))]
    if target == "claude-code":
        config = Path(machine.environ.get("CLAUDE_CONFIG_DIR") or machine.home) / ".claude.json"
        return [config], [] if config.is_file() else [Problem("Claude Code was not found", ("install it and start it once, or give --register the path of the config file",))]
    return [Path(target).expanduser().absolute()], []


def image_ready(machine: Machine, podman: str) -> bool:
    asked = machine.run(podman, "image", "inspect", "--format", "{{json .Labels}}", ghidra_image.IMAGE)
    facts = ghidra_image.ImageFacts(present=asked.returncode == 0, labels=ghidra_image.parse_labels(asked.stdout))
    return not ghidra_image.check_image(facts)


# --------------------------------------------------------------------------- #
# The steps
# --------------------------------------------------------------------------- #


def _checked_workspace(raw: Path, machine: Machine) -> Path:
    """The full path, refused here if a later step could not take it."""
    root = bootstrap.resolve_workspace(raw)
    if os.pathsep in str(root):
        raise BootstrapError(f"{root}: choose a folder without {os.pathsep!r} in its path")
    for what, path in (("the workspace", root), ("the folder for temporary files", Path(tempfile.gettempdir()).resolve())):
        try:
            mount_source(path, machine.windows)
        except SandboxUnavailableError as exc:
            raise BootstrapError(f"{what}, {path}, cannot be used with Podman: {exc.message}") from exc
    return root


def _megabytes(size: int) -> str:
    return f"{size / 1e6:,.0f} MB" if size >= 1e6 else f"{size / 1e3:,.0f} KB"


def _download(machine: Machine, inputs: Path) -> None:
    for number, pin in enumerate(machine.pins, 1):
        label = f"  [{number}/{len(machine.pins)}] {pin.name}"
        if not (inputs / pin.name).exists():
            machine.emit(f"{label}: {_megabytes(pin.size)} from {urlsplit(pin.url).hostname} ...")
        try:
            result = fetch_input(pin, inputs, machine.opener)
        except FetchError as exc:
            raise SetupError(str(exc)) from exc
        machine.emit(f"{label}: {'already there' if result == 'present' else 'downloaded'}, size and SHA-256 are right")


def _build(machine: Machine, podman: str, inputs: Path) -> None:
    for image in (ghidra_image.BASE_IMAGE, DEFAULT_IMAGE):
        if machine.run(podman, "image", "exists", image).returncode != 0:
            machine.emit(f"  pulling {image} ...")
            pulled = machine.run(podman, "pull", "--quiet", image, timeout_s=_PULL_S)
            if pulled.returncode != 0:
                raise SetupError(f"could not pull {image}: {bootstrap.first_line(pulled.stderr)}")
    try:
        argv = ghidra_image.build_argv(podman=podman, inputs=inputs, pins=machine.pins)
    except ghidra_image.InputError as exc:
        raise SetupError(f"refusing to build: {exc}") from exc
    machine.emit(f"  building {ghidra_image.IMAGE}; this takes several minutes ...")
    built = machine.run(*argv, timeout_s=_BUILD_S)
    if built.returncode != 0:
        tail = "\n".join((built.stderr or built.stdout).strip().splitlines()[-8:])
        raise SetupError(f"the image build failed:\n{tail}")
    if not image_ready(machine, podman):
        raise SetupError(f"{ghidra_image.IMAGE} was built, but its labels are not the pinned ones")


def _show_plan(machine: Machine, root: Path, ready: bool, knowledge: bool, configs: Sequence[Path]) -> None:
    machine.emit(f"This will prepare {root}:")
    if ready:
        machine.emit("  - the sandbox image is already built: nothing to download for it")
    else:
        missing = [pin for pin in machine.pins if not (root / INPUTS_DIR / pin.name).exists()]
        hosts = ", ".join(sorted({urlsplit(pin.url).hostname or "" for pin in missing}))
        if missing:
            machine.emit(f"  - download {len(missing)} files, {_megabytes(sum(pin.size for pin in missing))}, from {hosts}")
        machine.emit("  - pull two Python base images from docker.io, and build the sandbox image")
    if knowledge:
        machine.emit(f"  - fetch {len(bootstrap.REPOSITORIES)} reference repositories from github.com")
    machine.emit(f"  - write {root / hostconfig.HOST_CONFIG_NAME} (your own settings in it are kept, the old file is backed up)")
    for config in configs:
        machine.emit(f"  - add the server to {config} (other servers are kept, the old file is backed up)")
    machine.emit("  Everything runs as you, without administrator rights. Privileged tools stay off.")


def run_setup(args: argparse.Namespace, machine: Machine) -> int:
    root = _checked_workspace(args.workspace, machine)
    host_config = root / hostconfig.HOST_CONFIG_NAME
    bootstrap.read_host_config(host_config)  # one that cannot be read is better found before the download

    problems = _windows_problems(machine) if machine.windows else []
    problems += _podman_problems(machine)
    podman = machine.which("podman")
    ready = podman is not None and not problems and image_ready(machine, podman)
    if args.knowledge and machine.which("git") is None:
        steps = ("winget install -e --id Git.Git", "open a new PowerShell") if machine.windows else ("install git with your package manager",)
        problems.append(Problem("git is not installed (it fetches the reference repositories)", (*steps, "or add --no-knowledge to do without them")))
    if not ready:
        for where in dict.fromkeys((root.anchor, machine.home.anchor)):  # the workspace, and Podman's own storage
            free = machine.free_bytes(root if where == root.anchor else machine.home)
            if free < MIN_FREE_BYTES:
                problems.append(Problem(f"only {free / 1e9:.1f} GB are free on {where}; the image needs 15 GB", (f"free up space on {where}",)))
    configs, missing_client = client_configs(args.register, machine)
    problems += missing_client
    if problems or podman is None:
        machine.emit("This computer is not ready yet. Nothing was changed. Do these steps, then run the same command again:")
        for number, problem in enumerate(problems, 1):
            machine.emit(f"{number}. {problem.what}")
            for step in problem.steps:
                machine.emit(f"     {step}")
        return NOT_READY

    _show_plan(machine, root, ready, args.knowledge, configs)
    if args.dry_run:
        machine.emit("Dry run: nothing was changed.")
        return DONE
    if not args.yes:
        try:
            answer = machine.ask("Go on? [y/N] ")
        except EOFError:
            answer = ""
        if answer.strip().lower() not in {"y", "yes"}:
            machine.emit("Stopped. Nothing was changed.")
            return FAILED

    layout = bootstrap.create_layout(root)
    bootstrap.private_dir(layout.targets / EXTRACT_DIR)
    if ready:
        machine.emit("1/4 sandbox image: already built from the pinned inputs")
    else:
        machine.emit("1/4 sandbox image")
        inputs = root / INPUTS_DIR
        bootstrap.private_dir(inputs)
        _download(machine, inputs)
        _build(machine, podman, inputs)

    machine.emit("2/4 workspace")
    options = ["--workspace", str(root), "--ida-pro-url", "none", "--ida-free-url", "none", "--ghidra-url", "none"]
    code = bootstrap.main(
        options if args.knowledge else [*options, "--skip-clone"],
        commands=machine.commands, which=machine.which, verifier=machine.verifier, emit=lambda line: machine.emit(f"  {line}"),
        environ=machine.environ, now=lambda: datetime.now(UTC),
        extra={"REA_GHIDRA_HEADLESS": "on", "REA_EXTRACT_DIR": str(layout.targets / EXTRACT_DIR)},
    )
    if code != 0:
        raise SetupError("preparing the workspace failed (see the lines above)")

    machine.emit("3/4 check")
    if machine.doctor(["--host-config", str(host_config), "--sandbox"], emit=lambda line: machine.emit(f"  {line}"), environ=machine.environ) != 0:
        raise SetupError("rea-mcp-doctor found a problem (see the lines above); the server was not added to a client")

    if not configs:
        machine.emit(f"4/4 done. Import {host_config} into your MCP client, or run this again with --register.")
        return DONE
    machine.emit("4/4 client")
    for config in configs:
        try:
            machine.emit(f"  {register(host_config, config, ours=entries_written_before(host_config))}")
        except RegisterError as exc:
            raise SetupError(
                f"{exc}\nTo replace that entry: rea-mcp-register --host-config \"{host_config}\" --config \"{config}\" --replace"
            ) from exc
    machine.emit("Done. Quit the client completely and open it again.")
    return DONE


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="rea-mcp-setup", description="Set up rea-mcp in one command: sandbox image, workspace, check, client.")
    parser.add_argument("--workspace", type=Path, required=True, help="folder to create or use, e.g. ~/workspace/rea-data")
    parser.add_argument("--register", metavar="CLIENT", help="add the server to a client: claude-desktop, claude-code, or the path of a config file")
    parser.add_argument("--no-knowledge", dest="knowledge", action="store_false", help="do without the reference repositories (then git is not needed)")
    parser.add_argument("--dry-run", action="store_true", help="check the computer and show the plan; change nothing")
    parser.add_argument("--yes", action="store_true", help="do not ask before starting")
    return parser


def main(argv: Sequence[str] | None = None, *, machine: Machine | None = None) -> int:
    args = build_parser().parse_args(argv)
    if machine is None:
        for stream in (sys.stdout, sys.stderr):  # an old console cannot print every letter a folder name can have
            if hasattr(stream, "reconfigure"):
                stream.reconfigure(errors="backslashreplace", line_buffering=True)
        machine = Machine()
    try:
        return run_setup(args, machine)
    except BootstrapError as exc:
        print(f"rea-mcp-setup: {exc}", file=sys.stderr)
        return BAD_ARGUMENTS
    except SetupError as exc:
        print(f"rea-mcp-setup: {exc}\nWhat is done stays done: fix this and run the same command again.", file=sys.stderr)
        return FAILED
    except KeyboardInterrupt:
        print("rea-mcp-setup: stopped; run the same command again to go on", file=sys.stderr)
        return FAILED


if __name__ == "__main__":
    raise SystemExit(main())
