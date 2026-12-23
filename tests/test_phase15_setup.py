"""Phase 15.4: ``rea-mcp-setup`` and its downloader, against a real HTTPS server on this computer and stand-ins for podman,
WSL and git. Nothing here reaches the network or a real container."""

from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import json
import os
import ssl
import sys
import threading
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PureWindowsPath

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from rea_mcp import bootstrap, doctor, ghidra_image, hostconfig, setup_cli
from rea_mcp.adapters import podman_runner
from rea_mcp.adapters.podman_runner import SandboxLimits, build_podman_argv
from rea_mcp.bootstrap import CommandResult
from rea_mcp.fetch import FetchError, Opener, fetch_input, https_opener
from rea_mcp.ghidra_image import PinnedInput
from rea_mcp.core.router import SandboxUnavailableError
from rea_mcp.sandbox_check import Check

GOOD = b"the pinned bytes " * 5_000
PAGE = b"<!DOCTYPE html><title>Sign in to the network</title>"

# --------------------------------------------------------------------------- #
# A publisher on this computer
# --------------------------------------------------------------------------- #


class _Publisher(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _Handler)
        self.asked: list[str] = []
        self.sent = 0
        self.broken: set[str] = set()  # paths that break off halfway
        self.busy = 0  # so many answers are "504, try again later"

    def handle_error(self, request: object, client_address: object) -> None:
        """A client that hangs up early is part of the tests."""


class _Handler(BaseHTTPRequestHandler):
    server: _Publisher

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002  (the base class's name)
        """Quiet."""

    def _head(self, status: int, headers: Mapping[str, str]) -> None:
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802  (the base class's name)
        self.server.asked.append(self.path)
        port = self.server.server_address[1]
        if self.server.busy:
            self.server.busy -= 1
            self._head(504, {"Content-Length": "0"})
        elif self.path in self.server.broken:
            self._head(200, {"Content-Length": str(len(GOOD))})
            self.wfile.write(GOOD[: len(GOOD) // 2])
        elif self.path == "/page":
            self._head(200, {"Content-Type": "text/html"})
            self.wfile.write(PAGE)
        elif self.path == "/endless":
            self._head(200, {})
            for _ in range(1_000):  # 64 MB, unless the client hangs up
                self.wfile.write(b"x" * 65_536)
                self.server.sent += 65_536
        elif self.path == "/to-http":
            self._head(302, {"Location": f"http://127.0.0.1:{port}/good"})
        elif self.path == "/to-https":
            self._head(302, {"Location": f"https://127.0.0.1:{port}/good"})
        elif self.path == "/gone":
            self._head(404, {"Content-Length": "0"})
        else:
            self._head(200, {"Content-Length": str(len(GOOD))})
            self.wfile.write(GOOD)


@pytest.fixture(scope="module")
def tls(tmp_path_factory: pytest.TempPathFactory) -> tuple[ssl.SSLContext, ssl.SSLContext]:
    """(server, client): a throw-away certificate for 127.0.0.1 that only this client trusts."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "rea test")])
    now = dt.datetime.now(dt.UTC)
    certificate = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(hours=1)).not_valid_after(now + dt.timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, hashes.SHA256())
    )
    pem = certificate.public_bytes(serialization.Encoding.PEM)
    file = tmp_path_factory.mktemp("tls") / "server.pem"
    file.write_bytes(pem + key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(file)
    return server, ssl.create_default_context(cadata=pem.decode("ascii"))


@pytest.fixture
def publisher(tls: tuple[ssl.SSLContext, ssl.SSLContext], monkeypatch: pytest.MonkeyPatch) -> Iterator[_Publisher]:
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.setattr("rea_mcp.fetch.RETRY_PAUSES_S", (0.0, 0.0))
    server = _Publisher()
    server.socket = tls[0].wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()


@pytest.fixture
def opener(tls: tuple[ssl.SSLContext, ssl.SSLContext]) -> Opener:
    return https_opener(tls[1])


def _pin(publisher: _Publisher, path: str = "/good", name: str = "tool.zip", data: bytes = GOOD) -> PinnedInput:
    url = f"https://127.0.0.1:{publisher.server_address[1]}{path}"
    return PinnedInput(name, hashlib.sha256(data).hexdigest(), len(data), f"io.test.{name}", url)


# --------------------------------------------------------------------------- #
# The downloader
# --------------------------------------------------------------------------- #


def test_a_pinned_file_is_downloaded_once(publisher: _Publisher, opener: Opener, tmp_path: Path) -> None:
    pin = _pin(publisher, "/to-https")  # publishers redirect to their storage
    assert fetch_input(pin, tmp_path, opener) == "downloaded"
    assert (tmp_path / "tool.zip").read_bytes() == GOOD
    assert fetch_input(pin, tmp_path, opener) == "present"
    assert publisher.asked == ["/to-https", "/good"]
    assert [p.name for p in tmp_path.iterdir()] == ["tool.zip"]


def test_a_file_already_there_with_a_wrong_hash_is_named_and_not_deleted(publisher: _Publisher, opener: Opener, tmp_path: Path) -> None:
    mine = tmp_path / "tool.zip"
    mine.write_bytes(b"y" * len(GOOD))
    with pytest.raises(FetchError, match="tool.zip.*SHA-256.*does not delete it"):
        fetch_input(_pin(publisher), tmp_path, opener)
    assert mine.read_bytes() == b"y" * len(GOOD)
    assert publisher.asked == []


def test_a_wrong_file_of_the_right_size_is_thrown_away(publisher: _Publisher, opener: Opener, tmp_path: Path) -> None:
    good = _pin(publisher)
    pin = PinnedInput(good.name, "0" * 64, good.size, good.label, good.url)
    with pytest.raises(FetchError, match="is not the pinned file .SHA-256"):
        fetch_input(pin, tmp_path, opener)
    assert list(tmp_path.iterdir()) == []


def test_an_answer_that_never_ends_is_cut_at_the_pinned_size(publisher: _Publisher, opener: Opener, tmp_path: Path) -> None:
    with pytest.raises(FetchError, match="larger than the expected"):
        fetch_input(_pin(publisher, "/endless"), tmp_path, opener)
    assert list(tmp_path.iterdir()) == []
    assert publisher.sent < 32 * 65_536 * 10  # hung up long before the 64 MB


def test_a_redirect_to_http_is_refused(publisher: _Publisher, opener: Opener, tmp_path: Path) -> None:
    with pytest.raises(FetchError, match="not https"):
        fetch_input(_pin(publisher, "/to-http"), tmp_path, opener)
    assert publisher.asked == ["/to-http"]
    for url in ("http://127.0.0.1/x", "file:///etc/passwd", "ftp://127.0.0.1/x"):
        with pytest.raises(FetchError, match="not https"):
            opener(url)


def test_a_login_page_instead_of_the_file_is_explained(publisher: _Publisher, opener: Opener, tmp_path: Path) -> None:
    with pytest.raises(FetchError, match="web page came back.*sign-in page.*in a browser"):
        fetch_input(_pin(publisher, "/page"), tmp_path, opener)
    assert list(tmp_path.iterdir()) == []


def test_a_server_that_is_busy_for_a_moment_is_asked_again(publisher: _Publisher, opener: Opener, tmp_path: Path) -> None:
    publisher.busy = 2  # GitHub did this on the first real run
    assert fetch_input(_pin(publisher), tmp_path, opener) == "downloaded"
    assert len(publisher.asked) == 3
    publisher.busy = 9
    with pytest.raises(FetchError, match="HTTP 504"):
        fetch_input(_pin(publisher, name="other.zip"), tmp_path, opener)
    assert publisher.busy == 6  # three times, not for ever


def test_an_untrusted_certificate_and_a_missing_file_are_one_line_errors(publisher: _Publisher, opener: Opener, tmp_path: Path) -> None:
    with pytest.raises(FetchError, match="HTTP 404"):
        fetch_input(_pin(publisher, "/gone"), tmp_path, opener)
    assert publisher.asked == ["/gone"]  # asking again would not help
    with pytest.raises(FetchError, match="certificate"):
        fetch_input(_pin(publisher), tmp_path, https_opener())
    assert list(tmp_path.iterdir()) == []


def test_a_link_under_the_finished_name_is_refused(publisher: _Publisher, opener: Opener, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("rea_mcp.fetch.path_is_link", lambda path: True)
    with pytest.raises(FetchError, match="is a link"):
        fetch_input(_pin(publisher), tmp_path, opener)


def test_every_pinned_input_has_an_https_address_of_its_publisher() -> None:
    hosts = {
        "github.com", "files.pythonhosted.org", "nodejs.org", "registry.npmjs.org", "builds.dotnet.microsoft.com",
        "api.nuget.org", "deb.debian.org",
    }
    for pin in ghidra_image.PINNED_INPUTS:
        scheme, _, rest = pin.url.partition("://")
        assert scheme == "https" and rest.split("/")[0] in hosts, pin.name
    assert len({pin.url for pin in ghidra_image.PINNED_INPUTS}) == 16


# --------------------------------------------------------------------------- #
# The command
# --------------------------------------------------------------------------- #


@dataclass
class FakeCommands:
    wsl: int = 0
    hypervisor: str = "True"
    rootless: str = "true"
    podman_info: int = 0
    machines: str = '[{"Name": "podman-machine-default", "Default": true, "Running": true}]'
    connection: str = "true ssh://user@127.0.0.1:59090/run/user/1000/podman/podman.sock"
    built: bool = False
    images: set[str] = field(default_factory=set)
    calls: list[tuple[str, ...]] = field(default_factory=list)

    def run(self, argv: Sequence[str], *, env: Mapping[str, str] | None, timeout_s: float) -> CommandResult:
        call = tuple(argv)
        self.calls.append(call)
        assert env is not None and "CONTAINER_HOST" not in env and "MY_TOKEN" not in env
        if call[0] == "/bin/wsl":
            return CommandResult(self.wsl, "", "")
        if call[0].endswith("powershell.exe"):
            return CommandResult(0, self.hypervisor + "\r\n", "")
        assert call[0] == "/bin/podman", call
        match call[1:3]:
            case ("info", _):
                return CommandResult(self.podman_info, self.rootless + "\n", "cannot connect" if self.podman_info else "")
            case ("machine", "list"):
                return CommandResult(0, self.machines, "")
            case ("system", "connection"):
                return CommandResult(0, self.connection + "\n", "")
            case ("image", "exists"):
                return CommandResult(0 if call[3] in self.images else 1, "", "")
            case ("image", "inspect"):
                return CommandResult(0, json.dumps(ghidra_image.expected_labels()), "") if self.built else CommandResult(125, "", "no such image")
            case ("pull", _):
                self.images.add(call[-1])
                return CommandResult(0, "", "")
            case ("build", _):
                self.built = True
                return CommandResult(0, "", "")
        raise AssertionError(call)

    def did(self, *words: str) -> bool:
        return any(call[1 : 1 + len(words)] == words for call in self.calls)


@dataclass
class Bench:
    """One computer for ``rea-mcp-setup``: what is installed on it and what setup said."""

    root: Path
    machine: setup_cli.Machine
    commands: FakeCommands
    lines: list[str]
    doctor_calls: list[Sequence[str]]
    questions: list[str]

    def run(self, *extra: str) -> int:
        return setup_cli.main(["--workspace", str(self.root), "--no-knowledge", *extra], machine=self.machine)

    @property
    def text(self) -> str:
        return "\n".join(self.lines)

    @property
    def host_config(self) -> Path:
        return self.root / hostconfig.HOST_CONFIG_NAME

    def files(self) -> dict[str, tuple[bytes, int]]:
        return {
            p.relative_to(self.root).as_posix(): (p.read_bytes(), p.stat().st_mtime_ns)
            for p in sorted(self.root.rglob("*")) if p.is_file()
        }


@pytest.fixture
def bench(publisher: _Publisher, opener: Opener, tmp_path: Path) -> Bench:
    return _bench(publisher, opener, tmp_path, tmp_path / "rea-data")


def _bench(publisher: _Publisher, opener: Opener, tmp_path: Path, root: Path, **pins: str) -> Bench:
    commands, lines = FakeCommands(), list[str]()
    doctor_calls, questions = list[Sequence[str]](), list[str]()

    def doctor(argv: Sequence[str], *, emit: Callable[[str], None], environ: Mapping[str, str]) -> int:
        doctor_calls.append(argv)
        emit("HEALTHY")
        return 0

    def ask(question: str) -> str:
        questions.append(question)
        return "y"

    home = tmp_path / "home"
    home.mkdir()
    machine = setup_cli.Machine(
        commands=commands, which=lambda name: f"/bin/{name}",
        environ={"PATH": "/bin", "CONTAINER_HOST": "ssh://elsewhere", "MY_TOKEN": "x"}, home=home,
        free_bytes=lambda path: 100 * 10**9, opener=opener, ask=ask, emit=lines.append, doctor=doctor,
        pins=tuple(_pin(publisher, f"/{name}", name) for name in ("a.zip", "b.whl", "c.deb")),
        verifier=lambda podman, image: (Check("sandbox starts", True, "probe ran"),),
    )
    return Bench(root, machine, commands, lines, doctor_calls, questions)


def test_one_command_does_everything(bench: Bench) -> None:
    client = bench.root.parent / "client.json"
    assert bench.run("--register", str(client)) == 0, bench.text
    assert len(bench.questions) == 1
    assert sorted(p.name for p in (bench.root / setup_cli.INPUTS_DIR).iterdir()) == ["a.zip", "b.whl", "c.deb"]
    assert bench.commands.did("build") and bench.commands.images == {ghidra_image.BASE_IMAGE, podman_runner.DEFAULT_IMAGE}
    server = hostconfig.load(bench.host_config)
    assert server.args[0] == "-P"
    assert server.env["REA_GHIDRA_HEADLESS"] == "on"
    assert Path(server.env["REA_EXTRACT_DIR"]) == bench.root / "targets" / "extracted" and (bench.root / "targets" / "extracted").is_dir()
    assert not {"REA_GHIDRA_URL", "REA_IDA_PRO_URL", "REA_IDA_FREE_URL", "REA_PRIVILEGED_OVERRIDE", "REA_AUTO_GRANT_MUTATE"} & set(server.env)
    assert bench.doctor_calls == [["--host-config", str(bench.host_config), "--sandbox"]]
    assert json.loads(client.read_text(encoding="utf-8")) == json.loads(bench.host_config.read_text(encoding="utf-8"))


def test_a_wrong_hash_stops_everything(bench: Bench, publisher: _Publisher, capsys: pytest.CaptureFixture[str]) -> None:
    first, second, third = bench.machine.pins
    bench.machine.pins = (first, PinnedInput(second.name, "0" * 64, second.size, second.label, second.url), third)
    client = bench.root.parent / "client.json"
    assert bench.run("--yes", "--register", str(client)) == 1
    assert "b.whl" in capsys.readouterr().err
    assert not bench.commands.did("build") and not bench.commands.did("pull")
    assert not bench.host_config.exists() and not client.exists() and bench.doctor_calls == []
    assert "/c.deb" not in publisher.asked


def test_a_broken_download_leaves_no_finished_name_and_a_second_run_completes(bench: Bench, publisher: _Publisher) -> None:
    publisher.broken = {"/b.whl"}
    assert bench.run("--yes") == 1
    assert [p.name for p in (bench.root / setup_cli.INPUTS_DIR).iterdir()] == ["a.zip"]
    (bench.root / setup_cli.INPUTS_DIR / "b.whl.part").write_bytes(b"left by a run that was killed")
    publisher.broken = set()
    publisher.asked.clear()
    assert bench.run("--yes") == 0
    assert publisher.asked == ["/b.whl", "/c.deb"]
    assert sorted(p.name for p in (bench.root / setup_cli.INPUTS_DIR).iterdir()) == ["a.zip", "b.whl", "c.deb"]


def test_a_second_run_downloads_and_changes_nothing(bench: Bench, publisher: _Publisher) -> None:
    client = bench.root / "client.json"
    assert bench.run("--yes", "--register", str(client)) == 0
    before = bench.files()
    publisher.asked.clear()
    bench.commands.calls.clear()
    assert bench.run("--yes", "--register", str(client)) == 0
    assert bench.files() == before
    assert publisher.asked == [] and not bench.commands.did("build") and not bench.commands.did("pull")


def test_the_record_of_the_repositories_is_not_rewritten_for_nothing(tmp_path: Path) -> None:
    layout = bootstrap.create_layout(tmp_path / "ws")
    now = dt.datetime.now(dt.UTC)
    cloned = bootstrap.RepoOutcome(bootstrap.REPOSITORIES[0], "REA-Prompts", "cloned", "1 files", 1, "0" * 40)
    bootstrap.write_provenance(layout, [cloned], now)
    os.utime(layout.provenance, ns=(1, 1_000_000_000))
    bootstrap.write_provenance(layout, [bootstrap.RepoOutcome(cloned.repo, "REA-Prompts", "skipped", "already present")], now)
    assert layout.provenance.stat().st_mtime_ns == 1_000_000_000


def test_hand_made_settings_survive_a_second_run(bench: Bench) -> None:
    assert bench.run("--yes") == 0
    document = json.loads(bench.host_config.read_text(encoding="utf-8"))
    rea = document["mcpServers"]["rea"]
    rea["args"] = ["-m", "rea_mcp"]  # as an earlier version wrote it
    rea["env"] |= {"REA_YARA_RULES": "/rules", "REA_ALLOWED_ROOTS": "/mine", "PYTHONPATH": "/old/checkout/src"}
    document["mcpServers"]["other"] = {"command": "other"}
    mine = json.dumps(document)
    bench.host_config.write_text(mine, encoding="utf-8")
    assert bench.run("--yes") == 0
    after = json.loads(bench.host_config.read_text(encoding="utf-8"))["mcpServers"]
    assert after["other"] == {"command": "other"}
    assert after["rea"]["env"]["REA_YARA_RULES"] == "/rules" and after["rea"]["env"]["REA_ALLOWED_ROOTS"] == "/mine"
    assert after["rea"]["args"] == ["-P", "-m", "rea_mcp"]  # setup's own part is brought up to date
    assert "PYTHONPATH" not in after["rea"]["env"] or not bootstrap.installed()
    assert (bench.root / f"{hostconfig.HOST_CONFIG_NAME}.bak").read_text(encoding="utf-8") == mine


def test_a_host_config_that_cannot_be_read_stops_before_the_download(bench: Bench, publisher: _Publisher, capsys: pytest.CaptureFixture[str]) -> None:
    bench.root.mkdir()
    bench.host_config.write_text("{", encoding="utf-8")
    assert bench.run("--yes") == 2
    assert hostconfig.HOST_CONFIG_NAME in capsys.readouterr().err
    assert publisher.asked == [] and bench.host_config.read_text(encoding="utf-8") == "{"


def test_a_workspace_with_spaces_and_arabic_letters(publisher: _Publisher, opener: Opener, tmp_path: Path) -> None:
    bench = _bench(publisher, opener, tmp_path, tmp_path / "مجلد العمل" / "rea data")
    client = tmp_path / "إعدادات العميل.json"
    assert bench.run("--yes", "--register", str(client)) == 0
    assert hostconfig.load(bench.host_config).env["REA_LEDGER_DIR"] == str(bench.root / "ledger")
    build = next(call for call in bench.commands.calls if call[1] == "build")
    assert build[-1] == str(bench.root / setup_cli.INPUTS_DIR)
    assert "مجلد العمل" in client.read_text(encoding="utf-8")


def test_a_temporary_folder_with_spaces_and_arabic_letters_can_be_mounted() -> None:
    path = r"C:\Users\محمد علي\AppData\Local\Temp\rea-sbx-1\input"
    argv = build_podman_argv(
        podman="podman", image="python:3.12-slim", name="x", input_dir=PureWindowsPath(path), limits=SandboxLimits(), timeout_s=5, windows=True
    )
    assert "--volume=/mnt/c/Users/محمد علي/AppData/Local/Temp/rea-sbx-1/input:/input:ro" in argv
    for bad in (r"C:\a,b", r"C:\a:b", "C:\\a\nb"):
        with pytest.raises(SandboxUnavailableError):
            build_podman_argv(
                podman="podman", image="python:3.12-slim", name="x", input_dir=PureWindowsPath(bad), limits=SandboxLimits(), timeout_s=5, windows=True
            )


@pytest.mark.parametrize("name", ["a,b", f"a{os.pathsep}b"])
def test_a_workspace_no_later_step_can_take_is_refused_at_the_start(publisher: _Publisher, opener: Opener, tmp_path: Path, name: str) -> None:
    bench = _bench(publisher, opener, tmp_path, tmp_path / name)
    assert bench.run("--yes") == 2
    assert bench.commands.calls == [] and publisher.asked == [] and not bench.root.exists()


NOT_READY: Mapping[str, tuple[Mapping[str, object], tuple[str, ...], tuple[str, ...]]] = {
    # what is wrong -> (the fake computer, programs missing, what must be printed)
    "wsl missing": ({}, ("wsl",), ("wsl --install --no-distribution", "restart Windows")),
    "wsl not set up": ({"wsl": 1}, (), ("wsl --install --no-distribution",)),
    "hypervisor off": ({"hypervisor": "False", "podman_info": 125, "machines": '[{"Running": false}]'}, (), ("bcdedit /set hypervisorlaunchtype auto",)),
    "podman missing": ({}, ("podman",), ("winget install -e --id RedHat.Podman", "podman machine init")),
    "no machine": ({"podman_info": 125, "machines": "[]"}, (), ("podman machine init", "podman machine start")),
    "machine stopped": ({"podman_info": 125, "machines": '[{"Running": false}]'}, (), ("podman machine start",)),
    "podman silent": ({"podman_info": 125}, (), ("does not answer", "podman machine stop")),
    "rootful": ({"rootless": "false"}, (), ("podman machine set --rootful=false",)),
    "remote": ({"connection": "true ssh://root@build.example.com:22/run/podman.sock"}, (), ("not a machine on this computer",)),
}


@pytest.mark.parametrize("case", sorted(NOT_READY))
def test_missing_prerequisites_print_the_admin_steps_and_run_nothing(
    bench: Bench, publisher: _Publisher, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    facts, missing, expected = NOT_READY[case]
    monkeypatch.setattr(setup_cli, "mount_source", lambda path, windows: str(path))  # so that this runs on Linux too
    bench.machine.windows = True
    for name, value in facts.items():
        setattr(bench.commands, name, value)
    bench.machine.which = _which_without(missing)
    assert bench.run("--yes") == 3
    for line in expected:
        assert line in bench.text, bench.text
    assert "Nothing was changed" in bench.text
    assert not bench.root.exists() and publisher.asked == [] and bench.questions == []


def test_git_and_free_space_are_checked_too(bench: Bench) -> None:
    bench.machine.which = lambda name: None if name == "git" else f"/bin/{name}"
    assert setup_cli.main(["--workspace", str(bench.root), "--yes"], machine=bench.machine) == 3
    assert "git is not installed" in bench.text and "--no-knowledge" in bench.text
    bench.lines.clear()
    bench.machine.free_bytes = lambda path: 14 * 10**9
    assert bench.run("--yes") == 3
    assert "only 14.0 GB are free" in bench.text and not bench.root.exists()
    bench.commands.built = True  # the image is there: the space is not needed any more
    assert bench.run("--yes") == 0


def _which_without(missing: Sequence[str]) -> Callable[[str], str | None]:
    return lambda program: None if program in missing else f"/bin/{program}"


def test_no_command_ever_asks_for_admin(bench: Bench, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(setup_cli, "mount_source", lambda path, windows: str(path))
    bench.machine.windows = True
    for name in ("wsl missing", "hypervisor off", "podman missing", "rootful"):
        facts, missing, _ = NOT_READY[name]
        for key, value in {"hypervisor": "True", "podman_info": 0, "rootless": "true", **facts}.items():
            setattr(bench.commands, key, value)
        bench.machine.which = _which_without(missing)
        assert bench.run("--yes") == 3
    words = " ".join(word for call in bench.commands.calls for word in call).lower()
    for forbidden in ("runas", "bcdedit", "dism", "winget", "sudo", "wsl --install", "machine init", "machine start", "machine set"):
        assert forbidden not in words


def test_dry_run_changes_nothing(bench: Bench, publisher: _Publisher) -> None:
    assert bench.run("--dry-run", "--register", str(bench.root / "client.json")) == 0
    assert "download 3 files" in bench.text and "127.0.0.1" in bench.text
    assert not bench.root.exists() and publisher.asked == [] and bench.questions == []
    assert not bench.commands.did("build") and not bench.commands.did("pull")


@pytest.mark.parametrize("answer", ["", "n", "no", "maybe"])
def test_a_no_stops_before_anything(bench: Bench, publisher: _Publisher, answer: str) -> None:
    bench.machine.ask = lambda question: answer
    assert bench.run() == 1
    assert not bench.root.exists() and publisher.asked == []


def test_the_real_doctor_accepts_a_setup_without_the_reference_repositories(bench: Bench) -> None:
    async def sandbox() -> Sequence[Check]:
        return ()

    def real(argv: Sequence[str], *, emit: Callable[[str], None], environ: Mapping[str, str]) -> int:
        return doctor.main([*argv, "--timeout", "1"], emit=emit, environ=environ, sandbox=sandbox, headless=lambda env: ())

    bench.machine.doctor = real
    assert bench.run("--yes") == 0, bench.text
    assert "REA_KNOWLEDGE_DIR" not in hostconfig.load(bench.host_config).env  # an empty library would only be an error
    (bench.root / "knowledge" / "notes").mkdir()
    (bench.root / "knowledge" / "notes" / "a.md").write_text("# mine\n", encoding="utf-8")
    assert bench.run("--yes") == 0, bench.text
    assert "REA_KNOWLEDGE_DIR" in hostconfig.load(bench.host_config).env
    # and back: a first run whose repositories could not be fetched, then --no-knowledge
    (bench.root / "knowledge" / "notes" / "a.md").unlink()
    assert bench.run("--yes") == 0, bench.text
    assert "REA_KNOWLEDGE_DIR" not in hostconfig.load(bench.host_config).env


def test_an_unhealthy_doctor_stops_before_the_client(bench: Bench, capsys: pytest.CaptureFixture[str]) -> None:
    client = bench.root.parent / "client.json"
    bench.machine.doctor = lambda argv, *, emit, environ: 1
    assert bench.run("--yes", "--register", str(client)) == 1
    assert "rea-mcp-doctor found a problem" in capsys.readouterr().err and not client.exists()


def test_registering_keeps_other_servers(bench: Bench, capsys: pytest.CaptureFixture[str]) -> None:
    client = bench.root.parent / "client.json"
    client.write_text(json.dumps({"theme": "dark", "mcpServers": {"mine": {"command": "x"}}}), encoding="utf-8")
    assert bench.run("--yes", "--register", str(client)) == 0
    after = json.loads(client.read_text(encoding="utf-8"))
    assert after["theme"] == "dark" and set(after["mcpServers"]) == {"mine", "rea"}
    after["mcpServers"]["rea"] = {"command": "hand made"}
    client.write_text(json.dumps(after), encoding="utf-8")
    assert bench.run("--yes", "--register", str(client)) == 1  # a different entry is the user's to replace
    assert "rea-mcp-register" in capsys.readouterr().err
    assert json.loads(client.read_text(encoding="utf-8")) == after


def test_an_entry_an_earlier_setup_wrote_is_brought_up_to_date(bench: Bench) -> None:
    client = bench.root.parent / "client.json"
    assert bench.run("--yes", "--register", str(client)) == 0
    for file in (client, bench.host_config):  # both as an earlier version wrote them
        document = json.loads(file.read_text(encoding="utf-8"))
        document["mcpServers"]["rea"]["args"] = ["-m", "rea_mcp"]
        file.write_text(json.dumps(document), encoding="utf-8")
    healthy, bench.machine.doctor = bench.machine.doctor, lambda argv, *, emit, environ: 1
    assert bench.run("--yes", "--register", str(client)) == 1  # stops after the host config, before the client
    bench.machine.doctor = healthy
    assert bench.run("--yes", "--register", str(client)) == 0
    assert json.loads(client.read_text(encoding="utf-8"))["mcpServers"]["rea"]["args"] == ["-P", "-m", "rea_mcp"]


def test_claude_desktop_is_found_in_each_of_its_places(tmp_path: Path) -> None:
    roaming, local = tmp_path / "Roaming", tmp_path / "Local"
    env = {"APPDATA": str(roaming), "LOCALAPPDATA": str(local)}
    assert setup_cli.claude_desktop_configs(env) == []
    folders = [roaming / "Claude", local / "Packages" / "Claude_abc" / "LocalCache" / "Roaming" / "Claude", local / "Claude-Data" / "claude_abc"]
    for folder in folders:
        folder.mkdir(parents=True)
        assert folder / "claude_desktop_config.json" in setup_cli.claude_desktop_configs(env)
    (folders[1] / "claude_desktop_config.json").write_text("{}", encoding="utf-8")
    assert setup_cli.claude_desktop_configs(env) == [folders[1] / "claude_desktop_config.json"]  # the one in use


def test_a_client_that_is_not_there_is_found_out_before_the_download(bench: Bench, publisher: _Publisher) -> None:
    for client in ("claude-desktop", "claude-code"):
        assert bench.run("--yes", "--register", client) == 3
    assert "Claude Desktop was not found" in bench.text and "Claude Code was not found" in bench.text and publisher.asked == []
    (bench.machine.home / ".claude.json").write_text('{"projects": {}}', encoding="utf-8")
    assert bench.run("--yes", "--register", "claude-code") == 0
    assert set(json.loads((bench.machine.home / ".claude.json").read_text(encoding="utf-8"))) == {"projects", "mcpServers"}


@pytest.mark.skipif(sys.platform != "win32", reason="drive letters")
def test_both_drives_are_measured(bench: Bench) -> None:
    asked: list[Path] = []

    def free(path: Path) -> int:
        asked.append(path)
        return 10**12

    bench.machine.home = Path("Q:/Users/x")
    bench.machine.free_bytes = free
    assert bench.run("--dry-run") == 0
    assert [p.anchor.upper() for p in asked] == [bench.root.anchor.upper(), "Q:\\"]
