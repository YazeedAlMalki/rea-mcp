"""``rea-mcp-bootstrap``: one command that prepares a local rea-mcp workspace.

    rea-mcp-bootstrap --workspace ~/workspace/rea-data

What it does, in order:

1. Creates ``targets/``, ``knowledge/`` and ``ledger/`` under the workspace, all private (mode ``0700``;
   on Windows a protected DACL that grants the current user only).
2. Fetches each reference repository at its pinned commit (one shallow fetch of that sha) into ``knowledge/`` (skipping any already present), then
   strips everything the registry does not read: ``.git``, hidden directories, symlinks, and every file
   that is not Markdown or plain text. Plain-text notes are converted to Markdown and boilerplate text
   files (``requirements.txt``, ``LICENSE.txt``...) are dropped (see ``registry/txt_converter.py``), so
   ``knowledge/`` ends up holding ``.md`` files only. Clones run with hooks disabled, symlinks disabled,
   only HTTPS allowed, no submodules and no credentials, into a private temporary directory that is
   renamed into place only after it has been cleaned. The cloned text stays untrusted reference material.
   ``--convert-txt`` runs the same conversion over everything already in ``knowledge/``.
3. If rootless Podman is installed (on Windows: a rootless ``podman machine``): pulls the sandbox image and
   runs the live isolation check.
4. Writes ``mcp.host.json`` with the absolute paths of the workspace.

All process execution goes through ``CommandRunner`` so the logic is testable without git or podman.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import secrets
import stat
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final, Protocol

from pydantic import TypeAdapter, ValidationError

from rea_mcp import dist, hostconfig
from rea_mcp.adapters.podman_runner import DEFAULT_IMAGE, PodmanScriptRunner, forwarded_environment
from rea_mcp.core.fsafe import (
    is_link_stat,
    make_private,
    open_nofollow,
    path_is_link,
    remove_link,
    rmtree_force,
    unlink_force,
)
from rea_mcp.core.programs import find_program
from rea_mcp.core.security import (
    AUDIT_ENV,
    LEDGER_DIR_ENV,
    ROOTS_ENV,
    SecurityDenied,
    assert_loopback_url,
)
from rea_mcp.registry.catalog import KNOWLEDGE_DIR_ENV, Catalog, KnowledgeConfigError
from rea_mcp.registry.txt_converter import Outcome, Tally, convert_tree, process_file
from rea_mcp.register import backup_file
from rea_mcp.sandbox_check import Check, verify_sandbox

KEEP_SUFFIXES: Final = frozenset({".md", ".markdown", ".txt"})  # converted to .md on the way in
CLONE_TIMEOUT_S: Final = 300.0
PULL_TIMEOUT_S: Final = 900.0
PROBE_TIMEOUT_S: Final = 30.0
PROVENANCE_NAME: Final = "bootstrap.json"
LEGACY_PROVENANCE_NAME: Final = ".bootstrap.json"
DEFAULT_IDA_PRO_URL: Final = "http://127.0.0.1:13337"
DEFAULT_GHIDRA_URL: Final = "http://127.0.0.1:8080"
IDA_PRO_URL_ENV: Final = "REA_IDA_PRO_URL"
IDA_FREE_URL_ENV: Final = "REA_IDA_FREE_URL"
GHIDRA_URL_ENV: Final = "REA_GHIDRA_URL"
_PROXY_ENV: Final = ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy")
_PASSTHROUGH_ENV: Final = (
    "PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "TMPDIR", "TEMP", "LANG", "LC_ALL", *_PROXY_ENV,
    "SSL_CERT_FILE", "SSL_CERT_DIR", "GIT_SSL_CAINFO", "REQUESTS_CA_BUNDLE",
)  # deliberately no tokens, no SSH agent, no credential helpers


_DOCUMENT: Final[TypeAdapter[dict[str, object]]] = TypeAdapter(dict[str, object])
_COMMIT_SHA: Final = re.compile(r"[0-9a-f]{40}")


@dataclass(frozen=True, slots=True)
class RepoSpec:
    """One reference repository, fixed to one reviewed commit: a branch that moves upstream changes nothing here."""

    owner: str
    name: str
    commit: str

    def __post_init__(self) -> None:
        if _COMMIT_SHA.fullmatch(self.commit) is None:
            raise ValueError(f"{self.owner}/{self.name}: commit must be a full 40-character lowercase sha, got {self.commit!r}")

    @property
    def slug(self) -> str:
        return f"{self.owner}/{self.name}"

    @property
    def url(self) -> str:
        return f"https://github.com/{self.owner}/{self.name}.git"


# Reviewed commits: the ones installed and audited on ym-dell on 2026-11-08 (bootstrap.json), re-fetched and re-checked in Phase 13.
# To move a pin: review the upstream diff, change the sha here, and say why in CHANGELOG.md.
REPOSITORIES: Final[tuple[RepoSpec, ...]] = (
    RepoSpec("JoasASantos", "REA-Prompts", "9756618f25af1920c8965f8969820eed22247936"),
    RepoSpec("reacher-z", "Awesome-REA", "0925fcb8a4fe7d4223f97ff754bcc255d724953e"),
    RepoSpec("morluto", "awesome-reverse-engineering", "36167d66fe97f6d27c4c69c4fde0e6c206000f44"),
    RepoSpec("bbylw", "rea-cn", "e8fda7a778081bed8b377b888defffb723310dbd"),
    RepoSpec("AIshihzong", "awesome-reverse-engineer-anything", "3e74bb397ee3a0352f851343ceafdd67f0906f32"),
    RepoSpec("N0zoM1z0", "touhou-reverse-engineering", "9e3fe9115c3210f78d8539832771d3e31a2eb527"),
    RepoSpec("sqwu", "rea-gems", "70aa4ff589024c231c51682aa29cf8836ddab285"),
    RepoSpec("miles990", "rea-case-rankings", "9a105b54bb31326ef9854c2c013a28b92e8cf76b"),
    RepoSpec("DiscoverBox", "awesome-ai-reverse-engineering", "31058ba4a97ea202c94a9a642c04252b4c165b32"),
    RepoSpec("kaixinbaba", "awesome-rea", "9b887edacc4eddb5ae4ecc09556e49a66f7cb5bd"),
    RepoSpec("zhuyansen", "awesome-ai-reverse-engineering", "a8541fee550bcd6c51b7e7d13b42b4b25bfd4b47"),
    RepoSpec("songshikang0111", "awesome-REA-cases", "aba4ce1223df53cecc78affa5b552bf0896cda61"),
    RepoSpec("heaven-hm", "awesome-reverse-engineered-games", "28ad6dcb47a22c3a701eb133d0a5a979419591be"),
    RepoSpec("aicodeking", "leanrea", "09ba4aa0217f82cd880f855a60b877f59f39b22b"),
    RepoSpec("Fanqi89", "dsh-rea", "5769b4e55246787cb7c09025725db8e34db93e81"),
)


def directory_names(repos: Sequence[RepoSpec] = REPOSITORIES) -> dict[str, str]:
    """Slug -> directory (and so ``rea://cases/`` category). Repo name alone, ``owner__name`` on a clash."""
    counts: dict[str, int] = {}
    for repo in repos:
        counts[repo.name.lower()] = counts.get(repo.name.lower(), 0) + 1
    return {
        repo.slug: f"{repo.owner}__{repo.name}" if counts[repo.name.lower()] > 1 else repo.name
        for repo in repos
    }


# --------------------------------------------------------------------------- #
# Process execution seam
# --------------------------------------------------------------------------- #


@dataclass(frozen=True, slots=True)
class CommandResult:
    returncode: int
    stdout: str
    stderr: str


class CommandRunner(Protocol):
    def run(self, argv: Sequence[str], *, env: Mapping[str, str] | None, timeout_s: float) -> CommandResult: ...


class SubprocessCommands:
    def run(self, argv: Sequence[str], *, env: Mapping[str, str] | None, timeout_s: float) -> CommandResult:
        try:
            done = subprocess.run(  # noqa: S603  (argv is a fixed list built here; no shell)
                list(argv), capture_output=True, text=True, timeout=timeout_s, check=False,
                env=None if env is None else dict(env), stdin=subprocess.DEVNULL, errors="replace",
            )
        except FileNotFoundError:
            return CommandResult(127, "", "command not found")
        except subprocess.TimeoutExpired:
            return CommandResult(124, "", f"timed out after {int(timeout_s)}s")
        except OSError as exc:
            return CommandResult(126, "", f"cannot execute: {type(exc).__name__}")
        return CommandResult(done.returncode, done.stdout, done.stderr)


def first_line(text: str, limit: int = 200) -> str:
    for line in text.splitlines():
        if line.strip():
            return line.strip()[:limit]
    return "no output"


def git_environment(source: Mapping[str, str]) -> dict[str, str]:
    env = {key: source[key] for key in _PASSTHROUGH_ENV if key in source}
    env.update({
        "GIT_TERMINAL_PROMPT": "0",          # never wait for a password
        "GIT_LFS_SKIP_SMUDGE": "1",          # never download LFS payloads
        "GIT_CONFIG_GLOBAL": os.devnull,     # ignore the user's url rewrites, hooks and helpers
        "GIT_ASKPASS": "",
        "SSH_ASKPASS": "",
    })
    return env


def _hardened(git: str, directory: Path | None) -> tuple[str, ...]:
    where = () if directory is None else ("-C", str(directory))
    return (
        git, *where,
        "-c", "core.symlinks=false",
        "-c", f"core.hooksPath={os.devnull}",
        "-c", "init.templateDir=",
        "-c", "core.fsmonitor=false",
        "-c", "protocol.allow=never",
        "-c", "protocol.https.allow=always",
        "-c", "transfer.fsckObjects=true",
    )


def fetch_argvs(git: str, repo: RepoSpec, destination: Path) -> tuple[tuple[str, ...], ...]:
    """The three git steps that put exactly ``repo.commit`` in ``destination``: init, fetch that one commit, check it out."""
    return (
        (*_hardened(git, None), "init", "--quiet", str(destination)),
        (
            *_hardened(git, destination), "fetch", "--depth", "1", "--no-tags", "--no-recurse-submodules", "--quiet",
            "--", repo.url, repo.commit,
        ),
        (*_hardened(git, destination), "checkout", "--quiet", "--detach", "FETCH_HEAD"),
    )


# --------------------------------------------------------------------------- #
# Workspace layout
# --------------------------------------------------------------------------- #


class BootstrapError(Exception):
    """A problem that stops the bootstrap (bad path, unsafe permissions)."""


@dataclass(frozen=True, slots=True)
class Layout:
    root: Path
    targets: Path
    knowledge: Path
    ledger: Path

    @property
    def audit_log(self) -> Path:
        return self.root / "audit.jsonl"

    @property
    def host_config(self) -> Path:
        return self.root / hostconfig.HOST_CONFIG_NAME

    @property
    def provenance(self) -> Path:
        return self.root / PROVENANCE_NAME  # outside knowledge/, which holds Markdown only


def private_dir(path: Path) -> None:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    if is_link_stat(info) or not stat.S_ISDIR(info.st_mode):
        raise BootstrapError(f"{path}: expected a real directory")
    geteuid = getattr(os, "geteuid", None)
    if geteuid is not None and info.st_uid != geteuid():
        raise BootstrapError(f"{path}: owned by another user")
    try:
        make_private(path)
    except OSError as exc:
        raise BootstrapError(f"{path}: cannot make it private ({exc.strerror})") from exc


def resolve_workspace(workspace: Path) -> Path:
    root = workspace.expanduser().resolve()
    if root == Path(root.anchor) or root == Path.home().resolve():
        raise BootstrapError("choose a dedicated directory (not the filesystem root or your home folder)")
    if root.exists() and not root.is_dir():
        raise BootstrapError(f"{root}: exists and is not a directory")
    return root


def create_layout(workspace: Path) -> Layout:
    root = resolve_workspace(workspace)
    layout = Layout(root, root / "targets", root / "knowledge", root / "ledger")
    for directory in (layout.root, layout.targets, layout.knowledge, layout.ledger):
        private_dir(directory)
    return layout


# --------------------------------------------------------------------------- #
# Cloning and sanitizing
# --------------------------------------------------------------------------- #


def sanitize_tree(root: Path) -> Tally:
    """Reduce a cloned tree to Markdown documents.

    Removes ``.git``, hidden directories and files, symlinks, and every file that is neither Markdown nor
    ``.txt``. Text files are converted to ``.md`` (boilerplate dropped, unsafe ones deleted), ``.markdown``
    and ``.MD`` are renamed to ``.md``. Never follows a symlink. Directories and files become private.
    """
    outcomes: list[Outcome] = []
    for current, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        here = Path(current)
        for name in list(dirnames):
            child = here / name
            if path_is_link(child):
                remove_link(child)
                dirnames.remove(name)
            elif name.startswith("."):
                rmtree_force(child)
                dirnames.remove(name)
        for name in sorted(filenames):
            child = here / name
            regular = stat.S_ISREG(child.lstat().st_mode)
            if regular and not name.startswith(".") and child.suffix.lower() in KEEP_SUFFIXES:
                outcome = process_file(child, discard_rejected=True)
                outcomes.append(outcome)
                if outcome.result is not None:
                    make_private(outcome.result)
            else:
                unlink_force(child)
    for current, _dirnames, _filenames in os.walk(root, topdown=False, followlinks=False):
        here = Path(current)
        if here != root and not any(here.iterdir()):
            here.rmdir()
        else:
            make_private(here)
    return Tally.of([o for o in outcomes if o.kind != "ignored"])


@dataclass(frozen=True, slots=True)
class RepoOutcome:
    repo: RepoSpec
    directory: str
    status: str  # "cloned" | "skipped" | "failed"
    detail: str
    files: int = 0
    commit: str = ""
    tally: Tally = Tally()


def _step_name(step: Sequence[str]) -> str:
    return next((word for word in step if word in {"init", "fetch", "checkout"}), "command")


def acquire(
    repo: RepoSpec, directory: str, knowledge: Path, git: str, commands: CommandRunner, env: Mapping[str, str]
) -> RepoOutcome:
    final = knowledge / directory
    if final.exists() and any(final.iterdir()):
        return RepoOutcome(repo, directory, "skipped", "already present")
    staging = knowledge / f".tmp-{secrets.token_hex(6)}"
    try:
        for step in fetch_argvs(git, repo, staging):
            done = commands.run(step, env=env, timeout_s=CLONE_TIMEOUT_S)
            if done.returncode != 0:
                return RepoOutcome(repo, directory, "failed", f"git {_step_name(step)} failed: {first_line(done.stderr)}")
        head = commands.run((git, "-C", str(staging), "rev-parse", "HEAD"), env=env, timeout_s=PROBE_TIMEOUT_S)
        commit = head.stdout.strip() if head.returncode == 0 else ""
        if commit != repo.commit:
            return RepoOutcome(repo, directory, "failed", f"checked out {commit[:12] or 'nothing'}, not the pinned {repo.commit[:12]}")
        tally = sanitize_tree(staging)
        kept = tally.markdown_kept
        if kept == 0:
            return RepoOutcome(repo, directory, "failed", "no Markdown or text files in the repository", tally=tally)
        if final.exists():
            final.rmdir()  # an empty leftover directory
        os.replace(staging, final)
        note = f"{kept} files"
        if tally.converted or tally.boilerplate:
            note += f" ({tally.converted} txt converted, {tally.boilerplate} boilerplate dropped)"
        return RepoOutcome(repo, directory, "cloned", note, kept, commit, tally)
    finally:
        rmtree_force(staging)


def clean_stale_staging(knowledge: Path) -> None:
    for leftover in knowledge.glob(".tmp-*"):
        rmtree_force(leftover)


def migrate_legacy_provenance(layout: Layout) -> None:
    """Earlier versions kept the provenance file inside ``knowledge/``; it belongs outside (Markdown only there)."""
    legacy = layout.knowledge / LEGACY_PROVENANCE_NAME
    if path_is_link(legacy):
        remove_link(legacy)
    elif legacy.is_file():
        if layout.provenance.exists():
            legacy.unlink()
        else:
            os.replace(legacy, layout.provenance)


def write_provenance(layout: Layout, outcomes: Sequence[RepoOutcome], now: datetime) -> None:
    path = layout.provenance
    previous: dict[str, object] = {}
    intact = False
    if path.exists():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                previous = {k: v for k, v in loaded.items() if isinstance(k, str)}
                intact = True
        except (OSError, ValueError, RecursionError):
            previous = {}
    for outcome in outcomes:
        if outcome.status == "cloned":
            previous[outcome.repo.slug] = {
                "directory": outcome.directory, "commit": outcome.commit, "files": outcome.files,
                "txt_converted": outcome.tally.converted, "boilerplate_dropped": outcome.tally.boilerplate,
                "fetched_at": now.isoformat(timespec="seconds"),
            }
    if intact and not any(outcome.status == "cloned" for outcome in outcomes):
        return  # nothing new to record
    _write_private(path, json.dumps(previous, indent=2, sort_keys=True) + "\n")


def audit_knowledge(knowledge: Path) -> tuple[str, ...]:
    """Relative paths of everything under ``knowledge/`` that is not a regular ``.md`` file.

    A directory link counts as stray and is not entered: ``os.walk(followlinks=False)`` still descends into a
    Windows junction, because a junction is not a symlink to it.
    """
    stray: list[str] = []
    for current, dirnames, filenames in os.walk(knowledge, topdown=True, followlinks=False):
        here = Path(current)
        links = [name for name in dirnames if path_is_link(here / name)]
        stray += [(here / name).relative_to(knowledge).as_posix() for name in links]
        dirnames[:] = [name for name in dirnames if name not in links]
        for name in filenames:
            child = here / name
            if child.suffix != ".md" or not stat.S_ISREG(child.lstat().st_mode):
                stray.append(child.relative_to(knowledge).as_posix())
    return tuple(sorted(stray))


def _write_private(path: Path, text: str) -> None:
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(4)}")
    fd = open_nofollow(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


# --------------------------------------------------------------------------- #
# Podman
# --------------------------------------------------------------------------- #

def podman_environment(source: Mapping[str, str]) -> dict[str, str]:
    """What podman needs, plus the proxy for a pull. Never ``CONTAINER_HOST``, which could send the work elsewhere."""
    return {**forwarded_environment(source), **{key: source[key] for key in _PROXY_ENV if key in source}}


SandboxVerifier = Callable[[str, str], Sequence[Check]]


def live_sandbox_verifier(podman: str, image: str) -> Sequence[Check]:
    return asyncio.run(verify_sandbox(PodmanScriptRunner(image=image, podman_path=podman)))


@dataclass(frozen=True, slots=True)
class PodmanReport:
    available: bool
    ok: bool
    lines: tuple[str, ...]


def check_podman(
    commands: CommandRunner,
    which: Callable[[str], str | None],
    image: str,
    verifier: SandboxVerifier,
    env: Mapping[str, str],
) -> PodmanReport:
    podman = which("podman")
    if podman is None:
        return PodmanReport(False, True, ("podman not installed: script_eval stays unavailable (everything else works)",))
    env = podman_environment(env)
    info = commands.run((podman, "info", "--format", "{{.Host.Security.Rootless}}"), env=env, timeout_s=PROBE_TIMEOUT_S)
    if info.returncode != 0:
        return PodmanReport(True, False, (f"podman is installed but not usable: {first_line(info.stderr)}",))
    if info.stdout.strip().lower() != "true":
        return PodmanReport(True, False, ("podman is not running rootless; rea-mcp refuses a rootful sandbox",))
    lines = ["rootless podman found"]
    present = commands.run((podman, "image", "exists", image), env=env, timeout_s=PROBE_TIMEOUT_S)
    if present.returncode == 0:
        lines.append(f"image {image} already present")
    else:
        pulled = commands.run((podman, "pull", "--quiet", image), env=env, timeout_s=PULL_TIMEOUT_S)
        if pulled.returncode != 0:
            return PodmanReport(True, False, (*lines, f"could not pull {image}: {first_line(pulled.stderr)}"))
        lines.append(f"pulled {image}")
    checks = verifier(podman, image)
    lines += [f"{'ok  ' if c.ok else 'FAIL'} {c.name}: {c.detail}" for c in checks]
    return PodmanReport(True, all(c.ok for c in checks), tuple(lines))


# --------------------------------------------------------------------------- #
# Host config
# --------------------------------------------------------------------------- #


def installed() -> bool:
    return dist.version() != dist.UNKNOWN


def build_host_server(
    layout: Layout, urls: Mapping[str, str], python: str, *, installed: bool, source_root: Path, extra: Mapping[str, str] = {}
) -> hostconfig.HostServer:
    env = {
        ROOTS_ENV: os.pathsep.join([str(layout.targets), str(layout.knowledge)]),
        KNOWLEDGE_DIR_ENV: str(layout.knowledge),
        LEDGER_DIR_ENV: str(layout.ledger),
        AUDIT_ENV: str(layout.audit_log),
        **urls,
        **extra,
    }
    if not installed:  # running from a source checkout: let the host find the package too
        env["PYTHONPATH"] = str(source_root)
    # -P: without it Python also loads modules from the folder the client starts the server in (an unpacked target, say)
    return hostconfig.HostServer(command=python, args=("-P", "-m", "rea_mcp"), env=env)


def read_host_config(path: Path) -> dict[str, object] | None:
    """The whole document, other servers included; ``None`` when there is no file yet."""
    if not path.exists():
        return None
    try:
        hostconfig.load(path)
        return _DOCUMENT.validate_json(path.read_bytes())
    except (hostconfig.HostConfigError, ValidationError, OSError) as exc:
        raise BootstrapError(f"{exc}. Correct the file or move it away, then run this again") from exc


def update_host_config(path: Path, server: hostconfig.HostServer, stale: Mapping[str, str]) -> str:
    """Bring our entry up to date and keep the rest: other servers, and every setting that is already there (its value
    wins, except a ``stale`` one that an earlier run wrote). Only the start command and ``PYTHONPATH`` are always ours.
    The old file is backed up; no change, no write."""
    document = read_host_config(path)
    if document is None:
        _write_private(path, hostconfig.render(server))
        return "written"
    old = hostconfig.load(path)
    env = {**server.env, **{key: value for key, value in old.env.items() if key != "PYTHONPATH" and stale.get(key) != value}}
    entry = {"command": server.command, "args": list(server.args), "env": env}
    servers = _DOCUMENT.validate_python(document["mcpServers"])
    if servers[hostconfig.SERVER_KEY] == entry:
        return "already up to date"
    saved = backup_file(path)
    make_private(saved)
    _write_private(path, json.dumps({**document, "mcpServers": {**servers, hostconfig.SERVER_KEY: entry}}, indent=2, ensure_ascii=False) + "\n")
    return f"brought up to date, your settings are kept (the old file is {saved.name})"


# --------------------------------------------------------------------------- #
# Command line
# --------------------------------------------------------------------------- #


def _url(value: str) -> str:
    """argparse type: a loopback URL, or ``none`` to leave that backend unconfigured."""
    if value.lower() == "none":
        return ""
    try:
        return assert_loopback_url(value)
    except SecurityDenied as exc:
        raise argparse.ArgumentTypeError(exc.message) from exc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rea-mcp-bootstrap",
        description="Prepare a local rea-mcp workspace: folders, reference corpus, sandbox image, host config.",
    )
    parser.add_argument("--workspace", type=Path, required=True, help="directory to create/use, e.g. ~/workspace/rea-data")
    parser.add_argument("--ida-pro-url", type=_url, default=DEFAULT_IDA_PRO_URL, help=f"default {DEFAULT_IDA_PRO_URL}; 'none' to omit")
    parser.add_argument("--ida-free-url", type=_url, default="none", help="IDA Free bridge URL (off by default; shares port 13337 with IDA Pro)")
    parser.add_argument("--ghidra-url", type=_url, default=DEFAULT_GHIDRA_URL, help=f"default {DEFAULT_GHIDRA_URL}; 'none' to omit")
    parser.add_argument("--image", default=DEFAULT_IMAGE, help=f"sandbox image (default {DEFAULT_IMAGE})")
    parser.add_argument("--only", nargs="+", metavar="REPO", help="clone only these repositories (by name or owner/name)")
    parser.add_argument("--skip-clone", action="store_true", help="do not touch the knowledge corpus")
    parser.add_argument(
        "--convert-txt", action="store_true",
        help="also convert every .txt already in knowledge/ to Markdown (and drop boilerplate text files)",
    )
    parser.add_argument("--skip-podman", action="store_true", help="do not check Podman or pull the image")
    parser.add_argument("--git", default=None, help="path to git (default: first on PATH)")
    return parser


def select_repositories(only: Sequence[str] | None) -> tuple[RepoSpec, ...]:
    if not only:
        return REPOSITORIES
    wanted = {item.lower() for item in only}
    chosen = tuple(r for r in REPOSITORIES if r.slug.lower() in wanted or r.name.lower() in wanted)
    known = {r.slug.lower() for r in chosen} | {r.name.lower() for r in chosen}
    unknown = sorted(wanted - known)
    if unknown:
        raise BootstrapError(f"unknown repositories: {', '.join(unknown)}")
    return chosen


def run_bootstrap(
    args: argparse.Namespace,
    *,
    commands: CommandRunner,
    which: Callable[[str], str | None],
    verifier: SandboxVerifier,
    emit: Callable[[str], None],
    environ: Mapping[str, str],
    now: datetime,
    extra: Mapping[str, str] | None = None,
) -> int:
    """``extra`` comes from ``rea-mcp-setup``: settings to add, and the sign to keep what a host config already says."""
    repos = select_repositories(args.only)
    layout = create_layout(args.workspace)
    emit(f"workspace   {layout.root}  (targets/, knowledge/, ledger/ created private to you)")
    migrate_legacy_provenance(layout)
    failures = 0
    text_tally = Tally()

    if args.skip_clone:
        emit("knowledge   clone step skipped (--skip-clone)")
    else:
        git = args.git or which("git")
        if git is None:
            raise BootstrapError("git was not found on PATH (install it, or use --git PATH, or --skip-clone)")
        clean_stale_staging(layout.knowledge)
        names = directory_names()
        env = git_environment(environ)
        outcomes: list[RepoOutcome] = []
        for repo in repos:
            outcome = acquire(repo, names[repo.slug], layout.knowledge, git, commands, env)
            outcomes.append(outcome)
            tag = {"cloned": "ok  ", "skipped": "skip", "failed": "FAIL"}[outcome.status]
            emit(f"  [{tag}] {repo.slug:<48} {outcome.detail}")
        failures += sum(1 for o in outcomes if o.status == "failed")
        for outcome in outcomes:
            text_tally += outcome.tally
        write_provenance(layout, outcomes, now)

    if args.convert_txt:
        swept = Tally.of(convert_tree(layout.knowledge, discard_rejected=True))
        emit(f"txt sweep   knowledge/: {swept.summary()}")
        text_tally += swept
    if not args.skip_clone or args.convert_txt:
        emit(f"txt         {text_tally.summary()}")

    stray = audit_knowledge(layout.knowledge)
    if stray:
        emit(f"corpus      FAIL: {len(stray)} file(s) in knowledge/ are not Markdown, e.g. {stray[0]}"
             " (run again with --convert-txt)")
        failures += 1
    else:
        emit("corpus      audit OK: every file in knowledge/ is a .md file")

    documents = 0
    try:
        catalog = Catalog.build(layout.knowledge, [layout.knowledge], lambda text: text)
        emit(f"corpus      indexed OK: {catalog.document_count()} documents in {len(catalog.local_categories())} categories"
             f" ({len(catalog.skipped())} files skipped)")
        documents = catalog.document_count()
        if documents == 0 and not args.skip_clone:
            emit("corpus      FAIL: nothing was indexed")
            failures += 1
    except KnowledgeConfigError as exc:
        emit(f"corpus      FAIL: {exc}")
        failures += 1

    if args.skip_podman:
        emit("sandbox     podman step skipped (--skip-podman)")
    else:
        report = check_podman(commands, which, args.image, verifier, environ)
        for number, line in enumerate(report.lines):
            emit(("sandbox     " if number == 0 else "            ") + line)
        if report.available and not report.ok:
            failures += 1

    urls = {
        name: value
        for name, value in ((IDA_PRO_URL_ENV, args.ida_pro_url), (IDA_FREE_URL_ENV, args.ida_free_url), (GHIDRA_URL_ENV, args.ghidra_url))
        if value
    }
    server = build_host_server(
        layout, urls, sys.executable, installed=installed(), source_root=Path(__file__).resolve().parent.parent,
        extra=extra or {},
    )
    if extra is not None:
        # set up without the repositories: a library that is empty would only be reported as broken
        stale = {KNOWLEDGE_DIR_ENV: str(layout.knowledge)} if documents == 0 else {}
        server = server.model_copy(update={"env": {k: v for k, v in server.env.items() if k not in stale}})
        emit(f"host config {layout.host_config}: {update_host_config(layout.host_config, server, stale)}")
        return 1 if failures else 0
    _write_private(layout.host_config, hostconfig.render(server))
    emit(f"host config {layout.host_config}")
    emit("")
    emit(f"next: rea-mcp-doctor --host-config {layout.host_config}")
    emit(f"then import {layout.host_config} into your MCP host (it is the standard mcpServers format).")
    return 1 if failures else 0


def main(
    argv: Sequence[str] | None = None,
    *,
    commands: CommandRunner | None = None,
    which: Callable[[str], str | None] = find_program,
    verifier: SandboxVerifier = live_sandbox_verifier,
    emit: Callable[[str], None] = print,
    environ: Mapping[str, str] | None = None,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
    extra: Mapping[str, str] | None = None,
) -> int:
    args = build_parser().parse_args(argv)
    try:
        return run_bootstrap(
            args,
            commands=commands if commands is not None else SubprocessCommands(),
            which=which,
            verifier=verifier,
            emit=emit,
            environ=os.environ if environ is None else environ,
            now=now(),
            extra=extra,
        )
    except BootstrapError as exc:
        print(f"rea-mcp-bootstrap: {exc}", file=sys.stderr)
        return 2
