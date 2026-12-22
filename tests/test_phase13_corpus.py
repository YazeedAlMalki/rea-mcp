"""Phase 13.1: every corpus repository is pinned to a reviewed commit, and bootstrap installs exactly that commit."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest

from rea_mcp import bootstrap
from rea_mcp.bootstrap import CommandResult, RepoSpec, SubprocessCommands

GIT = "/usr/bin/git"
SHA = "0123456789abcdef0123456789abcdef01234567"
OTHER = "f" * 40


def test_every_repository_is_pinned_by_a_full_lowercase_commit_sha() -> None:
    assert len(bootstrap.REPOSITORIES) == 15
    for repo in bootstrap.REPOSITORIES:
        assert re.fullmatch(r"[0-9a-f]{40}", repo.commit), f"{repo.slug} is not pinned to a full commit sha"


@pytest.mark.parametrize("bad", ["", "main", "HEAD", "0123abc", SHA.upper(), SHA + "0", "refs/heads/main"])
def test_a_repository_without_a_full_commit_sha_cannot_be_described(bad: str) -> None:
    with pytest.raises(ValueError, match="commit"):
        RepoSpec("o", "r", bad)


def test_the_fetch_commands_ask_for_the_pinned_commit_and_nothing_else(tmp_path: Path) -> None:
    steps = bootstrap.fetch_argvs(GIT, RepoSpec("o", "r", SHA), tmp_path / "dest")
    assert [next(word for word in step if word in {"init", "fetch", "checkout"}) for step in steps] == ["init", "fetch", "checkout"]
    for step in steps:
        joined = " ".join(step)
        assert "clone" not in step and "--single-branch" not in step
        for flag in ("core.symlinks=false", "protocol.allow=never", "protocol.https.allow=always", "transfer.fsckObjects=true"):
            assert flag in joined
    fetch = steps[1]
    assert fetch[-3:] == ("--", "https://github.com/o/r.git", SHA)
    for flag in ("--depth", "--no-tags", "--no-recurse-submodules"):
        assert flag in fetch
    assert steps[2][-1] == "FETCH_HEAD" and "--detach" in steps[2]


class _Scripted:
    """A fake git that creates the working tree on ``init`` and reports whatever head it was told to."""

    def __init__(self, head: str, fail_fetch: bool = False) -> None:
        self.head = head
        self.fail_fetch = fail_fetch
        self.calls: list[tuple[str, ...]] = []

    def run(self, argv: Sequence[str], *, env: Mapping[str, str] | None, timeout_s: float) -> CommandResult:
        call = tuple(argv)
        self.calls.append(call)
        if "init" in call:
            destination = Path(call[-1])
            destination.mkdir(parents=True)
            (destination / ".git").mkdir()
            return CommandResult(0, "", "")
        if "fetch" in call:
            return CommandResult(128, "", "fatal: not our ref") if self.fail_fetch else CommandResult(0, "", "")
        if "checkout" in call:
            staging = Path(call[call.index("-C") + 1])
            (staging / "README.md").write_text("# notes\n\nreverse engineering\n", encoding="utf-8")
            return CommandResult(0, "", "")
        if "rev-parse" in call:
            return CommandResult(0, self.head + "\n", "")
        return CommandResult(1, "", "unexpected git call")


def test_a_head_that_is_not_the_pinned_commit_is_refused_and_installs_nothing(tmp_path: Path) -> None:
    knowledge = tmp_path / "knowledge"
    knowledge.mkdir()
    outcome = bootstrap.acquire(RepoSpec("o", "r", SHA), "r", knowledge, GIT, _Scripted(OTHER), {})
    assert outcome.status == "failed" and "pinned" in outcome.detail
    assert list(knowledge.iterdir()) == [], "a repository at the wrong commit was installed or left staging behind"


def test_a_refused_fetch_installs_nothing_and_leaves_no_staging_folder(tmp_path: Path) -> None:
    knowledge = tmp_path / "knowledge"
    knowledge.mkdir()
    outcome = bootstrap.acquire(RepoSpec("o", "r", SHA), "r", knowledge, GIT, _Scripted(SHA, fail_fetch=True), {})
    assert outcome.status == "failed" and "not our ref" in outcome.detail
    assert list(knowledge.iterdir()) == []


def test_the_pinned_commit_is_what_gets_recorded(tmp_path: Path) -> None:
    knowledge = tmp_path / "knowledge"
    knowledge.mkdir()
    outcome = bootstrap.acquire(RepoSpec("o", "r", SHA), "r", knowledge, GIT, _Scripted(SHA), {})
    assert outcome.status == "cloned" and outcome.commit == SHA
    assert (knowledge / "r" / "README.md").is_file() and not (knowledge / "r" / ".git").exists()


def _git(git: str, cwd: Path, *args: str) -> str:
    done = subprocess.run(
        [git, "-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", *args],
        cwd=cwd, capture_output=True, text=True, check=True, stdin=subprocess.DEVNULL,
    )
    return done.stdout.strip()


def test_a_moved_branch_head_does_not_change_what_is_installed(tmp_path: Path) -> None:
    """Real git, a local repository standing in for GitHub: the branch moves on after the commit was reviewed."""
    git = shutil.which("git")
    assert git is not None, "git is needed for this test"
    origin = tmp_path / "origin"
    origin.mkdir()
    _git(git, origin, "init", "--quiet", "-b", "main")
    (origin / "README.md").write_text("reviewed version\n", encoding="utf-8")
    _git(git, origin, "add", "README.md")
    _git(git, origin, "commit", "--quiet", "-m", "reviewed")
    reviewed = _git(git, origin, "rev-parse", "HEAD")
    (origin / "README.md").write_text("changed upstream after review\n", encoding="utf-8")
    (origin / "extra.md").write_text("new file\n", encoding="utf-8")
    _git(git, origin, "add", "-A")
    _git(git, origin, "commit", "--quiet", "-m", "moved on")
    assert _git(git, origin, "rev-parse", "HEAD") != reviewed

    env = bootstrap.git_environment(os.environ)
    env.update({
        "GIT_CONFIG_COUNT": "2",
        "GIT_CONFIG_KEY_0": f"url.{origin.as_uri()}.insteadOf", "GIT_CONFIG_VALUE_0": "https://github.com/o/r.git",
        "GIT_CONFIG_KEY_1": "protocol.file.allow", "GIT_CONFIG_VALUE_1": "always",
    })
    knowledge = tmp_path / "knowledge"
    knowledge.mkdir()
    outcome = bootstrap.acquire(RepoSpec("o", "r", reviewed), "r", knowledge, git, SubprocessCommands(), env)

    assert outcome.status == "cloned", outcome.detail
    assert outcome.commit == reviewed
    assert (knowledge / "r" / "README.md").read_text(encoding="utf-8").strip() == "reviewed version"
    assert not (knowledge / "r" / "extra.md").exists()
    assert not (knowledge / "r" / ".git").exists()
