"""The release rules (``scripts/check_release.py``) and the workflow that follows them (``.github/workflows/release.yml``).

The workflow cannot be run here, so its text is checked, and its signature step is run for real against a small repository
with throw-away keys.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "check_release.py"
WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"
SIGNERS = ROOT / ".github" / "allowed_signers"
SIGNER = "rea-mcp@localhost"
OWED_TABLE = "# Owed checks\n\n## Owed\n\n| # | Phase | Check |\n|---|---|---|\n{rows}\n## Settled\n\n| 1 | 8 | done |\n"


# --------------------------------------------------------------------------- #
# check_release.py
# --------------------------------------------------------------------------- #


class Tree:
    """A repository with only the four files the rules read; a clean release of 1.3.0 until a test changes it."""

    def __init__(self, root: Path) -> None:
        self.root = root
        (root / "bench").mkdir()
        self.version("1.3.0")
        self.changelog("# Changelog\n\n## 1.3.0\n\nText.\n\n## 1.2.1\n\nText.\n")
        self.owed("")

    def version(self, package: str, plugin: str | None = None) -> None:
        (self.root / "pyproject.toml").write_text(f'[project]\nname = "x"\nversion = "{package}"\n', encoding="utf-8")
        (self.root / "plugin.json").write_text(f'{{"version": "{plugin or package}"}}', encoding="utf-8")

    def changelog(self, text: str) -> None:
        (self.root / "CHANGELOG.md").write_text(text, encoding="utf-8")

    def owed(self, rows: str) -> None:
        (self.root / "bench" / "OWED.md").write_text(OWED_TABLE.format(rows=rows), encoding="utf-8")

    def check(self, *args: str) -> tuple[int, str]:
        done = subprocess.run([sys.executable, "-I", str(SCRIPT), "--root", str(self.root), *args],
                              capture_output=True, text=True, check=False)
        assert "Traceback" not in done.stderr, done.stderr
        return done.returncode, done.stdout + done.stderr


@pytest.fixture
def tree(tmp_path: Path) -> Tree:
    return Tree(tmp_path)


def test_a_clean_release_passes(tree: Tree) -> None:
    assert tree.check("--tag", "v1.3.0") == (0, "v1.3.0: ready\n")
    assert tree.check("--tag", "v1.3.0", "--publish")[0] == 0


def test_a_candidate_uses_the_section_of_its_release(tree: Tree) -> None:
    tree.version("1.3.0rc1")
    assert tree.check("--tag", "v1.3.0rc1")[0] == 0


def test_the_tag_must_name_the_version_of_both_files(tree: Tree) -> None:
    code, said = tree.check("--tag", "v1.3.1")
    assert code == 1
    assert "pyproject.toml" in said and "plugin.json" in said
    tree.version("1.3.0", plugin="1.2.1")
    code, said = tree.check("--tag", "v1.3.0")
    assert code == 1
    assert "plugin.json" in said and "pyproject.toml" not in said


@pytest.mark.parametrize("tag", ["1.3.0", "v1.3", "v1.3.0b1", "v1.3.0.dev1", "v1.3.0-rc1", "v1.3.0\n", "V1.3.0", ""])
def test_only_releases_and_candidates_have_a_tag(tree: Tree, tag: str) -> None:
    tree.version(tag.strip().removeprefix("v") or "x")
    code, said = tree.check("--tag", tag)
    assert code == 1
    assert "vX.Y.Z" in said


def test_the_changelog_has_exactly_one_section_for_the_version(tree: Tree) -> None:
    for text in ("## 1.2.1\n", "## 1.3.0\n\n## 1.3.0\n", "## 1.3.0rc1\n", "### 1.3.0\n", "## 11.3.0\n"):
        tree.changelog(text)
        code, said = tree.check("--tag", "v1.3.0")
        assert (code, "CHANGELOG.md" in said) == (1, True), text
    tree.changelog("## 1.3.0 (2027-01-05)\n")
    assert tree.check("--tag", "v1.3.0")[0] == 0


def test_nothing_may_be_left_unreleased(tree: Tree) -> None:
    for heading in ("## Unreleased", "## [unreleased] (Phase 16)"):
        tree.changelog(f"{heading}\n\n## 1.3.0\n")
        code, said = tree.check("--tag", "v1.3.0")
        assert (code, "Unreleased" in said) == (1, True), heading


def test_a_candidate_is_never_published(tree: Tree) -> None:
    tree.version("1.3.0rc1")
    code, said = tree.check("--tag", "v1.3.0rc1", "--publish")
    assert (code, "candidate" in said) == (1, True)


def test_nothing_is_published_while_a_check_is_owed(tree: Tree) -> None:
    tree.owed("| 1 | 8 | a |\n| 17 | 10 | b |\n")
    assert tree.check("--tag", "v1.3.0")[0] == 0  # owed checks stop a publication, not a build
    code, said = tree.check("--tag", "v1.3.0", "--publish")
    assert code == 1
    assert "2 " in said and "OWED.md" in said


@pytest.mark.parametrize("text", [
    None, "", "# Owed\n\nnothing\n", "## owed checks\n",  # no list at all is not an empty list
    "## Owed\n\n- a check written as a point\n\n## Settled\n", "## Owed\n\n| 1 | 8 | a row without a header |\n",
    "## Owed\n\n## Settled\n\n## Owed\n\n| # |\n|---|\n| 1 |\n",
])
def test_an_unreadable_owed_list_counts_as_owed(tree: Tree, text: str | None) -> None:
    owed = tree.root / "bench" / "OWED.md"
    owed.unlink() if text is None else owed.write_text(text, encoding="utf-8")
    code, said = tree.check("--tag", "v1.3.0", "--publish")
    assert (code, "OWED.md" in said) == (1, True)


def test_every_problem_is_listed_at_once(tree: Tree) -> None:
    tree.version("1.3.0rc1", plugin="1.2.1")
    tree.changelog("## Unreleased\n")
    tree.owed("| 1 | 8 | a |\n")
    code, said = tree.check("--tag", "v1.3.0rc1", "--publish")
    assert code == 1
    assert len([line for line in said.splitlines() if line.startswith("  - ")]) == 5


def test_a_missing_or_broken_file_is_a_problem_not_a_crash(tree: Tree) -> None:
    (tree.root / "pyproject.toml").write_text("not toml [", encoding="utf-8")
    (tree.root / "plugin.json").write_text("[]", encoding="utf-8")
    (tree.root / "CHANGELOG.md").unlink()
    code, said = tree.check("--tag", "v1.3.0")
    assert code == 1
    assert all(name in said for name in ("pyproject.toml", "plugin.json", "CHANGELOG.md"))


def test_this_repository_is_ready_for_its_own_tag() -> None:
    version = re.search(r'^version = "(.+)"$', (ROOT / "pyproject.toml").read_text(encoding="utf-8"), re.MULTILINE)
    assert version is not None
    done = subprocess.run([sys.executable, "-I", str(SCRIPT), "--tag", f"v{version[1]}"], capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stdout + done.stderr


def test_the_real_owed_list_is_counted_in_full(tree: Tree) -> None:
    text = (ROOT / "bench" / "OWED.md").read_text(encoding="utf-8")
    (tree.root / "bench" / "OWED.md").write_text(text, encoding="utf-8")
    rows = len(re.findall(r"^\| \d+ \|", text.split("\n## Settled")[0], re.MULTILINE))
    code, said = tree.check("--tag", "v1.3.0", "--publish")
    assert (code, f"{rows} " in said) == ((1, True) if rows else (0, False))


# --------------------------------------------------------------------------- #
# release.yml
# --------------------------------------------------------------------------- #


def _workflow() -> str:
    return WORKFLOW.read_text(encoding="utf-8")


def _jobs() -> dict[str, str]:
    """The text of each job. Enough for this one file, without a YAML package."""
    _, _, body = _workflow().partition("\njobs:\n")
    parts = re.split(r"^  (\w[\w-]*):\n", body, flags=re.MULTILINE)
    return dict(zip(parts[1::2], parts[2::2], strict=True))


def _script(step: str) -> str:
    """The ``run: |`` lines of the step with this name."""
    found = re.search(rf"^      - name: {re.escape(step)}\n(?:        .*\n)*?        run: \|\n((?:          .*\n|\n)+)", _workflow(), re.MULTILINE)
    assert found is not None, step
    return "\n".join(line[10:] for line in found[1].splitlines()) + "\n"


def test_only_a_version_tag_starts_the_workflow() -> None:
    trigger = _workflow().partition("\non:\n")[2].partition("\n\n")[0]
    assert trigger.split() == ["push:", "tags:", '["v*"]']


def test_the_workflow_cannot_publish_a_candidate() -> None:
    publish = _jobs()["publish"]
    assert "    if: ${{ !contains(github.ref_name, 'rc') }}\n" in publish
    assert "    needs: build\n" in publish
    assert "    environment: pypi\n" in publish
    assert "always()" not in _workflow() and "continue-on-error" not in _workflow()
    # and once more by the script, before the upload
    assert 0 < publish.index('check_release.py --tag "$TAG" --publish') < publish.index("pypa/gh-action-pypi-publish@")


def test_the_workflow_holds_no_token() -> None:
    text = _workflow().lower()
    for word in ("secrets.", "secrets[", "password", "api-token", "github.token", "github_token", "user:"):
        assert word not in text, word
    assert text.count("actions/checkout@") == text.count("persist-credentials: false")


def test_only_the_publish_job_may_ask_for_an_identity() -> None:
    jobs = _jobs()
    assert set(jobs) == {"build", "publish"}
    head = _workflow().partition("\njobs:\n")[0]
    assert head.endswith("\npermissions:\n  contents: read\n")
    assert "permissions:" not in jobs["build"]
    assert "    permissions:\n      contents: read\n      id-token: write\n    steps:\n" in jobs["publish"]
    assert _workflow().count("write") == 1


def test_the_job_with_the_identity_runs_no_code_of_others() -> None:
    publish = _jobs()["publish"]
    assert re.findall(r"^        run: (.*)$", publish, re.MULTILINE) == ['python -I scripts/check_release.py --tag "$TAG" --publish']


def test_every_action_is_pinned_by_commit() -> None:
    for file in (ROOT / ".github" / "workflows").glob("*.yml"):
        used = re.findall(r"uses: *(.*)", file.read_text(encoding="utf-8"))
        assert used
        for action in used:
            assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+", action), (file.name, action)


def test_a_tag_name_never_becomes_part_of_a_command() -> None:
    lines = _workflow().splitlines()
    inside = [line for line in lines if "${{" in line]
    assert [line.strip() for line in inside if not line.strip().startswith(("if:", "TAG:"))] == []


def test_the_wheel_is_out_of_reach_before_any_test_runs() -> None:
    """An uploaded artifact cannot be changed, so nothing the tests load can touch what is published."""
    build = _jobs()["build"]
    order = ("Check the signature", "Check the release rules", "Install locked dependencies", "Build the wheel",
             "actions/upload-artifact@", "name: pytest", "name: mypy")
    places = [build.index(step) for step in order]
    assert places == sorted(places)
    assert "--require-hashes -r requirements-dev.lock" in build
    assert "if-no-files-found: error" in build


# --------------------------------------------------------------------------- #
# The signature
# --------------------------------------------------------------------------- #


def test_the_signer_list_holds_one_public_key_and_no_address() -> None:
    lines = [line for line in SIGNERS.read_text(encoding="utf-8").splitlines() if line and not line.startswith("#")]
    assert len(lines) == 1
    assert re.fullmatch(rf'{re.escape(SIGNER)} namespaces="git" ssh-ed25519 [A-Za-z0-9+/=]{{68}}', lines[0])


def _bash() -> str | None:
    if os.name != "nt":
        return shutil.which("bash")
    git = shutil.which("git")  # the bash that comes with Git, never the one of WSL
    candidates = [parent / "bin" / "bash.exe" for parent in Path(git).parents] if git else []
    return next((str(path) for path in candidates if path.is_file()), None)


class Signed:
    """A published repository with a signer list, and a second copy of it as ``actions/checkout`` leaves it."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.origin = folder / "origin"
        self.env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        for key in ("ours", "other"):
            self._run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(folder / key), cwd=folder)
        self.origin.mkdir()
        self.git("init", "-q", "-b", "main")
        signers = self.origin / ".github" / "allowed_signers"
        signers.parent.mkdir()
        kind, public = (folder / "ours.pub").read_text(encoding="utf-8").split()[:2]
        signers.write_text(f'{SIGNER} namespaces="git" {kind} {public}\n', encoding="utf-8", newline="\n")
        self.commit("first")

    def _run(self, *argv: str, cwd: Path) -> str:
        done = subprocess.run(argv, cwd=cwd, env=self.env, capture_output=True, text=True, timeout=60)
        assert done.returncode == 0, done.stderr
        return done.stdout.strip()

    def git(self, *args: str) -> str:
        who = ("-c", "user.name=rea-mcp", "-c", f"user.email={SIGNER}")
        return self._run("git", *who, *args, cwd=self.origin)

    def commit(self, text: str) -> None:
        (self.origin / "file").write_text(text, encoding="utf-8")
        self.git("add", ".")
        self.git("commit", "-q", "-m", text)

    def tag(self, name: str, key: str) -> None:
        self.git("-c", "gpg.format=ssh", "-c", f"user.signingkey={self.folder / key}", "tag", "-f", "-s", name, "-m", name)

    def verify(self, tag: str) -> tuple[int, str]:
        """The step of the workflow, in a copy where the tag has become a plain name for the commit."""
        copy = self.folder / "copy"
        copy.mkdir()
        sha = self.git("rev-parse", f"{tag}^{{commit}}")
        self._run("git", "init", "-q", cwd=copy)
        self._run("git", "remote", "add", "origin", self.origin.as_uri(), cwd=copy)
        self._run("git", "fetch", "-q", "--no-tags", "--depth=1", "origin", f"+{sha}:refs/tags/{tag}", cwd=copy)
        self._run("git", "checkout", "-q", tag, cwd=copy)
        if self.moved is not None:
            self.moved()
        bash = _bash()
        assert bash is not None
        done = subprocess.run([bash, "--noprofile", "--norc", "-eo", "pipefail", "-c", _script("Check the signature")], cwd=copy,
                              env={**self.env, "TAG": tag}, capture_output=True, text=True, timeout=60)
        return done.returncode, done.stdout + done.stderr

    moved: Callable[[], None] | None = None


@pytest.fixture
def signed(tmp_path: Path) -> Signed:
    if _bash() is None or shutil.which("ssh-keygen") is None:
        pytest.skip("needs bash and ssh-keygen")
    return Signed(tmp_path)


def test_a_tag_signed_with_the_listed_key_passes(signed: Signed) -> None:
    signed.tag("v1.3.0rc1", "ours")
    code, said = signed.verify("v1.3.0rc1")
    assert code == 0, said
    assert f'Good "git" signature for {SIGNER}' in said


def test_a_tag_signed_with_another_key_stops_the_release(signed: Signed) -> None:
    signed.tag("v1.3.0", "other")
    assert signed.verify("v1.3.0")[0] != 0


@pytest.mark.parametrize("options", [(), ("-a", "-m", "text")])
def test_a_tag_without_a_signature_stops_the_release(signed: Signed, options: tuple[str, ...]) -> None:
    signed.git("tag", *options, "v1.3.0")
    assert signed.verify("v1.3.0")[0] != 0


def test_a_signed_tag_that_moved_since_the_checkout_stops_the_release(signed: Signed) -> None:
    signed.tag("v1.3.0", "ours")

    def move() -> None:
        signed.commit("second")
        signed.tag("v1.3.0", "ours")

    signed.moved = move
    code, said = signed.verify("v1.3.0")
    assert code != 0
    assert "Good" in said and "another commit" in said


def test_a_good_signature_under_another_name_stops_the_release(signed: Signed) -> None:
    """The signed text names its own tag: an old signed tag cannot be handed in again as a new version."""
    signed.tag("v1.3.0rc1", "ours")
    signed.git("update-ref", "refs/tags/v1.3.0", signed.git("rev-parse", "refs/tags/v1.3.0rc1"))
    code, said = signed.verify("v1.3.0")
    assert code != 0
    assert "another tag" in said
