"""The private store stays outside the repo, leak scans find secrets without printing them, and selftest checks it all."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from bench_fakes import kill_recorded_pids, make_pe, write_heartbeat
from rea_bench.__main__ import main
from rea_bench.build import (
    Builder,
    _build_environment,
    _capture_environment,
    _parse_environment,
    msvc_environment,
    rebuild,
    run_build,
)
from rea_bench.models import TaskCard
from rea_bench.leaks import folded_immediates, scan_binaries, scan_git_history, scan_public_tree
from rea_bench.private import PrivateStore, StoreError
from rea_bench.selftest import run_selftest
from rea_bench.tasks import load_cards

ROOT = Path(__file__).resolve().parent.parent
SECRET = "Zebra-Quartz-77"
COUNT = "918273645"
CLEAN = make_pe(debug_pdb=None, sections=[".text"], payload=b"hello world")


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.name", "bench test")
    _git(repo, "config", "user.email", "bench@example.invalid")
    _git(repo, "config", "commit.gpgsign", "false")
    (repo / "README.md").write_text("nothing to see\n", encoding="utf-8")
    return repo


def _commit(repo: Path, message: str = "change") -> None:
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", message)


def _task(repo: Path, task_id: str, data: bytes = CLEAN) -> None:
    folder = repo / "bench" / "tasks" / task_id
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "a.exe").write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    (folder / "task.toml").write_text(
        f'id = "{task_id}"\ntier = "crackme"\nquestion = "What is it?"\n'
        f'files = ["a.exe"]\ndeterministic_build = true\n'
        f'[fields]\nword = "the word"\nkind = "the kind"\nsize = "the size"\ncount = "the count"\n'
        f'[sha256]\n"a.exe" = "{digest}"\n',
        encoding="utf-8",
    )


def _key(
    store: Path,
    task_id: str,
    *,
    word: str = SECRET,
    wrong: list[dict[str, str]] | None = None,
) -> None:
    examples = wrong if wrong is not None else [{"word": "not-it-at-all", "kind": "quokka", "size": "5", "count": "1"}]
    key = {
        "task_id": task_id,
        "fields": {
            "word": {"match": "exact", "accept": [word]},
            "kind": {"match": "token", "accept": ["Wombat", "wombat"]},
            "size": {"match": "int_range", "lo": 10, "hi": 20},
            "count": {"match": "int", "accept": [COUNT]},
        },
        "wrong_examples": examples,
    }
    (store / "keys").mkdir(parents=True, exist_ok=True)
    (store / "keys" / f"{task_id}.json").write_text(json.dumps(key), encoding="utf-8")


def _store(tmp_path: Path, repo: Path) -> PrivateStore:
    store = PrivateStore(tmp_path / "private", repo=repo, run_root=tmp_path / "runs")
    store.init()
    return store


def _selftest(
    tmp_path: Path, repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> tuple[int, str]:
    monkeypatch.setenv("REA_BENCH_PRIVATE", str(tmp_path / "private"))
    monkeypatch.setenv("REA_BENCH_RUNS", str(tmp_path / "runs"))
    code = main(["selftest", "--bench-root", str(repo / "bench"), "--repo", str(repo)])
    return code, capsys.readouterr().out


def test_store_inside_repo_is_refused(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    runs = tmp_path / "runs"
    with pytest.raises(StoreError):
        PrivateStore(repo / "private", repo=repo, run_root=runs)
    with pytest.raises(StoreError):
        PrivateStore(repo, repo=repo, run_root=runs)
    with pytest.raises(StoreError):
        PrivateStore(runs / "private", repo=repo, run_root=runs)
    with pytest.raises(StoreError):
        PrivateStore(tmp_path, repo=repo, run_root=tmp_path / "elsewhere" / "runs")
    PrivateStore(tmp_path / "private", repo=repo, run_root=runs)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows paths ignore case")
def test_store_path_check_ignores_case_on_windows(tmp_path: Path) -> None:
    repo = tmp_path / "Repo"
    with pytest.raises(StoreError):
        PrivateStore(Path(str(repo).upper()) / "private", repo=repo, run_root=tmp_path / "runs")


def test_from_env_is_none_when_unset(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("REA_BENCH_PRIVATE", raising=False)
    assert PrivateStore.from_env() is None
    monkeypatch.setenv("REA_BENCH_PRIVATE", str(tmp_path / "private"))
    store = PrivateStore.from_env(repo=tmp_path / "repo", run_root=tmp_path / "runs")
    assert store is not None and store.root == (tmp_path / "private")


def test_init_does_not_overwrite_canary(tmp_path: Path) -> None:
    store = _store(tmp_path, tmp_path / "repo")
    first = store.canary()
    assert len(first) == 64
    for folder in ("keys", "sources", "auth", "runs"):
        assert (store.root / folder).is_dir()
    store.init()
    assert store.canary() == first


def test_key_problems_name_the_task_but_not_the_values(tmp_path: Path) -> None:
    store = _store(tmp_path, tmp_path / "repo")
    with pytest.raises(StoreError, match="absent-one"):
        store.key("absent-one")
    bad = {"task_id": "bad-one", "fields": {"n": {"match": "int", "accept": [SECRET]}}, "wrong_examples": [{"n": "1"}]}
    (store.root / "keys" / "bad-one.json").write_text(json.dumps(bad), encoding="utf-8")
    with pytest.raises(StoreError, match="bad-one") as caught:
        store.key("bad-one")
    assert SECRET not in str(caught.value)
    nested = {"task_id": "nested-one", "fields": {SECRET: {"match": "int", "accept": ["x"]}}, "wrong_examples": [{SECRET: "1"}]}
    (store.root / "keys" / "nested-one.json").write_text(json.dumps(nested), encoding="utf-8")
    with pytest.raises(StoreError, match="nested-one") as caught:
        store.key("nested-one")
    assert "(at fields)" in str(caught.value) and SECRET not in str(caught.value)
    with pytest.raises(StoreError):
        store.key("../escape")


def test_secrets_are_the_canary_and_exact_values_and_vocabulary_is_the_tokens(tmp_path: Path) -> None:
    store = _store(tmp_path, tmp_path / "repo")
    _key(store.root, "one")
    _key(store.root, "two")
    assert store.secrets() == sorted([store.canary(), SECRET])
    assert store.vocabulary() == ["Wombat", "wombat"]
    for number in (COUNT, "10", "20"):
        assert number not in store.secrets() and number not in store.vocabulary()


def test_run_dir_is_inside_the_store(tmp_path: Path) -> None:
    store = _store(tmp_path, tmp_path / "repo")
    path = store.run_dir("r1", "one", 2)
    assert path == store.root / "runs" / "r1" / "one" / "2"
    assert path.is_dir()
    with pytest.raises(StoreError):
        store.run_dir("..", "one", 1)


def test_secret_in_tracked_file_is_found(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    (repo / "notes.txt").write_text(f"look: {SECRET.upper()}\n", encoding="utf-8")
    (repo / "wide.bin").write_bytes(b"\x00\x01" + SECRET.lower().encode("utf-16-le"))
    (repo / ".gitignore").write_text("ignored.txt\n", encoding="utf-8")
    (repo / "ignored.txt").write_text(SECRET, encoding="utf-8")
    _git(repo, "add", "notes.txt", "wide.bin", "README.md", ".gitignore")
    assert scan_public_tree(repo, ["other-secret", SECRET]) == ["notes.txt: secret #1", "wide.bin: secret #1"]


def test_secret_only_in_an_unstaged_edit_is_found(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    (repo / "notes.txt").write_text("clean\n", encoding="utf-8")
    _commit(repo)
    (repo / "notes.txt").write_text(f"edited {SECRET}\n", encoding="utf-8")
    assert scan_public_tree(repo, [SECRET]) == ["notes.txt: secret #0"]


def test_secret_only_in_an_untracked_file_is_found(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _commit(repo)
    (repo / "sub").mkdir()
    (repo / "sub" / "new.txt").write_text(SECRET, encoding="utf-8")
    assert scan_public_tree(repo, [SECRET]) == ["sub/new.txt: secret #0"]


def test_secret_in_git_history_only_is_found(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    (repo / "notes.txt").write_text(f"once: {SECRET}\n", encoding="utf-8")
    _commit(repo)
    (repo / "notes.txt").unlink()
    _commit(repo)
    assert scan_public_tree(repo, [SECRET]) == []
    assert scan_git_history(repo, [SECRET]) == ["git history: secret #0"]
    assert scan_git_history(repo, ["never-written-anywhere"]) == []


def test_secret_only_in_a_merge_resolution_on_another_branch_is_found(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    (repo / "notes.txt").write_text("base\n", encoding="utf-8")
    _commit(repo)
    _git(repo, "branch", "side")
    (repo / "notes.txt").write_text("main change\n", encoding="utf-8")
    _commit(repo)
    _git(repo, "checkout", "-q", "side")
    (repo / "notes.txt").write_text("side change\n", encoding="utf-8")
    _commit(repo)
    merge = subprocess.run(["git", "-C", str(repo), "merge", "-q", "main"], capture_output=True)
    assert merge.returncode != 0
    (repo / "notes.txt").write_text(f"resolved {SECRET}\n", encoding="utf-8")
    _commit(repo, "merge")
    _git(repo, "checkout", "-q", "main")
    assert scan_public_tree(repo, [SECRET]) == []
    assert scan_git_history(repo, [SECRET]) == ["git history: secret #0"]


def test_secret_in_an_annotated_tag_message_is_found(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _commit(repo)
    _git(repo, "tag", "-a", "v1", "-m", f"release {SECRET.upper()}")
    assert scan_git_history(repo, ["other-secret", SECRET]) == ["git tags: secret #1"]


def test_tracked_file_deleted_from_the_working_tree_is_still_scanned(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    (repo / "notes.txt").write_text(SECRET, encoding="utf-8")
    _git(repo, "add", "notes.txt")
    (repo / "notes.txt").unlink()
    assert scan_public_tree(repo, [SECRET]) == ["notes.txt: secret #0"]


def test_secret_in_binary_utf16_is_found(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _task(repo, "one", make_pe(debug_pdb=None, sections=[".text"], payload=b"x\x00" + SECRET.encode("utf-16-le")))
    assert scan_binaries(repo / "bench", [SECRET], []) == ["one/a.exe: secret #0"]


def _split_moves(secret: str) -> bytes:
    """The secret as consecutive dword moves, the way a compiler can fold an 8+ character value."""
    raw = secret.encode()
    pieces = [raw[start : start + 4] for start in range(0, len(raw), 4)]
    out = b""
    for index, piece in enumerate(pieces):
        out += b"\xC7\x44\x24" + bytes([0x20 + 4 * index]) + piece
    return out


def test_a_secret_split_across_instruction_immediates_is_found(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _task(repo, "one", make_pe(debug_pdb=None, sections=[".text"], payload=_split_moves(SECRET)))
    assert scan_binaries(repo / "bench", [SECRET], []) == ["one/a.exe: folded secret #0"]


def test_folded_immediates_needs_every_block_in_order() -> None:
    split = _split_moves("AbCdEfGh")
    assert folded_immediates(split, ["AbCdEfGh"]) == [0]
    assert folded_immediates(split, ["GhEfCdAb"]) == []
    assert folded_immediates(split, ["AbCd"]) == [0]


def test_a_secret_that_is_whole_is_not_reported_twice(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _task(repo, "one", make_pe(debug_pdb=None, sections=[".text"], payload=SECRET.encode()))
    assert scan_binaries(repo / "bench", [SECRET], []) == ["one/a.exe: secret #0"]


def test_vocabulary_word_in_binary_matches_only_as_a_whole_word(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _task(repo, "one", make_pe(debug_pdb=None, sections=[".text"], payload=b"uses WOMBAT-mode\x00"))
    _task(repo, "two", make_pe(debug_pdb=None, sections=[".text"], payload=b"wombats and xwombat\x00"))
    assert scan_binaries(repo / "bench", [], ["wombat"]) == ["one/a.exe: word #0"]


def test_vocabulary_word_matches_forms_the_checker_accepts(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _task(repo, "one", make_pe(debug_pdb=None, sections=[".text"], payload=b"mode ab12X on\x00"))
    _task(repo, "two", make_pe(debug_pdb=None, sections=[".text"], payload=b"mode zab12X on\x00"))
    assert scan_binaries(repo / "bench", [], ["AB-12x"]) == ["one/a.exe: word #0"]


def test_a_listed_binary_that_cannot_be_read_is_reported(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _task(repo, "one")
    (repo / "bench" / "tasks" / "one" / "a.exe").unlink()
    assert scan_binaries(repo / "bench", [SECRET], []) == ["one/a.exe: cannot be read"]


def test_leak_report_does_not_print_the_secret(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    (repo / "notes.txt").write_text(SECRET, encoding="utf-8")
    _task(repo, "one", make_pe(debug_pdb=None, sections=[".text"], payload=SECRET.encode() + b" wombat"))
    _commit(repo)
    reports = [
        *scan_public_tree(repo, [SECRET]),
        *scan_git_history(repo, [SECRET]),
        *scan_binaries(repo / "bench", [SECRET], ["wombat"]),
    ]
    assert len(reports) == 5
    assert all(SECRET.lower() not in r.lower() and "wombat" not in r for r in reports)


def test_selftest_passes_on_a_good_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _repo(tmp_path)
    _task(repo, "one")
    _commit(repo)
    store = _store(tmp_path, repo)
    _key(store.root, "one")
    code, out = _selftest(tmp_path, repo, monkeypatch, capsys)
    assert code == 0, out
    assert "FAIL" not in out and out.count("PASS") >= 7
    assert SECRET not in out and store.canary() not in out
    ok, lines = run_selftest(store, repo, repo / "bench")
    assert ok and lines and all(line.startswith("PASS") for line in lines[:-1])


def test_selftest_fails_when_an_accepted_value_cannot_score_solved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _repo(tmp_path)
    _task(repo, "one")
    _commit(repo)
    store = _store(tmp_path, repo)
    _key(store.root, "one", word=SECRET + " ")
    code, out = _selftest(tmp_path, repo, monkeypatch, capsys)
    assert code == 1
    assert "FAIL one: 2 answer(s) built from accepted values do not score solved" in out
    assert SECRET not in out


def test_selftest_fails_when_a_wrong_example_scores_solved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _repo(tmp_path)
    _task(repo, "one")
    _commit(repo)
    store = _store(tmp_path, repo)
    _key(store.root, "one", wrong=[
            {"word": "nope-nope", "kind": "x", "size": "1", "count": "1"},
            {"word": SECRET, "kind": "wombat", "size": "15", "count": COUNT},
        ],)
    code, out = _selftest(tmp_path, repo, monkeypatch, capsys)
    assert code == 1
    assert "FAIL one: wrong example #1 scores solved" in out
    assert SECRET not in out


def test_selftest_fails_on_a_short_exact_answer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _repo(tmp_path)
    _task(repo, "one")
    _commit(repo)
    store = _store(tmp_path, repo)
    _key(store.root, "one", word="Qz7")
    code, out = _selftest(tmp_path, repo, monkeypatch, capsys)
    assert code == 1
    assert "FAIL one: exact answer shorter than 6 characters" in out
    assert "Qz7" not in out


def test_selftest_fails_when_the_canary_leaks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _repo(tmp_path)
    _task(repo, "one")
    store = _store(tmp_path, repo)
    _key(store.root, "one")
    (repo / "oops.txt").write_text(store.canary(), encoding="utf-8")
    _commit(repo)
    code, out = _selftest(tmp_path, repo, monkeypatch, capsys)
    assert code == 1
    assert "FAIL oops.txt: secret #" in out and "FAIL git history: secret #" in out
    assert store.canary() not in out


def test_selftest_fails_when_a_key_is_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _repo(tmp_path)
    _task(repo, "one")
    _commit(repo)
    _store(tmp_path, repo)
    code, out = _selftest(tmp_path, repo, monkeypatch, capsys)
    assert code == 1 and "FAIL task one: key file is missing" in out


def test_selftest_and_init_private_without_a_store_exit_2(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("REA_BENCH_PRIVATE", raising=False)
    assert main(["selftest"]) == 2
    assert "REA_BENCH_PRIVATE" in capsys.readouterr().out
    assert main(["init-private"]) == 2
    assert "REA_BENCH_PRIVATE" in capsys.readouterr().out


def test_init_private_creates_the_store_and_keeps_the_canary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("REA_BENCH_RUNS", str(tmp_path / "runs"))
    root = tmp_path / "private"
    assert main(["init-private", "--root", str(root)]) == 0
    canary = (root / "canary.txt").read_text(encoding="utf-8")
    assert main(["init-private", "--root", str(root)]) == 0
    assert (root / "canary.txt").read_text(encoding="utf-8") == canary
    assert canary.strip() not in capsys.readouterr().out
    assert main(["init-private", "--root", str(ROOT / "inside")]) == 2


@pytest.mark.bench_private
@pytest.mark.skipif(not os.environ.get("REA_BENCH_PRIVATE"), reason="REA_BENCH_PRIVATE is not set")
def test_real_store_selftest() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "rea_bench", "selftest"], cwd=ROOT / "bench", capture_output=True, text=True
    )
    assert result.returncode == 0, result.stdout + result.stderr



# ---- rebuild -------------------------------------------------------------------------------------

_PROGRAM = "import sys\nprint('out:' + sys.stdin.read() + ','.join(sys.argv[1:]))\n"
_LAUNCH = (sys.executable,)


def _prog_task(repo: Path, task_id: str, *, deterministic: bool, content: str = _PROGRAM) -> None:
    folder = repo / "bench" / "tasks" / task_id
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "tool.py").write_text(content, encoding="utf-8", newline="\n")
    digest = hashlib.sha256((folder / "tool.py").read_bytes()).hexdigest()
    (folder / "task.toml").write_text(
        f'id = "{task_id}"\ntier = "crackme"\nquestion = "What is it?"\n'
        f'files = ["tool.py"]\ndeterministic_build = {str(deterministic).lower()}\n'
        f'[fields]\nword = "the word"\n[sha256]\n"tool.py" = "{digest}"\n',
        encoding="utf-8",
    )


def _behaviour_key(store: Path, task_id: str, cases: list[dict[str, object]]) -> None:
    key = {
        "task_id": task_id,
        "fields": {"word": {"match": "exact", "accept": [SECRET]}},
        "wrong_examples": [{"word": "nope"}],
        "behaviour": cases,
    }
    (store / "keys").mkdir(parents=True, exist_ok=True)
    (store / "keys" / f"{task_id}.json").write_text(json.dumps(key), encoding="utf-8")


def _builder(content: str) -> Builder:
    def build(source_dir: Path, out_dir: Path) -> None:
        (out_dir / "tool.py").write_text(content, encoding="utf-8", newline="\n")

    return build


def _rebuild_setup(tmp_path: Path, *, deterministic: bool) -> tuple[Path, PrivateStore]:
    repo = _repo(tmp_path)
    _prog_task(repo, "t-one", deterministic=deterministic)
    return repo, _store(tmp_path, repo)


def test_deterministic_match_passes(tmp_path: Path) -> None:
    repo, store = _rebuild_setup(tmp_path, deterministic=True)
    card = load_cards(repo / "bench")[0]
    assert rebuild(card, store, repo / "bench", builder=_builder(_PROGRAM)) == []


def test_deterministic_mismatch_is_reported(tmp_path: Path) -> None:
    repo, store = _rebuild_setup(tmp_path, deterministic=True)
    card = load_cards(repo / "bench")[0]
    problems = rebuild(card, store, repo / "bench", builder=_builder(_PROGRAM + "# changed\n"))
    assert len(problems) == 1
    assert "tool.py" in problems[0]
    assert "changed" not in problems[0]


def test_missing_and_extra_outputs_are_reported(tmp_path: Path) -> None:
    repo, store = _rebuild_setup(tmp_path, deterministic=True)
    card = load_cards(repo / "bench")[0]

    def other(source_dir: Path, out_dir: Path) -> None:
        (out_dir / "stray.bin").write_bytes(b"x")

    problems = rebuild(card, store, repo / "bench", builder=other)
    assert any("tool.py" in p and "missing" in p for p in problems)
    assert any("stray.bin" in p for p in problems)


def test_a_builder_that_fails_is_reported(tmp_path: Path) -> None:
    repo, store = _rebuild_setup(tmp_path, deterministic=True)
    card = load_cards(repo / "bench")[0]

    def broken(source_dir: Path, out_dir: Path) -> None:
        raise OSError("compiler exploded")

    problems = rebuild(card, store, repo / "bench", builder=broken)
    assert len(problems) == 1 and "compiler exploded" in problems[0]


def test_behaviour_case_runs_against_both_builds(tmp_path: Path) -> None:
    repo, store = _rebuild_setup(tmp_path, deterministic=False)
    _behaviour_key(
        store.root, "t-one",
        [{"args": ["a", "b"], "stdin": "hi", "expect_stdout_contains": "out:hia,b", "file": "tool.py"}],
    )
    card = load_cards(repo / "bench")[0]
    bench = repo / "bench"
    assert rebuild(card, store, bench, builder=_builder(_PROGRAM + "# other build\n"), launcher=_LAUNCH) == []
    broken_new = "print('different')\n"
    problems = rebuild(card, store, bench, builder=_builder(broken_new), launcher=_LAUNCH)
    assert problems == ["new build: case 1 failed"]
    (bench / "tasks" / "t-one" / "tool.py").write_text(broken_new, encoding="utf-8", newline="\n")
    problems = rebuild(card, store, bench, builder=_builder(_PROGRAM), launcher=_LAUNCH)
    assert problems == ["committed binary: case 1 failed"]


def test_non_deterministic_task_without_behaviour_cases_is_reported(tmp_path: Path) -> None:
    repo, store = _rebuild_setup(tmp_path, deterministic=False)
    _behaviour_key(store.root, "t-one", [])
    card = load_cards(repo / "bench")[0]
    problems = rebuild(card, store, repo / "bench", builder=_builder(_PROGRAM), launcher=_LAUNCH)
    assert len(problems) == 1 and "behaviour" in problems[0]


def test_behaviour_file_must_be_a_card_file(tmp_path: Path) -> None:
    repo, store = _rebuild_setup(tmp_path, deterministic=False)
    _behaviour_key(store.root, "t-one", [{"expect_stdout_contains": "x", "file": "nowhere.exe"}])
    card = load_cards(repo / "bench")[0]
    problems = rebuild(card, store, repo / "bench", builder=_builder(_PROGRAM), launcher=_LAUNCH)
    assert len(problems) == 1 and "nowhere.exe" in problems[0]


def test_a_slow_case_times_out_as_a_failure(tmp_path: Path) -> None:
    repo, store = _rebuild_setup(tmp_path, deterministic=False)
    _behaviour_key(store.root, "t-one", [{"expect_stdout_contains": "x", "file": "tool.py"}])
    card = load_cards(repo / "bench")[0]
    slow = "import time\ntime.sleep(30)\n"
    problems = rebuild(card, store, repo / "bench", builder=_builder(slow), launcher=_LAUNCH, case_timeout=1)
    assert problems == ["new build: case 1 failed", "committed binary: case 1 failed"]


def test_old_keys_without_behaviour_still_load(tmp_path: Path) -> None:
    store = PrivateStore(tmp_path / "private", repo=tmp_path / "repo", run_root=tmp_path / "runs")
    store.init()
    _key(store.root, "t-two")
    assert store.key("t-two").behaviour == []


def test_rebuild_cli_needs_a_store_and_reports_per_task(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("REA_BENCH_PRIVATE", raising=False)
    assert main(["rebuild"]) == 2
    assert "REA_BENCH_PRIVATE" in capsys.readouterr().out
    repo, store = _rebuild_setup(tmp_path, deterministic=True)
    monkeypatch.setenv("REA_BENCH_PRIVATE", str(store.root))
    monkeypatch.setenv("REA_BENCH_RUNS", str(tmp_path / "runs"))
    # No build script exists in the store, so the default builder fails: one FAIL line, exit 1.
    assert main(["rebuild", "--bench-root", str(repo / "bench"), "--task", "t-one", "--repo", str(repo)]) == 1
    assert "t-one: FAIL" in capsys.readouterr().out
    assert main(["rebuild", "--bench-root", str(repo / "bench"), "--task", "nope", "--repo", str(repo)]) == 2


# ---- rebuild: process trees, environments and the command line -------------------------------------

_HANG = (
    "import pathlib, subprocess, sys, time\n"
    "subprocess.Popen([sys.executable, {heartbeat!r}, {beat!r}])\n"
    "for _ in range(200):\n"
    "    if pathlib.Path({beat!r}).exists():\n"
    "        break\n"
    "    time.sleep(0.05)\n"
    "time.sleep(60)\n"
)


@pytest.fixture(autouse=True)
def _no_stray_processes(tmp_path: Path) -> Iterator[None]:
    """Whatever a test does, no heartbeat process it started outlives it."""
    yield
    kill_recorded_pids(tmp_path)


def _hang_program(tmp_path: Path) -> tuple[str, Path]:
    heartbeat = write_heartbeat(tmp_path / "hb")
    beat = tmp_path / "hb" / "beat.txt"
    return _HANG.format(heartbeat=str(heartbeat), beat=str(beat)), beat


def _assert_beat_stopped(beat: Path) -> None:
    assert beat.exists()
    time.sleep(0.5)
    size = beat.stat().st_size
    time.sleep(0.5)
    assert beat.stat().st_size == size


def test_a_timed_out_build_kills_the_whole_tree(tmp_path: Path) -> None:
    program, beat = _hang_program(tmp_path)
    script = tmp_path / "hang.py"
    script.write_text(program, encoding="utf-8")
    started = time.monotonic()
    with pytest.raises(OSError, match="timed out"):
        run_build([sys.executable, str(script)], tmp_path, dict(os.environ), 5)
    assert time.monotonic() - started < 30
    _assert_beat_stopped(beat)


def test_temp_folders_are_removed_after_a_failure_and_after_a_timeout(tmp_path: Path) -> None:
    repo, store = _rebuild_setup(tmp_path, deterministic=True)
    card = load_cards(repo / "bench")[0]
    program, beat = _hang_program(tmp_path)
    script = tmp_path / "hang.py"
    script.write_text(program, encoding="utf-8")
    seen: list[Path] = []

    def failing(source_dir: Path, out_dir: Path) -> None:
        seen.append(out_dir)
        (out_dir / "partial.bin").write_bytes(b"x")
        run_build([sys.executable, "-c", "import sys; sys.exit(3)"], tmp_path, dict(os.environ), 30)

    def hanging(source_dir: Path, out_dir: Path) -> None:
        seen.append(out_dir)
        run_build([sys.executable, str(script)], tmp_path, dict(os.environ), 5)

    assert "exited with 3" in rebuild(card, store, repo / "bench", builder=failing)[0]
    assert "timed out" in rebuild(card, store, repo / "bench", builder=hanging)[0]
    assert len(seen) == 2 and not any(path.exists() for path in seen)
    _assert_beat_stopped(beat)


def test_a_timed_out_behaviour_case_kills_the_whole_tree(tmp_path: Path) -> None:
    program, beat = _hang_program(tmp_path)
    repo = _repo(tmp_path)
    _prog_task(repo, "t-one", deterministic=False, content=program)
    store = _store(tmp_path, repo)
    _behaviour_key(store.root, "t-one", [{"expect_stdout_contains": "x", "file": "tool.py"}])
    card = load_cards(repo / "bench")[0]
    started = time.monotonic()
    problems = rebuild(
        card, store, repo / "bench", builder=_builder(program), launcher=_LAUNCH, case_timeout=5
    )
    assert time.monotonic() - started < 60
    assert problems == ["new build: case 1 failed", "committed binary: case 1 failed"]
    _assert_beat_stopped(beat)


def test_cases_see_no_secrets_and_cannot_change_the_committed_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sentinel-key")
    monkeypatch.setenv("REA_BENCH_PRIVATE", str(tmp_path / "private"))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path))
    program = (
        "import os, pathlib\n"
        "names = ('ANTHROPIC_API_KEY', 'REA_BENCH_PRIVATE', 'CLAUDE_CONFIG_DIR')\n"
        "pathlib.Path('scratch.txt').write_text('written')\n"
        "print('leak' if any(n in os.environ for n in names) else 'clean')\n"
    )
    repo = _repo(tmp_path)
    _prog_task(repo, "t-one", deterministic=False, content=program)
    store = _store(tmp_path, repo)
    _behaviour_key(store.root, "t-one", [{"expect_stdout_contains": "clean", "file": "tool.py"}])
    card = load_cards(repo / "bench")[0]
    folder = repo / "bench" / "tasks" / "t-one"
    before = sorted(p.name for p in folder.iterdir())
    assert rebuild(card, store, repo / "bench", builder=_builder(program), launcher=_LAUNCH) == []
    assert sorted(p.name for p in folder.iterdir()) == before


def test_build_environment_drops_assistant_and_private_names() -> None:
    env = _build_environment({"PATH": "p", "anthropic_api_key": "k", "CLAUDE_X": "1", "REA_BENCH_PRIVATE": "z", "FOO": "a"})
    assert env == {"PATH": "p", "FOO": "a"}


def test_build_environment_drops_the_platform_variable_vcvars_sets() -> None:
    # MSBuild reads Platform=x64 as a build property, so a .NET build under vcvars differs from the committed one.
    assert _build_environment({"PATH": "p", "Platform": "x64"}) == {"PATH": "p"}


def test_parse_environment() -> None:
    text = "=C:=C:\\work\nFOO=a=b\nEMPTY=\n\nnot a pair\nPATH=x;y\n"
    assert _parse_environment(text) == {"FOO": "a=b", "EMPTY": "", "PATH": "x;y"}
    assert _parse_environment("") == {}


@pytest.mark.skipif(sys.platform != "win32", reason="vcvars batch files are a Windows thing")
def test_vcvars_capture_works_in_a_folder_with_a_space_and_keeps_equals_signs(tmp_path: Path) -> None:
    folder = tmp_path / "with space"
    folder.mkdir()
    bat = folder / "vc vars.bat"
    bat.write_text("@echo off\r\nset FOO=a=b\r\n", encoding="utf-8")
    captured = _capture_environment(bat)
    assert captured is not None and captured["FOO"] == "a=b"
    assert msvc_environment(bat) == captured


@pytest.mark.skipif(sys.platform != "win32", reason="vcvars batch files are a Windows thing")
def test_a_failed_vcvars_capture_falls_back_to_none(tmp_path: Path) -> None:
    bad = tmp_path / "bad.bat"
    bad.write_text("@echo off\r\nexit /b 1\r\n", encoding="utf-8")
    odd = tmp_path / "odd.bat"
    odd.write_bytes(b"@echo off\r\necho \xff\xfe\r\nexit /b 1\r\n")
    assert _capture_environment(bad) is None
    assert _capture_environment(odd) is None
    assert _capture_environment(tmp_path / "missing.bat") is None


def test_the_command_line_survives_a_task_that_raises_and_runs_all_cards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _repo(tmp_path)
    _prog_task(repo, "t-one", deterministic=True)
    _prog_task(repo, "t-two", deterministic=True)
    store = _store(tmp_path, repo)
    monkeypatch.setenv("REA_BENCH_PRIVATE", str(store.root))
    monkeypatch.setenv("REA_BENCH_RUNS", str(tmp_path / "runs"))
    bench = str(repo / "bench")
    import rea_bench.__main__ as cli

    monkeypatch.setattr(cli, "rebuild", lambda card, store, bench_root: [])
    assert main(["rebuild", "--bench-root", bench, "--repo", str(repo)]) == 0
    assert capsys.readouterr().out.splitlines() == ["t-one: OK", "t-two: OK"]

    def flaky(card: TaskCard, store: PrivateStore, bench_root: Path) -> list[str]:
        if card.id == "t-one":
            raise OSError("disk on fire\nsecond line")
        return []

    monkeypatch.setattr(cli, "rebuild", flaky)
    assert main(["rebuild", "--bench-root", bench, "--repo", str(repo)]) == 1
    out = capsys.readouterr().out.splitlines()
    assert out[0] == "t-one: FAIL" and "disk on fire" in out[1] and "second line" not in out[1]
    assert out[-1] == "t-two: OK"
