"""Run folders hold only the task files, start fresh every run, and keep the agent away from forbidden places."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path, PurePosixPath

import pytest

from rea_bench.models import TaskCard
from rea_bench.workdir import NO_INSTALL_RULES, RunRootError, check_run_root, clear_run, clear_run_root, deny_rules, prepare_run

DIGEST = "0" * 64


def _card(*files: str) -> TaskCard:
    return TaskCard(
        id="demo-task",
        tier="crackme",
        question="What is the thing?",
        fields={"answer": "the thing"},
        files=list(files),
        sha256={name: DIGEST for name in files},
        deterministic_build=True,
    )


def _bench(tmp_path: Path, **contents: bytes) -> Path:
    root = tmp_path / "bench"
    folder = root / "tasks" / "demo-task"
    for name, data in contents.items():
        target = folder / name.replace("__", "/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    return root


def test_run_root_must_be_empty_before_a_run(tmp_path: Path) -> None:
    root = tmp_path / "run"
    root.mkdir()
    assert check_run_root(root, [], ceiling=tmp_path) == []
    (root / "leftover.txt").write_text("x", encoding="utf-8")
    assert any("empty" in problem for problem in check_run_root(root, [], ceiling=tmp_path))
    assert check_run_root(tmp_path / "missing", [], ceiling=tmp_path) == []


def test_ceiling_that_is_not_an_ancestor_is_reported(tmp_path: Path) -> None:
    root = tmp_path / "run"
    root.mkdir()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    assert any("not an ancestor" in problem for problem in check_run_root(root, [], ceiling=elsewhere))


def test_ancestor_claude_md_is_refused(tmp_path: Path) -> None:
    (tmp_path / "CLAUDE.md").write_text("rules", encoding="utf-8")
    root = tmp_path / "a" / "run"
    root.mkdir(parents=True)
    assert any("CLAUDE.md" in problem for problem in check_run_root(root, [], ceiling=tmp_path))


def test_ancestor_dot_claude_is_refused(tmp_path: Path) -> None:
    (tmp_path / "a" / ".claude").mkdir(parents=True)
    root = tmp_path / "a" / "run"
    root.mkdir()
    assert any(".claude" in problem for problem in check_run_root(root, [], ceiling=tmp_path))
    own = tmp_path / "b"
    (own / ".claude").mkdir(parents=True)
    assert any(".claude" in problem for problem in check_run_root(own, [], ceiling=tmp_path))


def test_run_root_inside_private_store_is_refused(tmp_path: Path) -> None:
    store = tmp_path / "store"
    inside = store / "runs" / "one"
    inside.mkdir(parents=True)
    assert any("forbidden" in p for p in check_run_root(inside, [store], ceiling=tmp_path))
    assert any("forbidden" in p for p in check_run_root(tmp_path, [store], ceiling=tmp_path))
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    assert check_run_root(outside, [store], ceiling=tmp_path) == []


def test_work_folder_holds_only_task_files_and_task_md(tmp_path: Path) -> None:
    bench = _bench(tmp_path, **{"a.exe": b"MZ", "resources__app.asar": b"asar", "extra.txt": b"no"})
    auth = tmp_path / "auth"
    auth.mkdir()
    (auth / "token.json").write_text('{"secret": "Zebra-77"}', encoding="utf-8")
    (auth / "nested").mkdir()
    (auth / "nested" / "deep.txt").write_text("deep", encoding="utf-8")
    run = tmp_path / "run"
    folders = prepare_run(run, _card("a.exe", "resources/app.asar"), bench, "Do the task.", [tmp_path / "store"], auth)
    found = sorted(p.relative_to(folders.work).as_posix() for p in folders.work.rglob("*") if p.is_file())
    assert found == ["TASK.md", "a.exe", "resources/app.asar"]
    assert (folders.work / "TASK.md").read_text(encoding="utf-8") == "Do the task."
    assert (folders.work / "a.exe").read_bytes() == b"MZ"
    assert (folders.config / "token.json").exists()
    assert not (folders.config / "nested").exists()
    assert folders.settings == folders.config / "bench-settings.json"
    assert "Zebra-77" not in folders.settings.read_text(encoding="utf-8")
    assert "Zebra-77" not in (folders.work / "TASK.md").read_text(encoding="utf-8")
    assert sorted(p.name for p in run.iterdir()) == ["config", "temp", "work"]


def test_prepare_refuses_existing_folders_and_missing_files(tmp_path: Path) -> None:
    bench = _bench(tmp_path, **{"a.exe": b"MZ"})
    run = tmp_path / "run"
    (run / "work").mkdir(parents=True)
    with pytest.raises(RunRootError):
        prepare_run(run, _card("a.exe"), bench, "p", [], None)
    other = tmp_path / "run2"
    with pytest.raises(RunRootError):
        prepare_run(other, _card("gone.exe"), bench, "p", [], None)


def test_each_run_gets_an_empty_temp_folder_that_clear_run_removes(tmp_path: Path) -> None:
    bench = _bench(tmp_path, **{"a.exe": b"MZ"})
    run = tmp_path / "run"
    first = prepare_run(run, _card("a.exe"), bench, "p", [], None)
    assert first.temp == run / "temp" and list(first.temp.iterdir()) == []
    (first.temp / "decoded.bin").write_bytes(b"left by run one")
    clear_run(run)
    assert list(run.iterdir()) == []
    (run / "temp").mkdir()
    with pytest.raises(RunRootError):
        prepare_run(run, _card("a.exe"), bench, "p", [], None)


@pytest.mark.parametrize("make_folder", [False, True])
def test_prepare_names_the_auth_folder_when_it_has_no_sign_in_file(tmp_path: Path, make_folder: bool) -> None:
    bench = _bench(tmp_path, **{"a.exe": b"MZ"})
    auth = tmp_path / "auth"
    if make_folder:
        (auth / "nested").mkdir(parents=True)
    run = tmp_path / "run"
    with pytest.raises(RunRootError, match=r"sign-in file.*auth"):
        prepare_run(run, _card("a.exe"), bench, "p", [], auth)
    assert not run.exists()


def test_each_run_gets_a_new_config_folder(tmp_path: Path) -> None:
    bench = _bench(tmp_path, **{"a.exe": b"MZ"})
    run = tmp_path / "run"
    first = prepare_run(run, _card("a.exe"), bench, "p", [], None)
    (first.config / "scratch.txt").write_text("from run one", encoding="utf-8")
    clear_run(run)
    second = prepare_run(run, _card("a.exe"), bench, "p", [], None)
    assert not (second.config / "scratch.txt").exists()
    assert second.settings.exists()


def test_deny_rules_for_a_windows_path() -> None:
    rules = deny_rules(Path("C:/Users/x/store"))
    if os.name == "nt":
        resolved = Path("C:/Users/x/store").resolve()
        forward = str(resolved).replace("\\", "/")
        drive_free = forward[0].lower() + forward[2:]
        # The CLI matches path rules against Read and Edit only; a Read deny also covers Write, Glob and Grep.
        assert f"Read(//{drive_free}/**)" in rules
        assert f"Edit(//{drive_free}/**)" in rules
        assert not any(rule.startswith(("Write(", "Glob(", "Grep(")) for rule in rules)
        assert f"Bash(*{str(resolved)}*)" in rules
        assert f"Bash(*{forward}*)" in rules
        assert f"Bash(*/{drive_free}*)" in rules
        assert len(rules) == len(set(rules)) == 5
    else:
        assert all(rule.startswith(("Read(/", "Edit(/", "Bash(*")) for rule in rules)


def test_settings_deny_every_forbidden_path(tmp_path: Path) -> None:
    bench = _bench(tmp_path, **{"a.exe": b"MZ"})
    denied = [tmp_path / "store", tmp_path / "repo", tmp_path / "home" / ".claude"]
    folders = prepare_run(tmp_path / "run", _card("a.exe"), bench, "p", denied, None)
    data = json.loads(folders.settings.read_text(encoding="utf-8"))
    assert data["permissions"]["allow"] == ["Bash", "Read", "Write", "Edit", "Glob", "Grep"]
    deny = data["permissions"]["deny"]
    assert isinstance(deny, list)
    for path in denied:
        for rule in deny_rules(path):
            assert rule in deny
    assert len(deny) == len(set(deny))


def test_clear_run_leaves_root_empty(tmp_path: Path) -> None:
    bench = _bench(tmp_path, **{"a.exe": b"MZ"})
    run = tmp_path / "run"
    folders = prepare_run(run, _card("a.exe"), bench, "p", [], None)
    os.chmod(folders.work / "a.exe", stat.S_IREAD)
    clear_run(run)
    assert run.exists()
    assert list(run.iterdir()) == []
    clear_run(run)
    clear_run(tmp_path / "never-existed")


def test_clear_run_root_removes_anything_a_run_left_beside_its_folders(tmp_path: Path) -> None:
    bench = _bench(tmp_path, **{"a.exe": b"MZ"})
    run = tmp_path / "run"
    folders = prepare_run(run, _card("a.exe"), bench, "p", [], None)
    (run / "tools").mkdir()
    (run / "tools" / "d.py").write_text("left by the agent", encoding="utf-8")
    (run / "stray.txt").write_text("left by the agent", encoding="utf-8")
    os.chmod(run / "tools" / "d.py", stat.S_IREAD)
    os.chmod(folders.work / "a.exe", stat.S_IREAD)
    clear_run_root(run)
    assert run.exists()
    assert list(run.iterdir()) == []
    clear_run_root(run)
    clear_run_root(tmp_path / "never-existed")


def test_settings_deny_bash_commands_that_use_the_shared_temp_folder(tmp_path: Path) -> None:
    # Git Bash maps /tmp to the user's real Temp folder whatever TEMP says, so no variable can redirect it.
    bench = _bench(tmp_path, **{"a.exe": b"MZ"})
    folders = prepare_run(tmp_path / "run", _card("a.exe"), bench, "p", [], None)
    deny = json.loads(folders.settings.read_text(encoding="utf-8"))["permissions"]["deny"]
    for rule in ("Bash(*/tmp*)", "Bash(*AppData/Local/Temp*)", "Bash(*AppData\\Local\\Temp*)"):
        assert rule in deny


def test_settings_also_deny_the_runs_own_config_folder(tmp_path: Path) -> None:
    bench = _bench(tmp_path, **{"a.exe": b"MZ"})
    folders = prepare_run(tmp_path / "run", _card("a.exe"), bench, "p", [], None)
    deny = json.loads(folders.settings.read_text(encoding="utf-8"))["permissions"]["deny"]
    assert all(rule in deny for rule in deny_rules(folders.config))


@pytest.mark.parametrize("name", ["CLAUDE.md", "claude.local.md", "Settings.json", "settings.local.json", ".MCP.json"])
def test_auth_folder_with_setup_files_is_refused(tmp_path: Path, name: str) -> None:
    bench = _bench(tmp_path, **{"a.exe": b"MZ"})
    auth = tmp_path / "auth"
    auth.mkdir()
    (auth / name).write_text("{}", encoding="utf-8")
    run = tmp_path / "run"
    with pytest.raises(RunRootError):
        prepare_run(run, _card("a.exe"), bench, "p", [], auth)
    assert not (run / "work").exists()


@pytest.mark.parametrize("name", ["CLAUDE.local.md", ".mcp.json"])
def test_ancestor_local_setup_files_are_refused(tmp_path: Path, name: str) -> None:
    (tmp_path / name).write_text("x", encoding="utf-8")
    root = tmp_path / "a" / "run"
    root.mkdir(parents=True)
    assert any(name in problem for problem in check_run_root(root, [], ceiling=tmp_path))


def test_run_root_that_is_a_file_is_a_problem(tmp_path: Path) -> None:
    root = tmp_path / "run"
    root.write_text("x", encoding="utf-8")
    assert any("file" in problem for problem in check_run_root(root, [], ceiling=tmp_path))


def test_failed_prepare_leaves_nothing_behind(tmp_path: Path) -> None:
    bench = _bench(tmp_path, **{"a.exe": b"MZ"})
    run = tmp_path / "run"
    with pytest.raises(RunRootError):
        prepare_run(run, _card("a.exe", "gone.exe"), bench, "p", [], None)
    assert list(run.iterdir()) == []


@pytest.mark.skipif(os.name == "nt", reason="folder permission bits are not meaningful on Windows")
def test_clear_run_removes_a_read_only_subfolder(tmp_path: Path) -> None:
    bench = _bench(tmp_path, **{"d__a.exe": b"MZ"})
    run = tmp_path / "run"
    folders = prepare_run(run, _card("d/a.exe"), bench, "p", [], None)
    os.chmod(folders.work / "d" / "a.exe", stat.S_IREAD)
    os.chmod(folders.work / "d", stat.S_IREAD | stat.S_IEXEC)
    clear_run(run)
    assert list(run.iterdir()) == []


@pytest.mark.skipif(os.name == "nt", reason="needs a POSIX path")
def test_deny_rules_for_a_posix_path() -> None:
    assert deny_rules(Path(PurePosixPath("/home/x"))) == [
        "Read(//home/x/**)",
        "Edit(//home/x/**)",
        "Bash(*/home/x*)",
    ]


@pytest.mark.skipif(os.name != "nt", reason="only Windows refuses to delete a file another handle holds open")
def test_clear_run_waits_for_a_file_a_dying_process_still_holds(tmp_path: Path) -> None:
    import threading

    bench = _bench(tmp_path, **{"a.exe": b"MZ"})
    run = tmp_path / "run"
    folders = prepare_run(run, _card("a.exe"), bench, "p", [], None)
    held = open(folders.temp / "held.tmp", "wb")  # the timer closes it, as a dying process would
    threading.Timer(0.5, held.close).start()
    clear_run(run)
    assert list(run.iterdir()) == []


def test_extra_deny_rules_reach_the_settings_file(tmp_path: Path) -> None:
    bench = _bench(tmp_path, **{"a.exe": b"MZ"})
    folders = prepare_run(tmp_path / "run", _card("a.exe"), bench, "p", [], None, NO_INSTALL_RULES)
    deny = json.loads(folders.settings.read_text(encoding="utf-8"))["permissions"]["deny"]
    assert "Bash(*pip install*)" in deny and "Bash(*curl*)" in deny and "Bash(*https://*)" in deny
    plain = prepare_run(tmp_path / "run2", _card("a.exe"), bench, "p", [], None)
    assert "Bash(*pip install*)" not in json.loads(plain.settings.read_text(encoding="utf-8"))["permissions"]["deny"]
