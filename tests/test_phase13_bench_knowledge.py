"""Phase 13.3: the rea-mcp bench agent can be given the knowledge folder, and is not given it otherwise."""

from __future__ import annotations

import argparse
import os
from pathlib import Path

import pytest
from rea_bench.__main__ import _knowledge_dir
from rea_bench.agents.mcp import rea_mcp_server
from rea_bench.workdir import RunFolders
from test_bench_shell_agent import _folders


def env_of(folders: RunFolders, knowledge: Path | None) -> dict[str, str]:
    env = rea_mcp_server(Path("rea-mcp.exe"), knowledge).entry(folders)["env"]
    assert isinstance(env, dict)
    return {str(k): str(v) for k, v in env.items()}


def test_without_a_knowledge_folder_the_server_environment_is_what_it_was(tmp_path: Path) -> None:
    folders = _folders(tmp_path)
    env = env_of(folders, None)
    assert env["REA_ALLOWED_ROOTS"] == str(folders.work)
    assert "REA_KNOWLEDGE_DIR" not in env


def test_with_one_the_server_gets_it_and_may_read_inside_it(tmp_path: Path) -> None:
    knowledge = tmp_path / "knowledge"
    knowledge.mkdir()
    folders = _folders(tmp_path)
    env = env_of(folders, knowledge)
    assert env["REA_KNOWLEDGE_DIR"] == str(knowledge)
    assert env["REA_ALLOWED_ROOTS"].split(os.pathsep) == [str(folders.work), str(knowledge)]


def test_the_flag_wins_over_the_variable_and_the_variable_is_the_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("REA_KNOWLEDGE_DIR", raising=False)
    assert _knowledge_dir(argparse.Namespace(knowledge_dir=None)) is None
    monkeypatch.setenv("REA_KNOWLEDGE_DIR", str(tmp_path / "from-env"))
    assert _knowledge_dir(argparse.Namespace(knowledge_dir=None)) == tmp_path / "from-env"
    assert _knowledge_dir(argparse.Namespace(knowledge_dir=tmp_path / "flag")) == tmp_path / "flag"
