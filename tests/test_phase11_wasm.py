"""Phase 11 Task 7: ``wasm_text`` in the worker (wasm2wat played by a script; the real one is in the contract tests).

wasm-decompile is not part of the pinned wabt 1.0.42 Linux release, so there is one mode: WebAssembly text.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

import pytest
from pydantic import ValidationError
from worker_fakes import FakeTools, run, target

from rea_mcp.core.models import WasmTextArgs
from rea_mcp.managed_worker import tools as real_tools
from rea_mcp.managed_worker.handler import WorkerError

FIXTURES = Path(__file__).parent / "fixtures" / "managed" / "wasm"
WAT = "(module\n  (func (;0;) (type 0) (param i32 i32) (result i32)\n    local.get 0\n    local.get 1\n    i32.add)\n  (export \"add\" (func 0)))\n"


def _wasm() -> FakeTools:
    tools = target({"lib/add.wasm": b"\0asm\x01\0\0\0", "noext": b"\0asm\x01\0\0\0"})
    tools.scripts["wasm2wat"] = lambda t, a: WAT
    return tools


def test_wat_mode_writes_one_wat_file() -> None:
    tools = _wasm()
    out = run(tools, "lib/add.wasm", op="wasm_text")
    assert out.end["ok"] is True
    assert out.files == {"add.wat": WAT.encode()}
    program, args = tools.runs[0]
    assert program == "wasm2wat" and args[-1] == "/target/lib/add.wasm" and "--enable-all" in args


def test_the_output_name_comes_from_the_input_name() -> None:
    assert set(run(_wasm(), "noext", op="wasm_text").files) == {"noext.wat"}


def test_there_is_no_decompile_mode() -> None:
    assert WasmTextArgs.model_validate({"capability": "wasm_text", "input_path": "/x/a.wasm"}).limit > 0
    with pytest.raises(ValidationError):
        WasmTextArgs.model_validate({"capability": "wasm_text", "input_path": "/x/a.wasm", "mode": "decompile"})


def test_non_wasm_input_is_a_clean_error() -> None:
    tools = target({"junk.wasm": b"junk"})

    def fail(t: FakeTools, args: Sequence[str]) -> str:
        raise WorkerError("wasm2wat failed: 0000004: error: bad magic value")

    tools.scripts["wasm2wat"] = fail
    out = run(tools, "junk.wasm", op="wasm_text")
    assert out.end["ok"] is False and "bad magic value" in str(out.end["error"]) and not out.files


def test_wasm_output_over_the_file_limit_is_truncated_with_a_record() -> None:
    tools = _wasm()
    tools.scripts["wasm2wat"] = lambda t, a: "(module\n" + "  (func)\n" * 100 + ")\n"
    out = run(tools, "lib/add.wasm", op="wasm_text", max_file_bytes=200)
    text = out.files["add.wat"]
    assert 0 < len(text) <= 200 and text.endswith(b"\n") and text.startswith(b"(module")
    assert "cut at 200 bytes" in out.notes["add.wat"]


def test_a_folder_is_not_a_wasm_input() -> None:
    assert run(target({"d/a.wasm": b"x"}), "d", op="wasm_text").end["ok"] is False


def test_wasm2wat_runs_from_a_fixed_path_with_a_small_environment() -> None:
    argv, env = real_tools.argv_for("wasm2wat", ["--enable-all", "/target/a.wasm"])
    assert argv[0] == "/opt/wabt/bin/wasm2wat" and env["HOME"] == "/tmp"


def test_the_committed_fixture_is_wasm() -> None:
    data = (FIXTURES / "add.wasm").read_bytes()
    assert data[:4] == b"\0asm" and len(data) < 1_024
    assert b"add" in data and b"reveal" in data
