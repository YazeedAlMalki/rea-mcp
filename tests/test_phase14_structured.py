"""Phase 14: structured results. Claude Code gives the model the structured part *instead of* the text whenever there is
one (docs/proof/phase-14/14-3-what-the-model-sees.log), so the two must always say the same."""

from __future__ import annotations

import importlib
import json
from collections.abc import Mapping
from pathlib import Path

import mcp_types as types
import pytest
from mcp.client.client import Client
from rea_mcp.core.models import Capability
from rea_mcp.core.router import CapabilityRouter
from rea_mcp.server import TOOL_NAMES, build_app, tool_definitions
from test_phase4 import C_SOURCE, env_for, run, write

GAP = {"capability": "ledger_declare_gap", "reason": "not_analyzed", "scope": "start-up code"}


def conforms(tool: str, value: object) -> bool:
    schema = next(t.output_schema for t in tool_definitions() if t.name == tool)
    assert schema is not None
    validator = importlib.import_module("jsonschema").Draft202012Validator
    validator.check_schema(schema)
    return bool(validator(schema).is_valid(value))


def checked(tool: str, result: types.CallToolResult) -> Mapping[str, object]:
    """The structured part, after checking that it is the text's JSON, nothing less, and fits the published schema."""
    assert len(result.content) == 1 and isinstance(result.content[0], types.TextContent)
    body: object = result.structured_content
    assert isinstance(body, dict) and body == json.loads(result.content[0].text)
    assert conforms(tool, body)
    return body


def test_every_tool_publishes_a_small_output_schema() -> None:
    for tool in tool_definitions():
        assert tool.output_schema is not None and tool.output_schema["type"] == "object"
        assert len(json.dumps(tool.output_schema)) < 300, tool.name
    assert not conforms("rea_query", {"fragments": []})  # a result always has a status
    assert not conforms("rea_query", {"status": "maybe"})


def test_results_of_every_kind_carry_their_whole_text_as_structured_content(tmp_path: Path) -> None:
    path = write(tmp_path / "a.c", C_SOURCE)
    read = {"capability": "source_read", "target": {"kind": "file", "path": str(path)}, "symbol": "parse"}

    async def body(client: Client) -> None:
        listing = checked("rea_capabilities", await client.call_tool("rea_capabilities", {}))
        entries = listing["entries"]
        assert isinstance(entries, list) and len(entries) == len(Capability)
        one = checked("rea_capabilities", await client.call_tool("rea_capabilities", {"capability": "get_bytes"}))
        assert "args_schema" in json.dumps(one)

        first = checked("rea_query", await client.call_tool("rea_query", {"args": read}))
        assert first["status"] == "ok" and "strcpy" in json.dumps(first["fragments"])  # the text the model must not lose
        meta = first["meta"]
        assert isinstance(meta, dict)
        again = await client.call_tool("rea_query", {"args": read, "control": {"receipt_id": meta["receipt_id"]}})
        assert checked("rea_query", again)["known"]
        assert checked("rea_mutate", await client.call_tool("rea_mutate", {"args": GAP}))["status"] == "ok"

    run(build_app(env_for(tmp_path)), body)


@pytest.mark.parametrize(("tool", "arguments"), [
    ("rea_query", {"args": {"capability": "get_bytes", "address": "0x10"}}),
    ("rea_query", {"args": {"capability": "decompile", "name": "main"}}),
    ("rea_privileged", {"args": {"capability": "save_database", "justification": "the user asked for it"}}),
    ("rea_capabilities", {"capability": "nope"}),
])
def test_an_error_is_structured_too(tmp_path: Path, tool: str, arguments: dict[str, object]) -> None:
    result = run(build_app(env_for(tmp_path)), lambda c: c.call_tool(tool, arguments))
    assert result.is_error and checked(tool, result)["status"] == "error"


def test_an_internal_error_is_structured_and_says_nothing_about_the_cause(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def broken(self: CapabilityRouter, tool: str, session_id: str, raw: str) -> None:
        raise RuntimeError("hunter2")

    monkeypatch.setattr(CapabilityRouter, "call", broken)

    async def body(client: Client) -> None:
        for tool in TOOL_NAMES:
            result = await client.call_tool(tool, {})
            assert result.is_error and "hunter2" not in json.dumps(checked(tool, result))

    run(build_app(env_for(tmp_path)), body)
