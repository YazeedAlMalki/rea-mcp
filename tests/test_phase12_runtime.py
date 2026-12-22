"""Task 12.7: the runtime-value fixture and the ``dynamic-01`` benchmark task.

``dynamic-01.exe`` opens a licence token in memory when it starts, hands it to a check routine and prints only
"license check: passed". The token is not in the file as text. The answer lives only in the private store
(``REA_BENCH_PRIVATE``, key ``dynamic-01``); this repository holds the binary and the facts about it that are not the
answer (``tests/fixtures/dynamic/expected.json``).

Three kinds of test:

* always run: the card, the fixture file and the server settings of every task;
* run when the private store is set (``REA_BENCH_PRIVATE``): the answer is not in the file as text;
* run on ym-dell with ``REA_VM_CONTRACT=1`` and the private store (``pytest -m vm``): the whole path through the real
  tools, in the real VM, recovers the token.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
from collections.abc import Iterator
from pathlib import Path

import pytest
from pydantic import JsonValue
from rea_bench.agents.mcp import DEBUGGER_TASKS, _rea_env
from rea_bench.private import PrivateStore
from rea_bench.strings_scan import strings
from rea_bench.tasks import load_cards, validate_tree
from rea_bench.workdir import RunFolders
from test_phase12_contract import CONTRACT_ENV, VM_NAME, Live, VBox, _hypervisor, _unavailable, make_live, runner, vbox

from rea_mcp.core.models import ToolResponse

ROOT = Path(__file__).resolve().parent.parent
BENCH = ROOT / "bench"
TASK_ID = "dynamic-01"
EXPECTED = json.loads((ROOT / "tests" / "fixtures" / "dynamic" / "expected.json").read_text(encoding="utf-8"))
BINARY = ROOT / EXPECTED["binary"]
BASE_ENV_KEYS = {"REA_ALLOWED_ROOTS", "REA_LEDGER_DIR", "REA_GHIDRA_HEADLESS", "REA_EXTRACT_DIR", "REA_AUTO_GRANT_MUTATE"}
WHY = "task 12.7 live runtime-value test"

__all__ = ["runner", "vbox"]  # fixtures from the contract tests, used by the live test below


def _folders(task_id: str) -> RunFolders:
    return RunFolders(
        work=Path("run/work"), config=Path("run/config"), settings=Path("run/config/s.json"), temp=Path("run/temp"),
        task_id=task_id,
    )


def _answer() -> str:
    """The token, from the private store. Skips (or, in a live run, fails) when the store is not set."""
    store = PrivateStore.from_env()
    if store is None:
        if os.environ.get(CONTRACT_ENV) == "1":
            pytest.fail(f"{CONTRACT_ENV}=1 but REA_BENCH_PRIVATE is not set, so the answer cannot be read")
        pytest.skip("the private benchmark store (REA_BENCH_PRIVATE) is not set")
    assert store is not None
    rule = store.key(TASK_ID).fields["token"]
    assert rule.match == "exact" and len(rule.accept) == 1
    return rule.accept[0]


# --------------------------------------------------------------------------- #
# The card and the fixture file (always run)
# --------------------------------------------------------------------------- #


def test_the_fixture_file_is_the_one_the_card_names() -> None:
    (card,) = [c for c in load_cards(BENCH) if c.id == TASK_ID]
    data = BINARY.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    assert digest == EXPECTED["sha256"] == card.sha256["dynamic-01.exe"]
    assert card.tier == "dynamic" and card.deterministic_build is True
    assert card.files == ["dynamic-01.exe"]
    assert validate_tree(BENCH) == []


def test_the_fixture_prints_only_the_verdict_and_holds_no_source_names() -> None:
    data = BINARY.read_bytes()
    assert EXPECTED["stdout"].encode() in data
    assert b".pdb" not in data.lower()
    assert len(data) < 200_000


# --------------------------------------------------------------------------- #
# The answer is not in the file (needs the private store)
# --------------------------------------------------------------------------- #


def _parts(answer: str) -> list[str]:
    return re.findall(r"[a-z]{5,}|\d{4}", answer)


@pytest.mark.bench_private
def test_the_value_is_not_in_the_binary_as_plain_text() -> None:
    answer = _answer()
    data = BINARY.read_bytes()
    assert len(answer) == EXPECTED["token_length"]
    for form in (answer, answer[::-1]):
        assert form.encode() not in data
        assert form.encode("utf-16-le") not in data
    assert not [text for text in strings(data) if answer in text or answer[::-1] in text]
    # no piece of it either, except a word the C runtime itself spells (found in another binary built the same way)
    runtime = (BENCH / "tasks" / "crypto-01" / "crypto-01.exe").read_bytes()
    pieces = [part for part in _parts(answer) if part.encode() not in runtime]
    assert pieces, "every piece of the token is a runtime word, so none can be checked"
    for part in pieces:
        assert part.encode() not in data and part.encode("utf-16-le") not in data, "a piece of the token is in the file"


@pytest.mark.bench_private
def test_the_card_does_not_give_the_answer_away() -> None:
    answer = _answer()
    (card,) = [c for c in load_cards(BENCH) if c.id == TASK_ID]
    text = " ".join([card.question, *card.fields.values()]).lower()
    assert answer.lower() not in text
    assert not [part for part in _parts(answer) if part in text]


# --------------------------------------------------------------------------- #
# Only this task gets the debugger (always run)
# --------------------------------------------------------------------------- #


def test_other_tasks_get_no_debugger_settings() -> None:
    cards = load_cards(BENCH)
    others = [card.id for card in cards if card.id not in DEBUGGER_TASKS]
    assert len(others) == 30
    for task in others:
        env = _rea_env(_folders(task))
        assert set(env) == BASE_ENV_KEYS, task
        assert not any(key.startswith(("REA_PRIVILEGED", "REA_VM", "REA_AUDIT")) for key in env), task
    assert _rea_env(_folders("")) == _rea_env(_folders("crackme-01"))  # no task id means no debugger either


def test_the_dynamic_task_gets_exactly_the_two_debugger_capabilities_and_the_vm() -> None:
    folders = _folders(TASK_ID)
    env = _rea_env(folders)
    assert BASE_ENV_KEYS <= set(env)
    assert {k: v for k, v in env.items() if k not in BASE_ENV_KEYS} == {
        "REA_PRIVILEGED_OVERRIDE": "enable-dangerous-ops",
        "REA_PRIVILEGED_ALLOW": "debugger_control,write_memory",
        "REA_VM_NAME": os.environ.get("REA_VM_NAME") or "rea-vm",
        "REA_AUDIT_LOG": str(folders.temp / "rea-audit.log"),
        **({"REA_VM_SNAPSHOT": os.environ["REA_VM_SNAPSHOT"]} if os.environ.get("REA_VM_SNAPSHOT") else {}),
    }
    assert DEBUGGER_TASKS == {TASK_ID}
    assert {key: value for key, value in env.items() if key in BASE_ENV_KEYS} == {
        key: value for key, value in _rea_env(_folders("crackme-01")).items()
    }


# --------------------------------------------------------------------------- #
# The live path: breakpoint, read, compare (real VM)
# --------------------------------------------------------------------------- #


def _query(live: Live, capability: str, **args: JsonValue) -> ToolResponse:
    raw = json.dumps({"args": {"capability": capability, **args}})
    outcome = live.runner.run(live.app.router.call("rea_query", "runtime", raw))
    assert isinstance(outcome, ToolResponse)
    assert outcome.status == "ok", outcome.error
    return outcome


def _records(response: ToolResponse) -> list[dict[str, str]]:
    found: list[dict[str, str]] = []
    for fragment in response.fragments:
        try:
            value = json.loads(fragment.text)
        except ValueError:
            continue
        if isinstance(value, dict):
            found.append({str(k): str(v) for k, v in value.items()})
    return found


def _memory(response: ToolResponse, size: int) -> bytes:
    """The bytes of a ``debug_memory`` reply: its rows read ``0x<address>  <hex bytes>  |<ascii>|``."""
    data = b""
    for fragment in response.fragments:
        match = re.match(r"^0x[0-9a-f]{16}  ((?:[0-9a-f]{2} ?)+?) *\s*\|", fragment.text)
        if match:
            data += bytes.fromhex(match.group(1).replace(" ", ""))
    assert len(data) == size, response.fragments
    return data


@pytest.fixture
def stopped_at_the_check(
    vbox: VBox, runner: asyncio.Runner, tmp_path_factory: pytest.TempPathFactory
) -> Iterator[tuple[Live, int]]:
    """A live session with the fixture stopped on entry to its check routine; yields the session and the image base."""
    problem = _hypervisor(dict(os.environ))
    if problem is not None:
        _unavailable(f"the host hypervisor is in the way of VirtualBox: {problem}")
    _answer()  # fail early (or skip) when the private store is missing
    live = make_live(tmp_path_factory, vbox, runner, allow="debugger_control,write_memory", image=BINARY)
    assert live.original_sha256 == EXPECTED["sha256"]
    try:
        started = live.call(capability="debugger_control", action="start", target=str(live.target))
        assert started.status == "ok", started.error
        modules = _records(_query(live, "debug_modules", filter="target"))
        assert modules, "the debugger lists no module called target"
        base = int(modules[0]["base"], 16)
        yield live, base
    finally:
        try:
            live.call(capability="debugger_control", action="exit")
        finally:
            runner.run(live.backend.aclose())
            if vbox.state() == "running":
                vbox.run("controlvm", VM_NAME, "poweroff")


@pytest.mark.vm
def test_the_runtime_value_is_recovered_through_the_tools(stopped_at_the_check: tuple[Live, int]) -> None:
    live, base = stopped_at_the_check
    answer = _answer()
    check = base + int(EXPECTED["check_rva"])
    added = live.call(capability="debugger_control", action="add_breakpoint", address=check)
    assert added.status == "ok", added.error
    reached = live.call(capability="debugger_control", action="continue")
    assert reached.status == "ok", reached.error
    state = json.loads(reached.fragments[0].text)
    assert state["state"] == "stopped" and int(state["pc"], 16) == check, state  # stopped in the check routine

    # the token, read where the unsealing routine left it
    size = int(EXPECTED["token_length"]) + 1
    held = _memory(_query(live, "debug_memory", address=base + int(EXPECTED["token_rva"]), size=size), size)
    assert held[:-1].decode("ascii") == answer and held[-1] == 0

    # and as the check routine receives it: its first argument (rcx) points at the same text
    registers = {record["name"]: record["value"] for record in _records(_query(live, "debug_registers"))}
    pointer = int(registers["rcx"], 16)
    assert pointer == base + int(EXPECTED["token_rva"])
    received = _memory(_query(live, "debug_memory", address=pointer, size=size), size)
    assert received == held
