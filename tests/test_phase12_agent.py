"""Phase 12, task 4: the guest agent's own logic (parsing cdb, validating requests, the serial line).

The agent file is standard-library only and runs inside the VM; these tests run it here against a fake debugger.
The real cdb, Frida and COM1 are checked live in task 12.6.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path

import pytest
from agent import (
    MAX_REPLY_BYTES,
    TARGET_LABEL,
    Agent,
    AgentError,
    CdbProcess,
    JsonObject,
    encode_reply,
    fetch_target,
    hex_value,
    parse_memory,
    parse_modules,
    parse_registers,
    parse_stack,
    serve,
)

REGISTERS = """\
rax=0000000000000001 rbx=0000000000000000 rcx=00007ff6e0001000
rdx=0000000000000002 rsi=0000000000000000 rdi=0000000000000000
rip=00007ff6e0001230 rsp=000000a1b2c3d4e8 rbp=0000000000000000
 r8=0000000000000000  r9=0000000000000000 r10=0000000000000000
iopl=0         nv up ei pl zr na po nc
cs=0033  ss=002b  ds=002b  es=002b  fs=0053  gs=002b             efl=00000246
"""

STACK = """\
 # Child-SP          RetAddr               Call Site
00 000000a1`b2c3d4e8 00007ff6`e0001260     app!main+0x10
01 000000a1`b2c3d4f8 00007ffa`11112222     app!__scrt_common_main+0x20
"""

MODULES = """\
start             end                 module name
00007ff6`e0000000 00007ff6`e0020000   app        (deferred)
00007ffa`11110000 00007ffa`112f0000   ntdll      (pdb symbols)
"""


class FakeDebugger:
    def __init__(self, **outputs: str) -> None:
        self.outputs = outputs
        self.commands: list[str] = []
        self.closed = False
        self.run_for: list[float | None] = []

    def run(self, command: str, *, run_for_s: float | None = None) -> list[str]:
        self.commands.append(command)
        self.run_for.append(run_for_s)
        for prefix, text in self.outputs.items():
            if command.split()[0] == prefix:
                return text.splitlines()
        raise AgentError("no such command")

    def close(self) -> None:
        self.closed = True


def agent_with(**outputs: str) -> tuple[Agent, FakeDebugger]:
    debugger = FakeDebugger(**outputs)
    return Agent(debugger=debugger), debugger


def items_of(reply: JsonObject) -> list[JsonObject]:
    items = reply["items"]
    assert isinstance(items, list)
    assert all(isinstance(i, dict) for i in items)
    return [i for i in items if isinstance(i, dict)]


def ask(agent: Agent, op: str, **args: object) -> JsonObject:
    return agent.handle({"id": 7, "op": op, "args": dict(args)})


def test_hex_value_drops_the_cdb_backtick_and_leading_zeros() -> None:
    assert hex_value("00007ff6`e0001230") == "0x7ff6e0001230"
    assert hex_value("00000000`00000000") == "0x0"


def test_registers_are_parsed_in_a_fixed_order_and_only_known_names() -> None:
    parsed = parse_registers(REGISTERS.splitlines())
    names = [str(r["name"]) for r in parsed]
    assert names[:3] == ["rax", "rbx", "rcx"] and "rip" in names and "efl" in names
    assert "iopl" not in names
    assert {"name": "rip", "value": "0x7ff6e0001230"} in parsed


def test_stack_frames_are_parsed() -> None:
    assert parse_stack(STACK.splitlines()) == [
        {"index": 0, "sp": "0xa1b2c3d4e8", "ret": "0x7ff6e0001260", "site": "app!main+0x10"},
        {"index": 1, "sp": "0xa1b2c3d4f8", "ret": "0x7ffa11112222", "site": "app!__scrt_common_main+0x20"},
    ]


def test_modules_are_parsed_with_their_size() -> None:
    parsed = parse_modules(MODULES.splitlines())
    assert parsed[0] == {"name": "app", "base": "0x7ff6e0000000", "size": 0x20000}
    assert parsed[1]["name"] == "ntdll"


def test_a_memory_dump_becomes_one_hex_string() -> None:
    dump = ["00007ff6`e0001000  4d 5a 90 00 03 00 00 00-04 00 00 00 ff ff 00 00  MZ.............."]
    assert parse_memory(dump, 16) == "4d5a90000300000004000000ffff0000"


def test_a_dump_whose_first_row_carries_cdb_s_prompt_is_read_whole() -> None:
    """Found in the live VM: cdb reads commands from a pipe without echoing them, so its prompt ends up in front of the
    first row of the answer. That row was dropped, and a 24-byte read came back as the last 8 bytes."""
    dump = [
        "0:000> 00007ff6`e001ab10  67 61 6e 74 72 79 2d 65-6d 62 65 72 2d 34 34 37  gantry-ember-447",
        "00007ff6`e001ab20  31 2d 70 72 69 73 6d 00                          1-prism.",
    ]
    assert parse_memory(dump, 24) == "67616e7472792d656d6265722d3434373" + "12d707269736d00"
    assert parse_memory(["0:001>  00007ff6`e0001000  41 42 43 44  ABCD"], 4) == "41424344"  # another thread's prompt


def test_memory_that_could_not_be_read_is_an_error() -> None:
    with pytest.raises(AgentError, match="could not be read"):
        parse_memory(["00007ff6`e0001000  ?? ?? ?? ?? ?? ?? ?? ??-?? ?? ?? ?? ?? ?? ?? ??  ????????????????"], 16)


def test_the_registers_op_runs_the_fixed_command_and_replies_with_items() -> None:
    agent, debugger = agent_with(r=REGISTERS)
    reply = ask(agent, "registers")
    assert reply["ok"] is True and reply["id"] == 7 and isinstance(reply["items"], list)
    assert debugger.commands == ["r"]


def test_memory_formats_the_command_from_integers_it_parsed_itself() -> None:
    agent, debugger = agent_with(db="00007ff6`e0001000  41 42 43 44  ABCD")
    reply = ask(agent, "memory", address="0x7ff6e0001000", size=4)
    assert reply == {"id": 7, "ok": True, "value": {"hex": "41424344"}}
    assert debugger.commands == ["db 0x7ff6e0001000 L0x4"]


@pytest.mark.parametrize("address", ["7ff6", "0x", "0xzz", "0x1; .shell calc", "0x" + "f" * 17, 4096, None])
def test_an_address_that_is_not_plain_hex_never_reaches_the_debugger(address: object) -> None:
    agent, debugger = agent_with(db="")
    reply = ask(agent, "memory", address=address, size=4)
    assert reply["ok"] is False and debugger.commands == []


@pytest.mark.parametrize("size", [0, -1, 4097, "4", True, None])
def test_a_size_that_is_not_a_small_whole_number_is_refused(size: object) -> None:
    agent, debugger = agent_with(db="")
    assert ask(agent, "memory", address="0x1000", size=size)["ok"] is False and debugger.commands == []


def test_the_stack_is_paged_from_the_frames_cdb_printed() -> None:
    agent, debugger = agent_with(k=STACK)
    reply = ask(agent, "stack", offset=1, limit=5)
    assert len(items_of(reply)) == 1
    assert debugger.commands == ["k 0n6"]


def test_a_stack_deeper_than_the_cap_is_refused() -> None:
    agent, _ = agent_with(k=STACK)
    assert ask(agent, "stack", offset=990, limit=100)["ok"] is False


def test_modules_are_filtered_case_insensitively_and_paged() -> None:
    agent, _ = agent_with(lm=MODULES)
    reply = ask(agent, "modules", offset=0, limit=10, filter="NTDLL")
    assert [m["name"] for m in items_of(reply)] == ["ntdll"]


def test_reads_without_a_session_say_so() -> None:
    agent = Agent()
    for op, args in (("registers", {}), ("memory", {"address": "0x1", "size": 1}), ("stack", {"offset": 0, "limit": 1}),
                     ("modules", {"offset": 0, "limit": 1}), ("trace", {"address": "0x1", "offset": 0, "limit": 1})):
        reply = ask(agent, op, **args)
        assert reply["ok"] is False and "no debug session" in str(reply["error"])


class FakeTracer:
    def __init__(self) -> None:
        self.asked: list[tuple[int, int]] = []

    def events(self, pid: int, address: int) -> list[JsonObject]:
        self.asked.append((pid, address))
        return [{"seq": n, "thread": 1, "args": [], "retval": None} for n in range(1, 6)]


def test_trace_asks_the_tracer_for_one_address_and_pages_the_events() -> None:
    tracer = FakeTracer()
    agent = Agent(tracer=tracer, target_pid=1234)
    reply = ask(agent, "trace", address="0x401000", offset=2, limit=2)
    assert tracer.asked == [(1234, 0x401000)]
    assert [e["seq"] for e in items_of(reply)] == [3, 4]


def test_an_unknown_operation_or_a_malformed_request_is_an_error_not_a_crash() -> None:
    agent = Agent()
    assert ask(agent, "exec", command="calc")["ok"] is False
    assert agent.handle({"id": 3, "op": 5, "args": {}})["ok"] is False
    assert agent.handle({"id": "x", "op": "hello", "args": {}})["id"] == 0


def test_hello_names_the_agent() -> None:
    value = ask(Agent(), "hello")["value"]
    assert isinstance(value, dict) and value["agent"] == "rea-guest-agent"


def test_a_bug_inside_the_agent_is_reported_by_type_only() -> None:
    class Broken:
        def run(self, command: str, *, run_for_s: float | None = None) -> list[str]:
            raise RuntimeError("secret detail C:\\users\\x")

        def close(self) -> None:
            pass

    reply = Agent(debugger=Broken()).handle({"id": 1, "op": "registers", "args": {}})
    assert reply["ok"] is False and "RuntimeError" in str(reply["error"]) and "secret" not in str(reply["error"])


# ---- fetch_target -----------------------------------------------------------


def disc(tmp_path: Path, label: str, content: bytes | None) -> str:
    root = tmp_path / label
    root.mkdir()
    if content is not None:
        (root / "target.bin").write_bytes(content)
    return str(root)


def test_fetch_target_copies_from_the_labelled_disc_and_makes_the_copy_read_only(tmp_path: Path) -> None:
    tools = disc(tmp_path, "tools", b"not the target")
    target = disc(tmp_path, "target", b"MZ" + b"\x00" * 100)
    labels = {tools: "REA_TOOLS", target: TARGET_LABEL}
    result = fetch_target([tools, target], labels.get, str(tmp_path / "local"))
    copy = tmp_path / "local" / "target.bin"
    assert result == {"sha256": hashlib.sha256(copy.read_bytes()).hexdigest(), "size": 102}
    assert copy.read_bytes().startswith(b"MZ")
    assert not copy.stat().st_mode & stat.S_IWRITE


def test_fetch_target_replaces_an_earlier_read_only_copy(tmp_path: Path) -> None:
    target = disc(tmp_path, "target", b"new")
    (tmp_path / "local").mkdir()
    old = tmp_path / "local" / "target.bin"
    old.write_bytes(b"old")
    old.chmod(stat.S_IREAD)
    assert fetch_target([target], {target: TARGET_LABEL}.get, str(tmp_path / "local"))["size"] == 3


def test_fetch_target_never_reads_a_disc_with_another_label(tmp_path: Path) -> None:
    other = disc(tmp_path, "other", b"x")
    with pytest.raises(AgentError, match="no disc labelled"):
        fetch_target([other], {other: "SOMETHING"}.get, str(tmp_path / "local"))
    assert not (tmp_path / "local").exists()


def test_fetch_target_on_a_disc_without_the_file_says_so(tmp_path: Path) -> None:
    empty = disc(tmp_path, "target", None)
    with pytest.raises(AgentError, match="has no target.bin"):
        fetch_target([empty], {empty: TARGET_LABEL}.get, str(tmp_path / "local"))


# ---- the serial line --------------------------------------------------------


class ScriptedLine:
    def __init__(self, lines: list[bytes]) -> None:
        self.lines = list(lines)
        self.written: list[bytes] = []

    def read_line(self, limit: int) -> bytes | None:
        return self.lines.pop(0) if self.lines else None

    def write(self, data: bytes) -> None:
        self.written.append(data)


def test_serve_answers_every_line_exactly_once_and_survives_bad_ones() -> None:
    line = ScriptedLine([
        json.dumps({"id": 1, "op": "hello", "args": {}}).encode(),
        b"\x00",  # a line that was over the cap
        b"not json",
        b"[1,2]",
        json.dumps({"id": 2, "op": "hello", "args": {}}).encode(),
    ])
    serve(Agent(), line)
    replies = [json.loads(w) for w in line.written]
    assert [r["ok"] for r in replies] == [True, False, False, False, True]
    assert [r["id"] for r in replies] == [1, 0, 0, 0, 2]
    assert all(w.endswith(b"\n") and w.count(b"\n") == 1 for w in line.written)


def test_a_reply_over_the_cap_is_replaced_by_a_short_error() -> None:
    big = encode_reply({"id": 4, "ok": True, "items": ["x" * 1000] * 100})
    assert len(big) < MAX_REPLY_BYTES and json.loads(big) == {"id": 4, "ok": False, "error": "the reply was too large"}


def test_cdb_is_driven_through_its_pipes_and_a_silent_debugger_is_stopped() -> None:
    import sys

    echo = [sys.executable, "-I", "-u", "-c", (
        "import sys\n"
        "for line in sys.stdin:\n"
        "    line = line.strip()\n"
        "    if line.startswith('.echo'):\n"
        "        print(line.split(' ', 1)[1], flush=True)\n"
        "    elif line == 'hello':\n"
        "        print('world', flush=True)\n"
    )]
    process = CdbProcess(echo, timeout_s=10.0)
    try:
        assert process.run("hello") == ["world"]
        assert process.run("hello") == ["world"]
    finally:
        process.close()
    silent = CdbProcess(
        [sys.executable, "-I", "-c", "import time; time.sleep(60)"], timeout_s=0.3, startup_timeout_s=0.3
    )
    with pytest.raises(AgentError, match="did not answer"):
        silent.run("r")
    with pytest.raises(AgentError, match="has ended"):
        silent.run("r")


def test_the_first_answer_may_take_longer_than_later_ones_because_cdb_is_starting() -> None:
    import sys

    slow_start = [sys.executable, "-I", "-u", "-c", (
        "import sys, time\n"
        "time.sleep(1.0)\n"
        "for line in sys.stdin:\n"
        "    line = line.strip()\n"
        "    if line.startswith('.echo'):\n"
        "        print(line.split(' ', 1)[1], flush=True)\n"
        "    elif line == 'hello':\n"
        "        print('world', flush=True)\n"
    )]
    process = CdbProcess(slow_start, timeout_s=0.2, startup_timeout_s=10.0)
    try:
        assert process.run("hello") == ["world"]  # 1 s to start, over the 0.2 s a later command gets
    finally:
        process.close()


# ---- launching and controlling the target ----------------------------------

BREAK = """\
Breakpoint 0 hit
rax=0000000000000001 rbx=0000000000000000 rcx=0000000000000000 rdx=0000000000000000
rip=00007ff6e0001240 rsp=000000a1b2c3d4e8 rbp=0000000000000000
"""
EXITED = "Process 1234 exited with code 0\nntdll!NtTerminateProcess+0x14:"


class Launched:
    """What the agent starts: a fake cdb per launch and a fake Frida."""

    def __init__(self, **outputs: str) -> None:
        self.outputs = {"r": REGISTERS, **outputs}
        self.debuggers: list[FakeDebugger] = []
        self.paths: list[str] = []
        self.spawned: list[str] = []
        self.resumed: list[int] = []

    def start_cdb(self, path: str) -> FakeDebugger:
        self.paths.append(path)
        debugger = FakeDebugger(**self.outputs)
        self.debuggers.append(debugger)
        return debugger

    def spawn(self, path: str) -> int:
        self.spawned.append(path)
        return 4321

    def resume(self, pid: int) -> None:
        self.resumed.append(pid)


# The agent joins with the platform's own separator (it only ever runs on Windows; the tests also run on Linux CI).
_LOCAL_COPY = os.path.join("C:\\rea-target", "target.bin")


def launching(**outputs: str) -> tuple[Agent, Launched]:
    made = Launched(**outputs)
    return Agent(start_cdb=made.start_cdb, spawner=made, tracer=FakeTracer(), target_dir="C:\\rea-target"), made


def test_launch_starts_cdb_on_the_local_copy_and_reports_where_it_stopped() -> None:
    agent, made = launching()
    reply = ask(agent, "launch", engine="cdb")
    assert reply == {"id": 7, "ok": True, "value": {"state": "stopped", "pc": "0x7ff6e0001230"}}
    assert made.paths == [_LOCAL_COPY]


def test_a_second_launch_is_refused() -> None:
    agent, made = launching()
    ask(agent, "launch", engine="cdb")
    assert ask(agent, "launch", engine="cdb")["ok"] is False and len(made.debuggers) == 1


@pytest.mark.parametrize("engine", ["gdb", None, 5, "cdb; calc"])
def test_an_unknown_engine_is_refused(engine: object) -> None:
    agent, made = launching()
    assert ask(agent, "launch", engine=engine)["ok"] is False and made.paths == [] and made.spawned == []


def test_launch_with_frida_spawns_the_target_suspended_and_trace_then_has_a_process() -> None:
    agent, made = launching()
    reply = ask(agent, "launch", engine="frida")
    assert reply["value"] == {"state": "stopped", "pc": None} and made.spawned == [_LOCAL_COPY]
    assert ask(agent, "trace", address="0x401000", offset=0, limit=5)["ok"] is True
    assert ask(agent, "control", action="continue")["value"] == {"state": "running", "pc": None}
    assert made.resumed == [4321]


def test_with_frida_only_continue_and_exit_exist() -> None:
    agent, _ = launching()
    ask(agent, "launch", engine="frida")
    for action in ("step_into", "step_over"):
        reply = ask(agent, "control", action=action)
        assert reply["ok"] is False and "cdb" in str(reply["error"])
    assert ask(agent, "registers")["ok"] is False  # the cdb reads need engine cdb


def test_control_before_launch_says_so() -> None:
    assert "no debug session" in str(ask(Agent(), "control", action="continue")["error"])


@pytest.mark.parametrize("action,command", [("step_into", "t"), ("step_over", "p")])
def test_stepping_runs_one_cdb_command_and_reads_the_pc(action: str, command: str) -> None:
    agent, made = launching(t=BREAK, p=BREAK)
    ask(agent, "launch", engine="cdb")
    reply = ask(agent, "control", action=action)
    assert reply["value"] == {"state": "stopped", "pc": "0x7ff6e0001230"}
    assert made.debuggers[0].commands[-2:] == [command, "r"]


def test_continue_runs_for_a_bounded_time_and_reports_an_exit() -> None:
    agent, made = launching(g=EXITED)
    ask(agent, "launch", engine="cdb")
    reply = ask(agent, "control", action="continue")
    assert reply["value"] == {"state": "exited", "pc": None}
    debugger = made.debuggers[0]
    assert debugger.commands[-1] == "g" and debugger.run_for[-1] is not None and 0 < debugger.run_for[-1] <= 30


def test_run_to_formats_the_address_itself() -> None:
    agent, made = launching(g=BREAK)
    ask(agent, "launch", engine="cdb")
    ask(agent, "control", action="run_to", address="0x7ff6e0001240")
    assert made.debuggers[0].commands[-2] == "g 0x7ff6e0001240"


def test_breakpoints_get_ids_the_agent_chose_and_can_be_toggled_and_deleted() -> None:
    agent, made = launching(bp0="", bp1="", bd0="", be0="", bc1="")
    ask(agent, "launch", engine="cdb")
    assert ask(agent, "control", action="add_breakpoint", address="0x401000")["ok"] is True
    assert ask(agent, "control", action="add_breakpoint", address="0x402000")["ok"] is True
    assert ask(agent, "control", action="add_breakpoint", address="0x401000")["ok"] is False  # already set
    ask(agent, "control", action="toggle_breakpoint", address="0x401000")
    ask(agent, "control", action="toggle_breakpoint", address="0x401000")
    ask(agent, "control", action="delete_breakpoint", address="0x402000")
    assert ask(agent, "control", action="delete_breakpoint", address="0x402000")["ok"] is False  # gone
    commands = [c for c in made.debuggers[0].commands if c[:2] in {"bp", "bd", "be", "bc"}]
    assert commands == ["bp0 0x401000", "bp1 0x402000", "bd0", "be0", "bc1"]


@pytest.mark.parametrize("action", ["g; .shell calc", "kill", "", None, 5])
def test_an_unknown_action_never_reaches_the_debugger(action: object) -> None:
    agent, made = launching()
    ask(agent, "launch", engine="cdb")
    before = list(made.debuggers[0].commands)
    assert ask(agent, "control", action=action)["ok"] is False and made.debuggers[0].commands == before


def test_exit_closes_the_debugger_and_ends_the_session() -> None:
    agent, made = launching()
    ask(agent, "launch", engine="cdb")
    assert ask(agent, "control", action="exit")["ok"] is True
    assert made.debuggers[0].closed
    assert "no debug session" in str(ask(agent, "registers")["error"])
    assert ask(agent, "launch", engine="cdb")["ok"] is True  # a new session is possible


def test_write_memory_writes_then_reads_back_to_check() -> None:
    agent, made = launching(eb="", db="00007ff6`e0001000  90 90 cc  ...")
    ask(agent, "launch", engine="cdb")
    reply = ask(agent, "write_memory", address="0x7ff6e0001000", data="9090cc")
    assert reply == {"id": 7, "ok": True, "value": {"written": 3}}
    assert made.debuggers[0].commands[-2:] == ["eb 0x7ff6e0001000 90 90 cc", "db 0x7ff6e0001000 L0x3"]


def test_a_write_that_does_not_read_back_is_an_error() -> None:
    agent, _ = launching(eb="", db="00007ff6`e0001000  00 00 00")
    ask(agent, "launch", engine="cdb")
    assert "did not read back" in str(ask(agent, "write_memory", address="0x1000", data="9090cc")["error"])


@pytest.mark.parametrize("data", ["", "9", "zz", "90 90", "90;q", "90" * 257, 90, None])
def test_write_data_must_be_plain_hex(data: object) -> None:
    agent, made = launching(eb="", db="")
    ask(agent, "launch", engine="cdb")
    before = list(made.debuggers[0].commands)
    assert ask(agent, "write_memory", address="0x1000", data=data)["ok"] is False and made.debuggers[0].commands == before


def test_write_memory_needs_a_cdb_session() -> None:
    assert "no debug session" in str(ask(Agent(), "write_memory", address="0x1000", data="90")["error"])
    agent, _ = launching()
    ask(agent, "launch", engine="frida")
    assert ask(agent, "write_memory", address="0x1000", data="90")["ok"] is False


def test_the_largest_write_is_split_into_short_cdb_commands() -> None:
    agent, made = launching(eb="", db="00000000`00001000  " + " ".join(["ab"] * 16))
    ask(agent, "launch", engine="cdb")
    agent.handle({"id": 1, "op": "write_memory", "args": {"address": "0x1000", "data": "ab" * 16}})
    assert all(len(c) < 300 for c in made.debuggers[0].commands)


# ---- selftest ---------------------------------------------------------------


def probing(target_dir: str, *, up: frozenset[str] = frozenset()) -> Agent:
    """An agent whose network probes are fakes: ``up`` lists the "host:port" probes that would connect."""
    return Agent(
        connect=lambda host, port: f"{host}:{port}" in up, resolve=lambda name: False,
        adapters=lambda: ["loopback_0", "ethernet_32768"], physical=lambda: [], target_dir=target_dir, cdb_path=target_dir + "\\none.exe",
    )


def test_selftest_reports_no_network_and_the_adapters(tmp_path: Path) -> None:
    value = ask(probing(str(tmp_path)), "selftest", hosts=["192.168.1.5"])["value"]
    assert isinstance(value, dict)
    assert value["dns"] is False and value["adapters"] == [] and value["interfaces"] == ["loopback_0", "ethernet_32768"]
    assert value["internet"] == {"1.1.1.1:443": False, "8.8.8.8:53": False, "9.9.9.9:443": False}
    assert value["hosts"] == {"192.168.1.5:445": False, "192.168.1.5:3389": False}
    assert value["target_present"] is False and value["target_sha256"] is None


def test_selftest_says_when_a_probe_connects(tmp_path: Path) -> None:
    value = ask(probing(str(tmp_path), up=frozenset({"10.0.2.2:445"})), "selftest", hosts=["10.0.2.2"])["value"]
    assert isinstance(value, dict) and value["hosts"] == {"10.0.2.2:445": True, "10.0.2.2:3389": False}


def test_selftest_hashes_a_target_copy_left_in_the_guest(tmp_path: Path) -> None:
    (tmp_path / "target.bin").write_bytes(b"MZ-sample")
    value = ask(probing(str(tmp_path)), "selftest")["value"]
    assert isinstance(value, dict)
    assert value["target_present"] is True and value["target_sha256"] == hashlib.sha256(b"MZ-sample").hexdigest()


@pytest.mark.parametrize("hosts", ["1.2.3.4", ["1.2.3.4; calc"], ["999.1.1.1"], [5], ["1.1.1.1"] * 17, [""]])
def test_selftest_refuses_hosts_that_are_not_ipv4_addresses(tmp_path: Path, hosts: object) -> None:
    assert ask(probing(str(tmp_path)), "selftest", hosts=hosts)["ok"] is False
