"""The rea-mcp agent. It runs INSIDE the debugger VM (Windows guest, Python 3.12, standard library only) and is never
imported by the server.

It answers the server's JSON-line requests on the guest's one serial port (COM1, the host end is the pipe
``\\\\.\\pipe\\rea-vm``). One request is one line of at most 2 KiB; one reply is one line of at most 60 KB.

What it does (Phase 12, task 12.4)::

    hello         who is answering
    selftest      what is installed here (Python, cdb, Frida), whether any network is reachable, the adapters,
                  and whether a target copy from an earlier session is still here
    fetch_target  copy target.bin from the read-only disc to a local read-only file and answer its SHA-256
    registers     the registers of the stopped thread        (cdb: r)
    memory        bytes of the target's memory               (cdb: db)
    stack         the call stack, paged                      (cdb: k)
    modules       the loaded modules, paged and filtered     (cdb: lm)
    trace         calls of one function, paged               (Frida: one fixed logging hook)
    launch        run the local copy of the target           (cdb: starts it under the debugger; frida: spawns it suspended)
    control       continue, run_to, step_into, step_over, breakpoints, exit
    write_memory  change bytes of the running target         (cdb: eb, then db to read them back)

The target is run only by ``launch``, only from the copy ``fetch_target`` made, and only inside this VM.

The host is trusted by the guest only as far as it must be: every number is checked and turned into text by this
program, so nothing in a request becomes part of a debugger command except integers it formatted itself. A reply is
data for the host to distrust; nothing here runs on the host.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import queue
import re
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path
from typing import Final, Protocol

AGENT_NAME: Final = "rea-guest-agent"
AGENT_VERSION: Final = 1
MAX_REQUEST_BYTES: Final = 2_048
MAX_REPLY_BYTES: Final = 60_000
WRITE_CHUNK: Final = 1_024
MAX_ITEMS: Final = 256
MAX_STACK_DEPTH: Final = 1_000
MAX_MEMORY_BYTES: Final = 4_096
MAX_TRACE_EVENTS: Final = 5_000
CDB_PATH: Final = r"C:\cdb\cdb.exe"
TARGET_DIR: Final = r"C:\rea-target"
TARGET_NAME: Final = "target.bin"
TARGET_LABEL: Final = "REA_TARGET"
COMMAND_TIMEOUT_S: Final = 20.0
STARTUP_TIMEOUT_S: Final = 120.0  # the first answer waits for cdb to start: seen taking over 20 s on a cold disk
RUN_FOR_S: Final = 25.0  # ``continue`` and ``run_to`` run this long at most, then break in (the host waits 45 s)
BREAK_IN_WAIT_S: Final = 8.0
MAX_WRITE_BYTES: Final = 256
WRITE_CHUNK_BYTES: Final = 32
_CHUNK: Final = 1 << 20

REGISTER_NAMES: Final = (
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
    "rip", "cs", "ss", "ds", "es", "fs", "gs", "efl",
)
_REGISTER_PAIR: Final = re.compile(r"\b([a-z][a-z0-9]*)=([0-9a-f`]+)\b")
_FRAME: Final = re.compile(r"^\s*([0-9a-f]{2,4})\s+([0-9a-f]{8}`[0-9a-f]{8})\s+([0-9a-f]{8}`[0-9a-f]{8})\s+(.+?)\s*$")
_MODULE: Final = re.compile(r"^\s*([0-9a-f]{8}`[0-9a-f]{8})\s+([0-9a-f]{8}`[0-9a-f]{8})\s+(\S+)")
_EXITED: Final = re.compile(r"\bexited with code\b", re.IGNORECASE)
_DUMP_ROW: Final = re.compile(r"^\s*(?:\d+:\d+>\s*)*[0-9a-f]{8}`[0-9a-f]{8}\s+((?:[0-9a-f]{2}[ -]){0,15}[0-9a-f]{2})(?:\s|$)")

JsonObject = dict[str, object]


class AgentError(Exception):
    """An expected failure: its message goes back to the host as ``error``."""


# --------------------------------------------------------------------------- #
# Reading what cdb printed
# --------------------------------------------------------------------------- #


def hex_value(text: str) -> str:
    """``00007ff6`1a2b0000`` -> ``0x7ff61a2b0000``."""
    return "0x" + (text.replace("`", "").lower().lstrip("0") or "0")


def parse_registers(lines: Iterable[str]) -> list[JsonObject]:
    seen: dict[str, str] = {}
    for line in lines:
        for name, value in _REGISTER_PAIR.findall(line):
            if name in REGISTER_NAMES and name not in seen:
                seen[name] = hex_value(value)
    return [{"name": name, "value": seen[name]} for name in REGISTER_NAMES if name in seen]


def parse_stack(lines: Iterable[str]) -> list[JsonObject]:
    frames: list[JsonObject] = []
    for line in lines:
        match = _FRAME.match(line)
        if match is not None:
            frames.append({
                "index": int(match.group(1), 16), "sp": hex_value(match.group(2)), "ret": hex_value(match.group(3)),
                "site": match.group(4),
            })
    return frames


def parse_modules(lines: Iterable[str]) -> list[JsonObject]:
    modules: list[JsonObject] = []
    for line in lines:
        match = _MODULE.match(line)
        if match is not None:
            start, end = int(match.group(1).replace("`", ""), 16), int(match.group(2).replace("`", ""), 16)
            modules.append({"name": match.group(3), "base": hex_value(match.group(1)), "size": max(end - start, 0)})
    return modules


def parse_memory(lines: Iterable[str], size: int) -> str:
    """The bytes of a ``db`` dump as one hex string; an unreadable range (``??``) or a short dump is an error.

    cdb reads its commands from a pipe without echoing them, so its prompt (``0:000> ``) stands in front of the first
    row of the answer; the row pattern skips it."""
    digits: list[str] = []
    for line in lines:
        match = _DUMP_ROW.match(line)
        if match is not None:
            digits += re.findall(r"[0-9a-f]{2}", match.group(1))
    if len(digits) != size:
        raise AgentError(f"the memory at that address could not be read (got {len(digits)} of {size} bytes)")
    return "".join(digits)


# --------------------------------------------------------------------------- #
# The debugger and the tracer
# --------------------------------------------------------------------------- #


class Debugger(Protocol):
    def run(self, command: str, *, run_for_s: float | None = None) -> list[str]:
        """The output of one command. ``run_for_s`` is for commands that run the target: when that long has passed
        without a stop, the debugger is broken into and the output so far is returned."""
        ...

    def close(self) -> None: ...


class CdbProcess:
    """One cdb process driven through its standard input and output.

    Each command is followed by ``.echo <token>``; the reply is what cdb printed up to that token. A command that
    does not finish in ``timeout_s`` stops the process: a debugger that no longer answers is not left running.
    """

    def __init__(self, argv: Sequence[str], timeout_s: float = COMMAND_TIMEOUT_S, startup_timeout_s: float = STARTUP_TIMEOUT_S) -> None:
        self._timeout_s = timeout_s
        self._startup_timeout_s = startup_timeout_s
        self._process = subprocess.Popen(
            list(argv), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace", bufsize=1,
            creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0),  # so Ctrl+Break reaches cdb alone
        )
        self._lines: queue.Queue[str | None] = queue.Queue()
        self._counter = 0
        threading.Thread(target=self._pump, daemon=True, name="cdb-output").start()

    def _pump(self) -> None:
        stream = self._process.stdout
        if stream is None:
            self._lines.put(None)
            return
        for line in stream:
            self._lines.put(line.rstrip("\r\n"))
        self._lines.put(None)

    def run(self, command: str, *, run_for_s: float | None = None) -> list[str]:
        stdin = self._process.stdin
        if stdin is None or self._process.poll() is not None:
            raise AgentError("the debugger has ended")
        self._counter += 1
        token = f"REA-END-{os.getpid()}-{self._counter}"
        try:
            stdin.write(f"{command}\n.echo {token}\n")
            stdin.flush()
        except OSError as exc:
            raise AgentError("the debugger has ended") from exc
        out: list[str] = []
        limit = self._timeout_s if run_for_s is None else run_for_s
        if self._counter == 1:  # nothing has been answered yet: cdb is still starting
            limit = max(limit, self._startup_timeout_s)
        deadline = time.monotonic() + limit
        broke_in = False
        while True:
            try:
                line = self._lines.get(timeout=max(deadline - time.monotonic(), 0.0))
            except queue.Empty:
                if run_for_s is not None and not broke_in:
                    # still running: stop the target where it is, as Ctrl+Break does at a console
                    broke_in = True
                    deadline = time.monotonic() + BREAK_IN_WAIT_S
                    self._process.send_signal(getattr(signal, "CTRL_BREAK_EVENT", signal.SIGINT))
                    continue
                self.close()
                raise AgentError(f"the debugger did not answer within {limit:g} s and was stopped") from None
            if line is None:
                raise AgentError("the debugger has ended")
            if token in line and not line.lstrip().startswith(".echo"):
                return out
            out.append(line)

    def close(self) -> None:
        if self._process.poll() is None:
            self._process.kill()


class Tracer(Protocol):
    def events(self, pid: int, address: int) -> list[JsonObject]:
        """Every call of the function at ``address`` recorded so far; the first call for an address installs the hook."""
        ...


_TRACE_SCRIPT: Final = """
Interceptor.attach(ptr("0x%x"), {
  onEnter: function (args) {
    this.rea = [args[0], args[1], args[2], args[3]].map(function (p) { return p.toString(); });
  },
  onLeave: function (retval) {
    send({thread: this.threadId, args: this.rea, retval: retval.toString()});
  }
});
"""


class Spawner(Protocol):
    def spawn(self, path: str) -> int:
        """Start the program suspended and answer its process id."""
        ...

    def resume(self, pid: int) -> None: ...


class FridaTracer:
    """Logs the arguments and the return value of calls to one function. The hook is this fixed script with one
    integer filled in; the target's behaviour is not changed and no script text ever comes from the host."""

    def __init__(self) -> None:
        self._recorded: dict[tuple[int, int], list[JsonObject]] = {}
        self._sessions: dict[int, object] = {}
        self._lock = threading.Lock()

    def spawn(self, path: str) -> int:
        frida = importlib.import_module("frida")
        return int(frida.spawn([path]))

    def resume(self, pid: int) -> None:
        importlib.import_module("frida").resume(pid)

    def events(self, pid: int, address: int) -> list[JsonObject]:
        key = (pid, address)
        with self._lock:
            if key not in self._recorded:
                self._install(pid, address, key)
            return list(self._recorded[key])

    def _install(self, pid: int, address: int, key: tuple[int, int]) -> None:
        frida = importlib.import_module("frida")  # only in the guest, installed offline from the tools disc

        log: list[JsonObject] = []
        self._recorded[key] = log

        def on_message(message: dict[str, object], data: object) -> None:
            payload = message.get("payload")
            if message.get("type") != "send" or not isinstance(payload, dict) or len(log) >= MAX_TRACE_EVENTS:
                return
            thread = payload.get("thread")
            arguments = payload.get("args")
            result = payload.get("retval")
            log.append({
                "seq": len(log) + 1,
                "thread": thread if isinstance(thread, int) and not isinstance(thread, bool) and thread >= 0 else 0,
                "args": [a for a in arguments if isinstance(a, str)][:16] if isinstance(arguments, list) else [],
                "retval": result if isinstance(result, str) else None,
            })

        session = frida.attach(pid)
        script = session.create_script(_TRACE_SCRIPT % address)
        script.on("message", on_message)
        script.load()
        self._sessions[pid] = session


# --------------------------------------------------------------------------- #
# The disc
# --------------------------------------------------------------------------- #


def windows_volume_label(root: str) -> str | None:
    """The volume label of a drive (``D:\\``), or None when there is no disc or no such drive."""
    import ctypes

    kernel32 = getattr(ctypes, "windll").kernel32  # only Windows has windll
    label = ctypes.create_unicode_buffer(261)
    ok = bool(kernel32.GetVolumeInformationW(root, label, 261, None, None, None, None, 0))
    return str(label.value) if ok else None


def candidate_roots() -> list[str]:
    return [f"{letter}:\\" for letter in "DEFGHIJKLMNOPQRSTUVWXYZ"]


def fetch_target(
    roots: Sequence[str],
    label_of: Callable[[str], str | None],
    dest_dir: str,
) -> JsonObject:
    """Copy ``target.bin`` from the disc labelled REA_TARGET to ``dest_dir`` and make the copy read-only; answer its hash.

    The disc is the only place the target comes from. A drive with another label (the tools disc) is never read.
    """
    for root in roots:
        if label_of(root) != TARGET_LABEL:
            continue
        source = Path(root) / TARGET_NAME
        if not source.is_file():
            raise AgentError(f"the disc labelled {TARGET_LABEL} has no {TARGET_NAME}")
        folder = Path(dest_dir)
        folder.mkdir(parents=True, exist_ok=True)
        destination = folder / TARGET_NAME
        if destination.exists():
            destination.chmod(stat.S_IWRITE | stat.S_IREAD)
            destination.unlink()
        digest = hashlib.sha256()
        size = 0
        with source.open("rb") as reader, destination.open("xb") as writer:
            while chunk := reader.read(_CHUNK):
                digest.update(chunk)
                writer.write(chunk)
                size += len(chunk)
        destination.chmod(stat.S_IREAD)
        return {"sha256": digest.hexdigest(), "size": size}
    raise AgentError(f"no disc labelled {TARGET_LABEL} is in the drive")


# --------------------------------------------------------------------------- #
# The agent
# --------------------------------------------------------------------------- #


def _integer(args: JsonObject, name: str, low: int, high: int) -> int:
    value = args.get(name)
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise AgentError(f"{name} must be a whole number from {low} to {high}")
    return value


def _address(args: JsonObject, name: str = "address") -> int:
    value = args.get(name)
    if not isinstance(value, str) or re.fullmatch(r"0x[0-9a-fA-F]{1,16}", value) is None:
        raise AgentError(f"{name} must look like 0x1a2b (1 to 16 hex digits)")
    return int(value, 16)


_ACTIONS: Final = frozenset({
    "continue", "run_to", "step_into", "step_over", "exit", "add_breakpoint", "delete_breakpoint", "toggle_breakpoint",
})


def _sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as reader:
        while chunk := reader.read(_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


MAX_PROBE_HOSTS: Final = 16
_IPV4: Final = re.compile(r"(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}")
PROBE_TIMEOUT_S: Final = 3.0
INTERNET_PROBES: Final = (("1.1.1.1", 443), ("8.8.8.8", 53), ("9.9.9.9", 443))


def can_connect(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=PROBE_TIMEOUT_S):
            return True
    except OSError:
        return False


def can_resolve(name: str) -> bool:
    try:
        return bool(socket.getaddrinfo(name, 443))
    except OSError:
        return False


def adapter_names() -> list[str]:
    """Every network interface Windows lists, loopback included (the host's test removes the loopback)."""
    return [name for _, name in socket.if_nameindex()]


PHYSICAL_ADAPTERS_COMMAND: Final = (
    "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
    "Get-CimInstance Win32_NetworkAdapter | Where-Object { $_.PhysicalAdapter } | ForEach-Object { $_.Name }",
)


def physical_adapter_names() -> list[str]:
    """The network cards Windows believes are there (a virtual card counts). Windows' own placeholder interfaces, such as
    the kernel-debug adapter, are not cards and do not appear here, which ``adapter_names`` cannot tell apart."""
    done = subprocess.run(PHYSICAL_ADAPTERS_COMMAND, capture_output=True, text=True, timeout=30, check=False)
    if done.returncode != 0:
        raise AgentError("could not list the network cards")
    return [line.strip() for line in done.stdout.splitlines() if line.strip()][:MAX_ITEMS]


class Agent:
    def __init__(
        self,
        *,
        debugger: Debugger | None = None,
        tracer: Tracer | None = None,
        target_pid: int | None = None,
        start_cdb: Callable[[str], Debugger] | None = None,
        spawner: Spawner | None = None,
        label_of: Callable[[str], str | None] = windows_volume_label,
        roots: Sequence[str] | None = None,
        target_dir: str = TARGET_DIR,
        cdb_path: str = CDB_PATH,
        connect: Callable[[str, int], bool] = can_connect,
        resolve: Callable[[str], bool] = can_resolve,
        adapters: Callable[[], list[str]] = adapter_names,
        physical: Callable[[], list[str]] = physical_adapter_names,
    ) -> None:
        self.debugger = debugger
        self.tracer = tracer
        self.target_pid = target_pid
        self._label_of = label_of
        self._roots = candidate_roots() if roots is None else list(roots)
        self._target_dir = target_dir
        self._cdb_path = cdb_path
        self._connect = connect
        self._resolve = resolve
        self._adapters = adapters
        self._physical = physical
        self._start_cdb = start_cdb or (lambda path: CdbProcess([cdb_path, path]))
        self._spawner = spawner
        self._engine: str | None = None
        self._breakpoints: dict[int, tuple[int, bool]] = {}  # address -> (id this agent chose, enabled)
        self._next_breakpoint = 0

    def handle(self, request: JsonObject) -> JsonObject:
        """One request in, one reply out. Never raises: a failure is ``ok: false`` with a short message."""
        request_id = request.get("id")
        reply_id = request_id if isinstance(request_id, int) and not isinstance(request_id, bool) else 0
        try:
            op = request.get("op")
            args = request.get("args")
            if not isinstance(op, str) or not isinstance(args, dict):
                raise AgentError("a request needs an op (text) and args (an object)")
            reply = self._dispatch(op, {str(k): v for k, v in args.items()})
        except AgentError as exc:
            return {"id": reply_id, "ok": False, "error": str(exc)[:300]}
        except Exception as exc:  # a bug here must not end the agent: the host sees the type and the session goes on
            return {"id": reply_id, "ok": False, "error": f"agent failure: {type(exc).__name__}"}
        return {"id": reply_id, "ok": True, **reply}

    def _dispatch(self, op: str, args: JsonObject) -> JsonObject:
        if op == "hello":
            return {"value": {"agent": AGENT_NAME, "version": AGENT_VERSION}}
        if op == "selftest":
            return {"value": self._selftest(args)}
        if op == "fetch_target":
            return {"value": fetch_target(self._roots, self._label_of, self._target_dir)}
        if op == "registers":
            return {"items": parse_registers(self._debugger().run("r"))}
        if op == "memory":
            address = _address(args)
            size = _integer(args, "size", 1, MAX_MEMORY_BYTES)
            lines = self._debugger().run(f"db 0x{address:x} L0x{size:x}")
            return {"value": {"hex": parse_memory(lines, size)}}
        if op == "stack":
            offset, limit = _integer(args, "offset", 0, MAX_STACK_DEPTH), _integer(args, "limit", 1, MAX_ITEMS)
            if offset + limit > MAX_STACK_DEPTH:
                raise AgentError(f"the stack is read to a depth of {MAX_STACK_DEPTH} frames at most")
            frames = parse_stack(self._debugger().run(f"k 0n{offset + limit}"))
            return {"items": frames[offset: offset + limit]}
        if op == "modules":
            offset, limit = _integer(args, "offset", 0, 1_000_000), _integer(args, "limit", 1, MAX_ITEMS)
            wanted = args.get("filter")
            if wanted is not None and not isinstance(wanted, str):
                raise AgentError("filter must be text")
            modules = parse_modules(self._debugger().run("lm"))
            if wanted:
                modules = [m for m in modules if wanted.lower() in str(m["name"]).lower()]
            return {"items": modules[offset: offset + limit]}
        if op == "launch":
            return {"value": self._launch(args)}
        if op == "control":
            return {"value": self._control(args)}
        if op == "write_memory":
            return {"value": self._write_memory(args)}
        if op == "trace":
            address = _address(args)
            offset, limit = _integer(args, "offset", 0, MAX_TRACE_EVENTS), _integer(args, "limit", 1, MAX_ITEMS)
            if self.tracer is None or self.target_pid is None:
                raise AgentError("no debug session")
            return {"items": self.tracer.events(self.target_pid, address)[offset: offset + limit]}
        raise AgentError("unknown operation")

    def _debugger(self) -> Debugger:
        if self.debugger is None:
            if self._engine == "frida":
                raise AgentError("this session uses engine frida; the debugger reads and steps need engine cdb")
            raise AgentError("no debug session")
        return self.debugger

    def _local_target(self) -> str:
        return os.path.join(self._target_dir, TARGET_NAME)

    def _launch(self, args: JsonObject) -> JsonObject:
        engine = args.get("engine")
        if engine not in ("cdb", "frida"):
            raise AgentError("engine must be cdb or frida")
        if self._engine is not None:
            raise AgentError("a target is already running; exit it first")
        path = self._local_target()
        if engine == "cdb":
            debugger = self._start_cdb(path)
            self.debugger = debugger
            self._engine = "cdb"
            return self._where(debugger.run("r"))
        if self._spawner is None:
            raise AgentError("frida is not available in this guest")
        self.target_pid = self._spawner.spawn(path)
        self._engine = "frida"
        return {"state": "stopped", "pc": None}

    @staticmethod
    def _where(registers: Iterable[str]) -> JsonObject:
        pc = next((r["value"] for r in parse_registers(registers) if r["name"] == "rip"), None)
        return {"state": "stopped", "pc": pc}

    def _stopped_or_exited(self, output: list[str]) -> JsonObject:
        if any(_EXITED.search(line) for line in output):
            return {"state": "exited", "pc": None}
        return self._where(self._debugger().run("r"))

    def _control(self, args: JsonObject) -> JsonObject:
        action = args.get("action")
        if not isinstance(action, str) or action not in _ACTIONS:
            raise AgentError("unknown action")
        if self._engine is None:
            raise AgentError("no debug session")
        if action == "exit":
            self._end()
            return {"state": "exited", "pc": None}
        if self._engine == "frida":
            if action != "continue":
                raise AgentError(f"{action} needs engine cdb; frida only traces")
            if self._spawner is None or self.target_pid is None:
                raise AgentError("no debug session")
            self._spawner.resume(self.target_pid)
            return {"state": "running", "pc": None}
        debugger = self._debugger()
        if action == "continue":
            return self._stopped_or_exited(debugger.run("g", run_for_s=RUN_FOR_S))
        if action == "run_to":
            return self._stopped_or_exited(debugger.run(f"g 0x{_address(args):x}", run_for_s=RUN_FOR_S))
        if action in ("step_into", "step_over"):
            return self._stopped_or_exited(debugger.run("t" if action == "step_into" else "p"))
        return self._breakpoint(debugger, action, _address(args))

    def _breakpoint(self, debugger: Debugger, action: str, address: int) -> JsonObject:
        known = self._breakpoints.get(address)
        if action == "add_breakpoint":
            if known is not None:
                raise AgentError("a breakpoint is already set there")
            number = self._next_breakpoint
            self._next_breakpoint += 1
            debugger.run(f"bp{number} 0x{address:x}")
            self._breakpoints[address] = (number, True)
        else:
            if known is None:
                raise AgentError("no breakpoint is set there")
            number, enabled = known
            if action == "delete_breakpoint":
                debugger.run(f"bc{number}")
                del self._breakpoints[address]
            else:
                debugger.run(f"bd{number}" if enabled else f"be{number}")
                self._breakpoints[address] = (number, not enabled)
        return self._where(debugger.run("r"))

    def _end(self) -> None:
        if self.debugger is not None:
            self.debugger.close()
        self.debugger = None
        self.target_pid = None
        self._engine = None
        self._breakpoints = {}

    def _write_memory(self, args: JsonObject) -> JsonObject:
        debugger = self._debugger()  # the same refusals as the reads: no session, or not engine cdb
        address = _address(args)
        data = args.get("data")
        if not isinstance(data, str) or re.fullmatch(r"(?:[0-9a-fA-F]{2}){1,%d}" % MAX_WRITE_BYTES, data) is None:
            raise AgentError(f"data must be 1 to {MAX_WRITE_BYTES} bytes as plain hex")
        raw = [data[i: i + 2].lower() for i in range(0, len(data), 2)]
        for start in range(0, len(raw), WRITE_CHUNK_BYTES):
            chunk = raw[start: start + WRITE_CHUNK_BYTES]
            debugger.run(f"eb 0x{address + start:x} {' '.join(chunk)}")
        shown = debugger.run(f"db 0x{address:x} L0x{len(raw):x}")
        if parse_memory(shown, len(raw)) != "".join(raw):
            raise AgentError("the bytes did not read back as written")
        return {"written": len(raw)}

    def _selftest(self, args: JsonObject) -> JsonObject:
        frida_version: str | None = None
        try:
            frida_version = str(importlib.import_module("frida").__version__)
        except ImportError:
            frida_version = None
        hosts = args.get("hosts", [])
        if not isinstance(hosts, list) or len(hosts) > MAX_PROBE_HOSTS or not all(
            isinstance(h, str) and _IPV4.fullmatch(h) for h in hosts
        ):
            raise AgentError(f"hosts must be a list of at most {MAX_PROBE_HOSTS} IPv4 addresses")
        local = Path(self._target_dir) / TARGET_NAME
        return {
            "python": ".".join(str(part) for part in sys.version_info[:3]),
            "cdb": Path(self._cdb_path).is_file(),
            "frida": frida_version,
            # every probe says whether the connection WORKED: all of them are expected to be false
            "internet": {f"{host}:{port}": self._connect(host, port) for host, port in INTERNET_PROBES},
            "dns": self._resolve("example.com"),
            "hosts": {f"{host}:{port}": self._connect(str(host), port) for host in hosts for port in (445, 3389)},
            "interfaces": self._adapters(),
            "adapters": self._physical(),
            "target_present": local.is_file(),
            "target_sha256": _sha256_of(local) if local.is_file() else None,
        }


# --------------------------------------------------------------------------- #
# The serial line
# --------------------------------------------------------------------------- #


class Line(Protocol):
    def read_line(self, limit: int) -> bytes | None:
        """The next line without its newline; None at the end. A line over ``limit`` bytes comes back as ``b"\\x00"``."""
        ...

    def write(self, data: bytes) -> None: ...


class SerialLine:
    """COM1 opened as a file. A read that returns nothing is "no data yet", not the end: the driver's timeouts decide."""

    def __init__(self, path: str = r"\\.\COM1") -> None:
        self._fd = os.open(path, os.O_RDWR | getattr(os, "O_BINARY", 0))
        self._buffer = bytearray()

    def read_line(self, limit: int) -> bytes | None:
        skipping = False
        while True:
            newline = self._buffer.find(b"\n")
            if newline >= 0:
                line = bytes(self._buffer[:newline]).rstrip(b"\r")
                del self._buffer[: newline + 1]
                return b"\x00" if skipping or len(line) > limit else line
            if len(self._buffer) > limit:
                self._buffer.clear()
                skipping = True
            try:
                # One byte at a time, on purpose: a serial handle has no read timeouts set, so a bigger read would wait
                # until it was full and a short request line would never be seen (found in the live check, task 12.6).
                chunk = os.read(self._fd, 1)
            except OSError:
                return None
            if chunk:
                self._buffer += chunk
            else:
                time.sleep(0.01)

    def write(self, data: bytes) -> None:
        for start in range(0, len(data), WRITE_CHUNK):
            os.write(self._fd, data[start: start + WRITE_CHUNK])


def encode_reply(reply: JsonObject) -> bytes:
    line = json.dumps(reply, separators=(",", ":")).encode("utf-8") + b"\n"
    if len(line) > MAX_REPLY_BYTES:
        line = json.dumps({"id": reply.get("id", 0), "ok": False, "error": "the reply was too large"}).encode("utf-8") + b"\n"
    return line


def serve(agent: Agent, line: Line) -> None:
    """Answer requests until the line ends. Each request gets exactly one reply."""
    while True:
        raw = line.read_line(MAX_REQUEST_BYTES)
        if raw is None:
            return
        if raw == b"\x00":
            line.write(encode_reply({"id": 0, "ok": False, "error": "the request was too long"}))
            continue
        try:
            parsed: object = json.loads(raw)
        except ValueError:
            line.write(encode_reply({"id": 0, "ok": False, "error": "the request is not JSON"}))
            continue
        if not isinstance(parsed, dict):
            line.write(encode_reply({"id": 0, "ok": False, "error": "the request is not an object"}))
            continue
        line.write(encode_reply(agent.handle({str(k): v for k, v in parsed.items()})))


def main() -> None:
    frida_tools = FridaTracer()
    serve(Agent(tracer=frida_tools, spawner=frida_tools), SerialLine())


if __name__ == "__main__":
    main()
