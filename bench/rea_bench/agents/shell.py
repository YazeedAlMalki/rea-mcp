"""The plain-shell baseline: Claude Code run headless (`claude -p`), with no MCP servers, no web tools, no skills,
and only the six file and shell tools (no scheduling, messaging, sub-agent or account tools).

The prompt goes in on stdin, never on the command line. The child's environment is built from an allowlist, so no
CLAUDE*, ANTHROPIC* or MCP_* setting of the parent reaches it except CLAUDE_CONFIG_DIR and, in api-key mode, the
API key. The key reaches the child only through the environment; nothing here writes it to a file, a log or argv.
"""

from __future__ import annotations

import json
import math
import os
import subprocess
import sys
import threading
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import IO

from rea_bench.agents.base import AgentRun, AuthError, UsageLimitError
from rea_bench.agents.mcp import McpServer
from rea_bench.agents.proctree import ProcessTree
from rea_bench.models import AuthMode, Usage
from rea_bench.toolsdir import tool_folders
from rea_bench.workdir import ALLOWED_TOOLS, RunFolders, path_inside

TRANSCRIPT_NAME = "transcript.jsonl"
STDERR_NAME = "stderr.txt"
EMPTY_MCP_NAME = "empty-mcp.json"
MCP_NAME = "mcp.json"  # the one server of a rea-mcp or GhidraMCP agent
_KEY = "ANTHROPIC_API_KEY"
_NOT_AUTH = frozenset({"bench-settings.json", EMPTY_MCP_NAME, MCP_NAME, TRANSCRIPT_NAME, STDERR_NAME})
_TOKEN_FIELDS = ("input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")
_THREAD_GRACE_S = 10.0
_CMD_SUFFIXES = (".cmd", ".bat")
_CMD_ACTIVE = "%&^"
_ENV_ALLOWED = frozenset(
    {
        "PATH", "PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "TEMP", "TMP", "HOME", "USERPROFILE",
        "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)",
        "COMMONPROGRAMFILES", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "OS", "LANG", "TERM", "USER",
        "USERNAME", "LOGNAME", "SHELL", "TZ",
    }
)


@dataclass(frozen=True)
class TranscriptFacts:
    """What the stream-json transcript says about a run."""

    usage: Usage | None
    model: str | None
    tools: tuple[str, ...]
    mcp_servers: tuple[str, ...]
    auth_failed: bool = False  # claude could not sign in, so the model was never asked
    limit_reached: bool = False  # the subscription's usage limit ran out, so the run was cut off


def _events(transcript: Path) -> list[dict[str, object]]:
    """The transcript's JSON-object lines; other lines are skipped."""
    events: list[dict[str, object]] = []
    try:
        text = transcript.read_bytes().decode("utf-8", errors="replace")
    except FileNotFoundError:
        return events
    for line in text.splitlines():
        try:
            loaded: object = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if isinstance(loaded, dict):
            events.append({str(key): value for key, value in loaded.items()})
    return events


def _whole(value: object) -> int | None:
    """value as an int, or None when it is not a whole number (booleans are not numbers here)."""
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _usage(event: dict[str, object]) -> Usage | None:
    """Usage from a result event, or None when the event is malformed."""
    usage = event.get("usage")
    cost = event.get("total_cost_usd")
    turns = _whole(event.get("num_turns"))
    duration = _whole(event.get("duration_ms"))
    if not isinstance(usage, dict) or turns is None or duration is None:
        return None
    if not isinstance(cost, int | float) or isinstance(cost, bool) or not math.isfinite(cost):
        return None
    counts: dict[str, int] = {}
    for name in _TOKEN_FIELDS:
        count = _whole(usage.get(name, 0))
        if count is None:
            return None
        counts[name] = count
    return Usage(
        input_tokens=counts["input_tokens"],
        output_tokens=counts["output_tokens"],
        cache_creation_input_tokens=counts["cache_creation_input_tokens"],
        cache_read_input_tokens=counts["cache_read_input_tokens"],
        cost_usd=float(cost),
        turns=turns,
        duration_ms=duration,
    )


def parse_transcript(transcript: Path) -> TranscriptFacts:
    """Read the first init event and the last result event of a stream-json transcript."""
    model: str | None = None
    tools: tuple[str, ...] = ()
    servers: tuple[str, ...] = ()
    usage: Usage | None = None
    seen_init = False
    auth_failed = False
    limit_reached = False
    for event in _events(transcript):
        # Two spellings claude 2.1.337 uses with no sign-in; an expired one may give only the first.
        if event.get("error") == "authentication_failed" or event.get("api_error") == "no_credential":
            auth_failed = True
        if event.get("api_error") == "usage_limit_reached":
            limit_reached = True
        if event.get("type") == "system" and event.get("subtype") == "init" and not seen_init:
            seen_init = True
            raw_model = event.get("model")
            model = raw_model if isinstance(raw_model, str) else None
            raw_tools = event.get("tools")
            if isinstance(raw_tools, list):
                tools = tuple(tool for tool in raw_tools if isinstance(tool, str))
            raw_servers = event.get("mcp_servers")
            if isinstance(raw_servers, list):
                names = (server.get("name") for server in raw_servers if isinstance(server, dict))
                servers = tuple(name for name in names if isinstance(name, str))
        elif event.get("type") == "result":
            usage = _usage(event)
    return TranscriptFacts(usage=usage, model=model, tools=tools, mcp_servers=servers, auth_failed=auth_failed,
                           limit_reached=limit_reached)


def _copy_lines(source: IO[bytes], target: IO[bytes]) -> None:
    """Append each stdout line to the transcript as it arrives."""
    try:
        for line in source:
            target.write(line)
            target.flush()
    except (OSError, ValueError):
        return


def _send_prompt(stdin: IO[bytes], prompt: str) -> None:
    """Write the prompt and close stdin; a child that exits or is killed first is not an error here."""
    try:
        stdin.write(prompt.encode("utf-8"))
    except (OSError, ValueError):
        pass
    finally:
        with suppress(OSError, ValueError):
            stdin.close()


def _allowed(name: str) -> bool:
    """Whether a parent environment variable may reach the child (names ignore case on Windows)."""
    key = name.upper() if sys.platform == "win32" else name
    return key in _ENV_ALLOWED or key.startswith("LC_")


def allowlisted_environment() -> dict[str, str]:
    """The current environment cut down to the allowlist: no keys, no CLAUDE*, ANTHROPIC*, MCP_* or private paths."""
    return {name: value for name, value in os.environ.items() if _allowed(name)}


# Package managers told to use no index: an install fails whatever the command line says.
OFFLINE_ENVIRONMENT = {
    "PIP_NO_INDEX": "1",
    "PIP_DISABLE_PIP_VERSION_CHECK": "1",
    "NPM_CONFIG_OFFLINE": "true",
    "UV_OFFLINE": "1",
}


def _profile_environment(home: Path) -> dict[str, str]:
    """Variables that put the run's home, app-data and package caches inside its own folder, and create them.

    So a tool an agent installs (`dotnet tool install -g`, `pip install --user`, npm) lands in the run and is deleted
    with it, and a later run cannot find it. `/tmp` in Git Bash is not covered: it maps to the user's real Temp folder
    whatever these say, so the run's settings deny Bash commands that name it.
    """
    roaming = home / "AppData" / "Roaming"
    local = home / "AppData" / "Local"
    packages = home / ".nuget" / "packages"
    for folder in (home, roaming, local, packages):
        folder.mkdir(parents=True, exist_ok=True)
    env = {
        "HOME": str(home), "USERPROFILE": str(home), "APPDATA": str(roaming), "LOCALAPPDATA": str(local),
        "DOTNET_CLI_HOME": str(home), "NUGET_PACKAGES": str(packages), "PYTHONUSERBASE": str(home / "python"),
        "DOTNET_NOLOGO": "1", "DOTNET_CLI_TELEMETRY_OPTOUT": "1", "DOTNET_SKIP_FIRST_TIME_EXPERIENCE": "1",
    }
    if home.drive:
        env["HOMEDRIVE"] = home.drive
        env["HOMEPATH"] = str(home)[len(home.drive):]
    return env


class ClaudeShellAgent:
    """Runs the Claude Code CLI headless in a prepared run folder; with a server, it is that server's agent."""

    def __init__(
        self,
        executable: Path,
        model: str,
        run_budget_usd: float,
        auth: AuthMode,
        *,
        deny: tuple[Path, ...] = (),
        tools_dir: Path | None = None,
        no_installs: bool = False,
        server: McpServer | None = None,
    ) -> None:
        self.server = server
        self.name = "shell" if server is None else server.agent
        self.mcp_server = None if server is None else server.name
        self.server_settings: tuple[str, ...] = () if server is None else server.settings
        self.no_installs = no_installs  # pip, npm and uv work offline in the child's environment
        self.deny = deny
        self.tools_dir = tools_dir  # each subfolder goes on the front of the run's PATH
        self.executable = executable
        self.model = model
        self.run_budget_usd = run_budget_usd
        self.auth: AuthMode = auth

    def command(self, folders: RunFolders) -> list[str]:
        """The command line for one run. It holds only fixed flags, the model id and paths.

        On Windows the npm-installed CLI is a .cmd file, which cmd.exe parses; that is safe because every path here
        comes from the harness, and run() refuses paths holding characters cmd.exe acts on.
        """
        return [
            str(self.executable),
            "-p",
            "--output-format",
            "stream-json",
            "--verbose",
            "--model",
            self.model,
            "--max-budget-usd",
            f"{self.run_budget_usd:.4f}",
            *(["--bare"] if self.auth == "api-key" else []),
            "--settings",
            str(folders.settings),
            "--strict-mcp-config",
            "--mcp-config",
            str(folders.config / (EMPTY_MCP_NAME if self.server is None else MCP_NAME)),
            "--restricted",  # confines Read/Write/Edit/Glob/Grep to the work folder; Bash is not confined by it
            "--tools",
            ",".join(ALLOWED_TOOLS),
            "--disable-slash-commands",
            "--disallowedTools",
            "WebFetch",
            "WebSearch",
        ]

    def _check_paths(self, folders: RunFolders) -> None:
        """Refuse run paths that cmd.exe would expand or split when the launcher is a .cmd or .bat file."""
        if sys.platform != "win32" or self.executable.suffix.lower() not in _CMD_SUFFIXES:
            return
        for path in (folders.settings, folders.config, folders.work):
            found = "".join(char for char in _CMD_ACTIVE if char in str(path))
            if found:
                raise ValueError(f"run path {path} holds {found!r}, which cmd.exe would act on; use another run folder")

    def _environment(self, folders: RunFolders) -> dict[str, str]:
        """The child's environment, from the allowlist; raises AuthError when the chosen sign-in cannot work."""
        env = allowlisted_environment()
        env["CLAUDE_CONFIG_DIR"] = str(folders.config)
        env["TEMP"] = env["TMP"] = env["TMPDIR"] = str(folders.temp)
        env.update(_profile_environment(folders.temp / "home"))
        if self.no_installs:
            env.update(OFFLINE_ENVIRONMENT)
        if self.deny and "PATH" in env:
            kept = [e for e in env["PATH"].split(os.pathsep) if not e or not any(path_inside(Path(e), d) for d in self.deny)]
            env["PATH"] = os.pathsep.join(kept)
        if self.tools_dir is not None:
            provided = [str(folder) for folder in tool_folders(self.tools_dir)]
            env["PATH"] = os.pathsep.join([*provided, *([env["PATH"]] if env.get("PATH") else [])])
        if self.auth == "api-key":
            key = os.environ.get(_KEY)
            if not key:
                raise AuthError(f"api-key mode needs {_KEY} set in the environment")
            env[_KEY] = key
        elif not any(p.is_file() and p.name not in _NOT_AUTH for p in folders.config.iterdir()):
            raise AuthError(f"subscription mode needs a sign-in file in {folders.config}")
        return env

    def run(self, folders: RunFolders, prompt: str, timeout_s: int) -> AgentRun:
        """Run claude once on the prompt and report what happened."""
        self._check_paths(folders)
        env = self._environment(folders)
        servers = {} if self.server is None else {self.server.name: self.server.entry(folders)}
        config_name = EMPTY_MCP_NAME if self.server is None else MCP_NAME
        (folders.config / config_name).write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
        transcript = folders.config / TRANSCRIPT_NAME
        timed_out = False
        exit_code: int | None = None
        notes: list[str] = []
        with open(folders.config / STDERR_NAME, "wb") as errors, open(transcript, "wb") as lines:
            tree = ProcessTree(self.command(folders), cwd=folders.work, env=env, stderr=errors)
            process = tree.process
            threads: list[tuple[threading.Thread, IO[bytes]]] = []
            try:
                if process.stdin is None or process.stdout is None:
                    raise RuntimeError("claude was started without pipes")
                threads.append((threading.Thread(target=_send_prompt, args=(process.stdin, prompt), daemon=True),
                                process.stdin))
                threads.append((threading.Thread(target=_copy_lines, args=(process.stdout, lines), daemon=True),
                                process.stdout))
                for thread, _ in threads:
                    thread.start()
                try:
                    exit_code = process.wait(timeout=timeout_s)
                except subprocess.TimeoutExpired:
                    timed_out = True
                    note = tree.kill_on_timeout()
                    if note is not None:
                        notes.append(note)
            finally:
                tree.close()
                process.wait()
                for thread, pipe in threads:
                    thread.join(timeout=_THREAD_GRACE_S)
                    if not thread.is_alive():
                        with suppress(OSError, ValueError):
                            pipe.close()
        if notes:
            with open(folders.config / STDERR_NAME, "a", encoding="utf-8") as errors_text:
                errors_text.writelines(f"[rea-bench] {note}\n" for note in notes)
        facts = parse_transcript(transcript)
        if facts.auth_failed:
            raise AuthError(f"claude is not signed in ({self.auth} mode); no run was scored")
        if facts.limit_reached:
            raise UsageLimitError(
                f"the usage limit ran out ({self.auth} mode); this run was not scored. "
                "Wait for the limit to reset, then re-run the same run id to resume"
            )
        return AgentRun(
            transcript=transcript,
            usage=facts.usage,
            model=facts.model,
            tools=facts.tools,
            mcp_servers=facts.mcp_servers,
            timed_out=timed_out,
            exit_code=exit_code,
        )
