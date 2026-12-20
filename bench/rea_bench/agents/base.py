"""What every benchmark agent offers and returns."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from rea_bench.models import AuthMode, Usage
from rea_bench.workdir import RunFolders


class AuthError(RuntimeError):
    """The agent cannot sign in the way it was asked to, so it was not started."""


class UsageLimitError(RuntimeError):
    """The subscription's usage limit ran out mid-benchmark; the run was not scored and the benchmark can be resumed."""


@dataclass(frozen=True)
class AgentRun:
    """The outcome of one agent run."""

    transcript: Path  # raw stream-json lines, in the run's config folder until the runner moves it
    usage: Usage | None  # None when no result event arrived
    model: str | None  # from the init event
    tools: tuple[str, ...]  # from the init event
    mcp_servers: tuple[str, ...]  # server names from the init event
    timed_out: bool
    exit_code: int | None  # None when the run timed out


class Agent(Protocol):
    """An agent under test."""

    name: str
    auth: AuthMode
    model: str  # the model asked for
    mcp_server: str | None  # the one MCP server the agent is given (its name in tool names), or None for none
    server_settings: tuple[str, ...]  # names (never values) of the settings the server runs with; empty with no server

    def run(self, folders: RunFolders, prompt: str, timeout_s: int) -> AgentRun: ...
