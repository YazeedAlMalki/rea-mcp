"""The one MCP server an agent may be given: rea-mcp, or GhidraMCP's bridge (Phase 9, decision 6).

Each is the shell agent plus this server and nothing else: the runner allows exactly this server and its tools, and
counts a run whose server did not start as contaminated. Built and tested with a fake claude; not yet run (OWED.md).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final
from urllib.parse import urlsplit

from rea_bench.workdir import RunFolders

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _no_env(folders: RunFolders) -> dict[str, str]:
    return {}


@dataclass(frozen=True)
class McpServer:
    """A stdio MCP server, as written into the run's --mcp-config file."""

    agent: str  # the agent's name, recorded in the summary
    name: str  # the server's name; its tools are mcp__<name>__<tool>
    command: Path
    args: tuple[str, ...] = ()
    env: Callable[[RunFolders], dict[str, str]] = field(default=_no_env)  # settings that depend on the run's folders
    settings: tuple[str, ...] = ()  # the names in ``env``, sorted: recorded in the summary so runs with other settings are not mixed

    def entry(self, folders: RunFolders) -> dict[str, object]:
        return {"command": str(self.command), "args": list(self.args), "env": self.env(folders)}


REA_SETTINGS: Final = (
    "REA_ALLOWED_ROOTS", "REA_AUTO_GRANT_MUTATE", "REA_EXTRACT_DIR", "REA_GHIDRA_HEADLESS", "REA_LEDGER_DIR",
)  # what ``_rea_env`` sets (a test keeps the two equal)


def _rea_env(folders: RunFolders) -> dict[str, str]:
    """rea-mcp sees only the run's work folder and keeps its ledger in the run's temp folder.

    Headless Ghidra is on; database edits are approved without asking (a headless run cannot answer the consent
    prompt, and edits touch only the sandbox's copy); privileged capabilities stay off. Managed-target jobs (Phase 11)
    are written to ``extracted`` inside the work folder, so the files they unpack are readable with ``source_read``.
    """
    return {
        "REA_ALLOWED_ROOTS": str(folders.work),
        "REA_LEDGER_DIR": str(folders.temp / "rea-ledger"),
        "REA_GHIDRA_HEADLESS": "on",
        "REA_EXTRACT_DIR": str(folders.work / "extracted"),
        "REA_AUTO_GRANT_MUTATE": "1",
    }


def rea_mcp_server(executable: Path) -> McpServer:
    """rea-mcp's stdio server (the rea-mcp executable of an installed rea-mcp)."""
    return McpServer(agent="rea-mcp", name="rea", command=executable, env=_rea_env, settings=REA_SETTINGS)


def ghidramcp_server(python: Path, bridge: Path, url: str) -> McpServer:
    """GhidraMCP's bridge script, talking to the Ghidra GUI's plugin at url (loopback only)."""
    parts = urlsplit(url)
    if parts.scheme != "http" or parts.hostname not in _LOOPBACK_HOSTS:
        raise ValueError(f"GhidraMCP must be a loopback http:// address on this machine, not {url!r}")
    return McpServer(agent="ghidramcp", name="ghidra", command=python, args=(str(bridge), "--ghidra-server", url))
