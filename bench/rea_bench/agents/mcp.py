"""The one MCP server an agent may be given: rea-mcp, or GhidraMCP's bridge (Phase 9, decision 6).

Each is the shell agent plus this server and nothing else: the runner allows exactly this server and its tools, and
counts a run whose server did not start as contaminated. Built and tested with a fake claude; not yet run (OWED.md).
"""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from rea_bench.workdir import RunFolders

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
DEBUGGER_TASKS = frozenset({"dynamic-01"})  # the only tasks whose server may run a target, and only inside the sealed VM
_DEFAULT_VM = "rea-vm"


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

    def entry(self, folders: RunFolders) -> dict[str, object]:
        return {"command": str(self.command), "args": list(self.args), "env": self.env(folders)}


def _rea_env(folders: RunFolders, knowledge_dir: Path | None = None) -> dict[str, str]:
    """rea-mcp sees only the run's work folder and keeps its ledger in the run's temp folder.

    Headless Ghidra is on; database edits are approved without asking (a headless run cannot answer the consent
    prompt, and edits touch only the sandbox's copy); privileged capabilities stay off. Managed-target jobs (Phase 11)
    are written to ``extracted`` inside the work folder, so the files they unpack are readable with ``source_read``.
    """
    env = {
        "REA_ALLOWED_ROOTS": str(folders.work),
        "REA_LEDGER_DIR": str(folders.temp / "rea-ledger"),
        "REA_GHIDRA_HEADLESS": "on",
        "REA_EXTRACT_DIR": str(folders.work / "extracted"),
        "REA_AUTO_GRANT_MUTATE": "1",
    }
    if knowledge_dir is not None:  # Phase 13: the corpus for ``knowledge_search``; it has to lie inside an allowed root
        env["REA_KNOWLEDGE_DIR"] = str(knowledge_dir)
        env["REA_ALLOWED_ROOTS"] = os.pathsep.join((env["REA_ALLOWED_ROOTS"], str(knowledge_dir)))
    return env | _debugger_env(folders)


def _debugger_env(folders: RunFolders) -> dict[str, str]:
    """Phase 12: the dynamic task, and no other, gets the debugger. Its two privileged capabilities are allow-listed
    (nothing else privileged), the VM is the operator's (``REA_VM_NAME``, default ``rea-vm``; the snapshot too when
    set), and the audit log stays in the run's temp folder. Every other task gets an empty dict, so its server
    environment is exactly what it was before the dynamic tier existed."""
    if folders.task_id not in DEBUGGER_TASKS:
        return {}
    env = {
        "REA_PRIVILEGED_OVERRIDE": "enable-dangerous-ops",
        "REA_PRIVILEGED_ALLOW": "debugger_control,write_memory",
        "REA_VM_NAME": os.environ.get("REA_VM_NAME") or _DEFAULT_VM,
        "REA_AUDIT_LOG": str(folders.temp / "rea-audit.log"),
    }
    snapshot = os.environ.get("REA_VM_SNAPSHOT")
    if snapshot:
        env["REA_VM_SNAPSHOT"] = snapshot
    return env


def rea_mcp_server(executable: Path, knowledge_dir: Path | None = None) -> McpServer:
    """rea-mcp's stdio server (the rea-mcp executable of an installed rea-mcp).

    ``knowledge_dir`` is the operator's corpus folder (Markdown only); with it the server's ``knowledge_search`` also
    covers the reference repositories. Without it only the built-in playbooks and notes are searched."""
    return McpServer(agent="rea-mcp", name="rea", command=executable, env=lambda folders: _rea_env(folders, knowledge_dir))


def ghidramcp_server(python: Path, bridge: Path, url: str) -> McpServer:
    """GhidraMCP's bridge script, talking to the Ghidra GUI's plugin at url (loopback only)."""
    parts = urlsplit(url)
    if parts.scheme != "http" or parts.hostname not in _LOOPBACK_HOSTS:
        raise ValueError(f"GhidraMCP must be a loopback http:// address on this machine, not {url!r}")
    return McpServer(agent="ghidramcp", name="ghidra", command=python, args=(str(bridge), "--ghidra-server", url))
