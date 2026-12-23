"""Finding the programs this server starts, without ever taking one from the folder it was started in.

On Windows ``shutil.which`` and ``CreateProcess`` look in the current folder first. An MCP client starts the server in the
folder the user works in, which can be an unpacked target or a cloned repository, so a ``podman.exe`` lying there would run
as the user, outside every sandbox. Every lookup therefore goes through :func:`find_program`.
"""

from __future__ import annotations

import os
import shutil
from collections.abc import Mapping
from typing import Final

__all__ = ["find_program", "windows_powershell"]

_POWERSHELL: Final = r"System32\WindowsPowerShell\v1.0\powershell.exe"


def find_program(name: str, path: str | None = None) -> str | None:
    """The full path of ``name`` in the first absolute folder of ``path`` (default: this process's PATH) that has it.

    Entries such as ``.`` and empty ones mean the current folder, so they are skipped.
    """
    for entry in (os.environ.get("PATH", "") if path is None else path).split(os.pathsep):
        folder = entry.strip("\"")
        if os.path.isabs(folder):
            found = shutil.which(os.path.join(folder, name))  # a name with a folder is looked up only there
            if found is not None:
                return found
    return None


def windows_powershell(env: Mapping[str, str]) -> str:
    """Windows PowerShell by its full path: a bare name would be looked up in the current folder first."""
    root = next((value for key, value in env.items() if key.upper() == "SYSTEMROOT" and os.path.isabs(value)), r"C:\Windows")
    return os.path.join(root, _POWERSHELL)
