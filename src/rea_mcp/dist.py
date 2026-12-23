"""Which installed package this is. On PyPI the name ``rea-mcp`` belongs to another project, so ours is ``rea-facade``;
the module (``rea_mcp``), the commands (``rea-mcp``, ``rea-mcp-doctor``, ...) and the server's name stay as they were."""

from __future__ import annotations

from importlib import metadata
from typing import Final

DIST_NAME: Final = "rea-facade"
UNKNOWN: Final = "0+unknown"
_OTHER_NAME: Final = "rea-mcp"


def version() -> str:
    """The version in pyproject.toml, as installed; the one place it is written down."""
    try:
        return metadata.version(DIST_NAME)
    except metadata.PackageNotFoundError:  # a source tree on PYTHONPATH that was never installed
        return UNKNOWN


def name_clash() -> str | None:
    """A warning when a package named ``rea-mcp`` is installed beside this one: the other project, or our own from before
    the new name. Both bring a ``rea-mcp`` command, and the one installed last has it."""
    try:
        other = metadata.distribution(_OTHER_NAME)
    except metadata.PackageNotFoundError:
        return None
    return (
        f"a package named {_OTHER_NAME} ({other.version}, in {other.locate_file('')}) is installed too, and it has a command of "
        f"the same name, so `rea-mcp` may start that one. Run `pip uninstall {_OTHER_NAME}`, then install {DIST_NAME} again"
    )
