"""The Ghidra worker: runs inside the sandbox container, never in the server process.

It is mounted read-only into the container and started there with the image's Python. It uses only the standard
library and PyGhidra (no pydantic, nothing else from rea_mcp), so every module here imports its siblings
relatively and nothing outside this folder.

The server and the worker speak JSON lines over the container's stdin and stdout; that pipe is the worker's only
channel. Before Ghidra starts, the worker moves its real stdout to a private descriptor and points descriptor 1 at
stderr, so nothing Ghidra or Java prints can corrupt the protocol.
"""

PROTOCOL_VERSION = 1
BATCH_FILES_CEILING = 1_000  # the most files one open_database may carry; the server's setting cannot exceed it
