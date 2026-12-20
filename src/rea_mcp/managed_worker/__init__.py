"""The managed-target worker (Phase 11): runs inside the sandbox container, never in the server process.

Like the triage worker it is mounted read-only into the container, uses only the standard library, and imports
nothing outside this folder. It unpacks or decompiles the target mounted read-only under ``/target`` and streams
files to the server, which writes them into a job folder after checking every name again with ``names``.
"""

from collections.abc import Mapping

MAX_STRING_CHARS = 1_000


def cap_record(record: Mapping[str, object]) -> dict[str, object]:
    """Strings capped, one level deep: the worker's reply is hostile text (the server calls this again on receipt)."""
    return {
        key: (value[:MAX_STRING_CHARS] if isinstance(value, str) else value)
        for key, value in list(record.items())[:64]
    }
