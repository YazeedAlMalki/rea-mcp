"""The triage worker (Phase 10): runs inside the sandbox container, never in the server process.

One container per call. The worker reads one JSON request line on stdin, runs one tool on the file mounted read-only
under ``/target``, and writes one JSON reply line, then exits. Like the Ghidra worker it is mounted read-only into
the container and uses only the standard library; LIEF and yara-python are imported by name inside the container,
and Detect It Easy, capa and FLOSS are run as programs. It imports nothing outside this folder.

Request: ``{"id": 1, "op": "file_identify", "args": {"name": "app.exe"}}``
Reply:   ``{"id": 1, "ok": true, "records": [...]}`` or ``{"id": 1, "ok": false, "kind": "error", "error": "..."}``
"""

MAX_RECORDS = 20_000  # per reply; the server pages them
MAX_STRING_CHARS = 1_000
