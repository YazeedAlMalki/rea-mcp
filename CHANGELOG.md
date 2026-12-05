# Changelog

All notable changes to rea-mcp. The version is declared once, in `pyproject.toml`.

## Unreleased (Phase 7)

### Added
- CI (`.github/workflows/ci.yml`): `pytest` and `mypy` on Ubuntu and Windows, Python 3.12 and 3.13, on every
  push and pull request. Actions pinned by commit SHA; the workflow token is read-only.
- `requirements-dev.lock`: every dependency (and the setuptools build backend) pinned with hashes; CI installs
  with `--require-hashes`.
- Windows private files: an owner-only access list (inheritance cut) wherever Linux uses modes `0600`/`0700`,
  for workspace folders, `mcp.host.json`, converted notes, the audit log and `rea-mcp-register`'s new configs.
  `rea-mcp-register` keeps an existing config's access list.
- Sandbox on Windows: `script_eval`'s Podman runner works through `podman machine` (WSL2). It refuses a rootful
  machine or one not on this computer, and mounts the input folder by its path inside the machine, read-only.
- `rea-mcp-doctor --sandbox` checks from inside the container that the engine is rootless, there is no network,
  and the root filesystem and `/input` are mounted read-only (read from the kernel, not inferred from failed
  writes). Any failure prints `SANDBOX NOT ISOLATED (...)` and exits 1.
- README "What actually works today" table, checked by `tests/test_capability_table.py` against
  `rea_capabilities` on a Ghidra-only setup.

### Changed
- IDA Pro and IDA Free adapters are frozen: kept in the code, no longer documented or tested as supported.
  Their tests are kept but marked `frozen_ida` and left out of normal runs and CI (`pytest -m frozen_ida`
  runs them on purpose).
- Capabilities that no adapter implements are documented as "planned" (they were already reported as disabled).
- The server reads its version from the installed package instead of repeating it in `server.py`.

### Fixed
- `rea-mcp-doctor --sandbox` crashed (`asyncio.run() cannot be called from a running event loop`) instead of
  running the live check; the tests had only ever used a stand-in.
- The corpus audit no longer walks into a directory junction under `knowledge/`; it reports it as stray.
- A Markdown file whose name differs only in case (`NOTE.MD`) is renamed on case-insensitive filesystems
  instead of failing.
- The test suite passes on native Windows: POSIX-only checks are gated on the platform and have Windows
  equivalents (access lists for modes, junctions for links where creating a symlink needs admin rights).

## 1.2.1

First version under version control.
