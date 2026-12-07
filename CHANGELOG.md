# Changelog

All notable changes to rea-mcp. The version is declared once, in `pyproject.toml`.

## Unreleased (Phase 8)

### Added
- `bench/`: a benchmark of 30 fresh, stripped tasks in 4 tiers (crackmes, crypto-routine identification, real
  apps, packed/obfuscated), each a public card plus its binary with a recorded SHA-256. Answer keys, sources,
  a canary and transcripts live in a private store outside the repo (`REA_BENCH_PRIVATE`).
- `python -m rea_bench`: `validate` (cards, hashes, no debug or user paths in binaries), `init-private`,
  `selftest` (keys against cards and the checker; leak scans of the public tree, git history and binaries),
  `rebuild` (byte-identical or behaviour check), `run`, `report` (spread check) and `holds`.
- `run` drives headless `claude -p` in a fresh work folder and config folder per run, with no MCP servers, no
  web tools and deny rules for the store, the repo and `~/.claude`. Transcripts are scanned for the canary and
  those paths; a run that touches them is `contaminated` and does not count. A total spend cap and a per-run
  cap; an interrupted benchmark resumes without double counting. `--auth api-key` or `--auth subscription`.
- `run --question`: the isolation probe, one task only.
- `run` limits the agent to `Bash, Read, Write, Edit, Glob, Grep` with no skills (`--tools`,
  `--disable-slash-commands`) and passes `--restricted`, so the file tools cannot leave the work folder. A run
  whose init event lists any other tool is `contaminated`. Bash is still not confined on native Windows, so the
  runner also reads each Bash command in the transcript and marks the run `contaminated` if it names a place
  outside the run's work and temp folders (drive path, `~`, home variable, UNC path, `..`).
- The test suite checks every task card's hashes and binary hygiene (`validate --complete`), so CI does too.

### Fixed
- `run` refuses a `claude.ps1` launcher (Windows cannot start it from a subprocess) and names the `.cmd` one.
- `rebuild` no longer passes vcvars' `Platform=x64` to builds: MSBuild read it as a build property, so the
  .NET tasks rebuilt to a different hash.
- `run` names the store's `auth\` folder when it holds no sign-in file (it named the per-run config folder, and
  a missing folder crashed).
- A timed-out run scores `no_answer`, as planned (it was scored from whatever answer file it left).
- A run with no init event is `contaminated`: its tool and MCP checks could not be made.
- Resuming a run id with another model is refused; `summary.json` records the model asked for.
- Each run gets its own `TEMP`/`TMP` folder, deleted with the run, so a later run cannot find an earlier
  run's temp files.
- `report` and `holds` count tasks from the cards, so a run stopped early is INCOMPLETE.
- `run --question` needs a run id of its own.
- Cleaning up after a run waits a few seconds for a file a dying process still holds open (Windows refused the
  delete, and the benchmark stopped).
- Results summaries are no longer git-ignored, so `selftest` scans them before they are committed.
- A run where claude is not signed in stops the benchmark with an error; it was scored `no_answer`.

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
