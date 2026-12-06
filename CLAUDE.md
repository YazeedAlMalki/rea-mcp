# rea-mcp — handoff for Claude Code

Zero-trust reverse-engineering MCP server. Four tools (`rea_query`, `rea_mutate`, `rea_privileged`,
`rea_capabilities`) sit in front of IDA Pro, IDA Free and Ghidra bridges, a read-only source and evidence
engine, an append-only evidence ledger (ConfirmedFact / Hypothesis / UnanalyzedGap), and a `rea://` registry
of playbooks and reference material. Python 3.12+, `mypy --strict` clean, Apache-2.0.

Owner: Yazeed (non-technical builder; reviews and approves each phase before the next one starts — do not
jump ahead without explicit sign-off). See `README.md` in this repo root for full usage/config/CLI reference;
this file is about where things stand and how to continue, not a restatement of the README.

## Where things are
- This repo: `C:\Users\yazz9\workspace\rea-mcp` on laptop `ym-dell` (Windows 11, user `yazz9`).
- Sibling data folder (not in this repo): `C:\Users\yazz9\workspace\rea-data` — `knowledge/` (cloned reference
  repos, Markdown-only), `ledger/`, `targets/` (extracted reverse-engineering targets, e.g. SelfCAD), and
  `mcp.host.json` / `bootstrap.json`.
- Version: 1.2.1 (`pyproject.toml`). Current venv: `.venv/` (gitignored).
- A second deployment is expected on a workstation named `yamal` (also native Windows 11) — not yet confirmed
  set up as of 2026-11-11; treat `yamal` as a target to provision, not an assumption that it already has this
  repo.
- Earlier handover with full session narrative: project doc `selfcad-re-handover-2026-11-09.md` (Claude Docs /
  claude.ai project "REA MCP project").

## Structure
- `src/rea_mcp/` — `server.py` (the 4 tools), `core/` (router, security, paging, fsafe, pydantic models),
  `adapters/` (IDA Pro / IDA Free / Ghidra bridges, incl. `ghidra_v2.py` for GhidraMCP 2.0's JSON dialect),
  `registry/` (`rea://` resources, txt-to-md converter), `evidence/` (ledger), `bootstrap.py`, `doctor.py`,
  `register.py`, `hostconfig.py`, `sandbox_check.py`.
- `tests/` — `test_phase1.py` .. `test_phase5.py` plus `test_arg_coercion.py`, `test_ghidra_v2.py`,
  `test_register.py`, `test_windows_portability.py`, and `test_bench_*.py` for the benchmark. About 620
  tests; see "State" below for the latest counts.
- `bench/` — the Phase 8 benchmark (`rea_bench` harness, 30 task cards and binaries); see `bench/README.md`.
- `skills/rea-mcp/SKILL.md` — teaches a host model how to use the plugin.
- `mcp.json`, `plugin.json` — Agent Plugins 1.0.0 manifest (so this repo can be dropped in as a plugin directly).

## Commands
```
pip install -e .[dev]
pytest                      # includes mypy --strict-level checks + a scan for Any/placeholders/suppressions
rea-mcp-doctor --host-config <path to mcp.host.json>
rea-mcp-bootstrap --workspace ~/workspace/rea-data
```
Windows native setup uses `uv` (see README "Windows 11 (native)" section) — Python 3.11 is too old, needs 3.12+.

## Decisions (binding — do not relitigate without Yazeed)
- Host/transport redaction always on; binary-artifact secrets kept as evidence (tagged), redaction opt-in via
  `REA_REDACT_ARTIFACTS=on`.
- Structural edits (`define_function`, `define_code`, `undefine`, stack edits) live in `rea_mutate`
  (MUTATE_SAFE tier), not privileged.
- `script_eval` runs only in rootless Podman, never forwarded to IDA's `py_eval`.
- Knowledge corpus is clean Markdown only — exactly 3,842 docs from the 15 reference repos, no `.git`, hidden
  folders, symlinks, or non-text files.
- GhidraMCP 2.0 (JSON, `/functions`) vs 1.x (plain text, `/methods`) are told apart via `GET /health` — do not
  assume one dialect.

## State
- Phases 1–6 approved and implemented: core router + tiers, IDA/Ghidra adapters + Podman sandbox runner,
  evidence ledger, `rea://` registry, bootstrap/doctor CLIs, txt-to-md converter.
- Live-verified against Ghidra 12.1.4 + GhidraMCP 2.0 on `ym-dell` (doctor HEALTHY; list_functions/segments/
  imports/strings, decompile all worked) as of 2026-11-09.
- Not yet done: git history for this repo (none existed until 2026-11-11 — this handoff), GitHub remote (being
  created now), confirming/provisioning the `yamal` deployment, Ghidra pass on SelfCAD's native `renderer.exe`.
- **Phase 7 (2026-12-05, merged into `master` the same day):** CI on Ubuntu + Windows × Python 3.12/3.13, all green.
  Windows: private files are owner-only DACLs (`fsafe.make_private`/`is_private`), tests use junctions where a
  symlink needs admin (`tests/platform_support.py`). Podman via `podman machine` on Windows. README capability
  table checked by `tests/test_capability_table.py`. IDA adapters are **frozen** (Yazeed): keep the code, don't
  test or document them as supported. Deps locked with hashes in `requirements-dev.lock`; version only in
  `pyproject.toml`; changes in `CHANGELOG.md`. `rea-mcp-doctor --sandbox` passes on `ym-dell` (2026-12-05): Virtual
  Machine Platform enabled, Podman 5.8.10, rootless `podman-machine-default` (WSL), image
  `python:3.12-slim` pulled. The machine must be running (`podman machine start`) for the sandbox to work.
- **Phase 8 (benchmark, branch `phase-8`, pushed; NOT approved yet):** `bench/` harness and all 30 tasks
  built. On ym-dell 2026-12-06: `pytest` 620 passed / 10 skipped with `REA_BENCH_PRIVATE` set (11
  without it; 7 need symlink rights, Developer Mode is off), `mypy` clean, `validate --complete` OK (30 tasks), `selftest` 153 checks 0 failed, `rebuild` 30/30
  byte-identical. Private store:
  `C:\Users\yazz9\workspace\rea-data\bench-private` (set `REA_BENCH_PRIVATE`; not set machine-wide). Run from
  `bench\` with the `.venv` python; commands in `bench/README.md`. Decisions (Yazeed, 2026-12-06): runs sign
  in with `--auth subscription`, model `claude-sonnet-5-5` pinned for Phases 9+, pilot cap $10 (3 tasks × 1
  run). Left: Task 12 pilot (needs Yazeed's sign-in file in the store's `auth\`), Task 13 baseline (needs his
  full-run spend cap; `report` must say `SPREAD OK`), `PROOF.md`, Layer B and C checks, `phase-8` tag. Pass
  `--claude (Get-Command claude.cmd).Source`, not `claude` (that finds the `.ps1`, which cannot start).
  Phase 9 is drafted only; it waits for Phase 8 approval.
- Side project spun out of this one: using rea-mcp to reverse-engineer SelfCAD led to a decision to recreate
  its AI Image-to-3D feature as an independent, model-agnostic app — that became **modelsmith**
  (`C:\Users\yazz9\workspace\modelsmith`, separate repo, its own CLAUDE.md/README). Don't conflate the two:
  rea-mcp is the reverse-engineering tool; modelsmith is the thing partly discovered *with* it.

## Known gaps / open questions
- `yamal` deployment status is unconfirmed — don't assume rea-mcp is installed there until checked.
- SelfCAD reverse-engineering (via this tool) is parked, not abandoned: client-side AI pipeline and
  Image-to-3D internals were extracted (see `selfcad-re-handover-2026-11-09.md`), but response JSON schemas for
  several commands (voxel-model, point-cloud, revolve, bridge, follow-path, custom-shape) are only partly
  extracted, and a Ghidra pass on the native `renderer.exe` was never done.
- The stray `C:\WINDOWS\system32\.venv` from an earlier session is gone (checked 2026-12-06).

## Suggested skills
- `mattpocock-skills:tdd` — this codebase is built test-first; keep using it for new phases.
- `mattpocock-skills:code-review` before each phase's commit.
- `6ba53849-2ee0-4cf0-957e-31c122ea1dd1:verification-before-completion` before telling Yazeed something works
  (run the actual tests/doctor, don't infer from reading code).
