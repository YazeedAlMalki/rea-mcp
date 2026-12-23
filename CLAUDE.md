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
- A second deployment is meant for a workstation named `yamal`. It runs **Ubuntu 26.04.1 LTS**, not Windows (checked by
  Yazeed 2026-12-23; earlier notes were wrong). His account there already holds `~/workspace/rea-data`,
  `~/workspace/rea-mcp` and two older tarballs (1.1.0), and no installed `rea-mcp` command: do not write into them.
- Earlier handover with full session narrative: project doc `selfcad-re-handover-2026-11-09.md` (Claude Docs /
  claude.ai project "REA MCP project").

## Structure
- `src/rea_mcp/` — `server.py` (the 4 tools), `core/` (router, security, paging, fsafe, pydantic models),
  `adapters/` (IDA Pro / IDA Free / Ghidra bridges, incl. `ghidra_v2.py` for GhidraMCP 2.0's JSON dialect),
  `registry/` (`rea://` resources, txt-to-md converter), `evidence/` (ledger), `bootstrap.py`, `doctor.py`,
  `register.py`, `hostconfig.py`, `sandbox_check.py`.
- `tests/` — `test_phase1.py` .. `test_phase5.py` plus `test_arg_coercion.py`, `test_ghidra_v2.py`,
  `test_register.py`, `test_windows_portability.py`, and `test_bench_*.py` for the benchmark. Test counts: see "State"
  and each phase's `docs/proof/phase-N/PROOF.md`.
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
- Knowledge corpus is clean Markdown only — exactly 4,058 docs from the 15 reference repos, each pinned to one reviewed
  commit sha in `bootstrap.py` (Yazeed, Phase 13: keep the 15 and pin them; the old 3,842 figure no longer matched what is
  installed). No `.git`, hidden folders, symlinks, or non-text files. Moving a pin is a reviewed change, and the
  count here is updated with it.
- GhidraMCP 2.0 (JSON, `/functions`) vs 1.x (plain text, `/methods`) are told apart via `GET /health` — do not
  assume one dialect.
- Plan D (Yazeed, 2026-12-16): Phases 9-15 are built before the benchmark is measured.
  - Phase 8 is not approved; no phase-8 tag. This replaces 'Phase 9 waits for Phase 8 approval'.
  - No `rea_bench run` (including resuming baseline-2026-12b) until I ask. Keep its files.
  - Any check that needs an agent run goes in bench/OWED.md as owed, never as passed: G7, the Phase 9 baselines
    and rea-mcp >= shell, Phase 10 packed tier, Phase 11/12 task solves, Phase 14 tokens per solve, Phase 15 D1
    bar, and any other you find.
  - Frozen at tag bench-freeze: bench/tasks, bench/prompt_template.md, bench/rea_bench/checker.py, and the private
    store's keys and sources.
  - Where the docs say phase-<N-1> or phase-8, use the previous phase-<N>-provisional tag (bench-freeze for
    Phase 9). G8 compares the frozen items against bench-freeze.
  - Phase 15: do the hardening, but no PyPI release or published results until OWED.md is empty.
  - Phase branches stay unmerged to master until measured.
- Dynamic analysis (Yazeed, 2026-12-17, Phase 12): targets run only inside the sealed VirtualBox VM `rea-vm` (no network adapter at all;
  the only channel is the virtual serial port); the target goes in as a read-only disc built by a separate PowerShell helper, never opened by the
  server; the snapshot is restored before every session; cdb + Frida, x64dbg left out; `debugger_control` and `write_memory` stay off until the
  operator names the VM and allow-lists them; the runtime-value task `dynamic-01` is reported alone, outside the spread rule and the G7 median.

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
- **Phase 8 (benchmark, branch `phase-8`, pushed at `3e733cb` on 2026-12-15; NOT approved yet):** `bench/`
  harness and all 30 tasks built. On ym-dell 2026-12-15: `pytest` 816 passed / 10 skipped with
  `REA_BENCH_PRIVATE` set (7 skips need symlink rights, Developer Mode is off), `mypy` clean, `validate --complete`
  OK (30 tasks), `selftest` 153 checks 0 failed, `rebuild` 30/30 byte-identical. Private store:
  `C:\Users\yazz9\workspace\rea-data\bench-private` (set `REA_BENCH_PRIVATE`; not set machine-wide). Run from
  `bench\` with the `.venv` python; commands in `bench/README.md`. Decisions (Yazeed, 2026-12-06): runs sign
  in with `--auth subscription`, model `claude-sonnet-5-5` pinned for Phases 9+. Pass
  `--claude (Get-Command claude.cmd).Source`, not `claude` (that finds the `.ps1`, which cannot start).
  - Baseline history (details, ids and reasons in `bench/results/baseline-2026-12/PROOF.md`): the first baseline
    `baseline-2026-12` failed the spread rule at 96.7%. Both allowed recalibrations are used (`f949979`). After
    that, another session rebuilt the six real_app helpers again and changed two real_app questions (`b575438`,
    committed at Yazeed's word); whether that counts as a third recalibration is Yazeed's call.
  - Second baseline `baseline-2026-12b` is **paused** (Yazeed, 2026-12-15: "not now"): 35 of 90 runs, $10.08
    recorded, median 23.3% over only 12 tasks, 5 runs contaminated. All 5 must be re-run in a separate run id
    (`baseline-2026-12b-redo`, `--cells`), then `report results\baseline-2026-12b --fill results\baseline-2026-12b-redo`.
    Run with `REA_BENCH_RUNS=C:\rea-bench-runs-b` (`C:\rea-bench-runs\work` is locked by an unknown process),
    `--tools-dir C:\rea-bench-tools --no-installs --run-budget-usd 3`, same run id to resume.
  - Before resuming, Yazeed must give: a total spend cap (it includes the $10.08 already spent; about $28 plus $3
    for the re-runs), a fresh sign-in file in the store's `auth\` (the last one expired 2026-12-15 12:17; never
    copy his own login there), and a stop to the "Phase 8 Task 12 Step 3 probe redo" session, which has started its
    own runs on the same subscription. Do not spend money without his cap.
  - If the spread check fails again: stop and go back to Yazeed; no more rebuilds or recalibrations.
  - Left after `SPREAD OK`: commit the summary, finish `PROOF.md`, Layer B check. Layer C and the `phase-8` tag are
    Yazeed's. Phase 9 is drafted only; under Plan D (see Decisions) it no longer waits for Phase 8 approval.
- **Phase 9 (headless Ghidra, branch `phase-9` from `bench-freeze`; built 2026-12-16, approved by Yazeed 2026-12-17, tag `phase-9-provisional`; unmeasured under Plan D):** plan
  `docs/plans/rea-mcp-phase-9-plan-2026-12-16.md` (Yazeed's 6 decisions in it). `REA_GHIDRA_HEADLESS=on` runs
  Ghidra 12.1.4 in rootless Podman, image `localhost/rea-ghidra:12.1.4` built on ym-dell from the pinned inputs in
  `C:\Users\yazz9\workspace\rea-data\sandbox-inputs` (`python -m rea_mcp.ghidra_image build --inputs <that>`).
  Contract tests: `$env:REA_GHIDRA_CONTRACT="1"; pytest -m ghidra` (ym-dell only, needs `podman machine start`).
  The bench has `--agent rea-mcp` / `--agent ghidramcp`, never run (OWED rows 5-7). Podman machine memory was not
  raised: WSL refuses it and the VM already has 16 GB.
- **Phase 10 (triage layer, branch `phase-10` from `phase-9-provisional`; built 2026-12-17, approved by Yazeed 2026-12-17, tag `phase-10-provisional`; unmeasured under Plan D):**
  plan `docs/plans/rea-mcp-phase-10-plan-2026-12-17.md` (Yazeed's 5 decisions in it). Built in the worktree
  `C:\Users\yazz9\workspace\rea-mcp-phase-10` (own `.venv`). Seven read-only capabilities: six file checks
  (`adapters/triage.py` + `triage_worker/`, one throwaway container per call) and `signature_match` (Ghidra
  FunctionID). One image, now `localhost/rea-sandbox:1` (replaces Phase 9's `rea-ghidra:12.1.4`), with the eight
  pinned inputs in `rea-data\sandbox-inputs` (DIE is the 3.21 portable `diec` plus the 4.0.0 AppImage's
  libraries). `yara_scan` needs `REA_YARA_RULES`; none shipped. Owed: OWED rows 8 and 17. In Git Bash, give podman
  `/paths` with `MSYS_NO_PATHCONV=1`.
- **Phase 11 (managed targets, branch `phase-11` from `phase-10-provisional`; built 2026-12-17, approved by Yazeed 2026-12-17, tag `phase-11-provisional`; unmeasured under Plan D; PR #3 against `phase-10` stays open and unmerged):**
  plan `docs/plans/rea-mcp-phase-11-plan-2026-12-17.md` (Yazeed's answers and the "as built" changes are in it). Built in
  the worktree `C:\Users\yazz9\workspace\rea-mcp-phase-11` (no `.venv`: use `..\rea-mcp-phase-10\.venv` with
  `PYTHONPATH=<worktree>\src;tests`). Seven capabilities in the same image: read-only `dotnet_types`, `apk_info`;
  mutate-safe `app_extract`, `dotnet_decompile`, `jvm_decompile`, `apk_resources`, `wasm_text` (need `REA_EXTRACT_DIR`
  inside `REA_ALLOWED_ROOTS`; limits are fixed). Image now has 16 pinned inputs (Phase 10 had eight). Code:
  `adapters/managed.py`, `core/extract.py` (job folder and stream reader), `managed_worker/` (runs in the container).
  `source_read` also opens `.xml .smali .wat .json .html .yml .csproj .htm .css .map .txt .md` and files up to 32 MiB by line range.
  `wasm_text` has no decompile mode (WABT 1.0.42 has no `wasm-decompile`). Prettier cannot format SelfCAD's `.min.js`
  files (each is a comma-terminated fragment); they are kept as they were. `rea-data\mcp.host.json` was pointed at this build for the live SelfCAD run and put back to its old values on 2026-12-17
  (at Yazeed's word); to use Phase 11 tools there, set `PYTHONPATH` to the worktree's `src` and `REA_EXTRACT_DIR` (the real-config doctor is
  UNHEALTHY only while the Ghidra GUI bridge on 18080 does not answer). Owed: OWED rows 9 and 18. Live ledger `selfcad` holds six declared gaps;
  voxel-model is closed with a ConfirmedFact (Layer C is Yazeed's). Measured on ym-dell on `21448d4` (after review): `pytest` 1175 passed, 0 failed,
  43 skipped (31 real-Ghidra contract tests, run apart, **31 passed**; 12 others: platform skips, and one bench test that needs `REA_BENCH_PRIVATE`); `mypy --strict` clean (125 files).
  Proof packet: `docs/proof/phase-11/PROOF.md`.
  After the PR (2026-12-17): headless Ghidra `disasm` on a data address no longer lists the code that follows it, it says the
  address is not code (live test uses the PE header at the image base; it failed on the old code). Two Codex review comments were
  fixed: source-map sources `source_read` cannot open (`App.vue`, `App.jsx`, no suffix) are written with `.txt` added, and a
  multibyte name over 255 bytes (`ENAMETOOLONG`) is refused for that file instead of ending the job.
- **Phase 12 (dynamic analysis, branch `phase-12` from `phase-11-provisional`; plan approved by Yazeed 2026-12-17; built 2026-12-22 on ym-dell; approved by Yazeed 2026-12-22, tag `phase-12-provisional`; proof packet `docs/proof/phase-12/PROOF.md`; unmeasured under Plan D):**
  plan `docs/plans/rea-mcp-phase-12-plan-2026-12-17.md` (his Q3-Q6 answers, T1, T2, A1-A3, R1-R6 and the spike changes S1-S6 are in it). Built in the worktree
  `C:\Users\yazz9\workspace\rea-mcp-phase-12` (no `.venv`: use `..\rea-mcp-phase-10\.venv`, `PYTHONPATH=src` for ad-hoc scripts). Seven capabilities, all off
  until `REA_VM_NAME` names a VM that `rea-mcp-doctor --vm` passes: read-only `debug_registers`, `debug_memory`, `debug_stack`, `debug_modules`,
  `debug_trace`; privileged `debugger_control` and `write_memory` (also need the operator override and allow-list). The target runs only in the VirtualBox VM
  `rea-vm` (no network adapter, no shared folders, clipboard or drag-and-drop; one serial port, COM1 on `\\.\pipe\rea-vm`); it gets there as a read-only disc image
  built by `src/rea_mcp/vm_helper/make_disc.ps1` (a separate process), so the server never opens it (G6). The snapshot `rea-clean` is restored before every
  session and the VM is checked again after the restore. **Keep the snapshot list flat** (`rea-bare`, `rea-clean`): a snapshot nested under another trips the
  sealed-VM check. The guest runs `guest_agent/agent.py` (cdb and Frida; x64dbg was left out, Q5). VirtualBox needs the Windows hypervisor off, so Podman/WSL2
  (Phases 9-11 sandbox) does not work until the host restarts; the evaluation Windows is expired and powers off after 1 h; steps in `docs/vm-setup.md`.
  Benchmark: new tier `dynamic` with one task, `dynamic-01` (reported alone, outside the spread rule and the G7 median). Owed: OWED rows 10 and 19.
  Measured on ym-dell: `pytest` 1575 passed, 0 failed, 57 skipped (1632 tests; 31 real-Ghidra and 14 real-VM/PowerShell tests run apart); `mypy --strict` clean (139 files).
  Note: PR #5 (review-only, base `phase-11`) was merged into `phase-11` on GitHub on 2026-12-21 (`f53f132`), so `origin/phase-11` carries Phase 12 up to task 12.3; `master` is untouched.
- **Phase 13 (knowledge and evidence, branch `phase-13` from `phase-12-provisional`; built 2026-12-22 on ym-dell; approved by Yazeed 2026-12-22 (his Layer C check of the hand-made report passed), tag `phase-13-provisional`, PR #6 against `phase-12` stays open and unmerged; unmeasured under Plan D; proof packet `docs/proof/phase-13/PROOF.md`):**
  plan `docs/plans/rea-mcp-phases-11-15-plan-2026-12-17.md` section 6 (his Q7: keep the 15 repos and pin them; Q8: the 20 search queries expect built-in playbooks only). Built in the worktree
  `C:\Users\yazz9\workspace\rea-mcp-phase-13` (no `.venv`: use `..\rea-mcp-phase-10\.venv`, `PYTHONPATH=src`). The 15 corpus repos are pinned to reviewed commits in `bootstrap.py`;
  `knowledge_search` (read-only, SQLite FTS5 BM25) searches playbooks and reference Markdown (`REA_KNOWLEDGE_DIR`; the real index takes about 8 s to build); facts can name
  `binaries: [{name, sha256}]` (the analyst's own label) and fragment proofs keep the source path below the root, the whole-file hash and the lines (no source when the same
  text was shown from two places); `rea-mcp-report --episode E --out DIR` writes a Markdown report plus an `evidence/` folder (owner-only; a command, not a tool). Journals written
  before Phase 13 still load and verify. Owed: OWED row 11 (the agent-run report matching a key; a hand-made one for `crackme-01` exists in `rea-data\reports\phase13-handmade`, kept out of the repo because it holds the answer).
  Measured on ym-dell: `pytest` 1696 passed, 0 failed, 61 skipped; `mypy --strict` clean (148 files, both platforms). CI green on `7ae1bb8` (all four jobs).
- **Phase 14 (agent ergonomics, branch `phase-14` from `phase-13-provisional`; built 2026-12-22/23 on ym-dell; approved by Yazeed 2026-12-23, tag `phase-14-provisional`, PR #7 against `phase-13` stays open and unmerged; unmeasured under Plan D):** plan
  `docs/plans/rea-mcp-phases-11-15-plan-2026-12-17.md` section 7. Worktree `C:\Users\yazz9\workspace\rea-mcp-phase-14` (no `.venv`, as in Phase 13). Yazeed's Q9 (2026-12-22):
  `tools/list` at most 3,000 tokens by `estimate_tokens` (about 9,000 characters). 14.1 built: before = 50,955 characters, 16,985 tokens, 28 input-refusal tests
  (`scripts/measure_schema.py`). Benchmark runs cannot defer the tool definitions (no ToolSearch under the bench's flags); ordinary Claude Code can
  (`docs/proof/phase-14/14-1-tool-loading.log`).
  14.2 built: 7,770 characters, 2,590 tokens (`core/schemas.py`: capability and argument names up front; `rea_capabilities` with a `capability`, or a refused call,
  gives the full `args_schema`). 14.3 built: `structuredContent` is the whole result, never a part of it, because Claude Code shows the model that instead of the
  text (`docs/proof/phase-14/14-3-what-the-model-sees.log`); with the small `outputSchema` the total is 8,274 characters, 2,758 tokens.
  14.4 built: progress (`core/progress.py`) and cancel. The SDK repeats a real client's cancel, which cut the clean-up off; `_run_call` in `server.py` now gives
  each call its own task. Passed 2026-12-22/23 on ym-dell with the real VM (4 tests, `docs/proof/phase-14/14-4-vm.log`) and with real containers (25 tests, plus the
  31 of Phases 9-11, `docs/proof/phase-14/14-4-containers.log`). The real-container tests do not tell the old code from the new: the old code left no container
  in 30 cancels on real Podman either. Only `tests/test_phase14_cancel.py` (stand-in Podman) fails without the fixes. Podman needs the Windows
  hypervisor on and the VirtualBox VM needs it off: check `HypervisorPresent` before using either (`docs/vm-setup.md` section 1).
  14.5: two reviews; their findings fixed test-first (`core/cleanup.py`: clean-up that a second cancel cannot cut off). Proof: `docs/proof/phase-14/PROOF.md`.
  Measured on ym-dell: `pytest` 1940 passed, 0 failed, 88 skipped; all 57 real-container tests passed on the final code; `mypy --strict` clean (158 files, both
  platforms). All 19 tests of the VM group passed on the final code (`docs/proof/phase-14/14-5-vm.log`). Owed: OWED row 12.
- **OWED.md (`bench/OWED.md`, 2026-12-22): 19 owed, 0 settled.** Rows 1-16 are the original set, 17 (Phase 10 triage tier),
  18 (Phase 11 `rea-mcp` agent sets `REA_EXTRACT_DIR`) and 19 (Phase 12 debugger parts no live test ran) were added by their phases.
- **What `master` contains (checked 2026-12-18, `docs/notes/master-phase9-merge-2026-12-18.md`):** PR #2 (Phase 9) was merged
  on GitHub by Yazeed's account on 2026-12-17 (`f3ca767`), and it carried Phase 8 with it (PR #1 shows merged too). So
  `master` has the unapproved, unmeasured Phase 8 benchmark and the unmeasured Phase 9, which is against the Plan D rule
  "Phase branches stay unmerged to master until measured". Phases 10, 11 and 12 are not on `master`. Whether the rule is
  waived or the merge was a mistake is **Yazeed's call, still open**; do not merge anything else until he says.
- Side project spun out of this one: using rea-mcp to reverse-engineer SelfCAD led to a decision to recreate
  its AI Image-to-3D feature as an independent, model-agnostic app — that became **modelsmith**
  (`C:\Users\yazz9\workspace\modelsmith`, separate repo, its own CLAUDE.md/README). Don't conflate the two:
  rea-mcp is the reverse-engineering tool; modelsmith is the thing partly discovered *with* it.

## Known gaps / open questions
- `yamal`: an older rea-mcp folder is there, not installed. What is in it, and whether it is still needed, is unknown.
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
