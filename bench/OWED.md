# Owed checks (Plan D)

Under Plan D (Yazeed, 2026-12-16; see `CLAUDE.md`, Decisions), Phases 9-15 are built before the benchmark is
measured. Every check below needs an agent run, so none of them has passed. Each one is **owed**. A phase's proof
packet lists the items it added here. Nothing here may be reported as passed until a measured run shows it.

Source of the checks: `claude/rea-mcp-phases-8-15-verification-2026-12-05.md` (claude.ai project), gate G7 and each
phase's "Verify" and "Done when".

Rules while anything is owed:
- No `rea_bench run` until Yazeed asks.
- No PyPI release and no published results until this file is empty (Phase 15 does the hardening only).
- Phase branches stay unmerged to `master` until measured.
- Measure on the frozen benchmark: tag `bench-freeze`, plus `bench/FREEZE.md` for the private store.
- Plan: measure the shell baseline, GhidraMCP alone and the final build, all on the same pinned model
  (`claude-sonnet-5-5`, 3 runs per task). Per-phase rows are settled from those runs where they can be; use the
  `phase-N-provisional` tags only to trace a bad result back to a phase.

When an item is measured: record the run id and the result in its row, then move it to "Settled" with the date.

## Owed

| # | Phase | Check | What settles it | Status |
|---|---|---|---|---|
| 1 | 8 | Shell baseline: `report` prints `SPREAD OK` (median solve rate 20-60%) | Finish `baseline-2026-12b` (35/90 done). Re-run its 5 contaminated runs as `baseline-2026-12b-redo` (`--cells`), then `report results\baseline-2026-12b --fill results\baseline-2026-12b-redo`. Needs Yazeed's spend cap, a fresh sign-in file, and his call on whether `b575438` counts as a third recalibration. | owed |
| 2 | 8 | Leak test as the verification doc words it: run the agent on every task with the binary replaced by an empty file; solve rate about 0 | An agent run (30 tasks). The Phase 8 plan covered this with static scans (`selftest`) and the transcript canary, which pass; the agent run itself was never done. Yazeed may accept the static scans instead. | owed |
| 3 | 8 | Phase 8 close: commit the summary, finish `PROOF.md`, Layer B; Layer C ("You check": results table shows 30 tasks, 3 runs, model id, commit) and the `phase-8` tag are Yazeed's | After items 1-2 | owed |
| 4 | 9-15 | G7 for each phase: median solve rate drops by no more than 1 task and false-claim rate does not rise, vs the previous phase | The final-build run vs the shell baseline; a phase's own row only if a result needs tracing | owed |
| 5 | 9 | GhidraMCP-alone baseline on the 30 tasks | Full run (3 x 30) with `--agent ghidramcp --server <bridge_mcp_ghidra.py>` (built in Phase 9, tested with a fake claude only). Needs the Ghidra GUI open with GhidraMCP 2.0, and each task's binary open in a CodeBrowser before its runs (GhidraMCP cannot open a file itself); how to do that for 90 runs is decided at measuring time. Spend cap: Yazeed's | owed |
| 6 | 9 | rea-mcp baseline on the 30 tasks | Full run (3 x 30) with `--agent rea-mcp` (built in Phase 9, tested with a fake claude only). Start with a one-task pilot: a run whose server did not start is `contaminated`, so that is where a real `claude -p` would show it. The agent's server sees only the run's work folder, keeps its ledger in the run's temp folder, has headless Ghidra on, edits auto-approved, privileged capabilities off, and no knowledge corpus. Spend cap: Yazeed's | owed |
| 7 | 9 | rea-mcp >= shell baseline | Items 1 and 6 | owed |
| 8 | 10 | Packed tier: median solve rate higher than in Phase 9 | Measured run on the packed tier | owed |
| 9 | 11 | Electron and .NET benchmark tasks pass in at least 2 of 3 runs. All six count (Yazeed, 2026-12-17): `dotnet-01`, `dotnet-02`, `dotnet-03`, `electron-01`, `electron-02`, `electron-03` | Measured run on the real-app tier. Read a failure in context: four of the six check inside a native custom-VM helper that the Phase 11 tools do not unpack (gap N6), so a miss there is not by itself a managed-target failure | owed |
| 10 | 12 | The runtime-value task (`dynamic-01`) is solved end-to-end in at least 2 of 3 runs | Measured run with `--agent rea-mcp` on `dynamic-01` only (`--tasks dynamic-01`, 3 runs). Only this task's server gets the debugger (allow-list `debugger_control,write_memory`, `REA_VM_NAME`, audit log in the run's temp folder); it needs the VM `rea-vm` and the host in the state `docs/vm-setup.md` describes (Windows hypervisor off). The task is reported alone: it is not in the spread rule or the G7 median, so a shell or GhidraMCP baseline run need not include it. The scripted version of the path passes in the VM without an agent (`test_the_runtime_value_is_recovered_through_the_tools`); the agent solve is what is owed | owed |
| 11 | 13 | The exported ledger report for one benchmark task matches its answer key (the report reproduces a full task's findings) | A solved agent run whose ledger is exported | owed (a hand-made report for `crackme-01` exists, see `docs/proof/phase-13/PROOF.md`; it does not count) |
| 12 | 14 | Tokens per solved task at least 30% lower than Phase 13, solve rate holds (G7) | Measured runs before and after the schema change, compared by the `Tokens per solved task` line of `report`. The same runs confirm that the tool definitions are sent up front: a signed-out start with the benchmark's flags shows no ToolSearch, so they cannot be deferred (`docs/proof/phase-14/14-1-tool-loading.log`) | owed |
| 13 | 15 | D1 bar: rea-mcp median solve rate >= GhidraMCP-alone + 15 points, no rise in false-claim rate | Items 5 and the final-build run | owed |
| 14 | 15 | Clean-machine install: on `yamal` (Ubuntu, in a new account), following only the README, one benchmark task is solved | An agent run on the clean machine | owed |
| 15 | 15 | Reproduction: a fresh session runs the published command and gets results within the G7 tolerance | A second full run | owed |
| 16 | 15 | Final benchmark table published in the README, PyPI release | Blocked by Plan D until every other row is settled | owed |
| 17 | 10 | Triage tier: solve rate improves over Phase 9 | Measured run. The frozen benchmark has no tier named triage (its tiers are crackme, crypto, packed and real_app), so which tasks count is Yazeed's call at measuring time; row 8 (packed) is the closest | owed |
| 18 | 11 | The `rea-mcp` bench agent now sets `REA_EXTRACT_DIR` (inside its work folder), so the Phase 11 tools are in play whenever the `rea-mcp` baseline (rows 6-7) is measured; compare it with the Phase 10 build only through the final-build run | The measured `rea-mcp` baseline run; a task that used `app_extract` shows it in its transcript | owed |
| 19 | 12 | Parts of the debugger that no live test has run in the VM: Frida (`engine=frida`: spawn, resume, `debug_trace` on a live process), cdb stepping (`step_into`, `step_over`, `run_to`), and `write_memory` on a live target (the live test only proves it is refused without the allow-list). The cdb path that `dynamic-01` needs (start, breakpoint, continue, registers, memory) did run live. | A session in the VM that uses each one on a small target, or the `dynamic-01` agent runs (row 10) if the agent uses them. The unit tests drive the guest agent with fakes, so they prove the protocol and the refusals, not the real tools. Also owed with it: the evaluation Windows in `rea-vm` shows "license is expired" and powers itself off after one hour, so a session near an hour is lost; the VM needs rebuilding at the end of the 90-day evaluation (`docs/vm-setup.md`) | owed |
| 20 | 15 | Clean Windows install: on a Windows 11 computer that never had rea-mcp or its tools, following only the README, `rea-mcp-doctor --sandbox` says HEALTHY and `open_database` works | The same steps as Task 15.6, done by hand on such a computer; no agent run. `yamal` was planned for it, but runs Ubuntu (Yazeed, 2026-12-23). Until then only `ym-dell`, which had the tools already, has done the full setup on Windows | owed |

## Settled

(none yet)
