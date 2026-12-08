# Phase 8 proof packet: shell baseline (2026-12-08)

**Status: the baseline does not pass.** The spread check fails (median solve rate 96.7%, required 20-60%) and one run
is still contaminated. This packet records what was measured; it is not a frozen baseline. Task ids and counts only; no
answers.

## 1. Commits
- Branch `phase-8`, from the `phase-7` tag (commit `a3afb4d`) to `8d8ae2e` (51 commits). The 7 rebuilt task binaries from
  recalibration 1 are in the working tree, not in these commits (see section 8).

## 2. Tests and CI
- CI on `8d8ae2e` (the last code commit; the commit after it only edits this file): ubuntu and windows x Python
  3.12 and 3.13, all four green: https://github.com/YazeedAlMalki/rea-mcp/actions/runs/48006061122
  (the run before it, on `af11abd`, is `.../runs/48002805057`, also green).
- Windows (3.12): 758 passed, 5 skipped, 8 deselected. The 5 skips: `REA_BENCH_PRIVATE` not set
  (`test_bench_private.py:437`); permission bits are not meaningful on Windows (`test_bench_workdir.py:263`); needs a
  POSIX path (`test_bench_workdir.py:274`); podman not installed on the runner (`test_phase2.py:925`); no `O_NOFOLLOW`
  on Windows (`test_windows_portability.py:148`).
- ym-dell (Windows 11, `REA_BENCH_PRIVATE` unset, as in CI): 752 passed, 11 skipped, 8 deselected on `8d8ae2e`
  (748 passed on `af11abd`); `mypy src tests scripts bench`: no issues in 76 files. The skips are the four Windows
  skips above that also apply here, and 7 that need symlink rights (Developer Mode is off here; the runner has them).

## 3. Task set
- `validate --complete`: `OK (30 tasks)` (working tree).
- `selftest`: 153 checks, 0 failed, including the leak scans of the public tree, git history, task binaries and the
  results folder (working tree, 2026-12-08).
- `rebuild`: 30 of 30 byte-identical on 2026-12-06. Not re-run today.

## 4. Pilot and isolation
- Model `claude-sonnet-5-5`, sign-in `subscription`. Pilot runs (`pilot-2026-12`, `pilot2-2026-12`; 3 tasks x 1 each) cost $0.02-$0.21 per run.
- Init events of the baseline runs: only the tools `Bash, Read, Write, Edit, Glob, Grep`; no MCP servers.
- Live isolation probes (`probe2..5`, `probe-profile`; verdicts below are for the last two): Bash is not confined on native Windows, so the runner reads
  every Bash command and marks a run `contaminated` when it names a place outside the run. `probe5-2026-12` was
  marked contaminated; `probe-profile-2026-12` checked the per-run profile, the `/tmp` deny and `ilspycmd` on PATH.
- Known limit: isolation is detection, not a wall; a path built in pieces at run time is not seen.

## 5. Baseline runs
Run ids `baseline-2026-12` (90 runs, 30 tasks x 3) and `baseline-2026-12-redo` (15 runs).

| Run id | Records | Solved | False claims | Contaminated | Cost |
|---|---|---|---|---|---|
| `baseline-2026-12` | 90 | 71 | 3 | 16 | $8.63 |
| `baseline-2026-12-redo` | 15 | 15 | 0 | 0 | $1.35 |

The 16 contaminated runs of the first run were caught by the runner's outside-the-run check on Bash commands. After
the first run the harness gave each run its own home, app-data and Temp folders, denied Bash commands that name
`/tmp` (Git Bash maps it to the shared Temp folder; 46 of the 90 baseline runs used it), and told the agent to keep
scratch files in its work folder. The 15 re-runs cover every
contaminated run except one run of a task that was rebuilt after the baseline (see section 8). They ran with the
`ilspycmd-11.2.0.10050` tools folder on PATH (`sha256:eb209f7650c72197`). The remaining one belongs to a task rebuilt after the
baseline, so its old runs do not match the current binary.

`python -m rea_bench report results/baseline-2026-12 --fill results/baseline-2026-12-redo`:
- Solved per run: 28, 29, 29. Median solve rate 96.7%.
- By tier: crackme 100%, crypto_id 87.5%, packed 100%, real_app 100%.
- False claims per run: 1, 1, 1.
- Contaminated runs: 1. Report says `INCOMPLETE`, exits with code 2, and does not print `SPREAD OK`.
- Total cost $8.49 on the report's records; $9.98 with the discarded contaminated runs counted.

## 6. Spread
Required: median solve rate 20-60%. Measured: 96.7%. The baseline is far too easy. Even with the recalibration-1
binaries swapped in for the 7 rebuilt tasks (their `recal1-trial-a` runs), the median is 28 of 30 (93.3%) with 0
contaminated.

## 7. Spend
This session: $1.35 (the 15 re-runs). Earlier: baseline $8.63, pilots and probes under $1, `recal1-trial-a` $3.85.

## 8. Recalibrations
- Recalibration 1: 7 tasks rebuilt after the baseline (`crackme-08`, `crackme-09`, `crackme-10`, `crypto-06`,
  `crypto-07`, `packed-04`, `packed-06`) because the shell baseline solved them 3 of 3. Trial `recal1-trial-a`
  (21 runs, $3.85): 18 solved, 3 false claims. Still too easy. Not committed.
- One recalibration of the two allowed is used; the second is not used.

## 9. Not done / not verified
- No baseline that passes the spread check, so no frozen baseline.
- One run (of a task rebuilt after the baseline) is still contaminated in `baseline-2026-12`.
- The other 74 clean first-run records came from the earlier harness, in which a package installed by one run could
  reach later runs. Only the contaminated runs were redone, as decided.
- `rebuild` not re-run on 2026-12-08. Podman sandbox tests are skipped in CI.
- Code review (two reviewers, whole branch) found limits that are not fixed:
  - A summary does not record the task binary hashes, so a report pairs old runs with whatever binaries the cards
    name now. That is why the rebuilt tasks cannot be mixed in.
  - `report --fill` checks sign-in mode, model and duplicate cells. It does not check the tools folder: the first
    run recorded none, and the re-runs had the .NET decompiler on PATH (shown in the report output). Whether the
    first run had it installed globally is not recorded.
  - `holds` does not accept `--fill`, so a filled baseline cannot be compared yet.
  - The Bash outside-the-run check misses `$HOMEDRIVE`/`$SYSTEMDRIVE` spellings and drive-less backslash paths;
    `/tmp` is denied by a rule but not detected after the fact.
  - The spend cap is per run id, not across run ids.
- History note: the first version of this file (commit `94fee13`, pushed) named per-task outcomes and two packages; the
  next commit removed them. They are still in git history on `origin/phase-8`.
- The pilot, probe and `recal1-trial-a` results folders are named here but are not committed.
