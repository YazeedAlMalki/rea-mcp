# rea-mcp: Phases 8–15, roadmap and how to verify each (2026-12-05)

Companion to `claude/rea-mcp-roadmap-2026-12-05.md`. That doc stays the source for the standing rules (Rule 1: always the safest option; Rule 2: approved free tools only), the approved tool list and decisions D1–D5. This doc adds what each phase must deliver and how its "done" is proven.

## Starting point (checked 2026-12-05)
- **Phase 7 is done:** merged into `master` at `a3afb4d`. CI is green on ubuntu-latest and windows-latest × Python 3.12/3.13. `rea-mcp-doctor --sandbox` passes on ym-dell. IDA tests are marked `frozen_ida` and left out of CI.
- **Test baseline:** 335 tests in the default run, plus 8 frozen IDA tests.
- **Phase 8:** not started. No `bench/` folder yet.
- **Score:** ~62 (Phase 7 target).
- **Approved since the roadmap:** UPX for the packed/obfuscated benchmark tier. Baselines: record only the plain-Claude-Code shell baseline in Phase 8; record GhidraMCP-alone and rea-mcp after Phase 9.

## The gate every phase passes
A phase is done only when all three layers pass. Claude Code building it is not enough on its own, because then the work grades itself.

### Layer A: proof packet (Claude Code hands this to you)
1. Link to the CI run for the phase's last commit, with all jobs green.
2. Test count before → after, and the list of new tests.
3. Output of each "Verify" command for the phase, pasted in full.
4. Benchmark results table (from Phase 9 on), compared with the previous phase.
5. Any new tool or dependency, with its approval. Anything not on the approved list needs your sign-off first.
6. What it could not do, stated plainly.

### Layer B: independent check (a fresh Claude Code session)
Open a new session that did not build the phase, paste the verification prompt at the end of this doc, and let it run the checks. It reports pass/fail per line with evidence and must not change code.

### Layer C: your 5-minute check
- Open the CI link: every job is green, and the "skipped" count did not jump.
- Read the "could not do" list in the proof packet.
- Do the one hands-on check listed under the phase ("You check").
- Approve, or send back.

### Checks that apply to every phase (G1–G9)
| # | Check | How it is proven |
|---|---|---|
| G1 | CI green on all jobs | CI link for the phase's last commit |
| G2 | Test count only goes up | `python -m pytest --co -q \| tail -1` before vs after |
| G3 | No tests deleted or quietly disabled | `git diff phase-<N-1>..HEAD -- tests bench \| grep -E '^-\s*def test_\|skip\|xfail\|deselect\|frozen'`: every hit is explained in CHANGELOG |
| G4 | Approved tools only | Diff of `requirements-dev.lock`, the sandbox image file and `.github/workflows/`: every new name is on the approved list |
| G5 | Off by default | On a fresh config, `rea_capabilities` shows every new mutating or privileged capability as disabled |
| G6 | Server never parses a target (from Phase 9) | Test using a Python audit hook (`sys.addaudithook`, built in) on the server process: the target file is never opened outside the sandbox |
| G7 | Benchmark holds or rises (from Phase 9) | `bench` run, 3 runs per task, same pinned model. **Holds** = median solve rate drops by no more than 1 task and false-claim rate does not rise. (The tolerance is a default; change it if you want it stricter.) |
| G8 | Answer keys untouched (from Phase 9) | `git diff phase-8..HEAD -- bench/answers bench/checkers` is empty, unless you approved new tasks |
| G9 | Records updated | CHANGELOG entry, CLAUDE.md "State" section, git tag `phase-<N>` on the approved commit |

The first step of Phase 8 is to tag `a3afb4d` as `phase-7`, so later diffs have a fixed starting point.

---

## Phase 8: Benchmark harness (medium) → ~63.5
**Build**
- `bench/` with ~30 tasks across 4 tiers (~7–8 each): crackmes, crypto-routine ID, real-app questions (one Electron, one .NET), packed/obfuscated (UPX).
- Binaries are compiled from fresh source with the approved compilers, then stripped. No real malware.
- The task sources and answer keys are kept where the agent under test cannot reach them. The runner copies only the binary into a clean temp folder for each run.
- Deterministic checkers (flag, key, function address, algorithm name).
- Metrics: solve rate, tokens, wall time, false-claim rate.
- One command: `python -m bench run --agent shell --runs 3`. It writes `bench/results/<date>-<agent>.md` and `.json`, recording the model ID, commit and tool versions.
- Record the shell baseline only (your decision).

**Done when:** one command runs the whole suite, and the shell baseline is committed.

**Verify**
- **Checker self-test:** each checker accepts the right answer and rejects at least 2 wrong ones (`pytest bench/tests`).
- **Leak test:** run the agent on every task with the binary replaced by an empty file. The solve rate must be about 0. If it solves tasks without the binary, answers are leaking.
- **Isolation:** the run folder holds only the binary, and the agent's transcript never mentions the source or answer-key paths.
- **Rebuild check:** building the binaries twice gives the recorded hashes.
- **Stripped:** LIEF shows no symbol names. Plain `strings` output does not contain the answer, except in tiers where finding it that way is the point.
- **Useful spread:** the shell baseline lands roughly between 20% and 60%. Near 0% or 100% means the tasks can't show improvement.

**You check:** open the results table and confirm it shows 30 tasks, 3 runs, the model ID and the commit.

**Red flags:** tasks edited after the baseline was seen; an answer stored next to its binary.

---

## Phase 9: Headless Ghidra backend (large) → ~71
**Build**
- `adapters/ghidra_headless.py` on PyGhidra, inside the sandbox container. It talks to the server over a local pipe or socket only.
- Every read capability wired, including callgraph, basic_blocks, get/find_bytes, read_struct and stack_frame.
- Structural edits wired in MUTATE_SAFE.
- patch_bytes, patch_asm and save_database in the privileged tier: disabled by default, audited, and writing only to a copy.
- Batch mode for a whole folder (an app plus its DLLs).
- Record the GhidraMCP-alone and rea-mcp baselines.

**Done when:** every capability except the Phase 12 ones (debugger_control, write_memory) is enabled on ym-dell with only Ghidra installed; contract tests run against real headless Ghidra in CI; the hash check passes; all three baselines are recorded; rea-mcp ≥ the shell baseline.

**Verify**
- `rea_capabilities` on a Ghidra-only ym-dell shows all declared capabilities except debugger_control and write_memory as enabled, and the privileged ones as "disabled until allow-listed". The README table test still passes.
- **Contract tests really ran:** the CI log shows Ghidra installed with a pinned version and checksum, and the contract job reports **0 skipped**. A test that skips when Ghidra is missing is green but tests nothing.
- **Originals untouched:** patch_bytes on a sample leaves the original's SHA-256 unchanged before and after, and only the copy differs.
- **Off by default:** patch_bytes without an allow-list is refused and writes an audit entry.
- **No network:** a test inside the container tries an outbound connection, and it fails.
- G6 audit-hook test passes.
- **Batch:** one call analyses a folder with an EXE and 3 DLLs.

**You check:** with the Ghidra GUI closed, ask Claude to decompile `main` of a benchmark binary.

---

## Phase 10: Triage layer (medium) → ~74
**Build:** `file_identify` (Detect It Easy), `pe_elf_info` (LIEF), `entropy_map`, `capa_scan`, `floss_strings`, `yara_scan` (operator rules folder, read-only), `signature_match` (Ghidra FunctionID). All run in the sandbox, with tools baked into the image and pinned by version and checksum. Add the "first 5 minutes on an unknown file" playbook.

**Done when:** each capability works on Windows with no disassembler open; a test proves nothing runs outside the sandbox; the triage benchmark tier improves.

**Verify**
- One fixture test per capability, run on windows-latest.
- G6 audit-hook test covers all 7.
- The image file pins each tool's version and checksum, and the image itself is pinned by digest. No tool is downloaded at run time.
- A write into the YARA rules folder from inside the sandbox fails.
- The packed tier's median solve rate is higher than in Phase 9.
- The new playbook shows in the prompt list.

**You check:** run `file_identify` on a UPX-packed benchmark binary and confirm it says UPX.

---

## Phase 11: Managed and scripted targets (large) → ~78
**Build (order per D1):**
- Electron/JS: `@electron/asar` extract, Prettier, source maps.
- .NET: `ilspycmd`.
- JVM/Android: jadx, Apktool.
- WASM: WABT.

Everything is sandboxed, read-only and limited to `REA_ALLOWED_ROOTS`, with outputs hashed.

**Done when:** the Electron and .NET benchmark tasks pass, and at least one open SelfCAD schema gap is closed with ledger evidence.

**Verify**
- **JS never runs:** a planted JS file that would create a marker file if executed is extracted and formatted, and the marker file never appears.
- **Zip-slip canary:** an asar/APK whose entries try to write outside the scratch folder (`../`) lands only in scratch.
- A file outside `REA_ALLOWED_ROOTS` is refused.
- One fixture test each for .NET, JVM, Android and WASM.
- The Electron and .NET tasks pass in at least 2 of 3 runs.

**You check:** look in the ledger for the new SelfCAD fact and its evidence link.

---

## Phase 12: Dynamic analysis (large) → ~83.5
**Prerequisite (you):** check ym-dell's Windows edition. Pro means Hyper-V; Home means VirtualBox base package. Enabling either needs admin rights.

**Build:** debugger_control and write_memory, backed by x64dbg, cdb and Frida inside the disposable VM from D4. The server reaches the VM over a host-only link. Reads are query tier; writes and resumes are privileged and off by default. A snapshot revert happens before every session.

**Done when:** a benchmark task that needs a runtime value is solved end-to-end, and a test proves the VM has no outbound network.

**Verify**
- **Offline:** from inside the VM, connections to the internet and to the host fail, except the debugger port.
- **Doctor refuses:** with a network adapter attached, the doctor fails and nothing enables.
- **Snapshot:** a marker file written in session 1 is gone in session 2.
- **Off by default:** a write or resume without an allow-list is refused and audited.
- **Host clean:** the host's process list during a session never shows the target.
- The runtime-value task is solved in at least 2 of 3 runs.

**You check:** in the Hyper-V or VirtualBox settings, the VM's network shows "Not connected" and no shared folders or clipboard are enabled.

---

## Phase 13: Knowledge and evidence (medium) → ~86.5
**Build:** a curated corpus from established sources, each repo pinned to a reviewed commit, with the clean-clone rules kept. Search on SQLite FTS5 with BM25. Ledger facts linked across binaries, and ledger export to a Markdown report.

**Done when:** search returns a relevant playbook in the top 3 for 20 of 20 test queries, and the report export reproduces a full benchmark task's findings.

**Verify**
- The 20 queries and their expected documents are written and committed **before** search is built, so the test can't be fitted afterwards.
- Every corpus repo is pinned by commit SHA in config.
- The clean-clone tests pass: no `.git`, symlinks or non-Markdown files.
- No new search or embedding libraries appear in the lock file.
- The exported report for one benchmark task matches its answer key.
- A cross-binary test: one fact links an EXE and a DLL.

**You check:** open one exported report and confirm its evidence links open.

---

## Phase 14: Agent ergonomics (medium) → ~90
**Build:** up-front schemas cut from ~10k to ≤3k tokens, with per-capability schemas fetched on demand. `structuredContent` + `outputSchema`. Progress notifications and cancel, where cancel also kills the sandbox job.

**Done when:** tokens per solved task drop by ≥30%, and the solve rate holds (G7).

**Verify**
- Schema size is measured with the same script before and after, and is ≤3k.
- Every existing invalid-argument test still passes, and their count did not drop. This shows validation is as strict as before.
- Cancelling a running job leaves no container behind (`podman ps -a` lists none from that job; an open database keeps its own
  until it is closed, by design: gap N23).
- The benchmark tokens-per-solve figure is ≥30% lower than Phase 13's.

**You check:** in the benchmark table, compare tokens per solve with Phase 13.

---

## Phase 15: Proof, hardening, release (medium) → ~96
**Build:** the final benchmark against all baselines, published in the README with the command to reproduce it. Hypothesis fuzzing of the router, models and parsers in CI. securitymaxxing audit + threat model, and a secrets scan. PyPI release via trusted publishing, a signed tag and a changelog. Windows one-command install.

**Done when:** a fresh Windows machine goes from zero to a solved benchmark task using only the README.

**Verify**
- **D1 bar:** rea-mcp's median solve rate is at least GhidraMCP-alone's + 15 points, with no rise in false-claim rate.
- The fuzz job runs in CI with no failures.
- The audit and threat-model reports are committed, with 0 open high findings.
- The secrets scan over the full git history is clean.
- PyPI uses trusted publishing, with no PyPI token stored in repo secrets.
- `git tag -v` verifies the release tag.
- **Clean-machine install:** on `yamal` or a fresh Windows VM, following only the README, one benchmark task is solved.
- **Reproduction:** a fresh session runs the published command and gets results within the G7 tolerance.

**You check:** run the README install steps yourself on the clean machine.

---

## Who does what
| Who | Each phase |
|---|---|
| You | Approve start and finish; sign off any new tool; admin installs (Ghidra, Podman machine, VM); the 5-minute check |
| Claude Code (builder) | Build test-first; run tests and benchmark; produce the proof packet; tag `phase-N` after your approval |
| Fresh Claude Code session (verifier) | Run the verification prompt; report pass/fail; change nothing |

## Verification prompt (paste into a fresh Claude Code session)
> You are verifying, not building. Do not edit, commit or push anything. Read CLAUDE.md and `claude/rea-mcp-phases-8-15-verification-2026-12-05.md` from the REA MCP claude.ai project. Verify Phase <N> only. For every gate item G1–G9 that applies, and every item under Phase <N> "Verify", run the check yourself and report one line each: PASS / FAIL / COULD NOT RUN, with the command and its key output. Treat a skipped test as not run. Compare against tag `phase-<N-1>`. If you run as root, `test_on_windows_the_runner_insists_on_a_rootless_local_machine` fails because the root check fires first; that is expected, so note it and rely on CI for that test. End with a one-line verdict: ready for approval, or not, and why.

## Kickoff prompt for Claude Code (Phase 8)
> Read CLAUDE.md and `claude/rea-mcp-phases-8-15-verification-2026-12-05.md` (REA MCP claude.ai project; I'll paste it if you can't reach it). First tag `a3afb4d` as `phase-7`. Then do Phase 8 only. Respect every binding decision in CLAUDE.md and both standing rules in `claude/rea-mcp-roadmap-2026-12-05.md`; UPX is approved for the packed tier; ask me before any other new tool or dependency, or anything needing admin. Work test-first. Keep task sources and answer keys out of the agent's reach during runs. Record only the shell baseline. Stop when the Phase 8 "Done when" is met, and hand me the proof packet (Layer A) including the output of every Phase 8 "Verify" check. Do not start Phase 9.
