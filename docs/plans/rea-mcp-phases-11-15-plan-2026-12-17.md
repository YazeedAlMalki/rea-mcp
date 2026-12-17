# rea-mcp Phases 11–15 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. One phase per session. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Finish Phases 11–15: managed targets, dynamic analysis, knowledge and evidence, agent ergonomics, proof and release.

**Architecture:** New backends follow the Phase 10 triage pattern: the server checks the path, a throwaway locked-down container (or the offline VM) reads the target, and the server treats the reply as untrusted. Existing source, ledger and registry code is extended, not replaced.

**Tech Stack:** Python 3.12+, `mcp` 2.3.0, Pydantic, Podman, the approved tools, plus the new ones listed under Decisions (none added without Yazeed's yes).

**Use:** this is the cross-phase plan. Each phase is expanded into test-first steps in `docs/plans/` and approved before it is built (Plan D).

**Spec:** `claude/rea-mcp-phases-8-15-verification-2026-12-05.md` and `claude/rea-mcp-roadmap-2026-12-05.md`. Where this plan and the spec disagree, the difference is listed as a gap; ask before building it.

---

## 0. Summary (checked 2026-12-17)

- **Start point:** branch `phase-11` from tag `phase-10-provisional` (`1c9ae02`).
- **Phases 9 and 10:** built, tagged, CI green, unmeasured. **Phases 11–15: not started.** Some foundations exist (section 1).
- **Phases 11–14 can only end as `provisional`.** Each has a check that needs a benchmark run (`bench/OWED.md`).
- **Phase 15 cannot finish under Plan D as it stands.** No release until `OWED.md` is empty, so the benchmark runs have to happen first.
- **None of the recent work is in use yet.** The server on your laptop predates Phase 9's features and its ledger is empty.

**Verified on the code at `1c9ae02`**

| Check | Result |
|---|---|
| CI on `phase-10` and `phase-10-provisional` | green |
| `pytest` on Linux as root | 916 passed, 37 skipped, 8 deselected, 1 failed (the known root-only test) |
| Frozen benchmark vs `bench-freeze` | unchanged |
| Up-front tool schemas | 42,258 characters (14,086 by `estimate_tokens`) |
| `source_outline` on `.xml .smali .wat .json` | refused |
| `source_outline` on a 3.6 MB `.js` | refused (cap 2 MiB) |
| File outside `REA_ALLOWED_ROOTS` | refused |
| Built wheel contains the Containerfile | **no** |

**Verified on ym-dell**

| Check | Result |
|---|---|
| Windows edition | **11 Home** (build 26300): Phase 12 uses VirtualBox |
| RAM / free disk on C: | 32 GB / 107 GB |
| Windows hypervisor running | yes (Podman needs it) |
| VirtualBox, cdb, x64dbg | not installed / not on PATH |
| LDPlayer | installed |
| Running `rea` server | older code: no triage tools, headless Ghidra off |
| Ledger | no files, 0 events |
| Knowledge corpus | 15 repos, 4,058 `.md` files, no links, `.git` or other file types |
| Main checkout | on `phase-9`; Phase 10 is in the `rea-mcp-phase-10` worktree |

## 1. Status of every spec step

✅ done · ◐ foundation only · ✗ not started · ⏳ owed (needs a benchmark run)

### Phase 11
| Step | Status | Evidence | Task |
|---|---|---|---|
| Electron/JS extract, Prettier, source maps | ✗ | no code | 11.4 |
| .NET `ilspycmd` | ✗ | only a benchmark tools folder | 11.5 |
| jadx, Apktool | ✗ | no code | 11.6 |
| WABT | ✗ | no code | 11.7 |
| Sandboxed, read-only, allowed roots, hashed | ◐ | `sandbox_locks`, root check, source hashes | 11.2–11.3 |
| Electron and .NET tasks pass (≥2 of 3) | ⏳ | OWED row 9 | 11.9 |
| One SelfCAD schema gap closed with ledger evidence | ✗ | ledger empty | 11.8 |
| JS-never-runs test | ✗ | | 11.4 |
| Zip-slip canary | ✗ | | 11.2, 11.4, 11.6 |
| Outside-root file refused | ◐ | works for source reads; no test for new tools | 11.3 |
| Fixture tests .NET, JVM, Android, WASM | ✗ | only Ghidra fixtures | 11.5–11.7 |
| You check: new ledger fact | ✗ | | 11.8 |

### Phase 12
| Step | Status | Evidence | Task |
|---|---|---|---|
| Prerequisite: Windows edition | ✅ | Home, so VirtualBox | — |
| `debugger_control`, `write_memory` | ◐ | names, argument models, privileged tier; no backend | 12.3–12.4 |
| x64dbg, cdb, Frida in a disposable VM | ✗ | no VM, no tools | 12.0–12.4 |
| Reads query tier; writes and resumes privileged | ◐ | tier system exists; no read-tier debug capability | 12.3 |
| Snapshot revert per session | ✗ | | 12.2 |
| Runtime-value task solved (≥2 of 3) | ⏳ ✗ | no such task exists | 12.6 |
| No outbound network; doctor refuses | ✗ | | 12.2 |
| Snapshot marker test; host process list clean | ✗ | | 12.5 |
| Unlisted write/resume refused and audited | ◐ | works for existing privileged tools | 12.4 |
| You check: VM settings | ✗ | | 12.2 |

### Phase 13
| Step | Status | Evidence | Task |
|---|---|---|---|
| Curated corpus, pinned commits | ✗ | clones latest; records but does not pin | 13.1 |
| Clean-clone rules | ✅ | tested in code; clean on ym-dell | keep |
| FTS5 + BM25 | ✗ | simple word-count ranking at `rea://search/` | 13.3 |
| Cross-binary facts | ✗ | facts have no binary field | 13.4 |
| Markdown report export | ✗ | | 13.5 |
| 20 queries committed first | ✗ | | 13.2 |
| 20/20 in top 3 | ✗ | | 13.3 |
| No new search libraries | ✅ | none in lock; keep it so | 13.3 |
| Report matches one task's key | ⏳ | OWED row 11 | 13.6 |
| EXE+DLL fact test | ✗ | | 13.4 |
| You check: links open | ✗ | | 13.5 |

### Phase 14
| Step | Status | Evidence | Task |
|---|---|---|---|
| Schemas ≤3k tokens, fetched on demand | ✗ | `rea_capabilities` takes no arguments | 14.2 |
| `structuredContent` + `outputSchema` | ✗ | | 14.3 |
| Progress notifications | ✗ | SDK supports it | 14.4 |
| Cancel kills the sandbox job | ◐ | worker removes its container on cancel; no end-to-end test | 14.4 |
| Same measuring script before/after | ✗ | no script | 14.1 |
| Invalid-argument tests intact | ◐ | tests exist; record the count | 14.1 |
| Tokens per solve −30% | ⏳ | OWED row 12 | 14.5 |

### Phase 15
| Step | Status | Evidence | Task |
|---|---|---|---|
| Final benchmark, README table | ⏳ | OWED rows 13, 16; shell baseline 35/90 | 15.7 |
| Hypothesis fuzzing in CI | ✗ | | 15.1 |
| Audit + threat model | ✗ | no reports | 15.2 |
| Secrets scan of full history | ✗ | | 15.2 |
| PyPI trusted publishing | ✗ | no release workflow | 15.5 |
| Signed tag | ✗ | current tags unsigned | 15.5 |
| Changelog | ◐ | three "Unreleased" sections | 15.5 |
| One-command Windows install | ✗ | many steps, 8 manual downloads | 15.3–15.4 |
| Clean-machine install | ⏳ ✗ | OWED row 14 | 15.6 |
| Reproduction run | ⏳ | OWED row 15 | 15.7 |
| D1 bar | ⏳ | OWED row 13 | 15.7 |

## 2. Gaps in the spec

**All phases**
- **X1.** OWED row 16 blocks the release until rows 1–15 and 17 are settled, and row 14 is a README install. That install cannot come from PyPI before release. Use a wheel built from a signed release-candidate tag.
- **X2.** No fresh-session (Layer B) record for Phases 9 and 10 in the repo.
- **X3.** New tools need sign-off (Rule 2). See Decisions.

**Phase 11**
- **N1.** The source reader refuses most of what the new tools emit (`.xml`, `.smali`, `.wat`, `.dcmp`, `.json`, `.html`).
- **N2.** 2 MiB cap. Minified bundles exceed it (SelfCAD's main script is 3.6 MB per the Nov 9 handover).
- **N3.** Sandboxes have no writable host folder. Extraction means the server writes attacker-named files, so zip-slip defence must be in the server too.
- **N4.** No capability names, output folder or size limits are specified.
- **N5.** SelfCAD is an unpacked folder, not an `.asar`. Both forms must work.
- **N6.** Four of the six real-app tasks (`dotnet-02/03`, `electron-02/03`) check the answer inside a native helper running a custom VM. Phase 11 tools do not address that, so "done when" may fail for unrelated reasons.
- **N7.** The bench `rea-mcp` agent sets no extraction folder, so the Phase 11 tools that write files would be off during measurement.
- **N8.** No SelfCAD gaps are recorded, and the laptop's ledger folder is empty. Declare gaps before closing one.

**Phase 12**
- **N9.** The spec contradicts itself: "host-only link" is a network adapter, but the doctor must fail when one is attached and you check for "Not connected".
- **N10.** No guest Windows licence or ISO is mentioned.
- **N11.** VirtualBox will run on top of the Windows hypervisor here: slower, and no nested virtualisation. LDPlayer may conflict. 107 GB must hold the VM and snapshots.
- **N12.** Only two debug capabilities exist, both privileged. Reads need their own names. Launching a target executes it, so it is privileged.
- **N13.** x64dbg is a GUI debugger. I found remote control only through a third-party plugin; confirm in 12.0.
- **N14.** No benchmark task needs a runtime value, the set is frozen, and the `rea-mcp` bench agent keeps privileged tools off.

**Phase 13**
- **N15.** Replacing sources conflicts with the binding rule "exactly 3,842 docs from the 15 repos". Today's count is 4,058 because nothing is pinned.
- **N16.** "Relevant playbook": there are only 6 built-in playbooks, so top 3 of 6 proves little.
- **N17.** Search exists only as a resource. The bench agent has no tool that reads resources and no `REA_KNOWLEDGE_DIR`, so Phase 13 cannot be measured.
- **N18.** A ledger proof stores a hash and a file basename, not a path or text. "Evidence links open" cannot work yet.
- **N19.** CI has no corpus.

**Phase 14**
- **N20.** Claude Code defers MCP tool definitions by default ([tool search](https://code.claude.com/docs/en/agent-sdk/tool-search)). Smaller schemas may save little there. Whether the bench runs defer them is untested.
- **N21.** "3k tokens" has no defined measure.
- **N22.** `outputSchema` adds to the up-front size, and `structuredContent` plus its text copy can double result size. Both work against −30%.
- **N23.** "`podman ps -a` is empty" is wrong while a database is open (long-lived by design).

**Phase 15**
- **N24.** The wheel lacks the Containerfile, so a PyPI install cannot build the sandbox.
- **N25.** Eight inputs (about 930 MB) are downloaded by hand. WSL2 and Podman need admin and a restart, so "one command" needs a definition.
- **N26.** A fresh Windows VM on ym-dell cannot run Podman (no nested virtualisation).
- **N27.** Answer keys are private, so "reproducible by anyone" is not true.
- **N28.** No `LICENSE` file. `pyproject.toml` and `plugin.json` still advertise IDA.
- **N29.** PyPI name `rea-mcp` not confirmed free. Another project already uses "REA: Reverse Engineer Anything".
- **N30.** No secrets scanner is on the approved list.
- **N31.** `master` is still at Phase 7, so the public README is old until branches merge.

## 3. Decisions (yours)

`Q` = open question below. `N` = gap above. `G` and `D1` keep the project's meaning (gates; benchmark bar).

Claude Code asks these one at a time at the start of the phase.

| ID | Phase | Question | Option A | Option B | Option C |
|---|---|---|---|---|---|
| Q1 | 11 | Add Node.js and .NET runtimes, `@electron/asar` + its npm dependencies, Prettier, ilspycmd, jadx, Apktool, WABT to the image? | Add all, pinned by SHA-256 | Drop one or more (that format is not delivered) | |
| Q2 | 11 | Which tasks count for "Electron and .NET pass"? | All six | The two `-01` tasks; report the other four | |
| Q3 | 12 | Channel into the VM | Virtual serial port, no network adapter (departs from the spec's "host-only link") | Host-only adapter (departs from the "Not connected" check) | |
| Q4 | 12 | Guest Windows | Free 90-day [Enterprise evaluation](https://www.microsoft.com/en-us/evalcenter/evaluate-windows-11-enterprise); rebuild on expiry | Paid licence | |
| Q5 | 12 | x64dbg | Leave out; cdb + Frida | Write our own plugin (C++ toolchain) | Third-party plugin (needs a Rule 2 exception) |
| Q6 | 12 | Runtime-value task | Add one to the benchmark (approval under G8) | Keep it a separate test outside the benchmark | |
| Q7 | 13 | Corpus | Replace with curated sources (overrides the 3,842 rule) | Keep the 15 repos, pin them | |
| Q8 | 13 | What the 20 queries may hit | Built-in playbooks only | Playbooks and corpus documents | |
| Q9 | 14 | Token measure | `estimate_tokens` (about 9,000 characters) | 4 characters per token (about 12,000) | |
| Q10 | 15 | Secrets scan | Approve gitleaks | Own script using the existing redaction rules | |
| Q11 | 15 | Clean machine | `yamal` | Another physical PC | |
| Q12 | 15 | Answer keys after the final run | Publish (the benchmark is then spent) | Keep private; say only you can reproduce | |
| Q13 | 15 | Version | 1.3.0 | 2.0.0 | |

## Global Constraints

- Rule 1: the safest option. Rule 2: approved free tools only; ask before any new tool, dependency, admin step or cost.
- Target parsing only in rootless Podman with `--network=none`. Targets run only in the VM. The server never parses a target.
- New privileged capabilities are off by default and audited. Originals are never written.
- No `rea_bench run` until Yazeed asks. A check that needs one is written to `bench/OWED.md`, never marked passed.
- Frozen at `bench-freeze`: `bench/tasks`, `bench/prompt_template.md`, `bench/rea_bench/checker.py`, private keys and sources.
- Phase branches stay unmerged until measured. Each starts from the previous `phase-N-provisional` tag.
- Real-tool tests run on ym-dell and fail on skip; CI runs fake-backed tests.
- Test first, one commit per task. Each new capability updates `core/models.py`, `TIER_OF`, the README table, `skills/rea-mcp/SKILL.md` and `doctor.py`.

## Review Focus

1. An archive entry named `..\x`, `C:\x`, `CON`, `a:stream`, or two names differing only in case: refused, never written outside the job folder.
2. A very large app (hundreds of MB decompiled): stops at a stated limit and says it was cut.
3. The VM is left running, or a session crashes: the next session still reverts first.
4. A ledger journal written before Phase 13: still loads and verifies.
5. A cancel while a container is still starting: nothing is left behind.

## 4. Phase 11: managed targets

**New files:** `src/rea_mcp/core/extract.py`, `adapters/managed.py`, `managed_worker/`, `tests/test_phase11_*.py`, `tests/fixtures/managed/`.

- [ ] **11.0 Setup.** Ask Q1, Q2. Worktree on `phase-11` from `phase-10-provisional`. Record test counts (G2).
- [ ] **11.1 Image.** Add the Q1 tools to `ghidra_image.PINNED_INPUTS` and `sandbox/ghidra/Containerfile` (size, SHA-256, label, offline install, smoke test as uid 65534). Verify each current version against its maker before proposing the pin.
  Test: `test_build_refuses_wrong_hash` for every new input.
- [ ] **11.2 Safe writer.** `safe_write(root: Path, relative: str, data: bytes) -> Path`, raises `UnsafePathError`.
  Tests: every name in Review Focus 1 is refused; a junction inside `root` is not followed; an existing file is not overwritten.
- [ ] **11.3 Runner and limits.** `ManagedBackend` shaped like `TriageBackend`. Output goes to `REA_EXTRACT_DIR` (absolute, inside allowed roots), one new folder per job, with `manifest.json` (path, size, SHA-256). Limits: files, bytes, time. Writing capabilities are `mutate_safe` (consent). Set `REA_EXTRACT_DIR` inside the work folder in `bench/rea_bench/agents/mcp.py`.
  Tests: flags equal `sandbox_locks`; outside-root input refused; audit hook shows the server never opens the input; over-limit reply ends with a truncation record.
- [ ] **11.4 `app_extract`** (`.asar` or unpacked folder): extract, Prettier, recover `sourcesContent` with the standard library.
  Tests: a planted JS file that would create a marker is extracted and formatted and no marker appears; `test_asar_zip_slip_stays_in_job_folder`; a hostile source-map path is refused.
- [ ] **11.5 `dotnet_types`** (read-only), **`dotnet_decompile`**. Fixture: a two-class DLL built with the installed .NET SDK; assert a known type and method.
- [ ] **11.6 `apk_info`** (manifest, permissions; read-only), **`jvm_decompile`** (JAR, DEX, APK), **`apk_resources`**. Fixtures: a JAR from `javac`; an APK built by Apktool from hand-written smali. Zip-slip canary for APK.
- [ ] **11.7 `wasm_text`** (`wasm2wat`, `wasm-decompile`). Fixture assembled with `wat2wasm`.
- [ ] **11.8 Reader.** Add `.xml .smali .wat .dcmp .json .html`; allow line-range `source_read` up to 32 MiB (outline stays 2 MiB).
  Tests: each suffix reads; a 3.6 MB file returns lines 1–400.
  Then live: rebuild the image, point the laptop's server entry at the Phase 11 build, set `REA_LEDGER_DIR`, `REA_ALLOWED_ROOTS`, `REA_GHIDRA_HEADLESS=on` there (show the change first), declare the SelfCAD gaps (voxel-model, point-cloud, revolve, bridge, follow-path, custom-shape), format `targets\selfcad`, close at least one with a fact citing a `source_read` fragment.
- [ ] **11.9 Close.** CHANGELOG, CLAUDE.md State (its test count is stale: it says about 830, the suite has 962), OWED row 9, proof packet, code review, stop.

## 5. Phase 12: dynamic analysis

**New files:** `adapters/vm.py`, `adapters/debugger.py`, `guest_agent/`, `tests/test_phase12_*.py`, `docs/vm-setup.md`.

- [ ] **12.0 Spike, before any product code.** Ask Q3–Q6. Yazeed installs VirtualBox (admin) and the guest. Measure: boot and snapshot-restore time, serial transfer speed for a 50 MB file, LDPlayer still works, disk used. Confirm whether x64dbg can be driven without a third-party plugin. **Stop and report.**
- [ ] **12.1 Guest.** `docs/vm-setup.md`: install, offline tool copy (Python, Frida, Debugging Tools for Windows, agent) with hashes, clean snapshot.
- [ ] **12.2 VM control and doctor.** `VmController.problems() -> list[str]`, `revert_and_start()`, `stop()`. `doctor --vm`.
  Tests (fake `VBoxManage`): any adapter, shared folder, clipboard or drag-and-drop enabled is a problem and no debug capability is enabled; a session always restores the snapshot first.
- [ ] **12.3 Protocol and read tier.** JSON lines over the Q3 channel. The target is sent in as a copy and set read-only in the guest; no host folder is shared. `debug_registers`, `debug_memory`, `debug_stack`, `debug_modules`, `debug_trace` (read-only; need a session).
  Tests: hostile or oversized agent replies are rejected and capped.
- [ ] **12.4 Privileged tier.** `debugger_control` (launch, attach, breakpoint, step, resume, stop) and `write_memory`, on cdb and Frida (x64dbg per Q5).
  Test: without the allow-list, launch, resume and write are refused and audited.
- [ ] **12.5 Live checks on ym-dell.** From the guest, internet and host connections fail; marker file from session 1 is gone in session 2; host process list never shows the target; adding an adapter makes the doctor fail.
- [ ] **12.6 Runtime value.** Build a fixture that decrypts a string only at run time and solve it through the tools by hand (scripted test). If Q6 = A, add the benchmark task with its key, update `FREEZE.md`, and give the `rea-mcp` bench agent the debugger allow-list for that task only. Owed: ≥2 of 3 (row 10).
- [ ] **12.7 Close.** Docs, proof packet, review, stop. You check the VM settings.

## 6. Phase 13: knowledge and evidence

- [ ] **13.1 Pin the corpus.** Ask Q7, Q8. Each repo in `bootstrap.py` carries a reviewed commit SHA; clone fetches exactly it. Test: a moved branch head does not change what is installed. Update the count rule in CLAUDE.md.
- [ ] **13.2 Queries first.** `tests/data/search_queries.json`: 20 `{query, expected_uris}`. Commit alone, before 13.3.
- [ ] **13.3 Search.** `registry/search_index.py` on SQLite FTS5 `bm25()`; replace the ranking in `catalog.py`. Add read-only `knowledge_search` (query, limit). Give the bench agent `REA_KNOWLEDGE_DIR`.
  Tests: FTS5 present on every CI job; 20/20 in top 3 (fixture corpus in CI, real corpus on ym-dell); lock file unchanged; queries containing FTS operators or quotes do not error.
- [ ] **13.4 Cross-binary facts.** Optional `binaries: [{name, sha256}]` on facts; proofs keep the path relative to the root and the full content hash.
  Tests: one fact names an EXE and a DLL; a pre-Phase-13 journal still loads (Review Focus 4).
- [ ] **13.5 Report.** `rea-mcp-report --episode E --out DIR` (command line, so no new write capability): Markdown plus an `evidence/` folder of the cited slices, relative links.
  Tests: every link resolves; a changed source file is marked "changed since recorded".
- [ ] **13.6 Close.** Produce a hand-made report for one task; you compare it with that task's key; the agent-run version stays owed (row 11). Docs, proof, review, stop.

## 7. Phase 14: agent ergonomics

- [ ] **14.1 Measure.** Ask Q9. `scripts/measure_schema.py` prints characters and tokens of `tools/list`. Commit the "before" figure and the invalid-argument test count. Add tokens per solved task to `bench/rea_bench/report.py` (it has totals only). Check one `rea-mcp` run's init event to see whether tool definitions are deferred (N20); it is a paid agent run, so ask first.
- [ ] **14.2 Slim schemas.** Each tool lists only capability names; `rea_capabilities(capability=X)` returns X's argument schema; a validation error includes it. Server-side Pydantic validation unchanged.
  Tests: measured size within Q9; every old invalid-argument test passes; each capability's returned schema accepts its valid example.
- [ ] **14.3 Structured output.** Minimal `outputSchema` (status, meta). Decide after checking what Claude Code passes to the model; size must still pass 14.2.
- [ ] **14.4 Progress and cancel.** `report_progress` for `open_database`, triage, extraction and VM start.
  Tests: over the real MCP protocol, cancel during container start and during a running job; no container from that job remains; after close or exit, none remain.
- [ ] **14.5 Close.** Owed row 12: tokens per solve −30% with solve rate held (G7), from runs at both `phase-13-provisional` and `phase-14-provisional`. Docs, proof, review, stop.

## 8. Phase 15: proof, hardening, release

- [ ] **15.1 Fuzz.** Add `hypothesis` (approved). Fuzz router, models, each parser of sandbox, VM and source output, and `safe_write`. CI job with a fixed time budget.
- [ ] **15.2 Security.** Ask Q10. securitymaxxing audit and threat model to `docs/security/`; secrets scan of the full history; fix every high finding.
- [ ] **15.3 Packaging.** Move the Containerfile into the package; add `LICENSE`; remove IDA from descriptions.
  Test: from an installed wheel in an empty folder, `ghidra_image build` finds its Containerfile.
- [ ] **15.4 One command.** `rea-mcp-setup`: check WSL2 and Podman (print the admin steps, never run them), download the pinned inputs with hash checks, build, bootstrap, doctor, register.
  Test: a wrong hash stops it; re-running is safe.
- [ ] **15.5 Release plumbing.** Ask Q13. Check the PyPI name. `.github/workflows/release.yml` with trusted publishing and no token; tag signing (`git tag -v` passes) and a signed release-candidate tag; one CHANGELOG section for the version.
- [ ] **15.6 Clean machine.** Ask Q11. README only, install from the wheel built at the release-candidate tag, solve one task (row 14, needs your yes for the run).
- [ ] **15.7 Measure, then publish.** Only after you ask: shell, GhidraMCP alone and the final build; settle every OWED row; D1 bar (+15 points, no rise in false claims); README table and command; fresh-session reproduction within the G7 tolerance; ask Q12; merge; tag `v<version>`; publish.

## 9. Proof for every phase

Layer A packet (CI link, test counts, every Verify output, tools added, what could not be done), Layer B in a fresh session, then your check. Run Layer B for Phases 9 and 10 once (X2).

```
python -m pytest -q -rs
python -m mypy src tests scripts bench
git diff --stat bench-freeze -- bench/tasks bench/prompt_template.md bench/rea_bench/checker.py   # empty
```

## 10. Who does what

**You:** Q1–Q13; admin installs (VirtualBox, guest Windows); PyPI account and trusted publisher; signing key; the clean machine; benchmark spend caps and sign-in file (about $28 per full set per the Dec 16 handover); the two open calls before measuring (does rebuild `b575438` count as a recalibration; prove on Claude or Qwen4); each "You check".

**Claude Code:** everything else.

## Prompt to paste into Claude Code

```
Build the next rea-mcp phase under Plan D. Read CLAUDE.md, then from the REA MCP claude.ai project:
rea-mcp-phases-11-15-plan-2026-12-17.md and rea-mcp-phases-8-15-verification-2026-12-05.md.
Do only the lowest phase from 11 up with no phase-N-provisional tag, on branch phase-N from the
previous phase tag. Save that phase's section to
docs/plans/, ask me its decisions one at a time, expand it into test-first steps, and wait for my yes.
No benchmark runs and nothing paid or admin without asking. Stop after the proof packet and review.
```
