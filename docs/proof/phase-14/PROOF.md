# Phase 14 proof packet, Layer A (agent ergonomics)

Branch `phase-14`, from tag `phase-13-provisional`. Plan: `docs/plans/rea-mcp-phases-11-15-plan-2026-12-17.md` section 7.
Machine: ym-dell (Windows 11 Home), 2026-12-22 and 23. **CI (G1): passed** on `3580b50`, Ubuntu and Windows,
Python 3.12 and 3.13 (https://github.com/YazeedAlMalki/rea-mcp/actions/runs/51189857558, draft PR 7).
Commits: `4c1c5ef` (14.1), `1332224` (14.2), `60fcd2c` (14.3), `442b3f6` (14.4), then one with the review fixes, this packet and the
CLAUDE.md update (14.5). The logs dated 14-5 and the four below were made on the tree that becomes that last commit.

Yazeed approved Phase 14 provisionally on 2026-12-23 (Plan D: unmeasured; the token check of section 7 stays owed); tag
`phase-14-provisional` is the commit that records it.

## 1. Tests (G2, G3)

| | Collected | Result |
|---|---|---|
| `phase-13-provisional` (Phase 13 proof) | 1757 (8 deselected) | 1696 passed, 0 failed, 61 skipped |
| `phase-14` now | 2028 (8 deselected) | **1940 passed, 0 failed, 88 skipped** |

- Log `pytest-full.log` (four parts run at the same time), skip reasons `skips.log`. The real corpus and the private store were set.
- Skips (88): 57 real-container and 19 real-VM or PowerShell tests, which run apart; 9 symlink tests that need Developer Mode; 3 platform cases.
- **Real containers, on the final code:** 57 of 57 passed (26 of Phase 14, 31 of Phases 9-11), no container left (`14-5-containers.log`).
- **Real VM, on the final code:** 19 of 19 passed (4 of Phase 14, 15 of Phase 12); the VM was off and clean afterwards (`14-5-vm.log`).
- **G3** (`gate-checks.log`): no test removed, no skip added. `tests/test_phase4.py` changed in one schema-shape test and its helper, because the old schema is gone.
- `mypy --strict`: clean, 158 files, on Windows and with `--platform linux` (`mypy.log`).

## 2. The Phase 14 checks

| Check | Result | Evidence |
|---|---|---|
| Schema size at most 3,000 tokens (Yazeed's Q9), same script before and after | **passed**: 16,985 to 2,758 tokens (50,955 to 8,274 characters) | `14-1-schema-before.log`, `gate-checks.log` |
| Every invalid-argument test still passes, count not lower | **passed**: all 28 still there, now 29 | `gate-checks.log` |
| Each capability's schema accepts its valid example; a refused call brings it | **passed** for all 76 | `tests/test_phase14_schemas.py` |
| Structured output, after checking what Claude Code gives the model | **passed**: the structured part is the whole result | `14-3-what-the-model-sees.log` |
| Progress for `open_database`, triage, extraction, VM start | **passed** over JSON-RPC, and live | `tests/test_phase14_cancel.py`, `14-5-vm.log` |
| Cancel while a container starts and while a job runs: none remains; none after close or exit | **passed**, with a stand-in and with real Podman | `tests/test_phase14_cancel.py`, `14-5-containers.log` |
| Tokens per solved task at least 30% lower, solve rate holds (G7) | **owed** (OWED row 12): needs benchmark runs | |

## 3. Gates

- **G4:** no dependency added; lock, `pyproject.toml`, `.github` and the sandbox image unchanged. No agent run, nothing paid.
- **G5/G6:** no new capability and no change of tier. `rea_capabilities` takes one new optional argument.
- **G7:** owed. **G8:** frozen files unchanged (`gate-checks.log`). In `bench/` only the report changed (tokens per solved task).
- **G9:** CHANGELOG, README, `SKILL.md`, `CLAUDE.md` and `bench/OWED.md` row 12 updated.

## 4. What the cancel tests do and do not show

The real-container tests pass **with or without** the cancel fixes: the 14.3 code left no container in 30 cancels on real Podman, because a
removal that had started ran on by itself. What tells the old code from the new is `tests/test_phase14_cancel.py`: a stand-in Podman and
stand-in VM over the real protocol, and one real local program for the unread-output hang. An earlier claim that a cancel left containers on
this laptop was withdrawn.

## 5. Code review (two independent reviewers against `phase-13-provisional`)

Read-only. I checked each finding in the code. **Fixed**, each with a test that failed first:
- **Leaving a debug session could leave the VM on.** A cancel during `exit` fell between dropping the session and the power-off.
- **Stopping a sandbox could hang** while a large file was still unread, so its container was not removed and later writes waited.
- **A second cancel** (the router's deadline after the client's) cut a removal off. All of these now use one helper, `core/cleanup.py`.
- **A refusal could return a schema that accepts the same mistake** (`run_to` without an address). The message now names the broken rule.
- **Names of unknown fields were echoed** in errors, against the rule that input is not repeated.
- One backend failing to close kept the others open. Tokens per solved task was printed for incomplete or contaminated sets.
- A call without the `args` wrapper got a misleading hint. A test and a stand-in were weaker than they said. Several sentences in the docs were wrong.

**Not changed, for you to judge:**
- Argument names are published up front too, not only capability names as the plan says. It fits your limit and saves a lookup.
- The Phase 14 cancel line of the verification plan now says "none from that job" instead of "`podman ps -a` is empty": an open database keeps its container by design (gap N23).
- At shutdown the server first waits (30 s at most) for cancelled calls, then closes idle sessions. A client that kills it sooner skips the second part.
- The server accepts two odd address spellings (`" 0x10 "`, `"0x1_0"`) that the published schema does not. Old behaviour.
- Smells: two copies of the short removal loop; `managed.py` repeats one removal that starting a container now does.

## 6. What could not be done, or is a known limit

- No live test cancels during `exit`, the moment of the VM fix in section 5; only the stand-in VM shows that fix.
- Cancelling a call on an open headless database closes that database; unsaved edits are lost (README).
- A killed server cleans up nothing. An open database's container still ends (tested live), a one-shot one ends at its own time limit, a VM stays on until the next `start` or its own one-hour limit.
- One progress report of the VM start came after 16 s instead of 10 on 2026-12-22 (`14-4-vm.log`); it did not happen again on 2026-12-23. The cause was not looked into.
- `rea_capabilities` without an argument is still about 8,000 characters, and the instructions ask for it first. Shortening it may save more.

## 7. You check (Layer C)

The plan's check, comparing tokens per solve with Phase 13, needs the owed runs. What you can look at now:
1. Section 2: the size row is the result you asked for in Q9.
2. Open a file through rea-mcp in Claude Code and press Esc while it is still starting. Then run `podman ps -a`: the list should be empty.
