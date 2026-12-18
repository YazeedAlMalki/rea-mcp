# Phase 11, Layer B (fresh-session verification)

**Verifier:** a session with no memory of building Phase 11. It read `docs/proof/phase-11/PROOF.md` (as it stands at the tag)
and re-ran what that packet says can be re-run. `PROOF.md` is untouched. This file does not approve the phase: that
stays with the owner (Layer C).

- **Tag checked:** `phase-11-provisional` = commit `b11693f` (a detached worktree, `C:\Users\yazz9\workspace\layerb\p11`).
  The packet's logs name `bd0280b` (and `21448d4` for the after-review logs); the tag is later than both.
- **Machine and date:** ym-dell (host `YM_DELL`), Windows 11, Podman 5.8.10, 2026-12-18. The Podman machine was stopped when
  I started; I started it for the real-container checks and stopped it again at the end.
- **How it was run:** the repo's `.venv` Python with `PYTHONPATH` pointing at the worktree's `src`. Nothing was
  installed. Imports were checked to come from the worktree.
- **Results used:** `confirmed` (I ran it and it matches the packet), `contradicted` (I ran it and it does not),
  `needs ym-dell` (cannot be run away from ym-dell). Nothing in this file is `contradicted`; nothing needed
  `needs ym-dell`, because this session ran on ym-dell.

## Checks

1. **confirmed** — Full suite, 0 failed. `pytest -q -rfEs` with `REA_BENCH_PRIVATE` set -> `1176 passed, 42 skipped, 8 deselected`.
   The packet's last count is `1175 passed, 43 skipped` with `REA_BENCH_PRIVATE` not set. The one extra pass is the bench test that needs that variable:
   `tests/test_bench_private.py` with it unset -> `50 passed, 1 skipped` (the skip is at line 437). The 42 skips are 31 contract tests, 8 symlink tests, and 3 others (POSIX-only and similar).
2. **confirmed** — `mypy --strict` clean. `mypy --strict src tests scripts bench` -> `Success: no issues found in 125 source files` (packet: 124 before the review fixes, 125 after).
3. **confirmed** — Contract tests really ran, 0 skipped, on real Ghidra and the real sandbox.
   `REA_GHIDRA_CONTRACT=1 pytest -m ghidra -v -rfEs tests/test_phase9_contract.py tests/test_phase10_contract.py tests/test_phase11_contract.py` -> `31 passed in 278.72s`, no SKIPPED line
   (10 Phase 9 including the later `disasm` test, 8 Phase 10, 13 Phase 11). This matches the packet's `31 passed, 0 failed` after review.
4. **confirmed** — The 13 Phase 11 contract tests, by name, all PASSED: `app_extract` formats `main.js` and never runs the planted script; `app_extract` takes an app folder with its `.asar` inside;
   `source_read` opens what `app_extract` wrote; a hostile `.asar` stays inside the job folder; `dotnet_types` lists the fixture class; `dotnet_decompile` returns the source with the hidden method;
   `apk_info` names the package; `jvm_decompile` returns Java; `apk_resources` returns smali and the manifest; the zip-slip test for `jvm_decompile` (`slip.jar`) and for `apk_resources` (`slip.apk`);
   `wasm_text` returns WAT; `cancel` leaves no container.
5. **confirmed** — G6, the server never opens the target. `pytest tests/test_phase11_backend.py -k never_opens_the_input` -> `7 passed` (one per capability, as the packet says).
6. **confirmed** — Capabilities: 63 of 70 enabled with headless Ghidra and `REA_EXTRACT_DIR` set; off: `yara_scan` plus the same six privileged tools. The seven new rows
   (`dotnet_types`, `apk_info` read-only; `app_extract`, `dotnet_decompile`, `jvm_decompile`, `apk_resources`, `wasm_text` mutate-safe) match the packet's `capabilities.txt`.
   Without `REA_EXTRACT_DIR` the count is `58/70` (the five writers refuse to start without a place to write). The packet's `63/70` is the one with the setting, so it needs that setting to be read correctly.
7. **confirmed** — Doctor, headless only. `REA_GHIDRA_HEADLESS=on REA_ALLOWED_ROOTS=tests/fixtures/ghidra` (with `REA_EXTRACT_DIR`) -> `HEALTHY`, `63/70`; image `localhost/rea-sandbox:1` built from 16 pinned inputs.
8. **confirmed** — Doctor with the real host config, as the packet says. `rea-mcp-doctor --host-config C:\Users\yazz9\workspace\rea-data\mcp.host.json` -> `UNHEALTHY`, and the only failure is the Ghidra GUI bridge at
   `127.0.0.1:18080`: "something is listening, but http failure: ReadError". Same words and same single cause as the packet.
9. **confirmed** — The corpus line the doctor prints is `4058 documents in 15 categories`. That is not a Phase 11 claim, but `CLAUDE.md` still says "exactly 3,842 docs"; the plan already notes 4,058. Recorded here only so the two numbers are not read as a Phase 11 fault.
10. **confirmed (part)** — Host config put back. The current `mcp.host.json` has command `C:\Users\yazz9\workspace\rea-mcp\.venv\Scripts\python.exe`, no `PYTHONPATH`, no `REA_EXTRACT_DIR`, as the packet says it was restored.
    The other half of the claim, "identical to the saved copy", cannot be compared: the only saved copies in `rea-data` are the November `.bak` and `.bak2`, which differ from the current file (they lack `REA_GHIDRA_HEADLESS` and have another bridge URL).
11. **confirmed** — Fixed limits in the source: 20,000 files, 512 MiB, 600 s (`core/extract.py:109-112`). The packet is clear that the real sandbox was not run against an over-limit input; I did not do that either.
12. **confirmed** — SelfCAD ledger entries exist. `rea-data\ledger\live-phase11__selfcad.jsonl` has 9 lines: six gaps declared (first `g-e4e1643c97a0`), fact `f-81a0ea91f2af` (seq 6), and a `gap_closed` for `g-e4e1643c97a0` (seq 7).
    Fragment id `473add1fd0b8a1ba` appears twice in the file. Two job folders from 2026-12-17 (`app_extract-20261217T122212Z-39e1b2b7`, `...T122633Z-a8294f9a`) are still in `rea-data\targets\extracted`.
    This confirms the records are there. Whether the fact is *right* is Layer C.
13. **confirmed** — G8, frozen items unchanged. `git diff --stat bench-freeze -- bench/tasks bench/prompt_template.md bench/rea_bench/checker.py` -> empty;
    `bench/FREEZE.md` identical to the one at `bench-freeze`; private store listing -> `182 aa10399e4e7fc6860bc1a460ffa5d9d528cb5d5dcc6546a706fb283f1fcc4096`, equal to FREEZE.md.
14. **confirmed** — G3, bench diff vs `phase-10-provisional` is exactly two files: `bench/OWED.md` and `bench/rea_bench/agents/mcp.py` (5 added, 2 removed in total).
15. **confirmed** — `rea_bench validate --complete` -> `OK (30 tasks)`; `rea_bench selftest` -> `selftest: 153 checks, 0 failed`.
16. **confirmed** — OWED at the tag has 18 rows. Row 9 (Electron and .NET tasks, reworded) and row 18 (`REA_EXTRACT_DIR` setting for agent runs) are present, status `owed`. Nothing claims them passed.

## Not re-run here (stated so nobody reads them as checked)
- Rebuilding the image from the 16 pinned inputs: that would replace the live `localhost/rea-sandbox:1`. Not done. The image is checked through the contract run (check 3) and the doctor (check 7).
- Row 9 and row 18: they need agent runs (Plan D). I did not run `rea_bench run`.
- A real over-limit input (20,000 files, 512 MiB, 600 s): the packet says it was never run; I did not run it either.
- Prettier on the SelfCAD `.min.js` fragments: the packet lists it as a known limit, not as a pass.
- The owner's "You check (Layer C)" steps, including whether the SelfCAD fact is right: the owner's.
- The "Not changed, for Yazeed to judge" items: read, not re-tested.

## Notes
- My first launch of the three test suites left duplicate runs writing to the same log files. That first log for this phase showed "1 failed" with no detail. I ran the suite again alone: 0 failed. I could not find the cause of that single failure; I believe it came from the duplicate runs sharing one worktree, but I did not prove that.
- The first doctor runs for Phases 10 and 11 loaded the wrong source tree (a path setting broke) and gave Phase 9's numbers. I threw those away and re-ran with the module path printed. All numbers above come from the re-run.
