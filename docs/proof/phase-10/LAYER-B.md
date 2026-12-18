# Phase 10, Layer B (fresh-session verification)

**Verifier:** a session with no memory of building Phase 10. It read `docs/proof/phase-10/PROOF.md` (as it stands at the tag)
and re-ran what that packet says can be re-run. `PROOF.md` is untouched. This file does not approve the phase: that
stays with the owner (Layer C).

- **Tag checked:** `phase-10-provisional` = commit `1c9ae02` (a detached worktree, `C:\Users\yazz9\workspace\layerb\p10`).
- **Machine and date:** ym-dell (host `YM_DELL`), Windows 11, Podman 5.8.10, 2026-12-18. The Podman machine was stopped when
  I started; I started it for the real-container checks and stopped it again at the end.
- **How it was run:** the repo's `.venv` Python with `PYTHONPATH` pointing at the worktree's `src`. Nothing was
  installed. Imports were checked to come from the worktree.
- **Results used:** `confirmed` (I ran it and it matches the packet), `contradicted` (I ran it and it does not),
  `needs ym-dell` (cannot be run away from ym-dell). Nothing in this file is `contradicted`; nothing needed
  `needs ym-dell`, because this session ran on ym-dell.

## Checks

1. **confirmed** — Full suite, 0 failed. `pytest -q -rfEs` with `REA_BENCH_PRIVATE` set -> `926 passed, 28 skipped, 8 deselected`. Same numbers as the packet (926 / 28).
2. **confirmed** — `mypy --strict` clean. `mypy --strict src tests scripts bench` -> `Success: no issues found in 99 source files`.
3. **confirmed** — Capabilities: 56 of 63 enabled; off: `yara_scan` (needs an operator rules folder) and the same six privileged tools as Phase 9
   (`patch_bytes`, `patch_asm`, `save_database`, `write_memory`, `debugger_control`, `script_eval`). Listed `rea_capabilities` with `REA_GHIDRA_HEADLESS=on`:
   63 rows; the 56 enabled rows match the packet's `capabilities.txt` row by row, no mismatch.
4. **confirmed** — Doctor HEALTHY. `REA_GHIDRA_HEADLESS=on REA_ALLOWED_ROOTS=tests/fixtures/ghidra` doctor -> `56/63 enabled`, 6 prompts, image
   `localhost/rea-sandbox:1` built from 8 pinned inputs, `HEALTHY`.
5. **confirmed** — Contract tests really ran, 0 skipped. `REA_GHIDRA_CONTRACT=1 pytest -m ghidra -v -rfEs tests/test_phase9_contract.py tests/test_phase10_contract.py`
   -> `17 passed in 219s`, no SKIPPED line (Phase 9's 9 plus Phase 10's 8).
   Caveat: the packet's image id (`b2563172...`) no longer exists on ym-dell, because Phase 11 rebuilt `localhost/rea-sandbox:1` (id now `a8fe1eab...`).
   So this ran against the rebuilt image, not the packet's. The packet itself says the Phase 10 worktree is expected to pass against the rebuilt image; it does.
6. **confirmed** — The eight Phase 10 contract tests, by name, all PASSED: `file_identify` names UPX on `packed-01.exe`; `pe_elf_info`; `entropy_map` sees the compressed body;
   `capa_scan`; `floss_strings`; `yara_scan` matches the operator's rule; `signature_match` names `__scrt_acquire_startup_lock`, `_onexit`, `atexit` and does not name `check_key`;
   the triage-container probe (`/rules` read-only and noexec, a new rule file cannot be written, only `/run/tools` is executable).
7. **confirmed** — Limits in the source match what the packet says: rule folder capped at 5,000 files (`triage.py:68`), result cache 256 MiB (`triage.py:83`),
   record cap with a `truncated` marker at `MAX_RECORDS + 1` (`triage.py:271`), stale-cursor refusal (`STALE_CURSOR` in `router.py`), prompt `first-five-minutes` (`prompts.py:243`).
8. **confirmed** — The packet's note that Phase 9 batch-limit settings crash on Unicode digits is real. `REA_BATCH_MAX_FILES='²'` -> `ValueError: invalid literal for int() with base 10: '²'` while loading the config
   (checked at the Phase 10 tag, where it is still present).
9. **confirmed** — G8, frozen items unchanged. `git diff --stat bench-freeze -- bench/tasks bench/prompt_template.md bench/rea_bench/checker.py` -> empty;
   `bench/FREEZE.md` identical to the one at `bench-freeze`; private store listing -> `182 aa10399e4e7fc6860bc1a460ffa5d9d528cb5d5dcc6546a706fb283f1fcc4096`, equal to FREEZE.md.
10. **confirmed** — `rea_bench validate --complete` -> `OK (30 tasks)`; `rea_bench selftest` -> `selftest: 153 checks, 0 failed`.
11. **confirmed** — Bench changes since Phase 9 are only `bench/OWED.md` (`git diff --stat phase-9-provisional phase-10-provisional -- bench` -> `bench/OWED.md | 3 ++-`, 2 added, 1 removed).
12. **confirmed** — OWED at the tag has 17 rows. Row 8 (Phase 10 packed tier) and row 17 (Phase 10 triage tier) are present, status `owed`. Nothing claims them passed.

## Not re-run here (stated so nobody reads them as checked)
- Rebuilding the image from the pinned inputs: that would replace the live `localhost/rea-sandbox:1` that Phase 11 uses. I did not rebuild it. The image's presence and behaviour were checked through check 5 and 6.
- Row 8 (packed tier) and row 17 (triage tier): they need agent runs (Plan D). I did not run `rea_bench run`.
- The owner's "You check" steps: Layer C, the owner's.
- The "Not changed, for Yazeed to judge" items: read, not re-tested.

## Notes
- My first launch of the three test suites left duplicate runs writing to the same log files, so that first set of logs was unreadable. All results above are from a second, clean run.
