# Phase 9, Layer B (fresh-session verification)

**Verifier:** a session with no memory of building Phase 9. It read `docs/proof/phase-9/PROOF.md` (as it stands at the tag)
and re-ran what that packet says can be re-run. `PROOF.md` is untouched. This file does not approve the phase: that
stays with the owner (Layer C).

- **Tag checked:** `phase-9-provisional` = commit `f4e3aa9` (a detached worktree, `C:\Users\yazz9\workspace\layerb\p9`).
  The packet's logs say they ran on `087b3c3`, an earlier commit; the tag adds the Codex review fixes on top.
- **Machine and date:** ym-dell (host `YM_DELL`), Windows 11, Podman 5.8.10, 2026-12-18. The Podman machine was stopped when
  I started; I started it for the real-Ghidra checks and stopped it again at the end.
- **How it was run:** the repo's `.venv` Python with `PYTHONPATH` pointing at the worktree's `src`. Nothing was
  installed. Imports were checked to come from the worktree
  (`rea_mcp.__file__` = `...\layerb\p9\src\rea_mcp\__init__.py`).
- **Results used:** `confirmed` (I ran it and it matches the packet), `contradicted` (I ran it and it does not),
  `needs ym-dell` (cannot be run away from ym-dell). Nothing in this file is `contradicted`; nothing needed
  `needs ym-dell`, because this session ran on ym-dell.

## Checks

1. **confirmed** — Branch was cut from `bench-freeze` (`ecc915f`). `git merge-base bench-freeze phase-9-provisional` -> `ecc915f`;
   `git rev-list --count bench-freeze..phase-9-provisional` -> 9 commits.
2. **confirmed** — Full suite, 0 failed. `pytest -q -rfEs` with `REA_BENCH_PRIVATE` set -> `882 passed, 20 skipped, 8 deselected in 260s`.
   The packet says 880 passed / 20 skipped on `087b3c3`; the two extra passes come from tests added after it
   (`git diff --stat 087b3c3 f4e3aa9 -- tests`: +28 lines in `test_phase9_headless.py` and `test_bench_report.py`). The 20 skips are
   9 contract tests (`REA_GHIDRA_CONTRACT` not set), 8 symlink tests (need Developer Mode), 2 in `test_bench_workdir.py`, 1 in `test_windows_portability.py`.
3. **confirmed** — `mypy --strict` clean. `mypy --strict src tests scripts bench` -> `Success: no issues found in 90 source files`.
4. **confirmed** — Capabilities: 50 of 56 enabled with headless Ghidra alone; off: `patch_bytes`, `patch_asm`, `save_database`,
   `write_memory`, `debugger_control`, `script_eval`. Built the app with `REA_GHIDRA_HEADLESS=on`, no GhidraMCP URL, listed `rea_capabilities` ->
   `50/56 enabled`, the six above `disabled`, all tiers equal to the 50 rows in `capabilities.txt` (compared row by row, no mismatch).
   `test_capability_table.py` (8 tests) passed.
5. **confirmed** — Doctor HEALTHY. `REA_GHIDRA_HEADLESS=on REA_ALLOWED_ROOTS=tests/fixtures/ghidra` doctor ->
   `rea_capabilities: 50/56 enabled; 0 privileged enabled` and `headless ghidra: image: localhost/rea-ghidra:12.1.4 was built from the pinned Ghidra and JDK`, `HEALTHY`.
6. **confirmed** — Contract tests really ran, 0 skipped, against the same image. `REA_GHIDRA_CONTRACT=1 pytest -m ghidra -v -rfEs tests/test_phase9_contract.py`
   -> `9 passed in 180.65s`, no SKIPPED line. `podman image inspect localhost/rea-ghidra:12.1.4`: id
   `a2287e243f22...` and labels (`ghidra.sha256` `ddac49f9...`, `jdk.sha256` `bb8a93f9...`, base `python@sha256:5b5fe805...`) are the ones printed at the top of the packet's `contract-run.log`.
7. **confirmed** — Originals untouched. Contract tests `test_patch_and_save_write_only_a_new_copy` and the batch test passed; afterwards
   `git status --porcelain tests/fixtures` is empty (fixture binaries unchanged).
8. **confirmed** — Off by default: `patch_bytes` is refused and audited. `pytest -v tests/test_phase9_headless.py::test_patch_bytes_is_refused_and_audited_without_the_allow_list` -> PASSED.
9. **confirmed** — No network, read-only mounts, uid 65534, noexec scratch, in a real container.
   `test_inside_the_container_there_is_no_network_and_every_mount_is_read_only` PASSED (its asserts: network `blocked`, only `lo`, uid 65534, not rootful,
   `/`, target and worker read-only, `/tmp` and `/project` noexec, target not writable).
10. **confirmed** — G6, the server never opens the target. With fakes: `test_the_server_never_opens_a_target_file` PASSED.
    With the real sandbox: `test_the_server_process_never_opens_the_target_it_analyses` PASSED (in the 9).
11. **confirmed** — Batch: EXE + 3 DLLs in one call on real Ghidra, limits refused before a container starts.
    `test_a_folder_opens_an_exe_and_its_three_dlls_in_one_call` PASSED; `test_a_batch_over_a_limit_is_refused_before_any_container_starts` (2 cases) PASSED.
    Defaults are 50 files / 500 MB (`ghidra_headless.py:139-140`, `REA_BATCH_MAX_FILES`, `REA_BATCH_MAX_MB`).
12. **confirmed** — G8, frozen items unchanged. `git diff --stat bench-freeze -- bench/tasks bench/prompt_template.md bench/rea_bench/checker.py` -> empty;
    `bench/FREEZE.md` identical to the one at `bench-freeze`; the private store listing (command in `bench/FREEZE.md`) -> `182 aa10399e4e7fc6860bc1a460ffa5d9d528cb5d5dcc6546a706fb283f1fcc4096`, equal to FREEZE.md.
13. **confirmed** — `rea_bench validate --complete` -> `OK (30 tasks)`; `rea_bench selftest` -> `selftest: 153 checks, 0 failed`.
14. **confirmed** — Podman memory "not changed; the VM already has 16 GB and 12 CPUs". `podman machine ssh "nproc; free -g"` -> `12` CPUs, `Mem: 15` GiB total.
    (`podman machine list` shows 6 CPUs / 2 GiB; that is the configured value, which WSL does not enforce.)
15. **confirmed** — Review fixes are in the code: router deadline = sandbox limit + 30 s (`DEADLINE_MARGIN_S`, `ghidra_headless.py:116,495`;
    tests `test_the_routers_deadline_leaves_room_for_the_sandboxs_own` and `test_open_database_gets_the_backends_long_deadline` PASSED); patched copies created
    `0o600` with `O_EXCL` (`ghidra_headless.py:702`); doctor image check runs in a thread (`doctor.py:571`, `asyncio.to_thread`).
16. **confirmed** — Image pins: the build is refused on a wrong, missing or wrong-sized input, never pulls, and the Containerfile re-checks exactly the pinned inputs: `tests/test_phase9_image.py` (13 tests) PASSED.
17. **confirmed** — OWED rows 4-7 (G7, GhidraMCP-alone baseline, rea-mcp baseline, rea-mcp >= shell) are present at the tag, status `owed`. Nothing claims them passed.

## Not re-run here (stated so nobody reads them as checked)
- G7, both baselines, and rea-mcp >= shell: they need agent runs (Plan D, `bench/OWED.md` rows 4-7). I did not run `rea_bench run`.
- "You check: decompile `main` with the Ghidra GUI closed": Layer C, the owner's.
- The "Not changed, for Yazeed to judge" items (image labels instead of image digest, `unsupported_capability` wording when podman or the image is missing, hashing the original
  after edits only, the folder race, no Phase 9 test of generation bumps): read, not re-tested. The first one is visible in the doctor's wording above.

## Notes
- A stray untracked file named `NUL` appeared in this worktree's root during the runs. I did not find which command made it. It does not affect any result above.
- My first launch of the three test suites left duplicate runs writing to the same log files, so that first set of logs was unreadable. All results above are from a second, clean run.
