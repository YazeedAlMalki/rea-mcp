# Phase 9 proof packet, Layer A (headless Ghidra)

Branch `phase-9`, from tag `bench-freeze` (`ecc915f`). Plan: `docs/plans/rea-mcp-phase-9-plan-2026-12-16.md`.
Machine: ym-dell (Windows 11, Podman 5.8.10 rootless on WSL). Every log in this folder names the commit it ran on.

## The plan's checks

| Check (plan, "Verify") | Result | Evidence |
|---|---|---|
| All capabilities except `debugger_control`, `write_memory` enabled on Ghidra-only; privileged "disabled until allow-listed"; table test passes | **passed**: 50/56 enabled with headless Ghidra alone (no GhidraMCP URL, GUI closed). Off: `patch_bytes`, `patch_asm`, `save_database` (allow-list), `write_memory`, `debugger_control` (planned), `script_eval` (off by default) | `capabilities.txt`; `tests/test_capability_table.py` in `pytest-full.log` |
| Contract tests really ran: pinned Ghidra + checksum, 0 skipped | **passed**: 9 passed, 0 skipped, `REA_GHIDRA_CONTRACT=1` (a skip would have failed). Image id and pinned labels at the top of the log | `contract-run.log` |
| Originals untouched | **passed**: SHA-256 of `fixture.exe` and of the 4 batch files equal before and after, the patched copy differs and is a new file | `contract-run.log` (`test_patch_and_save_write_only_a_new_copy`, batch test, `fixture_db` teardown); fake-based tests in `pytest-full.log` |
| Off by default: `patch_bytes` refused and audited | **passed** | `tests/test_phase9_headless.py` (refused + audit line) in `pytest-full.log` |
| No network inside the container | **passed** on real Podman: outbound connect blocked, only `lo`, uid 65534, not rootful, `/`, target and worker mounts read-only, `/tmp` and `/project` noexec, target not writable | `contract-run.log` (`test_inside_the_container_...`) |
| G6 audit hook: the server never opens the target | **passed** with fakes and with the real sandbox | `pytest-full.log`; `contract-run.log` (`test_the_server_process_never_opens_...`) |
| Batch: EXE + 3 DLLs in one call | **passed** on real Ghidra: `app.exe`, `core.dll`, `net.dll`, `ui.dll` in one call, imports resolve to the DLLs; limits refused before start (fakes) | `contract-run.log`; `pytest-full.log` |
| G7, baselines, rea-mcp >= shell | **owed** (no runs under Plan D) | `bench/OWED.md` rows 4-7 |
| G8: frozen items unchanged vs `bench-freeze` | **passed**: diff empty; store 182 files, listing hash equals FREEZE.md | `bench-checks.log` |
| You check: decompile `main` with the Ghidra GUI closed | **Yazeed's** (Layer C) | |

Also run: full suite **880 passed, 0 failed**, 20 skipped (9 are the contract tests, which ran separately; the rest
are platform skips: symlinks need admin/Developer Mode, POSIX-only cases) — `pytest-full.log`. `mypy --strict` on
src, tests, scripts, bench: clean — `mypy.log`. `rea_bench validate --complete`: OK (30 tasks); `selftest`: 153
checks, 0 failed — `bench-checks.log`. `rea-mcp-doctor` with `REA_GHIDRA_HEADLESS=on`: HEALTHY, image check ok,
50/56 enabled — `doctor.log`. Every log ran on commit `087b3c3`.

## Decisions as built
1. Ghidra baked into the image: yes (`sandbox/ghidra/Containerfile`, inputs checked by SHA-256, labels checked by
   the doctor and the contract tests).
2. Contract tests on ym-dell only: yes; GitHub CI skips them with a stated reason.
3. Batch limits 50 files / 500 MB, configurable: yes (`REA_BATCH_MAX_FILES`, `REA_BATCH_MAX_MB`).
4. Podman memory to 6 GiB: **not changed**. WSL refuses `podman machine set --memory`, and the VM already has
   16 GB and 12 CPUs; each container is capped at 3 GiB.
5. JDK download: done, hash matches Adoptium's.
6. `--agent rea-mcp`, `--agent ghidramcp`: built, tested with a fake claude, never run.

Stricter than the plan: the Ghidra project lives on a tmpfs inside the container (no writable host folder at all);
`save_database` streams the copy back over the pipe.

## Added to bench/OWED.md
No new rows. Rows 5 and 6 now name the built agents and what a run needs (GhidraMCP GUI with each task's binary
open; a one-task pilot first for rea-mcp; the rea-mcp agent's settings). Rows 4-7 stay owed.

## Code review

Two independent reviews of `bench-freeze...087b3c3^` (standards: CLAUDE.md, README, a code-smell baseline; spec:
the Phase 9 plan). No documented standard was broken; frozen files untouched; OWED rows still owed.

Fixed (commit `087b3c3`, each with a test written first):
- **Bug:** the router's deadline and the sandbox's were both 300 s. When the router's fired first, the sandbox was
  not stopped, its late reply stayed in the pipe, and every later call on that database failed "out of order". Now a
  cut-off request kills the sandbox and closes the database; any untrusted reply closes it too; the router waits 30 s
  longer than the sandbox; `save_database` (several chunked calls) gets the long deadline.
- Patched copies were written with default permissions; now owner-only and never through a link, as the other
  private files are (CLAUDE.md, Phase 7).
- The doctor's image check blocked its event loop; it runs in a thread now.
- The Ghidra/JDK hashes are written in two places; a test keeps them equal.
- Weak contract assertions: `define_function` (an always-true `or`), `undefine`/`define_code`, `patch_asm`,
  `xrefs_from`, `stack_frame`, `list_globals` now check their effect; `list_databases` now runs on real Ghidra.

Not changed, for Yazeed to judge:
- **"Doctor checks the image digest"**: it checks the image's labels (the pinned Ghidra and JDK hashes, the base
  digest), not a digest of the image. A rebuild gives a new image digest even from the same inputs, so a pinned
  digest would fail after every rebuild. The labels are set only by the build script after it verified the inputs;
  anyone who can run podman as this user could fake them, which is the same user the server trusts.
- **"A missing image or podman reports `backend_unavailable`"**: it reports `unsupported_capability` ("no backend
  supports ...") and the doctor names the reason, the same as every other backend that is down. Changing it means
  changing the router for all backends.
- **"The worker hashes the original before and after each job"**: after opening, every edit, export and close, not
  after reads. The target is mounted read-only and reads change nothing; hashing a 500 MB batch after every read
  would cost more than it proves.
- **Generation bumps** on edits are implemented but have no Phase 9 test of their own.
- **Folder race (low)**: a batch entry is checked for links when listed, but Podman mounts it a moment later; someone
  who can write into an allowed folder in that moment could swap in a link. Mounts are read-only, into a container
  with no network.
- Small additions beyond the plan, each needed by what was built: the router's per-backend deadline, batch import
  linking, `REA_GHIDRA_OUTPUT_DIR`, and other backends refusing a folder.
