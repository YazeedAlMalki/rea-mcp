# Phase 9, Layer B (fresh-session verification)

confirmed = I ran the command below and this is its literal output.

Labels used: `confirmed`, `contradicted`, `needs ym-dell`. Nothing else. Each row below is one claim, the label, and the
command with the output I saw. A command that is not a pytest launch was run from the tag's own worktree (a detached
checkout of `phase-9-provisional` = `f4e3aa9` under `C:\Users\yazz9\workspace\layerb\p9`, now removed; rows 3 and 4 show the worktree list before and after).
`[exit N]` at the end of a block is the exit code my collector appended. Some lines were cut with `cut -c1-N` inside the command itself, as the command shows.
`docs/proof/phase-9/PROOF.md` is untouched. This file does not approve the phase: that stays with the owner (Layer C).
This file replaces the earlier version (commit e02c7c7). Claims for which I kept no literal output were dropped, not carried over.
- The packet's logs say they ran on `087b3c3`; the tag is later (`f4e3aa9`, the Codex review fixes).


### 1. confirmed — The code I ran is the code at `phase-9-provisional` (import path inside the verifier worktree).

```text
$ PYTHONPATH="C:/Users/yazz9/workspace/layerb/p9/src" python -c "import rea_mcp, sys; print(rea_mcp.__file__)"
C:\Users\yazz9\workspace\layerb\p9\src\rea_mcp\__init__.py
[exit 0]
```


### 2. confirmed — The worktree is exactly the tag `phase-9-provisional` (`git describe --tags --exact-match`, and the commit it is on).

```text
$ git -C C:/Users/yazz9/workspace/layerb/p9 describe --tags --exact-match
phase-9-provisional
[exit 0]
```

```text
$ git -C C:/Users/yazz9/workspace/layerb/p9 rev-parse HEAD
f4e3aa952919087b04d8bec52743a10c3466f98b
[exit 0]
```


### 3. confirmed — Worktrees that existed while I verified (all three verifier worktrees under `layerb\` are mine; `rea-mcp-phase-10` and `rea-mcp-phase-11` were there before I started and belong to the owner; `rea-mcp` is the main checkout on `phase-9`; `rea-mcp-phase-12` is the one I commit in).

```text
$ git worktree list
C:/Users/yazz9/workspace/rea-mcp          f4e3aa9 [phase-9]
C:/Users/yazz9/workspace/layerb/p10       1c9ae02 (detached HEAD)
C:/Users/yazz9/workspace/layerb/p11       b11693f (detached HEAD)
C:/Users/yazz9/workspace/layerb/p9        f4e3aa9 (detached HEAD)
C:/Users/yazz9/workspace/rea-mcp-phase-10 1c9ae02 [phase-10]
C:/Users/yazz9/workspace/rea-mcp-phase-11 b11693f [phase-11]
C:/Users/yazz9/workspace/rea-mcp-phase-12 f595f43 [phase-12]
[exit 0]
```


### 4. confirmed — Worktrees that exist now, after I removed my three verifier worktrees with `git worktree remove --force` (none of the four is stale: each folder exists and `git worktree prune --dry-run -v` prints nothing).

```text
$ git worktree list
C:/Users/yazz9/workspace/rea-mcp          f4e3aa9 [phase-9]
C:/Users/yazz9/workspace/rea-mcp-phase-10 1c9ae02 [phase-10]
C:/Users/yazz9/workspace/rea-mcp-phase-11 b11693f [phase-11]
C:/Users/yazz9/workspace/rea-mcp-phase-12 f595f43 [phase-12]
[exit 0]
```

```text
$ git worktree prune --dry-run -v
[exit 0]
```


### 5. confirmed — Machine: this ran on ym-dell.

```text
$ hostname; uname -a
YM_DELL
MINGW64_NT-10.0-26300 YM_DELL 3.6.10-5a1665c8.x86_64 2026-09-28 10:40 UTC x86_64 Msys
[exit 0]
```


### 6. confirmed — Branch was cut from `bench-freeze` (`ecc915f`): merge-base, the commit `bench-freeze` points at, and the number of commits since.

```text
$ git merge-base bench-freeze phase-9-provisional; git rev-parse bench-freeze'^{commit}'; git rev-list --count bench-freeze..phase-9-provisional
ecc915f1129a2cbead4ed2a70a383ccede60c3cd
ecc915f1129a2cbead4ed2a70a383ccede60c3cd
9
[exit 0]
```


### 7. confirmed — Full suite, 0 failed: 882 passed, 20 skipped (run with `REA_BENCH_PRIVATE` set, no `REA_GHIDRA_CONTRACT`).

```text
# command that produced the log (copied literally from my earlier call):
$ SP="/c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad"; export REA_BENCH_PRIVATE='C:\Users\yazz9\workspace\rea-data\bench-private'; cd /c/Users/yazz9/workspace/layerb/p9 && PYTHONPATH=$PWD/src /c/Users/yazz9/workspace/rea-mcp/.venv/Scripts/python.exe -m pytest -q -rfEs -p no:cacheprovider > "$SP/run2-p9.log" 2>&1; echo "exit $?" >> "$SP/run2-p9.log"
```

```text
$ ls -l --time-style=full-iso /c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/run2-p9.log; tail -n 4 /c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/run2-p9.log | cut -c1-200
-rw-r--r-- 1 YM 197121 2846 2026-12-18 18:07:46.384354800 +0300 /c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/run2-p9.log
SKIPPED [1] tests\test_phase9_contract.py:361: real-Ghidra contract tests run on ym-dell with REA_GHIDRA_CONTRACT=1 (not requested)
SKIPPED [1] tests\test_windows_portability.py:148: POSIX-only: this platform has no O_NOFOLLOW kernel flag
882 passed, 20 skipped, 8 deselected in 259.95s (0:04:19)
exit 0
[exit 0]
```


### 8. confirmed — 882 vs 880: the packet's log says 880 passed; I got 882; two tests were added after the packet's logs were made. Packet log last changed in `2dd5f34` (2026-12-16 23:30:14 +0300) and ends with 880; the logs ran on `087b3c3` (23:22:44); the tag commit `f4e3aa9` is 2026-12-17 00:21:22 +0300; `git diff -U0 087b3c3 f4e3aa9 -- tests` adds exactly two test functions.

```text
$ git log --format='%h %cd %s' --date=iso 087b3c3^..phase-9-provisional; git log -1 --format='packet log last changed in %h %cd' --date=iso phase-9-provisional -- docs/proof/phase-9/pytest-full.log; git show phase-9-provisional:docs/proof/phase-9/pytest-full.log | tail -1; git diff -U0 087b3c3 phase-9-provisional -- tests | grep -E '^\+(async )?def test|^diff'
f4e3aa9 2026-12-17 00:21:22 +0300 Phase 9: address Codex review on PR #2
f65b71d 2026-12-17 00:06:05 +0300 Phase 9: record Yazeed's approval (tag phase-9-provisional)
2dd5f34 2026-12-16 23:30:14 +0300 Phase 9: Layer A proof packet (logs from 087b3c3)
087b3c3 2026-12-16 23:22:44 +0300 Phase 9: review fixes (worker desync on timeout, private copies, stronger contract tests)
packet log last changed in 2dd5f34 2026-12-16 23:30:14 +0300
880 passed, 20 skipped, 8 deselected in 197.98s (0:03:17)
diff --git a/tests/test_bench_report.py b/tests/test_bench_report.py
+def test_cli_report_fill_refuses_runs_of_another_agent(tmp_path: Path) -> None:
diff --git a/tests/test_phase9_headless.py b/tests/test_phase9_headless.py
+def test_a_batch_at_the_highest_configurable_limit_opens(tmp_path: Path) -> None:
[exit 0]
```


### 9. confirmed — `mypy --strict` clean on `src tests scripts bench`.

```text
$ PYTHONPATH="C:/Users/yazz9/workspace/layerb/p9/src" MYPYPATH="C:/Users/yazz9/workspace/layerb/p9/src:C:/Users/yazz9/workspace/layerb/p9/tests" python -m mypy --strict src tests scripts bench 2>&1 | tail -3
Success: no issues found in 90 source files
[exit 0]
```


### 10. confirmed — Capabilities: the listing from `rea_capabilities` with headless Ghidra alone, showing only the rows that are not enabled (50 of 56 are enabled, the six privileged ones are off).

```text
$ PYTHONPATH="C:/Users/yazz9/workspace/layerb/p9/src" REA_GHIDRA_HEADLESS=on REA_ALLOWED_ROOTS="tests/fixtures/ghidra;C:\Users\yazz9\AppData\Local\Temp\claude\s\272507993740\scratchpad" REA_EXTRACT_DIR="C:\Users\yazz9\AppData\Local\Temp\claude\s\272507993740\scratchpad\\extract" python "C:\Users\yazz9\AppData\Local\Temp\claude\s\272507993740\scratchpad\\caps.py" 2>&1 | grep -v -P '\tenabled$'
imports: C:\Users\yazz9\workspace\layerb\p9\src\rea_mcp\__init__.py
50/56 enabled
ROW	patch_bytes	privileged_dangerous	disabled
ROW	patch_asm	privileged_dangerous	disabled
ROW	write_memory	privileged_dangerous	disabled
ROW	save_database	privileged_dangerous	disabled
ROW	script_eval	privileged_dangerous	disabled
ROW	debugger_control	privileged_dangerous	disabled
[exit 0]
```


### 11. confirmed — Every one of the packet's capability rows (name, tier, enabled) is in my listing with the same tier and state; none missing.

```text
$ PYTHONPATH="C:/Users/yazz9/workspace/layerb/p9/src" REA_GHIDRA_HEADLESS=on REA_ALLOWED_ROOTS="tests/fixtures/ghidra;C:\Users\yazz9\AppData\Local\Temp\claude\s\272507993740\scratchpad" REA_EXTRACT_DIR="C:\Users\yazz9\AppData\Local\Temp\claude\s\272507993740\scratchpad\\extract" python "C:\Users\yazz9\AppData\Local\Temp\claude\s\272507993740\scratchpad\\caps.py" 2>&1 | grep '^ROW' | tr -d '\r' | cut -f2-4 | sort > "/c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/ev/p9/mine.tsv"; tr -d '\r' < docs/proof/phase-9/capabilities.txt | awk '$2 ~ /^(read_only|mutate_safe|privileged_dangerous)$/ && $3 ~ /^(enabled|disabled)$/ {print $1 "\t" $2 "\t" $3}' | sort > "/c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/ev/p9/packet.tsv"; echo "packet rows: $(wc -l < "/c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/ev/p9/packet.tsv")  my rows: $(wc -l < "/c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/ev/p9/mine.tsv")"; echo 'packet rows I do not have (comm -23 packet mine):'; comm -23 "/c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/ev/p9/packet.tsv" "/c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/ev/p9/mine.tsv"; echo '[end]'
packet rows: 50  my rows: 56
packet rows I do not have (comm -23 packet mine):
[end]
[exit 0]
```


### 12. confirmed — Doctor with headless Ghidra only is HEALTHY, with the image check.

```text
$ PYTHONPATH="C:/Users/yazz9/workspace/layerb/p9/src" REA_GHIDRA_HEADLESS=on REA_ALLOWED_ROOTS=tests/fixtures/ghidra timeout 200 python -c "import sys;from rea_mcp.doctor import main;sys.exit(main())" 2>&1 | sed -n '/Smoke test/,$p' | cut -c1-260
Smoke test (read-only)
  [ok] configuration: valid; 0 warning(s)
  [ok] rea_capabilities: 50/56 enabled; 0 privileged enabled
  [ok] evidence engine (ledger_summary): ok
  [ok] registry (prompts + resources): 5 prompts, playbook readable
  [ok] corpus index: REA_KNOWLEDGE_DIR not set: built-in catalog only
  [ok] headless ghidra: image: localhost/rea-ghidra:12.1.4 was built from the pinned Ghidra and JDK

No backend URL is configured: headless Ghidra is the disassembler backend.
HEALTHY
[exit 0]
```


### 13. confirmed — Contract tests ran on real Ghidra in the real sandbox, 0 skipped: 9 passed.

```text
# command that produced the log (copied literally from my earlier call; that one call launched all three phases, the Phase 9 part is the first pytest in it):
$ SP="/c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad"; PY=/c/Users/yazz9/workspace/rea-mcp/.venv/Scripts/python.exe; unset REA_BENCH_PRIVATE; export REA_GHIDRA_CONTRACT=1; cd /c/Users/yazz9/workspace/layerb/p9 && W="$(pwd -W)"; PYTHONPATH="$W/src" $PY -m pytest -m ghidra -v -rfEs -p no:cacheprovider tests/test_phase9_contract.py > "$SP/contract-p9.log" 2>&1; echo "exit $?" >> "$SP/contract-p9.log"; cd ../p10 && W="$(pwd -W)"; PYTHONPATH="$W/src" $PY -m pytest -m ghidra -v -rfEs -p no:cacheprovider tests/test_phase9_contract.py tests/test_phase10_contract.py > "$SP/contract-p10.log" 2>&1; echo "exit $?" >> "$SP/contract-p10.log"; cd ../p11 && W="$(pwd -W)"; PYTHONPATH="$W/src" $PY -m pytest -m ghidra -v -rfEs -p no:cacheprovider tests/test_phase9_contract.py tests/test_phase10_contract.py tests/test_phase11_contract.py > "$SP/contract-p11.log" 2>&1; echo "exit $?" >> "$SP/contract-p11.log"
```

```text
$ ls -l --time-style=full-iso /c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/contract-p9.log; grep -E 'PASSED|FAILED|SKIPPED|ERROR|passed|skipped|^exit' /c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/contract-p9.log | sed 's#tests/test_phase9_contract.py::##' | cut -c1-140
-rw-r--r-- 1 YM 197121 1253 2026-12-18 18:14:43.548061500 +0300 /c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/contract-p9.log
test_open_reports_the_program PASSED      [ 11%]
test_listings_find_the_known_names PASSED [ 22%]
test_bytes_decompile_and_disassembly PASSED [ 33%]
test_edits_show_up_in_later_reads PASSED  [ 44%]
test_patch_and_save_write_only_a_new_copy PASSED [ 55%]
test_a_folder_opens_an_exe_and_its_three_dlls_in_one_call PASSED [ 66%]
test_inside_the_container_there_is_no_network_and_every_mount_is_read_only PASSED [ 77%]
test_the_server_process_never_opens_the_target_it_analyses PASSED [ 88%]
test_close_the_fixture_database_last PASSED [100%]
======================== 9 passed in 180.65s (0:03:00) ========================
exit 0
[exit 0]
```


### 14. confirmed — The image the contract tests used carries the labels the packet printed at the top of its `contract-run.log` (id, Ghidra hash, JDK hash, base digest).

```text
$ git show phase-9-provisional:docs/proof/phase-9/contract-run.log | head -8 | cut -c1-260
﻿commit 087b3c32a6906d35f3f4bdb84ab0cb165c036ee7
date 2026-12-16T23:22:55.5425605+03:00
host YM_DELL
image a2287e243f223311f1098918e458e946d80d5a716d652c457dd0521cc426b7ad
labels {"io.buildah.version":"1.43.5","io.rea-mcp.base":"docker.io/library/python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016","io.rea-mcp.ghidra.sha256":"ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db","io.rea-mcp
command: REA_GHIDRA_CONTRACT=1 pytest -m ghidra -v -rs tests/test_phase9_contract.py

============================= test session starts =============================
[exit 0]
```

```text
$ podman image inspect localhost/rea-ghidra:12.1.4 --format '{{.Id}} {{json .Labels}}' | cut -c1-600
a2287e243f223311f1098918e458e946d80d5a716d652c457dd0521cc426b7ad {"io.buildah.version":"1.43.5","io.rea-mcp.base":"docker.io/library/python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016","io.rea-mcp.ghidra.sha256":"ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db","io.rea-mcp.jdk.sha256":"bb8a93f9ae6e7a693b2b721e85dbeff26ae1a77447985a8d7afcdd9c7cf6222e"}
[exit 0]
```


### 15. confirmed — Originals are not touched: the test that patches and saves compares the original's hash before and after (the source lines).

```text
$ sed -n 241,246p tests/test_phase9_contract.py; sed -n 258p tests/test_phase9_contract.py
def test_patch_and_save_write_only_a_new_copy(live: Live, fixture_db: dict[str, object]) -> None:
    db = str(fixture_db["database"])
    q = {"database": db}
    original = live.roots / "fixture.exe"
    before = _sha(original)
    key = addr_of(live, db, "check_key")
    assert _sha(original) == before
[exit 0]
```


### 16. confirmed — Named tests in the default suite all PASSED: `patch_bytes` refused and audited without the allow list; the server never opens a target (fake); batch over a limit refused before any container starts (2 cases); router deadline leaves room for the sandbox's own; `open_database` gets the long deadline; the capability-table tests (8); the image-pin tests (13).

```text
$ PY=/c/Users/yazz9/workspace/rea-mcp/.venv/Scripts/python.exe; unset REA_BENCH_PRIVATE; cd /c/Users/yazz9/workspace/layerb/p9 && W="$(pwd -W)"; PYTHONPATH="$W/src" $PY -m pytest -v -p no:cacheprovider tests/test_phase9_headless.py::test_patch_bytes_is_refused_and_audited_without_the_allow_list tests/test_phase9_headless.py::test_the_server_never_opens_a_target_file tests/test_phase9_headless.py::test_a_batch_over_a_limit_is_refused_before_any_container_starts tests/test_phase9_headless.py::test_the_routers_deadline_leaves_room_for_the_sandboxs_own tests/test_phase9_headless.py::test_open_database_gets_the_backends_long_deadline tests/test_capability_table.py tests/test_phase9_image.py 2>&1 | grep -E "PASSED|FAILED|SKIPPED|passed|failed" | sed 's/tests\///' | cut -c1-150; grep -n "500\|50\b" src/rea_mcp/adapters/ghidra_headless.py | grep -i -E "batch|max_(files|mb)|default" | head -4; sed -n '/def test_inside_the_container/,/^def /p' tests/test_phase9_contract.py | grep -n "assert" | cut -c1-150 | head -14; git status --porcelain tests/fixtures | head -2; echo "(fixtures status above)"; grep -E "^SKIPPED" /c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/run2-p9.log | sed -E 's/^SKIPPED \[([0-9]+)\] ([^:]+):.*/\1 \2/' | awk '{a[$2]+=$1} END{for(k in a) print a[k], k}' | sort -rn
test_phase9_headless.py::test_patch_bytes_is_refused_and_audited_without_the_allow_list PASSED [  3%]
test_phase9_headless.py::test_the_server_never_opens_a_target_file PASSED [  7%]
test_phase9_headless.py::test_a_batch_over_a_limit_is_refused_before_any_container_starts[<lambda>-4 files, the limit is 3] PASSED [ 11%]
test_phase9_headless.py::test_a_batch_over_a_limit_is_refused_before_any_container_starts[<lambda>-MB, the limit is 0 MB] PASSED [ 14%]
test_phase9_headless.py::test_the_routers_deadline_leaves_room_for_the_sandboxs_own PASSED [ 18%]
test_phase9_headless.py::test_open_database_gets_the_backends_long_deadline PASSED [ 22%]
test_capability_table.py::test_every_capability_has_one_row_with_its_real_tier PASSED [ 25%]
test_capability_table.py::test_enabled_in_the_readme_means_enabled_in_rea_capabilities PASSED [ 29%]
test_capability_table.py::test_headless_ghidra_alone_with_the_gui_closed_enables_the_same_set PASSED [ 33%]
test_capability_table.py::test_planned_capabilities_have_no_backend_and_stay_off_even_when_unlocked PASSED [ 37%]
test_capability_table.py::test_nothing_is_ida_only_any_more PASSED [ 40%]
test_capability_table.py::test_patching_and_saving_stay_off_until_the_operator_allows_them PASSED [ 44%]
test_capability_table.py::test_script_eval_is_off_by_default_and_only_the_operator_turns_it_on PASSED [ 48%]
test_capability_table.py::test_the_readme_totals_match_the_table PASSED [ 51%]
test_phase9_image.py::test_inputs_with_the_pinned_hashes_pass PASSED [ 55%]
test_phase9_image.py::test_a_wrong_checksum_stops_the_build PASSED [ 59%]
test_phase9_image.py::test_a_missing_or_wrong_sized_input_stops_the_build PASSED [ 62%]
test_phase9_image.py::test_the_real_pins_are_the_published_hashes PASSED [ 66%]
test_phase9_image.py::test_the_build_is_refused_before_podman_runs_when_an_input_is_wrong PASSED [ 70%]
test_phase9_image.py::test_the_build_command_never_pulls_and_labels_the_pinned_hashes PASSED [ 74%]
test_phase9_image.py::test_the_containerfile_starts_from_a_digest_and_fetches_nothing PASSED [ 77%]
test_phase9_image.py::test_the_image_check_accepts_exactly_the_pinned_labels PASSED [ 81%]
test_phase9_image.py::test_the_doctor_passes_a_headless_setup_whose_image_has_the_pinned_labels PASSED [ 85%]
test_phase9_image.py::test_the_doctor_flags_a_missing_or_different_image PASSED [ 88%]
test_phase9_image.py::test_the_doctor_leaves_the_image_alone_when_headless_ghidra_is_off PASSED [ 92%]
test_phase9_image.py::test_the_live_check_reports_a_missing_podman_and_reads_the_image_labels PASSED [ 96%]
test_phase9_image.py::test_the_containerfile_rechecks_exactly_the_pinned_inputs PASSED [100%]
============================= 27 passed in 7.03s ==============================
139:    batch_max_files: int = 50
140:    batch_max_bytes: int = 500 * 1_000_000
159:            batch_max_files=_positive(env, BATCH_FILES_ENV, 50, ghidra_worker.BATCH_FILES_CEILING),
160:            batch_max_bytes=_positive(env, BATCH_MB_ENV, 500, 100_000) * 1_000_000,
11:    assert done.returncode == 0, done.stderr[-500:]
13:    assert facts["network"] == "blocked" and set(facts["interfaces"]) <= {"lo"}
14:    assert facts["uid"] == 65534 and facts["rootful"] is False
15:    assert facts["mounts"] == {"/": True, "/target/fixture.exe": True, "/opt/rea/ghidra_worker": True}
16:    assert facts["noexec"] == {"/tmp": True, "/project": True}
17:    assert facts["target_writable"] is False
(fixtures status above)
9 tests\test_phase9_contract.py
8 tests\platform_support.py
2 tests\test_bench_workdir.py
1 tests\test_windows_portability.py
```


### 17. confirmed — Batch defaults are 50 files and 500 MB; README names both settings.

```text
$ sed -n 136,141p src/rea_mcp/adapters/ghidra_headless.py; grep -n 'REA_BATCH_MAX' README.md
@dataclass(frozen=True, slots=True)
class HeadlessSettings:
    output_dir: Path
    batch_max_files: int = 50
    batch_max_bytes: int = 500 * 1_000_000
    image: str = ghidra_image.IMAGE
144:| `REA_BATCH_MAX_FILES` | Most files `open_database` takes from one folder (default 50). |
145:| `REA_BATCH_MAX_MB` | Most megabytes those files may add up to (default 500). A batch over either limit is refused before anything starts. |
260:- **Batch.** Give `open_database` a folder: its files (at most `REA_BATCH_MAX_FILES`, `REA_BATCH_MAX_MB` in all)
[exit 0]
```


### 18. confirmed — Review fixes are in the code: router deadline margin, patched copies created `0o600`, doctor image check in a thread.

```text
$ grep -n 'DEADLINE_MARGIN_S' src/rea_mcp/adapters/ghidra_headless.py; grep -n '0o600' src/rea_mcp/adapters/ghidra_headless.py; grep -n 'to_thread' src/rea_mcp/doctor.py
116:DEADLINE_MARGIN_S: Final = 30.0  # the router waits this much longer than the sandbox, so the sandbox's own timeout fires first
495:        return (limits.open_timeout_s if long else limits.call_timeout_s) + DEADLINE_MARGIN_S
702:        fd = open_nofollow(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
571:        checks += await asyncio.to_thread(headless, env)  # podman image inspect blocks
[exit 0]
```


### 19. confirmed — Podman machine memory "not changed; the VM already has 16 GB and 12 CPUs": what the VM reports.

```text
$ podman machine ssh "nproc; free -g | head -2" 2>&1 | tail -4
12
               total        used        free      shared  buff/cache   available
Mem:              15           0          14           0           0          14
[exit 0]
```


### 20. confirmed — G8: tasks, prompt template and checker are unchanged since `bench-freeze`, and `FREEZE.md` is unchanged.

```text
$ git diff --stat bench-freeze phase-9-provisional -- bench/tasks bench/prompt_template.md bench/rea_bench/checker.py; echo '[end of diff]'; git diff --quiet bench-freeze phase-9-provisional -- bench/FREEZE.md && echo 'bench/FREEZE.md identical to bench-freeze' || echo 'bench/FREEZE.md differs'
[end of diff]
bench/FREEZE.md identical to bench-freeze
[exit 0]
```


### 21. confirmed — G8: the private store's listing hash equals the one recorded in `bench/FREEZE.md`.

```text
$ grep -m1 -o 'Hash of the listing[^`]*`[0-9a-f]*`' bench/FREEZE.md; grep -m1 -o 'Files: [0-9]*' bench/FREEZE.md; REA_BENCH_PRIVATE='C:\Users\yazz9\workspace\rea-data\bench-private' python -I -c "import hashlib,os,pathlib;s=pathlib.Path(os.environ['REA_BENCH_PRIVATE']);l=sorted((hashlib.sha256(f.read_bytes()).hexdigest()+'  '+f.relative_to(s).as_posix() for t in ('keys','sources') for f in (s/t).rglob('*') if f.is_file()),key=lambda x:x.split('  ',1)[1]);print(len(l),hashlib.sha256(('\n'.join(l)+'\n').encode()).hexdigest())"
Hash of the listing below (SHA-256 of the lines, each ending in a newline): `aa10399e4e7fc6860bc1a460ffa5d9d528cb5d5dcc6546a706fb283f1fcc4096`
Files: 182
182 aa10399e4e7fc6860bc1a460ffa5d9d528cb5d5dcc6546a706fb283f1fcc4096
[exit 0]
```


### 22. confirmed — `rea_bench validate --complete` is OK for all 30 tasks.

```text
$ cd bench && REA_BENCH_PRIVATE='C:\Users\yazz9\workspace\rea-data\bench-private' PYTHONPATH="C:/Users/yazz9/workspace/layerb/p9/bench;C:/Users/yazz9/workspace/layerb/p9/src" python -m rea_bench validate --complete 2>&1 | tail -2
OK (30 tasks)
[exit 0]
```


### 23. confirmed — `rea_bench selftest` has 0 failed checks.

```text
$ cd bench && REA_BENCH_PRIVATE='C:\Users\yazz9\workspace\rea-data\bench-private' PYTHONPATH="C:/Users/yazz9/workspace/layerb/p9/bench;C:/Users/yazz9/workspace/layerb/p9/src" python -m rea_bench selftest 2>&1 | tail -2
PASS task binaries: no private values found
selftest: 153 checks, 0 failed
[exit 0]
```


### 24. confirmed — Bench changes since `bench-freeze` (the previous tag).

```text
$ git diff --stat bench-freeze phase-9-provisional -- bench
 bench/OWED.md                   |  4 +--
 bench/rea_bench/__main__.py     | 40 +++++++++++++++++++++++++--
 bench/rea_bench/agents/base.py  |  1 +
 bench/rea_bench/agents/mcp.py   | 61 +++++++++++++++++++++++++++++++++++++++++
 bench/rea_bench/agents/shell.py | 18 ++++++++----
 bench/rea_bench/runner.py       | 29 ++++++++++++++++----
 bench/rea_bench/workdir.py      |  6 ++--
 7 files changed, 139 insertions(+), 20 deletions(-)
[exit 0]
```


### 25. confirmed — OWED rows at the tag: the count and the rows this phase added are present with status `owed`; none says passed.

```text
$ grep -c '^| [0-9]' bench/OWED.md; grep -E '^\| (8|9|17|18) \|' bench/OWED.md | cut -c1-140
16
| 8 | 10 | Packed tier: median solve rate higher than in Phase 9 | Measured run on the packed tier | owed |
| 9 | 11 | Electron and .NET benchmark tasks pass in at least 2 of 3 runs | Measured run on the real-app tier | owed |
[exit 0]
```


### 26. confirmed — Sandbox image rebuilt at this tag from the pinned inputs: before state, the build, the image check, the state after. The rebuilt `rea-ghidra:12.1.4` has the id the packet printed (`a2287e243f22`).

```text
== before (state at 2026-12-18 18:51:37 +0300)

$ podman images --format '{{.Repository}}:{{.Tag}} {{.ID}} {{.CreatedAt}}' | grep -E 'rea-(ghidra|sandbox)'
localhost/rea-sandbox:1 a8fe1eab670c 2026-12-17 02:20:22 +0000 UTC
localhost/rea-ghidra:12.1.4 a2287e243f22 2026-12-16 19:15:49 +0000 UTC
[exit 0, 2 s]
```

```text
(from the rebuild run, build script `scratchpad\rebuild.sh`; the build's own output is `| tail -25` as the command shows; lines cut at 240 characters)
$ cd C:/Users/yazz9/workspace/layerb/p9 && PYTHONPATH="C:/Users/yazz9/workspace/layerb/p9/src" python -m rea_mcp.ghidra_image build --inputs "C:\Users\yazz9\workspace\rea-data\sandbox-inputs" 2>&1 | tail -25
[2/2] STEP 1/8: FROM docker.io/library/python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
[2/2] STEP 2/8: COPY --from=unpack /opt/jdk /opt/jdk
--> Using cache e62bdf1567dc49f3e879f9fc4bca03d61efc075951cc9c59c281fbfc1abaa86e
--> e62bdf1567dc
[2/2] STEP 3/8: COPY --from=unpack /opt/ghidra /opt/ghidra
--> Using cache 52b8977988cd235581d3fffb7a0bc3d45475ae8678857949fc70fad878ca4b40
--> 52b8977988cd
[2/2] STEP 4/8: ENV JAVA_HOME=/opt/jdk     GHIDRA_INSTALL_DIR=/opt/ghidra     PATH=/opt/jdk/bin:/usr/local/bin:/usr/bin:/bin     PYTHONDONTWRITEBYTECODE=1     PYTHONUNBUFFERED=1
--> Using cache 1c7a89e4d452b2ff6011aa07dcd7353f8db37271cd8aa939b64da9e4adcec59e
--> 1c7a89e4d452
[2/2] STEP 5/8: RUN python3 -m pip install --no-index --no-cache-dir --disable-pip-version-check --root-user-action=ignore       --find-links /opt/ghidra/Ghidra/Features/PyGhidra/pypkg/dist pyghidra==3.1.0  && python3 -I -c 'import pyghidra
--> Using cache e76b748e447007c947cd0cd6650f0c7d69e4561df1f88d4fbaf8d47815dc8819
--> e76b748e4470
[2/2] STEP 6/8: USER 65534:65534
--> Using cache 118d0e5626d51a36effc32ecb6556a85774e913f27acef9ddc711537b451c940
--> 118d0e5626d5
[2/2] STEP 7/8: WORKDIR /tmp
--> Using cache 9300c7ca473970c6dadbb88387dbddcc54651c7916769e8fe2a97dae87630608
--> 9300c7ca4739
[2/2] STEP 8/8: LABEL "io.rea-mcp.ghidra.sha256"="ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db" "io.rea-mcp.jdk.sha256"="bb8a93f9ae6e7a693b2b721e85dbeff26ae1a77447985a8d7afcdd9c7cf6222e" "io.rea-mcp.base"="docker.io/libr
--> Using cache a2287e243f223311f1098918e458e946d80d5a716d652c457dd0521cc426b7ad
[2/2] COMMIT localhost/rea-ghidra:12.1.4
--> a2287e243f22
Successfully tagged localhost/rea-ghidra:12.1.4
a2287e243f223311f1098918e458e946d80d5a716d652c457dd0521cc426b7ad
[exit 0, 69 s]

$ cd C:/Users/yazz9/workspace/layerb/p9 && PYTHONPATH="C:/Users/yazz9/workspace/layerb/p9/src" python -m rea_mcp.ghidra_image check
{
  "image": "localhost/rea-ghidra:12.1.4",
  "ok": true,
  "problems": []
}
[exit 0, 3 s]

$ podman images --format '{{.Repository}}:{{.Tag}} {{.ID}} {{.CreatedAt}}' | grep -E 'rea-(ghidra|sandbox)'
localhost/rea-sandbox:1 a8fe1eab670c 2026-12-17 02:20:22 +0000 UTC
localhost/rea-ghidra:12.1.4 a2287e243f22 2026-12-16 19:15:49 +0000 UTC
[exit 0, 1 s]
```

counts: 26 confirmed, 0 contradicted, 0 needs ym-dell (nothing I ran disagreed with the packet; the 882-vs-880 difference is two tests added after the packet's logs, shown in the 882-vs-880 row)
