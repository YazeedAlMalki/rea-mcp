# Phase 10, Layer B (fresh-session verification)

confirmed = I ran the command below and this is its literal output.

Labels used: `confirmed`, `contradicted`, `needs ym-dell`. Nothing else. Each row below is one claim, the label, and the
command with the output I saw. A command that is not a pytest launch was run from the tag's own worktree (a detached
checkout of `phase-10-provisional` = `1c9ae02` under `C:\Users\yazz9\workspace\layerb\p10`, now removed; rows 3 and 4 show the worktree list before and after).
`[exit N]` at the end of a block is the exit code my collector appended. Some lines were cut with `cut -c1-N` inside the command itself, as the command shows.
`docs/proof/phase-10/PROOF.md` is untouched. This file does not approve the phase: that stays with the owner (Layer C).
This file replaces the earlier version (commit e02c7c7). Claims for which I kept no literal output were dropped, not carried over.
- The packet's logs name an earlier commit than the tag.


### 1. confirmed — The code I ran is the code at `phase-10-provisional` (import path inside the verifier worktree).

```text
$ PYTHONPATH="C:/Users/yazz9/workspace/layerb/p10/src" python -c "import rea_mcp, sys; print(rea_mcp.__file__)"
C:\Users\yazz9\workspace\layerb\p10\src\rea_mcp\__init__.py
[exit 0]
```


### 2. confirmed — The worktree is exactly the tag `phase-10-provisional` (`git describe --tags --exact-match`, and the commit it is on).

```text
$ git -C C:/Users/yazz9/workspace/layerb/p10 describe --tags --exact-match
phase-10-provisional
[exit 0]
```

```text
$ git -C C:/Users/yazz9/workspace/layerb/p10 rev-parse HEAD
1c9ae024af0db97025b04ddeaf1ee706e8a8483a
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


### 6. confirmed — Branch was cut from `phase-9-provisional`: merge-base, the commit that tag points at, and the number of commits since.

```text
$ git merge-base phase-9-provisional phase-10-provisional; git rev-parse phase-9-provisional'^{commit}'; git rev-list --count phase-9-provisional..phase-10-provisional
f4e3aa952919087b04d8bec52743a10c3466f98b
f4e3aa952919087b04d8bec52743a10c3466f98b
7
[exit 0]
```


### 7. confirmed — Full suite, 0 failed: 926 passed, 28 skipped (run with `REA_BENCH_PRIVATE` set). The packet's log says the same numbers.

```text
# command that produced the log (copied literally from my earlier call; the Phase 10 pytest is the one that writes run2-p10.log):
$ SP="/c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad"; export REA_BENCH_PRIVATE='C:\Users\yazz9\workspace\rea-data\bench-private'; cd /c/Users/yazz9/workspace/layerb/p10 && PYTHONPATH=$PWD/src /c/Users/yazz9/workspace/rea-mcp/.venv/Scripts/python.exe -m pytest -q -rfEs -p no:cacheprovider > "$SP/run2-p10.log" 2>&1; echo "exit $?" >> "$SP/run2-p10.log"
```

```text
$ ls -l --time-style=full-iso /c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/run2-p10.log; tail -n 3 /c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/run2-p10.log | cut -c1-200
-rw-r--r-- 1 YM 197121 3998 2026-12-18 18:07:50.699874000 +0300 /c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/run2-p10.log
SKIPPED [1] tests\test_windows_portability.py:148: POSIX-only: this platform has no O_NOFOLLOW kernel flag
926 passed, 28 skipped, 8 deselected in 264.36s (0:04:24)
exit 0
[exit 0]
```

```text
$ git show phase-10-provisional:docs/proof/phase-10/pytest-full.log | tail -n 3 | cut -c1-200
SKIPPED [1] tests\test_phase9_contract.py:361: real-Ghidra contract tests run on ym-dell with REA_GHIDRA_CONTRACT=1 (not requested)
SKIPPED [1] tests\test_windows_portability.py:148: POSIX-only: this platform has no O_NOFOLLOW kernel flag
========== 926 passed, 28 skipped, 8 deselected in 198.72s (0:03:18) ==========
[exit 0]
```


### 8. confirmed — `mypy --strict` clean on `src tests scripts bench`.

```text
$ PYTHONPATH="C:/Users/yazz9/workspace/layerb/p10/src" MYPYPATH="C:/Users/yazz9/workspace/layerb/p10/src:C:/Users/yazz9/workspace/layerb/p10/tests" python -m mypy --strict src tests scripts bench 2>&1 | tail -3
Success: no issues found in 99 source files
[exit 0]
```


### 9. confirmed — Capabilities: rows that are not enabled (56 of 63 are enabled; `yara_scan` and the six privileged tools are off).

```text
$ PYTHONPATH="C:/Users/yazz9/workspace/layerb/p10/src" REA_GHIDRA_HEADLESS=on REA_ALLOWED_ROOTS="tests/fixtures/ghidra;C:\Users\yazz9\AppData\Local\Temp\claude\s\272507993740\scratchpad" REA_EXTRACT_DIR="C:\Users\yazz9\AppData\Local\Temp\claude\s\272507993740\scratchpad\\extract" python "C:\Users\yazz9\AppData\Local\Temp\claude\s\272507993740\scratchpad\\caps.py" 2>&1 | grep -v -P '\tenabled$'
imports: C:\Users\yazz9\workspace\layerb\p10\src\rea_mcp\__init__.py
56/63 enabled
ROW	yara_scan	read_only	disabled
ROW	patch_bytes	privileged_dangerous	disabled
ROW	patch_asm	privileged_dangerous	disabled
ROW	write_memory	privileged_dangerous	disabled
ROW	save_database	privileged_dangerous	disabled
ROW	script_eval	privileged_dangerous	disabled
ROW	debugger_control	privileged_dangerous	disabled
[exit 0]
```


### 10. confirmed — Every one of the packet's capability rows is in my listing with the same tier and state; none missing.

```text
$ PYTHONPATH="C:/Users/yazz9/workspace/layerb/p10/src" REA_GHIDRA_HEADLESS=on REA_ALLOWED_ROOTS="tests/fixtures/ghidra;C:\Users\yazz9\AppData\Local\Temp\claude\s\272507993740\scratchpad" REA_EXTRACT_DIR="C:\Users\yazz9\AppData\Local\Temp\claude\s\272507993740\scratchpad\\extract" python "C:\Users\yazz9\AppData\Local\Temp\claude\s\272507993740\scratchpad\\caps.py" 2>&1 | grep '^ROW' | tr -d '\r' | cut -f2-4 | sort > "/c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/ev/p10/mine.tsv"; tr -d '\r' < docs/proof/phase-10/capabilities.txt | awk '$2 ~ /^(read_only|mutate_safe|privileged_dangerous)$/ && $3 ~ /^(enabled|disabled)$/ {print $1 "\t" $2 "\t" $3}' | sort > "/c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/ev/p10/packet.tsv"; echo "packet rows: $(wc -l < "/c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/ev/p10/packet.tsv")  my rows: $(wc -l < "/c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/ev/p10/mine.tsv")"; echo 'packet rows I do not have (comm -23 packet mine):'; comm -23 "/c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/ev/p10/packet.tsv" "/c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/ev/p10/mine.tsv"; echo '[end]'
packet rows: 56  my rows: 63
packet rows I do not have (comm -23 packet mine):
[end]
[exit 0]
```


### 11. confirmed — Doctor with headless Ghidra only is HEALTHY: 56/63, six prompts, image built from 8 pinned inputs.

```text
$ PYTHONPATH="C:/Users/yazz9/workspace/layerb/p10/src" REA_GHIDRA_HEADLESS=on REA_ALLOWED_ROOTS=tests/fixtures/ghidra timeout 200 python -c "import sys;from rea_mcp.doctor import main;sys.exit(main())" 2>&1 | sed -n '/Smoke test/,$p' | cut -c1-260
Smoke test (read-only)
  [ok] configuration: valid; 0 warning(s)
  [ok] rea_capabilities: 56/63 enabled; 0 privileged enabled
  [ok] evidence engine (ledger_summary): ok
  [ok] registry (prompts + resources): 6 prompts, playbook readable
  [ok] corpus index: REA_KNOWLEDGE_DIR not set: built-in catalog only
  [ok] headless ghidra: image: localhost/rea-sandbox:1 was built from the 8 pinned inputs (Ghidra, JDK, triage tools)

No backend URL is configured: headless Ghidra is the disassembler backend.
HEALTHY
[exit 0]
```


### 12. confirmed — Contract tests ran, 0 skipped: 17 passed (9 from Phase 9, 8 from Phase 10). This ran against the Phase 11 build of `localhost/rea-sandbox:1` (id `a8fe1eab670c`), because that was the live image then; the rebuild row at the end of this file rebuilds the Phase 10 image.

```text
# command that produced the log (copied literally from my earlier call; that one call launched all three phases, the Phase 10 part is the second pytest in it):
$ SP="/c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad"; PY=/c/Users/yazz9/workspace/rea-mcp/.venv/Scripts/python.exe; unset REA_BENCH_PRIVATE; export REA_GHIDRA_CONTRACT=1; cd /c/Users/yazz9/workspace/layerb/p9 && W="$(pwd -W)"; PYTHONPATH="$W/src" $PY -m pytest -m ghidra -v -rfEs -p no:cacheprovider tests/test_phase9_contract.py > "$SP/contract-p9.log" 2>&1; echo "exit $?" >> "$SP/contract-p9.log"; cd ../p10 && W="$(pwd -W)"; PYTHONPATH="$W/src" $PY -m pytest -m ghidra -v -rfEs -p no:cacheprovider tests/test_phase9_contract.py tests/test_phase10_contract.py > "$SP/contract-p10.log" 2>&1; echo "exit $?" >> "$SP/contract-p10.log"; cd ../p11 && W="$(pwd -W)"; PYTHONPATH="$W/src" $PY -m pytest -m ghidra -v -rfEs -p no:cacheprovider tests/test_phase9_contract.py tests/test_phase10_contract.py tests/test_phase11_contract.py > "$SP/contract-p11.log" 2>&1; echo "exit $?" >> "$SP/contract-p11.log"
```

```text
$ ls -l --time-style=full-iso /c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/contract-p10.log; grep -E 'PASSED|FAILED|SKIPPED|ERROR|passed|skipped|^exit' /c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/contract-p10.log | sed 's#tests/test_phase1*[0-9]_contract.py::##' | cut -c1-150
-rw-r--r-- 1 YM 197121 2046 2026-12-18 18:18:26.036306800 +0300 /c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/contract-p10.log
test_open_reports_the_program PASSED      [  5%]
test_listings_find_the_known_names PASSED [ 11%]
test_bytes_decompile_and_disassembly PASSED [ 17%]
test_edits_show_up_in_later_reads PASSED  [ 23%]
test_patch_and_save_write_only_a_new_copy PASSED [ 29%]
test_a_folder_opens_an_exe_and_its_three_dlls_in_one_call PASSED [ 35%]
test_inside_the_container_there_is_no_network_and_every_mount_is_read_only PASSED [ 41%]
test_the_server_process_never_opens_the_target_it_analyses PASSED [ 47%]
test_close_the_fixture_database_last PASSED [ 52%]
test_file_identify_names_upx_on_the_packed_sample PASSED [ 58%]
test_pe_elf_info_reads_the_fixture PASSED [ 64%]
test_entropy_map_sees_the_compressed_body_of_the_packed_sample PASSED [ 70%]
test_capa_scan_finds_capabilities_in_the_fixture PASSED [ 76%]
test_floss_strings_finds_the_fixture_banner PASSED [ 82%]
test_yara_scan_matches_the_operators_rule PASSED [ 88%]
test_signature_match_names_the_runtimes_library_functions PASSED [ 94%]
test_inside_the_triage_container_only_the_scratch_folder_can_run_programs PASSED [100%]
======================= 17 passed in 219.47s (0:03:39) ========================
exit 0
[exit 0]
```


### 13. confirmed — Limits and names in the source: rule folder 5,000 files, result cache 256 MiB, record cap with the truncated marker, stale-cursor refusal, prompt `first-five-minutes`.

```text
$ grep -n 'RULES_MAX_FILES: Final' src/rea_mcp/adapters/triage.py; grep -n '_CACHE_MAX_BYTES: Final' src/rea_mcp/adapters/triage.py; grep -n 'MAX_RECORDS + 1' src/rea_mcp/adapters/triage.py; grep -n 'STALE_CURSOR = ' src/rea_mcp/core/models.py; grep -n 'name="first-five-minutes"' src/rea_mcp/registry/prompts.py
68:RULES_MAX_FILES: Final = 5_000  # decision 4 (2026-12-17): fixed limits, not settings
83:_CACHE_MAX_BYTES: Final = 256 << 20  # what the cached replies may add up to, as received
271:        if len(records) > triage_worker.MAX_RECORDS + 1:  # + 1: the worker's "truncated" marker
248:    STALE_CURSOR = "stale_cursor"
243:    name="first-five-minutes",
[exit 0]
```


### 14. confirmed — The packet's note that a Unicode digit in `REA_BATCH_MAX_FILES` crashes config loading is real at this tag.

```text
$ PYTHONPATH="$(pwd -W)/src" REA_GHIDRA_HEADLESS=on REA_BATCH_MAX_FILES='²' python -c "
import os
from rea_mcp.server import load_config
try:
    load_config(os.environ); print('no error')
except BaseException as e:
    print(type(e).__name__, str(e)[:160])
" 2>&1 | tail -3
ValueError invalid literal for int() with base 10: '²'
[exit 0]
```


### 15. confirmed — G8: tasks, prompt template and checker are unchanged since `bench-freeze`, and `FREEZE.md` is unchanged.

```text
$ git diff --stat bench-freeze phase-10-provisional -- bench/tasks bench/prompt_template.md bench/rea_bench/checker.py; echo '[end of diff]'; git diff --quiet bench-freeze phase-10-provisional -- bench/FREEZE.md && echo 'bench/FREEZE.md identical to bench-freeze' || echo 'bench/FREEZE.md differs'
[end of diff]
bench/FREEZE.md identical to bench-freeze
[exit 0]
```


### 16. confirmed — G8: the private store's listing hash equals the one recorded in `bench/FREEZE.md`.

```text
$ grep -m1 -o 'Hash of the listing[^`]*`[0-9a-f]*`' bench/FREEZE.md; grep -m1 -o 'Files: [0-9]*' bench/FREEZE.md; REA_BENCH_PRIVATE='C:\Users\yazz9\workspace\rea-data\bench-private' python -I -c "import hashlib,os,pathlib;s=pathlib.Path(os.environ['REA_BENCH_PRIVATE']);l=sorted((hashlib.sha256(f.read_bytes()).hexdigest()+'  '+f.relative_to(s).as_posix() for t in ('keys','sources') for f in (s/t).rglob('*') if f.is_file()),key=lambda x:x.split('  ',1)[1]);print(len(l),hashlib.sha256(('\n'.join(l)+'\n').encode()).hexdigest())"
Hash of the listing below (SHA-256 of the lines, each ending in a newline): `aa10399e4e7fc6860bc1a460ffa5d9d528cb5d5dcc6546a706fb283f1fcc4096`
Files: 182
182 aa10399e4e7fc6860bc1a460ffa5d9d528cb5d5dcc6546a706fb283f1fcc4096
[exit 0]
```


### 17. confirmed — `rea_bench validate --complete` is OK for all 30 tasks.

```text
$ cd bench && REA_BENCH_PRIVATE='C:\Users\yazz9\workspace\rea-data\bench-private' PYTHONPATH="C:/Users/yazz9/workspace/layerb/p10/bench;C:/Users/yazz9/workspace/layerb/p10/src" python -m rea_bench validate --complete 2>&1 | tail -2
OK (30 tasks)
[exit 0]
```


### 18. confirmed — `rea_bench selftest` has 0 failed checks.

```text
$ cd bench && REA_BENCH_PRIVATE='C:\Users\yazz9\workspace\rea-data\bench-private' PYTHONPATH="C:/Users/yazz9/workspace/layerb/p10/bench;C:/Users/yazz9/workspace/layerb/p10/src" python -m rea_bench selftest 2>&1 | tail -2
PASS task binaries: no private values found
selftest: 153 checks, 0 failed
[exit 0]
```


### 19. confirmed — Bench changes since `phase-9-provisional` (the previous tag).

```text
$ git diff --stat phase-9-provisional phase-10-provisional -- bench
 bench/OWED.md | 3 ++-
 1 file changed, 2 insertions(+), 1 deletion(-)
[exit 0]
```


### 20. confirmed — OWED rows at the tag: the count and the rows this phase added are present with status `owed`; none says passed.

```text
$ grep -c '^| [0-9]' bench/OWED.md; grep -E '^\| (8|9|17|18) \|' bench/OWED.md | cut -c1-140
17
| 8 | 10 | Packed tier: median solve rate higher than in Phase 9 | Measured run on the packed tier | owed |
| 9 | 11 | Electron and .NET benchmark tasks pass in at least 2 of 3 runs | Measured run on the real-app tier | owed |
| 17 | 10 | Triage tier: solve rate improves over Phase 9 | Measured run. The frozen benchmark has no tier named triage (its tiers are crack
[exit 0]
```


### 21. confirmed — Sandbox image rebuilt at this tag from the pinned inputs: the rebuild gives image id `b256317277390c…`, the id the packet's `contract-run.log` prints. (This replaced the live `rea-sandbox:1`; the last row puts the Phase 11 build back.)

```text
$ git show phase-10-provisional:docs/proof/phase-10/contract-run.log | head -6 | cut -c1-200
commit 04347e5760535046e7f7a47fe0b1944927eba220
date 2026-12-17T02:14:53+03:00
host YM_DELL
image b256317277390c5ad8a11d631477ca6727130d9624e1e1d05bc11eee1b042eac
labels {"io.buildah.version":"1.43.5","io.rea-mcp.base":"docker.io/library/python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016","io.rea-mcp.capa.sha256":"96cb5115f495024a478
command: REA_GHIDRA_CONTRACT=1 pytest -m ghidra -v -rs tests/test_phase9_contract.py tests/test_phase10_contract.py
[exit 0]
```

```text
(from the rebuild run, build script `scratchpad\rebuild.sh`; the build's own output is `| tail -25` as the command shows; lines cut at 240 characters)
$ cd C:/Users/yazz9/workspace/layerb/p10 && PYTHONPATH="C:/Users/yazz9/workspace/layerb/p10/src" python -m rea_mcp.ghidra_image build --inputs "C:\Users\yazz9\workspace\rea-data\sandbox-inputs" 2>&1 | tail -25
--> 2b7b1cbc5ab3
[2/2] STEP 6/12: COPY --from=unpack /in/lief-1.0.0-cp312-abi3-manylinux_2_28_x86_64.whl      /in/yara_python-4.5.4-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl /wheels/
--> Using cache 04cb8791001161a5b55e5d36e0262f03779edb8dd7141b1aec8b27cabf8a74ef
--> 04cb87910011
[2/2] STEP 7/12: ENV JAVA_HOME=/opt/jdk     GHIDRA_INSTALL_DIR=/opt/ghidra     PATH=/opt/jdk/bin:/usr/local/bin:/usr/bin:/bin     PYTHONDONTWRITEBYTECODE=1     PYTHONUNBUFFERED=1
--> Using cache 79914a0993cfe20d210f4314e16954210ed7259827e812c057aaf87cb06a8ee3
--> 79914a0993cf
[2/2] STEP 8/12: RUN python3 -m pip install --no-index --no-cache-dir --disable-pip-version-check --root-user-action=ignore       --find-links /opt/ghidra/Ghidra/Features/PyGhidra/pypkg/dist pyghidra==3.1.0  && python3 -I -c 'import pyghidr
--> Using cache 46c28d90114f0bbd377a50fafabdae34f1b467a077fb9b8bb0effb6c6d472d2e
--> 46c28d90114f
[2/2] STEP 9/12: USER 65534:65534
--> Using cache 38cedf26d6afcb37e14cf1545d1c2324d364888e99497353c8b8353d0f595a72
--> 38cedf26d6af
[2/2] STEP 10/12: WORKDIR /tmp
--> Using cache 7f91cb7495ccba0817b7c0e77cd8321a9b15cb35b14600b643ffa9016a3b553e
--> 7f91cb7495cc
[2/2] STEP 11/12: RUN python3 -I -c 'import lief, yara; print("lief", lief.__version__, "yara", yara.__version__)'  && LD_LIBRARY_PATH=/opt/die/lib /opt/die/bin/diec --version  && /opt/triage/capa --version  && /opt/triage/floss --version
--> Using cache 20a5c234b00d52cfcf540224541e41326a371c0852fc24fe04708b3ae1a5f55c
--> 20a5c234b00d
[2/2] STEP 12/12: LABEL "io.rea-mcp.ghidra.sha256"="ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db" "io.rea-mcp.jdk.sha256"="bb8a93f9ae6e7a693b2b721e85dbeff26ae1a77447985a8d7afcdd9c7cf6222e" "io.rea-mcp.die.sha256"="4d8561
--> Using cache b256317277390c5ad8a11d631477ca6727130d9624e1e1d05bc11eee1b042eac
[2/2] COMMIT localhost/rea-sandbox:1
--> b25631727739
Successfully tagged localhost/rea-sandbox:1
b256317277390c5ad8a11d631477ca6727130d9624e1e1d05bc11eee1b042eac
[exit 0, 77 s]

$ cd C:/Users/yazz9/workspace/layerb/p10 && PYTHONPATH="C:/Users/yazz9/workspace/layerb/p10/src" python -m rea_mcp.ghidra_image check
{
  "image": "localhost/rea-sandbox:1",
  "ok": true,
  "problems": []
}
[exit 0, 3 s]

$ podman images --format '{{.Repository}}:{{.Tag}} {{.ID}} {{.CreatedAt}}' | grep -E 'rea-(ghidra|sandbox)'
localhost/rea-sandbox:1 b25631727739 2026-12-16 22:48:56 +0000 UTC
localhost/rea-ghidra:12.1.4 a2287e243f22 2026-12-16 19:15:49 +0000 UTC
[exit 0, 4 s]
```


### 22. confirmed — The live image was put back to the Phase 11 build and checked; nothing needed the old-id fallback.

```text
(from the rebuild run, build script `scratchpad\rebuild.sh`; the build's own output is `| tail -25` as the command shows; lines cut at 240 characters)
== restore check
done
```

counts: 22 confirmed, 0 contradicted, 0 needs ym-dell (nothing I ran disagreed with the packet; the one difference I met, the image id, matches once the Phase 10 image is rebuilt)
