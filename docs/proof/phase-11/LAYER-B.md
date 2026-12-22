# Phase 11, Layer B (fresh-session verification)

confirmed = I ran the command below and this is its literal output.

Labels used: `confirmed`, `contradicted`, `needs ym-dell`. Nothing else. Each row below is one claim, the label, and the
command with the output I saw. A command that is not a pytest launch was run from the tag's own worktree (a detached
checkout of `phase-11-provisional` = `b11693f` under `C:\Users\yazz9\workspace\layerb\p11`, now removed; rows 3 and 4 show the worktree list before and after).
`[exit N]` at the end of a block is the exit code my collector appended. Some lines were cut with `cut -c1-N` inside the command itself, as the command shows.
`docs/proof/phase-11/PROOF.md` is untouched. This file does not approve the phase: that stays with the owner (Layer C).
This file replaces the earlier version (commit e02c7c7). Claims for which I kept no literal output were dropped, not carried over.
- The packet's logs name `bd0280b` (and `21448d4` for the after-review logs); the tag is later than both.


### 1. confirmed — The code I ran is the code at `phase-11-provisional` (import path inside the verifier worktree).

```text
$ PYTHONPATH="C:/Users/yazz9/workspace/layerb/p11/src" python -c "import rea_mcp, sys; print(rea_mcp.__file__)"
C:\Users\yazz9\workspace\layerb\p11\src\rea_mcp\__init__.py
[exit 0]
```


### 2. confirmed — The worktree is exactly the tag `phase-11-provisional` (`git describe --tags --exact-match`, and the commit it is on).

```text
$ git -C C:/Users/yazz9/workspace/layerb/p11 describe --tags --exact-match
phase-11-provisional
[exit 0]
```

```text
$ git -C C:/Users/yazz9/workspace/layerb/p11 rev-parse HEAD
b11693ff9c4417b18c4840131c01979b1ac76e62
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


### 6. confirmed — Branch was cut from `phase-10-provisional`: merge-base, the commit that tag points at, and the number of commits since.

```text
$ git merge-base phase-10-provisional phase-11-provisional; git rev-parse phase-10-provisional'^{commit}'; git rev-list --count phase-10-provisional..phase-11-provisional
1c9ae024af0db97025b04ddeaf1ee706e8a8483a
1c9ae024af0db97025b04ddeaf1ee706e8a8483a
22
[exit 0]
```


### 7. confirmed — Clean full suite, one run alone in the worktree: 1176 passed, 42 skipped, 0 failed (run with `REA_BENCH_PRIVATE` set).

```text
# command that produced the log (copied literally from my earlier call; the Phase 11 pytest is the one that writes run2-p11.log):
$ SP="/c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad"; export REA_BENCH_PRIVATE='C:\Users\yazz9\workspace\rea-data\bench-private'; cd /c/Users/yazz9/workspace/layerb/p11 && PYTHONPATH=$PWD/src /c/Users/yazz9/workspace/rea-mcp/.venv/Scripts/python.exe -m pytest -q -rfEs -p no:cacheprovider > "$SP/run2-p11.log" 2>&1; echo "exit $?" >> "$SP/run2-p11.log"
```

```text
$ ls -l --time-style=full-iso /c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/run2-p11.log; tail -n 3 /c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/run2-p11.log | cut -c1-200
-rw-r--r-- 1 YM 197121 5983 2026-12-18 18:08:04.760593000 +0300 /c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/run2-p11.log
SKIPPED [1] tests\test_windows_portability.py:148: POSIX-only: this platform has no O_NOFOLLOW kernel flag
1176 passed, 42 skipped, 8 deselected in 278.34s (0:04:38)
exit 0
[exit 0]
```


### 8. contradicted — OPEN: the packet says 0 failed. In my first launch of the suites, the Phase 11 log ended `1 failed, 1175 passed, 42 skipped`. That launch had two runs writing into the same log file, the failing test's name was overwritten, and I have not reproduced the failure or identified the test (I was told not to re-run the suites for this round). Nothing here says it was a flake. The one clean run (the clean-suite row) has 0 failed. Left open for the owner: re-run on ym-dell and read the FAILED line.

> **Owner note, 2026-12-22: accepted as closed by Yazeed.** Not seen again; the cause and the test were never identified. One full run on ym-dell of
> branch `checks-phases-11-13` at `c343725` (Phase 13 code, not the `phase-11-provisional` tag): 1700 passed, 0 failed, 58 skipped. The finding below stays as written.

```text
$ ls -l --time-style=full-iso /c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/pytest-p11.log; grep -n -E 'passed|failed|^exit|FAILED' /c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/pytest-p11.log | cut -c1-200; wc -l /c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/pytest-p11.log
-rw-r--r-- 1 YM 197121 7373 2026-12-18 18:02:11.701595800 +0300 /c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/pytest-p11.log
53:1176 passed, 42 skipped, 8 deselected in 331.44s (0:05:31)
65:1 failed, 1175 passed, 42 skipped, 8 deselected in 328.39s (0:05:28)
66:exit 1
67:exit 0
67 /c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/pytest-p11.log
[exit 0]
```

```text
$ sed -n 55,67p /c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/pytest-p11.log | cut -c1-160
SKIPPED [1] tests\test_phase9_contract.py:144: real-Ghidra contract tests run on ym-dell with REA_GHIDRA_CONTRACT=1 (not requested)
SKIPPED [1] tests\test_phase9_contract.py:165: real-Ghidra contract tests run on ym-dell with REA_GHIDRA_CONTRACT=1 (not requested)
SKIPPED [1] tests\test_phase9_contract.py:195: real-Ghidra contract tests run on ym-dell with REA_GHIDRA_CONTRACT=1 (not requested)
SKIPPED [1] tests\test_phase9_contract.py:214: real-Ghidra contract tests run on ym-dell with REA_GHIDRA_CONTRACT=1 (not requested)
SKIPPED [1] tests\test_phase9_contract.py:255: real-Ghidra contract tests run on ym-dell with REA_GHIDRA_CONTRACT=1 (not requested)
SKIPPED [1] tests\test_phase9_contract.py:282: real-Ghidra contract tests run on ym-dell with REA_GHIDRA_CONTRACT=1 (not requested)
SKIPPED [1] tests\test_phase9_contract.py:330: real-Ghidra contract tests run on ym-dell with REA_GHIDRA_CONTRACT=1 (not requested)
SKIPPED [1] tests\test_phase9_contract.py:364: real-Ghidra contract tests run on ym-dell with REA_GHIDRA_CONTRACT=1 (not requested)
SKIPPED [1] tests\test_phase9_contract.py:375: real-Ghidra contract tests run on ym-dell with REA_GHIDRA_CONTRACT=1 (not requested)
SKIPPED [1] tests\test_windows_portability.py:148: POSIX-only: this platform has no O_NOFOLLOW kernel flag
1 failed, 1175 passed, 42 skipped, 8 deselected in 328.39s (0:05:28)
exit 1
exit 0
[exit 0]
```


### 9. confirmed — 1176/42 vs the packet's 1175/43: the one extra pass is the bench test that skips when `REA_BENCH_PRIVATE` is unset (one skip at `test_bench_private.py:437`).

```text
$ PY=/c/Users/yazz9/workspace/rea-mcp/.venv/Scripts/python.exe; unset REA_BENCH_PRIVATE; cd /c/Users/yazz9/workspace/layerb/p10 && W="$(pwd -W)"; echo "--- P10: skip count of bench-private test with REA_BENCH_PRIVATE unset"; PYTHONPATH="$W/src" $PY -m pytest -q -rs -p no:cacheprovider tests/test_bench_private.py 2>&1 | tail -4 | cut -c1-200; echo "--- P10 claim: unicode digit in REA_BATCH_MAX_FILES crashes config loading (pre-existing Phase 9 bug)"; PYTHONPATH="$W/src" REA_GHIDRA_HEADLESS=on REA_BATCH_MAX_FILES='²' $PY -c "
from rea_mcp.core.config import load_config
import os
try:
    load_config(os.environ); print('no error')
except Exception as e:
    print(type(e).__name__, str(e)[:150])
" 2>&1 | tail -3; grep -rn "def load_config" src | head -2; echo "--- git facts"; cd ../p9; echo "bench-freeze..p9: $(git rev-list --count bench-freeze..HEAD) commits; merge-base $(git merge-base bench-freeze HEAD | cut -c1-7)"; git diff --stat 087b3c3 HEAD -- tests | tail -3
--- output (the first part of that call; the call's second check used a wrong module name, its output is not used and is not shown)
--- P10: skip count of bench-private test with REA_BENCH_PRIVATE unset
..............................s....................                      [100%]

=========================== short test summary info ===========================

SKIPPED [1] tests\test_bench_private.py:437: REA_BENCH_PRIVATE is not set

50 passed, 1 skipped in 92.16s (0:01:32)
```


### 10. confirmed — `mypy --strict` clean on `src tests scripts bench` (125 files).

```text
$ PYTHONPATH="C:/Users/yazz9/workspace/layerb/p11/src" MYPYPATH="C:/Users/yazz9/workspace/layerb/p11/src:C:/Users/yazz9/workspace/layerb/p11/tests" python -m mypy --strict src tests scripts bench 2>&1 | tail -3
Success: no issues found in 125 source files
[exit 0]
```


### 11. confirmed — Capabilities with `REA_EXTRACT_DIR` set: the rows that are not enabled (63 of 70 are enabled; `yara_scan` and the six privileged tools are off).

```text
$ PYTHONPATH="C:/Users/yazz9/workspace/layerb/p11/src" REA_GHIDRA_HEADLESS=on REA_ALLOWED_ROOTS="tests/fixtures/ghidra;C:\Users\yazz9\AppData\Local\Temp\claude\s\272507993740\scratchpad" REA_EXTRACT_DIR="C:\Users\yazz9\AppData\Local\Temp\claude\s\272507993740\scratchpad\\extract" python "C:\Users\yazz9\AppData\Local\Temp\claude\s\272507993740\scratchpad\\caps.py" 2>&1 | grep -v -P '\tenabled$'
imports: C:\Users\yazz9\workspace\layerb\p11\src\rea_mcp\__init__.py
63/70 enabled
ROW	yara_scan	read_only	disabled
ROW	patch_bytes	privileged_dangerous	disabled
ROW	patch_asm	privileged_dangerous	disabled
ROW	write_memory	privileged_dangerous	disabled
ROW	save_database	privileged_dangerous	disabled
ROW	script_eval	privileged_dangerous	disabled
ROW	debugger_control	privileged_dangerous	disabled
[exit 0]
```


### 12. confirmed — Every one of the packet's capability rows (the seven new ones) is in my listing with the same tier and state; none missing.

```text
$ PYTHONPATH="C:/Users/yazz9/workspace/layerb/p11/src" REA_GHIDRA_HEADLESS=on REA_ALLOWED_ROOTS="tests/fixtures/ghidra;C:\Users\yazz9\AppData\Local\Temp\claude\s\272507993740\scratchpad" REA_EXTRACT_DIR="C:\Users\yazz9\AppData\Local\Temp\claude\s\272507993740\scratchpad\\extract" python "C:\Users\yazz9\AppData\Local\Temp\claude\s\272507993740\scratchpad\\caps.py" 2>&1 | grep '^ROW' | tr -d '\r' | cut -f2-4 | sort > "/c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/ev/p11/mine.tsv"; tr -d '\r' < docs/proof/phase-11/capabilities.txt | awk '$2 ~ /^(read_only|mutate_safe|privileged_dangerous)$/ && $3 ~ /^(enabled|disabled)$/ {print $1 "\t" $2 "\t" $3}' | sort > "/c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/ev/p11/packet.tsv"; echo "packet rows: $(wc -l < "/c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/ev/p11/packet.tsv")  my rows: $(wc -l < "/c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/ev/p11/mine.tsv")"; echo 'packet rows I do not have (comm -23 packet mine):'; comm -23 "/c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/ev/p11/packet.tsv" "/c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/ev/p11/mine.tsv"; echo '[end]'
packet rows: 7  my rows: 70
packet rows I do not have (comm -23 packet mine):
[end]
[exit 0]
```


### 13. confirmed — 63/70 needs `REA_EXTRACT_DIR`, and that variable is documented, so the packet's claim holds as written for a documented setting. Without it the count is 58/70. The five writers need it: README lines 146, 187, 346 and CHANGELOG line 8 say so, the doctor prints it, and the packet's `doctor-headless-only.log` shows the folder set. The packet's `capabilities.txt` line `63/70 capabilities enabled` does not itself name the variable (the grep below finds nothing in it).

```text
$ PYTHONPATH="C:/Users/yazz9/workspace/layerb/p11/src" REA_GHIDRA_HEADLESS=on REA_ALLOWED_ROOTS="tests/fixtures/ghidra;C:\Users\yazz9\AppData\Local\Temp\claude\s\272507993740\scratchpad" python "C:\Users\yazz9\AppData\Local\Temp\claude\s\272507993740\scratchpad\\caps.py" 2>&1 | head -2
imports: C:\Users\yazz9\workspace\layerb\p11\src\rea_mcp\__init__.py
58/70 enabled
[exit 0]
```

```text
$ PYTHONPATH="C:/Users/yazz9/workspace/layerb/p11/src" REA_GHIDRA_HEADLESS=on REA_ALLOWED_ROOTS=tests/fixtures/ghidra timeout 200 python -c "import sys;from rea_mcp.doctor import main;sys.exit(main())" 2>&1 | sed -n '/Smoke test/,$p' | cut -c1-260
Smoke test (read-only)
  [ok] configuration: valid; 0 warning(s)
  [ok] rea_capabilities: 58/70 enabled; 0 privileged enabled
  [ok] evidence engine (ledger_summary): ok
  [ok] registry (prompts + resources): 6 prompts, playbook readable
  [ok] corpus index: REA_KNOWLEDGE_DIR not set: built-in catalog only
  [ok] headless ghidra: image: localhost/rea-sandbox:1 was built from the 16 pinned inputs (Ghidra, JDK, triage tools, managed-target tools)
  [ok] managed targets: extract folder: REA_EXTRACT_DIR is not set: dotnet_types and apk_info work; the five extractors are off

No backend URL is configured: headless Ghidra is the disassembler backend.
HEALTHY
[exit 0]
```

```text
$ PYTHONPATH="C:/Users/yazz9/workspace/layerb/p11/src" REA_GHIDRA_HEADLESS=on REA_ALLOWED_ROOTS=tests/fixtures/ghidra REA_EXTRACT_DIR="C:\Users\yazz9\AppData\Local\Temp\claude\s\272507993740\scratchpad\\extract" REA_ALLOWED_ROOTS="tests/fixtures/ghidra;C:\Users\yazz9\AppData\Local\Temp\claude\s\272507993740\scratchpad" timeout 200 python -c "import sys;from rea_mcp.doctor import main;sys.exit(main())" 2>&1 | sed -n '/Smoke test/,$p' | cut -c1-260
Smoke test (read-only)
  [ok] configuration: valid; 0 warning(s)
  [ok] rea_capabilities: 63/70 enabled; 0 privileged enabled
  [ok] evidence engine (ledger_summary): ok
  [ok] registry (prompts + resources): 6 prompts, playbook readable
  [ok] corpus index: REA_KNOWLEDGE_DIR not set: built-in catalog only
  [ok] headless ghidra: image: localhost/rea-sandbox:1 was built from the 16 pinned inputs (Ghidra, JDK, triage tools, managed-target tools)
  [ok] managed targets: extract folder: C:\Users\yazz9\AppData\Local\Temp\claude\s\272507993740\scratchpad\extract (inside REA_ALLOWED_ROOTS; each job is a new folder there)

No backend URL is configured: headless Ghidra is the disassembler backend.
HEALTHY
[exit 0]
```

```text
$ grep -n 'REA_EXTRACT_DIR' README.md | cut -c1-170; grep -n 'REA_EXTRACT_DIR' CHANGELOG.md | cut -c1-170
146:| `REA_EXTRACT_DIR` | Absolute folder, inside `REA_ALLOWED_ROOTS`, where `app_extract`, `dotnet_decompile`, `jvm_decompile`, `apk_resources` and `wasm_text` write eac
167:| `rea_mutate` | mutate-safe (27) | Evidence ledger: `ledger_record_fact`, `ledger_record_hypothesis`, `ledger_promote`, `ledger_refute`, `ledger_declare_gap`, `ledge
187:- **off until an extract folder is set**: the five managed-target writers need `REA_EXTRACT_DIR`, a folder
346:The five writers need `REA_EXTRACT_DIR` (a folder inside `REA_ALLOWED_ROOTS`, so `source_read` can open the
348:`<REA_EXTRACT_DIR>/<capability>-<UTC time>-<token>/` holding `files/` (the extracted text) and `manifest.json` (one
8:- Managed targets (on with `REA_GHIDRA_HEADLESS=on`; the writers also need `REA_EXTRACT_DIR`): `dotnet_types` and
13:  (`files/` and `manifest.json`) under `REA_EXTRACT_DIR`. A cancel stops the container and removes the folder.
[exit 0]
```

```text
$ git show phase-11-provisional:docs/proof/phase-11/capabilities.txt | grep -n -i 'REA_EXTRACT_DIR'

[exit 1]
```

```text
$ git show phase-11-provisional:docs/proof/phase-11/doctor-headless-only.log | grep -n -i 'enabled\|extract' | cut -c1-220
9:  [ok] rea_capabilities: 63/70 enabled; 0 privileged enabled
14:  [ok] managed targets: extract folder: C:\Users\yazz9\workspace\rea-data\targets\extracted (inside REA_ALLOWED_ROOTS; each job is a new folder there)
[exit 0]
```


### 14. confirmed — Doctor with the real host config is UNHEALTHY only because the Ghidra GUI bridge at 127.0.0.1:18080 fails with ReadError, as the packet says; it also prints the corpus line (4,058 documents).

```text
$ PYTHONPATH="C:/Users/yazz9/workspace/layerb/p11/src" timeout 200 python -c "import sys;from rea_mcp.doctor import main;sys.exit(main())" --host-config 'C:\Users\yazz9\workspace\rea-data\mcp.host.json' 2>&1 | cut -c1-240 | head -40
Disassembler backends
Backend         Endpoint         Configured as  Status                                               Profile  Capabilities
--------------  ---------------  -------------  ---------------------------------------------------  -------  ------------
IDA (Pro/Free)  127.0.0.1:13337  ida-pro        not reachable                                        -        -
Ghidra          127.0.0.1:18080  ghidra         something is listening, but http failure: ReadError  -        -

Ghidra at http://127.0.0.1:18080: something is listening, but http failure: ReadError

Smoke test (read-only)
  [ok] configuration: valid; 0 warning(s)
  [ok] rea_capabilities: 58/70 enabled; 0 privileged enabled
  [ok] evidence engine (ledger_summary): ok
  [ok] registry (prompts + resources): 6 prompts, playbook readable
  [ok] corpus index: 4058 documents in 15 categories, 0 skipped; search answers
  [ok] headless ghidra: image: localhost/rea-sandbox:1 was built from the 16 pinned inputs (Ghidra, JDK, triage tools, managed-target tools)
  [ok] managed targets: extract folder: REA_EXTRACT_DIR is not set: dotnet_types and apk_info work; the five extractors are off

UNHEALTHY
  - no configured backend is live and usable (open IDA or Ghidra with its MCP bridge, or unset the URLs)
[exit 0]
```

```text
$ git show phase-11-provisional:docs/proof/phase-11/doctor-host-config.log | cut -c1-240 | head -30
Disassembler backends
Backend         Endpoint         Configured as  Status                                               Profile  Capabilities
--------------  ---------------  -------------  ---------------------------------------------------  -------  ------------
IDA (Pro/Free)  127.0.0.1:13337  ida-pro        not reachable                                        -        -
Ghidra          127.0.0.1:18080  ghidra         something is listening, but http failure: ReadError  -        -

Ghidra at http://127.0.0.1:18080: something is listening, but http failure: ReadError

Smoke test (read-only)
  [ok] configuration: valid; 0 warning(s)
  [ok] rea_capabilities: 63/70 enabled; 0 privileged enabled
  [ok] evidence engine (ledger_summary): ok
  [ok] registry (prompts + resources): 6 prompts, playbook readable
  [ok] corpus index: 4058 documents in 15 categories, 0 skipped; search answers
  [ok] headless ghidra: image: localhost/rea-sandbox:1 was built from the 16 pinned inputs (Ghidra, JDK, triage tools, managed-target tools)
  [ok] managed targets: extract folder: C:\Users\yazz9\workspace\rea-data\targets\extracted (inside REA_ALLOWED_ROOTS; each job is a new folder there)

UNHEALTHY
  - no configured backend is live and usable (open IDA or Ghidra with its MCP bridge, or unset the URLs)
exit 1
(commit bd0280bf78b6c290b4c14a61797e2bfc3fa50661; 2026-12-17T15:46:43+03:00; config: C:/Users/yazz9/workspace/rea-data/mcp.host.json)
[exit 0]
```


### 15. confirmed — Host config has no `PYTHONPATH` and no `REA_EXTRACT_DIR`, and its command is the main checkout's `.venv` Python (as the packet says it was put back to).

```text
$ grep -n -E '"command"|PYTHONPATH|REA_EXTRACT_DIR|REA_GHIDRA_HEADLESS|GHIDRA_URL|18080|8080' /c/Users/yazz9/workspace/rea-data/mcp.host.json | cut -c1-200; echo ---; grep -c -E 'PYTHONPATH|REA_EXTRACT_DIR' /c/Users/yazz9/workspace/rea-data/mcp.host.json
4:      "command": "C:\\Users\\yazz9\\workspace\\rea-mcp\\.venv\\Scripts\\python.exe",
15:        "REA_GHIDRA_URL": "http://127.0.0.1:18080",
16:        "REA_GHIDRA_HEADLESS": "on"
---
0
[exit 1]
```


### 16. contradicted — The packet says the restored host config is "identical to the saved copy" (`PROOF.md` line 49). That saved copy does not exist. I looked for `mcp.host*` anywhere under `C:\Users\yazz9\workspace` (depth 6) and for `mcp.host.json*` in `rea-data`: the only files are `mcp.host.json` (changed 2026-12-17), `mcp.host.json.bak` (2026-11-08) and `mcp.host.json.bak2` (2026-11-09). Both backups are from November, older than Phase 11, and both differ from the current file (diffs below). So "identical" cannot be checked and the comparison it names is not there.

```text
$ grep -n 'identical to the saved copy' docs/proof/phase-11/PROOF.md | cut -c1-200; grep -n '^63/70' docs/proof/phase-11/capabilities.txt
49:   identical to the saved copy. The doctor logs in this folder were made before that, so they show the Phase 11 settings.
9:63/70 capabilities enabled
[exit 0]
```

```text
$ ls -l --time-style=full-iso /c/Users/yazz9/workspace/rea-data/mcp.host.json* ; find /c/Users/yazz9/workspace -maxdepth 6 -iname 'mcp.host*' 2>/dev/null
-rw-r--r-- 1 YM 197121 734 2026-12-17 17:24:01.046596200 +0300 /c/Users/yazz9/workspace/rea-data/mcp.host.json
-rw-r--r-- 1 YM 197121 696 2026-11-08 22:24:59.768230300 +0300 /c/Users/yazz9/workspace/rea-data/mcp.host.json.bak
-rw-r--r-- 1 YM 197121 695 2026-11-09 00:51:06.894766800 +0300 /c/Users/yazz9/workspace/rea-data/mcp.host.json.bak2
/c/Users/yazz9/workspace/rea-data/mcp.host.json
/c/Users/yazz9/workspace/rea-data/mcp.host.json.bak
/c/Users/yazz9/workspace/rea-data/mcp.host.json.bak2
[exit 0]
```

```text
$ cd /c/Users/yazz9/workspace/rea-data && diff mcp.host.json.bak mcp.host.json; echo "[diff .bak exit $?]"; diff mcp.host.json.bak2 mcp.host.json; echo "[diff .bak2 exit $?]"
15c15,16
<         "REA_GHIDRA_URL": "http://127.0.0.1:18080"
---
>         "REA_GHIDRA_URL": "http://127.0.0.1:18080",
>         "REA_GHIDRA_HEADLESS": "on"
[diff .bak exit 1]
15c15,16
<         "REA_GHIDRA_URL": "http://127.0.0.1:8080"
---
>         "REA_GHIDRA_URL": "http://127.0.0.1:18080",
>         "REA_GHIDRA_HEADLESS": "on"
[diff .bak2 exit 1]
[exit 0]
```


### 17. confirmed — Contract tests ran, 0 skipped: 31 passed (10 Phase 9, 8 Phase 10, 13 Phase 11).

```text
# command that produced the log (copied literally from my earlier call; that one call launched all three phases, the Phase 11 part is the third pytest in it):
$ SP="/c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad"; PY=/c/Users/yazz9/workspace/rea-mcp/.venv/Scripts/python.exe; unset REA_BENCH_PRIVATE; export REA_GHIDRA_CONTRACT=1; cd /c/Users/yazz9/workspace/layerb/p9 && W="$(pwd -W)"; PYTHONPATH="$W/src" $PY -m pytest -m ghidra -v -rfEs -p no:cacheprovider tests/test_phase9_contract.py > "$SP/contract-p9.log" 2>&1; echo "exit $?" >> "$SP/contract-p9.log"; cd ../p10 && W="$(pwd -W)"; PYTHONPATH="$W/src" $PY -m pytest -m ghidra -v -rfEs -p no:cacheprovider tests/test_phase9_contract.py tests/test_phase10_contract.py > "$SP/contract-p10.log" 2>&1; echo "exit $?" >> "$SP/contract-p10.log"; cd ../p11 && W="$(pwd -W)"; PYTHONPATH="$W/src" $PY -m pytest -m ghidra -v -rfEs -p no:cacheprovider tests/test_phase9_contract.py tests/test_phase10_contract.py tests/test_phase11_contract.py > "$SP/contract-p11.log" 2>&1; echo "exit $?" >> "$SP/contract-p11.log"
```

```text
$ ls -l --time-style=full-iso /c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/contract-p11.log; grep -E 'FAILED|SKIPPED|ERROR|passed|skipped|^exit' /c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/contract-p11.log | cut -c1-150; for f in 9 10 11; do echo -n "phase$f contract tests PASSED: "; grep -c "test_phase${f}_contract.py.* PASSED" /c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/contract-p11.log; done
-rw-r--r-- 1 YM 197121 3472 2026-12-18 18:23:07.301230400 +0300 /c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad/contract-p11.log
======================= 31 passed in 278.72s (0:04:38) ========================
exit 0
phase9 contract tests PASSED: 10
phase10 contract tests PASSED: 8
phase11 contract tests PASSED: 13
[exit 0]
```


### 18. confirmed — The 13 Phase 11 contract tests, by name, all PASSED.

```text
$ SP="/c/Users/yazz9/AppData/Local/Temp/claude/s/272507993740/scratchpad"; grep -c SKIPPED $SP/contract-p11.log; grep "test_phase11_contract" $SP/contract-p11.log | sed 's/.*:://; s/ PASSED.*//' | cut -c1-120; cd /c/Users/yazz9/workspace/layerb/p11 && grep -rln "audit" tests/test_phase11_*.py | head; grep -n "def test.*audit_hook\|def test.*g6\|def test.*never_open" tests/test_phase11_*.py | head
0
test_app_extract_formats_main_js_and_never_runs_the_planted_script
test_app_extract_takes_an_app_folder_with_its_asar_inside
test_source_read_opens_what_app_extract_wrote
test_a_hostile_asar_stays_inside_the_job_folder
test_dotnet_types_lists_the_fixture_class
test_dotnet_decompile_returns_the_source_with_the_hidden_method
test_apk_info_names_the_package
test_jvm_decompile_returns_java
test_apk_resources_returns_smali_and_the_manifest
test_a_zip_with_path_entries_writes_nothing_outside_the_job[jvm_decompile-jvm/fixture.jar-slip.jar]
test_a_zip_with_path_entries_writes_nothing_outside_the_job[apk_resources-android/fixture.apk-slip.apk]
test_wasm_text_returns_wat
test_cancel_leaves_no_container
tests/test_phase11_backend.py
tests/test_phase11_backend.py:524:def test_the_server_never_opens_the_input(capability: Capability, tmp_path: Path, opened: list[str]) -> None:
```


### 19. confirmed — G6: the server never opens the target, 7 cases (one per capability).

```text
$ cd /c/Users/yazz9/workspace/layerb/p11 && W="$(pwd -W)"; unset REA_BENCH_PRIVATE; PYTHONPATH="$W/src" /c/Users/yazz9/workspace/rea-mcp/.venv/Scripts/python.exe -m pytest -q -p no:cacheprovider tests/test_phase11_backend.py -k "never_opens_the_input" 2>&1 | tail -n 3; grep -n "^Layer\|G6\|audit" docs/proof/phase-11/PROOF.md | head -20; ls docs/proof/phase-11
.......                                                                  [100%]

7 passed, 42 deselected in 4.45s
```


### 20. confirmed — Fixed limits in the source: 20,000 files, 512 MiB, 600 s. (The packet says the sandbox was never run against an over-limit input; I did not do that either.)

```text
$ sed -n 108,112p src/rea_mcp/core/extract.py

    max_files: int = 20_000
    max_bytes: int = 512 << 20
    max_file_bytes: int = 32 << 20
    max_seconds: float = 600.0
[exit 0]
```


### 21. confirmed — SelfCAD ledger entries exist: file length, hits for the fact id, the gap id, the fragment id, the last three records, and the two job folders.

```text
$ wc -l ledger/live-phase11__selfcad.jsonl; grep -c 'f-81a0ea91f2af' ledger/live-phase11__selfcad.jsonl; grep -c 'g-e4e1643c97a0' ledger/live-phase11__selfcad.jsonl; grep -c '473add1fd0b8a1ba' ledger/live-phase11__selfcad.jsonl; cut -c1-150 ledger/live-phase11__selfcad.jsonl | tail -3; ls targets/extracted
9 ledger/live-phase11__selfcad.jsonl
1
2
2
{"seq":5,"prev":"cdb2b45a23f455c31c7c1956d487610c5290bfd4924620820d757937e8c0a706","at":1797510108,"event":{"type":"gap","id":"g-4b200eb88de4","reason
{"seq":6,"prev":"bec379c0d49b6486c4f5f98a99dd171dcb0f7a1ec2a448c22db6435771c70bc4","at":1797510289,"event":{"type":"fact","id":"f-81a0ea91f2af","origi
{"seq":7,"prev":"341a944c44c8d192b244d3cff9de244a5ef1baaa927b52f523fa263ffc8cf567","at":1797510289,"event":{"type":"gap_closed","gap_id":"g-e4e1643c97
app_extract-20261217T122212Z-39e1b2b7
app_extract-20261217T122633Z-a8294f9a
[exit 0]
```


### 22. confirmed — `CLAUDE.md` still says 3,842 documents while the doctor prints 4,058 (the plan already notes this).

```text
$ grep -n '3,842' CLAUDE.md | cut -c1-160
51:- Knowledge corpus is clean Markdown only — exactly 3,842 docs from the 15 reference repos, no `.git`, hidden
[exit 0]
```


### 23. confirmed — G8: tasks, prompt template and checker are unchanged since `bench-freeze`, and `FREEZE.md` is unchanged.

```text
$ git diff --stat bench-freeze phase-11-provisional -- bench/tasks bench/prompt_template.md bench/rea_bench/checker.py; echo '[end of diff]'; git diff --quiet bench-freeze phase-11-provisional -- bench/FREEZE.md && echo 'bench/FREEZE.md identical to bench-freeze' || echo 'bench/FREEZE.md differs'
[end of diff]
bench/FREEZE.md identical to bench-freeze
[exit 0]
```


### 24. confirmed — G8: the private store's listing hash equals the one recorded in `bench/FREEZE.md`.

```text
$ grep -m1 -o 'Hash of the listing[^`]*`[0-9a-f]*`' bench/FREEZE.md; grep -m1 -o 'Files: [0-9]*' bench/FREEZE.md; REA_BENCH_PRIVATE='C:\Users\yazz9\workspace\rea-data\bench-private' python -I -c "import hashlib,os,pathlib;s=pathlib.Path(os.environ['REA_BENCH_PRIVATE']);l=sorted((hashlib.sha256(f.read_bytes()).hexdigest()+'  '+f.relative_to(s).as_posix() for t in ('keys','sources') for f in (s/t).rglob('*') if f.is_file()),key=lambda x:x.split('  ',1)[1]);print(len(l),hashlib.sha256(('\n'.join(l)+'\n').encode()).hexdigest())"
Hash of the listing below (SHA-256 of the lines, each ending in a newline): `aa10399e4e7fc6860bc1a460ffa5d9d528cb5d5dcc6546a706fb283f1fcc4096`
Files: 182
182 aa10399e4e7fc6860bc1a460ffa5d9d528cb5d5dcc6546a706fb283f1fcc4096
[exit 0]
```


### 25. confirmed — `rea_bench validate --complete` is OK for all 30 tasks.

```text
$ cd bench && REA_BENCH_PRIVATE='C:\Users\yazz9\workspace\rea-data\bench-private' PYTHONPATH="C:/Users/yazz9/workspace/layerb/p11/bench;C:/Users/yazz9/workspace/layerb/p11/src" python -m rea_bench validate --complete 2>&1 | tail -2
OK (30 tasks)
[exit 0]
```


### 26. confirmed — `rea_bench selftest` has 0 failed checks.

```text
$ cd bench && REA_BENCH_PRIVATE='C:\Users\yazz9\workspace\rea-data\bench-private' PYTHONPATH="C:/Users/yazz9/workspace/layerb/p11/bench;C:/Users/yazz9/workspace/layerb/p11/src" python -m rea_bench selftest 2>&1 | tail -2
PASS task binaries: no private values found
selftest: 153 checks, 0 failed
[exit 0]
```


### 27. confirmed — Bench changes since `phase-10-provisional` (the previous tag).

```text
$ git diff --stat phase-10-provisional phase-11-provisional -- bench
 bench/OWED.md                 | 3 ++-
 bench/rea_bench/agents/mcp.py | 4 +++-
 2 files changed, 5 insertions(+), 2 deletions(-)
[exit 0]
```


### 28. confirmed — OWED rows at the tag: the count and the rows this phase added are present with status `owed`; none says passed.

```text
$ grep -c '^| [0-9]' bench/OWED.md; grep -E '^\| (8|9|17|18) \|' bench/OWED.md | cut -c1-140
18
| 8 | 10 | Packed tier: median solve rate higher than in Phase 9 | Measured run on the packed tier | owed |
| 9 | 11 | Electron and .NET benchmark tasks pass in at least 2 of 3 runs. All six count (Yazeed, 2026-12-17): `dotnet-01`, `dotnet-02`, `do
| 17 | 10 | Triage tier: solve rate improves over Phase 9 | Measured run. The frozen benchmark has no tier named triage (its tiers are crack
| 18 | 11 | The `rea-mcp` bench agent now sets `REA_EXTRACT_DIR` (inside its work folder), so the Phase 11 tools are in play whenever the `r
[exit 0]
```


### 29. confirmed — Sandbox image rebuilt at this tag from the 16 pinned inputs: the rebuild gives image id `a8fe1eab670c…`, the id the packet's logs print, and the image check passes.

```text
$ git show phase-11-provisional:docs/proof/phase-11/image-build.log | tail -n 4 | cut -c1-200
--> a8fe1eab670c
Successfully tagged localhost/rea-sandbox:1
a8fe1eab670c1ab40da85c552a013d60f9f640d062141f80275079a5732d4d91
exit 0
[exit 0]
```

```text
(from the rebuild run, build script `scratchpad\rebuild.sh`; the build's own output is `| tail -25` as the command shows; lines cut at 240 characters)
$ cd C:/Users/yazz9/workspace/layerb/p11 && PYTHONPATH="C:/Users/yazz9/workspace/layerb/p11/src" python -m rea_mcp.ghidra_image build --inputs "C:\Users\yazz9\workspace\rea-data\sandbox-inputs" 2>&1 | tail -25
--> c6db2e627a37
[2/2] STEP 14/20: COPY --from=unpack /in/lief-1.0.0-cp312-abi3-manylinux_2_28_x86_64.whl      /in/yara_python-4.5.4-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl /wheels/
--> Using cache 7dd10640860fe3da88eab335f5d2732e6a06bdeb83dbe02832eb0cd10ce22150
--> 7dd10640860f
[2/2] STEP 15/20: ENV JAVA_HOME=/opt/jdk     GHIDRA_INSTALL_DIR=/opt/ghidra     DOTNET_ROOT=/opt/dotnet     DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1     DOTNET_CLI_TELEMETRY_OPTOUT=1     DOTNET_gcServer=0     PATH=/opt/jdk/bin:/opt/node/bin:
--> Using cache beb30d88217b327dc7a386909a107131da60433d351b67ebc8f77f732a51e764
--> beb30d88217b
[2/2] STEP 16/20: RUN python3 -m pip install --no-index --no-cache-dir --disable-pip-version-check --root-user-action=ignore       --find-links /opt/ghidra/Ghidra/Features/PyGhidra/pypkg/dist pyghidra==3.1.0  && python3 -I -c 'import pyghid
--> Using cache 46eeac941320c07ce1442269047ca6a83d425e1b98aba65f93a086063a9a8e87
--> 46eeac941320
[2/2] STEP 17/20: USER 65534:65534
--> Using cache c27d26a7b7bca20cad29562ad2cf8b206221223f0b3894aa5e797aec05b8f5a0
--> c27d26a7b7bc
[2/2] STEP 18/20: WORKDIR /tmp
--> Using cache cf4df632a49a20bf99c8458dc7d0c757b8ca0e52c6216e0b8793fa354ac65bb3
--> cf4df632a49a
[2/2] STEP 19/20: RUN python3 -I -c 'import lief, yara; print("lief", lief.__version__, "yara", yara.__version__)'  && LD_LIBRARY_PATH=/opt/die/lib /opt/die/bin/diec --version  && /opt/triage/capa --version  && /opt/triage/floss --version  
--> Using cache 62c0248e7508947f848ce2c2002f00f471625ec3cfc7ac9730c8ad3fcc2c9e69
--> 62c0248e7508
[2/2] STEP 20/20: LABEL "io.rea-mcp.ghidra.sha256"="ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db" "io.rea-mcp.jdk.sha256"="bb8a93f9ae6e7a693b2b721e85dbeff26ae1a77447985a8d7afcdd9c7cf6222e" "io.rea-mcp.die.sha256"="4d8561
--> Using cache a8fe1eab670c1ab40da85c552a013d60f9f640d062141f80275079a5732d4d91
[2/2] COMMIT localhost/rea-sandbox:1
--> a8fe1eab670c
Successfully tagged localhost/rea-sandbox:1
a8fe1eab670c1ab40da85c552a013d60f9f640d062141f80275079a5732d4d91
[exit 0, 102 s]

$ cd C:/Users/yazz9/workspace/layerb/p11 && PYTHONPATH="C:/Users/yazz9/workspace/layerb/p11/src" python -m rea_mcp.ghidra_image check
{
  "image": "localhost/rea-sandbox:1",
  "ok": true,
  "problems": []
}
[exit 0, 3 s]

$ podman images --format '{{.Repository}}:{{.Tag}} {{.ID}} {{.CreatedAt}}' | grep -E 'rea-(ghidra|sandbox)'
localhost/rea-sandbox:1 a8fe1eab670c 2026-12-17 02:20:22 +0000 UTC
localhost/rea-ghidra:12.1.4 a2287e243f22 2026-12-16 19:15:49 +0000 UTC
[exit 0, 1 s]
```

```text
== restore check
done
```

counts: 27 confirmed, 2 contradicted, 0 needs ym-dell
