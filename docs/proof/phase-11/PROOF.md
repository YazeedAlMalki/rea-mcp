# Phase 11 proof packet, Layer A (managed targets)

Branch `phase-11`, from tag `phase-10-provisional` (`1c9ae02`). Plan: `docs/plans/rea-mcp-phase-11-plan-2026-12-17.md`.
Machine: ym-dell (Windows 11, Podman 5.8.10 rootless on WSL). Every log in this folder except the SelfCAD ones ran on
commit `bd0280b` and names it, except the three `*-after-review` logs and `contract-run-before-codex-fixes.log`, which
are described in "After the pull request" below. The SelfCAD logs come from the live run described below.
Pull request: https://github.com/YazeedAlMalki/rea-mcp/pull/3 (against `phase-10`; open, not merged). Yazeed approved
Phase 11 provisionally on 2026-12-17 (Plan D: unmeasured); tag `phase-11-provisional` is the commit that records it.

The verification document (`rea-mcp-phases-8-15-verification-2026-12-05.md`) was **not readable** from ym-dell. The
checks below come from the cross-phase plan, as the plan says. Please check them against G1-G9 in that document.

## The plan's checks ("Done when")

| Check | Result | Evidence |
|---|---|---|
| 1. Seven new capabilities work on Windows in the sandbox: `app_extract`, `dotnet_types`, `dotnet_decompile`, `apk_info`, `jvm_decompile`, `apk_resources`, `wasm_text` | **passed** on small fixtures (a built Electron `.asar`, an app folder, a .NET DLL, a JAR, an APK, a `.wasm`), each run through the real tool in the real image. 63/70 capabilities enabled; two are read-only, five are `mutate_safe` | `contract-run.log` (13 of 13); `capabilities.txt` |
| 2. Electron: JS is formatted by Prettier and never run | **passed**: the planted script in the fixture did not run; `main.js` came back formatted. On SelfCAD, Prettier could **not** format the 11 `.min.js` fragments (see "What could not be done") | `contract-run.log`; `selfcad-extract.txt` |
| 3. `source_read` opens what the tools wrote | **passed**: `.xml .smali .wat .json .html .yml .csproj .htm .css .map .txt .md` are readable by line range (up to 32 MiB; outlines and symbol reads keep 2 MiB and say so); a slice no budget can carry is cut at 90,000 bytes with a marker | `tests/test_phase11_reader.py`; `contract-run.log` (`test_source_read_opens_what_app_extract_wrote`) |
| 4. Sandboxed, read-only target, allowed roots, hashed | **passed**: `--network=none`, target mounted read-only, path checked against `REA_ALLOWED_ROOTS` by metadata only, `input_sha256` computed by the worker. Outside-root paths are refused | `tests/test_phase11_backend.py`; `contract-run.log` |
| 5. G6: the server never opens the target (audit hook) | **passed**: 7 of 7 (one per capability) | `g6-audit-hook.log` |
| 6. Zip-slip canary: a hostile archive writes nothing outside its job folder | **passed**: unit tests on `check_relative` and `safe_write` (about 50 hostile names, including Windows device names, `CONIN$`, `COM¹`, `CON .txt`, undecodable names), and live tests: a hostile `.asar`, and zip files carrying `../../escape.java`, `../escape.smali`, `a/../../escape.xml`, `C:\evil.java`, `CON.java`, `dir/a:stream.xml` and a case-only duplicate, through `jvm_decompile` and `apk_resources`. Nothing was written outside the job | `tests/test_phase11_names.py`, `tests/test_phase11_extract.py`; `contract-run.log` |
| 7. Fixed limits: 20,000 files, 512 MiB, 32 MiB per file, 600 s; cancel leaves no container | **passed**: limits are truncation records, tested on the stream reader; the real sandbox was **not** run against an over-limit input. Cancel leaves no `rea-mg-` container (live test, and 0 left after the run) | `tests/test_phase11_extract.py`; `contract-run.log` |
| 8. Tools baked into the image, pinned by size and SHA-256; nothing downloaded at run time | **passed**: 16 pinned inputs (Phase 10 had 8); the build checked all 16 and smoke-tested every tool as uid 65534; the doctor checks the labels | `image-build.log`, `image-check.log`; `doctor-headless-only.log` |
| 9. One SelfCAD gap closed with a `source_read` fragment | **passed, for you to confirm** (Layer C): gap `g-e4e1643c97a0` (voxel-model) closed, backed by ConfirmedFact `f-81a0ea91f2af` and fragment `473add1fd0b8a1ba`. The other five stay open | `selfcad-extract.txt`, `selfcad-fragment.json`, `selfcad-ledger.txt` |
| 10. Electron and .NET benchmark tasks pass (2 of 3 runs) | **owed** (no runs under Plan D) | `bench/OWED.md` row 9 |
| G2: no tests lost | **passed**: baseline `925 passed, 29 skipped, 8 deselected`; now `1166 passed, 0 failed, 41 skipped, 8 deselected`. The 41 skips are 30 real-Ghidra contract tests (9 Phase 9, 8 Phase 10, 13 Phase 11; all ran separately and passed) and 11 platform skips (symlinks need admin or Developer Mode; POSIX-only). By that count the baseline would be 28 skips, not 29; its log kept only its last lines, so I could not find the one extra skip. No test failed | `pytest-baseline.log`, `pytest-full.log` |
| G3: `bench/` diff vs `phase-10-provisional` | **passed**: two files only, `bench/rea_bench/agents/mcp.py` (the `rea-mcp` agent sets `REA_EXTRACT_DIR`) and `bench/OWED.md` | `bench-checks.log` |
| G8: frozen items unchanged vs `bench-freeze` | **passed**: diff empty; store 182 files, listing hash equals FREEZE.md | `bench-checks.log` |
| Types, bench validity | `mypy --strict` on src, tests, scripts, bench: clean (124 files). `rea_bench validate --complete`: OK (30 tasks). `selftest`: 153 checks, 0 failed | `mypy.log`, `bench-checks.log` |
| Doctor | **partly**: with the real `mcp.host.json` the doctor says **UNHEALTHY**, and only for this reason: the Ghidra GUI bridge at `127.0.0.1:18080` is "listening, but http failure: ReadError". It is not something Phase 11 touched. The managed-targets, image and corpus checks are all `[ok]`. A scratch copy of the config with only the headless sandbox says **HEALTHY** | `doctor-host-config.log`, `doctor-headless-only.log` |
| You check (Layer C) | **Yours**: see the end | |

## Decisions as built
1. **P1, `.asar` read by a small parser in the worker** (standard library), not `@electron/asar`. Done.
2. **P2, fixed limits, not settings.** Only `REA_EXTRACT_DIR` is a setting. Done.
3. **P3, image tag stays `localhost/rea-sandbox:1`.** Done; the Phase 10 worktree still passes against the rebuilt image.
4. **P4, names.** Read-only: `dotnet_types`, `apk_info`. Writers (`mutate_safe`, per-session consent): `app_extract`,
   `dotnet_decompile`, `jvm_decompile`, `apk_resources`, `wasm_text`.
5. **Q1, all downloads:** done, each matched its maker's published SHA-256. Q2: all six real-app tasks count for OWED
   row 9. `ilspycmd.any` and a 16th pin, `libatomic1` (the .NET runtime needs it), as you chose.
6. **`wasm_text` has one mode (WebAssembly text).** The `decompile` mode cannot be built: the pinned wabt 1.0.42 Linux
   release has no `wasm-decompile`. No new download was added. A wasm decompiler would be a separate, hash-pinned
   download for you to approve.
7. **Outside the repo, with your "Yes":** for the live SelfCAD run, `C:\Users\yazz9\workspace\rea-data\mcp.host.json`
   was pointed at the Phase 10 venv's Python with `PYTHONPATH` set to this worktree's `src` and `REA_EXTRACT_DIR` set to
   `C:\Users\yazz9\workspace\rea-data\targets\extracted`. **At your word it was put back** to its original values
   (command `C:\Users\yazz9\workspace\rea-mcp\.venv\Scripts\python.exe`, no `PYTHONPATH`, no `REA_EXTRACT_DIR`) and checked
   identical to the saved copy (Later note: that saved copy is no longer on disk, so this comparison cannot be re-checked; LAYER-B row 16.) The doctor logs in this folder were made before that, so they show the Phase 11 settings.
8. The rest of the "Changes found while building" list is in the plan: writers have no cursor; a `note` frame and
   capped refusals; `from_environ` takes `allowed_roots`; `apk_info` uses `-s`; byte-based cache eviction; the
   2,000,000-line cap; `.gitattributes`; the `.asar.unpacked` rule; `max_seconds` sent as a whole number.

## What could not be done, or is a known limit
- **The verification document could not be read** (above).
- **Prettier cannot format the SelfCAD `.min.js` fragments.** Each file is a comma-terminated `addFactory(...)`
  fragment, not a whole program, so Prettier stops with "Unexpected token". All 11 are kept unformatted, with a note
  in the manifest. The fact was read from the unformatted line; `source_read` cut it at its token budget (32,000).
- **`node_modules` and the 20,000-file cap.** `app_extract` on an app folder walks `node_modules` against the cap, so a
  real Electron folder may be cut short (it says so in the truncation record). Point it at the app's own folder or `.asar`.
- **A single `.asar` input cannot read `.asar.unpacked` entries** (only the file is mounted). The refusal says so. Give
  the folder to read them.
- **Over-limit inputs were not run in the real sandbox**; the limits are tested on the stream reader.
- **Job folders are never pruned**; each can hold up to 512 MiB. The two SelfCAD job folders are still in
  `rea-data\targets\extracted`.
- **The SelfCAD source is not committed**, only its hash and metadata.

## Added to bench/OWED.md
Row 9 reworded (all six tasks, the four-task native-VM note, N6) and still **owed**. New row 18: the `rea-mcp` bench
agent now sets `REA_EXTRACT_DIR`, so Phase 11 tools are in play when the `rea-mcp` baseline is measured. Owed.

## Code review

Two independent reviews of `phase-10-provisional...HEAD` (standards: CLAUDE.md, README, a code-smell baseline;
spec: the Phase 11 plan). Frozen files untouched; no `Any`, `type: ignore` or `noqa` added; README table, `TIER_OF`,
models, `SKILL.md` and doctor all updated.

Fixed (commits `f207f67` and `bd0280b`, tests written first):
- **Bug:** a repeated path from the worker escaped as a raw `FileExistsError` (and put a host path in the error). It
  is now a bad stream, and the job folder is discarded.
- **Bug:** a path too long for Windows ended the whole job. That file is now refused with a reason and the job goes on.
- **Slow:** the case-clash check re-read the folder for every file (quadratic for thousands of files in one folder).
  It now reads each folder once per job.
- **Windows names:** `CONIN$`, `CONOUT$`, `COM¹-³`, `LPT¹-³` and `CON .txt` were not refused. They are now.
- **Undecodable names:** a Linux file name with undecodable bytes could not go into a frame header and killed the job.
  Now refused by the server's name check, and shown with `?` in the worker.
- **Memory:** `source_read`'s 32 MiB limit let a file of millions of newlines cost gigabytes of line index. Files over
  2,000,000 lines are refused, and the cache counts the index.
- **Gap:** `app_extract` writes `.css .htm .txt .md .map`, which `source_read` refused. Now readable. This broke one
  old Phase 3 test that used `notes.txt` as its example of an unsupported type; its example is now `notes.bin`
  (same intent: an unsupported type is refused).
- **Weak tests:** the zip-slip contract test used only a name whose suffix the tools never keep; it now uses `.java`,
  `.smali` and `.xml` names, device names and a case-only duplicate. The wasm test now checks the real output
  (`(func (;0;)`, `i32.add`, the `add` export). My first guess at it (`(func $add`) was wrong: the fixture has no name
  section; the tool output has no function names.
- **Docs:** the README listed the five writers under "database edits"; they write to disk. Moved to their own line.

Not changed, for you to judge:
- **Unflagged risk, symlinked `.asar.unpacked`:** the "never follows links" check looks only at the last path part. A
  hostile `x.asar.unpacked` that is a link could expose files from inside the container image (read-only mount; only
  the image's own files, not the host's). Low impact; not fixed.
- **A tool's whole output is buffered** before the 64 MB cap is checked; the container's 4 GB limit is the only bound.
- **`input_sha256` is computed after streaming** and counts against the 600 s deadline, so a slow tool plus a huge APK
  could give a false `truncated: time` and no hash.
- **The capabilities listing** gives the generic "no backend supports this" for writers when `REA_EXTRACT_DIR` is
  unset (no test pins a better message). Same as Phase 10's `yara_scan` note.
- **Smells (judgement):** `wire` in `managed.py` is always `{}` but is passed around; the worker ignores the
  `max_files` and `max_bytes` it is sent; `_ManagedArgs` and `_ManagedWriteArgs` repeat fields; `_fold` is defined
  twice; `RefusedOut` also carries non-error summaries, which inflates `refused_count`; `router.py` special-cases
  `AppExtractArgs` by type; `_states` in `managed.py` grows without limit; import order in `router.py` and `doctor.py`.
- **A target whose name is odd** is renamed `file0.bin` inside the container, so an error can name that instead of
  the original, and the `.wat` stem for `wasm_text` comes from it.
- **One test-count note** (G2 above): one baseline skip I could not account for.

## After the pull request (2026-12-17)

PR #3 was opened with the Phase 11 work plus a fix to headless Ghidra `disasm`. Codex reviewed it; CI (Ubuntu and
Windows, Python 3.12 and 3.13) passed on every push.

**Headless `disasm` on a data address (`b1a5e86`).** For an address outside every function, `disasm` listed the
instructions *from* that address onward, so a data address showed whatever code came next. It now says the address is
not code; code outside a function still lists from its own instruction. Tests: `tests/test_phase11_java_disasm.py`
(Java played by fakes; three of five failed before the fix) and one live test,
`test_disassembling_a_data_address_says_it_is_not_code` in `tests/test_phase9_contract.py`. The live test uses the PE
header at the image base (data that sits before `.text`) and the banner string. With the old `disasm` it failed:
real Ghidra returned code from `0x140001000` for the image base. With the fix it passes. My first version of the live
test used only the banner string, which sits after all the code, so the old code found nothing to list and the test
did not show the bug; that is why the image-base case was added.

**The two Codex comments (`21448d4`, tests written first).** Both were valid.
1. *Recovered source-map content must stay readable by `source_read`.* A source named `App.vue`, `App.jsx` or with no
   suffix (a webpack module) was written under that name, which `source_read` refuses, and the `.map` itself was
   replaced. Now `managed_worker/sourcemap.py` writes such a source with `.txt` added (`src/App.vue.txt`); names the
   reader already opens are left alone. The worker's suffix list is a copy of the reader's (the image does not carry the
   evidence engine); a test keeps the two equal. If the new name collides with another source, the later one is
   refused and listed in the manifest.
2. *A multibyte name over 255 bytes ended the whole job on Linux.* `check_relative` limits a segment to 255
   characters, which a name of 100 CJK characters passes while being 300 bytes. The write raised `ENAMETOOLONG`, not
   `FileNotFoundError`, and `read_job_stream` discarded the job. Now that one file is refused with a note and the job
   goes on. Other OS errors (full disk, no permission) still end the job; a test covers that. `check_relative` is
   unchanged: the byte limit belongs to the host filesystem.

**Live contract tests, `REA_GHIDRA_CONTRACT=1 pytest -m ghidra`, real Ghidra in rootless Podman on ym-dell:**

| Run | Result | Log |
|---|---|---|
| Before the Codex fixes, on `b1a5e86` | 30 passed, 0 failed (9 Phase 9, 8 Phase 10, 13 Phase 11) | `contract-run-before-codex-fixes.log` |
| After, on `21448d4` | **31 passed, 0 failed** (the new live `disasm` test makes 10 for Phase 9) | `contract-run-after-review.log` |

**Whole suite on `21448d4`:** `pytest` 1175 passed, 0 failed, 43 skipped, 8 deselected (`pytest-full-after-review.log`;
the 43 skips are the 31 contract tests, which run apart, and 12 others: 8 symlink tests that need Developer Mode, 3 POSIX-only, and 1 bench test that needs `REA_BENCH_PRIVATE`, which was not set for this run; see `skips-after-review.log`). `mypy --strict` on src, tests,
scripts and bench: clean, 125 files (`mypy-after-review.log`). The benchmark was not run.

## You check (Layer C)
Open the ledger (`rea_query` `ledger_list`, episode `selfcad`). Confirm that ConfirmedFact `f-81a0ea91f2af` has a
`source_read` fragment as its proof (`473add1fd0b8a1ba`), and that its text really contains the schema it claims:
`getVoxelRequest` returns `{status, result, cost, promptId}`, and `jsonToSVX` reads `result` as layers whose `cubes`
strings are `a,b,color` triples joined by `;`. The five other gaps (point-cloud, revolve, bridge, follow-path,
custom-shape) are still open. `selfcad-ledger.txt` has the same text.
