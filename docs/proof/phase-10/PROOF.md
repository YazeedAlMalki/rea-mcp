# Phase 10 proof packet, Layer A (triage layer)

Branch `phase-10`, from tag `phase-9-provisional` (`f4e3aa9`). Plan: `docs/plans/rea-mcp-phase-10-plan-2026-12-17.md`.
Machine: ym-dell (Windows 11, Podman 5.8.10 rootless on WSL). Every log in this folder ran on commit `04347e5`
and names it.

## The plan's checks ("Done when")

| Check | Result | Evidence |
|---|---|---|
| 1. Seven read-only capabilities work on Windows with no disassembler open | **passed**: `file_identify`, `pe_elf_info`, `entropy_map`, `capa_scan`, `floss_strings`, `yara_scan` each ran the real tool in the real image on `fixture.exe` and the UPX-packed `packed-01.exe`; `signature_match` named `__scrt_acquire_startup_lock`, `_onexit`, `atexit` and not the fixture's own `check_key`. All read-only tier. 56/63 enabled with the Ghidra GUI closed; `yara_scan` is off until `REA_YARA_RULES` is set (decision 4) | `contract-run.log` (8 Phase 10 tests); `capabilities.txt`; `tests/test_capability_table.py` in `pytest-full.log` |
| 2. Everything that reads a target runs in the sandbox; G6 for all 7 | **passed**: an audit hook sees no open of the target by the server for the six file checks and for `signature_match` (fakes); the real-sandbox G6 test from Phase 9 passes again. The server only stats the file (and the rules folder's metadata) | `tests/test_phase10_triage.py` in `pytest-full.log`; `contract-run.log` |
| 3. Tools baked into the image, pinned by version and SHA-256; nothing downloaded at run time | **passed**: eight inputs pinned by name, size, SHA-256 and image label (`ghidra_image.py`); the build checks all eight and smoke-tests every tool as uid 65534; the doctor checks the labels (`doctor.log`, image id and labels at the top of `contract-run.log`). At run time: `--pull=never`, `--network=none`, and the probe inside a real triage container finds no network. There is no separate "nothing downloaded" test; these two cover it | `tests/test_phase10_image.py`; `contract-run.log` |
| 4. Sixth playbook in the prompt list | **passed**: `first-five-minutes`; the doctor reports 6 prompts | `tests/test_phase4.py`, `tests/test_phase10_triage.py`; `doctor.log` |
| 5. Triage tier improves; packed tier beats Phase 9 | **owed** (no runs under Plan D) | `bench/OWED.md` rows 8 and 17 |
| Decision 4: rules read-only, write fails, limits | **passed**: inside a real triage container `/rules` is read-only and `noexec`, and neither an existing nor a new rule file can be written. The 5,000-file / 50 MB limits are fixed (not settings) and tested on the worker's own folder walk; the real sandbox was not run against an over-limit folder | `contract-run.log` (probe test); `tests/test_phase10_triage.py` |
| Decision 5: one exec scratch tmpfs, triage only | **passed**: in a real triage container only `/run/tools` lacks `noexec` (`/tmp`, the target, the rules and the worker have it) and `TMPDIR=/run/tools`; the Ghidra container's flags are unchanged (Phase 9 probe passes) | `contract-run.log` |
| G8: frozen items unchanged vs `bench-freeze` | **passed**: diff empty; store 182 files, listing hash equals FREEZE.md | `bench-checks.log` |
| You check: `file_identify` on a UPX-packed benchmark binary says UPX | **Yazeed's** (Layer C) | |

Also run: full suite **926 passed, 0 failed**, 28 skipped (17 are the contract tests, which ran separately, 17 of
17 passed with `REA_GHIDRA_CONTRACT=1`; the other 11 are platform skips: symlinks need admin/Developer Mode,
POSIX-only cases) in `pytest-full.log`. `mypy --strict` on src, tests, scripts, bench: clean (`mypy.log`).
`rea_bench validate --complete`: OK (30 tasks); `selftest`: 153 checks, 0 failed (`bench-checks.log`).

## Decisions as built
1. Downloads: done, each matched its maker's published SHA-256. Changed while building, at Yazeed's word ("Yes,
   download both"): DIE 4.0.0's AppImage has no console tool, so `diec` comes from the 3.21 portable build and the
   AppImage supplies only its libraries. Eight pinned inputs in all.
2. One image: `localhost/rea-sandbox:1`, Ghidra and the triage tools. Triage containers never start Java.
3. Real-tool tests on ym-dell only, failing on any skip: yes (`pytest -m ghidra` with `REA_GHIDRA_CONTRACT=1`).
4. No YARA rules shipped; `yara_scan` off until `REA_YARA_RULES`; limits 5,000 files / 50 MB: yes.
5. One wiped, exec-capable scratch tmpfs (`/run/tools`, 512 MiB) in the triage container only: yes.

Found while building: the AppImage unpacked its libraries readable by root only, so `diec` passed a root smoke test
and failed in the sandbox. The tool folders are now world-readable and the build smoke-tests as uid 65534.

## Added to bench/OWED.md
Row 17 (Phase 10): the triage tier improves over Phase 9. The frozen benchmark has no tier named triage (its tiers
are crackme, crypto, packed and real_app), so which tasks count is Yazeed's call at measuring time. Row 8 (packed
tier beats Phase 9) was already there. Both owed.

## Code review

Two independent reviews of `phase-9-provisional...463a801` (standards: CLAUDE.md, README, a code-smell baseline;
spec: the Phase 10 plan). No documented standard broken; frozen files untouched; OWED rows still owed.

Fixed (commit `04347e5`, each with a test written first):
- **Bug, records cut silently:** a reply over 20,000 records was cut with no sign, so the last page looked complete.
  It now ends with a `{"kind": "truncated", "kept": ..., "total": ...}` record.
- **Bug, stale YARA results:** the cache ignored the rules folder; editing the rules kept the old matches. The cache
  key now includes the rule files' names, sizes and dates.
- **Bug, cursors survived a file change:** a cursor from before a file (or rules) change paged the new result. The
  backend's generation now moves, so the old cursor is refused (`STALE_CURSOR`).
- **Bug, unbounded cache:** up to 32 replies of 64 MB each. Now also capped at 256 MiB in all.
- **Zero trust:** strings were capped only at the top level and only in the worker, which parses hostile files.
  Now capped at every depth, in the worker and again in the server. A tool's error text and a dead container's
  output are quoted and marked untrusted instead of read as the server's own words; errors name the sandbox
  (Ghidra or triage).
- **Scope:** `REA_YARA_MAX_FILES` / `REA_YARA_MAX_MB` let the operator raise decision 4's limits 20-fold; removed,
  the limits are fixed.
- **Linux side effect:** triage mounts used `:Z`, which makes the operator's rules folder private to one container;
  now `:z` (shared).
- G6 now covers `signature_match`; the rules-folder limits have tests; the limit message reported 50 MB as "47 MB";
  hidden rule files are skipped like hidden folders; the container lock flags live in one place
  (`sandbox_locks`) for both sandboxes; every pin must name its label; the doctor names all eight inputs.

Not changed, for Yazeed to judge:
- **Shared sandbox code lives in the Ghidra module** (`ghidra_headless.py`: the spawner, the reply model, the
  locks). Moving it to its own module is a larger refactor than this phase needs.
- **Adding a capability touches many places** (enum, tier, args union, backend). That is the existing pattern.
- **`REA_YARA_RULES` is checked even with the sandbox off**, as Phase 9's settings are: a bad path stops startup.
- **The rules folder walk** (inside the sandbox) visits non-rule files too before any limit applies; bounded by the
  sandbox's timeout.
- **The triage backend's start has no lock**: two first calls at once check podman and the image twice. Harmless.
- **Phase 9 code, found in review:** the batch-limit settings accept Unicode digits such as "²" and then crash
  config loading instead of naming the setting. Pre-existing; not touched in this phase.
- **Linux only:** Phase 9's Ghidra mounts still use `:Z`; a Ghidra container opened on a file while a triage call
  reads it could relabel it under the triage container. ym-dell (Windows) relabels nothing.
- `yara_scan` without rules shows "no backend supports this" in `rea_capabilities`, the router's wording for every
  capability whose backend is off.
