# rea-mcp: Phase 9 plan, headless Ghidra backend (2026-12-16, for Yazeed's approval)

Replaces `claude/rea-mcp-phase-9-plan-DRAFT-2026-12-06.md` for building under **Plan D** (CLAUDE.md, Decisions).
Spec: `claude/rea-mcp-phases-8-15-verification-2026-12-05.md` (Phase 9, gates G1-G9) and
`claude/rea-mcp-roadmap-2026-12-05.md` (Rules 1-2, D2-D4).

**Branch:** `phase-9`, from tag `bench-freeze` (`ecc915f`). Diffs for G2, G3, G8 are against `bench-freeze`.

## What changes from the draft
- Task 0 is done: under Plan D there is no `phase-8` tag; `phase-9` starts at `bench-freeze`.
- Task 10 (baselines) runs nothing. GhidraMCP-alone, rea-mcp and "rea-mcp >= shell" are owed (`bench/OWED.md` rows 5-7).
- "Every capability enabled on a Ghidra-only setup" covers the rows the README now marks "IDA only (frozen)" too
  (`list_databases`, `callees`, `basic_blocks`, `stack_frame`, `find_regex`, `find_bytes`, `get_bytes`, `callgraph`,
  `read_struct`, `open_database`, `close_database`, `set_type`) and all "planned" rows except `debugger_control` and
  `write_memory`.
- Batch mode reuses `open_database`: given a folder, it imports the EXE and its DLLs into one project. No new
  capability or protocol change.
- Found on ym-dell: Ghidra 12.1.4 ships PyGhidra 3.1.0 and JPype1 1.5.2 wheels (Linux x86_64, cp312), so the image
  needs no Python package from PyPI. `ghidra_12.1.4.zip` is in Downloads. Podman machine is running with 2 GiB
  of memory. The host JDK is Temurin 25; the image uses Temurin 21 (approved 2026-12-06).

## Design in one paragraph
The server never opens a target. `adapters/ghidra_headless.py` starts one sandbox container per open database
(`podman run -i`, rootless, `--network=none`, `--read-only`, `--cap-drop=ALL`, no-new-privileges, non-root user,
memory/CPU/pids limits, `--pull=never`), with the target mounted read-only and a per-database scratch folder
mounted read-write for the Ghidra project. Inside, a PyGhidra worker imports the target into the scratch project
and answers JSON-line requests on stdin/stdout: that pipe is the only channel, no socket at all. The worker hashes
the original before and after each job. Mutations act on the project in scratch; `patch_*` changes the program
there; `save_database` exports a patched copy into scratch, never over the original.
*As built:* stricter than this paragraph. The scratch project is a `noexec` tmpfs inside the container, not a host
folder, so the container has no writable host mount at all; `save_database` streams the patched copy back over the
pipe in base64 chunks (size and SHA-256 checked) and the server writes it to `REA_GHIDRA_OUTPUT_DIR` as a new file.

## Tasks (test-first; each ends with a commit)
1. **Sandbox image.** `sandbox/ghidra/Containerfile`: `FROM python:3.12-slim@sha256:<digest>`, copy in the Temurin 21
   JDK tarball and the Ghidra 12.1.4 zip, install the bundled pyghidra/JPype wheels with `--no-index`. A build
   script checks both files against pinned SHA-256 values before `podman build`. Doctor checks the image digest.
   Tests: a wrong checksum stops the build; the Containerfile fetches nothing (no curl/wget/apt/pip index); the
   doctor flags a missing or different image.
2. **Adapter skeleton.** `adapters/ghidra_headless.py`: the `podman run -i` argv (every flag above, tested), the
   JSON-line pipe, timeouts, container clean-up. Tests with a fake launcher: flags present; no network address is
   ever accepted; a missing image or podman reports `backend_unavailable`, not a crash.
3. **Worker.** `src/rea_mcp/ghidra_worker/` (stdlib + pyghidra only), runs inside the container. Tests: protocol
   and dispatch against a fake Ghidra API first; then contract tests against real Ghidra (marked `ghidra`).
4. **Query tier.** Every read capability, including callgraph, basic_blocks, get/find_bytes, find_regex,
   read_struct, stack_frame, callees, list_databases. Contract tests on a fixture binary we compile.
5. **MUTATE_SAFE tier.** open/close_database, renames, set_* types, declare_type, add_bookmark, define_function,
   define_code, undefine, declare/delete_stack_var. Project copy only; generation bumps. Test: original unchanged.
6. **Privileged tier.** patch_bytes, patch_asm, save_database: off by default, refused and audited without the
   allow-list, write only to the copy. Test: original's SHA-256 equal before and after; only the copy differs.
7. **Batch.** `open_database` on a folder with an EXE and 3 DLLs analyses all four in one call, within limits.
8. **Enforcement.** G5 (new mutating/privileged caps off by default), G6 (`sys.addaudithook` on the server
   process: the target path is never opened), and a no-network test inside the container (outbound connect fails).
9. **Contract run on ym-dell (decision 2).** One command runs the `ghidra` tests against the real image through the
   real sandbox and fails on any skip (0 skipped): with `REA_GHIDRA_CONTRACT=1` set, a `ghidra` test that would skip
   fails instead. GitHub CI is unchanged and keeps running the fake-based tests; there the `ghidra` tests skip with
   a stated reason. No self-hosted runner (the repo is public). This replaces the spec's "CI contract job".
10. **Benchmark agents (decision 6), no runs.** Owed rows 5-7 stay owed.
11. **Docs.** README capability table and totals, CHANGELOG (Unreleased, Phase 9), CLAUDE.md State, OWED.md.
12. **Proof.** Layer A packet, code review, list of OWED additions. Then stop; Yazeed tags `phase-9-provisional`.

## Verify (Phase 9) and where each lands
| Check | Task | Proof |
|---|---|---|
| All capabilities except debugger_control, write_memory enabled on Ghidra-only; privileged "disabled until allow-listed"; table test passes | 4-6, 11 | `rea_capabilities` output on ym-dell; `test_capability_table.py` |
| Contract tests really ran: pinned Ghidra + checksum, 0 skipped | 9 | ym-dell run log (not CI, decision 2) |
| Originals untouched | 6 | test + SHA-256 before/after on ym-dell |
| Off by default: patch_bytes refused and audited | 6, 8 | test + audit log line |
| No network inside the container | 8 | test on ym-dell (real podman) |
| G6 audit hook | 8 | test |
| Batch: EXE + 3 DLLs in one call | 7 | test |
| G7, baselines, rea-mcp >= shell | 10 | **owed** (OWED.md rows 4-7) |
| G8: frozen items unchanged vs `bench-freeze` | 12 | `git diff bench-freeze..HEAD -- bench/tasks bench/prompt_template.md bench/rea_bench/checker.py` empty; FREEZE.md check |
| You check: decompile `main` with the Ghidra GUI closed | Yazeed | |

## Decisions (Yazeed, 2026-12-16)
1. Ghidra is baked into the Podman image, not mounted from the host install.
2. Real-Ghidra contract tests run on ym-dell only, through the real Podman sandbox, failing on any skip. No Ghidra
   in GitHub CI and no self-hosted runner.
3. Batch limits: at most 50 files and 500 MB per batch, configurable. Over a limit, the batch is refused before it
   starts and says which limit; skipped entries (links, hidden files, anything outside the folder) are listed.
4. Podman machine memory raised from 2 GiB to 6 GiB (stop, set, start; no admin). Each Ghidra container is capped
   at 3 GiB.
   *As built:* not changed. On WSL, `podman machine set --memory` is refused ("changing memory not supported for
   WSL machines"), and the 2 GiB is only Podman's record: the WSL VM really has 16 GB and 12 CPUs, so the 3 GiB
   container cap is the limit that applies.
5. Download approved: `OpenJDK21U-jdk_x64_linux_hotspot_21.0.13.1_2.tar.gz` (jdk-21.0.13.1+2, 198.2 MB) from
   `github.com/adoptium/temurin21-binaries`, SHA-256
   `bb8a93f9ae6e7a693b2b721e85dbeff26ae1a77447985a8d7afcdd9c7cf6222e`. It and a copy of `ghidra_12.1.4.zip` go to
   `C:\Users\yazz9\workspace\rea-data\sandbox-inputs\`, outside git.
6. Build `--agent rea-mcp` and `--agent ghidramcp` in the harness now, tested with a fake Claude, never run.

Deferred to measuring time (handover): the spend cap for the two extra baselines, and the GhidraMCP GUI setup.
