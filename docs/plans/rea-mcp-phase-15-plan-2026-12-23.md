# rea-mcp Phase 15 (proof, hardening, release) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task, one task per approval. Steps use checkbox (`- [ ]`) syntax for tracking. **Approved by Yazeed on 2026-12-23**, one task at a time.

**Goal:** Make rea-mcp ready to release: fuzzed, security-reviewed, installable with one command from a wheel, with a release pipeline that cannot publish before the owed checks are done.

**Architecture:** The hardening half (15.1 to 15.7) adds tests, reports, packaging and one new command, `rea-mcp-setup`, which joins commands that already exist (`ghidra_image`, `bootstrap`, `doctor`, `register`) and adds only a checked downloader. The measuring and publishing half (15.8) is written down but blocked by Plan D. The release workflow itself refuses to publish while `bench/OWED.md` has an owed row.

**Tech Stack:** Python 3.12+, pytest, `hypothesis` (new, tests only), setuptools, GitHub Actions, gitleaks 8.30.1 (new, run once on ym-dell), Git's SSH tag signing. No new runtime dependency.

**Spec:** `docs/plans/rea-mcp-phases-8-15-verification-2026-12-05.md` (Phase 15, G1 to G9) and `docs/plans/rea-mcp-phases-11-15-plan-2026-12-17.md` (section 8, gaps X1, N24 to N31). Branch `phase-15` from tag `phase-14-provisional` (`5369fe7`), worktree `C:\Users\yazz9\workspace\rea-mcp-phase-15`. Task 15.7 there is split here into 15.7 (close) and 15.8 (measure and publish).

## Decisions made (Yazeed, 2026-12-23)

| ID | Question | Answer |
|---|---|---|
| Q10 | Secrets scan | **gitleaks**: `gitleaks_8.30.1_windows_x64.zip`, 8,438,883 bytes, from the project's GitHub releases, SHA-256 `d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e` |
| N29 | Package name | **`rea-facade`**. `rea-mcp` on PyPI belongs to another project (0.1.76). The project, the repo, the `rea_mcp` module and the `rea-mcp*` commands keep their names |
| Q13 | Version | **1.3.0, if a test shows 1.2.1 setups and calls still work.** If it shows a real break: stop and ask about 2.0.0 |
| Q11 | Clean machine | **`yamal`**, in a new, empty Linux account. It runs Ubuntu 26.04.1, not Windows as this plan assumed (Yazeed, 2026-12-23). A clean Windows computer is owed: `bench/OWED.md` row 20 |
| Q12 | Answer keys | Not asked yet: only after the final run |

**Approved by approving this plan:** `hypothesis` and its one dependency `sortedcontainers` (test only, hash-locked); three GitHub Actions pinned by commit in the release workflow: `pypa/gh-action-pypi-publish` v1.14.3 (`7245906f…`), `actions/upload-artifact` v7.0.2 (`cf430e03…`), `actions/download-artifact` v8.0.2 (`9000827c…`).

## Global Constraints

- Rule 1: the safest option. Rule 2: approved free tools only. Ask before any other tool, dependency, admin step or cost.
- No `rea_bench run`, no PyPI upload and no published results until `bench/OWED.md` is empty and Yazeed asks.
- Frozen at `bench-freeze`: `bench/tasks` (the 30), `bench/prompt_template.md`, `bench/rea_bench/checker.py`, private keys and sources.
- The server never parses a target. Targets are parsed only in rootless Podman with `--network=none`; they run only in the VM.
- The branch stays unmerged. The repository is **public**: anything pushed can be read by anyone.
- Setup never runs an admin step. It prints it.
- Test first, one commit per task, commit and push only when Yazeed asks. Real-tool tests run on ym-dell and fail on skip.
- Every phase check: `python -m pytest -q -rs`, `python -m mypy src tests scripts bench` (also `--platform linux`), and an empty `git diff --stat bench-freeze` for the frozen paths.

## Review Focus

1. **The download breaks halfway, or the laptop sleeps.** No half file is ever left under a finished name, and running the command again continues with the missing files. Test in 15.4.
2. **Setup is run again on a workspace whose `mcp.host.json` was edited by hand.** Settings that setup does not own are kept. Test in 15.4.
3. **A user name or workspace path with a space or non-English letters.** Every step works or refuses at the start. Test in 15.4.
4. **The other project's `rea-mcp` is installed in the same Python.** We report our own version, and doctor warns that the two share a command name. Test in 15.3.
5. **A proxy or login page answers instead of the file.** The message says what was wrong with the file, and nothing is built. Test in 15.4.

## File Structure

| File | Responsibility |
|---|---|
| `tests/test_phase15_fuzz.py`, `scripts/fuzz.py` | Fuzz properties; the time-budget runner used by CI |
| `docs/security/AUDIT.md`, `THREAT-MODEL.md`, `secrets-scan.log`, `.gitleaksignore` | The security evidence |
| `src/rea_mcp/sandbox/Containerfile` | Moved from `sandbox/ghidra/`, so the wheel carries it |
| `src/rea_mcp/dist.py` | `DIST_NAME`, `version()`, `name_clash()` |
| `src/rea_mcp/fetch.py` | Downloads one pinned file safely |
| `src/rea_mcp/setup_cli.py` | `rea-mcp-setup`: the order of the steps, nothing else |
| `scripts/check_release.py`, `.github/workflows/release.yml`, `.github/allowed_signers` | Release rules and pipeline |

---

### Task 15.1: Fuzzing

**Files:** create `tests/test_phase15_fuzz.py`, `scripts/fuzz.py`; modify `pyproject.toml` (`dev` extra: `hypothesis>=6.177`; marker `fuzz`), `requirements-dev.lock`, `.github/workflows/ci.yml`.

**Interfaces:** produces `scripts/fuzz.py --seconds N [--seed N]`: repeats `pytest -m fuzz` with a new Hypothesis seed each round until N seconds have passed; stops at the first failing round, prints its seed and returns 1.

- [ ] **Step 1: Add hypothesis to the lock** with the `uv pip compile` command at the top of the lock file (the README's copy lacks `requirements-build.in`; correct it); make a `.venv` in this worktree from the lock (`--require-hashes`). Check that no other pin in the lock changed.
- [ ] **Step 2: Write the properties.** Each says "this input gives a result or this one error type, and nothing else":

| Test | Input | Must hold |
|---|---|---|
| `test_router_answers_any_request` | any bytes; and each capability's valid example with random fields changed, for all four tools | `CapabilityRouter.call` returns a response and never raises; a random marker placed in the input never appears in an error |
| `test_cursor_codec` | any text; any valid cursor | `decode` raises only `CursorError`; encode then decode gives the same values |
| `test_safe_write_stays_inside` | hostile relative names (drive letters, `..`, streams, device names, trailing dots, case twins, surrogates) | `UnsafePathError`, or a new file inside the root; a file next to the root and existing files are unchanged |
| `test_job_stream` | random frame streams, valid and cut | `StreamOutcome` or `StreamError`; nothing outside the job folder; the limits hold |
| `test_worker_requests` | any bytes, deeply nested JSON | the three workers' `_parse` raise only `WorkerError` |
| `test_asar_entries` | random and half-valid archives | only `AsarError`; every `file` entry lies inside the archive and has a safe path |
| `test_sandbox_text` | any bytes or text | `parse_manifest`, `clean_source_name`, `parse_byte_pattern`, `parse_labels` fail only with their documented error |
| `test_vm_text` | any text lines | `parse_machine_readable`, `WireReply`, and the guest agent's register, stack, module and memory parsers: a value, `AgentError` or `ValidationError` |
| `test_source_text` | any bytes; half-valid SARIF | `parse_sarif` raises only `SarifRejected`; `parse_envelope` and `parse_health` return a value or `None`; `hostconfig.load` raises only `HostConfigError` |

- [ ] **Step 3: Run them.** Expected: at least one failure. Reading the code, the managed worker's `_parse` does not catch `RecursionError`, which its two sister workers do.
- [ ] **Step 4: Fix each real bug** at its cause and add the found input as a plain test beside it. An input that only breaks the test's own assumption changes the test, and the commit says so.
- [ ] **Step 5: Prove the tests bite.** In a throwaway copy, remove one guard each from `check_relative`, `read_entries` and `CursorCodec.decode`: the matching test must fail each time.
- [ ] **Step 6: CI.** Normal runs use 50 examples per test. New job `fuzz` (Ubuntu, Python 3.12): `python scripts/fuzz.py --seconds 300`, `timeout-minutes: 10`.
- [ ] **Step 7:** full checks, then commit `Phase 15.1: fuzz the router, the models and every parser`.

### Task 15.2: Security review and secrets scan

**Files:** create `docs/security/AUDIT.md`, `docs/security/THREAT-MODEL.md`, `docs/security/secrets-scan.log`, `tests/test_phase15_security.py`; `.gitleaksignore` if needed.

- [ ] **Step 1: gitleaks.** Download the approved zip into its own new folder outside the repo; its SHA-256 must be the one above. Run `gitleaks git --log-opts="--all" --redact --report-format json` on the full history, and once on the current files.
- [ ] **Step 2: Judge each hit.** Test fixtures go into `.gitleaksignore`, one fingerprint per line with a reason. **A real secret stops the task:** Yazeed is told where it is, never its value, and revokes it first. Rewriting public history would be his separate decision.
- [ ] **Step 3: Benchmark leak check.** Run the existing `python -m rea_bench selftest`, which searches the whole history for private answers and reports only numbers. Expected: 0 failed.
- [ ] **Step 4: Audit and threat model** with the securitymaxxing `audit` and `threat-model` skills over `src`, `guest_agent`, `scripts`, the Containerfile and the workflows. Trust boundaries to cover: client to server, server to container, server to VM, downloaded inputs, the ledger and audit log, the release pipeline. Locked dependency versions are checked against the public OSV vulnerability list.
- [ ] **Step 5: Fix every high finding**, each with a test in `tests/test_phase15_security.py` that failed first. Medium and low ones are fixed if small, otherwise listed.
- [ ] **Step 6: Reports.** Because the repo is public, a finding that is still open is shown to Yazeed before any report naming it is pushed. Done when 0 high findings are open.
- [ ] **Step 7:** full checks, then commit `Phase 15.2: security audit, threat model and history scan`.

### Task 15.3: Packaging

**Files:** move `sandbox/ghidra/Containerfile` to `src/rea_mcp/sandbox/Containerfile`; create `LICENSE` (the unmodified Apache 2.0 text), `src/rea_mcp/dist.py`, `tests/test_phase15_package.py`, `tests/data/compat-1.2.1/`; modify `pyproject.toml`, `plugin.json`, `ghidra_image.py`, `server.py`, `bootstrap.py`, `doctor.py`, `README.md`, `SKILL.md`, and the three image tests' path.

**Interfaces:** produces `DIST_NAME: Final = "rea-facade"`; `version() -> str` (`"0+unknown"` when not installed); `name_clash() -> str | None` (a warning when a distribution named `rea-mcp` is installed too). `server.py` and `bootstrap._installed()` use these.

- [ ] **Step 1: Write the failing tests:**
  - `test_the_wheel_holds_what_a_user_needs`: Containerfile, `make_disc.ps1`, `LICENSE`, `py.typed`; no tests, bench, docs or guest secrets.
  - `test_an_installed_wheel_finds_its_containerfile`: installed into an empty folder and run from another empty folder, `ghidra_image.CONTAINERFILE` exists inside the install and `build_argv` names it.
  - `test_our_version_is_reported_when_the_other_rea_mcp_is_installed` and `test_doctor_warns_about_the_shared_command_name` (Review Focus 4).
  - `test_no_description_offers_ida`: `pyproject.toml`, `plugin.json`, the server's instructions and the skill's header describe Ghidra and do not offer IDA. The README keeps its "IDA is not supported" section, and the frozen adapters stay.
  - `test_a_1_2_1_setup_still_starts`: the `mcp.host.json` that commit `575f613` writes loads without error.
  - `test_every_1_2_1_call_is_still_accepted`: one valid call per 1.2.1 capability, generated from `575f613` and saved as JSON, still passes validation, and replies keep the old top-level fields.
- [ ] **Step 2: Run; expected FAIL.** If a compatibility test fails because of a real break rather than the missing files: **stop and ask about 2.0.0.**
- [ ] **Step 3: Implement.** `package-data` gains `sandbox/Containerfile`; pins and labels do not change, so the existing image stays valid.
- [ ] **Step 4: Real check on ym-dell:** from the installed wheel, `python -m rea_mcp.ghidra_image build --inputs <existing folder>` builds the image, and `check` passes.
- [ ] **Step 5:** full checks, then commit `Phase 15.3: rea-facade wheel with its Containerfile and licence`.

### Task 15.4: `rea-mcp-setup`, the one command

**Files:** create `src/rea_mcp/fetch.py`, `src/rea_mcp/setup_cli.py`, `tests/test_phase15_setup.py`; modify `ghidra_image.py` (`PinnedInput` gains `url: str`), `bootstrap.py`, `pyproject.toml`, `README.md`, `SKILL.md`, `tests/test_phase5.py` (the list of commands).

**What "one command" means (N25):** after Python, Podman and WSL2 exist, one command does the rest. If they do not, the same command prints the exact admin steps, stops, and can be run again.

**Interfaces:**
- `fetch_input(pin: PinnedInput, folder: Path, opener: Opener) -> Literal["present", "downloaded"]`, raising `FetchError`. HTTPS only, also after a redirect. It writes to `<name>.part`, stops as soon as the pinned size is passed, checks size and SHA-256, then renames.
- `rea-mcp-setup --workspace DIR [--register claude-desktop|claude-code|FILE] [--no-knowledge] [--dry-run] [--yes]`. Exit codes: `0` done, `1` a step failed, `2` bad arguments, `3` an admin step is needed first.
- `bootstrap.build_host_server` gains `extra: Mapping[str, str]`. Setup passes `REA_GHIDRA_HEADLESS=on` and `REA_EXTRACT_DIR=<workspace>/targets/extracted`, and no bridge URLs. Privileged tools stay off.

**Order of the steps:** check the machine; show the plan and ask once (unless `--yes`); download the 16 inputs (1.12 GB); pull the two base images, one by digest; build; bootstrap; doctor with `--sandbox`; register. The first failure stops it.

**Sources:** all 16 were checked on 2026-12-23 without downloading them. 11 match our pins by the SHA-256 their publisher lists (Ghidra, Temurin, Detect It Easy twice, capa, FLOSS, jadx, Apktool, WABT on GitHub; LIEF and yara-python on PyPI). Four match by size (nodejs.org, builds.dotnet.microsoft.com, api.nuget.org, deb.debian.org). `registry.npmjs.org` gives no size for Prettier. Our own pin decides in every case.

- [ ] **Step 1: Write the failing tests** with a local fake server and fake commands:
  - `test_a_wrong_hash_stops_everything` (no build, bootstrap or register runs) and `test_a_file_already_there_with_a_wrong_hash_is_named_and_not_deleted`
  - `test_a_broken_download_leaves_no_finished_name_and_a_second_run_completes` (Review Focus 1)
  - `test_an_answer_that_never_ends_is_cut_at_the_pinned_size`, `test_a_redirect_to_http_is_refused`
  - `test_a_login_page_instead_of_the_file_is_explained` (Review Focus 5)
  - `test_a_second_run_downloads_and_changes_nothing`
  - `test_hand_made_settings_survive_a_second_run` (Review Focus 2: other keys are kept and the old file is backed up)
  - `test_a_workspace_with_spaces_and_arabic_letters` (Review Focus 3)
  - `test_missing_prerequisites_print_the_admin_steps_and_run_nothing`, for each of: WSL2 missing, Podman missing, no machine, machine stopped, rootful machine, Windows hypervisor off, git missing without `--no-knowledge`, less than 15 GB free
  - `test_no_command_ever_asks_for_admin` (no `runas`, `bcdedit`, `dism` or `winget` among the commands run)
  - `test_dry_run_changes_nothing`, `test_a_no_stops_before_anything`
  - `test_registering_keeps_other_servers`, and Claude Desktop is found in both the normal and the Microsoft Store location
- [ ] **Step 2: Run; expected FAIL.**
- [ ] **Step 3: Implement** `fetch.py`, then `setup_cli.py`. Standard library `urllib` only.
- [ ] **Step 4: README.** "Quick start" for Windows becomes: the admin steps once, install the wheel with `uv tool install`, run `rea-mcp-setup`. The old steps move below it as "by hand".
- [ ] **Step 5: Real run on ym-dell** into a new, empty workspace, with registration into a new test file, never Yazeed's own config. It downloads 1.12 GB for real, so it is asked about first. Expected: exit 0, doctor `HEALTHY`; a second run changes nothing.
- [ ] **Step 6:** full checks, then commit `Phase 15.4: rea-mcp-setup, one command from wheel to working`.

### Task 15.5: Release plumbing

**Files:** create `scripts/check_release.py`, `.github/workflows/release.yml`, `.github/allowed_signers`, `tests/test_phase15_release.py`; modify `CHANGELOG.md`, `pyproject.toml` and `plugin.json` (version `1.3.0rc1`).

**Interfaces:** `check_release.py --tag vX [--publish]`, exit 0 or 1 with every problem listed. Always: the tag equals `v` plus the version in `pyproject.toml` and `plugin.json`, and CHANGELOG has exactly one section for that version and none called "Unreleased". With `--publish` also: not a release candidate, and no row left under "Owed" in `bench/OWED.md`.

- [ ] **Step 1: Write the failing tests:** one per rule above, plus `test_the_workflow_cannot_publish_a_candidate`, `test_the_workflow_holds_no_token`, `test_only_the_publish_job_may_ask_for_an_identity` and `test_every_action_is_pinned_by_commit`.
- [ ] **Step 2: Run; expected FAIL.**
- [ ] **Step 3: Implement.** The workflow starts on a pushed tag `v*`. Job `build`: locked install, `git verify-tag`, `check_release.py`, tests, wheel, upload as an artifact. Job `publish`: only for a tag without `rc`, runs `check_release.py --publish`, environment `pypi`, `id-token: write`, trusted publishing.
- [ ] **Step 4: CHANGELOG.** The eight "Unreleased" sections become one `## 1.3.0` section grouped by what a user can now do. It says plainly that the benchmark is not measured yet.
- [ ] **Step 5: Yazeed makes the signing key.** He runs one `ssh-keygen` command and chooses the passphrase himself; I never see it. Only the public half goes into `.github/allowed_signers`, under the name `rea-mcp@localhost`, so his email stays out.
- [ ] **Step 6:** full checks, then commit `Phase 15.5: release workflow, signed tags, one changelog`.
- [ ] **Step 7: Candidate tag, on his yes.** He signs `v1.3.0rc1`. `git tag -v v1.3.0rc1` must verify, and after the push the workflow must build the wheel and skip `publish`.

### Task 15.6: Clean machine (`yamal`)

**Files:** create `docs/proof/phase-15/clean-machine.md`; modify `README.md` for every place it was not enough.

- [x] **Step 1** (2026-12-23: Ubuntu 26.04.1, 30 GB memory, 267 GB free; Podman, git and uv there; old rea-mcp files in his account, so not clean): a short read-only check for Yazeed to run on `yamal`: Windows version, free disk, whether WSL2, Podman, Python, uv, Ghidra or rea-mcp are already there. If rea-mcp is there, it is written down that the machine is not fully clean.
- [ ] **Step 2:** Yazeed follows only the README, with the wheel built by the `v1.3.0rc1` workflow. Every question he has to ask is a README bug: fixed, and the step repeated.
- [ ] **Step 3:** done when `rea-mcp-doctor --sandbox` says `HEALTHY` and `open_database` works on one harmless test file. Solving a benchmark task there is OWED row 14: a paid run that waits for his yes.

### Task 15.7: Close the hardening

- [ ] **Step 1:** full suite, mypy on both platforms, all live container tests, CI with the new `fuzz` job. The live VM tests run again only if VM code changed (hypervisor off, restart, his yes).
- [ ] **Step 2:** two-axis code review against `phase-14-provisional`; findings are checked in the code and fixed test-first.
- [ ] **Step 3:** docs, `docs/proof/phase-15/PROOF.md`, `CLAUDE.md` state, and `OWED.md` rows 13 to 16 still listed as owed.
- [ ] **Step 4:** stop for Yazeed's approval. Tag `phase-15-provisional` only then.

### Task 15.8: Measure, then publish (BLOCKED by Plan D)

Not part of this approval. It starts only when Yazeed asks, and needs from him: a spend cap (about $28 per full set by the Dec 16 estimate; the plan has three sets plus a reproduction run), a fresh benchmark sign-in file, his call on whether `b575438` counts as a recalibration, a PyPI account with a trusted publisher for `rea-facade`, and Q12.

- [ ] Shell baseline, GhidraMCP alone and the final build; every OWED row settled.
- [ ] D1 bar: rea-mcp's median solve rate is at least 15 points above GhidraMCP alone, with no rise in false claims. If it misses, the result is reported as it is, and he decides.
- [ ] README table with the command, and a fresh-session reproduction within the G7 tolerance. The README says who can reproduce it, depending on Q12 (N27).
- [ ] Merge the phase branches, signed tag `v1.3.0`, publish.

## Spec coverage

| Spec line | Task |
|---|---|
| The fuzz job runs in CI with no failures | 15.1 |
| Audit and threat model committed, 0 open high findings; secrets scan of the full history clean | 15.2 |
| A PyPI install can build the sandbox (N24); `LICENSE`, no IDA in descriptions (N28); name (N29) | 15.3 |
| Windows one-command install (N25) | 15.4 |
| Trusted publishing without a token; `git tag -v` verifies; changelog | 15.5 (publishing itself 15.8) |
| Clean-machine install | 15.6; the solved task stays owed (row 14) |
| D1 bar, reproduction, README table, release | 15.8, owed (rows 13, 15, 16) |
