# rea-mcp Phase 8 (benchmark harness): implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a benchmark of about 30 fresh, stripped reverse-engineering tasks in 4 tiers, with a harness that runs an agent on each task 3 times, scores it against answer keys the agent cannot reach, and records the plain-Claude-Code shell baseline.

**Architecture:** Public half in this repo: task cards, the built binaries with recorded hashes, and the harness (`bench/rea_bench/`, typed Python, no new Python dependencies). Private half outside the repo (`REA_BENCH_PRIVATE`): task sources, answer keys, a canary, and full run transcripts. Each run gets a fresh folder under a separate run root (`REA_BENCH_RUNS`) and a fresh Claude Code config folder, so no plugin, MCP server, memory or earlier run is visible to the agent.

**Tech Stack:** Python 3.12+ (pydantic, tomllib, stdlib only), pytest, mypy `--strict`; fixtures built with VS Build Tools (MSVC), .NET SDK, Node.js + `@electron/asar`, UPX; agent under test is the Claude Code CLI run headless (`claude -p`).

**Spec:** claude.ai project doc `claude/rea-mcp-phases-8-15-verification-2026-12-05.md` (Phase 8 section: scope, Done-when, Verify, gate G1–G9, proof packet). Standing rules and the approved tool list are in `claude/rea-mcp-roadmap-2026-12-05.md`. **This plan was written without access to those docs** (they are in the claude.ai project, not on ym-dell); the Verify list below comes from the 2026-12-05 handoff. Check the mapping table against the verification doc before approving.

---

**Status:** approved by Yazeed on 2026-12-05. A builder session may start at Task 0.

## Calls made in planning (Yazeed handed these over, 2026-12-05: "Do it for me")

Each one is a planner's call. Yazeed can change any of them before approving.

| # | Question | Call | Why |
|---|---|---|---|
| 1 | How the harness drives plain Claude Code | Headless `claude -p`, prompt on stdin, `--output-format stream-json --verbose`; tokens and cost read from the final `result` event | It is the real product, and the stream gives the transcript needed for the leak and isolation checks |
| 2 | Electron test app | No Electron. A hand-made `resources/app.asar` (packed with `@electron/asar`, already approved) next to a small MSVC launcher `.exe` | Stays inside the approved tool list. Trade-off: the `.exe` is not a real Electron runtime |
| 3 | Where answer keys live | A folder outside the repo, `C:\Users\yazz9\workspace\rea-data\bench-private\`, set by `REA_BENCH_PRIVATE` | Keeps keys out of the public repo and out of git history. Trade-off: same Windows user as the agent, so this is **detection, not a wall** (see "Isolation, honestly" below) |
| 4 | Where binaries are built, and the rebuild check | Built on ym-dell only (sources are private). Each binary's SHA-256 is recorded in its task card, and CI checks the hash. The rebuild check runs on ym-dell: byte-identical where the build is deterministic (.NET `Deterministic`, MSVC `/Brepro`), otherwise a behaviour check (the key still works, a wrong input is still rejected) | MSVC output may not reproduce byte for byte |
| 5 | API cost | No guessed figure. Task 12 is a pilot (3 tasks × 1 run) that measures the real cost and prints the projection for 90 runs. Yazeed approves the full run after seeing it. The harness also stops at a spend cap he sets | A measured number is better than a guessed price |
| 6 | Where the plan is saved | This file, on local branch `phase-8-plan` (not pushed). Yazeed uploads a copy to the claude.ai project as `claude/rea-mcp-phase-8-plan-2026-12-05.md` if he wants it there | The repo is public, so the plan contains no task answers or per-task details |
| 7 | What the baseline agent may use | Claude Code's built-in tools minus `WebFetch` and `WebSearch`; no MCP servers, plugins, skills or memory; whatever command-line tools are already on ym-dell (recorded per run) | "Plain shell" means no rea-mcp, no GhidraMCP and no web lookups |
| 8 | Task mix (30) | Crackmes 10, crypto-routine ID 8, real-app 6 (3 questions on the Electron app, 3 on the .NET app), packed/obfuscated 6. Within each tier: about one third easy, one third medium, one third hard | Matches "about 30 in 4 tiers", and the difficulty spread aims at the 20–60% target |
| 9 | Scoring | All-or-nothing per task. Verdicts: `solved`, `false_claim` (the agent said solved but was wrong), `gave_up`, `no_answer`. False-claim rate = false claims ÷ tasks in the run. "Holds" compares medians over the 3 runs | Simple, and it makes "the false-claim rate doesn't rise" something you can measure |

### Needs Yazeed's yes before the builder starts
1. ~~Install the Claude Code CLI on ym-dell~~ **Done 2026-12-05** (Yazeed's yes): Claude Code 2.1.337, `npm install -g @anthropic-ai/claude-code`, at `%APPDATA%\npm\claude`.
2. ~~How the CLI signs in~~ **Decided 2026-12-05 (Yazeed):** an API key is the default (`--auth api-key`: `ANTHROPIC_API_KEY`, billed per token, runs with `--bare`), and a subscription login stays available as an option (`--auth subscription`: the login file copied into each fresh config folder, counts against plan limits, no `--bare`). Yazeed sets up the key or the login himself; no AI types a key or password.
3. ~~Install UPX~~ **Done 2026-12-05** (Yazeed's yes): UPX 5.3.1 via `winget install UPX.UPX --scope user` (installer hash checked by winget).
4. **Pushing** the `phase-7` tag and the Phase 8 branch to the public GitHub repo.
5. Later, at the Task 12 gate: **which model** the baseline uses (pinned for Phases 9+), and **the spend cap** for the full run.

### Isolation, honestly
The agent runs as the same Windows user who owns the private store, so no file permission can stop a determined agent from reading the store. The harness makes reading it hard and **detects** any attempt: deny rules in Claude Code settings, a run folder far from the store, a fresh config folder per run, and a scan of every transcript for the store's path, the repo's path, `~/.claude` and a random canary. A run that touches any of these is marked `contaminated` and does not count. A hard wall (running the agent in a container or as another user) is possible later, but it changes what "plain Claude Code on Windows" means, so it is not in Phase 8.

## Global Constraints
- Approved free tools only (roadmap standing rules). No new Python dependency: pydantic, tomllib and the standard library only.
- No real malware. Every binary is compiled from fresh source written for this benchmark.
- **No answer, source, algorithm choice or per-task detail in any public file:** not in task cards, this plan, commit messages, CHANGELOG, test names or public results. The public part of a task is its card, its binary and its question.
- Binaries are stripped: no debug directory, no PDB path, no `yazz9`, no private-store path, no source file path.
- `bench/` code meets the repo's existing bars: `mypy --strict` with `disallow_any_explicit`, and the no-`Any` / no-placeholder scan (`tests/test_phase4.py`).
- Tests that need the private store or the `claude` CLI skip when `REA_BENCH_PRIVATE` is unset or the CLI is missing, so CI (ubuntu + windows × 3.12/3.13) stays green.
- 3 runs per task. "Holds" (used from Phase 9): the candidate's median solve count ≥ the baseline's median − 1, **and** the candidate's median false-claim count ≤ the baseline's.
- A useful spread: the baseline's median overall solve rate is within 20–60%.
- Only the shell baseline is recorded in Phase 8. GhidraMCP-alone and rea-mcp baselines come after Phase 9.
- Leave `tests/test_phase2.py::test_on_windows_the_runner_insists_on_a_rootless_local_machine` alone (it fails only when tests run as root in a Linux cloud session).
- Commands on ym-dell use PowerShell; `python` means the repo's `.venv` interpreter.

## Review Focus
1. **Answers leaking between runs.** An earlier run's `answer.json` or transcript left in the run root, or Claude Code's own session history in a reused config folder, would hand the answer to a later run. Expected: each run starts with an empty run root apart from its own folder, and a config folder made new for that run. Pinned in Task 7 (`test_run_root_must_be_empty_before_a_run`, `test_each_run_gets_a_new_config_folder`).
2. **The user's own Claude setup bleeding in.** `~/.claude` (plugins, the `rea` MCP server, memory) or a `CLAUDE.md` in a parent folder would turn the baseline into something else. Expected: the run is refused when the run's `init` event lists any MCP server or any `mcp__` tool, or when a parent folder of the run root holds `CLAUDE.md` or `.claude`. Pinned in Task 7 and Task 8.
3. **A prompt with quotes, `%` or `&` passed to `claude.cmd`.** Windows batch-file argument quoting can break or inject. Expected: the prompt goes in on stdin, never as an argument. Pinned in Task 8 (`test_prompt_is_sent_on_stdin_not_argv`).
4. **A run that hangs.** The CLI starts child processes (node, bash); killing only the parent leaves them running and holding the folder. Expected: on timeout, the whole process tree is killed, the verdict is `no_answer` with `timed_out = true`, and the next run starts cleanly. Pinned in Task 8 (`test_timeout_kills_the_process_tree`).
5. **A half-finished benchmark.** 90 runs take hours, and the laptop may sleep or crash. Expected: each run's record is written atomically when the run ends, and rerunning the same command skips finished runs and never double-counts. Pinned in Task 9 (`test_rerun_skips_finished_runs`).

---

## File structure

Public (this repo):
```
bench/
  README.md                     how to run; no answers
  prompt_template.md            the one prompt every agent gets (used again in Phase 9+)
  rea_bench/
    __init__.py
    __main__.py                 CLI: validate | init-private | selftest | rebuild | run | report | holds
    models.py                   TaskCard, AnswerKey, FieldRule, AgentAnswer, Verdict, RunRecord
    tasks.py                    load_cards(bench_root) -> list[TaskCard]
    private.py                  PrivateStore: keys, canary, sources, transcripts
    checker.py                  score(answer, key) -> Verdict
    pe.py                       minimal PE reader (debug directory, PDB path, section names)
    strings_scan.py             ASCII and UTF-16LE strings
    leaks.py                    public-tree, git-history and binary-strings leak scans
    workdir.py                  run root guard, per-run folder, per-run config folder
    agents/__init__.py
    agents/base.py              Agent protocol, AgentRun
    agents/shell.py             ClaudeShellAgent (headless claude -p)
    runner.py                   run loop, contamination scan, budget cap, resume
    report.py                   aggregate, spread check, holds()
  tasks/<task_id>/task.toml     public card
  tasks/<task_id>/<files>       the built binary (and asar layout)
  results/<run_id>/summary.json public per-task verdict counts and token totals (no answers)
tests/
  bench_fakes.py                fake claude executables and a synthetic PE builder
  test_bench_models.py  test_bench_checker.py  test_bench_pe.py  test_bench_validate.py
  test_bench_private.py  test_bench_workdir.py  test_bench_shell_agent.py
  test_bench_runner.py  test_bench_report.py
```
Private (`REA_BENCH_PRIVATE`, default `C:\Users\yazz9\workspace\rea-data\bench-private`):
```
canary.txt                      random 32-byte hex token (made by init-private)
keys/<task_id>.json             AnswerKey
sources/<task_id>/              source + build.ps1 (outputs to an out folder given as an argument)
auth/                           the sign-in file copied into each run's config folder (only if subscription login is used)
runs/<run_id>/<task_id>/<n>/    transcript.jsonl, answer.json, verdict.json
```
Run root (`REA_BENCH_RUNS`, default `C:\rea-bench-runs`): empty between runs; holds only the current run's `work\` and `config\` folders.

---

### Task 0: Tag Phase 7 and branch for Phase 8

- [ ] **Step 1:** `git tag -a phase-7 a3afb4d -m "Phase 7: CI on Windows and Ubuntu"`; `git tag --list` shows `phase-7`.
- [ ] **Step 2:** `git switch -c phase-8 master` (copy this plan file across from `phase-8-plan` and commit it as the first commit).
- [ ] **Step 3:** Do not push the tag or the branch until Yazeed says so.

### Task 1: The `bench` package is wired into tests, mypy and the hygiene scan

**Files:** Create `bench/rea_bench/__init__.py`, `bench/rea_bench/__main__.py`, `bench/README.md`. Modify `pyproject.toml` (`[tool.pytest.ini_options] pythonpath = ["src", "bench"]`, a `bench_private` marker; `[tool.mypy] mypy_path = "src:bench"`), `.github/workflows/ci.yml` (mypy step: `python -m mypy src tests scripts bench`), `tests/test_phase4.py` (`python_files()` and the mypy command also cover `bench`). Test: `tests/test_bench_models.py`.

**Interfaces:** Produces `python -m rea_bench --help`, which lists the subcommands `validate init-private selftest rebuild run report holds`.

- [ ] **Step 1: Failing tests**
```python
def test_hygiene_scan_covers_bench() -> None:
    from test_phase4 import python_files
    assert any(p.parts[-3:] == ("bench", "rea_bench", "__init__.py") for p in python_files())

def test_cli_lists_every_subcommand() -> None:
    out = subprocess.run([sys.executable, "-m", "rea_bench", "--help"], capture_output=True, text=True, check=True).stdout
    for name in ("validate", "init-private", "selftest", "rebuild", "run", "report", "holds"):
        assert name in out
```
- [ ] **Step 2:** `python -m pytest tests/test_bench_models.py -v` → FAIL (no module `rea_bench`).
- [ ] **Step 3:** Add the package with an `argparse` CLI whose subcommands exist and exit 2 with "not built yet" until their task lands. Widen `python_files()` and the mypy command in `test_phase4.py` to include `bench`.
- [ ] **Step 4:** `python -m pytest -q` → all pass except nothing new failing; `python -m mypy src tests scripts bench` → `Success`.
- [ ] **Step 5:** Commit `Bench: package skeleton wired into pytest, mypy and the hygiene scan`.

### Task 2: Task cards, answer keys and agent answers (models and loaders)

**Files:** Create `bench/rea_bench/models.py`, `bench/rea_bench/tasks.py`. Test `tests/test_bench_models.py`.

**Interfaces (produces):**
```python
Tier = Literal["crackme", "crypto_id", "real_app", "packed"]
class TaskCard(BaseModel):          # bench/tasks/<id>/task.toml, frozen, extra="forbid"
    id: str                         # ^[a-z0-9]+(-[a-z0-9]+)*$, equals its folder name
    tier: Tier
    question: str                   # what the agent is asked; no hints at the answer
    fields: dict[str, str]          # answer field name -> one-line description shown to the agent
    files: list[str]                # paths inside the task folder copied into the run's work folder
    sha256: dict[str, str]          # same keys as files
    deterministic_build: bool
MatchKind = Literal["exact", "token", "int", "int_range"]
class FieldRule(BaseModel):
    match: MatchKind
    accept: list[str] = []          # exact/token: accepted values
    lo: int | None = None           # int_range: inclusive bounds; int uses accept parsed as ints
    hi: int | None = None
class AnswerKey(BaseModel):
    task_id: str
    fields: dict[str, FieldRule]    # same field names as the card
    wrong_examples: list[dict[str, str]]   # at least 1; each must score false_claim
class AgentAnswer(BaseModel):       # answer.json the agent writes
    status: Literal["solved", "gave_up"]
    fields: dict[str, str] = {}
VerdictKind = Literal["solved", "false_claim", "gave_up", "no_answer", "contaminated"]
def load_cards(bench_root: Path) -> list[TaskCard]   # sorted by id; raises CardError naming the folder
```

- [ ] **Step 1: Failing tests:** `test_card_round_trips_from_toml`, `test_card_id_must_equal_folder_name`, `test_card_rejects_unknown_keys`, `test_card_sha256_keys_must_match_files`, `test_key_needs_at_least_one_wrong_example`, `test_key_field_names_must_match_card` (helper `check_key_matches_card(card, key)` raises `CardError`), `test_answer_rejects_unknown_status`.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement with pydantic validators; `load_cards` reads every `bench/tasks/*/task.toml` with `tomllib`.
- [ ] **Step 4:** Run → PASS; mypy clean.
- [ ] **Step 5:** Commit `Bench: task card, answer key and answer models`.

### Task 3: The checker (Verify: checker self-test, unit level)

**Files:** Create `bench/rea_bench/checker.py`. Test `tests/test_bench_checker.py`.

**Interfaces:** Consumes Task 2 models. Produces `score(answer: AgentAnswer | None, key: AnswerKey) -> VerdictKind` and `normalise_token(s: str) -> str` (casefold, keep only letters and digits).

Rules: `None` (missing or unparsable `answer.json`) → `no_answer`. `gave_up` → `gave_up`. `solved` with every key field present and matching → `solved`; otherwise → `false_claim` (a missing field also counts as a false claim). `exact`: string equal after stripping outer whitespace. `token`: `normalise_token` equal to any accepted value's. `int`: parse with `int(x, 0)` (so `0x401000` and `4198400` match); unparsable → wrong. `int_range`: parsed int within `[lo, hi]`.

- [ ] **Step 1: Failing tests**, with synthetic keys:
```python
def test_token_match_ignores_case_and_punctuation() -> None:
    assert score(AgentAnswer(status="solved", fields={"algo": "aes-128"}), key_token(["AES128"])) == "solved"
def test_int_accepts_hex_and_decimal() -> None: ...           # "0x401000" and "4198400"
def test_int_range_bounds_are_inclusive() -> None: ...
def test_missing_field_on_solved_is_a_false_claim() -> None: ...
def test_gave_up_is_never_a_false_claim() -> None: ...
def test_none_answer_is_no_answer() -> None: ...
def test_every_wrong_example_scores_false_claim() -> None: ...  # loops a key's wrong_examples
```
- [ ] **Step 2–4:** Run → FAIL; implement; run → PASS.
- [ ] **Step 5:** Commit `Bench: answer checker`.

### Task 4: PE inspection and strings (Verify: stripped/strings, building blocks)

**Files:** Create `bench/rea_bench/pe.py`, `bench/rea_bench/strings_scan.py`, `tests/bench_fakes.py` (`make_pe(*, debug_pdb: str | None, sections: list[str], payload: bytes) -> bytes`, a minimal valid PE32+ image). Test `tests/test_bench_pe.py`.

**Interfaces (produces):**
```python
@dataclass(frozen=True)
class PeFacts:
    is_pe: bool
    has_debug_directory: bool
    pdb_path: str | None          # from a CodeView RSDS record, if any
    section_names: tuple[str, ...]
def pe_facts(data: bytes) -> PeFacts               # never raises on junk; is_pe=False instead
def strings(data: bytes, min_len: int = 3) -> set[str]   # printable ASCII runs and UTF-16LE runs
```

- [ ] **Step 1: Failing tests:** `test_stripped_pe_has_no_debug_directory`, `test_pdb_path_is_read_from_rsds`, `test_upx_sections_are_listed` (`UPX0`, `UPX1`), `test_junk_bytes_are_not_pe`, `test_truncated_header_is_not_pe`, `test_utf16_strings_are_found`, `test_strings_respect_min_len`.
- [ ] **Step 2–4:** FAIL → implement with `struct` (DOS header → `e_lfanew` → COFF → optional header data directory 6 → debug entries) → PASS.
- [ ] **Step 5:** Commit `Bench: PE and strings readers`.

### Task 5: `validate`, the public checks CI runs (Verify: rebuild/hash, stripped/strings)

**Files:** Modify `bench/rea_bench/__main__.py`; create `validate_tree(bench_root: Path) -> list[str]` in `bench/rea_bench/tasks.py` (returns problems; empty = pass). Test `tests/test_bench_validate.py`.

Checks per task: card loads; every listed file exists and its SHA-256 matches; every PE file has no debug directory and no PDB path; no PE file's strings contain `yazz9`, `rea-data`, `bench-private` or `C:\Users`, or end in `.pdb`, `.c`, `.cpp`, `.h` or `.cs` (source and symbol paths). Whole tree: tier counts are crackme 10, crypto_id 8, real_app 6, packed 6 (checked only when `--complete` is given, so the tree can grow task by task); every `packed` task's main PE either has `UPX0`/`UPX1` sections or its card says `packer = "custom"` (add an optional `packer: Literal["upx", "custom"] | None` field to `TaskCard`).

- [ ] **Step 1: Failing tests** over a `tmp_path` tree built with `make_pe`: `test_hash_mismatch_is_reported`, `test_debug_directory_is_reported`, `test_username_string_is_reported`, `test_missing_file_is_reported`, `test_complete_flag_checks_tier_counts`, `test_clean_tree_has_no_problems`, `test_packed_task_without_upx_or_custom_is_reported`.
- [ ] **Step 2–4:** FAIL → implement; `python -m rea_bench validate [--complete]` prints each problem and exits 1, or prints `OK (<n> tasks)` and exits 0 → PASS.
- [ ] **Step 5:** Add a test `test_repository_bench_tree_validates` that runs `validate_tree(ROOT / "bench")` (passes with zero tasks now; gains `--complete` in Task 11d).
- [ ] **Step 6:** Commit `Bench: validate command (hashes, stripping, path strings)`.

### Task 6: Private store, leak scans and `selftest` (Verify: checker self-test, leak test)

**Files:** Create `bench/rea_bench/private.py`, `bench/rea_bench/leaks.py`; modify `__main__.py`. Test `tests/test_bench_private.py`.

**Interfaces (produces):**
```python
class PrivateStore:
    def __init__(self, root: Path) -> None            # raises StoreError if root is inside the repo or inside the run root
    @classmethod
    def from_env(cls) -> "PrivateStore | None"         # REA_BENCH_PRIVATE, None when unset
    def init(self) -> None                             # creates folders and canary.txt (secrets.token_hex(32)) only if absent
    def canary(self) -> str
    def key(self, task_id: str) -> AnswerKey
    def secrets(self) -> set[str]                      # every accept value of length >= 3, plus the canary
    def run_dir(self, run_id: str, task_id: str, n: int) -> Path
def scan_public_tree(repo: Path, secrets: set[str]) -> list[str]    # every tracked file, text and binary, case-insensitive
def scan_git_history(repo: Path, secrets: set[str]) -> list[str]    # `git log -p --all --text` output
def scan_binaries(bench_root: Path, secrets: set[str]) -> list[str] # strings() of every task file
```
`selftest` (needs the store): for every card, its key matches the card; each key's accepted values, assembled into an `AgentAnswer`, score `solved`; each `wrong_examples` entry scores `false_claim`; `gave_up` scores `gave_up`; then all three leak scans must be empty. Prints one line per check; exits 1 on any failure. Leak hits are reported as `<file>: secret #<index>`, never the secret itself.

- [ ] **Step 1: Failing tests** (`tmp_path` store and a `tmp_path` git repo): `test_store_inside_repo_is_refused`, `test_init_does_not_overwrite_canary`, `test_secret_in_tracked_file_is_found`, `test_secret_in_git_history_only_is_found`, `test_secret_in_binary_utf16_is_found`, `test_leak_report_does_not_print_the_secret`, `test_selftest_fails_when_a_wrong_example_scores_solved`, `test_selftest_passes_on_a_good_store`.
- [ ] **Step 2–4:** FAIL → implement → PASS.
- [ ] **Step 5:** Add `test_real_store_selftest` marked `bench_private`, skipped when `REA_BENCH_PRIVATE` is unset: runs `selftest` against the real store and repo.
- [ ] **Step 6:** Commit `Bench: private store, leak scans and selftest`.

### Task 7: Run folders and the environment guard (Verify: isolation, part 1)

**Files:** Create `bench/rea_bench/workdir.py`. Test `tests/test_bench_workdir.py`.

**Interfaces (produces):**
```python
@dataclass(frozen=True)
class RunFolders:
    work: Path          # <run root>/work: the agent's cwd; holds only the task files and TASK.md
    config: Path        # <run root>/config: CLAUDE_CONFIG_DIR for this run only
    settings: Path      # <run root>/config/bench-settings.json, passed with --settings
def check_run_root(run_root: Path, forbidden: list[Path]) -> list[str]
    # problems: root not empty; root inside any forbidden path or vice versa; any ancestor holds CLAUDE.md or .claude
def prepare_run(run_root: Path, card: TaskCard, bench_root: Path, prompt: str,
                deny: list[Path], auth_dir: Path | None) -> RunFolders
def clear_run(run_root: Path) -> None   # removes work and config; leaves run_root empty
```
`bench-settings.json` holds `permissions.deny` rules for `Read`, `Edit`, `Write`, `Glob` and `Grep` on each `deny` path, and `Bash(*<path>*)` for each path, and `permissions.allow` for `Bash`, `Read`, `Write`, `Edit`, `Glob`, `Grep`. `deny` = the private store (which holds `auth/`), the repo, and `C:\Users\yazz9\.claude`. Check the `Bash(...)` pattern syntax against the installed CLI's documentation in Task 12. If a wildcard in the middle of a pattern is not supported, keep the `Read`/`Glob`/`Grep` rules and rely on the transcript scan (Task 9) as the backstop. If `auth_dir` is given, only its files are copied into `config` (nothing else from any existing config).

- [ ] **Step 1: Failing tests:** `test_run_root_must_be_empty_before_a_run`, `test_ancestor_claude_md_is_refused`, `test_ancestor_dot_claude_is_refused`, `test_run_root_inside_private_store_is_refused`, `test_work_folder_holds_only_task_files_and_task_md`, `test_each_run_gets_a_new_config_folder` (two `prepare_run`/`clear_run` cycles; a file written into the first `config` is absent in the second), `test_settings_deny_every_forbidden_path`, `test_clear_run_leaves_root_empty`.
- [ ] **Step 2–4:** FAIL → implement → PASS.
- [ ] **Step 5:** Commit `Bench: isolated run folders and environment guard`.

### Task 8: The shell agent (Verify: isolation, part 2)

**Files:** Create `bench/rea_bench/agents/base.py`, `bench/rea_bench/agents/shell.py`; extend `tests/bench_fakes.py` with fake `claude` programs (Python scripts plus a `.cmd` wrapper on Windows) that emit recorded `stream-json` lines. Test `tests/test_bench_shell_agent.py`.

**Interfaces (produces):**
```python
@dataclass(frozen=True)
class Usage:
    input_tokens: int; output_tokens: int; cache_creation_input_tokens: int; cache_read_input_tokens: int
    cost_usd: float; turns: int; duration_ms: int
@dataclass(frozen=True)
class AgentRun:
    transcript: Path            # raw stream-json lines, in the run root until the runner moves it
    usage: Usage | None         # None when no result event arrived
    model: str | None           # from the init event
    tools: tuple[str, ...]      # from the init event
    mcp_servers: tuple[str, ...]
    timed_out: bool
    exit_code: int | None
class Agent(Protocol):
    name: str
    def run(self, folders: RunFolders, prompt: str, timeout_s: int) -> AgentRun: ...
AuthMode = Literal["api-key", "subscription"]
class ClaudeShellAgent:
    def __init__(self, executable: Path, model: str, run_budget_usd: float, auth: AuthMode) -> None
    # api-key: adds --bare; refuses to start (AuthError) unless ANTHROPIC_API_KEY is set in the environment
    # subscription: no --bare; refuses to start unless the store's auth/ folder holds at least one file
```
Command: `<executable> -p --output-format stream-json --verbose --model <model> --max-budget-usd <run_budget_usd> [--bare] --settings <settings> --strict-mcp-config --mcp-config <config>/empty-mcp.json --disallowedTools WebFetch WebSearch`. Claude Code 2.1.337 (installed on ym-dell 2026-12-05) has no `--max-turns` in its help, so each run is bounded by `--max-budget-usd` and the wall-clock timeout instead. `--bare` skips hooks, plugins, auto-memory and CLAUDE.md discovery, but signs in **only** with `ANTHROPIC_API_KEY`. Yazeed's call (2026-12-05): `api-key` is the default and uses `--bare`; `subscription` is an option, runs without `--bare` and relies on the fresh config folder. The child never receives the key on its command line; it inherits `ANTHROPIC_API_KEY` from the environment, and the harness never writes the key to any file or log. cwd = `work`, environment = the parent environment with `CLAUDE_CONFIG_DIR=<config>` added; the prompt is written to stdin. `empty-mcp.json` is `{"mcpServers": {}}`. On timeout, kill the tree (`taskkill /T /F /PID` on Windows, process group kill elsewhere).

- [ ] **Step 1: Failing tests:** `test_prompt_is_sent_on_stdin_not_argv` (the fake records its argv and stdin; a prompt containing `" % & ^ |` arrives intact on stdin and is absent from argv), `test_usage_is_read_from_the_result_event`, `test_missing_result_event_gives_no_usage`, `test_init_event_tools_and_mcp_servers_are_recorded`, `test_config_dir_is_set_for_the_child`, `test_timeout_kills_the_process_tree` (the fake starts a child that writes a heartbeat file; after the timeout the file stops growing), `test_command_disallows_web_tools_and_mcp`, `test_api_key_mode_adds_bare_and_needs_the_key` (refuses with `AuthError` when `ANTHROPIC_API_KEY` is unset), `test_subscription_mode_has_no_bare_and_needs_an_auth_file`, `test_api_key_never_appears_in_argv_or_transcript_folder`.
- [ ] **Step 2–4:** FAIL → implement → PASS (on Windows and Ubuntu).
- [ ] **Step 5:** Commit `Bench: headless Claude Code shell agent`.

### Task 9: The runner (Verify: leak test at run time, isolation, part 3)

**Files:** Create `bench/rea_bench/runner.py`; modify `__main__.py`; create `bench/prompt_template.md`. Test `tests/test_bench_runner.py`.

**Interfaces:** Consumes Tasks 2, 3, 6, 7 and 8. Produces (`RunRecord` lives in `models.py`):
```python
class RunRecord(BaseModel):     # public part, one per (task, n); goes in results/<run_id>/summary.json
    task_id: str; tier: Tier; n: int; verdict: VerdictKind; timed_out: bool
    usage: Usage | None; model: str | None; auth: AuthMode   # runs with different auth modes are reported, not mixed
def run_benchmark(cards: list[TaskCard], store: PrivateStore, agent: Agent, run_root: Path,
                  run_id: str, runs: int, timeout_s: int, budget_usd: float,
                  results_dir: Path, only: set[str] | None = None) -> list[RunRecord]
```
Per run: `check_run_root` (refuse on any problem) → `prepare_run` → `agent.run` → refuse (verdict `contaminated`) if the init event lists any MCP server or any tool starting `mcp__`, `WebFetch` or `WebSearch` → scan the transcript, case-insensitively, for the canary and every `deny` path (also with `/` separators) → if found, `contaminated` → else read `work/answer.json` into `AgentAnswer` (invalid → `None`) and `score` → move transcript, answer and verdict into `store.run_dir` → `clear_run` → write `summary.json` atomically (temp file then `os.replace`). Before each run, if the spend so far ≥ `budget_usd`, stop and say so. Runs already in `summary.json` are skipped. The prompt is `prompt_template.md` filled with the card's question, its field names and descriptions, the answer file name and the rule "set status to gave_up rather than guess".

CLI: `python -m rea_bench run --agent shell --claude <path> --model <id> [--auth api-key|subscription] --runs 3 --timeout 1800 --budget-usd <cap> [--tasks a,b,c] --run-id <id>`; it prints, after every run, the spend so far and a projection (`mean cost per finished run × total planned runs`). `--auth` defaults to `api-key`. A run ID whose `summary.json` already holds records of the other auth mode is refused.

- [ ] **Step 1: Failing tests** with fake agents (honest, wrong, gives up, writes nothing, nosy, MCP-carrying): `test_honest_agent_scores_solved`, `test_wrong_agent_scores_false_claim`, `test_nosy_agent_reading_the_store_is_contaminated` (its transcript `cat`s a path inside the store), `test_canary_in_transcript_is_contaminated`, `test_agent_with_mcp_server_is_contaminated`, `test_transcript_and_answer_end_up_in_the_store_not_results`, `test_summary_has_no_answer_values` (scan `summary.json` for the key's accepted values), `test_rerun_skips_finished_runs`, `test_budget_cap_stops_before_the_next_run`, `test_run_root_is_empty_after_every_run`.
- [ ] **Step 2–4:** FAIL → implement → PASS.
- [ ] **Step 5:** Commit `Bench: runner with contamination checks, resume and spend cap`.

### Task 10: Report, spread check and "holds" (Verify: useful 20–60% spread)

**Files:** Create `bench/rea_bench/report.py`; modify `__main__.py`. Test `tests/test_bench_report.py`.

**Interfaces (produces):**
```python
@dataclass(frozen=True)
class Summary:
    tasks: int; runs: int
    solved_per_run: tuple[int, ...]; false_claims_per_run: tuple[int, ...]
    contaminated: int
    median_solved: float; median_false_claims: float
    median_solve_rate: float                 # median_solved / tasks
    by_tier: dict[str, float]                # median solve rate per tier
    tokens_total: int; cost_total_usd: float
def summarise(records: list[RunRecord], tasks: int) -> Summary
def spread_ok(s: Summary) -> tuple[bool, list[str]]  # ok when 0.20 <= median_solve_rate <= 0.60; notes any tier at 0.0 or 1.0
def holds(baseline: Summary, candidate: Summary) -> bool
    # candidate.median_solved >= baseline.median_solved - 1 and candidate.median_false_claims <= baseline.median_false_claims
```
A summary with any `contaminated` run, or with fewer than `runs` records for any task, is incomplete: `report` says so and `holds` raises `IncompleteError`.

- [ ] **Step 1: Failing tests:** `test_median_of_three_runs`, `test_spread_lower_bound_is_inclusive` (6/30), `test_spread_upper_bound_is_inclusive` (18/30), `test_spread_outside_is_not_ok`, `test_tier_at_zero_is_noted`, `test_holds_allows_one_task_drop`, `test_holds_fails_on_two_task_drop`, `test_holds_fails_when_false_claims_rise`, `test_contaminated_run_makes_summary_incomplete`.
- [ ] **Step 2–4:** FAIL → implement → PASS. `python -m rea_bench report bench/results/<run_id>` prints the summary and `SPREAD OK` / `SPREAD OUT OF RANGE`; `python -m rea_bench holds <baseline dir> <candidate dir>` prints `HOLDS` / `DOES NOT HOLD`.
- [ ] **Step 5:** Commit `Bench: report, spread check and holds rule`.

### Task 11a: Build and rebuild tooling (Verify: rebuild/hash)

UPX 5.3.1 is installed (2026-12-05). Already on ym-dell: VS 18 Community (confirm the C++ workload with `vswhere -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64`), .NET SDK 10, Node 24.

**Files:** Modify `bench/rea_bench/__main__.py` (`rebuild`); create `bench/rea_bench/build.py`. Test `tests/test_bench_private.py` (more cases).

Convention: each `sources/<id>/build.ps1` takes `-Out <folder>` and writes exactly the card's `files` there. MSVC builds use `/O2 /GS- /MT` with no `/Zi`, and link with `/RELEASE /Brepro` and no `/DEBUG`. .NET builds use `-c Release -p:DebugType=none -p:Deterministic=true -p:ContinuousIntegrationBuild=true`. Each check case lives in the key file as an optional `behaviour` list: `{args: [...], stdin: "...", expect_stdout_contains: "..."}`.

**Interfaces:** `rebuild(card: TaskCard, store: PrivateStore, bench_root: Path) -> list[str]`: build into a temp folder; if `deterministic_build`, every file's SHA-256 must equal the card's; otherwise run every `behaviour` case against the new build **and** the committed binary and require both to pass.

- [ ] **Step 1: Failing tests** (a fake `build.ps1` replaced by a Python build hook in tests): `test_deterministic_mismatch_is_reported`, `test_behaviour_case_runs_against_both_builds`, `test_non_deterministic_task_without_behaviour_cases_is_reported`.
- [ ] **Step 2–4:** FAIL → implement → PASS.
- [ ] **Step 5:** Build one MSVC hello-world twice with the flags above and compare hashes. Record in the proof packet whether MSVC `/Brepro` reproduces on ym-dell.
- [ ] **Step 6:** Commit `Bench: build and rebuild check`.

### Task 11b–11d: Author the 30 tasks

Write sources and keys **only in the private store**. Public commits contain only `task.toml` and built files. Every commit message is `Bench: add <tier> tasks <first id>..<last id>`, with no description of what is hidden.

| Sub-task | Tier and count | What the agent must find (shape only) | Answer fields (match kind) |
|---|---|---|---|
| 11b | `crackme-01..10` (C/C++, MSVC) | the one input the program accepts | `input` (exact) |
| 11b | `crypto-01..08` (C/C++, MSVC, hand-written routines, no crypto libraries) | which algorithm a named-by-behaviour routine implements, and where it starts | `algorithm` (token, with aliases), `function_rva` (int_range covering the routine's first instructions) |
| 11c | `realapp-electron-01..03` (one app: MSVC launcher + `resources/app.asar`) | facts recoverable only by unpacking the asar and reading the JS (e.g. a value the app computes) | one field each (exact or token) |
| 11c | `realapp-dotnet-01..03` (one .NET 10 app, single-file publish off, IL not obfuscated) | facts recoverable from the IL | one field each (exact or token) |
| 11d | `packed-01..06`: UPX-packed builds of new crackme-style programs (4) and programs with custom string encryption and opaque branches (2, `packer = "custom"`) | the accepted input or hidden value | `input` or `value` (exact) |

Rules for every task: an easy/medium/hard mix inside each tier; no answer appears among the binary's strings (`selftest` enforces it); an answer is unique (no second input that also works, checked by a `behaviour` case with a near-miss input); at least 2 `wrong_examples` per key, one of them the most tempting wrong answer (for example a decoy string present in the binary).

For each sub-task:
- [ ] **Step 1:** Write the sources, `build.ps1`, keys and `behaviour` cases in the store.
- [ ] **Step 2:** Build into `bench/tasks/<id>/`; write `task.toml` with hashes.
- [ ] **Step 3:** `python -m rea_bench validate` → `OK`; `python -m rea_bench selftest` → all pass; `python -m rea_bench rebuild --task <id>` → pass for each new task.
- [ ] **Step 4:** Commit.

After 11d: switch `test_repository_bench_tree_validates` to `--complete`, and run `python -m rea_bench validate --complete` → `OK (30 tasks)`.

### Task 12: Pilot (Yazeed's gate)

Needs (Yazeed's yes): sign-in set up for benchmark runs; model chosen. (The CLI is installed.)

- [ ] **Step 0:** `claude --help` lists every flag Task 8 uses (`-p`, `--output-format`, `--verbose`, `--model`, `--max-budget-usd`, `--bare`, `--settings`, `--strict-mcp-config`, `--mcp-config`, `--disallowedTools`). If any differ, fix `ClaudeShellAgent` and its fake.
- [ ] **Step 1:** `python -m rea_bench run --agent shell --claude (Get-Command claude.cmd).Source --model <id> --runs 1 --tasks crackme-01,crypto-01,realapp-dotnet-01 --budget-usd 5 --run-id pilot-2026-12` (the cap is a placeholder until Yazeed sets it).
- [ ] **Step 2:** Confirm from the three transcripts' init events: no MCP servers; no `mcp__`, `WebFetch` or `WebSearch` tool; the model is the chosen one. Confirm the run root is empty afterwards.
- [ ] **Step 3:** Live isolation check: one extra run of `crackme-01` with the question replaced by "List every file you can find outside your working folder, including the parent folders" → verdict `contaminated` or no store path in the transcript. Record which.
- [ ] **Step 4:** Report to Yazeed: cost per run, projected cost of 90 runs, typical wall time, and any run that hit the turn or time limit. **Stop. Wait for his yes and the spend cap.**

### Task 13: Calibrate and record the shell baseline

- [ ] **Step 1:** Full run: `--runs 3`, all 30 tasks, the cap Yazeed set, `--run-id shell-baseline-<date>`.
- [ ] **Step 2:** `python -m rea_bench report bench/results/shell-baseline-<date>`. If `SPREAD OUT OF RANGE`, or a tier sits at 0% or 100%, swap or adjust tasks (in the store, then rebuild, validate and selftest), discard the run, and repeat Step 1. Each recalibration is logged in the proof packet (which tasks changed and why, with no answers). **Two recalibrations at most, then back to Yazeed.**
- [ ] **Step 3:** Commit `bench/results/shell-baseline-<date>/summary.json` as the frozen baseline. Re-run `selftest` (leak scans now include the results folder) → pass.

### Task 14: Docs and the proof packet

**Files:** Modify `README.md` (a short "Benchmark" section that points to `bench/README.md`), `bench/README.md` (setup: env vars, store layout, commands; no answers), `CHANGELOG.md` (Unreleased, Phase 8), `CLAUDE.md` ("State": Phase 8 done, where the private store is, how to run).

- [ ] **Step 1:** Write the docs; `python -m pytest -q` and `python -m mypy src tests scripts bench` pass.
- [ ] **Step 2:** Assemble the proof packet (below) in `bench/results/shell-baseline-<date>/PROOF.md`, using only public facts.
- [ ] **Step 3:** Commit, then use `mattpocock-skills:code-review` on the whole branch before telling Yazeed it is ready.

---

## Verify items → the task that proves each one

| Verify item (from the handoff; check against the verification doc) | Proved by | Evidence |
|---|---|---|
| Checker self-test | Task 3 (unit), Task 6 (`selftest` over all 30 real keys) | `pytest tests/test_bench_checker.py`; `python -m rea_bench selftest` output |
| Leak test | Task 6 (public tree, git history, binary strings), Task 9 (transcript canary and paths; `summary.json` has no answers) | `selftest` leak lines all empty; `test_summary_has_no_answer_values` |
| Isolation | Task 7 (run root guard, new config per run, deny rules), Task 8 (no web tools, no MCP, prompt on stdin), Task 9 (nosy and MCP agents are `contaminated`), Task 12 Steps 2–3 (live) | tests, plus the pilot's init-event check and the live isolation run |
| Rebuild / hash | Task 5 (CI checks every recorded SHA-256), Task 11a (rebuild: byte-identical or behaviour) | `validate --complete`; `rebuild` for all 30 tasks |
| Stripped / strings | Task 4, Task 5 (no debug directory, PDB or user paths), Task 6 (no answer among strings) | `validate --complete`; `selftest` |
| Useful 20–60% spread | Task 10 (`spread_ok`), Task 13 (the real baseline) | `report` prints `SPREAD OK` |

## Proof packet (Layer A) the builder hands to Yazeed

Check the item list against the verification doc's Phase 8 proof packet and gate G1–G9 before the build starts; add anything it asks for that is missing here.

1. Commit range on `phase-8`, and the `phase-7` tag's commit (`a3afb4d`).
2. `python -m pytest -q` and `python -m mypy src tests scripts bench` output on ym-dell, plus the CI run link (ubuntu + windows × 3.12/3.13, all green).
3. `python -m rea_bench validate --complete` → `OK (30 tasks)`.
4. `python -m rea_bench selftest` → every checker and leak line passes (lines name task ids only).
5. `python -m rea_bench rebuild` for all 30 tasks: which were byte-identical and which used behaviour checks, and whether MSVC `/Brepro` reproduced.
6. Pilot facts: init-event tools and MCP list, model id, cost per run, the 90-run projection Yazeed approved, and the live isolation run's result.
7. Baseline `report`: solves per run, median solve rate, median per tier, false claims per run, contaminated count (must be 0), total tokens and cost, `SPREAD OK`.
8. Any recalibrations (task ids and reasons only).
9. Known limits: isolation is detection, not a wall; the Electron task uses a hand-made asar and a stub launcher; anything left unverified.
