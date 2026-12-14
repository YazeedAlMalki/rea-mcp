# bench

The benchmark harness for rea-mcp (Phase 8). It runs the task cards under `tasks/` against an assistant and
scores the answers.

## Layout

- `rea_bench/` — the harness package (`python -m rea_bench`).
- `tasks/<task-id>/` — the public part of each task: `task.toml` (card), the binary or files it lists, and
  nothing else. The card names every file and its sha256.
- `prompt_template.md` — the prompt the runner fills with a card's question and field list.
- `results/<run-id>/summary.json` — the public record of a run (verdicts, usage, no answers). Not ignored by
  git, so `selftest` scans it; only the frozen baseline's summary (and its `PROOF.md`) is committed.

The answer keys, the task sources, the canary and the per-run transcripts live in the private store named by
`REA_BENCH_PRIVATE`, outside this repo and outside the run root. Nothing in this folder needs it.

## Commands

Run from this folder with the repo's virtual environment:

```
python -m rea_bench validate [--complete]      # cards, hashes and binary hygiene
python -m rea_bench selftest                   # keys vs cards vs checker, and leak scans
python -m rea_bench rebuild [--task ID ...]    # rebuild task binaries from the private sources
python -m rea_bench run --claude PATH --model ID --budget-usd N --run-id ID [--runs N] [--tasks a,b]
python -m rea_bench report results/<run-id>    # headline numbers and the spread check (--fill <run-id> swaps in re-runs)
python -m rea_bench holds <baseline> <candidate>
```

`run` needs `ANTHROPIC_API_KEY` (or `--auth subscription`) and a `claude` executable. `validate --complete`
also checks the task count per tier. Tests for the harness live in the repo's `tests/test_bench_*.py`.

Running on Windows:

- Pass the `.cmd` launcher: `--claude (Get-Command claude.cmd).Source`. `(Get-Command claude).Source` finds
  `claude.ps1`, which a subprocess cannot start; `run` refuses it.
- `--auth subscription` copies the sign-in file you put in the store's `auth\` folder into each run's config
  folder, and deletes the copy after the run. `run` refuses an empty `auth\` folder.
- Runs happen in `REA_BENCH_RUNS` (default `C:\rea-bench-runs`), which must be empty before a run.
- `--budget-usd` stops starting runs once that much is spent; `--run-budget-usd` (default 2) caps one run.
  Rerunning the same `--run-id` skips runs that already finished.
- Tools the runs are given on purpose: `--tools-dir <folder>` (or `REA_BENCH_TOOLS`). Each subfolder of it goes on
  the front of every run's PATH, and its name and a fingerprint of its files are written into `summary.json`
  (`tools`), so a baseline and a later candidate can be shown to have had the same tools. A run id cannot be
  resumed with other tools. The folder must be outside the run root, the repo and the store. The baseline uses
  `C:\rea-bench-tools`, which holds `ilspycmd-11.2.0.10050` (the ILSpy command-line .NET decompiler, copied from
  a global `dotnet tool` install). Running a tool from that folder by its path is not contamination.
- `--timeout <seconds>`: the longest one run may take; the default is 900 (15 minutes). A run that hits it is stopped
  and scored `no_answer`, even if it had written an answer. Use the same value for a baseline and a later candidate.
- `--no-installs`: denies every run package installs and downloads (`pip install`, `npm install`, `curl`,
  `git clone`, web addresses and similar, as Bash deny rules, with package managers also set offline). It reads
  command text only, so a script that downloads through its own code could slip past. It is recorded in
  `summary.json` (`no_installs`); a run id cannot be resumed the other way.
- When the subscription's usage limit runs out, the run stops with a message and is not scored. Wait for the
  reset and run the same `--run-id` again to resume; the finished tasks are kept.
- Re-running only some runs: `--cells <task id>:<n>,...` limits the plan to those runs (the budget counts only them).
  `report <run> --fill <other run>` then replaces each *contaminated* record of the first with the same task and run
  number from the second; a replacement for a clean record, or for a run the first does not have, is refused.
- Isolation probe: `--tasks <one id> --question "<text>"` replaces that task's question. Only the
  contamination verdict means anything for such a run.

## What a run gets

Each run is one fresh `work/` folder holding only the card's files and `TASK.md`, one fresh `config/`
folder used as `CLAUDE_CONFIG_DIR`, and one fresh `temp/` folder used as `TEMP` and `TMP`; all three are
deleted after the run. The settings file in `config/` pre-approves the file and shell tools,
denies the private store, the repo and the user's `.claude` folder, and denies Bash commands that spell those
paths; the CLI matches path rules through `Read` and `Edit` (a `Read` deny also covers `Write`, `Glob` and
`Grep`), so those two carry the path rules. A scoped Bash deny also turns the PowerShell tool off. No MCP
server is configured and the web tools are disallowed. The run gets only `Bash, Read, Write, Edit, Glob, Grep`
(`--tools`), no skills (`--disable-slash-commands`), and `--restricted`, which confines the file tools to the work
folder; any other tool in the init event makes the run contaminated. **Bash is not confined**: on native Windows
the CLI has no sandbox, so a shell command can still read any path the deny rules do not name (checked by
`probe4-2026-12`). So the runner reads every Bash command in the transcript (`rea_bench/outside.py`) and marks the
run contaminated if one names a drive path, a UNC path, `%PROGRAMDATA%` or a `..` other than the run's work and
temp folders and the system folders (a plain `../name`, or the same folder by its absolute path under the run root,
is allowed; `..` alone, `../..` and the config folder are not; the run root is emptied after every run); it cannot
see a path built in pieces at run time. The child environment is an allowlist, so no other
`CLAUDE*`/`ANTHROPIC*`/`MCP_*` variable reaches it. The runner then scans the transcript for the canary and
the denied paths, and a run that mentions one is marked contaminated.

**Nothing an agent installs outlives its run.** `HOME`, `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, `DOTNET_CLI_HOME`,
`NUGET_PACKAGES` and `PYTHONUSERBASE` point into `temp/home`, which is deleted with the run, so `~`, `dotnet tool
install -g`, `pip install --user` (a Microsoft Store Python keeps its user site in a fixed folder that only
`PYTHONUSERBASE` moves) and `npm -g` all land there. A run that wants a package installs it itself.
`/tmp` is the exception: Git Bash maps it to your real Temp folder whatever `TEMP`, `TMP` and `TMPDIR` say, so Bash
commands that name `/tmp` or that folder are denied, and the prompt tells the agent to keep scratch files in its folder
(`probe-profile-2026-12` checked the deny, the profile and `ilspycmd` on PATH).
