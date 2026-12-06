# bench

The benchmark harness for rea-mcp (Phase 8). It runs the task cards under `tasks/` against an assistant and
scores the answers.

## Layout

- `rea_bench/` — the harness package (`python -m rea_bench`).
- `tasks/<task-id>/` — the public part of each task: `task.toml` (card), the binary or files it lists, and
  nothing else. The card names every file and its sha256.
- `prompt_template.md` — the prompt the runner fills with a card's question and field list.
- `results/<run-id>/summary.json` — the public record of a run (verdicts, usage, no answers). Git-ignored.

The answer keys, the task sources, the canary and the per-run transcripts live in the private store named by
`REA_BENCH_PRIVATE`, outside this repo and outside the run root. Nothing in this folder needs it.

## Commands

Run from this folder with the repo's virtual environment:

```
python -m rea_bench validate [--complete]      # cards, hashes and binary hygiene
python -m rea_bench selftest                   # keys vs cards vs checker, and leak scans
python -m rea_bench rebuild [--task ID ...]    # rebuild task binaries from the private sources
python -m rea_bench run --claude PATH --model ID --budget-usd N --run-id ID [--runs N] [--tasks a,b]
python -m rea_bench report results/<run-id>    # headline numbers and the spread check
python -m rea_bench holds <baseline> <candidate>
```

`run` needs `ANTHROPIC_API_KEY` (or `--auth subscription`) and a `claude` executable. `validate --complete`
also checks the task count per tier. Tests for the harness live in the repo's `tests/test_bench_*.py`.

## What a run gets

Each run is one fresh `work/` folder holding only the card's files and `TASK.md`, and one fresh `config/`
folder used as `CLAUDE_CONFIG_DIR`. The settings file in `config/` pre-approves the file and shell tools,
denies the private store, the repo and the user's `.claude` folder, and denies Bash commands that spell those
paths; the CLI matches path rules through `Read` and `Edit` (a `Read` deny also covers `Write`, `Glob` and
`Grep`), so those two carry the path rules. A scoped Bash deny also turns the PowerShell tool off. No MCP
server is configured and the web tools are disallowed. The child environment is an allowlist, so no other
`CLAUDE*`/`ANTHROPIC*`/`MCP_*` variable reaches it. The runner then scans the transcript for the canary and
the denied paths, and a run that mentions one is marked contaminated.
