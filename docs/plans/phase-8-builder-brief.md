# Phase 8 builder brief (2026-12-05)

Build rea-mcp Phase 8 by following the approved plan `docs/plans/rea-mcp-phase-8-plan-2026-12-05.md` (branch `phase-8-plan`, approved by Yazeed 2026-12-05). Use superpowers:subagent-driven-development: one fresh implementer per task, and a reviewer checks each task before the next starts. Work test-first (`mattpocock-skills:tdd`).

Begin with Task 0:
- Tag `a3afb4d` as `phase-7`.
- Cut branch `phase-8` from `master`.
- Carry over this brief and the plan file.

Then do Tasks 1–11d in order.

## Hard stops
- Stop at Task 12 (the pilot) and report to Yazeed. He chooses the model and the spend cap there.
- Do not run Task 13 without his yes.
- Never push the tag or any branch without his yes.
- Never type, print or store an API key. It comes from his `ANTHROPIC_API_KEY` user environment variable.
- No task answer, source, algorithm choice or per-task detail may go in any public file, test name or commit message.
- Ask before adding any new tool, dependency or admin-rights step.

## Done for this session
- Tasks 0–11d are committed on `phase-8`.
- `python -m pytest -q` and `python -m mypy src tests scripts bench` pass on ym-dell.
- `python -m rea_bench validate --complete` prints `OK (30 tasks)`.
- `python -m rea_bench selftest` passes.
- A short, plain report to Yazeed splits next steps into "your part" (API key in place, model, spend cap) and "AI's part".

## Already decided (2026-12-05)
- Claude Code CLI 2.1.337 (npm global) and UPX 5.3.1 (winget, user scope) are installed on ym-dell. The CLI has no `--max-turns`, so runs are bounded by `--max-budget-usd` and a timeout.
- Sign-in: an API key is the default (`--bare`); a subscription login is an option (`--auth subscription`).
- The Electron task uses a hand-made asar plus an MSVC launcher, not Electron itself.
- No new Python dependencies.
- Only the shell baseline is recorded in Phase 8.

## Machine and repo notes
- Leave `tests/test_phase2.py::test_on_windows_the_runner_insists_on_a_rootless_local_machine` alone. It fails only as root in Linux cloud sessions.
- PowerShell blocks `npm.ps1`, so use `npm.cmd` / `npx.cmd`.
- Use the repo's `.venv` Python (3.12+), not the system Python 3.11.
- Follow the repo's `CLAUDE.md`.
