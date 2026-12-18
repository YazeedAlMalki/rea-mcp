# What `master` contains after the Phase 9 merge (read-only note, 2026-12-18)

Written on ym-dell with `git log`, `git diff`, `git merge-base --is-ancestor` and read-only `gh` and `git ls-remote`
queries. Nothing was reverted, rewritten, fetched into a branch, merged or tagged.

## The short answer
- **Yes, `master` on GitHub has Phase 9, and also all of Phase 8.** Phase 10, Phase 11 and Phase 12 are **not** in it.
- It happened in one merge: [PR #2](https://github.com/YazeedAlMalki/rea-mcp/pull/2) ("Phase 9: headless Ghidra in
  rootless Podman (review only, do not merge)") into `master`, merge commit `f3ca767`, 2026-12-17 01:58:37 UTC
  (04:58 on ym-dell's clock, +0300).
- `CLAUDE.md` (Decisions) and `bench/OWED.md` both say "Phase branches stay unmerged to `master` until measured".
  The PR's own description began "Do not merge yet". So the merge went against the project's written rule.
  This note does not say whether that was intended.

## What `master` is now
| Item | Value |
|---|---|
| `origin/master` tip (checked with `git ls-remote origin master`) | `f3ca767de9769da7c39c7791db0c0f544f2931f1` |
| Your local `master` branch | still `a3afb4d` (Phase 7), **73 commits behind** `origin/master`; nothing local has touched it |
| First parent of the merge | `a3afb4d` (the old Phase 7 tip) |
| Second parent | `f4e3aa9` = tip of `phase-9` = tag `phase-9-provisional` |
| Tree of `origin/master` vs `phase-9` | **identical** (`git diff origin/master phase-9` is empty) |
| Version in `pyproject.toml` | still `1.2.1` (no release) |
| CHANGELOG | has `Unreleased (Phase 9)`, `Unreleased (Phase 8)`, `Unreleased (Phase 7)`, then `1.2.1` |
| CI on the merge push | run 49955282533, `success` |
| Tag `bench-freeze` | commit `ecc915f`, which is in `master` |

## What `master` has beyond Phase 7 (`a3afb4d`)
`git diff --stat a3afb4d origin/master`: 203 files, +18,943 / -79 lines, 73 commits.

**Phase 8 (benchmark), which is not approved and has no `phase-8` tag:**
- `bench/`: the `rea_bench` harness (`bench/rea_bench/`), `bench/README.md`, `bench/FREEZE.md`, `bench/OWED.md`,
  `bench/prompt_template.md`.
- `bench/tasks/`: the 30 task cards and their binaries (30 task folders plus a `.gitattributes`).
- `bench/results/` (run folders) and 20 `bench/results-*.log` / `.err` files: the pilot, probe, trial and partial baseline
  records (summaries and logs; the answer keys are in the private store, not in the repo).
- `tests/test_bench_*.py` (12 files) and `tests/bench_fakes.py`.

**Phase 9 (headless Ghidra in rootless Podman):**
- `src/rea_mcp/adapters/ghidra_headless.py`, `src/rea_mcp/ghidra_image.py`, `src/rea_mcp/ghidra_worker/` (6 files),
  `sandbox/ghidra/Containerfile`, changes to `podman_runner.py`, `router.py`, `server.py`, `doctor.py`, `models.py`.
- Test fixtures (`tests/fixtures/ghidra/`: `fixture.exe`, `app.exe`, three DLLs, C sources),
  `tests/test_phase9_*.py`, `tests/ghidra_fakes.py`, `scripts/build_ghidra_fixtures.py`.
- `README.md` (+100), `CHANGELOG.md` (+109), `CLAUDE.md` (+51), `.github/workflows/ci.yml` (4 lines), `pyproject.toml`.
- `docs/plans/` (Phase 9 and Phase 8 plans) and `docs/proof/phase-9/` (the proof packet).

## Are Phases 10 and 11 in it? (and 12)
`git merge-base --is-ancestor <ref> origin/master`:

| Ref | In `origin/master`? |
|---|---|
| `phase-8`, `bench-freeze`, `phase-9`, tag `phase-9-provisional` | yes |
| `phase-10`, tag `phase-10-provisional` | **no** |
| `phase-11`, tag `phase-11-provisional` | **no** |
| `phase-12` | **no** |

PR #3 (Phase 11, base `phase-10`) and PR #4 (Phase 12, draft, base `phase-11`) are open and unmerged. The remote heads
(`git ls-remote`) are `phase-10` `1c9ae02`, `phase-11` `b11693f`, `phase-12` `d4b3cc1`, the same as the local ones.

## Who or what merged it
- GitHub records PR #2 as merged by the **`YazeedAlMalki`** account. The merge commit's author is that account's
  GitHub identity and its committer is `GitHub` (the usual sign of a merge made through GitHub, not by a local
  `git merge`). The CI run on the merge push names `YazeedAlMalki` as the actor.
- [PR #1](https://github.com/YazeedAlMalki/rea-mcp/pull/1) (Phase 8) shows as merged two seconds later
  (01:58:39 UTC) by the same account. No new commit was made for it: all of its commits had already come in through
  PR #2, because `phase-9` was branched from `bench-freeze`, which sits on `phase-8`. It is most likely GitHub marking
  it merged automatically; the log does not prove that.
- **What the records cannot show:** whether the account's owner clicked "Merge" in the browser, or a tool or session
  acting with that account's token did. Nothing in the repository's git log says. On ym-dell the local
  `origin/master` was fast-forwarded by a fetch at 05:15 (+0300) the same day, 17 minutes after the merge, so some
  session on this machine looked at the result.
- PR #2 was reviewed on 2026-12-16 by the Codex connector (a comment, no approval) and twice by `YazeedAlMalki`
  (comment reviews, no approval).

## What I did not do, and what is open
- I did not revert, force-push, fast-forward your local `master`, change branch protection, or touch any tag. `master`
  on GitHub is not protected (`gh api .../branches/master` says `protected: false`).
- Open for the owner: whether the merge stays; if the "unmerged until measured" rule still stands, whether `CLAUDE.md`
  Decisions should say what actually is the case. That is a decision, not something this note changes.
- Consequence to be aware of: the public README on `master` now describes Phase 9 (headless Ghidra) but nothing from
  Phases 10 and 11; and `master` carries Phase 8's unapproved benchmark and its paused-baseline logs.
