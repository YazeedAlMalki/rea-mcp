# What `master` contains after the Phase 9 merge (read-only note, 2026-12-18)

Written on ym-dell (`YM_DELL`) with `git log`, `git merge-base --is-ancestor`, `git ls-remote` and read-only `gh pr view`
queries. Nothing was reverted, rewritten, fetched into a branch, merged or tagged. The answers come first, in the order
asked; the detail from the first version of this note follows them.

## 1. Did Phase 8 reach `master` before PR #2, or through it?

**Through it.** Before PR #2 the old `master` tip was `a3afb4d` (Phase 7), and Phase 8's branch tip `ecc915f`
(= tag `bench-freeze`) was not in it. `phase-9` was cut from `bench-freeze`, so PR #2 carried all of Phase 8 in with it.

```text
$ git merge-base --is-ancestor ecc915f a3afb4d; echo "ecc915f (bench-freeze, phase-8 branch tip) in old master a3afb4d: exit $?"
ecc915f (bench-freeze, phase-8 branch tip) in old master a3afb4d: exit 1
$ git merge-base --is-ancestor ecc915f origin/master; echo "ecc915f in origin/master: exit $?"
ecc915f in origin/master: exit 0
$ git merge-base --is-ancestor ecc915f f3ca767^2; echo "ecc915f in PR #2's branch side f3ca767^2: exit $?"
ecc915f in PR #2's branch side f3ca767^2: exit 0
$ git merge-base --is-ancestor ecc915f f3ca767^1; echo "ecc915f in the master side f3ca767^1: exit $?"
ecc915f in the master side f3ca767^1: exit 1
$ git rev-list --parents -n1 origin/master
f3ca767de9769da7c39c7791db0c0f544f2931f1 a3afb4dc76d5be1b41bd892ce8c1dd61f92250ad f4e3aa952919087b04d8bec52743a10c3466f98b
$ git log --oneline a3afb4d..origin/master | wc -l
73
$ git tag -l 'phase-8*'; echo "phase-8 tags above (none = empty)"
phase-8 tags above (none = empty)
$ gh pr view 1 --json state,baseRefName,headRefName,mergedAt,mergedBy,mergeCommit --jq '[.state,.baseRefName,.headRefName,.mergedAt,.mergedBy.login,.mergeCommit.oid]|@tsv'
MERGED	master	phase-8	2026-12-17T01:58:39Z	YazeedAlMalki	ecc915f1129a2cbead4ed2a70a383ccede60c3cd
$ gh pr view 2 --json state,baseRefName,headRefName,mergedAt,mergedBy,mergeCommit --jq '[.state,.baseRefName,.headRefName,.mergedAt,.mergedBy.login,.mergeCommit.oid]|@tsv'
MERGED	master	phase-9	2026-12-17T01:58:37Z	YazeedAlMalki	f3ca767de9769da7c39c7791db0c0f544f2931f1
```

[PR #1](https://github.com/YazeedAlMalki/rea-mcp/pull/1) (the Phase 8 branch) shows as merged two seconds after PR #2,
with `ecc915f` as its "merge commit", which is the branch tip itself, not a new commit. That fits GitHub marking it merged
because its tip had already become part of `master` through PR #2. The output above does not prove that; it only shows
there was no separate merge commit for PR #1.

## 2. Does `master` now carry unmeasured Phase 8 code, and does that break the OWED rule as written?

**Yes to both.** `master` carries Phase 8 (the benchmark harness, the 30 tasks, the paused baseline's logs), which has no
`phase-8` tag, is not approved, and has not been measured (the baseline is paused at 35 of 90 runs). It also carries
Phase 9 (provisionally approved, tagged, unmeasured). The rule written in two places says the opposite:

```text
$ grep -n -i "unmerged\|merge" bench/OWED.md
13:- Phase branches stay unmerged to `master` until measured.
$ grep -n -i "unmerged to master" CLAUDE.md
66:  - Phase branches stay unmerged to master until measured.
```

So as written, the rule is broken by what is on `master` today. This note does not say whether the merge was intended and
does not change the rule or `master`; both are the owner's call. Phases 10, 11 and 12 are not on `master`:

```text
$ git ls-remote origin master phase-8 | cut -c1-60
f3ca767de9769da7c39c7791db0c0f544f2931f1	refs/heads/master
ecc915f1129a2cbead4ed2a70a383ccede60c3cd	refs/heads/phase-8
```

The claim that Phases 10, 11 and 12 are not on `master` is shown by this check, run on 2026-12-20 (the branch tips moved
after this note was first written: `phase-11` has the PR #3 review fixes, `phase-12` has this PR's later commits):

```text
$ for b in phase-10 phase-11 phase-12 phase-10-provisional phase-11-provisional; do git merge-base --is-ancestor origin/$b origin/master && echo "$b in origin/master: yes" || echo "$b in origin/master: no"; done
phase-10 in origin/master: no
phase-11 in origin/master: no
phase-12 in origin/master: no
phase-10-provisional in origin/master: no
phase-11-provisional in origin/master: no
```

## 3. Author vs committer: whose account, web page, bot or local merge?

The author is the owner's GitHub account (a `users.noreply.github.com` address) and the committer is `GitHub`
(`noreply@github.com`). That pattern is what GitHub itself writes when it makes the merge commit, so the merge was made
**through GitHub, using the `YazeedAlMalki` account**. It was **not** a local merge (the local git identity here is
`rea-mcp <rea-mcp@localhost>`, which appears nowhere in the commit) and the name is not a bot's (GitHub reports
`mergedBy` as the `YazeedAlMalki` user, and the author field has no `[bot]` name). What the records cannot show is
whether the owner clicked the merge button in the browser or something acting with that account's login or token did
(for example `gh pr merge`). Both would give these same fields.

## 4. The merge command output

```text
$ git log --merges -1 --format='%H%n%an <%ae>%n%cn <%ce>%n%s' origin/master
f3ca767de9769da7c39c7791db0c0f544f2931f1
Yazeed AlMalki <301722522+YazeedAlMalki@users.noreply.github.com>
GitHub <noreply@github.com>
Merge pull request #2 from YazeedAlMalki/phase-9
$ git config user.name; git config user.email
rea-mcp
rea-mcp@localhost
```

The command as you wrote it, with no ref, looks at the current branch `phase-12`, which has no merge commit, so it prints
nothing. The ref `origin/master` above is the branch the question is about.

---

## Detail from the first version of this note

### What `master` is now
| Item | Value |
|---|---|
| `origin/master` tip (checked with `git ls-remote origin master`) | `f3ca767de9769da7c39c7791db0c0f544f2931f1` |
| Your local `master` branch | still `a3afb4d` (Phase 7), **73 commits behind** `origin/master`; nothing local has touched it |
| First parent of the merge | `a3afb4d` (the old Phase 7 tip) |
| Second parent | `f4e3aa9` = tip of `phase-9` = tag `phase-9-provisional` |
| Tree of `origin/master` vs `phase-9` | **identical** (`git diff origin/master phase-9` is empty) |
| Version in `pyproject.toml` | still `1.2.1` (no release) |
| CI on the merge push | run 49955282533, `success` |
| Tag `bench-freeze` | commit `ecc915f`, which is in `master` |

### What `master` has beyond Phase 7 (`a3afb4d`)
`git diff --stat a3afb4d origin/master`: 203 files, +18,943 / -79 lines, 73 commits.

**Phase 8 (benchmark), not approved, no `phase-8` tag:** `bench/` (the `rea_bench` harness, `README.md`, `FREEZE.md`,
`OWED.md`, `prompt_template.md`), `bench/tasks/` (30 task cards and binaries), `bench/results/` and 20
`bench/results-*.log` / `.err` files (pilot, probe, trial and partial baseline records; the answer keys are in the private
store, not in the repo), `tests/test_bench_*.py` (12 files) and `tests/bench_fakes.py`.

**Phase 9 (headless Ghidra in rootless Podman):** `src/rea_mcp/adapters/ghidra_headless.py`, `src/rea_mcp/ghidra_image.py`,
`src/rea_mcp/ghidra_worker/`, `sandbox/ghidra/Containerfile`, changes to `podman_runner.py`, `router.py`, `server.py`,
`doctor.py`, `models.py`, the test fixtures and `tests/test_phase9_*.py`, `README.md` (+100), `CHANGELOG.md` (+109),
`CLAUDE.md` (+51), `.github/workflows/ci.yml`, `docs/plans/` and `docs/proof/phase-9/`.

### Other pull requests
PR #3 (Phase 11, base `phase-10`) and PR #4 (Phase 12, draft, base `phase-11`) are open and unmerged.

### Not done
I did not revert, force-push, fast-forward your local `master`, change branch protection, or touch any tag. `master` on
GitHub is not protected (`gh api .../branches/master` said `protected: false` when I checked earlier today).
Consequence to be aware of: the public README on `master` describes Phase 9 but nothing from Phases 10 and 11, and
`master` carries Phase 8's unapproved benchmark and its paused-baseline logs.
