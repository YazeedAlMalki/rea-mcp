# CLAUDE.md State check, 2026-12-18

You asked which of four State items I wrote and which were already there. I wrote (b) and (c). (a) and (d) were already
present, so I added nothing to `CLAUDE.md` this round. The commit I made earlier, with its stat and diff:

```text
$ git show --stat afe5e7a
commit afe5e7a0b0b27dd49fb99b298bd6f60e68168952
Author: rea-mcp <rea-mcp@localhost>
Date:   Fri Dec 18 18:24:04 2026 +0300

    CLAUDE.md State: Phase 12 plan, spike status, OWED count
    
    Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>

 CLAUDE.md | 7 +++++++
 1 file changed, 7 insertions(+)
```

```text
$ git show afe5e7a -- CLAUDE.md
commit afe5e7a0b0b27dd49fb99b298bd6f60e68168952
Author: rea-mcp <rea-mcp@localhost>
Date:   Fri Dec 18 18:24:04 2026 +0300

    CLAUDE.md State: Phase 12 plan, spike status, OWED count
    
    Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>

diff --git a/CLAUDE.md b/CLAUDE.md
index 83146ee..1ea245c 100644
--- a/CLAUDE.md
+++ b/CLAUDE.md
@@ -138,6 +138,13 @@ Windows native setup uses `uv` (see README "Windows 11 (native)" section) — Py
   address is not code (live test uses the PE header at the image base; it failed on the old code). Two Codex review comments were
   fixed: source-map sources `source_read` cannot open (`App.vue`, `App.jsx`, no suffix) are written with `.txt` added, and a
   multibyte name over 255 bytes (`ENAMETOOLONG`) is refused for that file instead of ending the job.
+- **Phase 12 (dynamic analysis, branch `phase-12` from `phase-11-provisional`; plan approved by Yazeed 2026-12-17, no tag; no product code yet):**
+  plan `docs/plans/rea-mcp-phase-12-plan-2026-12-17.md` (his Q3-Q6 answers and T1, T2, A1-A3 are in it). Task 12.0 (the
+  spike) is **stopped, waiting on the VirtualBox install** (admin, by Yazeed) and the guest Windows. What could be measured
+  without VirtualBox is done (the built-in IMAPI2 disc route works; a packaged `.ps1` needs a process-scoped
+  `-ExecutionPolicy Bypass`): `docs/proof/phase-12/SPIKE.md`. Review PR #4 is a draft against `phase-11`, never to merge.
+- **OWED.md (`bench/OWED.md`, 2026-12-18): 18 owed, 0 settled.** Rows 1-16 are the original set, 17 (Phase 10 triage tier) and
+  18 (Phase 11 `rea-mcp` agent sets `REA_EXTRACT_DIR`) were added by their phases.
 - Side project spun out of this one: using rea-mcp to reverse-engineer SelfCAD led to a decision to recreate
   its AI Image-to-3D feature as an independent, model-agnostic app — that became **modelsmith**
   (`C:\Users\yazz9\workspace\modelsmith`, separate repo, its own CLAUDE.md/README). Don't conflate the two:
```

## The four items

- (a) Phases 9-11 built, tagged, provisionally approved 17 Dec: **already present**, I did not write it. Three bullets say
  "built ..., approved by Yazeed 2026-12-17, tag `phase-N-provisional`; unmeasured under Plan D": Phase 9 (line 107, commit
  `f65b71d`), Phase 10 (line 114, commit `1c9ae02`), Phase 11 (line 122, commit `b11693f`).
- (b) Phase 12 plan approved, spike stopped on the VirtualBox install: **I wrote it** (commit `afe5e7a`, line 141).
- (c) 18 owed, 0 settled: **I wrote it** (commit `afe5e7a`, line 146).
- (d) Phase 8 paused, 35 of 90 runs, $10.08: **already present**, I did not write it (lines 95 and 100, commit `2f02f8e`,
  2026-12-16).

```text
$ for l in 107 114 122 141 146 95 100; do git blame -L $l,$l --date=short CLAUDE.md | cut -c1-120; done
f65b71d (rea-mcp 2026-12-17 107) - **Phase 9 (headless Ghidra, branch `phase-9` from `bench-freeze`; built 2026-12-16, a
1c9ae02 (rea-mcp 2026-12-17 114) - **Phase 10 (triage layer, branch `phase-10` from `phase-9-provisional`; built 2026-12
b11693f (rea-mcp 2026-12-17 122) - **Phase 11 (managed targets, branch `phase-11` from `phase-10-provisional`; built 202
afe5e7a (rea-mcp 2026-12-18 141) - **Phase 12 (dynamic analysis, branch `phase-12` from `phase-11-provisional`; plan app
afe5e7a (rea-mcp 2026-12-18 146) - **OWED.md (`bench/OWED.md`, 2026-12-18): 18 owed, 0 settled.** Rows 1-16 are the orig
2f02f8e (rea-mcp 2026-12-16 95)   - Second baseline `baseline-2026-12b` is **paused** (Yazeed, 2026-12-15: "not now"): 3
2f02f8e (rea-mcp 2026-12-16 100)   - Before resuming, Yazeed must give: a total spend cap (it includes the $10.08 alread
```
