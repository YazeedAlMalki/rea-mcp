# Decisions for you — 2026-12-18

Nine calls. Nothing here is decided and nothing is recommended. Each one has the question, then each option with
what it changes, what it costs and what it blocks.
Source: Q7–Q13 in `docs/plans/rea-mcp-phases-11-15-plan-2026-12-17.md`, plus the two calls before measuring.
"Phase 13" etc. are built later; none of these needs an answer today unless you want it settled.

---

## Q7 (Phase 13): What goes in the reference library?

**Question:** Do we replace the 15 reference repos with hand-picked sources, or keep the 15 and fix each to one version?

**A. Replace with hand-picked sources**
- Changes: the library becomes a list you approve. The rule "exactly 3,842 docs from the 15 repos" no longer holds and
  is rewritten.
- Costs: you review and choose the sources. More work in Phase 13.
- Blocks: the old 3,842 rule. (Today's count is 4,058, because nothing is fixed to a version.)

**B. Keep the 15 repos, fix each to one version**
- Changes: each repo is pinned to a version we review. A later change upstream no longer changes the library.
- Costs: a review of each of the 15 pins. The count after pinning is not known yet, so the rule is rewritten to the
  pinned figure.
- Blocks: nothing new. Low-value documents stay in.

---

## Q8 (Phase 13): What can the 20 search test questions point at?

**Question:** Should the 20 test searches be allowed to find only the built-in playbooks, or playbooks and library documents?

**A. Built-in playbooks only**
- Changes: each question has one of the 6 playbooks as its right answer.
- Costs: little. But "right answer in the top 3" out of only 6 playbooks proves very little.
- Blocks: nothing, but the test says little about real search quality.

**B. Playbooks and library documents**
- Changes: the right answers can be library documents too, so the test is a real search test.
- Costs: you or I choose the right answers for 20 questions. It runs on ym-dell with the real library; GitHub's
  checks have no library, so they use a small stand-in set.
- Blocks: needs Q7 settled first, because the right answers depend on which library it is.

---

## Q9 (Phase 14): How do we count "3,000 tokens" for the tool descriptions?

**Question:** Which way of counting decides whether the tool descriptions are small enough?

Today they are 42,258 characters.

**A. The project's own count (`estimate_tokens`)**
- Changes: the limit is about 9,000 characters.
- Costs: the descriptions must shrink by about 79%.
- Blocks: a design that keeps more detail up front.

**B. Four characters per token**
- Changes: the limit is about 12,000 characters.
- Costs: the descriptions must shrink by about 72%. Easier to meet than A.
- Blocks: nothing.

---

## Q10 (Phase 15): How do we scan the full history for leaked secrets?

**Question:** Use the gitleaks program, or write our own check?

**A. Approve gitleaks**
- Changes: a new outside tool is added to the approved list and used once on the whole history.
- Costs: your approval and a download. It is a known tool with many built-in rules.
- Blocks: nothing, once approved.

**B. Our own script, using the redaction rules we already have**
- Changes: no new tool. A script checks each commit with the existing rules.
- Costs: we write and test it. It finds only the kinds of secret our rules know.
- Blocks: nothing, but the check is narrower.

---

## Q11 (Phase 15): Which machine proves a clean install?

**Question:** Where do we follow the README from scratch to check that a new user can install and solve one task?

A virtual Windows on ym-dell can't be used, because it can't run Podman.

**A. `yamal`**
- Changes: the install is tried on your second workstation.
- Costs: it is not confirmed that `yamal` has anything set up. The Windows steps that need administrator rights and a
  restart (WSL2 and Podman) are done by you.
- Blocks: the check waits until `yamal` is free and prepared. The solving run is paid and needs your yes.

**B. Another physical PC**
- Changes: the install is tried on a different real computer.
- Costs: you need a PC to hand; same administrator steps and restart.
- Blocks: the same wait and the same paid run as A.

---

## Q12 (Phase 15): What happens to the answer keys after the final run?

**Question:** Do we publish the answers to the 30 tasks, or keep them private?

**A. Publish them**
- Changes: anyone can reproduce and check the results.
- Costs: the benchmark is "spent". Anyone, including future AI models, can see the answers.
- Blocks: using these 30 tasks again for a fair future measurement. A new set would be needed.

**B. Keep them private**
- Changes: the README says only you can reproduce the results.
- Costs: outsiders can't check the numbers themselves.
- Blocks: the claim "reproducible by anyone". The tasks stay usable for later runs.

---

## Q13 (Phase 15): Which version number for the release?

**Question:** Release as 1.3.0 or 2.0.0? The current version is 1.2.1.

**A. 1.3.0**
- Changes: tells users it is an update that keeps working with 1.2.x setups.
- Costs: only honest if existing setups really keep working. That has not been tested. Phase 14 changes how tool
  arguments are described, which could affect some setups.
- Blocks: nothing.

**B. 2.0.0**
- Changes: tells users to expect changes that may break old setups.
- Costs: the changelog needs notes on what to change when upgrading.
- Blocks: nothing.

---

## Call before measuring 1: does rebuild `b575438` count as a third recalibration?

**Question:** The Phase 8 plan allows two benchmark recalibrations ("two at most, then back to Yazeed"). Both were
used (`f949979`). Later, on 2026-12-15, the six real-app helpers were rebuilt again and two questions were changed
(`b575438`, committed at your word). Does that count as a third?

Either way: no further rebuilds are allowed, and if the spread check fails again, work stops and comes back to you.

**A. Yes, it counts**
- Changes: the record says three recalibrations, one more than the plan allowed, and that you approved it afterwards.
- Costs: the plan's limit is shown as passed.
- Blocks: nothing more is allowed; the next failure goes straight back to you.

**B. No, it does not count**
- Changes: the record says the rebuild repaired the second recalibration, which had still been too easy.
- Costs: the "two at most" rule is read less strictly than written.
- Blocks: the same as A. The tasks stay as they are in the frozen set either way.

---

## Call before measuring 2: prove on Claude or Qwen4?

**Question:** The plan names this call once, in one line, with no detail. Which model do the measuring runs use?

I could not find "Qwen4" described anywhere in the repo: no setting, no cost, no way to run it. The options below say
what is known and what is not.

**A. Claude (`claude-sonnet-5-5`)**
- Changes: nothing. It has been the pinned model since 2026-12-06. The runner starts the `claude` program with your
  subscription sign-in.
- Costs: about $28 for a full set of 90 runs, per the 16 December handover. Your spend cap and a fresh sign-in file
  are still needed.
- Blocks: nothing. The 35 finished shell-baseline runs stay usable.

**B. Qwen4**
- Changes: the measuring runs would use a different model. The repo has no way to run it today.
- Costs: unknown. It needs a way to run that model in the benchmark, and its price is not known.
- Blocks: the 35 finished runs could not be compared with it. The shell baseline, the GhidraMCP-alone baseline and the
  final run would all be done again on it, because all three must use the same model.
