# Decisions for you — 2026-12-18

Nine calls. Nothing here is decided and nothing is recommended. Each one has the question, then each option with
what it changes, what it costs and what it blocks.
Source: Q7–Q13 in `docs/plans/rea-mcp-phases-11-15-plan-2026-12-17.md`, plus the two calls before measuring.
"Phase 13" etc. are built later; none of these needs an answer today unless you want it settled.

---

## Q7 (Phase 13): What goes in the reference library?

**Question:** Do we replace the 15 reference repos with hand-picked sources, or keep the 15 and fix each to one version?

*Options check against the plan (`docs/plans/rea-mcp-phases-11-15-plan-2026-12-17.md`, section 3): the plan lists two options (A replace, B keep and pin); both are listed below.*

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

*Options check against the plan (`docs/plans/rea-mcp-phases-11-15-plan-2026-12-17.md`, section 3): the plan lists two options (A playbooks only, B playbooks and library documents); both are listed below.*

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

*Options check against the plan (`docs/plans/rea-mcp-phases-11-15-plan-2026-12-17.md`, section 3): the plan lists two options (A `estimate_tokens`, B four characters per token); both are listed below.*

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

*Options check against the plan (`docs/plans/rea-mcp-phases-11-15-plan-2026-12-17.md`, section 3): the plan lists two options (A gitleaks, B our own script); both are listed below.*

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

*Options check against the plan (`docs/plans/rea-mcp-phases-11-15-plan-2026-12-17.md`, section 3): the plan lists two options (A `yamal`, B another physical PC); both are listed below.*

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

*Options check against the plan (`docs/plans/rea-mcp-phases-11-15-plan-2026-12-17.md`, section 3): the plan lists two options (A publish, B keep private); both are listed below.*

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

*Options check against the plan (`docs/plans/rea-mcp-phases-11-15-plan-2026-12-17.md`, section 3): the plan lists two options (A 1.3.0, B 2.0.0); both are listed below.*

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

## Call before measuring 2: prove on Claude, or prove on local Qwen?

**Question:** Which model do the measuring runs use: Claude (`claude-sonnet-5-5`, through your subscription), or a Qwen
model running on your own machine? The plan names this call in one line ("prove on Claude or Qwen4") and nothing more.
I read "Qwen4" as the Qwen model you would run yourself. The only Qwen on ym-dell is an entry named `qwen3.5:4b` in
Ollama's folder (about 4 billion parameters). If you mean another size, the machine facts below change.

What is true today: the benchmark runner starts the `claude` program and signs in with your subscription; the model name
`claude-sonnet-5-5` has been fixed since 2026-12-06. The runner has no way to talk to a local model. ym-dell has an Intel
Core i7-9750H, 31.8 GB of memory, and no separate graphics card (Intel UHD 630 only). Ollama 0.40.16 is installed. The
whole Ollama models folder is 1.3 GB, which is too small to hold a 4-billion-size model next to the small Llama model that
is also there, so I believe the Qwen weights are not downloaded; I did not open the files to be sure.

**A. Prove on Claude**
- Changes: nothing in the setup. The runner, the model and the 35 finished runs stay as they are.
- Costs: money. About $28 for a full set of 90 runs and about $3 for the 5 re-runs, per the 16 December handover; $10.08
  is already spent on the paused second baseline. You set a total spend cap and put a fresh sign-in file in the private
  store (the last one expired on 2026-12-15).
- Blocks: nothing is blocked. Everything that needs an agent run (`bench/OWED.md`, 18 rows) can start once you give the cap
  and the sign-in. The result says how rea-mcp helps Claude, and says nothing about other models.

**B. Prove on local Qwen**
- Changes: the measuring runs use a different, much smaller model, on your machine. Someone has to write and test the
  part of the runner that talks to it; the frozen files (tasks, prompt text, checker) cannot change, so that work goes in
  the runner code around them. That is new work, with its own review and your approval. The tasks were tuned and the
  "not too easy, not too hard" check was passed using Claude, so that check would be done again, and if it fails the work
  goes back to you (no further rebuilds are allowed).
- Costs: no money per run, but time and effort. With no graphics card, a model of this size answers slowly; I have not
  measured how slowly, so I cannot say whether 90 runs take hours or days. A small model may also solve very few of the 30
  tasks, in which case the three agents could all score near zero and the comparison would show little. That is a risk,
  not a result.
- Blocks: the 35 finished Claude runs cannot be compared with Qwen runs, so the shell baseline, the GhidraMCP-alone
  baseline and the final run would all be done again on Qwen. Every row in `bench/OWED.md` that needs an agent run waits
  until the Qwen runner exists. The numbers would describe Qwen, not Claude, and the README and release notes would have to
  say so.
