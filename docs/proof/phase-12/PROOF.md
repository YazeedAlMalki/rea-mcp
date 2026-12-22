# Phase 12 proof packet, Layer A (dynamic analysis)

Branch `phase-12`, from tag `phase-11-provisional` (`ed48fad`). Plan: `docs/plans/rea-mcp-phase-12-plan-2026-12-17.md`.
Machine: ym-dell (Windows 11 Home, VirtualBox 7.2.24, Windows hypervisor and VBS off as `docs/vm-setup.md` says).
Last pushed commit: `bf827d9`. This packet describes the tree **after** the 12.8 changes, which are **not committed or
pushed yet** (they wait for your word): two Linux CI fixes and the code-review fixes below. Each log names what it ran on.

The verification document (`rea-mcp-phases-8-15-verification-2026-12-05.md`) was read from the repo copy in
`docs/plans/`. Checks below follow its Phase 12 "Verify" list and gates G1-G9.

## 1. CI (G1): not green on the last pushed commit; the fix is waiting for your push

| Commit | Windows 3.12 / 3.13 | Ubuntu 3.12 / 3.13 | Run |
|---|---|---|---|
| `bf827d9` (12.7, last pushed) | success | **failure** | https://github.com/YazeedAlMalki/rea-mcp/actions/runs/50937850145 |
| `d579ebe` (12.4, last green on all four) | success | success | https://github.com/YazeedAlMalki/rea-mcp/actions/runs/50899745747 |

The 12.5, 12.6 and 12.7 pushes failed on Ubuntu only. Three failures, all mine, all found by reading the log:
1. `vm_protocol.py` called `_bytes_waiting`, which was defined only on Windows (mypy on Linux and `test_phase4`'s type check failed). Now defined on every platform (it raises on non-Windows; only Windows calls it).
2. Two guest-agent tests compared a path built with `os.path.join` against a backslash literal. They now build the expectation the same way.

On Ubuntu 3.12 that was 3 failed (two tests and the mypy check), 1562 passed. Windows had no failure.

I ran `mypy --platform linux` and the two test files locally; I cannot run Ubuntu here. **The CI link for the final commit
does not exist yet.** After you say "commit and push", the four jobs run, and I will read them and put the link here.

Also: PR #5 (the review-only PR, base `phase-11`) was **merged on GitHub on 2026-12-21 20:35 by your account** (`f53f132`),
before tasks 12.4 to 12.7. So `origin/phase-11` now holds Phase 12 up to task 12.3 (VM controller, disc builder). `master`
is untouched. The plan said PR #5 was never to be merged; I did not do it, and I have not touched `phase-11`. Tasks 12.4 to 12.7 are on `phase-12` only, with no open PR.

## 2. Tests (G2, G3)

| | Collected | Result |
|---|---|---|
| `phase-11-provisional` (git archive) | 1218 (8 deselected) | 1175 passed, 1 failed, 42 skipped |
| `phase-12` now | 1639 (8 deselected) | **1581 passed, 0 failed, 58 skipped** |

- The one failure at the baseline is `test_real_store_selftest`: the baseline copy was exported with `git archive`, which has no `.git` folder, and the selftest runs `git ls-files`. It is not a real regression; the same test passes on `phase-12` (in a real clone). Logs: `pytest-baseline.log`, `pytest-full.log`.
- **G2:** 1218 to 1639, **+421 net** (422 added, 1 removed). The removed test is explained below. List of new tests: `new-tests.txt` (422 lines); per file in `collect-g2.log`.
- Skips, by reason (58): 31 real-Ghidra contract tests (run apart on Phase 9-11), **11 real-VM and 4 real-PowerShell tests (15; run apart, section 3)**, 9 symlink tests that need Developer Mode, 1 needs a POSIX path, 1 folder permission bits, 1 `O_NOFOLLOW` POSIX-only. The 15 Phase 12 skips are the ones that need `REA_VM_CONTRACT=1` and the VM; the CI jobs skip them too. Baseline had 42 (31 Ghidra, 8 symlink, 3 platform).
- **G3** (`git diff phase-11-provisional..HEAD -- tests bench | grep -E '^-\s*def test_|skip|xfail|deselect|frozen'`; output in `gate-checks.log` and below): every hit is a new test's own `skip` (for the VM and PowerShell tests), a `frozenset` or one of three changes to existing tests:
  1. **Removed** `test_planned_capabilities_have_no_backend_and_stay_off_even_when_unlocked` (`tests/test_capability_table.py`): `write_memory` and `debugger_control` are no longer "planned". `test_dynamic_analysis_stays_off_until_the_operator_names_a_vm` takes over (it checks they and the five debug reads are off without a VM, still off with the allow-list but no VM, and that the README tiers match). The totals test lost its "planned" column.
  2. **Changed** `test_complete_flag_checks_tier_counts` (`tests/test_bench_validate.py`): expects 5 problems, not 4, and the message `tree: expected 1 dynamic tasks, found 0` (the new tier needs exactly one task).
  3. **Changed** a count in `tests/test_phase5.py`: 33 to 38 unsupported (five new read capabilities no disassembler supports).
  These are in the CHANGELOG too. No test was skipped or deselected to make something pass.
- `mypy --strict` on `src tests scripts bench`: clean, 139 files, on Windows and with `--platform linux` (`mypy.log`).

## 3. The Phase 12 "Verify" lines, with the real VM

Run on ym-dell with `REA_VM_CONTRACT=1 pytest -m vm -v` against the real `rea-vm` (15 tests: 10 contract, 4 real PowerShell,
1 runtime value). First run, on `bf827d9` (14 tests then): **14 passed in 253.86 s** (`vm-run-before-review-fixes.txt`). The review fixes
below changed the debugger backend and the disc helper, so I ran all 15 **again on the final tree**: result in
`vm-final-run.txt` (see the end of section 3).

| Spec line | Result | Test (live unless noted) |
|---|---|---|
| **Offline:** from inside the VM, connections to the internet and the host fail, except the debugger port | **passed.** Three internet addresses, DNS and the host's addresses all fail from the guest; the guest has no adapter at all (the only channel is COM1) | `test_offline_from_inside_the_vm` |
| **Doctor refuses** with an adapter attached, and nothing enables | **passed.** Real `showvminfo` after a NAT adapter is added: doctor fails and names it; the serial port in client mode or on another pipe is refused the same way | `test_doctor_refuses_when_an_adapter_is_attached`, `test_doctor_refuses_when_the_serial_port_is_not_in_server_mode`; fake-backed: `test_any_network_adapter_is_a_problem` and others in `test_phase12_vm.py` |
| **Snapshot:** a marker written in session 1 is gone in session 2 | **passed, with a caveat**: the test uses the copied target file as the "marker" (it is written inside the guest in session 1 and absent in session 2). A separate marker file is not written; the same restore removes both | `test_a_marker_file_from_session_1_is_gone_in_session_2`; order of steps (restore before start, check again after restore): `test_revert_and_start_restores_the_snapshot_before_starting` |
| **Off by default:** a write or resume without the allow-list is refused and audited | **passed.** A write, a resume and a start are each refused as `denied_override`; the audit file has exactly 3 lines, all `denied_override`; the VM was never started | `test_write_or_resume_without_the_allow_list_is_refused_and_audited` |
| **Host clean:** the host's process list during a session never shows the target | **passed** (process list sampled while the session runs; the target's name is never there) | `test_the_host_process_list_never_shows_the_target` |
| The runtime-value task is solved in at least 2 of 3 runs | **owed** (no agent runs under Plan D). The scripted solve through the tools passes: start, `debug_modules` for the base, a breakpoint at the check function, continue, `debug_memory` at the token (and through `rcx`), compare with the key | OWED row 10; `test_the_runtime_value_is_recovered_through_the_tools` (76 s) |
| **G5** off by default | **passed.** `capabilities-g5.txt` (made by `g5_probe.py`, against the real VM): with no `REA_VM_NAME` all seven new capabilities are disabled; with the VM named and sealed, the five reads are enabled and `write_memory` and `debugger_control` are still disabled; they turn on only with the VM **and** `REA_PRIVILEGED_OVERRIDE` **and** the allow-list | `capabilities-g5.txt`; `test_dynamic_analysis_stays_off_until_the_operator_names_a_vm` |
| **G6** the server never opens or parses the target | **passed.** An audit hook (`sys.addaudithook`) on the server process sees no `open()` of the target or the disc across build, attach, detach **and a whole session** (start, read, write, step, exit); the live test does the same against the real VM | `test_the_server_process_never_opens_the_target_or_the_disc`, `test_the_server_process_never_opens_the_target_or_the_disc_through_a_whole_session`, `test_the_server_never_opens_the_target_in_a_live_session` |
| **G8** answer keys untouched | **passed.** `git diff --stat --diff-filter=MD bench-freeze -- bench/tasks bench/prompt_template.md bench/rea_bench/checker.py` is empty; the only added path is `bench/tasks/dynamic-01`. The original 182-file private listing hash is still valid; the six added private files are listed apart in `bench/FREEZE.md` | `gate-checks.log` |
| `rea-mcp-doctor --vm` | **HEALTHY, exit 0** (isolation, host hypervisor, debugger tools all `[ok]`) | `doctor-vm.log` |
| Bench validity | `validate --complete`: OK (31 tasks). `selftest`: 158 checks, 0 failed. `rebuild --task dynamic-01`: byte-identical (checked in 12.7) | `gate-checks.log` |
| **G4** approved tools only | **no change** to `requirements-dev.lock`, `.github/workflows` or the sandbox image. The only dependency-file change is `pyproject.toml` (package data for the helper, `guest_agent` on the paths, a test marker). Tools added **inside the guest and on the host** are listed in section 4 | `gate-checks.log` |
| **G7** benchmark holds | **owed** (no runs under Plan D) | OWED rows 4, 10 |
| **G9** records | CHANGELOG, `CLAUDE.md` State and Decisions, OWED row 19, README and `docs/vm-setup.md` updated in this task. The tag `phase-12-provisional` waits for your approval | |

## 4. New tools and dependencies (G4 / Layer A item 5), with the approval each had

| Tool | Where | Approval |
|---|---|---|
| VirtualBox 7.2.24 | host | You, 2026-12-17/20: silent install, one admin prompt you approved; installer hash and Oracle signature checked first |
| Windows 11 Enterprise evaluation ISO (`26300.9457`, 8.2 GB, sha256 `bc3f2408…c10e38`) | guest OS | Plan Q4 and your download approvals ("Yes, download it") |
| Turning the Windows hypervisor and VBS off | host setting | You approved it (SPIKE.md "The guest freezes", with the undo steps); WSL2/Podman stop until it is switched back |
| Python 3.12.10 full installer (`python-3.12.10-amd64.exe`, sha256 `67b5635e…8b95fb`) | guest only | Plan A2 |
| WinDbg bundle 1.2612.1001.0 (`cdb`; sha256 `79e3f240…cf63b`, Microsoft-signed) | guest only | Plan S6 and your "Go for 12.1" |
| Frida 17.32.1, frida-tools 14.13.2 and 7 dependency wheels, pinned by size and sha256 (`vm_inputs.py`) | guest only | Plan A2, R5, S5 |
| Windows PowerShell / IMAPI2 (built in) | host | Plan T1 |

No host Python dependency was added. Everything in the guest is installed with `pip install --no-index --require-hashes`.

## 5. What was built

Seven capabilities, all off until `REA_VM_NAME` names a VM that `rea-mcp-doctor --vm` passes: read-only `debug_registers`,
`debug_memory`, `debug_stack`, `debug_modules`, `debug_trace`; privileged `debugger_control` and `write_memory` (also the operator
override and allow-list). README table, `TIER_OF`, `models.py`, `SKILL.md`, `doctor.py` and `test_capability_table.py` are in step.
Files: `adapters/vm.py` (controller), `vm_protocol.py` (serial protocol), `vm_disc.py` + `vm_helper/make_disc.ps1` (disc),
`debugger.py` (backend), `vm_inputs.py` (pins), `guest_agent/agent.py` (cdb + Frida in the guest), the `dynamic` bench tier and
the task `dynamic-01`. Build guide: `docs/vm-setup.md`.

## 6. Code review (two independent reviewers against `phase-11-provisional`)

Standards and Spec reviewers, read-only. I checked each claim against the code before acting. **Fixed** (tests first; the new
tests fail on the old code):
- **A failed `start` blocked the next one.** The disc stayed attached after an abort (the ISO was deleted underneath it) and `problems()` refused "a disc is left". The abort now empties the drive, and before a session the check no longer counts a leftover disc (the restore removes it, and the settings are checked again, disc included, before `startvm`). A crash between attach and detach is covered too. (Four new tests.)
- **The scratch folder was removed after launch**, not before as the plan says. Now before.
- **The helper checked only the last part of the path for a link.** It now checks the file and every folder above it, and refuses a path not already in resolved form (helper hash changed; new live test for a junction on the path).
- **The "server never opens the target" CI test** covered build and attach only and compared lowercased strings; it now covers a whole session and compares normalised paths (on Linux the old comparison could never match a mixed-case path).
- **"Adapter added after the doctor passed"**: a test now covers `start`'s own check (it was only covered by `supports()`).
- Smaller: `guest_agent/` was outside the repo scan for forbidden words (now in); the report did not print the dynamic tier's contaminated runs (now does); `os.scandir` errors in the folder walk are `DiscError`; a stale CHANGELOG clause and a stale docstring; a magic `300.0` is now `DEFAULT_BOOT_TIMEOUT_S`; stray spaces.

**Not changed, for you to judge:**
- `tests/fixtures/dynamic/expected.json` is public and holds `token_rva` (where the token sits in memory) and `token_length` (23). The answer itself is not there (the scan checks every public file). They are a hint at where and how long, and the live test needs them. Agents run without the repo, but if you want them private I can move them to the private store.
- **No session time cap** (S2): a lost link or an unexpected power-off ends the session as "session lost"; nothing ends a session that approaches the hour by itself.
- **The guest folder listing is not compared with the pins by product code**: `FolderDisc.files` is returned, and tests compare it with the pins; the build guide does it by hand.
- `safe_target_name` refuses a target name with a space (stricter than the plan); the disc always names the file `target.bin`, so this only affects the name the server accepts.
- R5: the test for the Frida wheels checks that each pin records the PyPI source, not a digest comparison made at test time (I did not find a record of a digest comparison made at test time; please treat R5 as partly done).
- Smells (judgement): `_first_line` and `_NAME_OK` are repeated in `vm.py` and `vm_disc.py`; the timeouts in `debugger.py` mirror the agent's by comment only; `agent._dispatch` is a long `if op ==` chain; `DebuggerBackend._lose` has a `reason` argument that is unused; `WRITE_CHUNK` and `WRITE_CHUNK_BYTES` are easy to confuse. The reviewer also noted that on a non-Windows platform a cancelled request does not close the channel and `close()` closes a descriptor a reader thread may still hold: the serial pipe only exists on Windows, and a late reply is skipped by id, so I left both.

## 7. What could not be done, or is a known limit

- **CI is not green on the last pushed commit** (section 1). The fix is in the working tree and the final CI run needs your push.
- **Agent runs** (OWED rows 4 and 10): `dynamic-01` solved by an agent in 2 of 3 runs, and G7, are owed under Plan D.
- **Not run live** (OWED row 19): Frida spawn and `debug_trace` on a live process, cdb stepping (`step_into`, `step_over`, `run_to`), and `write_memory` on a live target (the live test only proves it is refused without the allow-list). The cdb path `dynamic-01` needs (start, breakpoint, continue, registers, memory) did run.
- **x64dbg is left out** (Q5): cdb and Frida only.
- **The evaluation Windows is expired** and powers itself off after one hour; the VM must be rebuilt at the end of the 90-day evaluation (`docs/vm-setup.md` section 9).
- **VirtualBox needs the Windows hypervisor off**, so Podman/WSL2 (Phases 9 to 11) do not work until the host is switched back and restarted. I did not need Podman in this phase and did not test it.
- The snapshot list must stay flat (`rea-bare`, `rea-clean`); a nested snapshot trips the sealed check.
- LDPlayer beside the VM (spike point 3) was not tried.

## 8. You check (Layer C)

In VirtualBox, open `rea-vm`, Settings:
1. **Network**: every adapter shows "Not connected" (or is unticked).
2. **Shared Folders**: none.
3. **General, Advanced**: Shared Clipboard and Drag'n'Drop both "Disabled".
4. (Optional) **Serial Ports**: one port, COM1, "Host Pipe", `\\.\pipe\rea-vm`, "Create Pipe" ticked. **Storage**: the optical drive is empty.

`showvminfo-rea-vm-run7.txt` is the same information from the command line.
