# rea-mcp Phase 12 (dynamic analysis) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. **Nothing here is built, installed or run until Yazeed approves this plan.** Task 12.0 is a spike that stops for his approval before any product code.

**Goal:** `debugger_control` and `write_memory` work on ym-dell against a target that runs only inside a disposable, network-less VirtualBox VM, with read-tier debug capabilities, a snapshot revert before every session, a doctor that refuses an unsafe VM, and one benchmark task that needs a runtime value.

**Architecture:** A new `DebuggerBackend` (shaped like `TriageBackend` and `ManagedBackend`) on the host drives a `VmController` (a thin wrapper over `VBoxManage`) and a small JSON-lines protocol carried over a virtual serial port (host named pipe to guest COM1). The target gets into the VM as a read-only disc image, built by a packaged PowerShell helper (a separate process) and attached as the VM's DVD, so the server process never opens the target. A stdlib-only agent inside the guest runs `cdb` and Frida; the server treats every reply as untrusted. The VM has no network adapter, no shared folders, no clipboard, no drag-and-drop.

**Tech Stack:** Python 3.12+, Pydantic, VirtualBox (`VBoxManage`) and built-in Windows PowerShell/IMAPI2 on the host; in the guest: Windows 11 Enterprise evaluation, Python from its full offline installer (so pip is present), Frida from hash-pinned wheels installed with `pip install --no-index --require-hashes`, Debugging Tools for Windows (`cdb`). No host dependency is added to `requirements-dev.lock`.

**Spec:** `docs/plans/rea-mcp-phases-8-15-verification-2026-12-05.md` (Phase 12, G1–G9) and `docs/plans/rea-mcp-phases-11-15-plan-2026-12-17.md` (section 5, gaps N9–N14, decisions Q3–Q6). Branch `phase-12` from tag `phase-11-provisional` (`b11693f`). Task numbers here run 12.0–12.8: the disc task (12.3) is added to section 5 of the cross-phase plan, so later numbers are one higher than there.

## Decisions made (Yazeed, 2026-12-17)

| ID | Question | Answer | What it changes versus the spec |
|---|---|---|---|
| Q3 | Channel into the VM | **Virtual serial port, no network adapter** | The spec says "host-only link". There is no adapter at all, so "Not connected", "doctor refuses any adapter" and "no outbound network" are one consistent rule (resolves gap N9). The verify line "except the debugger port" becomes "the only channel is COM1". |
| Q4 | Guest Windows | **Free 90-day Enterprise evaluation**, rebuilt on expiry | Nothing is bought. The VM has an expiry date; `docs/vm-setup.md` must make the rebuild repeatable. |
| Q5 | x64dbg | **Left out; cdb + Frida** | The spec lists x64dbg. It is not delivered, and the proof packet says so under "could not do". |
| Q6 | Runtime-value task | **Added to the benchmark** (approved under G8) | One new task, `dynamic-01`, in a new tier `dynamic`. The 30 frozen tasks, `prompt_template.md` and `checker.py` stay untouched. |
| T1 | How the target gets into the VM | **Disc image built by a PowerShell helper; the server never opens the target** | Keeps the project's "server never opens a target" rule (G6) intact and unchanged. The serial link carries only small messages, never the target. |
| T2 | Where `dynamic-01` is reported | **Separately: left out of the 20–60% spread rule and the G7 median** | The 30-task baselines stay comparable. |
| A1 | Review PR | **Push `phase-12` and open a draft, review-only PR** (base `phase-11`; never merged) | CI runs on every push, and 12.8 links a real CI run. |
| A2 | Guest Python and Frida | **Pin a full offline Python installer and hash-pinned Frida wheels** | Embeddable Python has no pip, and Frida needs its wheel. Installed with `pip install --no-index --require-hashes`. |
| A3 | Serial port check | **`doctor --vm` verifies the one serial port is in server mode on `\\.\pipe\rea-vm`** | Beyond "no adapter": a port that is off, in client mode or on another pipe is a problem. |

Plan approved by Yazeed on 2026-12-17 with A1–A3 added.

**Changes after the review of PR #4 (2026-12-20; Yazeed said "yes" to R1–R6 on 2026-12-20):**
R1. The VM settings are checked again after the snapshot restore (12.2, 12.5). R2. The helper is copied to the private scratch folder, hashed there and run from there (12.3). R3. The helper refuses links, junctions and other reparse points, and the target is re-checked against `REA_ALLOWED_ROOTS` by its final path (12.3). R4. The helper gets a folder mode so the tools disc (installers, `wheels\`, `requirements.txt`) can be built by the same route (12.1, 12.3, and the spike measures it). R5. Frida wheel hashes are cross-checked against PyPI's own published digests (12.1). R6. A disk budget is set before the install (12.0). The helper hash check and the server-never-opens test stay as written.

**Changes after the spike (2026-12-21, from `docs/proof/phase-12/SPIKE.md`; Yazeed said "Go for 12.1" after the report):**
S1. VirtualBox is stable only with the Windows hypervisor and VBS off, so the debugger VM and Podman/WSL2 cannot run together without a restart; `doctor --vm` reports `HypervisorPresent` (12.2) and `docs/vm-setup.md` carries the undo steps. S2. The evaluation Windows is already expired and powers off after one hour: sessions must stay well under an hour and an unexpected power-off is "session lost" (12.2, 12.5). S3. Serial writes are at most 1 KiB, each acknowledged (a 4 KiB write is lost); the host opens the pipe with a .NET-style client, never `Test-Path` (12.4). S4. Guest Python is installed per user (`InstallAllUsers=0`, `TargetDir=C:\Py312`, no admin prompt) and `cdb` is copied to the guest's `C:` before the snapshot (12.1, 12.4). S5. The wheel set comes from a resolver (`uv pip compile --python-platform x86_64-pc-windows-msvc --python-version 3.12`), not "newest of each" (12.1). S6. The debugger is Microsoft's WinDbg bundle (the Windows SDK installer link was wrong). The pins are in `vm_inputs.py`.

## Global Constraints

- Rule 1: the safest option. Rule 2: approved free tools only. Ask before any new tool, dependency, admin step or cost.
- Targets run only in the VM. **The server process never opens, reads or parses a target** (G6, unchanged). It passes the path to the packaged helper and attaches the resulting disc.
- New privileged capabilities are off by default and audited (`REA_PRIVILEGED_ALLOW`). Originals are never written.
- No `rea_bench run` until Yazeed asks. A check that needs one goes in `bench/OWED.md`, never marked passed (row 10 already covers this phase).
- Frozen at `bench-freeze`: `bench/tasks` (existing 30), `bench/prompt_template.md`, `bench/rea_bench/checker.py`, private keys and sources. Only additions for `dynamic-01` are allowed.
- Phase branches stay unmerged. The tag `phase-12-provisional` is made only after Yazeed approves the proof packet.
- Real-VM tests run on ym-dell only (`REA_VM_CONTRACT=1`, `pytest -m vm`) and fail on skip when that variable is set. CI runs fake-backed tests (fake `VBoxManage`, fake pipe, fake launcher for the helper).
- Test first, one commit per task. Each new capability updates `core/models.py`, `TIER_OF` (`core/security.py`), the README table, `skills/rea-mcp/SKILL.md`, `doctor.py` and `tests/test_capability_table.py`.
- Gate checks every phase: `python -m pytest -q -rs`, `python -m mypy src tests scripts bench`, and the frozen diff (adjusted for `dynamic-01`, task 12.7).

## Review Focus

1. **A session crashes or the VM is left running.** The next session still restores the snapshot first, and a hung guest is powered off hard. Test in 12.2.
2. **A hostile or broken guest agent.** Oversized line, invalid JSON, wrong request id, binary junk, a reply that never ends: rejected, capped and timed out, and the server stays alive. Test in 12.4.
3. **A network adapter, shared folder, clipboard, drag-and-drop, USB, second serial port or a disc left in the drive, added after the doctor last passed.** `problems()` runs before every session, not once at startup. Test in 12.2.
4. **A target name or path with tricks** (`..\x`, `C:\x`, `CON`, `a:stream`, very long, non-UTF-8; and a path that goes through a junction, a symlink or another reparse point to somewhere outside `REA_ALLOWED_ROOTS`): refused before the helper runs and before anything is attached. Test in 12.3.
5. **The server opening the target, or a swapped helper.** The server only passes the path to the helper process; an audit-hook test proves the server process never opens the target or the disc. The helper script is copied to the private scratch folder, its SHA-256 is checked on that copy, and that same copy is what runs, so nothing can be swapped between the check and the run. Test in 12.3.
6. **A VM whose snapshot differs from the VM that was checked.** `snapshot restore` replaces the VM's settings with the snapshot's, so `problems()` runs again after the restore and before `startvm`. Test in 12.2.

## File Structure

| File | Responsibility |
|---|---|
| `src/rea_mcp/adapters/vm.py` | `VmSettings`, `VBoxRunner` protocol, `VmController` (problems, revert, start, stop, attach and detach the disc) |
| `src/rea_mcp/adapters/vm_disc.py` | `safe_target_name`, `Disc`, `DiscBuilder` protocol, `PowerShellDiscBuilder` (runs the helper; never opens the target) |
| `src/rea_mcp/vm_helper/make_disc.ps1` | The helper: builds a read-only ISO of one file with the built-in IMAPI2 object and prints its SHA-256 |
| `src/rea_mcp/adapters/vm_protocol.py` | Frame format, request/reply Pydantic models, size caps, `VmChannel` (named-pipe client) |
| `src/rea_mcp/adapters/debugger.py` | `DebuggerBackend`: sessions, the five read capabilities, `debugger_control`, `write_memory` |
| `src/rea_mcp/adapters/vm_inputs.py` | Pinned guest inputs (name, version, size, SHA-256) and `verify_guest_input` |
| `guest_agent/agent.py` | Runs inside the guest only; stdlib only; never imported by the server |
| `docs/vm-setup.md` | How to build the guest and its clean snapshot, and how to rebuild on expiry |
| `tests/test_phase12_*.py`, `tests/fixtures/dynamic/` | Tests and the runtime-value fixture's expected output |
| `bench/tasks/dynamic-01/`, private `keys/dynamic-01.json`, `sources/dynamic-01/` | The new benchmark task (task 12.7) |

---

### Task 12.0: Spike (no product code, then stop)

**Files:**
- Create: `docs/proof/phase-12/SPIKE.md` (findings only)
- Test: none (measurements)

- [ ] **Step 0: Review PR (A1).** Push `phase-12` and open a draft PR with base `phase-11`, titled "Phase 12 (dynamic analysis): review only, not for merge". It is never merged; it exists so CI runs on every push and 12.8 can link a real CI run. Record its URL at the top of `SPIKE.md`.
- [ ] **Step 1: Record the baseline.** In the `phase-12` worktree run `python -m pytest --co -q` and `python -m mypy src tests scripts bench`; paste the counts at the top of `SPIKE.md` (G2). Expected at start: 1175 passed, 43 skipped in a full run.
- [ ] **Step 2: You install VirtualBox** (admin, base package only; no Extension Pack, no Guest Additions). I give you the download page, the version and its SHA-256 to check before you run it. I install nothing myself.
- [ ] **Step 3: You create the guest** from the Windows 11 Enterprise evaluation ISO (hash checked): no network adapter, no shared folders, clipboard and drag-and-drop disabled, one serial port (UART 1, `0x3F8`, IRQ 4) in server mode on the pipe `\\.\pipe\rea-vm`, and an empty DVD drive.
- [ ] **Step 4: Measure and write to `SPIKE.md`:**
  1. Boot time and snapshot-restore time.
  2. Serial link: round-trip time and reliability for small JSON lines, one 1 MB reply, and a 10-minute idle. (It no longer carries the target.)
  3. Whether VirtualBox runs beside the Windows hypervisor that Podman needs, and whether Podman and LDPlayer still work afterwards.
  4. Disk used by the VM and one snapshot (97.7 GB free on C: on 2026-12-18). Budget before the install: about 6 GB for the ISO, 50 to 60 GB for the VM, room for one snapshot and a 1 GB tools disc. If less than 80 GB is free, stop and ask before installing anything.
  5. The disc route: with the built-in IMAPI2 object in a PowerShell process, build a read-only ISO from a 50 MB file and time it; attach it as the VM's DVD with `VBoxManage storageattach` while the VM is off and while it is running, and detach it. The same route puts the offline tools into the guest, which needs a disc built from a folder with sub-folders (about 1 GB: installers, `wheels\`, `requirements.txt`): build one in folder mode, time it, and check every file's hash inside the image. If this fails, stop and say so; do not add an adapter or a shared folder.
  6. Whether a packaged `.ps1` runs on ym-dell with a process-scoped `-ExecutionPolicy Bypass` and no change to the machine's policy.
  7. Offline install of the guest tools with no network: Python from its full offline installer (embeddable Python is not used: it has no pip), then Frida with `pip install --no-index --find-links <tools disc>\wheels --require-hashes -r requirements.txt`. Confirm `import frida` works and `cdb` runs from the guest agent.
  8. Whether the guest's evaluation period and rearm are workable (the rebuild-on-expiry cost).
  9. The exact `showvminfo --machinereadable` lines for the network, shared-folder, clipboard, drag-and-drop, USB, serial (`uart1`..`uart4`, `uartmode1`..`uartmode4`) and DVD fields on ym-dell, so the fake output in 12.2 is copied from the real thing.
- [ ] **Step 5: Stop and report.** Fail-safe rule: if the serial link or the disc route is unusable, report it and ask. Do not fall back to a network adapter or a shared folder, because that reverses your decisions.

**Done when:** `SPIKE.md` answers all nine points and you have said "go" for 12.1.

---

### Task 12.1: Guest build guide and pinned inputs

**Files:**
- Create: `docs/vm-setup.md`, `src/rea_mcp/adapters/vm_inputs.py`, `tests/test_phase12_inputs.py`

**Interfaces:**
- Produces: `PINNED_GUEST_INPUTS: Final[tuple[GuestInput, ...]]` where `GuestInput` is a frozen dataclass `(name: str, version: str, size: int, sha256: str, kind: Literal["iso", "installer", "wheel", "tool"])`; `verify_guest_input(path: Path, expected: GuestInput) -> None` raising `GuestInputError`; `requirements_text() -> str`, the hash-pinned `requirements.txt` for every wheel (`name==version --hash=sha256:<hex>`), which goes on the tools disc.

- [ ] **Step 1: Write the failing tests** in `tests/test_phase12_inputs.py`: `test_verify_accepts_the_pinned_file`, `test_verify_refuses_a_wrong_hash`, `test_verify_refuses_a_wrong_size`, `test_every_pinned_input_has_a_64_hex_sha256`, `test_the_pins_include_the_full_python_installer_and_no_embeddable_zip`, `test_the_pins_include_the_frida_wheel_and_every_wheel_it_depends_on`, and `test_the_requirements_text_lists_every_wheel_with_its_hash`.
- [ ] **Step 2: Run them; expected FAIL** (module missing).
- [ ] **Step 3: Implement `vm_inputs.py`.** Hash with `hashlib.sha256` in 1 MiB chunks; the pins are the Windows evaluation ISO, the full Python offline installer (A2; no embeddable zip), the Frida wheel with every wheel it needs, and Debugging Tools for Windows, with versions and sizes taken from the vendors on the day, and shown to you before they are written. The wheel set is found on the host with `pip download frida==<version> --only-binary=:all: --platform win_amd64 --python-version <guest Python> --dest <new empty folder>` (an untrusted download, kept in its own folder), and every wheel it returns is pinned by SHA-256. Each hash is then compared with the digest PyPI publishes for that file name (`https://pypi.org/pypi/<name>/<version>/json`, read in a second, separate fetch); a wheel whose two hashes differ, or that PyPI does not list, is not pinned. Both sources are recorded in `docs/vm-setup.md`. Test: `test_every_pinned_wheel_records_its_pypi_digest_source`.
- [ ] **Step 4: Write `docs/vm-setup.md`:** create the VM, the settings that must hold (these match `VmController.problems()`), build the tools disc with the 12.3 helper in folder mode (`-SourceDir`: installers, a `wheels\` folder and `requirements.txt`; volume label `REA_TOOLS`), install Python per user with `/quiet InstallAllUsers=0 TargetDir=C:\Py312` (S4; the full installer includes pip), install Frida with `pip install --no-index --find-links <disc>\wheels --require-hashes -r requirements.txt`, take the snapshot named `rea-clean` with the VM powered off and the drive empty, and a "rebuild when the evaluation expires" section.
- [ ] **Step 5: Run the tests (expected PASS) and commit** `Phase 12: pinned guest inputs and the VM build guide`.

---

### Task 12.2: VM control and `doctor --vm`

**Files:**
- Create: `src/rea_mcp/adapters/vm.py`, `tests/test_phase12_vm.py`
- Modify: `src/rea_mcp/doctor.py` (add `live_vm`, a `--vm` flag in `build_parser`, run in `run_checks`)

**Interfaces:**
- Consumes: `ProcessLauncher` from `adapters/podman_runner.py` (the same fake style as `tests/test_phase10_triage.py`).
- Produces: `VmSettings.from_environ(env) -> VmSettings | None` (`REA_VM_NAME`, `REA_VM_SNAPSHOT` default `rea-clean`, `REA_VBOXMANAGE` optional path); `class VmController` with `async problems() -> list[str]`, `async revert_and_start() -> None`, `async stop() -> None`, `async attach_disc(iso: Path) -> None`, `async detach_disc() -> None`; `PIPE_NAME: Final = r"\\.\pipe\rea-vm"`.

- [ ] **Step 1: Write the failing tests** against a fake `VBoxManage` that returns `showvminfo --machinereadable` text:
  - `test_a_clean_vm_has_no_problems`
  - `test_any_network_adapter_is_a_problem` (parametrised over `nic1` to `nic8` not `none`)
  - `test_a_shared_folder_is_a_problem`, `test_clipboard_or_drag_and_drop_is_a_problem`, `test_usb_is_a_problem`
  - `test_exactly_one_serial_port_is_enabled` (a second port on is a problem; none on is a problem)
  - `test_the_one_serial_port_must_be_uart1_in_server_mode_on_the_rea_vm_pipe` (A3; parametrised: port off, `client` mode, `disconnected` mode, host-device mode, a different pipe path, a wrong I/O base or IRQ: each is a problem that names the value found) and `test_the_correct_serial_port_passes`
  - `test_a_disc_left_in_the_drive_at_rest_is_a_problem`
  - `test_a_missing_snapshot_is_a_problem`
  - `test_revert_and_start_restores_the_snapshot_before_starting` (the fake records the call order: `controlvm poweroff` if running, `snapshot restore`, then `startvm`)
  - `test_a_session_after_a_crash_still_reverts_first` (Review Focus 1)
  - `test_problems_run_before_every_session` (Review Focus 3: an adapter added between two sessions blocks the second)
  - `test_problems_run_again_after_the_restore_and_before_startvm` (Review Focus 6: the fake shows a clean VM before the restore and a snapshot with `nic1`, a second serial port or a disc in the drive after it; `startvm` is never called and the VM is left powered off)
  - `test_attach_disc_uses_storageattach_with_the_iso_and_detach_empties_the_drive`
  - `test_doctor_vm_fails_with_an_adapter_and_names_it`
- [ ] **Step 2: Run; expected FAIL.**
- [ ] **Step 3: Implement `VmController`** over `VBoxRunner` (a `Protocol` with `async run(*args: str) -> VBoxResult`; the default runs `VBoxManage` through `ProcessLauncher`). `revert_and_start` always powers off, restores, runs `problems()` again on the restored settings (raising `VmError` and leaving the VM off if any), then starts headless; a start that has not reached the agent's hello within the boot timeout powers off and raises `VmError`. `attach_disc` and `detach_disc` use `storageattach` on the DVD drive only.
- [ ] **Step 4: Wire `doctor --vm`** (`live_vm(env) -> Sequence[Check]`), listing each problem. `problems()` reads `uart1` to `uart4` and `uartmode1` to `uartmode4` from `showvminfo --machinereadable`: exactly `uart1` is on (I/O base `0x03f8`, IRQ 4), its mode is `server` with the path `PIPE_NAME`, and the other three are off. The field formats are copied from the real output recorded in 12.0 item 9.
- [ ] **Step 5: Run tests (PASS), mypy clean, commit** `Phase 12: VM controller and doctor --vm`.

---

### Task 12.3: Target disc (the server never opens the target)

**Files:**
- Create: `src/rea_mcp/adapters/vm_disc.py`, `src/rea_mcp/vm_helper/make_disc.ps1`, `tests/test_phase12_disc.py`
- Modify: `pyproject.toml` (the `.ps1` is package data)

**Interfaces:**
- Produces: `safe_target_name(name: str) -> str` raising `UnsafeTargetName`; `@dataclass(frozen=True) class Disc: iso: Path; sha256: str; size: int`; `class DiscBuilder(Protocol)` with `async build(self, target: Path, scratch: Path) -> Disc`; `class PowerShellDiscBuilder` (copies the helper into the private scratch folder, checks the copy's SHA-256, then runs `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File <that copy> -Source <target> -Out <iso>` through `ProcessLauncher`; for the tools disc it passes `-SourceDir <folder>` instead of `-Source`); `HELPER_SHA256: Final[str]`.
- A target disc holds exactly one file, `target.bin`, with the volume label `REA_TARGET`. The helper prints one JSON line `{"sha256": "<64 hex>", "size": <int>}` for the source file.
- Folder mode (`-SourceDir`, for the tools disc only, volume label `REA_TOOLS`) adds every file under the folder with its relative path and prints `{"files": [{"path": "...", "sha256": "<64 hex>", "size": <int>}, ...]}`. The caller checks that list against the pins. Both modes refuse any link, junction or other reparse point (file or folder), and refuse to write a short or partial image (the partial file is deleted).

- [ ] **Step 1: Write the failing tests** (fake launcher, no real PowerShell):
  - `test_target_names_with_tricks_are_refused_before_the_helper_runs` (parametrised: `..\x`, `C:\x`, `CON`, `a:stream`, over-length, non-UTF-8)
  - `test_the_helper_gets_the_target_only_as_an_argument` (the fake launcher records argv and nothing else touches the file)
  - `test_the_server_process_never_opens_the_target_or_the_disc` (a `sys.addaudithook` test across build, attach and session: no `open` of the target or the ISO in this process; the helper's work happens in the spawned process)
  - `test_the_helper_script_matches_its_pinned_hash` and `test_a_changed_helper_is_refused_before_running`
  - `test_the_helper_that_runs_is_the_copy_that_was_hashed` (the fake launcher records argv: the `-File` path is the private scratch copy and not the installed file; the installed file is changed after the copy is made and the run still uses the hashed bytes)
  - `test_a_target_through_a_link_or_junction_is_refused` (Review Focus 4; parametrised: a symlink to a file, a junction to a folder, and a folder junction in the middle of the path, each pointing outside the allowed roots; uses `tests/platform_support.py`; the final path, resolved without reading the file's contents, must lie inside `REA_ALLOWED_ROOTS`, and any reparse point on the way is refused)
  - `test_the_folder_mode_lists_every_file_with_its_hash_and_refuses_links` (tools disc)
  - `test_helper_output_must_be_one_json_line_with_a_64_hex_hash` (extra lines, wrong keys, short hash: all rejected)
  - `test_a_target_over_the_size_cap_is_refused_from_its_size_alone` (uses `stat()` only)
  - `test_the_scratch_folder_is_private_and_removed_after_the_session` (`fsafe.make_private`)
  - `test_the_original_is_unchanged` (the test's own SHA-256 before and after)
- [ ] **Step 2: Run; expected FAIL.**
- [ ] **Step 3: Implement `vm_disc.py`** (checks the helper's hash, checks the name and size, runs the helper with a timeout, validates the one reply line, returns the `Disc`). Write `make_disc.ps1` with the built-in `IMAPI2FS.MsftFileSystemImage` object: opens the source for read with shared-read access, writes the ISO to `-Out` (refuses to overwrite; throws and deletes the partial file if the image stream ends early; the spike probe already has both), checks every path it reads for a reparse point, prints the JSON line.
- [ ] **Step 4: Run tests (PASS), mypy clean, commit** `Phase 12: target disc builder (server never opens the target)`.

---

### Task 12.4: Protocol and the read tier

**Files:**
- Create: `src/rea_mcp/adapters/vm_protocol.py`, `src/rea_mcp/adapters/debugger.py`, `guest_agent/agent.py`, `tests/test_phase12_protocol.py`, `tests/test_phase12_read.py`
- Modify: `src/rea_mcp/core/models.py` (`BackendKind.DEBUGGER`; `Capability.DEBUG_REGISTERS`, `DEBUG_MEMORY`, `DEBUG_STACK`, `DEBUG_MODULES`, `DEBUG_TRACE`; their args models and `AnyArgs`), `src/rea_mcp/core/security.py` (`TIER_OF`: all five `_READ`), `README.md`, `skills/rea-mcp/SKILL.md`, `tests/test_capability_table.py`

**Interfaces:**
- Consumes: `VmController` (12.2).
- Produces: `class VmChannel` with `async request(op: str, **fields: JsonValue) -> Reply`; `MAX_LINE_BYTES`, `MAX_REPLY_ITEMS`, `REQUEST_TIMEOUT_S` constants; `class DebuggerBackend` with `kind -> BackendKind.DEBUGGER`, `supports`, `execute`, `diagnostics`. Guest operations: `hello`, `fetch_target` (copies `target.bin` from the DVD to a local read-only file and returns its SHA-256), `selftest`, and the debugger operations behind the five read capabilities.

- [ ] **Step 1: Write the failing protocol tests** (fake pipe):
  - `test_a_line_over_the_cap_is_rejected_and_the_session_survives`
  - `test_invalid_json_and_a_wrong_request_id_are_rejected`
  - `test_a_reply_that_never_ends_times_out` and `test_an_unknown_reply_field_is_refused`
  - `test_a_reply_with_more_items_than_the_cap_is_cut_and_says_so`
- [ ] **Step 2: Write the failing read tests:** each of the five capabilities returns bounded, paged `BackendResult` items from a fake guest; each answers "no debug session; start one with debugger_control" before a session exists; `test_read_capabilities_are_unsupported_until_the_vm_is_configured_and_clean` (G5).
- [ ] **Step 3: Run; expected FAIL.**
- [ ] **Step 4: Implement the protocol:** one JSON object per line, UTF-8, request ids, Pydantic models with `extra="forbid"`, replies capped at `MAX_LINE_BYTES` and `MAX_REPLY_ITEMS`. The reader never evaluates anything the guest sends.
- [ ] **Step 5: Implement `guest_agent/agent.py`** (stdlib only; runs `cdb` through a pipe and a Frida session for `debug_trace`) and the five read capabilities in `DebuggerBackend`.
- [ ] **Step 6: Update the README table (`write_memory` and `debugger_control` stay "planned" until 12.5), the skill file and the capability-table test.**
- [ ] **Step 7: Run tests (PASS), mypy clean, commit** `Phase 12: VM protocol and read-tier debug capabilities`.

---

### Task 12.5: Privileged tier

**Files:**
- Modify: `src/rea_mcp/core/models.py` (`DebuggerControlArgs`: add `engine: Literal["cdb", "frida"] = "cdb"` and `target: PathText | None`, required when `action == "start"`; `WriteMemoryArgs.space` stays `idb | process`, and this backend accepts only `process`), `src/rea_mcp/adapters/debugger.py`, `README.md`, `skills/rea-mcp/SKILL.md`, `tests/test_capability_table.py` (remove both names from `PLANNED`)
- Test: `tests/test_phase12_privileged.py`

**Interfaces:**
- Consumes: `VmController`, `VmChannel`, `PowerShellDiscBuilder`.
- Produces: `debugger_control` actions `start`, `continue`, `run_to`, `step_into`, `step_over`, `exit`, and breakpoint add, delete and toggle; `write_memory` with `space="process"`.
- The `start` order is fixed: `problems()` → build the disc (helper) → `revert_and_start` (which powers off, restores, runs `problems()` on the restored settings, then starts) → attach the disc → `fetch_target` in the guest → compare its SHA-256 with the helper's → detach the disc and delete the scratch folder → launch the target in the guest.

- [ ] **Step 1: Write the failing tests:**
  - `test_without_the_allow_list_start_continue_and_write_are_refused_and_audited` (one audit entry per refusal)
  - `test_start_follows_the_fixed_order` (fakes record: problems, disc built, snapshot restored, problems again, vm started, disc attached, fetch, hash compared, disc detached, launch)
  - `test_a_hash_mismatch_between_the_helper_and_the_guest_aborts_and_powers_off`
  - `test_the_disc_is_detached_and_deleted_after_the_copy`
  - `test_start_without_a_target_is_invalid` and `test_start_with_a_target_outside_allowed_roots_is_refused`
  - `test_write_memory_with_space_idb_is_refused_by_the_debugger_backend`
  - `test_write_memory_needs_a_session_and_a_running_vm`
  - `test_exit_powers_the_vm_off_even_if_the_agent_does_not_answer`
- [ ] **Step 2: Run; expected FAIL.**
- [ ] **Step 3: Implement the privileged handlers** in `DebuggerBackend`. Every action runs `problems()` first and refuses on any problem. Launching the target is the only place it executes, and only inside the guest.
- [ ] **Step 4: Update README (`write_memory` and `debugger_control` become "privileged, needs a configured VM"), the skill file and `doctor.py`'s capability listing.**
- [ ] **Step 5: Run tests (PASS), mypy clean, commit** `Phase 12: debugger_control and write_memory on cdb and Frida`.

---

### Task 12.6: Live checks on ym-dell

**Files:**
- Create: `tests/test_phase12_contract.py` (marked `vm`, run with `$env:REA_VM_CONTRACT="1"; pytest -m vm`), `docs/proof/phase-12/` logs
- Modify: `pyproject.toml` (register the `vm` marker; the contract test fails on skip when the variable is set, like `ghidra`)

- [ ] **Step 1: Write the live tests**, each named for the verify line it proves:
  - `test_offline_from_inside_the_vm`: the guest agent's built-in `selftest` tries the internet, DNS and the host's addresses (all fail) and reports no network adapters; the only live channel is COM1.
  - `test_doctor_refuses_when_an_adapter_is_attached`: add `nic1` to the VM, expect `doctor --vm` to fail and no debug capability to enable, then remove it (`finally`) and assert the VM's settings are back as they were.
  - `test_doctor_refuses_when_the_serial_port_is_not_in_server_mode` (A3: change the mode with `modifyvm`, expect `doctor --vm` to fail, restore in `finally` and assert the settings are back)
  - `test_guest_python_and_frida_import_offline` (the guest agent's `selftest` imports `frida` and reports the Python and Frida versions, which must equal the pins)
  - `test_a_marker_file_from_session_1_is_gone_in_session_2`
  - `test_the_host_process_list_never_shows_the_target` (sample `tasklist` while a session runs; the target's image name never appears)
  - `test_the_target_reaches_the_guest_unchanged` (the guest's SHA-256 equals the original's)
  - `test_the_server_never_opens_the_target_in_a_live_session` (audit hook on the server process)
  - `test_write_or_resume_without_the_allow_list_is_refused_and_audited`
- [ ] **Step 2: With your yes, run them once** and save the full output, plus the VM's `showvminfo` (network "none", no shared folders), as the packet's evidence for your "You check".
- [ ] **Step 3: Commit** `Phase 12: live VM contract tests and logs`.

---

### Task 12.7: Runtime-value fixture and the `dynamic-01` benchmark task

**Files:**
- Create: `tests/fixtures/dynamic/` (expected values only; the binary is built from the private store), `tests/test_phase12_runtime.py`, `bench/tasks/dynamic-01/task.toml` and the built binary; private `sources/dynamic-01/`, `keys/dynamic-01.json`
- Modify: `bench/rea_bench/models.py` (`Tier` gains `"dynamic"`), `bench/rea_bench/tasks.py` (`REQUIRED_COUNTS["dynamic"] = 1`), `bench/rea_bench/report.py` (the `dynamic` tier is reported on its own and excluded from `spread_ok` and the G7 median), `bench/rea_bench/agents/mcp.py` (privileged allow-list and VM settings for this task only), `bench/FREEZE.md` (an "Added" section with the new file hashes; the original listing hash is left as it was), `bench/OWED.md` (row 10 gets the task id)

- [ ] **Step 1: Write the failing scripted test** `test_the_runtime_value_is_recovered_through_the_tools` (live, `vm` marker): start the fixture, set a breakpoint after the decrypt routine, read the string, and compare it with the expected value. A companion static test `test_the_value_is_not_in_the_binary_as_plain_text` asserts the answer is absent from `strings` output.
- [ ] **Step 2: Build the fixture** from fresh source with the approved compiler, stripped, in the private store (it decrypts a string only at run time; the answer key has the same shape as the other keys, so `checker.py` is not touched). Record its SHA-256 in `task.toml`.
- [ ] **Step 3: Add the tier and task**, and make `validate --complete` pass with 31 tasks (`dynamic` has exactly 1). Add `test_the_dynamic_tier_is_outside_the_spread_rule_and_the_g7_median` (T2). The 30 existing tasks, `prompt_template.md` and `checker.py` are unchanged.
- [ ] **Step 4: Give only this task the debugger.** The `rea-mcp` bench agent gets `REA_PRIVILEGED_ALLOW=debugger_control,write_memory` and the VM variables only when the task id is `dynamic-01`; every other task's server env is byte-identical to before (test: `test_other_tasks_get_no_debugger_settings`).
- [ ] **Step 5: Prove the freeze rule still holds:** `git diff --stat --diff-filter=MD bench-freeze -- bench/tasks bench/prompt_template.md bench/rea_bench/checker.py` is empty (nothing modified or deleted), and the only added path is `bench/tasks/dynamic-01`. Run `selftest` and `validate --complete`. No agent run.
- [ ] **Step 6: Commit** `Phase 12: runtime-value fixture and the dynamic-01 benchmark task`.

---

### Task 12.8: Close

**Files:**
- Modify: `CHANGELOG.md`, `CLAUDE.md` (State: Phase 12 built, unmeasured; Decisions), `docs/proof/phase-12/PROOF.md`, `bench/OWED.md`, `README.md` (VM section, capability table)

- [ ] **Step 1: Layer A proof packet** `docs/proof/phase-12/PROOF.md`: CI link for the last commit on the review PR (A1), all jobs green; test counts before and after with the new test list; the output of every Phase 12 "Verify" command in full (table below); tools added with their approval (VirtualBox, Windows evaluation, cdb, Frida, guest Python); and "could not do": x64dbg left out (Q5), the agent runs owed (row 10), the evaluation expiry.
- [ ] **Step 2: Gate commands:** `python -m pytest -q -rs`, `python -m mypy src tests scripts bench`, the frozen diff from 12.7, `python -m pytest --co -q` before and after (G2), and the `git diff phase-11-provisional..HEAD -- tests bench | grep` check for deleted or skipped tests (G3), every hit explained.
- [ ] **Step 3: Code review** (`mattpocock-skills:code-review` against `phase-11-provisional`), fix real findings.
- [ ] **Step 4: Stop.** Hand you the packet. You check the VM's settings in VirtualBox: network "Not connected", no shared folders, clipboard and drag-and-drop disabled. No merge, no tag until you approve.

## Where each spec "Verify" line is proven

| Spec line | Task | Test |
|---|---|---|
| Offline from inside the VM | 12.6 | `test_offline_from_inside_the_vm` |
| Doctor refuses with an adapter attached | 12.2 (fake), 12.6 (live) | `test_any_network_adapter_is_a_problem`, `test_doctor_refuses_when_an_adapter_is_attached` |
| Snapshot: marker file gone in session 2 | 12.2 (order), 12.6 (live) | `test_revert_and_start_restores_the_snapshot_before_starting`, `test_a_marker_file_from_session_1_is_gone_in_session_2` |
| Off by default: write or resume refused and audited | 12.5, 12.6 | `test_without_the_allow_list_start_continue_and_write_are_refused_and_audited` |
| Host clean: process list never shows the target | 12.6 | `test_the_host_process_list_never_shows_the_target` |
| Runtime-value task solved in ≥2 of 3 runs | 12.7 | owed (OWED row 10); scripted solve only |
| G5 off by default | 12.4, 12.5 | `test_read_capabilities_are_unsupported_until_the_vm_is_configured_and_clean`, the capability-table test |
| G6 server never opens or parses a target | 12.3, 12.6 | `test_the_server_process_never_opens_the_target_or_the_disc`, `test_the_server_never_opens_the_target_in_a_live_session` |
| G8 answer keys untouched | 12.7 | frozen diff with `--diff-filter=MD` |

## Self-review (done 2026-12-17)

- **Spec coverage:** every Phase 12 Build, Done-when and Verify line maps to a task above. The lines that change are recorded as decisions (Q3, Q5, T1). Row 10 stays owed.
- **Consistency:** names used across tasks (`VmController`, `VmChannel`, `DiscBuilder`, `PowerShellDiscBuilder`, `DebuggerBackend`, `BackendKind.DEBUGGER`, `REA_VM_NAME`, `REA_VM_SNAPSHOT`, snapshot `rea-clean`, pipe `\\.\pipe\rea-vm`, disc file `target.bin`) are defined once in the interfaces blocks.
- **What "the server never opens the target" means here, stated plainly:** the server process never opens, reads or parses the target or the disc. A separate PowerShell helper process, started by the server and checked against a pinned hash, does read the target's bytes to copy them into the disc image. It does not interpret them. The audit-hook test covers the server process only, as G6 always has.
- **Things I could not confirm from the code and will check in 12.0, not guess:** VirtualBox beside the Windows hypervisor; serial reliability; the exact `showvminfo` field formats for the serial and DVD checks; an offline Frida install with `--require-hashes`; the IMAPI2 route and a process-scoped execution policy on ym-dell; whether the `ProcessLauncher` protocol needs an extra method for `VBoxManage` and PowerShell; the compiler the benchmark build uses for `dynamic-01`; how `RunFolders` can carry the task id into `_rea_env`.
