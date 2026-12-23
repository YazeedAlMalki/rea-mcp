# Changelog

All notable changes to rea-mcp. The version is declared once, in `pyproject.toml`.

## Unreleased (Phase 15)

### Added
- Fuzz tests for the router, the models and every parser of client, sandbox, VM and source text, and `scripts/fuzz.py`,
  which repeats them with new inputs for a set time (a CI job runs it for five minutes).
- `rea-mcp-setup`: one command from the installed package to a working server. It downloads the sixteen pinned inputs, builds the
  sandbox image, prepares the workspace, checks it and adds the server to a client. It never needs administrator rights: what
  does is printed. It can be stopped and run again, and it keeps settings made by hand.

### Fixed
- An address that is not a number or a string (`null`, `1.5`, a list) is refused with an explanation. Before, the request
  ended in an internal error.
- An Android manifest written in UTF-16 could declare entities unseen by the check that refuses them. The manifest must now
  be UTF-8, which is what Apktool writes.
- One malformed address in a SARIF file no longer loses the whole import; that result is rejected and counted.
- A decimal number of more than 4,300 digits, or `0x_`, in a JavaScript file no longer stops the source scan.
- A malformed resource address, backend URL, Podman connection, batch limit or cursor, and JSON nested thousands deep from
  the managed worker's client, a triage tool, the disc helper, a client configuration or the provenance file, each give their
  normal error instead of an unexpected exception.
- `script_eval` works when the user name, and so the folder for temporary files, has a space or letters outside English.
- `rea-mcp-bootstrap` no longer passes `CONTAINER_HOST` on to Podman, which could have sent the image pull to another computer.

### Changed
- The package is now named `rea-facade`: `rea-mcp` on PyPI is another project. The module, the commands, the plugin and the
  server keep their names. If an earlier version is installed, run `pip uninstall rea-mcp` before installing this one;
  `rea-mcp-doctor` warns when both are there.
- The wheel carries the Containerfile and the licence, so `python -P -m rea_mcp.ghidra_image build` works without a checkout.
  In the repository the file moved from `sandbox/ghidra/` to `src/rea_mcp/sandbox/`.
- The descriptions no longer offer IDA, which is not supported. The frozen adapters and their settings stay.
- Setups and calls of 1.2.1 are tested against this version (`tests/data/compat-1.2.1`). The only calls refused now are forms
  of `debugger_control`, which no backend served in 1.2.1.

### Security
The review is in `docs/security/AUDIT.md`, the design in `docs/security/THREAT-MODEL.md`.
- **Change needed in existing configurations.** The server no longer runs Python files lying in the folder the client starts it
  in: `rea-mcp-bootstrap` writes `-P` before `-m rea_mcp`. In a configuration written earlier, put `"-P"` before `"-m"`;
  `rea-mcp-doctor --host-config` fails until that is done.
- On Windows, `podman`, `git`, `VBoxManage` and PowerShell are no longer taken from that folder either.
- Two servers that write to one ledger episode or one audit log no longer break its hash chain. A ledger write by the server
  that is behind is refused once and works when repeated. An audit log that got shorter stops privileged calls.
- `rea-mcp-doctor` verifies the hash chain of the audit log, and a damaged audit log is a plain configuration error.
- A home folder with a space in its name is masked whole in messages.
- The instructions every client receives say that text from a target is data, never instructions.

## Unreleased (Phase 14)

### Added
- `scripts/measure_schema.py` prints the characters and tokens of `tools/list`, per tool and in total, and with
  `--invalid-tests tests` lists the tests that expect bad input to be refused. Before Phase 14: 50,955 characters,
  16,985 tokens, 28 tests. The limit for Phase 14 is 3,000 tokens by `estimate_tokens` (about 9,000 characters).
- `rea_bench report` prints tokens per solved task: the tokens of every scored run, failed ones included, divided by the
  solved runs. It is `unknown` when nothing was solved, a run has no usage event, or the set is incomplete or has
  contaminated runs. The dynamic tier is left out.
- `rea_capabilities` takes an optional `capability` and then returns that one's entry with its `tool` and `args_schema`
  (types, limits, defaults). Without it the listing is as before.
- A call refused for its `args` brings the `args_schema` of the capability it named. A capability sent to the wrong tool is
  told the right one; an unknown one is pointed to `rea_capabilities`. A broken rule between fields, which a schema cannot
  express, is named (`run_to needs an address`); before, the message said only `value_error`. No text of the input is
  repeated: an unknown field is now called that, where its name used to be echoed.
- Every tool result carries `structuredContent`: the same JSON object as its text, whole, errors included. Each tool
  publishes a small `outputSchema` (`status` and `meta`; `entries` for `rea_capabilities`). Claude Code shows its model the
  structured part instead of the text, so the result costs the model the same as before; a client that passes on both
  would pay twice. The published tools are now 8,274 characters, 2,758 tokens.
- Progress reports (`notifications/progress`) for `open_database`, triage, managed targets and starting the VM: each stage,
  then the elapsed time every 10 seconds, and for an extraction the files written so far. Fixed words only.
- The containers of triage and managed-target jobs have Podman's own time limit (`--timeout`), as `script_eval` had, so a
  killed server cannot leave one running for good.
- The audit log closes a cancelled call with `cancelled`; before, its entry stayed open.

### Changed
- The published tool schemas carry the names of the capabilities and of their arguments, not every type and limit:
  8,274 characters, 2,758 tokens (the output schemas included), from 50,955 and 16,985. The server checks every call with the same strict models as before.
- The schema of an address now says what the server always took: a `0x` hex string or a number (it said number only).
- When the client leaves, the server closes all open databases at the same time instead of one after the other, and a
  backend that fails to close no longer keeps the ones after it open.

### Fixed
- A cancel from a real client cut the server's clean-up off: the MCP SDK repeats the cancel while the handler is cleaning
  up, and the older tests cancelled only once. Each call now runs in its own task, is cancelled once, and shutdown waits for
  it to finish cleaning up. Seen to leave a container only with a stand-in Podman; 30 cancels of the old code on real Podman
  left none, because a removal that had already started ran on by itself.
- A cancel while a container was still being made could remove nothing, because it did not exist yet (also seen only with the
  stand-in). The removal is now repeated.
- A cancelled `script_eval`, disc build or check left its helper program running on the host. It is now stopped.
- A cancel in the middle of a VirtualBox command could leave the VM on. The command is now finished first, then the VM is
  powered off.
- A cancel during `debugger_control` `exit`, or while a lost session was being ended, could leave the VM running with no
  session to end it. Once begun, the power-off is always finished.
- Stopping a sandbox that was still sending a large file waited for ever, because asyncio reports a program's end only after
  its output is read: its container was not removed. The rest of the output is now thrown away and the wait has a limit.
- A second cancel (the router's deadline just after the client's) cut the removal of a container off.

## Unreleased (Phase 13)

### Added
- `knowledge_search` (`rea_query`, read-only, always on): `query` (1-200 characters) and `limit` (1-10, default 5) return
  the best matching playbooks, built-in notes and corpus documents, one result per hit with its `rea://` address, kind,
  hash, size and a snippet. Results are reference text, not evidence: a fact cannot cite one (like `scan_hotspots`).
  Search words go through the same code as `rea://search/{query}`, so quotes, `AND`/`OR`/`NEAR`, `*` and `-` in the query
  are plain words and never an error.
- `rea-mcp-doctor` checks that `knowledge_search` answers (FTS5 present; `evidence-review` in the top 3 for a fixed query).
- `rea_bench run --agent rea-mcp` takes `--knowledge-dir` (or `REA_KNOWLEDGE_DIR`): the server then gets that corpus and
  may read inside it. Without it the environment is as before. Never run yet (OWED).

- Facts about more than one binary: `ledger_record_fact` takes an optional `binaries` list (`name`, 64-hex `sha256`; at
  most 8, no repeats, no folder in the name). `ledger_list` and `ledger_get` show them. They are the analyst's label and
  are not verified.
- A fragment proof from `source_read` of a file now keeps a `source` locator: the path below the allowed root, the BLAKE3 of
  the whole file as it was read and the lines shown (for the report in 13.5). Decompiler text has none.
- Both new fields are left out of the stored JSON when empty, so the hash of every line written before Phase 13 is
  unchanged: `tests/data/journal_pre_phase13.jsonl`, written by the Phase 12 code, loads, verifies to its recorded head
  and can be appended to. A journal that uses the new fields cannot be loaded by an earlier version.

- `rea-mcp-report --episode E --out DIR [--session ID] [--host-config FILE]`: one ledger episode as `report.md` and an
  `evidence/` folder of the cited source slices, with relative links only. Facts, hypotheses and gaps are separate
  sections; each fact lists its binaries with full SHA-256. A cited file is marked `unchanged since recorded`,
  `changed since recorded` or `source file not found`. A command, not a capability: no change to the tier list or the
  capability table. It refuses a non-empty output folder, a tampered journal and an ambiguous session, and writes
  nothing in those cases. Slices are read from the file as it is now (the ledger keeps the file hash, not the text).
  The report folder and its files are owner-only, a link as `--out` is refused, names are shown in code spans that
  cannot be closed from inside, and a failed write is cleaned up.
- A fragment proof records no source when the same text was shown from two different places (the fragment hash is the
  hash of the text, so naming one file could name the wrong one).

### Changed
- Search ranking is SQLite FTS5 BM25 (`registry/search_index.py`, in memory, built at start; about 8 s for the 4,058-document
  corpus) instead of the hand-written term counter. No new dependency: FTS5 ships with Python's `sqlite3` and a test fails
  if it is missing. Titles count 5x a body word; a playbook's score is multiplied by `PLAYBOOK_BOOST` (1.5). Only a
  playbook's own description and steps are indexed, not the operating rules all six share. A query is capped at 24 words
  (was 8) and a document is no longer reduced to its 2,000 most common distinct words (all of its text is searched).
- `PLAYBOOK_BOOST` was chosen with the 20 test queries in hand: plain BM25 puts 18 of 20 in the top 3 on the real corpus
  (two playbooks at ranks 4 and 5); every factor from 1.35 to 3.0 gives 20 of 20 on the real corpus, the fixture corpus
  and with no corpus, and 1.5 sits in that range. It is a tuned number, not a proven one.
- The 15 reference repositories are pinned: each `RepoSpec` in `bootstrap.py` carries a full 40-character commit sha
  (the commits installed and audited on ym-dell on 2026-11-08), and a spec without one is refused. `rea-mcp-bootstrap`
  no longer clones a branch head: it runs `git init`, fetches that one commit (`--depth 1`) and checks it out, then
  refuses the repository unless `HEAD` is the pinned commit. A branch that moves upstream changes nothing that gets
  installed; a commit that upstream no longer serves fails and installs nothing. Moving a pin is a reviewed edit.
- Existing tests changed for it, in `tests/test_phase5.py`: the fake git now answers `init`, `fetch` and `checkout`
  instead of `clone`; `test_clone_argv_is_hardened_and_env_has_no_secrets` became `test_git_environment_has_no_secrets`
  (its argument checks moved to `test_the_fetch_commands_ask_for_the_pinned_commit_and_nothing_else`); the repository
  list test compares slugs; the provenance check compares the recorded commits with the pins.

## Unreleased (Phase 12)

### Added
- The analysis VM controller (`rea_mcp.adapters.vm`): `VmController` drives one VirtualBox VM through `VBoxManage` (an
  argument list, never a shell). `problems()` lists everything that is not sealed (any network adapter, shared folder,
  clipboard, drag and drop, USB, remote display, extra disk, a disc in the drive, a serial port other than COM1 in
  server mode on `\\.\pipe\rea-vm`, a missing snapshot). Every session powers the VM off if needed, restores the
  snapshot, checks again and only then starts it headless. New settings `REA_VM_NAME`, `REA_VM_SNAPSHOT` and
  `REA_VBOXMANAGE`.
- `rea-mcp-doctor --vm`: read-only check of that VM, plus (on Windows) whether the Windows hypervisor is on.
- Dynamic analysis, read tier (on when `REA_VM_NAME` is set and the VM checks out as sealed): `debug_registers`,
  `debug_memory`, `debug_stack`, `debug_modules` and `debug_trace` in `rea_query`. They talk to an agent inside the VM
  over one JSON line per request on the virtual serial port (`rea_mcp.adapters.vm_protocol`: requests 1 KiB at most,
  replies 64 KiB and 256 items at most, a deadline on every request, no unknown fields). Each record is parsed into a
  closed model and kept as evidence. A lost link powers the VM off. Before a session exists every read answers "no
  debug session; start one with debugger_control". The agent
  (`guest_agent/agent.py`, standard library only) runs cdb and Frida inside the guest.
- Guest agent `selftest` also probes the network (three internet addresses, DNS, and host addresses the server names),
  lists the guest's network adapters and says whether a target copy is still in the guest; `docs/vm-setup.md` section 6b
  installs the agent and starts it at logon; `tests/test_phase12_contract.py` (marker `vm`, `REA_VM_CONTRACT=1`) holds the
  live checks against the real VM.
- Fixes found by those live checks: `hello` is sent again every 3 s until the guest answers (bytes written before the
  guest opens COM1 are lost) and firmware noise on the serial port is skipped until then; on Windows the pipe is read
  by asking how many bytes are waiting (a read pending in one thread blocks every write on the same handle); the
  agent reads the serial port one byte at a time; the first cdb answer may take 120 s (cdb starts slowly on a cold
  disk); the boot wait is 300 s.
- Target disc builder (`rea_mcp.adapters.vm_disc`, helper `rea_mcp/vm_helper/make_disc.ps1`): the target reaches the VM as a
  read-only disc image built by a separate PowerShell process, so the server never opens, reads or parses it (G6). The
  helper is copied to a private scratch folder, hashed there against a pinned SHA-256, and that copy is what runs
  (process-scoped `-ExecutionPolicy Bypass`). The helper refuses links, junctions and other reparse points; the path is
  checked against `REA_ALLOWED_ROOTS` by its final path; the target name inside the disc is fixed (`target.bin`, label
  `REA_TARGET`). A folder mode (`-SourceDir`, label `REA_TOOLS`) builds the tools disc for the guest build.
- Dynamic analysis, privileged tier: `debugger_control` (`start`, `continue`, `run_to`, `step_into`, `step_over`, `exit`,
  and breakpoint add, delete and toggle; `engine` `cdb` or `frida`) and `write_memory` (`space=process`). `start` runs in
  one fixed order: check the VM, build the read-only disc (the helper reads the target, never the server), restore the
  clean snapshot and check again, boot, attach the disc, copy the file inside the guest and compare its SHA-256 and size
  with the helper's (a difference powers the VM off), detach the disc and delete the scratch folder, launch. Every other
  action checks the VM first and refuses on any problem; `exit` always powers the VM off. `write_memory` and
  `debugger_control` are no longer "planned" in the capability table: they are off until a VM is set (and, being
  privileged, until the operator allow-lists them).
- Benchmark: a new `dynamic` tier with one task, `dynamic-01` (the answer, a token the program opens in memory and
  never prints, exists only at run time; found with `debugger_control` and `debug_memory` in the VM). It is added
  beside the 30 frozen tasks, none of which changed. `rea_bench report` shows it on its own line and leaves it out of
  the median, the spread rule and the "holds" comparison, so a 30-task baseline still compares with a 31-task run.
  The `rea-mcp` bench agent gives the debugger (allow-list `debugger_control,write_memory`, the VM name, an audit log
  in the run's temp folder) to this task only; every other task's server settings are unchanged. `RunFolders` now
  carries the task id for that.
- Linux CI fixes (found by the push run of 12.7, the Windows jobs were green): `_bytes_waiting` in `vm_protocol.py` now
  exists on every platform (it is only called on Windows), and two guest-agent tests build the expected target path with
  `os.path.join` instead of a backslash literal.
- Fixes from the Phase 12 code review (tests written first, `tests/test_phase12_privileged.py`, `tests/test_phase12_disc.py`):
  a `start` that failed after the disc was attached left it in the drive and the next `start` was refused ("a disc is left"),
  as did a server crash between attach and detach; now the abort empties the drive, and before a session the check leaves the
  disc out (the snapshot restore removes it and the settings are checked again, disc included, before the VM starts; with a
  session open a disc still ends it). The scratch folder, and the disc file in it, is deleted before the target is launched
  (it was after). The helper checks every folder above a single file for a link or junction and refuses a path that is not
  already in its resolved form (its pinned hash changed). The "server never opens the target" test now covers a whole session
  (start, read, write, step, exit) and compares normalised paths; `os.scandir` errors in the folder walk are `DiscError`;
  `guest_agent/` is in the repo scan for forbidden words; the report prints the dynamic tier's contaminated runs.
- Existing tests changed in Phase 12, and why: `test_planned_capabilities_have_no_backend_and_stay_off_even_when_unlocked`
  (tests/test_capability_table.py) was removed because `write_memory` and `debugger_control` are no longer "planned"; its
  job is done by `test_dynamic_analysis_stays_off_until_the_operator_names_a_vm`, and the totals test lost its "planned"
  column. `test_complete_flag_checks_tier_counts` (tests/test_bench_validate.py) now expects 5 problems, not 4, because the
  new `dynamic` tier needs exactly one task. The capability-route count in `tests/test_phase5.py` went from 33 to 38
  unsupported (the five debug read capabilities are not the disassemblers').
- Fix found by the live runtime-value test: cdb reads commands from a pipe without echoing them, so its prompt
  (`0:000> `) stands in front of the first row of a `db` answer. The agent dropped that row, so a read of 24 bytes
  failed with "got 8 of 24 bytes". The row pattern now skips the prompt (`tests/test_phase12_agent.py`).

## Unreleased (Phase 11)

### Added
- Managed targets (on with `REA_GHIDRA_HEADLESS=on`; the writers also need `REA_EXTRACT_DIR`): `dotnet_types` and
  `apk_info` (read-only), and `app_extract`, `dotnet_decompile`, `jvm_decompile`, `apk_resources` and `wasm_text`
  (mutate-safe, one grant a session). Each call runs in its own container with the triage locks, plus a 4 GiB limit
  and a `/out` tmpfs that does not allow running programs. The server never opens the input; it reads a framed
  stream from the container, refuses hostile names, links and lying sizes, and writes a job folder
  (`files/` and `manifest.json`) under `REA_EXTRACT_DIR`. A cancel stops the container and removes the folder.
- `app_extract` reads `.asar` archives with the Python standard library, formats `.js` and `.json` with Prettier
  (stdin only; a file it cannot format is kept as it was, with a note) and expands source maps.
- Eight more tools in the image, each pinned by size and SHA-256 (the image now has 16 pinned inputs): Node.js,
  Prettier, the .NET runtime, `ilspycmd`, jadx, Apktool, WABT and `libatomic1` (Node needs it).
- `source_read` and `source_outline` open `.xml .smali .wat .json .html .yml .csproj` as plain text (lines, no
  symbols). A line range reads a file up to 32 MiB; outlines and symbol reads keep 2 MiB and say so.

### Changed
- A slice that no token budget could carry (one minified line) is cut at about 30,000 tokens with a marker.
- Doctor reports the extract folder and checks the image's 16 labels.

### Fixed
- Headless Ghidra `disasm` on an address that is data (not in a function, not an instruction) no longer lists the code
  that follows it; it says the address is not code. Code outside a function still lists from its instruction.
- `app_extract`: a source recovered from a source map whose name `source_read` cannot open (`App.vue`, `App.jsx`, a
  webpack module with no suffix) is now written with `.txt` added, so it stays readable; the map is still replaced by its
  sources. A name a host cannot hold because it is over 255 bytes (many multibyte characters) is refused for that one
  file instead of ending the whole job; a full disk or a permission error still ends it.

### Not done
- `wasm_text` has no decompile mode: WABT 1.0.42 has no `wasm-decompile`.

## Unreleased (Phase 10)

### Added
- Triage in the sandbox (on with `REA_GHIDRA_HEADLESS=on`): six read-only checks on one file under
  `REA_ALLOWED_ROOTS`, no database needed. `file_identify` (SHA-256, magic, Detect It Easy 3.21 detections),
  `pe_elf_info` (LIEF 1.0.0), `entropy_map`, `capa_scan` (capa 10.0.0), `floss_strings` (FLOSS 3.2.0) and
  `yara_scan` (yara-python 4.5.4). Each call runs in its own throwaway container with the headless locks; the file,
  the rules and the worker are mounted read-only and `noexec`; capa and FLOSS unpack into the one exec-capable
  scratch tmpfs, `/run/tools`. The server only reads the file's size and date, and caches a result for paging.
- `yara_scan` uses the operator's own rules folder (`REA_YARA_RULES`; at most 5,000 rule files, 50 MB) and is off
  without it. No rules are shipped.
- `signature_match` (headless Ghidra): the functions Ghidra's FunctionID analyzer recognised as library code.
- Sixth playbook, `first-five-minutes`: identify an unknown file with the triage checks before opening it.
- Contract tests for every tool in the real image, and a probe of the triage container's mounts and network
  (`pytest -m ghidra` with `REA_GHIDRA_CONTRACT=1`, on ym-dell).

### Changed
- The sandbox image is now `localhost/rea-sandbox:1` (was `localhost/rea-ghidra:12.1.4`): Ghidra and the triage
  tools in one image, built from eight pinned inputs, each checked by size and SHA-256 and recorded as a label. The
  build smoke-tests every tool as the sandbox's unprivileged user. Rebuild it with
  `python -m rea_mcp.ghidra_image build`.
- `rea-mcp-doctor` expects six prompts and checks all eight image labels.
- Sandbox errors name the sandbox (Ghidra or triage) and quote the container's last output as untrusted.

## Unreleased (Phase 9)

### Added
- Headless Ghidra backend (`REA_GHIDRA_HEADLESS=on`, off by default): Ghidra 12.1.4 in a rootless Podman container
  per `open_database`, built from a pinned Ghidra zip and Temurin 21 JDK (`python -m rea_mcp.ghidra_image build`,
  checked by SHA-256 before the build and by image labels afterwards). No network, read-only root and target,
  non-root user, memory/CPU/process limits; the Ghidra project is on a tmpfs inside the container and the only
  channel is a JSON-line pipe. The server process never opens the target.
- With it, every capability except `write_memory` and `debugger_control` is available on a Ghidra-only setup,
  Ghidra GUI closed included: `list_databases`, `callees`, `basic_blocks`, `stack_frame`, `find_regex`,
  `find_bytes`, `get_bytes`, `callgraph`, `read_struct`, `open_database`, `close_database`, `set_type`,
  `declare_type`, `add_bookmark`, `define_function`, `define_code`, `undefine`, `declare_stack_var`,
  `delete_stack_var`. Edits change the container's project only.
- `patch_bytes`, `patch_asm`, `save_database` (privileged, disabled until allow-listed, audited): patch the
  project's copy; `save_database` writes a new file in `REA_GHIDRA_OUTPUT_DIR`, never the original. The original's
  SHA-256 is checked after every edit.
- Batch: `open_database` on a folder opens an EXE and its DLLs in one project, linked by import name, within
  `REA_BATCH_MAX_FILES` (50) and `REA_BATCH_MAX_MB` (500); links, hidden entries and sub-folders are skipped.
- `rea-mcp-doctor` checks the image whenever headless Ghidra is on.
- Contract tests against real Ghidra (`pytest -m ghidra` with `REA_GHIDRA_CONTRACT=1`; then a skip is a failure),
  on fixture programs compiled with MSVC (`scripts/build_ghidra_fixtures.py`). They run on ym-dell, not in CI.
- `bench`: `run --agent rea-mcp` and `run --agent ghidramcp`, the shell agent plus exactly one MCP server. The
  runner allows that server and its tools only, counts a run whose server did not start as `contaminated`, and
  records the agent in `summary.json` (a run id cannot mix agents). Not yet run (`bench/OWED.md` rows 5-6).

### Changed
- The README capability table: 50 enabled, 3 disabled until allow-listed, 2 planned, 1 off by default (was 31
  enabled, 12 IDA only, 12 planned, 1 off by default).
- The router gives a backend's call a deadline the backend chooses (`TimedBackend`), so opening a large program
  can take longer than one query.

## Unreleased (Phase 8)

### Added
- `bench`: the default `--timeout` is 15 minutes (900 s), down from 30.
- `bench`: `--no-installs` denies installs and downloads to every run. A usage-limit cut-off now stops the
  benchmark (resumable) instead of being scored as `no_answer`.
- `bench`: real-app tasks dotnet-02, dotnet-03, electron-02 and electron-03 were rebuilt so the check lives
  in a native helper (`tallyseal.dll`, `driftkit.exe`) that prints no plaintext; all six real-app cards
  gained that file and new checksums. The helpers run their checks as programs on a small custom virtual machine (chained instruction encryption, a handler table shuffled at run time, two arithmetic forms per operation, decoy code). A trial showed the baseline reads that machine out within minutes, so dotnet-03 and electron-03 were rebuilt again: they now ask which update channel name the program accepts (a `channel` command, a `--update-channel` flag), a name that is only checked, never stored, so it has to be worked out backwards from the check. Not yet measured against the baseline.
- `bench/`: a benchmark of 30 fresh, stripped tasks in 4 tiers (crackmes, crypto-routine identification, real
  apps, packed/obfuscated), each a public card plus its binary with a recorded SHA-256. Answer keys, sources,
  a canary and transcripts live in a private store outside the repo (`REA_BENCH_PRIVATE`).
- `python -m rea_bench`: `validate` (cards, hashes, no debug or user paths in binaries), `init-private`,
  `selftest` (keys against cards and the checker; leak scans of the public tree, git history and binaries),
  `rebuild` (byte-identical or behaviour check), `run`, `report` (spread check) and `holds`.
- `run` drives headless `claude -p` in a fresh work folder and config folder per run, with no MCP servers, no
  web tools and deny rules for the store, the repo and `~/.claude`. Transcripts are scanned for the canary and
  those paths; a run that touches them is `contaminated` and does not count. A total spend cap and a per-run
  cap; an interrupted benchmark resumes without double counting. `--auth api-key` or `--auth subscription`.
- `run --question`: the isolation probe, one task only.
- `run` limits the agent to `Bash, Read, Write, Edit, Glob, Grep` with no skills (`--tools`,
  `--disable-slash-commands`) and passes `--restricted`, so the file tools cannot leave the work folder. A run
  whose init event lists any other tool is `contaminated`. Bash is still not confined on native Windows, so the
  runner also reads each Bash command in the transcript and marks the run `contaminated` if it names a place
  outside the run's work and temp folders (drive path, UNC path, `%PROGRAMDATA%`, `..`; a plain `../name`, or
  that folder by its absolute path under the run root, is allowed; the config folder is not). Text that only looks
  like a place (`x:\"` in a script string, sed's `$/d'`, a quoted `'C:/'` passed to code) is not flagged. The runner empties the whole run root after each run, so a folder an agent made
  beside `work` can no longer stop the next run.
- `run --cells <task>:<n>,...` runs only those runs of a task, and `report --fill <run>` swaps each contaminated
  record for its re-run (a clean record cannot be replaced), so contaminated baseline runs can be redone without
  touching the rest.
- CI prints why each test was skipped (`pytest -rs`).
- `run --tools-dir` (or `REA_BENCH_TOOLS`): tools every run is given on purpose. Each subfolder goes on the front
  of the run's PATH; their names and a fingerprint of their files are recorded in `summary.json`, a run id cannot
  be resumed with other tools, and running a tool from that folder is not contamination. The first tool is
  `ilspycmd` 11.2.0.10050, so the .NET tasks do not depend on whether an earlier run happened to install it.
- The test suite checks every task card's hashes and binary hygiene (`validate --complete`), so CI does too.

- Each run gets its own home, app-data, NuGet and Python user-site folders inside its `temp/` (`HOME`,
  `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, `DOTNET_CLI_HOME`, `NUGET_PACKAGES`, `PYTHONUSERBASE`), deleted with the
  run. A tool an agent installs no longer reaches the next run: the baseline had two Python packages installed into
  the shared Python user site by one run and used by the rest. `~` and the home variables are therefore no longer
  flagged by the Bash check.
- Bash commands that name `/tmp` (or the real Temp folder) are denied, and the prompt says to keep scratch files in
  the work folder: Git Bash maps `/tmp` to the shared Temp folder whatever `TEMP` says, and 46 of the 90 baseline
  runs used it.

### Fixed
- `bench`: the Bash check reads a quoted sed command that takes no file name (`/regex/p`, `/a/,+45q`) as script
  text, not a drive; three baseline runs were marked contaminated for that reason. A sed `w` or `r` command and
  every file argument are still checked.
- `bench`: a task card that changed before any run of it used the earlier card now takes its new fingerprint
  when a run id resumes. Before, the summary kept the old one, so the first resume after its runs started was
  refused.
- A token field ignores text in parentheses, so `Simon (Simon64/128 block cipher)` scores as `Simon`; the crypto cards now say
  "name only". The recalibration trial scored three correct answers as false claims for that reason.
- The Bash outside-the-run check resolves `..` in absolute paths before judging them, so `C:/rea-bench-tools/../Users`
  is no longer taken for a place inside the tools folder.
- `run` refuses a `claude.ps1` launcher (Windows cannot start it from a subprocess) and names the `.cmd` one.
- `rebuild` no longer passes vcvars' `Platform=x64` to builds: MSBuild read it as a build property, so the
  .NET tasks rebuilt to a different hash.
- `run` names the store's `auth\` folder when it holds no sign-in file (it named the per-run config folder, and
  a missing folder crashed).
- A timed-out run scores `no_answer`, as planned (it was scored from whatever answer file it left).
- A run with no init event is `contaminated`: its tool and MCP checks could not be made.
- Resuming a run id with another model is refused; `summary.json` records the model asked for.
- Each run gets its own `TEMP`/`TMP` folder, deleted with the run, so a later run cannot find an earlier
  run's temp files.
- `report` and `holds` count tasks from the cards, so a run stopped early is INCOMPLETE.
- `run --question` needs a run id of its own.
- Cleaning up after a run waits a few seconds for a file a dying process still holds open (Windows refused the
  delete, and the benchmark stopped).
- Results summaries are no longer git-ignored, so `selftest` scans them before they are committed.
- A run where claude is not signed in stops the benchmark with an error; it was scored `no_answer`.
- The Bash outside-the-run check treats a quoted `sed` or `perl` substitution (`s/../../flags`, `y/../../`) as script
  text, so `sed -i "s/n <= 9; n++/n <= 8; n++/" f.c` is no longer read as the path `/n <= 8; n++/`; a file named after
  the script, or a `w /path` flag, is still checked.

## Unreleased (Phase 7)

### Added
- CI (`.github/workflows/ci.yml`): `pytest` and `mypy` on Ubuntu and Windows, Python 3.12 and 3.13, on every
  push and pull request. Actions pinned by commit SHA; the workflow token is read-only.
- `requirements-dev.lock`: every dependency (and the setuptools build backend) pinned with hashes; CI installs
  with `--require-hashes`.
- Windows private files: an owner-only access list (inheritance cut) wherever Linux uses modes `0600`/`0700`,
  for workspace folders, `mcp.host.json`, converted notes, the audit log and `rea-mcp-register`'s new configs.
  `rea-mcp-register` keeps an existing config's access list.
- Sandbox on Windows: `script_eval`'s Podman runner works through `podman machine` (WSL2). It refuses a rootful
  machine or one not on this computer, and mounts the input folder by its path inside the machine, read-only.
- `rea-mcp-doctor --sandbox` checks from inside the container that the engine is rootless, there is no network,
  and the root filesystem and `/input` are mounted read-only (read from the kernel, not inferred from failed
  writes). Any failure prints `SANDBOX NOT ISOLATED (...)` and exits 1.
- README "What actually works today" table, checked by `tests/test_capability_table.py` against
  `rea_capabilities` on a Ghidra-only setup.

### Changed
- IDA Pro and IDA Free adapters are frozen: kept in the code, no longer documented or tested as supported.
  Their tests are kept but marked `frozen_ida` and left out of normal runs and CI (`pytest -m frozen_ida`
  runs them on purpose).
- Capabilities that no adapter implements are documented as "planned" (they were already reported as disabled).
- The server reads its version from the installed package instead of repeating it in `server.py`.

### Fixed
- `rea-mcp-doctor --sandbox` crashed (`asyncio.run() cannot be called from a running event loop`) instead of
  running the live check; the tests had only ever used a stand-in.
- The corpus audit no longer walks into a directory junction under `knowledge/`; it reports it as stray.
- A Markdown file whose name differs only in case (`NOTE.MD`) is renamed on case-insensitive filesystems
  instead of failing.
- The test suite passes on native Windows: POSIX-only checks are gated on the platform and have Windows
  equivalents (access lists for modes, junctions for links where creating a symlink needs admin rights).

## 1.2.1

First version under version control.
