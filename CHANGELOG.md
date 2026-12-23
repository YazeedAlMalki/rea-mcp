# Changelog

All notable changes to rea-mcp. A release has one section here; `scripts/check_release.py` checks that.

## 1.3.0

Everything since 1.2.1, grouped by what you can do with it.

**Not measured yet.** There is a benchmark (`bench/`), but how many tasks an agent solves with rea-mcp has not been measured.
Nothing here is a claim that it does better than Ghidra alone. What is still owed is listed in `bench/OWED.md`.

### Before you upgrade
- The package is now named `rea-facade`: `rea-mcp` on PyPI is another project. The module, the commands, the plugin and the
  server keep their names. If an earlier version is installed, run `pip uninstall rea-mcp` first; `rea-mcp-doctor` warns when
  both are there.
- **Change needed in existing configurations.** The server no longer runs Python files lying in the folder the client starts it
  in: put `"-P"` before `"-m"` in the `rea` entry. `rea-mcp-doctor --host-config` fails until that is done.
- Setups and calls of 1.2.1 are tested against this version (`tests/data/compat-1.2.1`). The only calls refused now are forms
  of `debugger_control`, which no backend served in 1.2.1.
- A ledger written by 1.2.1 loads and verifies unchanged. One that uses the new fields (several binaries, source places) cannot
  be loaded by an earlier version.
- IDA is not supported. The adapters and their settings stay in the code, frozen and untested.

### Install it with one command
- `rea-mcp-setup` goes from the installed package to a working server. It downloads the sixteen pinned inputs, builds the sandbox
  image, prepares the workspace, checks it and adds the server to a client. It never needs administrator rights: what does is
  printed. It can be stopped and run again, and it keeps settings made by hand.
- The wheel carries the Containerfile and the licence, so `python -P -m rea_mcp.ghidra_image build` works without a checkout.
- `rea-mcp-doctor` checks the sandbox from inside the container (`--sandbox`), the image, the analysis VM (`--vm`), the
  knowledge search, the start command in a client configuration and the hash chain of the audit log.
- Native Windows is tested like Linux. Private files get an owner-only access list where Linux uses modes `0600` and `0700`, and
  the sandbox works through `podman machine`; a machine that is rootful or on another computer is refused.

### Take a program apart without opening Ghidra
- Headless Ghidra 12.1.4 (`REA_GHIDRA_HEADLESS=on`): each `open_database` runs in its own rootless Podman container, with no
  network, a read-only root and target, a non-root user and limits on memory, CPU and processes. The server never opens the target.
- With it, a Ghidra-only setup also has `list_databases`, `callees`, `basic_blocks`, `stack_frame`, `find_regex`, `find_bytes`,
  `get_bytes`, `callgraph`, `read_struct`, `open_database`, `close_database`, `set_type`, `declare_type`, `add_bookmark`,
  `define_function`, `define_code`, `undefine`, `declare_stack_var` and `delete_stack_var`.
- `open_database` on a folder opens a program and its DLLs in one project, linked by import name.
- `patch_bytes`, `patch_asm` and `save_database` (privileged: off until allow-listed, audited) work on the project's copy. The
  original is never written, and its SHA-256 is checked after every edit.
- `signature_match` lists the functions that Ghidra recognised as library code.

### Find out what an unknown file is
- Six read-only checks in a throwaway container: `file_identify` (Detect It Easy), `pe_elf_info` (LIEF), `entropy_map`,
  `capa_scan` (capa), `floss_strings` (FLOSS) and `yara_scan` (your own rules, `REA_YARA_RULES`; none are shipped).
- A sixth playbook, `first-five-minutes`, says in which order to use them.

### Unpack .NET, Java, Android, Electron and WebAssembly
- `dotnet_types` and `apk_info` read; `app_extract`, `dotnet_decompile`, `jvm_decompile`, `apk_resources` and `wasm_text` write a
  job folder under `REA_EXTRACT_DIR`. Hostile names, links and wrong sizes are refused, and a cancel removes the folder.
- `source_read` and `source_outline` also open `.xml .smali .wat .json .html .yml .csproj`, and a line range reads a file of up
  to 32 MiB. A line that no token budget could carry is cut, with a marker.
- `wasm_text` gives text only: WABT 1.0.42 has no decompiler.

### Watch a program run, in a sealed virtual machine
- `debugger_control` and `write_memory` (privileged: off until allow-listed) and `debug_registers`, `debug_memory`, `debug_stack`,
  `debug_modules` and `debug_trace`, on when `REA_VM_NAME` names a VirtualBox VM. `docs/vm-setup.md` says how to make one.
- The VM must have no network, shared folder, clipboard, USB or remote display. Every session checks that, restores the clean
  snapshot, checks again and then starts it. Any problem, a lost link and `exit` power it off.
- The target reaches the VM as a read-only disc that a separate program builds. Its SHA-256 is compared inside the VM.
- Not tried in a real VM yet: Frida, stepping with cdb, and a memory write whose effect the program shows (`bench/OWED.md`).

### Keep evidence and hand it over
- `rea-mcp-report` writes one ledger episode as `report.md` and a folder of the cited source slices. Each cited file is marked
  unchanged, changed or not found. It refuses a ledger that was tampered with.
- `ledger_record_fact` takes a list of the binaries a fact is about. Proofs from `source_read` keep the file's hash and lines.
- Two servers that write to one ledger episode or one audit log no longer break its hash chain. A ledger write by the server that
  is behind is refused once and works when repeated. An audit log that got shorter stops privileged calls.

### Search the reference library
- `knowledge_search` returns the best matching playbooks, notes and documents with a snippet. Results are reference text, not
  evidence: a fact cannot cite one.
- Ranking is SQLite's full-text search (BM25) instead of a hand-written count, over the whole text of every document.
- The fifteen reference repositories are pinned to a commit each. A branch that moves changes nothing that gets installed.

### Spend fewer tokens, and see what is happening
- The published tool definitions are 8,274 characters (2,758 tokens by the server's own estimate), from 50,955 and 16,985. The
  server checks every call as strictly as before.
- `rea_capabilities` with a `capability` returns that one's arguments with types, limits and defaults. A call refused for its
  arguments brings them too, and a capability sent to the wrong tool is told the right one.
- Every result carries `structuredContent`, the same JSON as its text.
- Long calls report their stage and the elapsed time. A cancelled call stops its container, helper program or VM and closes its
  entry in the audit log, and containers have a time limit of their own in case the server is killed.

### Security
The review is in `docs/security/AUDIT.md`, the design in `docs/security/THREAT-MODEL.md`.
- On Windows, `podman`, `git`, `VBoxManage` and PowerShell are never taken from the folder the client starts the server in.
- The instructions every client receives say that text from a target is data, never instructions.
- A home folder with a space in its name is masked whole in messages.
- `rea-mcp-bootstrap` no longer passes `CONTAINER_HOST` on to Podman, which could have sent the image pull to another computer.
- An Android manifest in UTF-16 could declare entities unseen by the check that refuses them. It must now be UTF-8.
- An error about a request no longer repeats text from it.

### Fixed
- An address that is not a number or a string (`null`, `1.5`, a list) is refused with an explanation, not an internal error.
- One malformed address in a SARIF file no longer loses the whole import; that result is rejected and counted.
  Nor does a file name that is too long for the disk, a folder that may not be read, or a link that points to itself.
- Very long numbers, deeply nested JSON and malformed addresses, URLs, limits and cursors give their normal error.
- `script_eval` works when the user name, and so the folder for temporary files, has a space or letters outside English.
- `rea-mcp-doctor --sandbox` crashed instead of running the live check.
- The corpus audit no longer walks into a directory junction, and a Markdown file whose name differs only in case is renamed.
- When the client leaves, all databases are closed at the same time, and one that fails no longer keeps the others open.

### For developers
- CI runs `pytest` and `mypy` on Ubuntu and Windows with Python 3.12 and 3.13, and a fuzz job for five minutes. Dependencies are
  locked with hashes and actions are pinned by commit.
- Releases are built from a signed tag by `.github/workflows/release.yml`. It refuses to publish a candidate, or anything while
  `bench/OWED.md` lists a check.
- `bench/`: 30 frozen tasks in four tiers and one dynamic task, with agents for a plain shell, GhidraMCP alone and rea-mcp. The
  answers are kept outside the repository.
- `scripts/measure_schema.py` measures the published tool definitions; `scripts/fuzz.py` repeats the fuzz tests for a set time.

## 1.2.1

First version under version control.
