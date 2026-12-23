# rea-mcp

Zero-trust reverse-engineering MCP server. Four tools (`rea_query`, `rea_mutate`, `rea_privileged`,
`rea_capabilities`) sit in front of a GhidraMCP bridge, a read-only source and
evidence engine, an append-only evidence ledger (ConfirmedFact / Hypothesis / UnanalyzedGap) and a `rea://`
registry of playbooks and reference material. Python 3.12+. Tested on Linux and Windows 11 by CI
(`.github/workflows/ci.yml`).

**IDA is not supported.** The IDA Pro and IDA Free adapters are frozen: their code stays in the repository,
but they are not tested or documented as working. Ghidra (with GhidraMCP) is the supported disassembler.

## Quick start

One command, `rea-mcp-setup`, does everything that needs no administrator: it downloads the pinned tools, builds the
sandbox, prepares the workspace, checks the result and adds the server to your client.

### Get the package

rea-mcp is not on PyPI yet. GitHub builds the package for every release tag:

1. Sign in to GitHub (it gives these files only to people who are signed in) and open the
   [release runs](https://github.com/YazeedAlMalki/rea-mcp/actions/workflows/release.yml).
2. Open the newest run with a green check mark. Its name in the list is followed by the version, for example `v1.3.0rc1`.
3. Under **Artifacts**, at the bottom of the page, click **wheel**. It downloads `wheel.zip`; GitHub keeps it for 90 days.
4. Extract it. Inside is one file, `rea_facade-<version>-py3-none-any.whl`. Do not rename it.

### Windows 11

**Once, in PowerShell as administrator** (skip what you already have), then restart Windows:

```powershell
wsl --install --no-distribution
```

**Then, in a normal PowerShell:**

```powershell
winget install -e --id RedHat.Podman
winget install -e --id Git.Git
winget install -e --id astral-sh.uv
```

Open a new PowerShell, so that it finds them. Go to the folder with the extracted package file first; if you used
"Extract all" in Downloads, that is:

```powershell
cd $HOME\Downloads\wheel
```

Then, with the real file name in place of `rea_facade-<version>-py3-none-any.whl`:

```powershell
podman machine init
podman machine start
uv tool install --python 3.12 .\rea_facade-<version>-py3-none-any.whl
& "$(uv tool dir --bin)\rea-mcp-setup.exe" --workspace $HOME\workspace\rea-data --register claude-desktop
```

(`uv tool update-shell` puts the commands on your PATH, so that later `rea-mcp-doctor` and the others work by name.)

It shows what it will do and asks once. The first run downloads 1.12 GB and needs 15 GB of free space. If something is
missing it prints the exact steps and changes nothing. If it stops halfway, run the same command again: it goes on from
there. When it is done, quit Claude Desktop completely and open it again.

### Linux

Install rootless Podman, git and uv with your package manager. Then, in the folder with the extracted package file:

```
uv tool install --python 3.12 ./rea_facade-<version>-py3-none-any.whl
"$(uv tool dir --bin)/rea-mcp-setup" --workspace ~/workspace/rea-data --register claude-code
```

### By hand

The same in single steps, for a checkout, for Ghidra with the GhidraMCP bridge, or without Podman. On Linux:

```
python3 -m venv .venv && . .venv/bin/activate && pip install -e . && rea-mcp-bootstrap --workspace ~/workspace/rea-data && rea-mcp-doctor --host-config ~/workspace/rea-data/mcp.host.json
```

Then import `~/workspace/rea-data/mcp.host.json` into your MCP host (it is the standard `mcpServers` format).
Open Ghidra with GhidraMCP before running the doctor if you want it to exit 0 with a backend configured.

On Windows: needs Python 3.12 or newer (3.11 is too old; `uv` installs 3.12 beside it without touching it) and Git for Windows.
In PowerShell, from the extracted folder:

```
winget install --id astral-sh.uv -e; winget install --id Git.Git -e      # skip what you already have; reopen PowerShell after
uv venv --python 3.12 .venv
uv pip install -e ".[dev]"
.\.venv\Scripts\rea-mcp-bootstrap.exe --workspace $HOME\workspace\rea-data --ghidra-url http://127.0.0.1:18080
.\.venv\Scripts\rea-mcp-doctor.exe --host-config $HOME\workspace\rea-data\mcp.host.json
.\.venv\Scripts\rea-mcp-register.exe --host-config $HOME\workspace\rea-data\mcp.host.json --config $env:APPDATA\Claude\claude_desktop_config.json
```

Then quit and reopen Claude Desktop. If Claude Desktop is the Microsoft Store (MSIX) build, its config is under
`%LOCALAPPDATA%\Packages\Claude_*\LocalCache\Roaming\Claude\` instead. For Claude Code run
`claude mcp add-json --scope user rea` with the `rea` block from `mcp.host.json`.

Differences from Linux:

- **Private files.** Where Linux uses modes `0600`/`0700`, Windows gets an access list that grants only your
  own account (inheritance from the parent folder is cut). That covers the workspace folders, `mcp.host.json`,
  converted notes and the audit log. Re-running bootstrap tightens an existing workspace the same way.
- **Links.** Links are never followed: symlinks and junctions are refused or skipped, and a file swapped for a
  link between the check and the open is refused.
- **Sandbox.** `script_eval` uses Podman through `podman machine` (a WSL2 virtual machine). The runner refuses a
  machine that is rootful or not on this computer, mounts the input folder by its path inside the machine
  (`C:\...` becomes `/mnt/c/...`) read-only, and runs with `--network none`. It needs WSL2 (the "Virtual
  Machine Platform" Windows feature and CPU virtualization turned on), then `winget install RedHat.Podman`,
  `podman machine init` and `podman machine start`. Without Podman, bootstrap skips that step and
  `script_eval` stays off.
- Ghidra runs natively on Windows, so its loopback bridge (`127.0.0.1`) is reachable directly.

## Commands

| Command | What it does |
|---|---|
| `rea-mcp` | Starts the MCP server on stdio. This is what the host launches. |
| `rea-mcp-setup --workspace DIR` | Everything in one go: sandbox image, workspace, check, client (see below). Safe to re-run. |
| `rea-mcp-bootstrap --workspace DIR` | Prepares a workspace (see below). Safe to re-run. |
| `rea-mcp-doctor [--host-config FILE]` | Read-only live diagnostics. |
| `rea-mcp-convert-txt PATH...` | Converts `.txt` notes to Markdown, in place. |
| `rea-mcp-register --host-config FILE --config FILE` | Adds the `rea` server to an MCP client's config (Claude Desktop, `.mcp.json`...) without touching its other servers. Backs the file up to `<file>.bak` first. |
| `rea-mcp-report --episode E --out DIR` | Writes one ledger episode as `report.md` plus the cited slices in `evidence/`. Read-only on the ledger and the sources. |

### `rea-mcp-setup`

```
rea-mcp-setup --workspace DIR [--register claude-desktop|claude-code|FILE] [--no-knowledge] [--dry-run] [--yes]
```

1. Checks the computer: WSL 2, the Windows hypervisor, a running rootless Podman on this computer, git, 15 GB of free space,
   and the client. It never runs a step that needs administrator rights; it prints it.
2. Shows the plan and asks once (`--yes` skips the question; `--dry-run` stops here).
3. Downloads the sixteen inputs from their publishers into `DIR/sandbox-inputs`, over HTTPS only. A file gets its name only
   after its size and SHA-256 match the pins in `src/rea_mcp/ghidra_image.py`. A wrong file that is already there is named, never
   deleted. Then it pulls the two Python base images and builds the sandbox image. If the image is already built from the pinned
   inputs, all of this is skipped, so the folder may be deleted afterwards.
4. Runs the steps of `rea-mcp-bootstrap`, with headless Ghidra on, extracted files in `DIR/targets/extracted`, no bridge
   addresses, and privileged tools off. In a `mcp.host.json` that already exists, your settings and other servers are kept
   and the old file is backed up; only the start command is always brought up to date. `--no-knowledge` leaves out the
   reference repositories.
5. Runs `rea-mcp-doctor --sandbox`. Only a healthy result is added to the client.

Claude Desktop is found in its normal place, in the Microsoft Store one and in `%LOCALAPPDATA%\Claude-Data`. An entry an
earlier setup wrote is brought up to date; a different `rea` entry is left alone, and the command that replaces it is printed.

Exit status: `0` done, `1` a step failed or you said no, `2` bad arguments, `3` something has to be installed or started first.

### `rea-mcp-bootstrap`

```
rea-mcp-bootstrap --workspace ~/workspace/rea-data [--convert-txt] [--only REPO ...] [--skip-clone] [--skip-podman]
                  [--ida-pro-url URL|none] [--ida-free-url URL|none] [--ghidra-url URL|none] [--image IMAGE] [--git PATH]
```

1. Creates `targets/`, `knowledge/` and `ledger/` private to you (mode `0700`; on Windows an owner-only ACL).
2. Fetches the 15 reference repositories into `knowledge/` at their pinned commits (one shallow fetch of that sha each; a repository is refused unless it checks out exactly the pin), skipping any that already exist. Clones run
   with hooks, symlinks, submodules, credentials and non-HTTPS protocols disabled, into a private staging folder
   that is moved into place only after cleaning. Cleaning removes `.git`, hidden folders, symlinks and every
   file that is not Markdown or text.
3. Converts the text files to Markdown and drops boilerplate (below), so `knowledge/` holds `.md` files only.
   `--convert-txt` also sweeps what is already in `knowledge/`, including your own stray `.txt` notes.
4. Checks that every file under `knowledge/` is a regular `.md` file and indexes the corpus.
5. If rootless Podman is installed: pulls `docker.io/library/python:3.12-slim` and runs the sandbox isolation probe.
6. Writes `mcp.host.json` (private to you) with absolute paths, and `bootstrap.json` (commits fetched, per-repo counts).

Backend URLs must be loopback (`127.0.0.1` or `::1`). Defaults: IDA Pro `http://127.0.0.1:13337`, Ghidra
`http://127.0.0.1:8080`, IDA Free off (it shares port 13337 with IDA Pro). Exit status: `0` ok, `1` a step
failed (a clone, the corpus, a stray non-Markdown file, or an installed-but-unusable Podman), `2` bad usage.

### `rea-mcp-doctor`

```
rea-mcp-doctor [--host-config FILE] [--require-all] [--sandbox] [--vm] [--verbose] [--timeout SECONDS]
```

Probes each configured loopback endpoint (the default ports if none is configured), prints a status table
(wire profile negotiated: `ida-pro-mcp`, `ida-free-mcp` or `GhidraMCP`; active capabilities; why the others
are unsupported), then runs a read-only smoke test of the real server wiring: `rea_capabilities`, the evidence
engine, the `rea://` registry and the corpus index.

Every active capability carries a label. `PROBED_LIVE` capabilities were actually called (one read-only
listing request each). For Ghidra the other active capabilities are `STATIC_ROUTE_TABLE`: matched from the
route table and never fired, so no mutating POST is ever sent. For IDA they are `TOOL_LIST_MATCH`: matched from
the bridge's own tool list.

Exit status: `0` healthy, `1` a problem was found (one live configured backend is enough unless `--require-all`),
`2` unusable configuration. `--verbose` prints the IDA tool list.

`--sandbox` also starts the real sandbox and checks, from inside the container (inside the Podman machine on
Windows), what the kernel reports rather than what was asked for: the engine is rootless (no root mapping in
`/proc/self/uid_map`), the script runs as uid 65534, there is no network (only `lo`, and an outbound connect
fails), and both the root filesystem and `/input` are mounted read-only (`/proc/self/mountinfo`). If any of
these is off the doctor prints `SANDBOX NOT ISOLATED (...)` on stderr and exits `1`; keep `script_eval`
disabled until it passes.

`--vm` (Phase 12, dynamic analysis) checks the VirtualBox VM named by `REA_VM_NAME` without starting it: it must be
registered, have its clean snapshot (`REA_VM_SNAPSHOT`, default `rea-clean`), have an empty DVD drive and no extra
disk, and be sealed from the host and the network. Any network adapter, shared folder, clipboard or drag-and-drop
sharing, USB or remote display fails the check and is named, as does any serial port other than the one on the
pipe `\\.\pipe\rea-vm` (COM1, server mode). On Windows it also fails while the Windows hypervisor is on, because
VirtualBox then froze the evaluation guest (see `docs/vm-setup.md`). Without `REA_VM_NAME`, `--vm` fails and says so.

**The start folder is not trusted.** An MCP client starts the server in the folder you work in, which can be an unpacked
target. `python -m rea_mcp` would run a `json.py` lying there, so `mcp.host.json` starts the server with `-P`. A
configuration written before this version has to be changed once: put `"-P"` before `"-m"` in `args`, in `mcp.host.json` and
in every client configuration it was copied to. With `--host-config` the doctor fails until the file has it.

### `rea-mcp-report`

```
rea-mcp-report --episode main --out DIR [--session ID] [--host-config FILE]
```

Reads the episode's journal from `REA_LEDGER_DIR` (the same settings as the server, or from `--host-config`),
verifies its hash chain, and writes `DIR/report.md` and `DIR/evidence/<fragment>.md`. It is a command, not a tool,
so the server gains no way to write. The report keeps confirmed facts, hypotheses and gaps in separate sections, lists
the binaries each fact names with their full SHA-256, and links each cited source slice with relative links only.

- **Changed sources:** the ledger keeps a source file's path below the allowed root and the hash of the whole file,
  not its text, so each slice is read from the file as it is now. The report says `unchanged since recorded` when the
  hash still matches, `changed since recorded` (the slice is then marked as not the cited text) when it does not,
  and `source file not found` when the file is gone. A fact from a receipt, an import, a range or decompiler text
  has no slice and the report says so.
- **Refused:** an output folder that already holds anything (nothing is overwritten and a second run needs a new
  folder), a tampered or unreadable journal, an episode with no ledger, or several sessions for one episode without
  `--session`. Nothing is written in any of these cases.
- **Redaction:** with `REA_REDACT_ARTIFACTS=on` secret-shaped strings in slices are masked, as in the tools; host
  paths and environment secrets are always scrubbed from claims. The slices are read from your own files, so the
  folder and every file in it are made owner-only (like the ledger); a link given as `--out` is refused. If a write
  fails part-way, what the command made is removed again. A text that was read from two different places has no
  recorded source, so the report says "no source file recorded" for it rather than naming the wrong file.

### `rea-mcp-convert-txt`

```
rea-mcp-convert-txt PATH [PATH ...] [--delete-rejected]
```

`PATH` is a `.txt` file or a folder. The registry indexes Markdown only, so each `.txt` becomes a `.md`:

- **Dropped unread:** `requirements*.txt`, `constraints*.txt`, `license*.txt`, `copying*.txt`, `notice*.txt`,
  `authors*.txt`, `version*.txt`, `robots.txt`, `cmakelists.txt`, `manifest.txt`, `indexnow*.txt`; empty files too.
- **Rejected, never repaired:** symlinks (never followed), non-regular files, files over 2 MiB, files with a NUL
  byte, files that are not strictly valid UTF-8. They are left in place and reported (exit `1`) unless you pass
  `--delete-rejected`; bootstrap always deletes them from `knowledge/`.
- **Promoted:** a file with no top-level heading gets `# <Title from the file name>`; an unclosed code fence is
  closed; a raw disassembly or hex dump is kept verbatim inside a fenced `text` block.
- **Placed safely:** written atomically, private to you, to `<stem>.md`, or `<stem>_txt.md` (then `_txt_2`...)
  when that name exists, and only then is the original deleted. Nothing is ever overwritten.

`.markdown` and `.MD` files are renamed to `.md` the same way.

## Configuration (environment of the MCP host)

| Variable | Meaning |
|---|---|
| `REA_ALLOWED_ROOTS` | `os.pathsep`-separated directories the server may read. Required for source, scan and SARIF tools. Must exist. |
| `REA_IDA_PRO_URL` | IDA Pro bridge (`ida-pro-mcp`), loopback only. A backend that is not configured is never contacted. |
| `REA_IDA_FREE_URL` | IDA Free bridge, loopback only. |
| `REA_GHIDRA_URL` | GhidraMCP bridge, loopback only. GhidraMCP **2.0** (JSON replies, `/functions`) and 1.x (plain text, `/methods`) are told apart by `GET /health`; the doctor names the dialect and the open program. 2.0 needs a program open in a CodeBrowser. Default port 8080. |
| `REA_GHIDRA_HEADLESS=on` | The rootless Podman sandbox (off by default): headless Ghidra and triage. Needs the image built by `python -m rea_mcp.ghidra_image build`; see "Headless Ghidra" and "Triage". |
| `REA_GHIDRA_OUTPUT_DIR` | Where `save_database` writes patched copies (default `~/.rea-mcp/ghidra-exports`). Each save is a new file; nothing is ever overwritten. |
| `REA_BATCH_MAX_FILES` | Most files `open_database` takes from one folder (default 50). |
| `REA_BATCH_MAX_MB` | Most megabytes those files may add up to (default 500). A batch over either limit is refused before anything starts. |
| `REA_EXTRACT_DIR` | Absolute folder, inside `REA_ALLOWED_ROOTS`, where `app_extract`, `dotnet_decompile`, `jvm_decompile`, `apk_resources` and `wasm_text` write each job as a new folder (never overwritten). Turns those five on; needs `REA_GHIDRA_HEADLESS=on`. |
| `REA_VM_NAME` | Name of the VirtualBox VM that dynamic analysis runs in (Phase 12; off when unset). 1-64 letters, digits, `.`, `_`, `-`. Build it as in `docs/vm-setup.md`; `rea-mcp-doctor --vm` checks it. |
| `REA_VM_SNAPSHOT` | The snapshot restored before every session (default `rea-clean`). |
| `REA_VBOXMANAGE` | Absolute path of `VBoxManage` if it is not on `PATH` or in the installer's default folder. |
| `REA_YARA_RULES` | Absolute path of a folder of your own YARA rules (`.yar`, `.yara`); turns on `yara_scan`. None are shipped. A folder with more than 5,000 rule files or 50 MB of them is refused. |
| `REA_LEDGER_DIR` | Persist ledgers here. Journals are bound to the workspace (BLAKE3 of the normalized roots). Two servers may share the folder: a write by the one that is behind is refused once and works when repeated. |
| `REA_SESSION_ID` | Stable session id (default `default` when `REA_LEDGER_DIR` is set, else random per process). |
| `REA_LEDGER_ALLOW_WORKSPACE_MISMATCH=1` | Load a journal written for a different workspace. |
| `REA_KNOWLEDGE_DIR` | Folder of Markdown repositories, inside `REA_ALLOWED_ROOTS`, mounted under `rea://cases/`. Only `.md` files are indexed. |
| `REA_REDACT_ARTIFACTS=on` | Mask secrets found in the target (default: tag only). |
| `REA_AUDIT_LOG` | Tamper-evident audit log path. `rea-mcp-doctor` verifies its hash chain. A log that got shorter while the server runs stops privileged calls until a restart. |
| `REA_PRIVILEGED_OVERRIDE=enable-dangerous-ops` | First of the switches that unlock the privileged tier (off by default; any other value keeps it off). |
| `REA_PRIVILEGED_ALLOW` | Comma-separated privileged capabilities to enable (for example `patch_bytes,save_database`). Unknown or non-privileged names stop startup. |
| `REA_PRIVILEGED_KEYFILE` | Optional kill switch: if set, the file must exist and be non-empty at every privileged call; delete it to revoke access. |
| `REA_AUTO_GRANT_MUTATE=1` | Approve database edits without asking the user (unattended use only). |

Bad settings stop startup with a message on stderr; unrecognized `REA_*` names produce a warning.

## The four tools

| Tool | Tier | Capabilities | Approval |
|---|---|---|---|
| `rea_capabilities` | n/a | Lists every capability, its tier and whether it is enabled now; call it first. With `{"capability": "decompile"}` it returns that one's tool and full argument schema. The tool descriptions a client loads carry the names of capabilities and arguments, not their types and limits; a refused call brings the schema of its capability. | none |
| `rea_query` | read-only (43) | `decompile`, `disasm`, `xrefs_to`, `xrefs_from`, `callees`, `basic_blocks`, `stack_frame`, `function_info`, `callgraph`, `read_struct`, `signature_match`, `list_*`, `search_functions`, `find_regex`, `find_bytes`, `get_bytes`, triage (`file_identify`, `pe_elf_info`, `entropy_map`, `capa_scan`, `floss_strings`, `yara_scan`), managed targets (`dotnet_types`, `apk_info`), dynamic analysis (`debug_registers`, `debug_memory`, `debug_stack`, `debug_modules`, `debug_trace`; need `REA_VM_NAME` and a running debug session), `scan_hotspots`, `source_outline`, `source_read`, `knowledge_search`, `ledger_list`, `ledger_get`, `ledger_summary` | none |
| `rea_mutate` | mutate-safe (27) | Evidence ledger: `ledger_record_fact`, `ledger_record_hypothesis`, `ledger_promote`, `ledger_refute`, `ledger_declare_gap`, `ledger_close_gap`, `import_sarif`. Database edits: `rename_symbol`, `rename_variable`, `set_comment`, `set_type`, `set_function_prototype`, `set_variable_type`, `declare_type`, `add_bookmark`, `define_function`, `define_code`, `undefine`, `declare_stack_var`, `delete_stack_var`, `open_database`, `close_database`. Managed targets (write a new job folder on disk, not a database; need `REA_EXTRACT_DIR`): `app_extract`, `dotnet_decompile`, `jvm_decompile`, `apk_resources`, `wasm_text` | ledger: none; database edits: user, once per session |
| `rea_privileged` | privileged (6) | `script_eval` (rootless Podman sandbox); `patch_bytes`, `patch_asm`, `save_database` (headless Ghidra: the sandbox's copy, saved as a new file); `debugger_control` and `write_memory` (the debugger VM, Phase 12: they run the target only inside the sealed VM; need `REA_VM_NAME`) | hard-disabled until the operator enables each one |

### What actually works today (Ghidra only)

The tiers above list every capability the protocol knows. This table is what `rea_capabilities` reports on the
supported setup: the sandbox (`REA_GHIDRA_HEADLESS=on`: headless Ghidra and triage, see "Headless Ghidra" and
"Triage") and GhidraMCP 2.0, plus the built-in evidence engine. The sandbox alone, with the Ghidra GUI closed,
enables the same set. A test (`tests/test_capability_table.py`) keeps it in step with the code.
Facts about more than one binary: `ledger_record_fact` takes an optional `binaries` list (up to 8 entries, each a file
`name` and the lower-case 64-character `sha256` of its bytes), so one fact can say that `app.exe` and `plugin.dll` agree.
The list is the analyst's own label, like an address range: the server does not hold the files and does not check the
hashes, and a fact still needs a verified fragment, receipt or import. A fragment proof from `source_read` of a file
also keeps where its text came from (the path below the allowed root, the BLAKE3 of the whole file as read, and the
lines), so a report can later tell whether that file has changed. Both are left out of the stored journal when empty, so
a journal written by an earlier version still loads and verifies; an earlier version cannot load a journal that has them.

Totals: **59 enabled, 3 disabled until allow-listed, 1 off by default, 1 off until rules are set, 5 off until an extract folder is set, 7 off until a VM is set.**
The IDA Pro / IDA Free adapters are frozen (kept in the code, not tested or documented as working); nothing in
this table needs them.

- **enabled**: `rea_capabilities` lists it as enabled. Database edits still ask you once per session.
- **disabled until allow-listed**: implemented by headless Ghidra, hard-disabled until the operator sets
  `REA_PRIVILEGED_OVERRIDE` and names it in `REA_PRIVILEGED_ALLOW`; every attempt is audited.
- **off by default**: implemented, but hard-disabled until the operator turns it on (see `script_eval` below).
- **off until rules are set**: `yara_scan` needs a folder of the operator's own YARA rules in `REA_YARA_RULES`;
  none are shipped.
- **off until an extract folder is set**: the five managed-target writers need `REA_EXTRACT_DIR`, a folder
  inside `REA_ALLOWED_ROOTS` that the operator names.
- **off until a VM is set**: dynamic analysis needs `REA_VM_NAME`, the sealed VirtualBox VM described in
  `docs/vm-setup.md`, and a VM that `rea-mcp-doctor --vm` passes. The two privileged ones (`write_memory`,
  `debugger_control`) also need the operator's allow-list, like every privileged capability.

| Capability | Tier | Status |
|---|---|---|
| `decompile` | read-only | enabled |
| `disasm` | read-only | enabled |
| `xrefs_to` | read-only | enabled |
| `xrefs_from` | read-only | enabled |
| `function_info` | read-only | enabled |
| `list_functions` | read-only | enabled |
| `list_globals` | read-only | enabled |
| `list_segments` | read-only | enabled |
| `list_imports` | read-only | enabled |
| `list_exports` | read-only | enabled |
| `list_strings` | read-only | enabled |
| `list_namespaces` | read-only | enabled |
| `search_functions` | read-only | enabled |
| `ledger_list` | read-only | enabled |
| `ledger_get` | read-only | enabled |
| `ledger_summary` | read-only | enabled |
| `scan_hotspots` | read-only | enabled |
| `source_outline` | read-only | enabled |
| `source_read` | read-only | enabled |
| `knowledge_search` | read-only | enabled |
| `list_databases` | read-only | enabled |
| `callees` | read-only | enabled |
| `basic_blocks` | read-only | enabled |
| `stack_frame` | read-only | enabled |
| `find_regex` | read-only | enabled |
| `find_bytes` | read-only | enabled |
| `get_bytes` | read-only | enabled |
| `callgraph` | read-only | enabled |
| `read_struct` | read-only | enabled |
| `signature_match` | read-only | enabled |
| `file_identify` | read-only | enabled |
| `pe_elf_info` | read-only | enabled |
| `entropy_map` | read-only | enabled |
| `capa_scan` | read-only | enabled |
| `floss_strings` | read-only | enabled |
| `yara_scan` | read-only | off until rules are set |
| `dotnet_types` | read-only | enabled |
| `apk_info` | read-only | enabled |
| `debug_registers` | read-only | off until a VM is set |
| `debug_memory` | read-only | off until a VM is set |
| `debug_stack` | read-only | off until a VM is set |
| `debug_modules` | read-only | off until a VM is set |
| `debug_trace` | read-only | off until a VM is set |
| `rename_symbol` | mutate-safe | enabled |
| `rename_variable` | mutate-safe | enabled |
| `set_comment` | mutate-safe | enabled |
| `set_function_prototype` | mutate-safe | enabled |
| `set_variable_type` | mutate-safe | enabled |
| `ledger_record_fact` | mutate-safe | enabled |
| `ledger_record_hypothesis` | mutate-safe | enabled |
| `ledger_promote` | mutate-safe | enabled |
| `ledger_refute` | mutate-safe | enabled |
| `ledger_declare_gap` | mutate-safe | enabled |
| `ledger_close_gap` | mutate-safe | enabled |
| `import_sarif` | mutate-safe | enabled |
| `open_database` | mutate-safe | enabled |
| `close_database` | mutate-safe | enabled |
| `set_type` | mutate-safe | enabled |
| `declare_type` | mutate-safe | enabled |
| `add_bookmark` | mutate-safe | enabled |
| `app_extract` | mutate-safe | off until an extract folder is set |
| `dotnet_decompile` | mutate-safe | off until an extract folder is set |
| `jvm_decompile` | mutate-safe | off until an extract folder is set |
| `apk_resources` | mutate-safe | off until an extract folder is set |
| `wasm_text` | mutate-safe | off until an extract folder is set |
| `define_function` | mutate-safe | enabled |
| `define_code` | mutate-safe | enabled |
| `undefine` | mutate-safe | enabled |
| `declare_stack_var` | mutate-safe | enabled |
| `delete_stack_var` | mutate-safe | enabled |
| `patch_bytes` | privileged | disabled until allow-listed |
| `patch_asm` | privileged | disabled until allow-listed |
| `write_memory` | privileged | off until a VM is set |
| `save_database` | privileged | disabled until allow-listed |
| `debugger_control` | privileged | off until a VM is set |
| `script_eval` | privileged | off by default |

`script_eval` runs only in the rootless Podman sandbox (no network, read-only input), and only after the operator
sets both `REA_PRIVILEGED_OVERRIDE` and `REA_PRIVILEGED_ALLOW=script_eval`. Run `rea-mcp-doctor --sandbox` first.

### Headless Ghidra

With `REA_GHIDRA_HEADLESS=on`, `open_database` starts Ghidra 12.1.4 in a rootless Podman container, one container
per call, and every later call on that database goes to it. The server process never opens the target itself.

- **Isolation.** `--network=none`, read-only root, all capabilities dropped, no-new-privileges, user 65534, memory
  3 GiB, 2 CPUs, 512 processes. The target is mounted read-only; the Ghidra project lives on a `noexec` tmpfs inside
  the container, so the container has no writable host folder. The JSON-line pipe on stdin/stdout is the only
  channel.
- **Edits** (renames, types, comments, structure) change that project only and are gone after `close_database`.
- **Patching** (`patch_bytes`, `patch_asm`) changes the project's copy of the program. `save_database` exports it
  in the original file format, streams it back over the pipe and writes it to `REA_GHIDRA_OUTPUT_DIR` as a new file
  (`<name>.<database>.patched-<n>.bin`, never overwritten). The original's SHA-256 is checked after every edit; if it
  ever changes, the database is closed.
- **Batch.** Give `open_database` a folder: its files (at most `REA_BATCH_MAX_FILES`, `REA_BATCH_MAX_MB` in all)
  are imported into one project, the EXE first, and imports are linked to the DLLs of the same name. Hidden
  entries, links and sub-folders are skipped and listed. Each program gets its own database id.

Build the image (`localhost/rea-sandbox:1`) once: no admin, nothing downloaded during the build. Put its sixteen
inputs in one folder; the build checks each against the size and SHA-256 pinned in `src/rea_mcp/ghidra_image.py`
first. They are `ghidra_12.1.4.zip` (the NSA release), `OpenJDK21U-jdk_x64_linux_hotspot_21.0.13.1_2.tar.gz`
(Temurin 21), `die_3.21_portable_Ubuntu_20.04_amd64.tar.gz` and `Detect_It_Easy-4.0.0-x86_64.AppImage` (Detect It
Easy; the AppImage supplies only libraries), `capa-v10.0.0-linux.zip`, `floss-v3.2.0-linux.zip`, and the wheels
`lief-1.0.0-cp312-abi3-manylinux_2_28_x86_64.whl` and
`yara_python-4.5.4-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl`; and, for managed targets, Node.js
(`node-v26.15.0-linux-x64.tar.xz`), `prettier-3.10.3.tgz`, the .NET runtime
(`dotnet-runtime-10.0.16-linux-x64.tar.gz`), `ilspycmd.any.11.3.0.10298.nupkg`, `jadx-1.5.7.zip`,
`apktool_3.0.3.jar`, `wabt-1.0.42-linux-x64.tar.gz` and Debian's `libatomic1_14.2.0-19_amd64.deb` (Node needs it):

```powershell
podman machine start
python -P -m rea_mcp.ghidra_image build --inputs C:\path\to\sandbox-inputs
python -P -m rea_mcp.ghidra_image check
```

`rea-mcp-doctor` checks the image's labels whenever `REA_GHIDRA_HEADLESS=on`. The contract tests against real
Ghidra run on demand: `$env:REA_GHIDRA_CONTRACT = "1"; pytest -m ghidra` (with that variable set, a test that
cannot run fails instead of skipping).

### Triage

Six file checks that need no database, also in the sandbox (the same switch and image). Give each an `input_path`
(a file under `REA_ALLOWED_ROOTS`); results are paged.

| Capability | Tool | Returns |
|---|---|---|
| `file_identify` | Detect It Easy 3.21 | SHA-256, size, magic, and what DIE detects: packer, compiler, linker, protector |
| `pe_elf_info` | LIEF 1.0.0 | Header, sections (with entropy), imports, exports of a PE or ELF file |
| `entropy_map` | built in | Entropy per window (`window`, default 4,096 bytes; widened so a file has at most 4,096 windows) |
| `capa_scan` | capa 10.0.0 | Capabilities with their ATT&CK and MBC ids and match counts (library rules left out) |
| `floss_strings` | FLOSS 3.2.0 | Static, stack, tight and decoded strings (`kinds`, `min_length`) |
| `yara_scan` | yara-python 4.5.4 | Matches of your rules in `REA_YARA_RULES` |

Each call starts its own container with the headless locks (no network, read-only root, all capabilities dropped,
user 65534, 3 GiB, 2 CPUs) and is removed after its one answer. The file, the rules and the worker code are
mounted read-only and `noexec`. capa and FLOSS are one-file programs that unpack themselves before they run, so
they get one scratch tmpfs that allows running programs (`/run/tools`, 512 MiB, wiped with the container); `/tmp`
does not. The server only reads the file's size and date (and the names, sizes and dates in the rules folder): a
result is kept in memory for the next pages (at most 32 results, 256 MiB) and run again if the file or the rules
change; a cursor from before the change is refused. A reply holds at most 20,000 records; when a tool finds more,
the last record says `"kind": "truncated"` with how many there were. Strings are capped at 1,000 characters, and an
error a tool printed is quoted and marked untrusted. `signature_match` (headless Ghidra, on an open database) lists the functions Ghidra's
FunctionID recognised as library code.

### Managed targets

Apps that are not native code: Electron apps, .NET assemblies, Java archives, Android packages and WebAssembly
modules. Seven capabilities, in the same sandbox image. Give each an `input_path` under `REA_ALLOWED_ROOTS` (a file;
`app_extract` also takes a folder). The server never opens the input: the container does.

| Capability | Tier | Tool | Returns |
|---|---|---|---|
| `dotnet_types` | read-only | ILSpy `ilspycmd` | The types of an assembly: namespace, name, kind (class, interface, struct, delegate, enum) |
| `apk_info` | read-only | built in (reads the manifest) | Package, permissions, activities, services, receivers, providers |
| `app_extract` | mutate-safe | built in, Prettier 3 | An Electron app: `.asar` archives and folders unpacked, `.js` and `.json` formatted, source maps expanded |
| `dotnet_decompile` | mutate-safe | ILSpy `ilspycmd` | C# project of an assembly |
| `jvm_decompile` | mutate-safe | jadx | Java source of a `.jar`, `.apk` or `.dex` |
| `apk_resources` | mutate-safe | Apktool | Decoded manifest and resources, and smali |
| `wasm_text` | mutate-safe | WABT `wasm2wat` | The text form (`.wat`) of a module |

The five writers need `REA_EXTRACT_DIR` (a folder inside `REA_ALLOWED_ROOTS`, so `source_read` can open the
result) and ask the user once per session. Each call makes a new job folder
`<REA_EXTRACT_DIR>/<capability>-<UTC time>-<token>/` holding `files/` (the extracted text) and `manifest.json` (one
entry per line: path, size, SHA-256, and what was refused or cut). The answer is the job (`job`, `files_dir`, counts)
and up to `limit` manifest rows; a writer has no cursor, so run it again for another view. Read the files with
`source_outline` and `source_read`: `.js`, `.java`, `.cs`, `.smali`, `.xml`, `.wat`, `.json`, `.html`, `.yml` and
`.csproj` all open. Outlines and symbol reads cover files up to 2 MiB; a line range reads a file up to 32 MiB, and
one slice is cut at about 30,000 tokens (a minified file is a single line).

Limits are fixed, not settings: 20,000 files, 512 MiB in all, 32 MiB a file, 600 s a job; the container gets 4 GiB,
and its output goes to a 640 MiB tmpfs that is copied out as a stream and then deleted. Over a limit, the job ends
with a `truncated` record that says which one and keeps what it has. Everything is untrusted data from the target:
file names that would leave the job folder (`../x`, absolute paths, drive letters), links, and archive entries that lie
about their size are refused and listed, never written. The target's own code is never run: Prettier reads text, the
decompilers read bytes, and `/tmp` and `/out` do not allow running programs. A cancel stops and removes the container
and deletes the job folder.

WebAssembly has one mode, `wasm_text`. WABT 1.0.42 ships no `wasm-decompile`, so there is no C-like view of a module;
adding one means pinning another download.

### Progress and cancel

`open_database`, the triage and managed-target tools and `debugger_control` `start` report what they are doing while they
run (`notifications/progress`, for a client that asks, as Claude Code does): the stage at once, then every 10 seconds with
the time so far. The messages are fixed words and counts, never text from the target.

A cancel ends the work, not only the wait: the job's container is removed even if it was still being made (Podman is asked
again after 1 and after 3 more seconds, since it can finish making a container after its command was stopped), and a VM that was starting is powered off with an
empty drive. **Cancelling a call on an open headless database closes that database**, because its sandbox is stopped; edits
in it are lost, so save a patched copy first. An open database keeps its container on purpose, until
`close_database` or until the client leaves. If the server process is killed outright it cannot clean up: an open
database's container still ends, because its input closes, a one-shot container ends at its own Podman time limit, and the next `debugger_control` `start` restores the VM from its snapshot.

Every call is `{"args": {"capability": "...", ...}, "control": {...}}`, with optional top-level `database` and
`backend`. `control` carries `receipt_id`, `known_hashes` and `token_budget`; results report `meta.next_cursor`,
`meta.truncated` and `meta.result_complete`. Results are compact JSON text, and `structuredContent` holds the same object, whole (Claude Code shows its model only that part). Prompts:
`triage-binary`, `crypto-audit`, `protocol-reconstruction`, `vulnerability-surface-audit`, `evidence-review`,
`first-five-minutes`.
Resources: `rea://index`, `rea://prompts/{name}`, `rea://cases/{category}[/{path}]`, `rea://search/{query}`.

## Install as a plugin or plain server

As a plugin (Claude Code, Cursor, any host that reads Agent Plugins 1.0.0): drop this directory in as a plugin.
`mcp.json` launches it with `uvx --from ${PLUGIN_ROOT} rea-mcp`; `skills/rea-mcp/SKILL.md` teaches the model how
to use it. As a plain MCP server: `pip install .` (the package is named `rea-facade`, because `rea-mcp` on PyPI is
another project; if a `rea-mcp` is installed already, run `pip uninstall rea-mcp` first), then run `rea-mcp` (stdio),
or use the host config that
`rea-mcp-bootstrap` writes.

## Benchmark

`bench/` holds a benchmark of 30 stripped reverse-engineering tasks in 4 tiers and the harness that runs an
assistant on each task 3 times and scores it against answer keys kept outside this repo. Phase 8 records the
plain Claude Code shell baseline; later phases must hold against it. Setup and commands: `bench/README.md`.

## Develop

`pip install -e .[dev]`, then `pytest` (it includes `mypy --strict`-level checks over `src`, `tests` and
`scripts`, and a scan that fails on `Any`, placeholders and type-check suppressions).

For the exact, hash-checked dependency set that CI uses:

```
pip install --require-hashes -r requirements-dev.lock
pip install --no-deps -e .
```

Regenerate the lock after changing dependencies in `pyproject.toml`:
`uv pip compile pyproject.toml requirements-build.in --extra dev --universal --python-version 3.12 --generate-hashes -o requirements-dev.lock`.

CI (`.github/workflows/ci.yml`) runs `pytest` and `mypy` on Ubuntu and Windows with Python 3.12 and 3.13 on
every push and pull request. Actions are pinned by commit SHA and the workflow token is read-only. The version
lives in `pyproject.toml` (the server reads it from the installed package) and in `plugin.json`. Changes are in `CHANGELOG.md`.

### Releases

A pushed tag `v*` starts `.github/workflows/release.yml`. It checks the signature of the tag and the rules in
`scripts/check_release.py`, builds the wheel, tests that same wheel and keeps it with the run. A candidate (`v1.3.0rc1`) stops
there. A release goes on to PyPI by trusted publishing, without a stored token, and only when `bench/OWED.md` lists nothing under
"Owed". To check a tag yourself:

```
git -c gpg.ssh.allowedSignersFile=.github/allowed_signers tag -v v1.3.0rc1
```

The list of signers comes with the repository, so compare the key in it with one you got another way if that matters to you.

`tests/test_phase15_fuzz.py` feeds random and hostile input to the router, the models and every parser. `pytest` runs it
with the same 50 inputs per test each time; `python scripts/fuzz.py --seconds 300` (its own CI job) tries new ones and
prints the command that repeats a failure.
