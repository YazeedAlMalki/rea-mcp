# Security audit, Phase 15.2 (2026-12-23)

**In short:** two serious problems were found and fixed: the server could run a program or a Python file lying in the
folder it was started in. Five smaller ones were fixed too. No high finding is open; two low ones are listed below. No secret
was ever committed. The release workflow was added and reviewed in task 15.5 (findings 10 to 12). Existing installations need one change, described under finding 1.

Reviewed: `src`, `guest_agent`, `scripts`, `sandbox/ghidra/Containerfile` and `.github/workflows` on branch `phase-15`
(from commit `b330547`). The reviewer is the assistant that wrote much of the code, not an independent party. The design is in
[THREAT-MODEL.md](THREAT-MODEL.md); every fix has a test in `tests/test_phase15_security.py` that failed before it.

## Attack surface

A local program. An MCP client starts it as the user and talks to it over standard input and output; it opens no port.

| Way in | Who controls it | Goes to |
|---|---|---|
| Tool calls and `rea://` addresses | The model, which reads hostile text and can be talked into things | Router, tiers, paths, ledger |
| Target files and source trees | An attacker | Sandboxes; the source reader and scanner run in the server process |
| Answers of the sandbox workers and the VM agent | An attacker who took over the sandbox or the VM | Strict parsers, files written on the host |
| Answers of local bridges (GhidraMCP, IDA) | The bridge, or a local program using its port | HTTP client |
| The folder the client starts the server in | An attacker, when it is an unpacked target or a cloned repository | Program and module lookup |
| Reference repositories, image and VM inputs | Their publishers | `rea-mcp-bootstrap`, the image build, the VM tools disc |
| Settings and `mcp.host.json` | The operator (trusted) | Everything |

## Findings

### 1. [HIGH, fixed] Python files in the start folder ran as the user

- **Location:** `src/rea_mcp/bootstrap.py`, `build_host_server` (the entry written to `mcp.host.json`)
- **Class:** untrusted search path (CWE-426). **Confidence:** confirmed by running it.
- **Evidence:** the entry was `args=("-m", "rea_mcp")`. `python -m` puts the current folder first on the module search path.
- **Exploit path:** 1. A target is unpacked, or a repository is cloned, with a file named `json.py` in it. 2. The user opens
  their MCP client in that folder; the client starts the server there. 3. The server's first `import json` runs the file.
- **Impact:** code of the attacker's choice as the user, outside every sandbox, before a tool is called.
- **Fix:** the entry is now `-P -m rea_mcp`; `-P` leaves the current folder out. The installed `rea-mcp` command, which
  `mcp.json` uses, was never affected.
- **Residual risk:** a `mcp.host.json`, or a client configuration copied from it, that was written earlier keeps the old
  entry until it is changed: put `"-P"` before `"-m"` in `args`. `rea-mcp-doctor --host-config` now fails until that is done.

### 2. [HIGH, fixed] On Windows, programs in the start folder ran as the user

- **Location:** nine lookups of `podman`, `git`, `VBoxManage` and `powershell` in `adapters/`, `bootstrap.py`, `doctor.py`
  and `ghidra_image.py`
- **Class:** untrusted search path (CWE-426). **Confidence:** confirmed: harmless stand-ins for `podman.exe` and
  `powershell.exe` in the start folder ran.
- **Evidence:** `shutil.which("podman")` answered `.\podman.EXE`; the disc helper was started as plain `powershell.exe`.
  Windows looks in the current folder first for both.
- **Exploit path:** as in finding 1, with a `podman.exe` in the folder; it runs when a backend checks its sandbox.
- **Impact:** as in finding 1. Clients that set `NoDefaultCurrentDirectoryInExePath` were protected; others were not.
- **Fix:** one lookup, `core/programs.py`, takes programs only from the absolute folders of `PATH`, and starts PowerShell by its
  full path. A test fails if `shutil.which` is used elsewhere in `src/rea_mcp`.
- **Residual risk:** someone who can write to a folder on `PATH` can still replace a program. That is true of every program.

### 3. [MEDIUM, fixed] Two servers on one episode made its ledger unreadable

- **Location:** `evidence/ledger.py`, `Journal.append`. **Class:** race condition (CWE-362). **Confidence:** confirmed.
- **Evidence:** each server kept its own copy of the chain and appended without looking at the file.
- **Path:** two windows of one client use the default session and episode `main`; both record something. No attacker needed.
- **Impact:** the next load refused the whole journal ("journal chain is broken"), so the recorded evidence was out of reach.
- **Fix:** an append takes a file lock and compares the file's last hash first. A server that is behind writes nothing, says
  so, and reads the file again; the repeated call works.
- **Residual risk:** a server sees the other one's entries only after such a refusal or a restart.

### 4. [MEDIUM, fixed] Two servers on one audit log broke its hash chain

- **Location:** `core/security.py`, `AuditLog`. **Class:** race condition (CWE-362). **Confidence:** confirmed.
- **Impact:** an honest log looked tampered with, so the check could not be relied on.
- **Fix:** each record follows the file's last one, under the same lock; three processes writing at once are tested. A log that got
  shorter while the server runs stops privileged calls.

### 5. [LOW, fixed] Nothing ever verified the audit log

- **Location:** `core/security.py`, `verify_chain` was called only by tests. A damaged last record ended the server's start
  with a raw error.
- **Fix:** `rea-mcp-doctor` verifies the chain, and the server names the setting and the reason.

### 6. [LOW, fixed] A home folder with a space in its name was masked only in part

- **Location:** `core/security.py`, `HostRedactor`. `C:\Users\First Last\x` came out as `[REDACTED:host_path] Last\x`.
- **Fix:** the home folder from the environment is masked as a whole.

### 7. [LOW, fixed] The server did not tell the model that target text is data

- **Location:** `server.py`, `INSTRUCTIONS`. Only the optional skill file said so.
- **Fix:** one sentence in the instructions every client receives. It lowers the risk of prompt injection and does not remove it.

### 8. [LOW, open] The `script_eval` image is named by tag, not by digest

- **Location:** `adapters/podman_runner.py`, `DEFAULT_IMAGE` (`python:3.12-slim`)
- **Exposure:** `rea-mcp-bootstrap` pulls whatever the registry serves under that tag. The container still has no network, no
  capabilities and no writable host folder, and `script_eval` is off by default. No exploit path is known.
- **Why open:** a digest makes every existing installation download the image again, which is the owner's decision.

### 9. [LOW, open] Host paths inside JSON text are not masked

- **Location:** `core/security.py`, `_USER_PATH_WIN`. In JSON a path is written with doubled backslashes, which it does not match.
- **Exposure:** the model can see the user's account name, for example in where a patched copy was saved.
- **Why open:** masking it would also hide the paths the user needs. It needs a decision for each field, not a wider pattern.

### 10. [LOW, fixed] Test code could have changed the wheel before it was published

Added in task 15.5 with the review of `.github/workflows/release.yml`, `ci.yml` and `scripts/check_release.py`.

- **Location:** `.github/workflows/release.yml`, job `build`, in the first draft (never pushed). **Confidence:** likely, from reading.
- **Evidence:** the wheel lay in `dist/` while `pytest` and `mypy` ran, and was uploaded after them.
- **Exploit path:** a test dependency that was taken over rewrites `dist/*.whl` during the tests; the publish job uploads it.
  The hashes in `requirements-dev.lock` make that hard: the bad version would have to be locked first.
- **Fix:** the wheel is uploaded before the tests, and an uploaded artifact cannot be changed. A failed test still stops the
  publish job. **Residual risk:** the locked packages are installed before the wheel is built.

### 11. [LOW, open] GitHub does not protect release tags or the `pypi` environment yet

- **Location:** repository settings, read on 2026-12-23: no rulesets, no environments. **Confidence:** confirmed.
- **Exposure:** the workflow and the signer list come from the tagged commit, so the signature stops a wrong tag and a mix-up, not
  someone who took over an account that can push. Nothing can be published today: PyPI does not know this repository.
- **Fix, before PyPI is connected (15.8):** create the environment `pypi` with a required approval and only `v*` tags, and a rule
  that `v*` tags cannot be changed or deleted. If the first release ran without that, GitHub would create the environment open.

### 12. [INFO, open] There is no private way to report a security problem

The repository is public and has no `SECURITY.md`; private vulnerability reporting was not checked. Decide before the release.

## Secrets

gitleaks 8.30.1 (SHA-256 checked) read the full history of all branches (161 commits; the 4 merges hold no change of their own) and the current files. It found one string, six times in
each: a made-up AWS key that the redaction tests use. `.gitleaksignore` names each place. With it, both scans find nothing:
[secrets-scan.log](secrets-scan.log). The benchmark's own leak check (158 checks) also finds no private value in the repository.

## Dependencies

The 48 locked packages were looked up in OSV on 2026-12-23: none has a known vulnerability. Every one is pinned with hashes.

## Checked, no finding

- **Access control:** a request cannot name another tier; privileged calls need the override, the allow-list, the key file if
  set, and a durable audit record first; database edits need consent, and no answer means no.
- **Injection:** no shell anywhere, argument lists only; debugger commands and the Frida script take checked numbers only;
  resource paths are looked up in an index, never joined to a folder.
- **Files:** links and junctions refused, names from the sandbox checked, nothing overwritten, output owner-only.
- **Network:** loopback addresses only, no redirects, no proxy settings, answers capped in size.
- **Containers:** no network, read-only, no capabilities, uid 65534, limits, never a pull, rootless and local only.
- **VM:** the seal is checked before every privileged action, the snapshot restored for each start, the target's hash compared
  inside, the disc removed before the target runs; replies are strictly typed and capped.
- **Parsers:** fuzzed in task 15.1. **Unsafe loading:** no `pickle`, `eval` or YAML.
- **CI and releases:** read-only token, actions pinned by commit, no secrets, no `pull_request_target`. Only the publish job can ask
  for an identity, and it runs one script of ours, isolated. A tag name reaches commands only as a quoted variable. A tag that is
  unsigned, signed by another key, moved or renamed stops the build; tests run that step with throw-away keys.

## Limits

- Podman, WSL, VirtualBox, Ghidra, the JVM, cdb and Frida were taken as they are; an escape from one of them is outside this audit.
- The VM was not started: the Windows hypervisor is on. The VM code was read, and its tests run against a stand-in.
- The IDA adapters are frozen; only the client code they share with Ghidra was read.
- The release pipeline was read, and its signature step run locally. It has not run on GitHub yet: that needs the first tag.
- By hand: look at the client configuration on each computer for finding 1.

## Do this first

1. Put `"-P"` before `"-m"` in the configurations written before this version (finding 1).
2. Protect the tags and the `pypi` environment before PyPI is connected (finding 11).
3. Decide on the image digest (finding 8).

→ Recommended next: update the installed configuration; then `/securitymaxxing:ship-check` before the release.
