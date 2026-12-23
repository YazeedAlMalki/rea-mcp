# Threat model, Phase 15.2 (2026-12-23)

This looks at the design: what could go wrong at each boundary, what stops it today and what is missing. Bugs found in the code
are in [AUDIT.md](AUDIT.md). Line numbers are those of the commit that added this file.

## The system and what it protects

rea-mcp lets an AI model study programs that may be malicious. It runs on one person's computer, as that person, started by
their MCP client. It opens no port and has no accounts. If it fails, the worst case is that the program being studied takes
over the computer.

Assets, most important first:

1. The user's computer and account: files, sign-ins, other programs.
2. Secrets in the environment and files outside the allowed folders.
3. The evidence ledger and the audit log: they are worth something only if they can be trusted.
4. The originals under study, which must not change.
5. The project's releases, which other people will install.
6. Availability: a target should not be able to stop the work.

## Data flow and trust boundaries

```mermaid
flowchart LR
  user([User]) --> client[MCP client and model]
  attacker([Author of the target]) -.-> target[(Target files)]
  publishers([Publishers of tools and corpus]) -.-> inputs[(Downloaded inputs)]
  subgraph host [Host, as the user]
    client -- "B1: stdio" --> server[rea-mcp server]
    server --> ledger[(Ledger and audit log)]
    server -- "B6: loopback HTTP" --> bridge[Ghidra or IDA bridge]
    inputs -- "B4: size and SHA-256" --> setup[bootstrap and image build]
  end
  subgraph container [Rootless container, no network]
    worker[Ghidra, triage, managed and script workers]
  end
  subgraph vm [Sealed VirtualBox VM, no network]
    agent[Guest agent, cdb, Frida, running target]
  end
  target -- read-only mount --> worker
  target -- read-only disc --> agent
  server -- "B2: pipe" --> worker
  server -- "B3: serial pipe" --> agent
  repo[(Public repository)] -- "B5: release pipeline" --> others([Other users])
```

| Boundary | What enforces it today |
|---|---|
| B1 client to server | Strict models, tiers, consent, allowed folders (`core/router.py`, `core/security.py`) |
| B2 server to container | `sandbox_locks` (`adapters/ghidra_headless.py:252`), strict replies (`:465`), `core/extract.py:58` |
| B3 server to VM | The seal (`adapters/vm.py:188`), snapshot restore (`:312`), strict replies (`adapters/vm_protocol.py:117`) |
| B4 downloaded inputs | Pinned hashes (`ghidra_image.py:164`, `adapters/vm_inputs.py`), pinned commits (`bootstrap.py`) |
| B5 release pipeline | `release.yml`: signed tag, `check_release.py`, read-only token, pinned actions; an identity only in the publish job |
| B6 server to bridge | Loopback only (`core/security.py:660`), no redirects or proxies, size cap (`adapters/base.py:124`) |

## Actors

- **The author of a target.** The main attacker: controls every byte of the file, its names, its strings and what it does when run.
- **The model.** Not hostile, but it reads the attacker's text and can be talked into calling tools.
- **A publisher** of a dependency, tool, base image or reference repository, or someone who took over their account.
- **Another program of the same user.** Can already do what the user can.
- **The operator.** Trusted: chooses the settings. Can make mistakes.
- **A contributor** who sends a pull request to the public repository.

## Threats, ranked

Letters: S spoofing, T tampering, R repudiation, I information disclosure, D denial of service, E elevation of privilege.

| # | Threat | Risk | Control today | Gap | Proposed | Left over |
|---|---|---|---|---|---|---|
| 1 | E: files in the start folder run as the user | High, now Low | `-P`; one program lookup (`core/programs.py:20`) | Configurations written earlier | Doctor check (built, `doctor.py:518`) | An installation where the doctor is never run |
| 2 | E: text in a target talks the model into an action | Medium | Privileged tier off by default, consent for edits, both outside the model's control (`core/security.py:515`) | A user who approves without reading; other tools of the client | Instructions call target text data (built); show the exact action when asking | Real; no server can remove it |
| 3 | T: a changed release or workflow reaches other users | Medium | Pinned actions, locked hashes, signed tag, no stored token, the tested wheel is the published one (15.5) | Who can push can also change the workflow and the signer list of the commit they tag | A required approval on the `pypi` environment, set when PyPI is set up (15.8) | GitHub or PyPI itself |
| 4 | E: escape from the container | Medium | Rootless, no network, no capabilities, uid 65534, read-only | Shares a kernel (on Windows, that of the WSL machine) | Keep Podman and WSL up to date | A kernel bug |
| 5 | E: escape from the VM while the target runs | Medium | No network, shares, clipboard or USB; snapshot restored for each start | VirtualBox bugs | Keep VirtualBox up to date; run only what needs running | An unknown VirtualBox bug |
| 6 | T: a taken-over worker writes harmful files on the host | Low | Names checked, no links, size and count limits, a new owner-only folder for each job | The user opens an extracted file by hand | State in the guide that extracted files are hostile | Real |
| 7 | T: ledger or audit log changed or broken | Low | Hash chain, file lock (`core/fsafe.py:304`), doctor check | No key: whoever can write the file can write a new chain | Keep the ledger's head hash elsewhere (`rea-mcp-report` prints it) | A program of the same user |
| 8 | T: a tool, base image or corpus file was replaced upstream | Low | SHA-256, digests and commits | The `script_eval` image is named by tag | Pin its digest | A publisher who was already hostile when pinned |
| 9 | I: secrets or host paths reach the model | Low | Values of secret-named environment variables always masked; child processes get a short list of variables | Paths written in JSON are not masked | Decide for each field | The account name |
| 10 | S: a local program poses as the Ghidra bridge | Low | Loopback only; replies are data | The bridges have no sign-in | None: they are other people's programs | False analysis results |
| 11 | D: a target exhausts memory, disk or time | Low | Limits, deadlines, cancel; parsers fuzzed | Podman's limits cover the containers, not the server's own source reader, which has size caps | None needed | A slow call |
| 12 | R: a privileged action leaves no trace | Low | The record is written before the action; without it the action is refused | Read-only calls are not logged | None: they change nothing | None |

## The five that matter, and what to build

1. **Start folder (1).** Built. Installed configurations have to be changed once.
2. **Prompt injection (2).** Keep the privileged tier off unless it is needed. Never turn on `REA_AUTO_GRANT_MUTATE` for hostile targets.
3. **Release pipeline (3).** Built and reviewed in task 15.5. Tag rules and the `pypi` environment are left for 15.8.
4. **Sandbox escapes (4, 5).** Updates of Podman, WSL and VirtualBox; the snapshot stays the only state the VM starts from.
5. **Extracted files (6).** They sit in their own folder; read them with the tools and do not open them by double-click.

## Accepted risks

- A program already running as the user can read and change everything here, the logs included.
- The IDA and Ghidra bridges have no sign-in.
- The hash chains show accidents and simple edits; they do not stop someone with write access who recomputes them.
- Reference text is reviewed by commit, not line by line, and is marked untrusted.

## Assumptions

- The client passes consent questions to the person and does not answer them itself.
- One person uses the computer's account.
- The operator's settings and the folders on `PATH` are trusted.
- The VM was built as `docs/vm-setup.md` says. It was not started for this review.

→ Recommended next: protect the `v*` tags and the `pypi` environment (threat 3) before PyPI is connected.
