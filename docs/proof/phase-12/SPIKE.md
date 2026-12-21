# Phase 12, Task 12.0: spike findings (measured; waiting for sign-off on 12.1)

Review PR (A1, step 0): https://github.com/YazeedAlMalki/rea-mcp/pull/4 (draft, base `phase-11`, never merged).
Date: 2026-12-17. Machine: ym-dell, Windows 11 Home build 26300.

**Status (2026-12-21): all nine points measured (point 3: LDPlayer not tried); waiting for Yazeed's "go" on 12.1.** VirtualBox 7.2.24 is installed
(silent install, one admin prompt approved by Yazeed; installer hash and Oracle signature checked first). The guest
`rea-vm` (Windows 11 Enterprise evaluation) is installed and the snapshot `rea-clean` exists. **Main findings:**
(1) VirtualBox on top of Windows' own hypervisor froze the guest within minutes; it is stable with the hypervisor and
Virtualization-based Security turned off, which Yazeed approved (see "The guest freezes", with the undo steps); that
stops WSL2 and Podman until they are switched back on. (2) The evaluation licence is expired, `slmgr /rearm` does not
fix it, and the guest powers itself off after exactly one hour. (3) Serial: lines up to 2 KiB and 1 KiB acknowledged
chunks work; a single 4 KiB write is lost. (4) Offline Python, Frida and `cdb` all work in the guest with no network
(point 7), once the wheel set is resolved properly. Not tried: LDPlayer beside the VM (point 3).

## Step 1: baseline (G2)

| Check | Result |
|---|---|
| `python -m pytest --co -q` on `phase-12` (= `phase-11-provisional` + docs) | 1218 collected, 8 deselected (1226 total) |
| `python -m mypy src tests scripts bench` | Success: no issues found in 125 source files |
| Last full run (Phase 11 head, `21448d4`) | 1175 passed, 43 skipped, 8 deselected. Not re-run now: no code has changed since. |

## The nine measurements

| # | Point | Status | Result |
|---|---|---|---|
| 1 | Boot and snapshot-restore time | **done** | Restore of `rea-clean`: 0.3 s. `startvm` returned in 7.4 s; the desktop was up within 150 s of starting (checked at 150 s, not timed finer). Installing Windows took about 70 minutes of wall time plus a stall, see "Guest build". |
| 2 | Serial link: round trip, 1 MB reply, 10-minute idle | **done (stand-in probe)** | With a stand-in PowerShell probe (no guest agent yet): 20 of 20 round trips ok, 3.5 / 6.6 / 239.7 ms (min / median / max). 1 MiB as 1,024 acknowledged 1 KiB chunks: all 1,024 hashes correct, 10 s (106 KiB/s). After a 10-minute idle, a `PING` was still answered. A single 1 MiB or 4 KiB write is **lost** (the guest's serial buffer is about 4 KiB): chunks must stay at 1 KiB, each acknowledged. See "Serial link and disc in the guest". |
| 3 | VirtualBox beside the Windows hypervisor; Podman and LDPlayer still work | **conflict found** | **They do not coexist well.** With the Windows hypervisor on, VirtualBox runs on the Windows Hypervisor Platform fallback and the guest freezes within minutes (Podman itself ran fine beside the running VM: `podman machine start` 12 s, `podman run --network none python:3.12-slim` ok). With the hypervisor and Virtualization-based Security off, VirtualBox uses VT-x and the guest is stable, but WSL2 and Podman cannot run at all until they are switched back on and the laptop is restarted. LDPlayer not tried. See "The guest freezes". |
| 4 | Disk used by the VM and one snapshot | **done** | Base disk 17,394 MB of the 80 GB it may grow to; the snapshot's difference disk was 2 MB straight after taking it. C: had 250 GB free (the 97.7 GB figure above was stale; the machine has D: 333 GB and E: 415 GB free too). |
| 5 | Disc route: IMAPI2 ISO from a 50 MB file; attach to the VM off and running | **done** | Host half below. In VirtualBox: `storageattach` with the VM off took 0.6 s, on a running VM 0.09 s; detach on a running VM 0.08 s with no `--forceunmount` needed. The guest saw the disc as `D:` holding `target.bin`, and ran it with `-ExecutionPolicy Bypass` as a script block read from the disc (this also covers point 6 in the guest). Folder mode (`spike/make_disc_folder_probe.ps1`, label `REA_TOOLS`): a 1,984 MB folder of 15 files built in 4.1 s; attached live in 0.86 s; the guest showed `CD Drive (D:) REA_TOOLS` with all 15 items. |
| 6 | A packaged `.ps1` runs with a process-scoped policy | **done** | See below. |
| 7 | Offline install of Python and Frida (`--no-index --require-hashes`); `cdb` runs | **done** | In the guest with no network: Python 3.12.10 installed from its full installer (71.5 s, per user, no UAC), Frida 17.32.1 installed with `--no-index --require-hashes` (29.9 s) and spawned, attached to and injected into a process; `cdb` 10.0.29708.1000 ran a program to its end and attached to a live one. One plan correction: the wheel set needs a resolver (`websockets<14`). See "Point 7". |
| 8 | Evaluation period and rearm | **problem found, not fixed** | The first desktop already says "Windows License is expired". `slmgr /rearm` used one rearm and changed nothing. A clock set 100 days back did not change the guest date. **The guest powers itself off after exactly one hour** (VM log: `POWERING_OFF` at uptime 01:00:45, 12:34 to 1:35 AM; my watcher only tapped Shift). Fine for short sessions that start from `rea-clean`; a session must finish in well under an hour. See "Evaluation licence attempts". |
| 9 | Exact `showvminfo --machinereadable` field formats | **done** | Recorded in `docs/proof/phase-12/spike/showvminfo-rea-vm.txt`: `nic1="none"`..`nic8="none"`, `uart1="0x03f8,4"`, `uartmode1="server,\\.\pipe\rea-vm"`, `uart2`..`uart4="off"`, `clipboard="disabled"`, `draganddrop="disabled"`, `usb="off"`, `vrde="off"`, DVD drive `"SATA-1-0"="emptydrive"`. No `SharedFolderName*` lines when there are none. |

## Serial link and disc in the guest (2026-12-20, evening)

Stand-in probes, not product code: `spike/serial_probe.ps1` (runs in the guest, read from the disc; speaks PING/BULK/QUIT on COM1), `spike/serial_client.ps1` and `spike/serial_chunks.ps1` (host side, .NET `NamedPipeClientStream`).

- The disc route works: the probe was built into a 52 KiB ISO (`make_disc_probe.ps1`, 1.3 s), attached with the VM off (0.6 s), and started in the guest from `D:\target.bin` with a process-scoped policy.
- Serial round trips work: `READY` arrived, then 20 of 20 `PING`/`PONG` answers matched. Latency min / median / max 3.5 / 6.6 / 239.7 ms.
- **Message size (run on the stable guest, 2026-12-21; `spike/serial_lines.ps1`):** `PING` lines of 16, 64, 128, 256, 512, 1,024 and 2,048 bytes all came back intact (2,048 bytes round trip in 304 ms, about 14 KB/s), but a 4,096-byte line got no reply in 20 s. A single 1 MiB write and a single 4 KiB write also never finished. The guest's serial receive buffer is about 4 KiB and the probe reads one byte at a time, so a big write overruns it and bytes are lost. **Rule for 12.2 and 12.4: send at most 1 KiB at a time and wait for an acknowledgement (with a hash) before the next piece.** Measured that way: 1 MiB in 1,024 chunks, every hash right, 10 s (106 KiB/s), then a 10-minute idle and the link still answered.
- **Pipe handling:** a Python client could not open `\\.\pipe\rea-vm` ("Invalid argument"). Twice the pipe then refused every client ("semaphore timeout", busy) until the VM was restarted; both times a `Test-Path \\.\pipe\rea-vm` or a failed open had touched it first. A .NET client that connects first, straight after `startvm`, always worked, and reconnecting after a normal disconnect worked once. For 12.2: use a .NET-style open (or `pywin32`), never probe the pipe with `Test-Path` or a trial open, connect with a long timeout, and treat "busy" as a reason to restart the VM.

## The guest freezes (2026-12-20): the main finding of this spike

**Solved on 2026-12-21 by turning the Windows hypervisor and Virtualization-based Security off; see "What fixed it" and the undo steps below.** Before that, `rea-vm` hung a few minutes after it reached the desktop. Seen repeatedly: the screen stops changing, the guest clock stops (it said 4:49 PM while the host said 5:01 PM), key presses have no effect, and `VBoxHeadless` keeps using about one core. `controlvm reset` brings it back, then it hangs again. The same hang stopped the install twice and the rearm restart once.

- **Likely cause:** the VM log says `HM: Attempting fall back to NEM: VT-x is not available`, so VirtualBox runs on the Windows Hypervisor Platform because Windows' own hypervisor (the one WSL2 and Podman need) owns the CPU feature. The log also shows `TM: Giving up catch-up attempt`. This is VirtualBox's slow, known-fragile mode.
- **Tried, did not help:** `--graphicscontroller vmsvga`, `--vram 128`, `--cpus 2`, `--paravirt-provider none` (these got the install finished), then `--paravirt-provider hyperv` (hung about 5 minutes after the desktop). Stopping Podman's machine before the last runs made no difference. Then `--cpus 1` (Yazeed's choice, run at 21:48): the screen kept changing for about 9 minutes (desktop reached about 21:51), then went black at 21:57 and stayed black; the log shows `AHCI#0: Port 0 reset` (the guest's disk controller timed out) just before, and `VBoxHeadless` was back to one busy core. So 1 CPU delays the hang by a few minutes but does not remove it. The paravirt provider was put back to `none`, the CPU count to 2, and the VM restored to `rea-clean`.
- **What fixed it (Yazeed approved each step, 2026-12-20):** (1) `bcdedit /set hypervisorlaunchtype off`; after a restart Windows still reported a hypervisor, because (2) Virtualization-based Security was running (status 2, no security service on it, so Memory integrity was not active) and keeps the hypervisor loaded. Set `HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\EnableVirtualizationBasedSecurity` from 1 to 0 (original saved in `rea-data\spike-scratch\deviceguard-backup.reg`, boot settings in `bcd-backup-before-hv-off.bcd`). After the second restart: `HypervisorPresent False`, VBS status 0, and the VM log says `HM: Using VT-x implementation 3.0`. The guest then stayed responsive for the full hour (clock matched the host, display only blanked from idle; it needs a key tap to wake). The 1 CPU / paravirt `none` settings were not what mattered; the VM runs with 2 CPUs and `none`.
- **Undo, to get WSL2 and Podman back:** in an admin terminal `bcdedit /set hypervisorlaunchtype auto`, set the registry value back to 1 (or import the `.reg` backup), then restart. Phase 9's headless Ghidra and the rea-mcp sandbox do not run while it is off.
- **Consequence for Phase 12:** the VirtualBox backend works, but only with the Windows hypervisor and VBS off, so a machine runs either Podman/WSL2 (Phases 9, 7) or the debugger VM (Phase 12), not both at once without a restart in between. `problems()` and the setup doc must say so, and a doctor check should read `HypervisorPresent` and VirtualBox's `HM: Using VT-x` line. This is a real cost of Phase 12 for Yazeed to weigh before 12.1.

## Guest build (2026-12-20)

- **ISO:** `26300.9457.260913-1737.26h2_ge_release_svc_refresh_CLIENTENTERPRISEEVAL_OEMRET_x64FRE_en-us.iso`, 8,225,329,152 bytes, SHA-256 `bc3f24086ebadc94489066b5ad78089e2cf5c3491e90e790bb81a2b199c10e38` (downloaded by Yazeed from Microsoft's Evaluation Center; no signature to check on an ISO, so this hash is a record, not a proof).
- **VM `rea-vm`:** created with `VBoxManage createvm`/`modifyvm` and installed with `VBoxManage unattended install` (local user `rea`, random password kept in `rea-data\vm-secrets`, owner-only). 8 GB memory, 80 GB VDI, EFI, TPM 2.0, no network adapter, no shared folder, clipboard and drag-and-drop off, USB off, audio off, remote display off, one serial port in server mode.
- **Settings the plan did not predict:** the first install hung at a black screen and the disk stopped growing (twice: once after the first restart, once after a reset). It finished after changing to `--graphicscontroller vmsvga --vram 128 --paravirt-provider none --cpus 2`. The plan's `problems()` check does not look at these; they are performance settings, not isolation settings. vm-setup.md (12.1) must set them from the start.
- **Install time:** about 70 minutes of wall time including the stalls (about 25 minutes of each stall were waiting). The guest clock fell behind in the log ("TM: Giving up catch-up"), which is what VirtualBox on top of the Windows hypervisor looks like.
- **The guest ignores the ACPI power button.** `controlvm acpipowerbutton` did nothing in 7 minutes, so `stop()` must go straight to `controlvm poweroff` (the plan already powers off hard for a hung guest; the snapshot restore makes this safe).
- **Evaluation licence:** the desktop shows "Windows 11 Enterprise Evaluation. Windows License is expired" on first boot. The host clock reads 2026-12-20 and the guest takes it. An expired evaluation Windows shuts itself down roughly every hour and may limit features. This has to be settled before 12.1 (see the options in the report to Yazeed); Attempts are below.

### Evaluation licence attempts (2026-12-20)

All screenshots were read from the guest screen; the guest signs in by itself, so no password was typed.

1. `slmgr /dli`: edition `EnterpriseEval`, channel `TIMEBASED_EVAL`, status **Notification**, reason `0xC004F009 (grace time expired)`. `slmgr /dlv`: remaining Windows rearm count 2, SKU rearm count 2, trusted time 2026-12-20.
2. `slmgr /rearm` said "Command completed successfully. Please restart". The restart showed "Updates are underway" and froze with a flat disk for 13 minutes (same stall as during the install, with the 2-CPU/vmsvga settings already applied). `controlvm reset` got the desktop back. Result: the rearm count fell from 2 to 1, but the status stayed **Notification, grace time expired** and the watermark stayed. **A rearm does not fix this image.** I discarded that state by restoring `rea-clean`, so the snapshot still has 2 rearms.
3. Clock back 100 days with `modifyvm --biossystemtimeoffset -8640000000`: VirtualBox logged `UTCOffset = -8 640 000 000 000 000` ns (100 days), but the guest still showed 12/20/2026 and the same watermark. I did not find out why; the offset was removed afterwards (`biossystemtimeoffset=0`). Not a working fix as tried.
4. Not tried: a newer evaluation ISO, or a clock set inside the guest (it would not survive the snapshot restore).
5. **Measured on 2026-12-21 (stable guest):** started 12:34:06 AM, the VM log shows `Changing the VM state from 'RUNNING' to 'POWERING_OFF'` at uptime 01:00:45 (1:35 AM) with nobody asking. So the expired evaluation does shut the guest down after one hour. Sessions start from `rea-clean` and must end well inside that hour; the host should treat an unexpected `poweroff` as "session lost", not as a crash of the backend. A newer evaluation ISO would remove the limit.
- **No network:** the guest's network icon shows "no connection" and there is no adapter in `showvminfo`. The in-guest internet and DNS test (12.6) is still to do.
- **Snapshot:** `rea-clean` taken with the VM off and the DVD drive empty (`emptydrive`), as 12.1 step 4 requires.

### Point 5, host half: the built-in IMAPI2 disc route works

Prototype: `docs/proof/phase-12/spike/make_disc_probe.ps1` (spike evidence only, not the product helper).
It opens the source read-only (shared read), builds the ISO with the built-in `IMAPI2FS` object and prints the source's
SHA-256 and size. No tool was installed.

| Check | Result |
|---|---|
| Source | 52,428,800 bytes (50 MiB) of random data |
| Helper run time | **2.44 s** (including starting PowerShell) |
| ISO size | 52,480,000 bytes |
| Helper's printed SHA-256 | `31d57f9d8aceb54362ea5521cfbaf207f47406bf03941e3777278cec5f5694b7`, equal to `Get-FileHash` of the source |
| File inside the ISO | found once, at offset 51,200 (a multiple of 2,048); the slice's SHA-256 equals the source's (`verify_iso.py`) |
| Volume label and name | `REA_TARGET` and `TARGET.BIN` found in the image |
| Refuses to overwrite | yes (exercised in the re-run below) |

Change after this run (review of PR #4): `make_disc_probe.ps1` now throws if the image stream ends early and deletes a
partly written image. The numbers above were measured with the earlier version. Re-run on 2026-12-20 with the new
version on a fresh 50 MiB random file: 1.59 s, ISO 52,480,000 bytes, the printed SHA-256 equals `Get-FileHash` of the
source, and a second run onto the same output path was refused ("refusing to overwrite"), so that row is now exercised.

Not measured yet, added after review: the plan's tools disc needs **many files** (installers, a `wheels\` folder,
`requirements.txt`), and this probe builds a disc from one file. The plan now gives the real helper a folder mode; the
spike has to build a disc from a folder of about 1 GB with sub-folders, time it, and check every file's hash inside
the image.

Left to check after the install: attaching the ISO as the DVD with `VBoxManage storageattach` while the VM is off and
while it is running, and detaching it.

### Point 6: a packaged `.ps1` needs the process-scoped policy, and it works

On ym-dell every execution-policy scope is "Undefined" (the Windows client default, which blocks scripts).

| Run | Result |
|---|---|
| `powershell.exe -NoProfile -NonInteractive -File make_disc_probe.ps1 ...` (no flag) | **Fails**: "running scripts is disabled on this system" |
| The same with `-ExecutionPolicy Bypass` on that one process | Works (the 2.44 s run above) |
| Machine and user policy afterwards | still "Undefined" / "Undefined": nothing was changed |

So the helper has to be started with `-ExecutionPolicy Bypass` on its own process. That is why the plan checks the
helper's SHA-256 before every run (Review Focus 5): the policy no longer protects against a swapped script. The check
and the run must use the same bytes, so the plan copies the helper to a private scratch folder, hashes that copy and runs
that copy (a check on the installed file followed by a run of the same file leaves a gap between the two).

## Point 7: offline Python, Frida and `cdb` in the guest (2026-12-21)

Downloads Yazeed approved by name, source and size, all put in `rea-data\spike-downloads` and checked before use:

| File | Source | Size | Check |
|---|---|---|---|
| `python-3.12.10-amd64.exe` | `https://www.python.org/ftp/python/3.12.10/` | 26,964,224 B | Authenticode valid, Python Software Foundation. SHA-256 `67b5635e80ea51072b87941312d00ec8927c4db9ba18938f7ad2d27b328b95fb`. **3.12.10 is the newest 3.12 with a Windows installer** (3.12.11 and later are source-only), so "pin the newest 3.12" is not possible. |
| 8 wheels (`frida` 17.32.1 `cp37-abi3-win_amd64`, `frida-tools` 14.13.2, `colorama`, `prompt-toolkit`, `pygments`, `typing-extensions`, `wcwidth`, `websockets`) | PyPI JSON API | 69 MB | Each file's SHA-256 equals the digest PyPI publishes for it (the R5 cross-check). The hash-pinned list is `spike/requirements.txt`. |
| `windbg.msixbundle` 1.2612.1001.0 | `windbg.download.prss.microsoft.com`, address taken from Microsoft's `https://aka.ms/windbg/download` manifest | 1,231,437,083 B | Authenticode valid, Microsoft Corporation. SHA-256 `79e3f24d34d2858a06da383e99c8ef79b13d1c869fbbfd5812821bd7962cf63b`. Its size matches the server's `Content-Length`. |

The bundle is a zip of three msix packages (x64, x86, ARM64, about 410 MB each). Only `amd64/` (222 files, 154,582,271 B) was taken from the x64 one; `cdb.exe`, `dbgeng.dll` and `dbghelp.dll` carry valid Microsoft signatures. I did not work out the smallest set of files `cdb` needs, so the tools disc carries all 222.

**Tools disc (folder mode, label `REA_TOOLS`):** `python\`, `wheels\`, `cdb\`, `requirements.txt`, the guest scripts. 250,785,792 bytes, built in 1.2 s, attached to the running VM in under a second. Guest scripts report over COM1, so the whole test needed no screen reading (`spike/guest_test.ps1`, `guest_test2.ps1`; host side `listen_guest.ps1`).

Results in the guest with no network adapter (`rea-vm\rea`, a normal non-elevated user):

| Check | Result |
|---|---|
| No network | `pypi.org` lookup fails ("No such host is known"); a TCP connect to 1.1.1.1:443 finds no route. |
| Python install | `python-3.12.10-amd64.exe /quiet InstallAllUsers=0 TargetDir=C:\Py312 PrependPath=0 Include_test=0 Include_launcher=0 Include_doc=0`: exit 0 in 71.5 s, **no UAC prompt** because it is per user. `pip 25.0.1` is present. |
| Frida install | `pip install --no-index --find-links D:\wheels --require-hashes -r D:\requirements.txt`: succeeded in 29.9 s (installed colorama, frida 17.32.1, frida-tools 14.13.2, prompt-toolkit; pygments, wcwidth, websockets, typing-extensions came with the set). |
| Frida works | `import frida` gives 17.32.1 (30.8 s the first time: the guest is slow on first load of a new DLL). Local device lists 32 processes. `frida_tools` imports. **Spawned `PING.EXE`, attached, injected a script that reported `arch x64` and 33 modules**, then detached and killed it (40.8 s the first time, mostly cold start). |
| `cdb` | `cdb.exe` 10.0.29708.1000 runs from the disc (`D:\cdb\cdb.exe`). It ran `whoami.exe` to the end under the debugger (`g`) and printed `rea-vm\rea`, then quit (4 s). It attached to the live `explorer.exe` (`-pn`) and stopped at `ntdll!DbgBreakPoint` (5 s). It tries to reach the extension gallery at start and carries on when there is no network. |

What this changes for the plan (all small, none blocks 12.1):

1. **The wheel set must come from a real resolver, not "newest of each".** My first set had `websockets` 17.4; `frida-tools` 14.13.2 needs `websockets<14`, and `pip` stopped with `ResolutionImpossible` (log: `spike/guest_log_run1_python_pip_conflict.txt`). Fixed with `websockets` 13.1; the hash-pinned `requirements.txt` then installed cleanly. 12.1's input pins must be generated from a resolved lock (and the install checked once in the guest), not typed by hand.
2. **Install Python per user** (`InstallAllUsers=0`): no admin prompt, so the guest agent can set itself up unattended. Scratch files go in `%TEMP%`: a normal user cannot write to `C:\`.
3. **The pins are bigger than the plan assumed:** `cdb` is 148 MB, the tools disc about 250 MB. Still far inside the disk budget.
4. **Microsoft's `fwlink` for the Windows SDK installer (`linkid=2259814`) is wrong:** it redirects to a privacy page. The WinDbg manifest at `aka.ms/windbg/download` is the working first-party source; 12.1's pin should name the exact bundle version and SHA-256 above, and say that Microsoft's own page publishes no checksum (so this hash is a record plus a valid signature, not an independent proof).
5. **Open:** the LDPlayer check (point 3) was not tried.

## Host state (before any install; historical)

| Item | Value |
|---|---|
| Windows | 11 Home, build 26300 (so VirtualBox, not Hyper-V) |
| Hypervisor present | True (Podman's WSL2 needs it); VirtualBox 7 will run on top of it, which is slower |
| RAM / logical cores | 31.8 GB / 12 |
| Free disk on C: | 97.7 GB (the plan said 107 GB; corrected there). Budget in the plan, task 12.0 point 4: about 6 GB ISO + 50 to 60 GB VM + snapshot + tools disc, so stop and ask if less than 80 GB is free before the install. |
| VirtualBox, `VBoxManage` | not installed |
| Windows optional features | cannot be listed without admin |
| Podman | installed |

## What I needed from you (done on 2026-12-20; kept as the record)

1. **Install VirtualBox 7.2.24, base package only** (no Extension Pack; do not add Guest Additions to the guest).
   - Installer: `https://download.virtualbox.org/virtualbox/7.2.24/VirtualBox-7.2.24-175303-Win.exe`
   - SHA-256 to check before you run it: `689ce8e01977ebbc083ff2b7ba330f827d96e4a2d571738ef7882edf2a454bb5`
   - I read that line from `https://download.virtualbox.org/virtualbox/7.2.24/SHA256SUMS` myself (a second read agrees), and `LATEST-STABLE.TXT` says 7.2.24. Check the hash of the file you actually download; in PowerShell: `(Get-FileHash <the .exe>).Hash`.
   - That checksum file comes from the same server as the installer, so it catches a damaged download but not a replaced one. Also check the signature, in PowerShell: `Get-AuthenticodeSignature <the .exe> | Format-List Status, SignerCertificate`. Status must be `Valid` and the signer must be Oracle (Oracle Corporation). If either differs, do not run it.
   - The Downloads page's "last modified" date looks old (2024) next to a 7.2 release. I could not explain that, so treat the version as "current per the checksum server" and not more.
2. **Download the Windows 11 Enterprise evaluation ISO** from Microsoft's Evaluation Center (the form there asks for your details; that part is yours). Then tell me where you saved it; I compute its SHA-256 and record it. It is about 5 to 6 GB; you have room.

After that, I (not you) do the rest, all without admin: create the VM with `VBoxManage` using exactly the settings in the plan
(no network adapter, no shared folders, clipboard and drag-and-drop off, one serial port in server mode on
`\\.\pipe\rea-vm`, empty DVD drive), then measure points 1 to 9 and finish this file. You install Windows into the VM
by clicking through its installer once, or I drive it if you prefer; either way no key is needed for the evaluation.

## Fail-safe

If the serial link or the disc route turns out unusable, I stop and ask. I do not add an adapter or a shared folder.
