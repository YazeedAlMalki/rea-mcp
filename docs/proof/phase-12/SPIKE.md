# Phase 12, Task 12.0: spike findings (in progress)

Review PR (A1, step 0): https://github.com/YazeedAlMalki/rea-mcp/pull/4 (draft, base `phase-11`, never merged).
Date: 2026-12-17. Machine: ym-dell, Windows 11 Home build 26300.

**Status (2026-12-20): VM built, measuring continues.** VirtualBox 7.2.24 is installed (silent install, one admin prompt
approved by Yazeed; installer hash and Oracle signature checked first). The guest `rea-vm` (Windows 11 Enterprise
evaluation) is installed and the snapshot `rea-clean` exists. **Blocking finding:** the guest freezes a few minutes after
it reaches the desktop (see "The guest freezes"), so the 70-minute check for the expired licence's hourly shutdown could
not be run, and offline Python, Frida and `cdb` (point 7) and the chunked/idle serial tests are not done. Point 8: the
licence is expired and `slmgr /rearm` does not fix it.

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
| 2 | Serial link: round trip, 1 MB reply, 10-minute idle | **partly done** | With a stand-in PowerShell probe (no guest agent yet): 20 of 20 round trips ok, 3.5 / 6.6 / 239.7 ms (min / median / max). A single 1 MiB write never finished (stalled 5+ minutes). The chunked and 10-minute-idle tests were not completed because the guest froze. See "Serial link and disc in the guest" and "The guest freezes". |
| 3 | VirtualBox beside the Windows hypervisor; Podman and LDPlayer still work | **Podman done** | VirtualBox runs (slowly: see the stall in "Guest build"). With the VM running, `podman machine start` worked (12 s) and `podman run --network none python:3.12-slim` printed its output. LDPlayer not tried. |
| 4 | Disk used by the VM and one snapshot | **done** | Base disk 17,394 MB of the 80 GB it may grow to; the snapshot's difference disk was 2 MB straight after taking it. C: had 250 GB free (the 97.7 GB figure above was stale; the machine has D: 333 GB and E: 415 GB free too). |
| 5 | Disc route: IMAPI2 ISO from a 50 MB file; attach to the VM off and running | **done, folder mode not tried** | Host half below. In VirtualBox: `storageattach` with the VM off took 0.6 s; the guest saw the disc as `D:` holding `target.bin`, and ran it with `-ExecutionPolicy Bypass` as a script block read from the disc (this also covers point 6 in the guest). Attach and detach on a running VM, and the folder-mode disc, were not tried before the guest froze. |
| 6 | A packaged `.ps1` runs with a process-scoped policy | **done** | See below. |
| 7 | Offline install of Python and Frida (`--no-index --require-hashes`); `cdb` runs | blocked | Needs a stable guest first, and downloads of the Python installer, the Frida wheels and the Windows debugging tools (Yazeed's yes needed for each: name, source, size). |
| 8 | Evaluation period and rearm | **problem found, not fixed** | The first desktop already says "Windows License is expired". `slmgr /rearm` used one rearm and changed nothing. A clock set 100 days back did not change the guest date. See "Evaluation licence attempts". |
| 9 | Exact `showvminfo --machinereadable` field formats | **done** | Recorded in `docs/proof/phase-12/spike/showvminfo-rea-vm.txt`: `nic1="none"`..`nic8="none"`, `uart1="0x03f8,4"`, `uartmode1="server,\\.\pipe\rea-vm"`, `uart2`..`uart4="off"`, `clipboard="disabled"`, `draganddrop="disabled"`, `usb="off"`, `vrde="off"`, DVD drive `"SATA-1-0"="emptydrive"`. No `SharedFolderName*` lines when there are none. |

## Serial link and disc in the guest (2026-12-20, evening)

Stand-in probes, not product code: `spike/serial_probe.ps1` (runs in the guest, read from the disc; speaks PING/BULK/QUIT on COM1), `spike/serial_client.ps1` and `spike/serial_chunks.ps1` (host side, .NET `NamedPipeClientStream`).

- The disc route works: the probe was built into a 52 KiB ISO (`make_disc_probe.ps1`, 1.3 s), attached with the VM off (0.6 s), and started in the guest from `D:\target.bin` with a process-scoped policy.
- Serial round trips work: `READY` arrived, then 20 of 20 `PING`/`PONG` answers matched. Latency min / median / max 3.5 / 6.6 / 239.7 ms.
- One 1 MiB `BULK` write got no answer in over 5 minutes while small messages had worked. Not understood: it may be that the emulated UART drops bytes without flow control, or the guest was already freezing. I did not get to the chunked test (4 KiB chunks, each acknowledged with a hash), which is what the design should assume anyway.
- A Python client could not open `\\.\pipe\rea-vm` ("Invalid argument") and, afterwards, .NET got "semaphore timeout" (pipe busy) until the VM was restarted. A .NET client connected at once after a restart and could disconnect and reconnect later. For 12.2: the host side should use a .NET-style open (or `pywin32`), not Python's `open()` on the pipe, and retry connect with a long timeout.

## The guest freezes (2026-12-20): the main finding of this spike

`rea-vm` hangs a few minutes after it reaches the desktop. Seen repeatedly: the screen stops changing, the guest clock stops (it said 4:49 PM while the host said 5:01 PM), key presses have no effect, and `VBoxHeadless` keeps using about one core. `controlvm reset` brings it back, then it hangs again. The same hang stopped the install twice and the rearm restart once.

- **Likely cause:** the VM log says `HM: Attempting fall back to NEM: VT-x is not available`, so VirtualBox runs on the Windows Hypervisor Platform because Windows' own hypervisor (the one WSL2 and Podman need) owns the CPU feature. The log also shows `TM: Giving up catch-up attempt`. This is VirtualBox's slow, known-fragile mode.
- **Tried, did not help:** `--graphicscontroller vmsvga`, `--vram 128`, `--cpus 2`, `--paravirt-provider none` (these got the install finished), then `--paravirt-provider hyperv` (hung about 5 minutes after the desktop). Stopping Podman's machine before the last runs made no difference. Then `--cpus 1` (Yazeed's choice, run at 21:48): the screen kept changing for about 9 minutes (desktop reached about 21:51), then went black at 21:57 and stayed black; the log shows `AHCI#0: Port 0 reset` (the guest's disk controller timed out) just before, and `VBoxHeadless` was back to one busy core. So 1 CPU delays the hang by a few minutes but does not remove it. The paravirt provider was put back to `none`, the CPU count to 2, and the VM restored to `rea-clean`.
- **Not tried:** turning the Windows hypervisor off (`bcdedit /set hypervisorlaunchtype off` plus a restart). That would give VirtualBox the real CPU feature, but it would also stop WSL2 and Podman working, which Phase 9 (headless Ghidra) needs. It needs admin and Yazeed's decision. Other untried options: fewer vCPUs (1), less RAM, a different guest.
- **Consequence for Phase 12:** with this VM a debugging session cannot be relied on to last long enough. 12.1 should not start until this is settled, because the whole VirtualBox backend depends on it.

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
4. Not tried: a newer evaluation ISO, or a clock set inside the guest (it would not survive the snapshot restore). Not measured: whether the guest shuts itself down after about an hour in this state. Sessions are meant to be short and always start from `rea-clean`, so the one-hour limit may not matter, but that is a guess until it is run for 70 minutes.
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

## Host state (before any install)

| Item | Value |
|---|---|
| Windows | 11 Home, build 26300 (so VirtualBox, not Hyper-V) |
| Hypervisor present | True (Podman's WSL2 needs it); VirtualBox 7 will run on top of it, which is slower |
| RAM / logical cores | 31.8 GB / 12 |
| Free disk on C: | 97.7 GB (the plan said 107 GB; corrected there). Budget in the plan, task 12.0 point 4: about 6 GB ISO + 50 to 60 GB VM + snapshot + tools disc, so stop and ask if less than 80 GB is free before the install. |
| VirtualBox, `VBoxManage` | not installed |
| Windows optional features | cannot be listed without admin |
| Podman | installed |

## What I need from you (both are admin or account steps, so they are yours)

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
