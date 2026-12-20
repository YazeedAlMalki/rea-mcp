# Phase 12, Task 12.0: spike findings (in progress)

Review PR (A1, step 0): https://github.com/YazeedAlMalki/rea-mcp/pull/4 (draft, base `phase-11`, never merged).
Date: 2026-12-17. Machine: ym-dell, Windows 11 Home build 26300.

**Status: stopped, waiting for you.** Everything that can be measured without VirtualBox is done (below). The rest
needs VirtualBox installed (admin) and the guest Windows ISO. Nothing has been installed by me.

## Step 1: baseline (G2)

| Check | Result |
|---|---|
| `python -m pytest --co -q` on `phase-12` (= `phase-11-provisional` + docs) | 1218 collected, 8 deselected (1226 total) |
| `python -m mypy src tests scripts bench` | Success: no issues found in 125 source files |
| Last full run (Phase 11 head, `21448d4`) | 1175 passed, 43 skipped, 8 deselected. Not re-run now: no code has changed since. |

## The nine measurements

| # | Point | Status | Result |
|---|---|---|---|
| 1 | Boot and snapshot-restore time | blocked | needs VirtualBox and the guest |
| 2 | Serial link: round trip, 1 MB reply, 10-minute idle | blocked | needs the guest |
| 3 | VirtualBox beside the Windows hypervisor; Podman and LDPlayer still work | partly | See "Host state". The real test is after the install. |
| 4 | Disk used by the VM and one snapshot | partly | 97.7 GB free on C: now. The VM size is measured after it exists. |
| 5 | Disc route: IMAPI2 ISO from a 50 MB file; attach to the VM off and running | **host half done** | See below. Attaching to the VM needs VirtualBox. |
| 6 | A packaged `.ps1` runs with a process-scoped policy | **done** | See below. |
| 7 | Offline install of Python and Frida (`--no-index --require-hashes`); `cdb` runs | blocked | needs the guest |
| 8 | Evaluation period and rearm | blocked | needs the guest |
| 9 | Exact `showvminfo --machinereadable` field formats | blocked | needs a VM |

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
