# Building the debugger guest (Phase 12)

The debugger tools (`debugger_control`, `write_memory`, the five read-side debug capabilities) run a target
program **only inside a Windows virtual machine** that has no network adapter. This page builds that VM, from
pinned files, in a way you can repeat. The commands marked "tested" were run on `ym-dell` on 2026-12-20/21; the
evidence is in `docs/proof/phase-12/SPIKE.md` and `docs/proof/phase-12/spike/`.

Two facts to know first:

- **The VM and Podman/WSL2 cannot run at the same time on this laptop.** VirtualBox only stays stable when
  Windows' own hypervisor and Virtualization-based Security (VBS) are off (section 1). Those same features are
  what WSL2 and Podman need, so the rea-mcp sandbox and Phase 9's headless Ghidra do not work while they are off.
  Switching needs a restart.
- **The guest powers itself off after one hour.** The evaluation Windows in this build is already expired when it
  first starts. A debugging session must finish well inside an hour, and every session starts from the clean
  snapshot (`rea-clean`). Section 9 says how to rebuild with a newer evaluation.

## 0. What "correct" looks like

`VmController.problems()` (task 12.2) refuses a session unless all of this holds. The build below produces it.

| Setting | Value |
|---|---|
| Network adapters 1 to 8 | `none` (`nic1="none"` … `nic8="none"`) |
| Shared folders | none (no `SharedFolderName*` lines) |
| Clipboard, drag-and-drop | `disabled` |
| USB, remote display, audio | off |
| Serial ports | only `uart1`, I/O base `0x03f8`, IRQ 4, mode `server,\\.\pipe\rea-vm`; `uart2` to `uart4` `off` |
| DVD drive | present and empty (`"SATA-1-0"="emptydrive"`) |
| Snapshot | named `rea-clean`, taken with the VM powered off and the drive empty |

Performance settings that are **not** isolation settings but that the install needed (without them the install
hung at a black screen): graphics controller `vmsvga`, video memory 128 MB, paravirtualization `none`, 2 CPUs.

## 1. The host

1. **VirtualBox 7.2.24, base package only** (no Extension Pack, no Guest Additions).
   Installer `VirtualBox-7.2.24-175303-Win.exe` from `https://download.virtualbox.org/virtualbox/7.2.24/`;
   SHA-256 `689ce8e01977ebbc083ff2b7ba330f827d96e4a2d571738ef7882edf2a454bb5`
   (`(Get-FileHash <file>).Hash`), and `Get-AuthenticodeSignature <file>` must say `Valid`, signer Oracle.
2. **Turn the Windows hypervisor and VBS off** (admin PowerShell, then restart). Skip this and the guest freezes
   within minutes (`HM: Attempting fall back to NEM` in `VBox.log`).
   ```powershell
   bcdedit /set hypervisorlaunchtype off
   reg add "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard" /v EnableVirtualizationBasedSecurity /t REG_DWORD /d 0 /f
   ```
   Save the old state first: `bcdedit /export <file>` and `reg export "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard" <file>.reg`.
   After the restart `(Get-CimInstance Win32_ComputerSystem).HypervisorPresent` must be `False`, and the first
   lines of the VM's `VBox.log` must say `HM: Using VT-x implementation`.
3. **To get Podman and WSL2 back:** `bcdedit /set hypervisorlaunchtype auto`, set
   `EnableVirtualizationBasedSecurity` back to its old value (1 on `ym-dell`), restart, then `podman machine start`.
4. **Disk:** at least 80 GB free before the install. Measured: the base disk was 17.4 GB of its 80 GB limit, the
   snapshot's difference disk 2 MB straight after taking it, the tools disc 0.25 GB.

## 2. The pinned inputs

`src/rea_mcp/adapters/vm_inputs.py` pins every file by name, version, size and SHA-256. Download each from the
source in its `source` field (all are vendor addresses), put them in a new empty folder, and check them:

```powershell
python -c "import sys; from pathlib import Path; from rea_mcp.adapters.vm_inputs import PINNED_GUEST_INPUTS as P, verify_guest_input as v; d=Path(sys.argv[1]); [v(d/p.name, p) for p in P]; print(len(P), 'inputs verified')" <that folder>
```

| Pin | Where it comes from | Note |
|---|---|---|
| Windows 11 Enterprise evaluation ISO, build 26300.9457 | Microsoft Evaluation Center (the form there is yours to fill in) | An ISO has no signature; the hash is a record, not a proof. `VBoxManage unattended detect --iso <file>` reports `Windows11_64`, image 1. |
| `python-3.12.10-amd64.exe` | `https://www.python.org/ftp/python/3.12.10/` | Full installer, so pip is present (the embeddable zip has no pip and is not used). **3.12.10 is the newest 3.12 release that has a Windows installer.** Authenticode: Python Software Foundation. |
| `windbg.msixbundle` 1.2612.1001.0 | the address inside Microsoft's own `https://aka.ms/windbg/download` manifest | 1.2 GB; Authenticode: Microsoft Corporation. It carries `cdb.exe`. Microsoft publishes no checksum, so the hash is a record plus a valid signature. Do not use the `go.microsoft.com/fwlink/?linkid=2259814` link for the Windows SDK installer: it leads to a privacy page. |
| 8 wheels: `frida` 17.32.1, `frida-tools` 14.13.2, `colorama`, `prompt-toolkit`, `pygments`, `wcwidth`, `websockets` 13.1, `typing-extensions` | PyPI | See below. |

**How the wheel set is found and checked** (both sources are recorded; a wheel is pinned only if they agree):

1. **Resolve** the set for the guest's Python and platform with a real resolver, not "newest of each":
   `uv pip compile frida.in --python-platform x86_64-pc-windows-msvc --python-version 3.12 --only-binary :all:`
   with `frida==17.32.1` and `frida-tools==14.13.2` in `frida.in`. It gives 7 packages. (`typing-extensions` is
   carried as an eighth because it was in the set that was installed and tested in the guest; Frida asks for it
   only on Python older than 3.11.) **A newest-of-each set fails:** `frida-tools` 14.13.2 needs `websockets<14`,
   and `websockets` 17.4 made `pip` stop with `ResolutionImpossible` in the guest.
2. **Download** each wheel into its own new folder (an untrusted download). The spike used
   `docs/proof/phase-12/spike/fetch_wheels.py` and `fetch_ws.py` (PyPI JSON API); `pip download frida==17.32.1
   frida-tools==14.13.2 --only-binary=:all: --platform win_amd64 --python-version 3.12 --implementation cp
   --dest <new empty folder>` should do the same (not run in the spike: the host Python there had no pip).
3. **Cross-check** each file's SHA-256 against the digest PyPI publishes for that file name, read in a separate
   fetch from `https://pypi.org/pypi/<name>/<version>/json` (that URL is each wheel's `source`). If the two differ,
   or PyPI does not list the file, it is not pinned.
4. **Install it once in the offline guest** (section 6) before the pins are accepted.

## 3. Create the VM (tested)

`docs/proof/phase-12/spike/` holds the loose scripts; the build itself is these commands (a throwaway VM built
from them matched `rea-vm` on every line of section 0):

```powershell
$vb = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe'
& $vb createvm --name rea-vm --ostype Windows11_64 --register
& $vb modifyvm rea-vm --memory 8192 --cpus 2 --firmware efi --tpm-type 2.0 `
    --graphicscontroller vmsvga --vram 128 --paravirt-provider none `
    --nic1 none --usb-ohci off --usb-ehci off --usb-xhci off `
    --clipboard-mode disabled --drag-and-drop disabled --audio-enabled off --vrde off `
    --uart1 0x3F8 4 --uart-mode1 server '\\.\pipe\rea-vm'
$disk = 'C:\Users\<you>\VirtualBox VMs\rea-vm\rea-vm.vdi'
& $vb createmedium disk --filename $disk --size 81920 --format VDI
& $vb storagectl rea-vm --name SATA --add sata --controller IntelAhci
& $vb storageattach rea-vm --storagectl SATA --port 0 --device 0 --type hdd --medium $disk
& $vb storageattach rea-vm --storagectl SATA --port 1 --device 0 --type dvddrive --medium emptydrive
```

Do not add a network adapter, a shared folder or Guest Additions at any point. Run
`VBoxManage showvminfo rea-vm --machinereadable` and compare it with section 0; the real output is saved in
`docs/proof/phase-12/spike/showvminfo-rea-vm.txt` (the TPM does not show in that output, so check it in the
VirtualBox window if in doubt).

## 4. Install Windows (about 70 minutes, unattended)

Make a long random password, keep it in a file only you can read, and never paste it into chat or a log. The guest
account is `rea`; it signs in automatically.

```powershell
& $vb unattended install rea-vm --iso <the ISO> --user rea --user-password-file <password file> `
    --full-user-name rea --image-index 1 --no-install-additions --start-vm headless
```

Notes from the real install:

- `unattended install` puts an auxiliary install image in the DVD drive. **When Windows has finished, power the VM
  off and empty the drive again** (`storageattach … --port 1 --device 0 --type dvddrive --medium emptydrive`).
- The first start can stall for 10 to 25 minutes with a flat disk and a black or frozen screen; it finished on its own
  with the settings in section 3. If the screen is black and the clock still moves, Windows has only blanked an idle
  display: a key press wakes it.
- The guest ignores the ACPI power button (`controlvm acpipowerbutton` did nothing in 7 minutes), so stop it with
  `controlvm rea-vm poweroff`. That is safe because every session restores the snapshot first.
- The desktop says "Windows License is expired". `slmgr /rearm` and a back-dated clock were tried and do not help.

You can watch the VM without a window: `VBoxManage controlvm rea-vm screenshotpng <file>`, and type with
`controlvm rea-vm keyboardputstring '<text>'` and `keyboardputscancode`.

## 5. The tools disc (folder mode)

One read-only disc carries everything the guest installs. Layout (volume label `REA_TOOLS`):

```
python\python-3.12.10-amd64.exe
wheels\*.whl            (the eight pinned wheels)
requirements.txt        (rea_mcp.adapters.vm_inputs.requirements_text())
cdb\                    (the 222 files from the x64 package, below)
agent\agent.py          (guest_agent/agent.py from this repository, copied unchanged)
```

Take `cdb` out of the WinDbg bundle with built-in tools only (tested; 222 files, 154,582,271 bytes, 2.7 s; the
`cdb.exe` was byte-identical to the one that ran in the guest):

```powershell
Add-Type -AssemblyName System.IO.Compression.FileSystem
$bundle = [IO.Compression.ZipFile]::OpenRead('<windbg.msixbundle>')
[IO.Compression.ZipFileExtensions]::ExtractToFile($bundle.GetEntry('windbg_win-x64.msix'), '<work>\windbg_win-x64.msix')
$bundle.Dispose()
$msix = [IO.Compression.ZipFile]::OpenRead('<work>\windbg_win-x64.msix')
foreach ($e in $msix.Entries) {
  if ($e.FullName.StartsWith('amd64/') -and $e.Name) {
    $dest = Join-Path '<tools folder>\cdb' $e.FullName.Substring(6)
    New-Item -ItemType Directory -Force (Split-Path $dest) | Out-Null
    [IO.Compression.ZipFileExtensions]::ExtractToFile($e, $dest)
  }
}
$msix.Dispose()
```

Check `Get-AuthenticodeSignature <tools folder>\cdb\cdb.exe` says `Valid`, Microsoft Corporation. The smallest file
set `cdb` needs was not worked out, so all 222 go on the disc.

Build the disc with the packaged helper in folder mode (task 12.3: `make_disc.ps1 -SourceDir <tools folder> -Out
<iso>`; until then `docs/proof/phase-12/spike/make_disc_folder_probe.ps1`, the tested stand-in: a 250 MB folder built
in 1.2 s). Attach it to the **running or stopped** VM with
`storageattach rea-vm --storagectl SATA --port 1 --device 0 --type dvddrive --medium <iso>` (0.09 s on a running VM)
and detach with `--medium emptydrive` (no `--forceunmount` was needed).

## 6. Install the tools in the guest (tested, no network)

Attach the tools disc, then in the guest (a normal, non-elevated PowerShell; the disc is `D:`):

```powershell
D:\python\python-3.12.10-amd64.exe /quiet InstallAllUsers=0 PrependPath=0 Include_test=0 Include_launcher=0 Include_doc=0 TargetDir=C:\Py312
C:\Py312\python.exe -I -m pip install --no-index --find-links D:\wheels --require-hashes -r D:\requirements.txt
Copy-Item D:\cdb C:\cdb -Recurse
```

- Python goes in **per user** (`InstallAllUsers=0`): no administrator prompt (71.5 s). pip 25.0.1 is present.
- Frida installs in about 30 s. A wrong or missing hash makes pip refuse; that is the point of `--require-hashes`.
- **Copy `cdb` to the guest's `C:` drive.** The snapshot is taken with the drive empty, so anything left on the disc
  is gone after the restore. (The spike ran `cdb` straight from `D:`; the copy is the one thing here not yet run.)
- Scratch files go in `%TEMP%`: a normal user cannot write to `C:\`.

Prove it offline, from the host, without reading the screen: `docs/proof/phase-12/spike/guest_test.ps1` and
`guest_test2.ps1` run on the guest from the disc and report over COM1 (host side `listen_guest.ps1`). Expected:
DNS and TCP to the internet fail; `import frida` prints 17.32.1; Frida lists local processes and spawns,
attaches to and injects into a process; `cdb -version` prints 10.0.29708.1000; `cdb` runs a program to its end and
attaches to a live process.

## 6b. Install the agent and start it at logon

The server talks to `guest_agent/agent.py` over COM1; nothing else in the guest listens. Put it in the guest once,
before the snapshot, from the tools disc (`D:`), in the same non-elevated PowerShell as section 6:

```powershell
New-Item -ItemType Directory C:\rea-target | Out-Null        # where the agent keeps the copy of the target
Copy-Item D:\agent C:\rea-agent -Recurse
$startup = [Environment]::GetFolderPath('Startup')
Set-Content -Encoding ascii "$startup\rea-agent.cmd" '@start "" /min C:\Py312\python.exe -I C:\rea-agent\agent.py'
```

The guest signs in as `rea` by itself, so the agent starts about two minutes after the VM is started. The server
waits for its `hello` for up to `boot_timeout_s` (300 s by default; the agent was measured answering about 100 to 120 s
after the start) and powers the VM off if it never comes. Two things found in the live checks (task 12.6) that are
already handled, and that matter if you change this setup:

- The first bytes the host writes after the VM starts are lost (the guest has not opened COM1 yet), and the firmware
  and boot loader print escape sequences on the same port. So the server sends `hello` again every 3 seconds until
  the agent answers, and skips anything that is not a reply until then.
- A target that needs the Visual C++ runtime stops at a "VCRUNTIME140.dll was not found" box before the debugger can
  break in. Windows does not include it. Copy the runtime beside the target, where the loader looks first:
  `Copy-Item <disc>\runtime\vcruntime140.dll C:\rea-target\` (take the file from a Windows machine's `System32`;
  it is signed by Microsoft, and the live checks used one disc built with `make_disc.ps1 -SourceDir`). The agent
  only replaces `target.bin` in that folder, so the DLL stays. For other runtimes a target needs, do the same.

To change the agent later (it is a copy in the guest, not read from the host): restore `rea-clean`, put the new
`agent.py` on a tools disc, copy it over `C:\rea-agent\agent.py`, check its SHA-256, shut the guest down, empty the
drive, then delete the old `rea-clean` and take it again. Keep the snapshot list flat (`rea-bare`, `rea-clean`): a
snapshot below another one makes the doctor report extra disks and switches the debugger tools off. The agent was
changed once this way, in task 12.7 (cdb's prompt in front of the first row of a memory dump).

Do not leave any target, tool disc or scratch file in the guest: the snapshot must hold only Windows, Python, Frida,
`cdb`, the agent and those runtime libraries.

## 7. Take the snapshot

1. Power the VM off (`controlvm rea-vm poweroff`).
2. Check the drive is empty: `"SATA-1-0"="emptydrive"`.
3. `VBoxManage snapshot rea-vm take rea-clean`.
4. Run `rea-mcp-doctor --vm` (task 12.2): every line must pass. Restoring takes about 0.3 s.

If an older `rea-clean` exists (Windows only, no tools), keep it: `VBoxManage snapshot rea-vm edit rea-clean --name rea-bare`
first, then take the new `rea-clean` after it.

Restoring replaces the VM's settings with the snapshot's, so `problems()` runs again after every restore and
before the VM starts.

## 8. Serial link rules (measured)

- One JSON message per line, **at most 1 KiB per write**, each acknowledged before the next. Lines up to 2 KiB
  came back intact; a 4 KiB or larger single write is lost (the guest's receive buffer is about 4 KiB).
- 1 MiB in acknowledged 1 KiB chunks took 10 s (106 KiB/s). Round trip: 3.5 / 6.6 / 240 ms (min / median / max).
- The pipe survived a 10-minute idle.
- Open `\\.\pipe\rea-vm` with a .NET-style client (or `pywin32`), connect **first**, straight after `startvm`, with a
  long timeout. Do not probe it with `Test-Path` or a trial open, and do not use Python's `open()` on it. If it
  answers "busy", restart the VM.

## 9. Rebuild when the evaluation runs out

The evaluation Windows is the limit, not the VM. The build used here already reported "License is expired" at
first start and shuts itself down after one hour, so a rebuild with a newer evaluation ISO is the way to get long
sessions.

1. Download the newest Windows 11 Enterprise evaluation ISO from the Evaluation Center and check
   `VBoxManage unattended detect --iso <file>`.
2. Update the ISO entry in `vm_inputs.py` (file name, version, size, SHA-256); keep the pins test green.
3. `VBoxManage snapshot rea-vm delete rea-clean`, `unregistervm rea-vm --delete`, then repeat sections 3 to 7.
4. Re-run the live checks (task 12.6).

A new Python, Frida or debugger version is the same: download, record both hashes, install once offline, then
change the pins.
