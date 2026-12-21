# Runs INSIDE the guest, once, from the tools disc (D:), in a normal non-elevated PowerShell (docs/vm-setup.md 6, 6b).
# Installs Python (per user), the pinned Frida wheels (offline, hashes required), cdb and the rea agent, and makes the
# agent start at logon. Prints what it did and checked; ASCII only.
$ErrorActionPreference = 'Stop'
$log = New-Object System.Collections.Generic.List[string]
function Say([string]$t) { $log.Add($t); Write-Host $t }
try {
    $d = (Get-Volume | Where-Object FileSystemLabel -eq 'REA_TOOLS').DriveLetter
    if (-not $d) { throw 'no disc labelled REA_TOOLS' }
    $d = "${d}:"
    Say "tools disc is $d"
    $p = Start-Process "$d\python\python-3.12.10-amd64.exe" -ArgumentList '/quiet','InstallAllUsers=0','PrependPath=0','Include_test=0','Include_launcher=0','Include_doc=0','TargetDir=C:\Py312' -Wait -PassThru
    Say "python installer exit code $($p.ExitCode)"
    $ErrorActionPreference = 'Continue'   # pip prints warnings on stderr; its exit code is what counts
    $out = & C:\Py312\python.exe -I -m pip install --no-index --find-links "$d\wheels" --require-hashes -r "$d\requirements.txt" 2>&1 | Out-String
    $code = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    Say ("pip exit code $code")
    if ($code -ne 0) { throw ('pip failed: ' + $out.Trim()) }
    if (Test-Path C:\cdb) { Remove-Item C:\cdb -Recurse -Force }
    Copy-Item "$d\cdb" C:\cdb -Recurse
    New-Item -ItemType Directory C:\rea-target -Force | Out-Null
    if (Test-Path C:\rea-agent) { Remove-Item C:\rea-agent -Recurse -Force }
    Copy-Item "$d\agent" C:\rea-agent -Recurse
    $startup = [Environment]::GetFolderPath('Startup')
    Set-Content -Encoding ascii "$startup\rea-agent.cmd" '@start "" /min C:\Py312\python.exe -I C:\rea-agent\agent.py'
    Say ("python " + (& C:\Py312\python.exe -I -c "import sys; print(sys.version.split()[0])"))
    Say ("frida  " + (& C:\Py312\python.exe -I -c "import frida; print(frida.__version__)"))
    Say ("cdb    " + (Get-Item C:\cdb\cdb.exe).VersionInfo.FileVersion)
    Say ("agent  " + (Get-FileHash C:\rea-agent\agent.py).Hash.ToLower())
    Say ("startup " + (Get-Content "$startup\rea-agent.cmd"))
    Say 'PROVISION OK'
} catch {
    Say ("PROVISION FAILED: " + $_.Exception.Message)
}
