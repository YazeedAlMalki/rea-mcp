# Spike 12.0 point 7 (not product code): offline install of Python + Frida and a cdb run, reported over COM1.
$ErrorActionPreference = 'Continue'
$p = New-Object System.IO.Ports.SerialPort 'COM1', 115200, 'None', 8, 'One'
$p.WriteTimeout = 20000; $p.Open(); $s = $p.BaseStream
function Log($m) {
  $m = (($m | Out-String).Trim() -replace "[\r\n]+", ' | '); if ($m.Length -gt 600) { $m = $m.Substring(0, 600) }
  $by = [Text.Encoding]::ASCII.GetBytes($m + "`n"); $s.Write($by, 0, $by.Length); $s.Flush()
  Add-Content -LiteralPath C:\spike-log.txt -Value $m
}
function Step($name, [scriptblock]$b) { $sw = [Diagnostics.Stopwatch]::StartNew(); try { $r = & $b } catch { $r = "EXCEPTION: $_" }; $r = (@($r) -join ' '); Log ("[{0:N1}s] {1}: {2}" -f $sw.Elapsed.TotalSeconds, $name, $r) }
Log 'READY'
Step 'user' { whoami }
Step 'dns pypi.org' { try { [Net.Dns]::GetHostAddresses('pypi.org') -join ',' } catch { 'FAILS as expected: ' + $_.Exception.InnerException.Message } }
Step 'tcp 1.1.1.1:443' { $c = New-Object Net.Sockets.TcpClient; $a = $c.BeginConnect('1.1.1.1', 443, $null, $null); if ($a.AsyncWaitHandle.WaitOne(4000) -and $c.Connected) { 'CONNECTED (bad)' } else { 'no route (good)' } }
Step 'python install' {
  if (Test-Path C:\Py312\python.exe) { return 'already installed: ' + (& C:\Py312\python.exe --version) }
  $pr = Start-Process D:\python\python-3.12.10-amd64.exe -ArgumentList '/quiet', 'InstallAllUsers=0', 'PrependPath=0', 'Include_test=0', 'Include_launcher=0', 'Include_doc=0', 'TargetDir=C:\Py312' -Wait -PassThru
  "exit $($pr.ExitCode); " + (& C:\Py312\python.exe --version)
}
Step 'pip present' { & C:\Py312\python.exe -I -m pip --version }
Step 'pip install offline' { (& C:\Py312\python.exe -I -m pip install --no-index --find-links D:\wheels --require-hashes -r D:\requirements.txt 2>&1 | Select-Object -Last 3) -join ' ' }
Step 'import frida' { & C:\Py312\python.exe -I -c "import frida; print('frida', frida.__version__)" 2>&1 }
Step 'frida local device' { & C:\Py312\python.exe -I -c "import frida; d=frida.get_local_device(); print(d.name, len(d.enumerate_processes()), 'processes')" 2>&1 }
Step 'frida-tools import' { & C:\Py312\python.exe -I -c "import frida_tools; print('frida_tools ok')" 2>&1 }
Step 'cdb -version' { & D:\cdb\cdb.exe -version 2>&1 }
Step 'cdb run' { (& D:\cdb\cdb.exe -c 'g;q' C:\Windows\System32\whoami.exe 2>&1 | Select-Object -First 25) -join ' ' }
Log 'DONE'
$p.Close()
