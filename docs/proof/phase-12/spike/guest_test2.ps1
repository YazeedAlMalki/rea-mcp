# Spike 12.0 point 7, second part (not product code): cdb runs a program to its end; Frida spawns, attaches and injects.
$ErrorActionPreference = 'Continue'
$p = New-Object System.IO.Ports.SerialPort 'COM1', 115200, 'None', 8, 'One'
$p.WriteTimeout = 20000; $p.Open(); $s = $p.BaseStream
function Log($m) { $m = (($m | Out-String).Trim() -replace "[\r\n]+", ' | '); if ($m.Length -gt 600) { $m = $m.Substring(0, 600) }; $by = [Text.Encoding]::ASCII.GetBytes($m + "`n"); $s.Write($by, 0, $by.Length); $s.Flush() }
function Step($name, [scriptblock]$b) { $sw = [Diagnostics.Stopwatch]::StartNew(); try { $r = & $b } catch { $r = "EXCEPTION: $_" }; $r = (@($r) -join ' '); Log ("[{0:N1}s] {1}: {2}" -f $sw.Elapsed.TotalSeconds, $name, $r) }
Log 'READY2'
Step 'cdb runs whoami to the end' {
  $o = & D:\cdb\cdb.exe -c '.echo CDB_MARK_START;g;.echo CDB_MARK_AFTER_EXIT;q' C:\Windows\System32\whoami.exe 2>&1 | Out-String
  $o | Set-Content $env:TEMP\cdb-out.txt
  $keep = ($o -split "`r?`n") | Where-Object { $_ -match 'CDB_MARK|rea-vm\\rea|ModLoad: .*whoami|exited with code|Process .* exited|quit:' }
  "lines=$(($o -split "`n").Count); kept: " + ($keep -join ' || ')
}
Step 'cdb stack of a live process' {
  $o = & D:\cdb\cdb.exe -c 'k 3;q' -pn explorer.exe 2>&1 | Out-String
  ((($o -split "`r?`n") | Where-Object { $_ -match '^[0-9a-f`]+ [0-9a-f`]+ |Child-SP|ntdll|win32u|user32' } | Select-Object -First 5) -join ' || ')
}
Step 'frida spawn+attach+inject' {
  $py = @'
import frida, sys, time
d = frida.get_local_device()
pid = d.spawn([r"C:\Windows\System32\PING.EXE", "-n", "4", "127.0.0.1"])
sess = d.attach(pid)
msgs = []
sc = sess.create_script("send({pid: Process.id, arch: Process.arch, modules: Process.enumerateModules().length});")
sc.on("message", lambda m, data: msgs.append(m))
sc.load(); d.resume(pid); time.sleep(2)
print("spawned", pid, "messages", msgs)
sess.detach(); d.kill(pid)
'@
  Set-Content -LiteralPath $env:TEMP\frida_t.py -Value $py -Encoding ascii
  & C:\Py312\python.exe -I "$env:TEMP\frida_t.py" 2>&1
}
Log 'DONE2'
$p.Close()
