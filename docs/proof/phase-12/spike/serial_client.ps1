param([int]$Idle = 0)
$ErrorActionPreference = 'Stop'
function RL($s) { $sb = New-Object System.Text.StringBuilder; while ($true) { $b = $s.ReadByte(); if ($b -lt 0) { throw 'pipe closed' }; if ($b -eq 10) { return $sb.ToString() }; [void]$sb.Append([char]$b) } }
function WL($s, $t) { $by = [Text.Encoding]::ASCII.GetBytes($t + "`n"); $s.Write($by, 0, $by.Length); $s.Flush() }
$c = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'rea-vm', [System.IO.Pipes.PipeDirection]::InOut)
$sw = [Diagnostics.Stopwatch]::StartNew(); $c.Connect(600000); "connected after $([int]$sw.Elapsed.TotalSeconds)s"
"first line: $(RL $c)"
$rt = @(); for ($i = 0; $i -lt 20; $i++) { $t = [Diagnostics.Stopwatch]::StartNew(); WL $c "PING $i"; $r = RL $c; $rt += $t.Elapsed.TotalMilliseconds; if ($r -ne "PONG $i") { throw "bad reply $r" } }
$srt = $rt | Sort-Object
"20 round trips ok, ms min/median/max: {0:N1} {1:N1} {2:N1}" -f $srt[0], $srt[10], $srt[19]
$data = New-Object byte[] (1MB); (New-Object Random 42).NextBytes($data)
$want = ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($data)) -replace '-', '').ToLower()
$t = [Diagnostics.Stopwatch]::StartNew(); WL $c "BULK $($data.Length)"; $c.Write($data, 0, $data.Length); $c.Flush(); $r = RL $c
"1 MiB bulk: hash match=$($r -eq "SHA $want") in $([int]$t.Elapsed.TotalSeconds)s ($([int](1024/$t.Elapsed.TotalSeconds)) KiB/s)"
if ($Idle -gt 0) { "idle ${Idle}s ..."; Start-Sleep $Idle; WL $c 'PING after-idle'; "after idle: $(RL $c)" }
WL $c 'QUIT'; "quit: $(RL $c)"; $c.Dispose()
