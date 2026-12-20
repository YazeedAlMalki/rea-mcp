param([int]$Chunk = 4096, [int]$Total = 1048576, [int]$Idle = 0, [switch]$Quit)
$ErrorActionPreference = 'Stop'
function RL($s) { $sb = New-Object System.Text.StringBuilder; while ($true) { $b = $s.ReadByte(); if ($b -lt 0) { throw 'pipe closed' }; if ($b -eq 10) { return $sb.ToString() }; [void]$sb.Append([char]$b) } }
function WL($s, $t) { $by = [Text.Encoding]::ASCII.GetBytes($t + "`n"); $s.Write($by, 0, $by.Length); $s.Flush() }
$c = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'rea-vm', [System.IO.Pipes.PipeDirection]::InOut)
$c.Connect(600000); "connected"
$first = RL $c; "first line: $first"
$rnd = New-Object Random 7; $sha = [Security.Cryptography.SHA256]::Create()
$n = [int]($Total / $Chunk); $sw = [Diagnostics.Stopwatch]::StartNew(); $bad = 0
for ($i = 0; $i -lt $n; $i++) {
  $d = New-Object byte[] $Chunk; $rnd.NextBytes($d)
  $want = ([BitConverter]::ToString($sha.ComputeHash($d)) -replace '-', '').ToLower()
  WL $c "BULK $Chunk"; $c.Write($d, 0, $d.Length); $c.Flush()
  $r = RL $c; if ($r -ne "SHA $want") { $bad++ }
  if ($i % 32 -eq 0) { "chunk $i/$n at $([int]$sw.Elapsed.TotalSeconds)s bad=$bad" }
}
"DONE chunk=$Chunk total=$Total bad=$bad in $([int]$sw.Elapsed.TotalSeconds)s ($([int]($Total/1024/$sw.Elapsed.TotalSeconds)) KiB/s)"
if ($Idle -gt 0) { "idle ${Idle}s ..."; Start-Sleep $Idle; WL $c 'PING after-idle'; "after idle: $(RL $c)" }
if ($Quit) { WL $c 'QUIT'; "quit: $(RL $c)" }
$c.Dispose()
