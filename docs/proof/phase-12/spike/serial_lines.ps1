param([int[]]$Lens = @(16, 64, 128, 256, 512, 1024, 2048, 4096))
$ErrorActionPreference = 'Stop'
$c = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'rea-vm', [System.IO.Pipes.PipeDirection]::InOut)
$c.Connect(600000); "connected"
function RL($s, $ms) { $sb = New-Object System.Text.StringBuilder; $buf = New-Object byte[] 1; $dl = [DateTime]::UtcNow.AddMilliseconds($ms)
  while ($true) { $t = $s.ReadAsync($buf, 0, 1); $left = ($dl - [DateTime]::UtcNow).TotalMilliseconds; if ($left -le 0 -or -not $t.Wait([int]$left)) { return $null }
    if ($t.Result -le 0) { return $null }; if ($buf[0] -eq 10) { return $sb.ToString() }; [void]$sb.Append([char]$buf[0]) } }
"first: $(RL $c 600000)"
foreach ($n in $Lens) {
  $msg = 'PING ' + ('x' * $n) + "`n"; $by = [Text.Encoding]::ASCII.GetBytes($msg)
  $sw = [Diagnostics.Stopwatch]::StartNew(); $c.Write($by, 0, $by.Length); $c.Flush()
  $r = RL $c 20000
  if ($null -eq $r) { "len $n : NO REPLY in 20s"; break }
  "len $n : reply {0} chars, {1} ms, echo-correct={2}" -f $r.Length, [int]$sw.ElapsedMilliseconds, ($r -eq ('PONG ' + ('x' * $n)))
}
$c.Dispose()
