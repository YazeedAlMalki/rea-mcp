# Spike probe (not product code): echo protocol over COM1 for the Phase 12 serial-link measurements.
$ErrorActionPreference = 'Stop'
$p = New-Object System.IO.Ports.SerialPort 'COM1', 115200, 'None', 8, 'One'
$p.ReadTimeout = [System.IO.Ports.SerialPort]::InfiniteTimeout
$p.WriteTimeout = [System.IO.Ports.SerialPort]::InfiniteTimeout
$p.Open()
$s = $p.BaseStream
function ReadLine1 { $sb = New-Object System.Text.StringBuilder; while ($true) { $b = $s.ReadByte(); if ($b -lt 0) { continue }; if ($b -eq 10) { return $sb.ToString() }; [void]$sb.Append([char]$b) } }
function Send1($t) { $by = [System.Text.Encoding]::ASCII.GetBytes($t + "`n"); $s.Write($by, 0, $by.Length); $s.Flush() }
Send1 'READY'
while ($true) {
  $l = ReadLine1
  if ($l -like 'PING *') { Send1 ('PONG ' + $l.Substring(5)) }
  elseif ($l -like 'BULK *') {
    $n = [int64]$l.Substring(5); $sha = [System.Security.Cryptography.SHA256]::Create(); $buf = New-Object byte[] 65536
    while ($n -gt 0) { $k = $s.Read($buf, 0, [int][Math]::Min($buf.Length, $n)); if ($k -gt 0) { [void]$sha.TransformBlock($buf, 0, $k, $null, 0); $n -= $k } }
    [void]$sha.TransformFinalBlock($buf, 0, 0)
    Send1 ('SHA ' + ([BitConverter]::ToString($sha.Hash) -replace '-', '').ToLower())
  }
  elseif ($l -eq 'QUIT') { Send1 'BYE'; break }
}
$p.Close()
