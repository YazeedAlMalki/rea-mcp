$c = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'rea-vm', [System.IO.Pipes.PipeDirection]::In)
$c.Connect(900000)
"$(Get-Date -f T) connected" | Out-File guest_log.txt
$sb = New-Object Text.StringBuilder
while ($true) {
  $b = $c.ReadByte(); if ($b -lt 0) { "$(Get-Date -f T) pipe closed" | Add-Content guest_log.txt; break }
  if ($b -eq 10) { $l = $sb.ToString(); $sb.Clear() | Out-Null; "$(Get-Date -f T) $l" | Add-Content guest_log.txt; if ($l -eq 'DONE') { break } } else { [void]$sb.Append([char]$b) }
}
