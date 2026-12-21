param([int]$Minutes = 75)
$vb = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"; $o = "C:\Users\yazz9\workspace\rea-data\spike-scratch"
$end = (Get-Date).AddMinutes($Minutes); $prev = ''
while ((Get-Date) -lt $end) {
  $st = (& $vb showvminfo rea-vm --machinereadable | Select-String '^VMState=').Line
  if ($st -notlike '*running*') { "{0} VM NOT RUNNING: {1}" -f (Get-Date -Format T), $st | Add-Content "$o\alive2_log.txt"; break }
  & $vb controlvm rea-vm keyboardputscancode 2a aa 2>$null   # Shift tap: wakes the display
  Start-Sleep 4
  & $vb controlvm rea-vm screenshotpng "$o\watch2.png" 2>$null
  $h = (Get-FileHash "$o\watch2.png" -Algorithm MD5).Hash.Substring(0, 8)
  $state = if ($h -eq $prev) { 'SAME-AS-BEFORE' } else { 'changed' }
  "{0} {1} {2}" -f (Get-Date -Format T), $h, $state | Add-Content "$o\alive2_log.txt"
  $prev = $h; Start-Sleep 56
}
"{0} watcher end" -f (Get-Date -Format T) | Add-Content "$o\alive2_log.txt"
