param([string]$Setup)
$ErrorActionPreference='Continue'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
$program='C:\Program Files\Tracewarden'; $cli="$program\tracewarden.exe"; $data='C:\ProgramData\Tracewarden'
Start-Process $Setup '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART' -Wait
for($i=0;$i -lt 40;$i++){ if((& $cli status 2>$null) -match 'connected: '){ break }; Start-Sleep 1 }; & $cli status | select -First 3; Start-Sleep 20
function Count($r){ $s=(& $cli status --json) -join "`n" | ConvertFrom-Json; [int]($s.rules.rules | ? id -eq $r | % { $_.alerts+$_.held_back }) }
$was=(Get-MpPreference).ExclusionPath; $was | % { Remove-MpPreference -ExclusionPath $_ }; Start-Sleep 12
$e='X5O!P%@AP[4\PZX54(P^)7CC)7}$'+'EICAR-STANDARD-ANTIVIRUS'+'-TEST-FILE!$H+H*'; mkdir C:\tw-e -Force | Out-Null
$t=Get-Date; [IO.File]::WriteAllText('C:\tw-e\e.com',$e); Start-Sleep 1; try { Get-Content C:\tw-e\e.com -EA Stop | Out-Null; 'read' } catch { 'refused by Defender' }
while((Count TW-WIN-017) -eq 0 -and ((Get-Date)-$t).TotalSeconds -lt 90){ Start-Sleep 1 }; "TW-WIN-017: $(Count TW-WIN-017) after {0:n0} s" -f ((Get-Date)-$t).TotalSeconds
$was | % { Add-MpPreference -ExclusionPath $_ }; Start-Sleep 6; "TW-WIN-001 for $(@($was).Count) exclusions: $(Count TW-WIN-001)"
(Get-WinEvent -LogName 'Microsoft-Windows-Windows Defender/Operational' -MaxEvents 8 | % { "$($_.TimeCreated.ToString('HH:mm:ss')) $($_.Id)" }) -join ', '
((& $cli status --json) -join "`n" | ConvertFrom-Json).alerts.latest | % { "$($_.severity) $($_.feature) $($_.title) | $((@($_.key)+@($_.values) | % { $_.value.text }) -join ', ')" }
Get-Content "$data\sensor-state\tw-sensor.log" | sls 'WARN|ERROR'; Get-Process tw-sensor,tw-core,tw-act | % { "$($_.Name) $([int]($_.WorkingSet64/1MB)) MB" }
