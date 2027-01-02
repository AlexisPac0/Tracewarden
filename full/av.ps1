param([string]$Setups)
$ErrorActionPreference='Continue'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
"$((Get-CimInstance Win32_OperatingSystem).Caption) $env:PROCESSOR_ARCHITECTURE"
$program='C:\Program Files\Tracewarden'
foreach($v in gci $Setups -Directory | sort Name){ $s=gci $v.FullName -Recurse -Filter *.exe | select -First 1; if(-not $s){ "nothing in $($v.Name)"; continue }
  Start-Process $s.FullName '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART' -Wait; Start-Sleep 4; $to="C:\scan\$($v.Name)"; mkdir $to -Force | Out-Null; copy "$program\*.exe" $to; copy $s.FullName "$to\setup.exe"; "$($v.Name): $(& "$to\tracewarden.exe" --version), $(@(gci $to).Count) files" }
$u=gci $program -Filter 'unins*.exe' | select -First 1; Start-Process $u.FullName '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART' -Wait; Start-Sleep 3
$x=(Get-MpPreference).ExclusionPath; "excluded: $($x -join ' ')"; Set-MpPreference -DisableRealtimeMonitoring $true -EA SilentlyContinue; if($x){ Remove-MpPreference -ExclusionPath $x }
$mp="$env:ProgramFiles\Windows Defender\MpCmdRun.exe"; $p=gci 'C:\ProgramData\Microsoft\Windows Defender\Platform' -Directory -EA SilentlyContinue | sort Name | select -Last 1; if($p){ $mp="$($p.FullName)\MpCmdRun.exe" }
function Scan($when){ $s=Get-MpComputerStatus; "== $when : signatures $($s.AntivirusSignatureVersion) of $($s.AntivirusSignatureLastUpdated), engine $($s.AMEngineVersion)"
  foreach($f in gci C:\scan -Recurse -File | sort FullName){ $o=(& $mp -Scan -ScanType 3 -File $f.FullName -DisableRemediation 2>&1 | Out-String); $t=[regex]::Matches($o,'Threat\s*:\s*(\S+)') | % { $_.Groups[1].Value }; if($o -match 'found no threats'){ "  clean  $($f.FullName.Substring(8))" } else { "  FOUND  $($f.FullName.Substring(8))  $($t -join ' ')  $(if(-not $t){ ($o -replace '\s+',' ').Trim() })" } } }
Scan 'as the machine comes'
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational';Id=1116} -MaxEvents 60 -EA SilentlyContinue | % { $m=$_.Message; $n=[regex]::Match($m,'Name:\s*(\S+)').Groups[1].Value; $q=[regex]::Match($m,'Path:\s*(.+)').Groups[1].Value.Trim(); "  $n $q" } | sort -Unique | select -First 40
