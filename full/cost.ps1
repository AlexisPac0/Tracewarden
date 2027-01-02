param([string]$Setup)
$ErrorActionPreference='Continue'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
$program='C:\Program Files\Tracewarden'; $cli="$program\tracewarden.exe"; $data='C:\ProgramData\Tracewarden'
"$((Get-CimInstance Win32_OperatingSystem).Caption), $env:NUMBER_OF_PROCESSORS processors"
Start-Process $Setup '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART' -Wait
function Ready { for($i=0;$i -lt 40;$i++){ if((& $cli status 2>$null) -match 'connected: '){ break }; Start-Sleep 1 }; Start-Sleep 30 }
function Used { $s=(Get-CimInstance Win32_Service -Filter "Name='TracewardenSensor'").ProcessId; $k=Get-CimInstance Win32_Process -Filter "ParentProcessId=$s and Name='powershell.exe'"; $p=Get-Process -Id $k.ProcessId; $p.TotalProcessorTime.TotalSeconds + (Get-Process -Id $s).TotalProcessorTime.TotalSeconds }
$w=New-Object -ComObject WScript.Shell; Start-Process notepad; Start-Sleep 5; $w.AppActivate('Notepad') | Out-Null
function Phase($what,$types){ $a=Used; $t=Get-Date; $n=0; while(((Get-Date)-$t).TotalSeconds -lt 120){ if($types){ $w.SendKeys('a'); $n++; Start-Sleep -Milliseconds 150 } else { Start-Sleep 1 } }; $s=((Get-Date)-$t).TotalSeconds; '{0,5:n2} % of a processor  {1} ({2} keys)' -f (100*((Used)-$a)/$s),$what,$n; gci "$data\sensor-state" -Filter trace* | % { "      $($_.Name) $($_.Length)" } }
Ready; Phase 'nobody touches it, warm up' $false; Phase 'nobody touches it' $false; Phase 'someone types' $true; Phase 'someone types, again' $true
Stop-Service TracewardenSensor; Set-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\TracewardenSensor ImagePath "`"$program\tw-sensor.exe`" --no-listeners"; Start-Service TracewardenSensor; Ready; Phase 'without: warm up' $false; Phase 'without: nobody touches it' $false; Phase 'without: someone types' $true
gc "$data\sensor-state\tw-sensor.log" | select -Last 3
