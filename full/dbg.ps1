param([string]$Setup)
$ErrorActionPreference='Continue'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
$log='Microsoft-Windows-Windows Defender/Operational'
function Seen($n){ Get-WinEvent -LogName $log -MaxEvents $n -EA SilentlyContinue | % { "  $($_.RecordId) $($_.TimeCreated.ToString('HH:mm:ss')) $($_.Id)" } }
"== the log before"; Get-WinEvent -ListLog $log | fl IsEnabled,RecordCount,LogMode,MaximumSizeInBytes | Out-String; Seen 8
"== exclusions"; (Get-MpPreference).ExclusionPath
$mp=Get-MpComputerStatus; "real time $($mp.RealTimeProtectionEnabled), tamper $($mp.IsTamperProtected), mode $($mp.AMRunningMode)"
$text=Get-Content full\read.ps1 -Raw
$text=$text.Replace('PARENT',"$PID").Replace('AT0','-1').Replace('AT1','-1').Replace('AT2','-1').Replace("'LIST'","''").Replace('$connections = CONNECTIONS','$connections = $false').Replace('$ports = PORTS','$ports = $false').Replace('PICKED','49152')
$text=$text.Replace("if (-not `$log.Failed) { `$out.WriteLine('{0} !', `$number) }","`$out.WriteLine('{0} ! at {1} mark {2}: {3}', `$number, `$log.At, (`$null -ne `$log.Mark), (`$_ | Out-String).Replace([string][char]10,' ').Replace([string][char]13,''))")
$text=$text.Replace('$log.Rest = 120','$log.Rest = 4')
Set-Content $env:TEMP\r.ps1 $text -Encoding utf8
$p=Start-Process powershell "-NoProfile -ExecutionPolicy Bypass -File $env:TEMP\r.ps1" -RedirectStandardOutput $env:TEMP\r.out -RedirectStandardError $env:TEMP\r.err -PassThru -WindowStyle Hidden
Start-Sleep 12

"== as in the big trial"; Get-Date -f HH:mm:ss; Add-MpPreference -ExclusionPath 'C:\tw-lab'; Start-Sleep 45; Remove-MpPreference -ExclusionPath 'C:\tw-lab'
$e='X5O!P%@AP[4\PZX54(P^)7CC)7}$'+'EICAR-STANDARD-ANTIVIRUS'+'-TEST-FILE!$H+H*'; mkdir C:\tw-e -Force | Out-Null; [IO.File]::WriteAllText('C:\tw-e\e.com',$e)
$t=Get-Date; "$($t.ToString('HH:mm:ss')) scan"; & "$env:ProgramFiles\Windows Defender\MpCmdRun.exe" -Scan -ScanType 3 -File C:\tw-e 2>&1 | Out-String; "{0:n0} s" -f ((Get-Date)-$t).TotalSeconds
1..9 | % { Start-Sleep 10; "$(Get-Date -f HH:mm:ss) service $((Get-Service WinDefend).Status) $((Get-MpComputerStatus).AMProductVersion)"; Seen 4 }
"== without the exclusions of the runner"; (Get-MpPreference).ExclusionPath | % { Remove-MpPreference -ExclusionPath $_ }
[IO.File]::WriteAllText('C:\tw-e\e2.com',$e); Start-Sleep 2; Get-Content C:\tw-e\e2.com 2>&1 | Out-Null; Start-Sleep 5; Set-MpPreference -DisableRealtimeMonitoring $true; Start-Sleep 8; "real time: $((Get-MpComputerStatus).RealTimeProtectionEnabled)"; Seen 12
Get-WinEvent -LogName $log -MaxEvents 6 -EA SilentlyContinue | ? Id -in 5013,5001 | select -First 1 | % { $_.ToXml(); $_.Message }
$p | Stop-Process -Force
"== what the script said"; Get-Content $env:TEMP\r.out | ? { $_ -notmatch '^\.$' -and $_ -notmatch '^0 \d' } | % { $_.Substring(0,[Math]::Min(900,$_.Length)) }; Get-Content $env:TEMP\r.err
Get-WinEvent -ListLog $log | fl IsEnabled,RecordCount | Out-String
