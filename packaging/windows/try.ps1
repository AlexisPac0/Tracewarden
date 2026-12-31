# Installs Tracewarden on a machine that is thrown away, does what an intruder would, and looks for the alerts. For the CI (docs/INSTALL.md).
# Nothing here harms, but it empties a log, makes an account and removes it: do not run it on your own machine.
$ErrorActionPreference = 'Stop'
if (-not $env:CI) { throw 'only for a machine that is thrown away' }
Set-Location (Join-Path $PSScriptRoot '..\..')
$cli = 'C:\Program Files\Tracewarden\tracewarden.exe'
$data = 'C:\ProgramData\Tracewarden'
$password = 'Tw-' + [guid]::NewGuid().ToString().Substring(0, 11)  # net user asks a question past 14

function Show-Logs {
    Get-Service Tracewarden* | Format-Table Name, Status
    foreach ($log in "$data\act-state\tw-act.log", "$data\state\tw-core.log", "$data\sensor-state\tw-sensor.log") {
        "== $log"
        Get-Content $log -ErrorAction Continue
    }
}

# Someone without any right, who may see the alerts, and someone else who may not.
foreach ($name in 'tw-reader', 'tw-other') { net user $name $password /add | Out-Null }
# The files of someone who lives here: a key, and a few hundred photos and documents.
$home_ = $env:USERPROFILE
New-Item -ItemType Directory -Force "$home_\.ssh", "$home_\Pictures\2026", "$home_\Documents\work" | Out-Null
'not a key' | Set-Content "$home_\.ssh\id_ed25519"
$text = 'All work and no play. ' * 40
function New-Files { 1..150 | ForEach-Object { $text | Set-Content "$home_\Pictures\2026\$_.svg"; $text | Set-Content "$home_\Documents\work\$_.txt" } }
New-Files
# What the firewall does before, to be found again after.
$wall = Get-NetFirewallProfile | Select-Object Name, LogAllowed, LogBlocked, LogFileName, LogMaxSizeKilobytes | Out-String
$install = 'packaging\windows\install.ps1'
& powershell -NoProfile -ExecutionPolicy Bypass -File $install -User tw-reader
if ($LASTEXITCODE -ne 0) { Show-Logs; throw 'the installation failed' }
# A second time, as an update does.
& powershell -NoProfile -ExecutionPolicy Bypass -File $install -User tw-reader
if ($LASTEXITCODE -ne 0) { Show-Logs; throw 'the update failed' }
Start-Sleep 15

# What an intruder does.
$ErrorActionPreference = 'Continue'
$address = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -ne '127.0.0.1' | Select-Object -First 1).IPAddress
cmd /c 'vssadmin delete shadows /for=Q: /quiet'
powershell -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIABoAGkA
schtasks /create /tn tw-test /tr 'cmd /c exit' /sc once /st 23:59 /f
schtasks /delete /tn tw-test /f
net user tw-hidden $password /add
net localgroup Administrators tw-hidden /add
net user tw-hidden /delete
wevtutil cl 'Windows PowerShell'
cmd /c "type `"$home_\.ssh\id_ed25519`"" | Out-Null
reg add 'HKCU\Software\Microsoft\Windows\CurrentVersion\Run' /v tw-test /d 'C:\Users\Public\tw-test.exe' /f
reg delete 'HKCU\Software\Microsoft\Windows\CurrentVersion\Run' /v tw-test /f
Copy-Item C:\Windows\System32\whoami.exe "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup\tw-test.exe"
Remove-Item "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup\tw-test.exe"
# Programs that wait: one of PowerShell for everyone, one of PowerShell for this machine only, and a small server.
$doors = foreach ($door in 'Any, 4444', 'Loopback, 4445') {
    Start-Process powershell "-NoProfile -Command `$door = [Net.Sockets.TcpListener]::new([Net.IPAddress]::$door); `$door.Start(); Start-Sleep 900" -PassThru
}
$doors += Start-Process python '-m http.server 8765' -PassThru
# Turns those photos and documents to noise, and renames them.
$noise = Start-Process powershell '-NoProfile -File packaging\windows\noise.ps1' -PassThru
# Programs that go out: a copy of an honest one where nobody installs any, by its short name, and gone at once; a script beside it; PowerShell, to a port
# that is not of a site.
$odd = "$env:LOCALAPPDATA\Temp\a folder of a lab"
New-Item -ItemType Directory -Force $odd | Out-Null
Copy-Item C:\Windows\System32\curl.exe "$odd\tw-lab-tool.exe"
$short = (New-Object -ComObject Scripting.FileSystemObject).GetFile("$odd\tw-lab-tool.exe").ShortPath
& $short -s -o NUL http://example.com/
Remove-Item "$odd\tw-lab-tool.exe"
'with CreateObject("MSXML2.ServerXMLHTTP") : .open "GET", "http://example.com/", false : .send : end with' | Set-Content "$odd\tw-lab-script.vbs"
cscript //nologo "$odd\tw-lab-script.vbs"
powershell -NoProfile -Command '$null = [Net.Sockets.TcpClient]::new().Connect(''example.com'', 2082)'
1..9 | ForEach-Object { net use "\\$address\ipc$" /user:tw-other "wrong$_" /persistent:no }
$ErrorActionPreference = 'Stop'

# As each of the two.
function Ask([string]$name, [string[]]$question) {
    $secret = ConvertTo-SecureString $password -AsPlainText -Force
    $who = New-Object Management.Automation.PSCredential $name, $secret
    $out = "C:\Users\Public\$name.txt"
    $done = Start-Process $cli -ArgumentList $question -Credential $who -Wait -PassThru -WorkingDirectory C:\ -RedirectStandardOutput $out -RedirectStandardError "$out.err"
    [pscustomobject]@{ Code = $done.ExitCode; Text = (Get-Content -Raw $out) + (Get-Content -Raw "$out.err") }
}

# A rule that raised something: status shows them all.
function Raised([string]$rule) { "$rule \([^)]*\): [1-9]" }
$wanted = 'TW-WIN-002', 'TW-WIN-003', 'TW-WIN-004', 'TW-WIN-005', 'TW-WIN-012', 'TW-WIN-019', 'TW-FIL-007', 'TW-FIL-014', 'TW-NET-002', 'TW-NET-017', 'TW-NET-018 \([^)]*\): [2-9]', 'TW-NET-020', 'TW-NET-022', 'target.name "tw-test"', 'target.name "tw-test.exe"', 'actor.exe.*powershell'
for ($turn = 0; $turn -lt 20; $turn++) {
    Start-Sleep 2
    $said = (& $cli status) -join "`n"
    $missing = @($wanted | Where-Object { $said -notmatch $(if ($_ -match '^TW-[A-Z]+-\d+$') { Raised $_ } else { $_ }) })
    if ($missing.Count -eq 0) { break }
}
$said
Show-Logs
if ($missing.Count -ne 0) { throw "no alert for $missing" }
if ($said -match 'port_number 4445') { throw 'a port for this machine only is an alert' }

# At first, it only says what it would have done.
$said = (& $cli pauses) -join "`n"
$said
if ($said -notmatch 'SIMULATION' -or $said -notmatch "powershell.exe \(process $($noise.Id) .*\n.*would have been ended") { throw 'nothing would have been ended' }
if ($noise.HasExited) { throw 'a simulation ended the program' }
$noise | Stop-Process -Force
# Then for real, on new files.
Remove-Item "$home_\Pictures\2026\*", "$home_\Documents\work\*"
New-Files
& $cli stopping on ransomware
Restart-Service TracewardenSensor
Start-Sleep 20
$noise = Start-Process powershell '-NoProfile -File packaging\windows\noise.ps1' -PassThru
$since = Get-Date
if (-not $noise.WaitForExit(40000)) { Show-Logs; throw 'the program goes on' }
$left = @(Get-ChildItem "$home_\Pictures\2026\*.svg", "$home_\Documents\work\*.txt").Count
"== ended after $([int]((Get-Date) - $since).TotalSeconds) s, $left files of 300 saved"
Start-Sleep 3
$said = (& $cli pauses) -join "`n"
$said
if ($said -notmatch 'encrypted files: ended') { throw 'it was not Tracewarden that ended it' }
& $cli stopping simulate
if (((& $cli pauses) -join "`n") -notmatch 'encrypt your files: SIMULATION') { throw 'it is still for real' }
Restart-Service TracewardenCore

# There is none on this machine, and it says so, once it has started again.
Start-Sleep 5
$usb = (& $cli devices) -join "`n"
if ($usb -notmatch 'plugged into USB, \d+ known') { throw "USB is not watched: $usb" }
$reader = Ask 'tw-reader' @('status')
"== tw-reader: $($reader.Code)"
$other = Ask 'tw-other' @('status')
"== tw-other: $($other.Code) $($other.Text)"
if ($reader.Code -ne 0 -or $reader.Text -notmatch 'rules     \d+ loaded') { throw "tw-reader cannot see the alerts: $($reader.Text)" }
if ($other.Code -eq 0) { throw 'tw-other sees the alerts' }
# Both services started again, and the programs still wait. The machine may start one of its own just then: that one is new.
$new = @([regex]::Matches($reader.Text, '(?m)^ +#\d+ \S+ \S+ TW-NET-0\d+ .*\n.*') | ForEach-Object { $_.Value })
$new
if ($new -match 'python\.exe|powershell\.exe|cscript\.exe|tw-lab') { throw 'a program that is known is new again' }
$doors | Stop-Process -Force

# The webcam, as this user would see it, and a notification.
$spy = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam\NonPackaged\C:#Users#Public#tw-spy.exe'
New-Item -Path $spy -Force | Out-Null
Set-ItemProperty -Path $spy -Name LastUsedTimeStart -Value 5 -Type QWord
Set-ItemProperty -Path $spy -Name LastUsedTimeStop -Value 0 -Type QWord
$said = (& $cli capture) -join "`n"
$said
if ($said -notmatch 'tw-spy.exe  NOT EXPECTED') { throw 'the webcam is not watched' }
$notify = Start-Process 'C:\Program Files\Tracewarden\tracewarden-notify.exe' -PassThru
Start-Sleep 12
if ($notify.HasExited) { throw 'the notifications stopped' }
$null = [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
$shown = @([Windows.UI.Notifications.ToastNotificationManager]::History.GetHistory('Tracewarden'))
"notifications shown: $($shown.Count)"
$shown | ForEach-Object { $_.Content.InnerText }
$notify | Stop-Process -Force
Remove-Item $spy

# Windows writes who listens to the keyboard for as long as the sensor runs, and no longer. Asked by name: Windows cannot always make
# the list of them all.
function Test-Trace {
    foreach ($name in 'TracewardenTrace0', 'TracewardenTrace1') {
        $null = logman query $name -ets
        if ($LASTEXITCODE -eq 0) { return $true }
    }
    return $false
}
if (-not (Test-Trace)) { Show-Logs; throw 'who listens to the keyboard is not watched' }

# What was done before the sensor starts again is not lost, and a service that dies comes back.
Stop-Service TracewardenSensor
Start-Process mshta.exe 'http://127.0.0.1:1/x.hta' -PassThru | ForEach-Object { Start-Sleep 1; $_ | Stop-Process -Force -ErrorAction SilentlyContinue }
Get-Process tw-core | Stop-Process -Force
Start-Service TracewardenSensor
Start-Sleep 12
$said = (& $cli status) -join "`n"
$said
if ($said -notmatch (Raised 'TW-WIN-009')) { Show-Logs; throw 'what happened while the sensor was stopped is lost' }

& powershell -NoProfile -ExecutionPolicy Bypass -File $install -Remove
if ($LASTEXITCODE -ne 0) { throw 'the removal failed' }
if (Get-Service Tracewarden* -ErrorAction SilentlyContinue) { throw 'a service is left' }
if (Test-Trace) { throw 'Windows still writes who listens to the keyboard' }
if (Get-ScheduledTask 'Tracewarden*' -ErrorAction SilentlyContinue) { throw 'a task is left' }
$left = [IO.File]::GetAccessControl("$home_\.ssh\id_ed25519", 'Audit').GetAuditRules($true, $true, [Security.Principal.SecurityIdentifier])
if ($left.Count -ne 0) { throw 'a file is still watched' }
if (Test-Path 'C:\Program Files\Tracewarden') { throw 'the programs are left' }
if (Test-Path 'HKLM:\SOFTWARE\Classes\tracewarden') { throw 'our addresses are left' }
$now = Get-NetFirewallProfile | Select-Object Name, LogAllowed, LogBlocked, LogFileName, LogMaxSizeKilobytes | Out-String
if ($now -ne $wall) { throw "the firewall is not as it was: $now" }
if (Test-Path "$data\firewall") { throw 'where this PC went is still written there' }
'All is well.'
