# Installs Tracewarden on Windows from a release build, or removes it. See docs/INSTALL.md.
#
# In a terminal of an administrator:
#
#   powershell -ExecutionPolicy Bypass -File packaging\windows\install.ps1            install, or update
#   powershell -ExecutionPolicy Bypass -File packaging\windows\install.ps1 -Remove    remove; keeps the configuration and the journal
#
# -User NAME: who may read the alerts besides administrators (by default, whoever is at the screen).
param([switch]$Remove, [string]$User)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
Set-Location (Join-Path $PSScriptRoot '..\..')

$Program = 'C:\Program Files\Tracewarden'
$Data = 'C:\ProgramData\Tracewarden'
$Before = "$Data\audit-before.csv"
$FirewallBefore = "$Data\firewall-before.csv"
$Firewall = "$Data\firewall"
$Shortcut = 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Tracewarden.lnk'
$Core = 'TracewardenCore'
$Sensor = 'TracewardenSensor'
$Act = 'TracewardenAct'
$CommandsKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
$CommandsName = 'ProcessCreationIncludeCmdLine_Enabled'
$Task = 'Tracewarden notifications'
$NameKey = 'HKLM:\SOFTWARE\Classes\AppUserModelId\Tracewarden'
$AddressKey = 'HKLM:\SOFTWARE\Classes\tracewarden'
$PathKey = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment'

$Programs = 'tw-core', 'tw-sensor', 'tw-act', 'tracewarden', 'tracewarden-notify'

# By SID, because names change with the language.
$System = '*S-1-5-18'
$Administrators = '*S-1-5-32-544'
$Users = '*S-1-5-32-545'
$FirewallService = '*S-1-5-80-3088073201-1464728630-1879813800-1107566885-823218052'  # NT SERVICE\mpssvc, the same everywhere

# What Windows must write in its event log (ADR 0032), with what is asked of it: 1 success, 2 failure, 3 both.
$Audits = [ordered]@{
    '{0CCE922B-69AE-11D9-BED3-505054503030}' = 1   # programs that start
    '{0CCE921D-69AE-11D9-BED3-505054503030}' = 1   # files that are watched
    '{0CCE921E-69AE-11D9-BED3-505054503030}' = 1   # keys of the registry that are watched
    '{0CCE9215-69AE-11D9-BED3-505054503030}' = 3   # logins
    '{0CCE9235-69AE-11D9-BED3-505054503030}' = 1   # accounts
    '{0CCE9237-69AE-11D9-BED3-505054503030}' = 1   # groups
    '{0CCE9211-69AE-11D9-BED3-505054503030}' = 1   # services
    '{0CCE9227-69AE-11D9-BED3-505054503030}' = 1   # tasks
}

# Runs a program of Windows, by its full path, and stops everything if it fails.
function Run([string]$Name) {
    $said = & "C:\Windows\System32\$Name.exe" @args 2>&1
    if ($LASTEXITCODE -ne 0) { throw "$Name $args failed ($LASTEXITCODE): $said" }
    $said
}

# Asks Windows not to tell any more about the files and the keys that the sensor watched (ADR 0034).
function Remove-Watches {
    $everyone = [Security.Principal.SecurityIdentifier]::new('S-1-1-0')
    $rule = [Security.AccessControl.FileSystemAuditRule]
    $rules = @{
        R = $rule::new($everyone, 'ReadData', 'None', 'None', 'Success')
        W = $rule::new($everyone, 'WriteData, AppendData, Delete', 'None', 'None', 'Success')
        S = $rule::new($everyone, 'WriteData, AppendData', 'ContainerInherit, ObjectInherit', 'None', 'Success')
    }
    $left = 0
    if (Test-Path "$Data\sensor-state\watched") {
        foreach ($line in [IO.File]::ReadAllLines("$Data\sensor-state\watched")) {
            $how, $path = $line.Substring(0, 1), $line.Substring(2)
            $io = if ($how -eq 'S') { [IO.Directory] } else { [IO.File] }
            if (-not $io::Exists($path)) { continue }
            try {
                $info = $io::GetAccessControl($path, 'Audit')
                $info.RemoveAuditRuleSpecific($rules[$how])
                $io::SetAccessControl($path, $info)
            } catch { $left++ }
        }
        Remove-Item "$Data\sensor-state\watched"
    }
    $ofKey = [Security.AccessControl.RegistryAuditRule]::new($everyone, 'SetValue', 'None', 'None', 'Success')
    $rights = [Security.AccessControl.RegistryRights]'ReadPermissions, ChangePermissions, TakeOwnership'
    $keys = foreach ($end in 'Run', 'RunOnce') {
        , @([Microsoft.Win32.Registry]::LocalMachine, "SOFTWARE\Microsoft\Windows\CurrentVersion\$end")
        , @([Microsoft.Win32.Registry]::LocalMachine, "SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\$end")
        foreach ($user in [Microsoft.Win32.Registry]::Users.GetSubKeyNames() -match '^S-1-(5-21|12-1)-[\d-]+$') {
            , @([Microsoft.Win32.Registry]::Users, "$user\SOFTWARE\Microsoft\Windows\CurrentVersion\$end")
        }
    }
    foreach ($one in $keys) {
        try {
            $key = $one[0].OpenSubKey($one[1], 'ReadWriteSubTree', $rights)
            if ($null -eq $key) { continue }
            $info = $key.GetAccessControl('Audit')
            $info.RemoveAuditRuleSpecific($ofKey)
            $key.SetAccessControl($info)
            $key.Dispose()
        } catch { $left++ }
    }
    # Who listens to the keyboard (ADR 0048): the sensor ends this itself, unless it was killed.
    foreach ($name in 'TracewardenTrace0', 'TracewardenTrace1') { cmd /c "C:\Windows\System32\logman.exe stop $name -ets >nul 2>&1" }
    Remove-Item "$Data\sensor-state\trace*" -ErrorAction SilentlyContinue
    if ($left -ne 0) { Write-Host "$left files or keys are still marked to be watched. It changes nothing: Windows does not write about them any more." }
}

# Asks the firewall to write who goes out (ADR 0040), in a small file that only administrators read. If it wrote a log for someone already, it goes on there.
function Set-FirewallLog {
    if (-not (Test-Path $FirewallBefore)) {
        Get-NetFirewallProfile | Select-Object Name, LogAllowed, LogBlocked, LogFileName, LogMaxSizeKilobytes |
            Export-Csv $FirewallBefore -NoTypeInformation -Encoding UTF8
    }
    New-Private $Firewall @("${FirewallService}:(OI)(CI)M")
    foreach ($one in Import-Csv $FirewallBefore) {
        if ('True' -in $one.LogAllowed, $one.LogBlocked) { Set-NetFirewallProfile -Name $one.Name -LogAllowed True }
        else { Set-NetFirewallProfile -Name $one.Name -LogAllowed True -LogFileName "$Firewall\connections.log" -LogMaxSizeKilobytes 512 }
    }
}

function Reset-FirewallLog {
    foreach ($one in Import-Csv $FirewallBefore) {
        Set-NetFirewallProfile -Name $one.Name -LogAllowed $one.LogAllowed -LogFileName $one.LogFileName -LogMaxSizeKilobytes $one.LogMaxSizeKilobytes
    }
    Remove-Item $FirewallBefore
    # It says where this PC went: not kept. The firewall lets go of it a moment later.
    for ($turn = 0; $turn -lt 40 -and (Test-Path $Firewall); $turn++) {
        Remove-Item $Firewall -Recurse -Force -ErrorAction SilentlyContinue
        if (Test-Path $Firewall) { Start-Sleep 1 }
    }
    if (Test-Path $Firewall) { Write-Host "$Firewall is still held by the firewall. It can be removed after a restart." }
}

function Test-Service([string]$Name) {
    $null -ne (Get-Service -Name $Name -ErrorAction SilentlyContinue)
}

function Set-Audit([string]$Guid, [int]$Value) {
    $success = if ($Value -band 1) { 'enable' } else { 'disable' }
    $failure = if ($Value -band 2) { 'enable' } else { 'disable' }
    Run auditpol /set "/subcategory:$Guid" "/success:$success" "/failure:$failure" | Out-Null
}

# What was asked before the first installation: the last column of the copy that auditpol made.
function Get-AuditBefore {
    $values = @{}
    foreach ($line in Get-Content $Before) {
        if ($line -match '(\{[0-9A-Fa-f-]{36}\}).*,(\d)\s*$') { $values[$Matches[1].ToUpper()] = [int]$Matches[2] }
    }
    $values
}

# Adds the folder of the programs to PATH, or removes it, without touching the variables inside the others.
function Set-Path([bool]$Wanted) {
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($PathKey, $true)
    try {
        $path = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
        $parts = @($path.Split(';') | Where-Object { $_ -and $_ -ne $Program })
        if ($Wanted) { $parts += $Program }
        $new = $parts -join ';'
        if ($new -ne $path) { $key.SetValue('Path', $new, 'ExpandString') }
    } finally { $key.Close() }
    # Tells the desktop, so that a new terminal knows it.
    [Environment]::SetEnvironmentVariable('TRACEWARDEN_INSTALL', $null, 'Machine')
}

# Makes a folder that nobody has a right on but Windows, the administrators, and who is given.
function New-Private([string]$Path, [string[]]$Rights) {
    New-Item -ItemType Directory -Force -Path $Path | Out-Null
    Run icacls $Path /setowner $Administrators /q | Out-Null
    Run icacls $Path /inheritance:r /grant:r "${System}:(OI)(CI)F" "${Administrators}:(OI)(CI)F" @Rights /q | Out-Null
}

$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'run it as an administrator: right click on Terminal or PowerShell, Run as administrator'
}

foreach ($service in $Act, $Sensor, $Core) {
    if (Test-Service $service) { Stop-Service -Name $service -Force }
}
Get-ScheduledTask -TaskName $Task -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false
Get-Process -Name 'tracewarden-app', 'tracewarden-notify' -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$Program\*" } | Stop-Process -Force

if ($Remove) {
    foreach ($service in $Act, $Sensor, $Core) {
        if (Test-Service $service) { Run sc delete $service | Out-Null }
    }
    Remove-Watches
    # The network that was cut, and the programs that were shut out: nobody is left offline by a program that is gone.
    Get-NetFirewallRule -Group Tracewarden -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    if (Test-Path $FirewallBefore) { Reset-FirewallLog }
    if (Test-Path $Before) {
        $values = Get-AuditBefore
        foreach ($guid in $Audits.Keys) {
            if ($values.ContainsKey($guid)) { Set-Audit $guid $values[$guid] } else { Set-Audit $guid 0 }
        }
        if (-not (Test-Path "$Data\commands-before")) {
            Remove-ItemProperty -Path $CommandsKey -Name $CommandsName -ErrorAction SilentlyContinue
        }
        Remove-Item $Before, "$Data\commands-before" -ErrorAction SilentlyContinue
    }
    Set-Path $false
    Remove-Item $Shortcut, $NameKey, $AddressKey -Recurse -ErrorAction SilentlyContinue
    # Its installer, if there is one, removes what is its own (ADR 0038).
    if (Test-Path $Program) { Get-ChildItem $Program -Force -Exclude setup | Remove-Item -Recurse -Force }
    if ((Test-Path $Program) -and -not (Test-Path "$Program\setup")) { Remove-Item $Program }
    Write-Host "Removed. Windows and its firewall write what they did before."
    Write-Host "Kept: $Data, with the configuration and the journal."
    exit 0
}

$built = if ($env:BUILD_DIR) { $env:BUILD_DIR } else { 'target\release' }
$app = if ($env:APP_BUILD_DIR) { $env:APP_BUILD_DIR } else { 'app\src-tauri\target\release' }
foreach ($name in $Programs) {
    if (-not (Test-Path "$built\$name.exe")) { throw "$built\$name.exe is missing: run cargo build --release -p tw-core -p tw-sensor -p tw-act -p tw-cli first" }
}

if (-not $User) { $User = (Get-CimInstance Win32_ComputerSystem).UserName }
if (-not $User) { $User = [Security.Principal.WindowsIdentity]::GetCurrent().Name }
$reader = '*' + ([Security.Principal.NTAccount]$User).Translate([Security.Principal.SecurityIdentifier]).Value

# The programs and the rules: only administrators write there.
New-Item -ItemType Directory -Force -Path $Program | Out-Null
foreach ($name in $Programs) { Copy-Item "$built\$name.exe" $Program -Force }
if (Test-Path "$app\tracewarden-app.exe") {
    Copy-Item "$app\tracewarden-app.exe" $Program -Force
    $link = (New-Object -ComObject WScript.Shell).CreateShortcut($Shortcut)
    $link.TargetPath = "$Program\tracewarden-app.exe"
    $link.Save()
    # What a click on a notification opens (ADR 0045).
    New-Item -Path "$AddressKey\shell\open\command" -Force | Out-Null
    Set-ItemProperty -Path $AddressKey -Name '(default)' -Value 'URL:Tracewarden'
    Set-ItemProperty -Path $AddressKey -Name 'URL Protocol' -Value ''
    Set-ItemProperty -Path "$AddressKey\shell\open\command" -Name '(default)' -Value "`"$Program\tracewarden-app.exe`" `"%1`""
} elseif (Test-Path "$Program\tracewarden-app.exe") {
    Write-Host 'The application was not built this time: the one installed before is kept.'
}
# One rule that was changed by hand is kept beside, not lost; rules under other names are not touched.
foreach ($rule in Get-ChildItem rules -Directory | Get-ChildItem -Filter 'TW-*.toml' -File) {
    $folder = "$Program\rules\$($rule.Directory.Name)"
    $target = "$folder\$($rule.Name)"
    New-Item -ItemType Directory -Force -Path $folder | Out-Null
    if ((Test-Path $target) -and (Get-FileHash $target).Hash -ne (Get-FileHash $rule.FullName).Hash) {
        New-Item -ItemType Directory -Force -Path "$Program\rules.old" | Out-Null
        Copy-Item $target "$Program\rules.old" -Force
        Write-Host "$($rule.Name) replaced; the previous one is in $Program\rules.old"
    }
    Copy-Item $rule.FullName $target -Force
}
# Whoever made a file can change who writes to it: nobody but administrators, then.
Run icacls $Program /setowner $Administrators /t /q | Out-Null
Run icacls $Program /reset /t /q | Out-Null

# The services. tw-core has an account of its own, which can do nothing else.
if (-not (Test-Service $Core)) {
    New-Service -Name $Core -BinaryPathName "`"$Program\tw-core.exe`"" -DisplayName 'Tracewarden: detection and journal' `
        -Description 'Reads what the sensor sends, raises alerts and keeps the journal.' -StartupType Automatic | Out-Null
}
Run sc config $Core obj= "NT SERVICE\$Core" | Out-Null
Run sc privs $Core SeChangeNotifyPrivilege | Out-Null
if (-not (Test-Service $Sensor)) {
    New-Service -Name $Sensor -BinaryPathName "`"$Program\tw-sensor.exe`"" -DisplayName 'Tracewarden: sensor' `
        -Description 'Reads the event log of Windows and forwards it.' -StartupType Automatic | Out-Null
}
if (-not (Test-Service $Act)) {
    New-Service -Name $Act -BinaryPathName "`"$Program\tw-act.exe`"" -DisplayName 'Tracewarden: action' `
        -Description 'Ends a program that encrypts your files, if you asked for it, or says that it would have.' -StartupType Automatic | Out-Null
}
# A security agent that gave up is silent: started again, always.
foreach ($service in $Core, $Sensor, $Act) {
    Run sc failure $service reset= 86400 actions= restart/2000/restart/5000/restart/30000 | Out-Null
}

# The state. A folder for each socket, whose access list says who may connect (ADR 0031).
$coreSid = '*' + [regex]::Match((Run sc showsid $Core) -join ' ', 'S-1-5-80-[\d-]+').Value
$coreRight = "${coreSid}:(OI)(CI)F"
New-Private $Data @("${Users}:(OI)RX", "${coreSid}:(OI)RX")
New-Private "$Data\state" @($coreRight)
New-Private "$Data\sensor" @($coreRight)
New-Private "$Data\act" @($coreRight)
New-Private "$Data\api" @($coreRight, "${reader}:(OI)(IO)W")
New-Private "$Data\sensor-state" @()
New-Private "$Data\act-state" @()

# What Windows writes in its event log, and what it wrote before.
if (-not (Test-Path $Before)) {
    Run auditpol /backup "/file:$Before" | Out-Null
    $already = Get-ItemProperty -Path $CommandsKey -Name $CommandsName -ErrorAction SilentlyContinue
    if ($null -ne $already) { New-Item -ItemType File -Path "$Data\commands-before" | Out-Null }
}
$values = Get-AuditBefore
foreach ($guid in $Audits.Keys) {
    $value = $Audits[$guid]
    if ($values.ContainsKey($guid)) { $value = $value -bor $values[$guid] }
    Set-Audit $guid $value
}
New-Item -Path $CommandsKey -Force | Out-Null
Set-ItemProperty -Path $CommandsKey -Name $CommandsName -Value 1 -Type DWord

try { Set-FirewallLog }
catch { Write-Host "The firewall of Windows cannot say which programs go to the Internet, so nothing watches that: $_" }

Set-Path $true
Start-Service $Core
Start-Service $Sensor
Start-Service $Act

# The notifications, in the session of the user, with the name that they show.
New-Item -Path $NameKey -Force | Out-Null
Set-ItemProperty -Path $NameKey -Name DisplayName -Value 'Tracewarden'
Copy-Item 'app\src-tauri\icons\icon.png' "$Program\tracewarden.png" -Force
Set-ItemProperty -Path $NameKey -Name IconUri -Value "$Program\tracewarden.png"
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 10 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName $Task -Action (New-ScheduledTaskAction -Execute "$Program\tracewarden-notify.exe") `
    -Trigger (New-ScheduledTaskTrigger -AtLogOn -User $User) -Settings $settings `
    -Principal (New-ScheduledTaskPrincipal -UserId $User -LogonType Interactive -RunLevel Limited) | Out-Null
# At the next login if the session of this user is not open now.
Start-ScheduledTask -TaskName $Task -ErrorAction SilentlyContinue

Write-Host ''
Write-Host "Installed and started. $User can see the alerts. In a new terminal:"
Write-Host '  tracewarden status'
Write-Host '  tracewarden audit            # as an administrator'
if (Test-Path "$Program\tracewarden-app.exe") { Write-Host '  Tracewarden, in the Start menu' }
