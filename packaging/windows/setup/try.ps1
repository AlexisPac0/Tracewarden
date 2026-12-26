# Installs with the installer on a machine that is thrown away, sets off an alert, updates and removes. For the CI.
#
#   try.ps1 OLD.exe NEW.exe      as an administrator. In OLD, the rule TW-NET-002 is not the same.
param([string]$Old, [string]$New)

$ErrorActionPreference = 'Stop'
if (-not $env:CI) { throw 'only for a machine that is thrown away' }
$program = 'C:\Program Files\Tracewarden'
$data = 'C:\ProgramData\Tracewarden'
$services = 'TracewardenCore', 'TracewardenSensor', 'TracewardenAct'
$entry = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{6E0B5C0E-6B0B-4C55-9C5B-7A0D6B1F2C11}_is1'

function Install([string]$Setup) {
    $log = Join-Path $env:TEMP 'setup.log'
    $done = Start-Process $Setup '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/LOG=$log" -Wait -PassThru
    if ($done.ExitCode -ne 0) { Get-Content $log -Tail 60; throw "$Setup failed ($($done.ExitCode))" }
    foreach ($service in $services) { if ((Get-Service $service).Status -ne 'Running') { throw "$service does not run" } }
    $twice = @(Get-ChildItem "$program\setup" -Recurse -Filter 'tw-*.exe')
    if ($twice.Count -ne 0) { throw "the programs are kept twice: $twice" }
}
# Waits for a text in the status.
function Wait-For([string]$Text) {
    for ($turn = 0; $turn -lt 30; $turn++) {
        Start-Sleep 1
        # It says on its other output that it is not ready.
        $said = (cmd /c "`"$program\tracewarden.exe`" status 2>&1") -join "`n"
        if ($said -match $Text) { return }
    }
    $said
    throw "the status does not say: $Text"
}

Install $Old
Wait-For 'sensor    connected'
Wait-For 'rules     \d+ loaded, 0 refused'
Start-Sleep 15
$door = Start-Process powershell '-NoProfile -Command "$door = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Any, 4444); $door.Start(); Start-Sleep 600"' -PassThru
Wait-For 'TW-NET-017 \([^)]*\): [1-9]'
$door | Stop-Process -Force
if (-not (Test-Path 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Tracewarden.lnk')) { throw 'the application is not in the Start menu' }
"== installed: $((Get-ItemProperty $entry).DisplayName)"

# An update, over a rule that was changed by hand.
$rule = "$program\rules\network\TW-NET-002.toml"
Add-Content $rule '# mine'
$before = (Get-Process tw-core).Id
Install $New
Wait-For 'sensor    connected'
if ((Get-Process tw-core).Id -eq $before) { throw 'the old tw-core still runs' }
if ((Get-Content -Raw "$program\rules.old\TW-NET-002.toml") -notmatch '# mine') { throw 'the changed rule is lost' }
if ((Get-Content -Raw $rule) -match '# mine|# older') { throw 'the rule is not the new one' }
if (@(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' | Where-Object { $_.GetValue('DisplayName') -like 'Tracewarden*' }).Count -ne 1) { throw 'it is not in the list of programs once' }
$version = & "$program\tracewarden.exe" --version
if ($version -ne "tracewarden $((Get-ItemProperty $entry).DisplayVersion)") { throw "the program says that it is $version" }
if ((Get-Content -Raw "$program\setup\THIRD-PARTY-LICENSES.txt") -notmatch 'Permission is hereby granted') { throw 'the licenses of the libraries are not there' }
"== updated: $((Get-ItemProperty $entry).DisplayName)"

# What a click on a notification does. Those that come at once, or later, are for the window of the first.
foreach ($address in 'tracewarden:alert/1', 'tracewarden:alerts', 'tracewarden:home') { Start-Process $address }
Start-Sleep 15
Start-Process 'tracewarden:machine'
Start-Sleep 8
$windows = @(Get-Process tracewarden-app -ErrorAction SilentlyContinue)
if ($windows.Count -ne 1 -or $windows[0].MainWindowTitle -ne 'Tracewarden') { throw "not one window: $($windows.MainWindowTitle -join ', ')" }

$remove = (Get-ItemProperty $entry).UninstallString.Trim('"')
Start-Process $remove '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART' -Wait
# The uninstaller goes on in a copy of itself.
for ($turn = 0; $turn -lt 60 -and ((Test-Path $program) -or (Test-Path $entry)); $turn++) { Start-Sleep 1 }
if (Test-Path $program) { Get-ChildItem $program -Recurse; throw 'the programs are still there' }
if (Test-Path $entry) { throw 'it is still in the list of programs' }
foreach ($service in $services) { if (Get-Service $service -ErrorAction SilentlyContinue) { throw "$service is still there" } }
if (-not (Test-Path "$data\state\journal\*")) { throw 'the journal is gone' }
'All is well.'
