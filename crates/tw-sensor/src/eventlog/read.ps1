# Writes each new record of the logs that are watched, one per line: the number of the log, that of the record, then the record.
# Also asks Windows to write there who opens or changes the files of a list, and what is added to the keys that start with a session (ADR 0034).
# Also says which programs wait on a port (ADR 0037).
# Started by tw-sensor, which puts values in place of the words in capitals below. No quote other than ' can be used here,
# and no command of a module.
$ErrorActionPreference = 'Stop'
$parent = [Diagnostics.Process]::GetProcessById(PARENT)
$logs = @(
    @{ Name = 'Security'; Ids = @(1102, 4624, 4625, 4657, 4663, 4688, 4697, 4698, 4720, 4732); At = [long]AT0 },
    @{ Name = 'System'; Ids = @(104); At = [long]AT1 },
    @{ Name = 'Microsoft-Windows-Windows Defender/Operational'; Ids = @(1116, 5001, 5010, 5012); At = [long]AT2 }
)
$out = [IO.StreamWriter]::new([Console]::OpenStandardOutput(), [Text.UTF8Encoding]::new($false))
$out.NewLine = [string][char]10
# The longest text of a field that is kept, when the whole is too long: spaces that hide the end of a command were taken away before.
$long = [regex]::new('>((?:[^<&]|&#?\w+;){6000})[^<]*<')
$ends = [regex]::new('[\r\n]+')
$spaces = [regex]::new('\s{2,}')

function Send($number, $record) {
    $xml = $ends.Replace($record.ToXml(), ' ')
    if ($xml.Length -gt 20000) { $xml = $long.Replace($spaces.Replace($xml, ' '), '>$1<') }
    $out.WriteLine('{0} {1} {2}', $number, $record.RecordId, $xml)
}

function Open($log, $where) {
    $query = [Diagnostics.Eventing.Reader.EventLogQuery]::new($log.Name, 'LogName', $where)
    [Diagnostics.Eventing.Reader.EventLogReader]::new($query)
}

function Look($number, $log, $reader) {
    $reader.Seek('End', 0)
    $last = $reader.ReadEvent()
    if ($null -eq $last) { return }
    # The first time ever: from now on.
    if ($log.At -lt 0) {
        $log.At = $last.RecordId
        $log.Mark = $last.Bookmark
        $out.WriteLine('{0} {1} ', $number, $log.At)
        return
    }
    if ($last.RecordId -eq $log.At) { $log.Mark = $last.Bookmark; return }
    # Its numbers start again: it is another log.
    if ($last.RecordId -lt $log.At) { $log.At = [long]0; $log.Mark = $null }
    if ($null -eq $log.Mark) {
        # Windows looks through the whole log for this: only when it starts.
        $reader.Dispose()
        $reader = Open $log ('*[System[EventRecordID > ' + $log.At + ']]')
    } else {
        # From the last one read, which may be gone: then from the one after it.
        $reader.Seek($log.Mark, 0)
    }
    try {
        while ($null -ne ($record = $reader.ReadEvent())) {
            if ($record.RecordId -gt $log.At) {
                if ($log.Ids -contains $record.Id) { Send $number $record }
                $log.At = $record.RecordId
                $log.Mark = $record.Bookmark
            }
            $record.Dispose()
        }
    } finally { $reader.Dispose() }
}

$sid = [Security.Principal.SecurityIdentifier]
$everyone = $sid::new('S-1-1-0')
$none = [Security.AccessControl.InheritanceFlags]::None
$inside = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
$here = [Security.AccessControl.PropagationFlags]::None
$success = [Security.AccessControl.AuditFlags]::Success
$rule = [Security.AccessControl.FileSystemAuditRule]
$rules = @{
    R = $rule::new($everyone, 'ReadData', $none, $here, $success)
    W = $rule::new($everyone, 'WriteData, AppendData, Delete', $none, $here, $success)
    S = $rule::new($everyone, 'WriteData, AppendData', $inside, $here, $success)
}
$ofKey = [Security.AccessControl.RegistryAuditRule]::new($everyone, 'SetValue', $none, $here, $success)
$list = 'LIST'

# Whether these rules hold the one that is wanted.
function Has($found, $wanted, $rights) {
    foreach ($one in $found) {
        if ($one.IdentityReference -eq $everyone -and ($one.$rights -band $wanted.$rights) -eq $wanted.$rights -and $one.AuditFlags -band 1) { return $true }
    }
    return $false
}

# Asks for the rule of a file or a folder, if it is not there: a program that saves a file anew loses it.
function Watch($how, $path) {
    $io = if ($how -eq 'S') { [IO.Directory] } else { [IO.File] }
    $info = $io::GetAccessControl($path, 'Audit')
    if (Has $info.GetAuditRules($true, $false, $sid) $rules[$how] 'FileSystemRights') { return }
    $info.AddAuditRule($rules[$how])
    $io::SetAccessControl($path, $info)
}

function WatchKey($root, $name) {
    $rights = [Security.AccessControl.RegistryRights]'ReadPermissions, ChangePermissions, TakeOwnership'
    $key = $root.OpenSubKey($name, 'ReadWriteSubTree', $rights)
    # A new user may not have it, and whoever makes it would not be told: it is made empty, as Windows does.
    if ($null -eq $key) { $root.CreateSubKey($name).Dispose(); $key = $root.OpenSubKey($name, 'ReadWriteSubTree', $rights) }
    try {
        $info = $key.GetAccessControl('Audit')
        if (Has $info.GetAuditRules($true, $false, $sid) $ofKey 'RegistryRights') { return }
        $info.AddAuditRule($ofKey)
        $key.SetAccessControl($info)
    } finally { $key.Dispose() }
}

function WatchAll {
    $failed = 0
    if ([IO.File]::Exists($list)) {
        foreach ($line in [IO.File]::ReadAllLines($list)) {
            try { Watch $line.Substring(0, 1) $line.Substring(2) } catch { $failed++ }
        }
    }
    $machine = [Microsoft.Win32.Registry]::LocalMachine
    $users = [Microsoft.Win32.Registry]::Users
    foreach ($end in 'Run', 'RunOnce') {
        foreach ($start in 'SOFTWARE', 'SOFTWARE\WOW6432Node') {
            try { WatchKey $machine ($start + '\Microsoft\Windows\CurrentVersion\' + $end) } catch { $failed++ }
        }
        foreach ($user in $users.GetSubKeyNames()) {
            if ($user -notmatch '^S-1-(5-21|12-1)-[\d-]+$') { continue }
            try { WatchKey $users ($user + '\SOFTWARE\Microsoft\Windows\CurrentVersion\' + $end) } catch { $failed++ }
        }
    }
    $out.WriteLine('= {0}', $failed)
}

# The ports of the last look: 1 for one whose program was not found yet.
$open = $null

# The number of a process, its account and its program.
function Who($id, $known) {
    if ($known.ContainsKey($id)) { return $known[$id] }
    $who = '0 - unknown'
    # Windows itself, which waits for its own services and for whoever asks it to: shared folders, web servers.
    if ($id -eq 4) { $who = '4 S-1-5-18 System' }
    else {
        try {
            $process = [wmi]('Win32_Process.Handle=''' + $id + '''')
            $path = $process.ExecutablePath
            if (-not $path) { $path = $process.Name }
            $who = '{0} {1} {2}' -f $id, $process.GetOwnerSid().Sid, $path
        } catch { }
    }
    $known[$id] = $who
    return $who
}

function Endpoint($protocol, $address, $port) { '{0} {1} {2}' -f $protocol, ([string]$address -replace '%.*'), $port }

# Says who waits on a port that was not there at the last look. Only then is Windows asked for the programs, which takes longer.
function LookAtPorts {
    $net = [Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
    $now = @{}
    foreach ($one in $net.GetActiveTcpListeners()) { $now[(Endpoint 'tcp' $one.Address $one.Port)] = 0 }
    # On UDP, a port that Windows picked waits for an answer.
    foreach ($one in $net.GetActiveUdpListeners()) { if ($one.Port -lt PICKED) { $now[(Endpoint 'udp' $one.Address $one.Port)] = 0 } }
    $first = $null -eq $script:open
    if ($first) { $script:open = @{} }
    $new = @(foreach ($where in $now.Keys) { if ($script:open[$where] -ne 0) { $where } })
    if ($new.Count -gt 0) {
        $holders = @{}
        foreach ($ask in @(@('tcp', 'MSFT_NetTCPConnection WHERE State = 2'), @('udp', 'MSFT_NetUDPEndpoint'))) {
            if (-not ($new -like ($ask[0] + ' *'))) { continue }
            $search = [Management.ManagementObjectSearcher]::new('root\StandardCimv2', 'SELECT LocalAddress, LocalPort, OwningProcess FROM ' + $ask[1])
            foreach ($one in $search.Get()) {
                $where = Endpoint $ask[0] $one.LocalAddress $one.LocalPort
                if (-not $holders.ContainsKey($where)) { $holders[$where] = [int]$one.OwningProcess }
            }
        }
        $known = @{}
        foreach ($where in $new) {
            # A port opened for both IPv4 and IPv6 is only in the second list.
            $id = $holders[$where]
            if ($null -eq $id) { $id = $holders[($where -replace ' 0\.0\.0\.0 ', ' :: ')] }
            if ($null -ne $id) { $out.WriteLine('+ {0} {1}', $where, (Who $id $known)) }
            # It may have just ended: the next look says.
            elseif ($script:open[$where] -eq 1) { $out.WriteLine('+ {0} 0 - unknown', $where) }
            else { $now[$where] = 1 }
        }
    }
    $script:open = $now
    if ($first) { $out.WriteLine('+') }
}

$ports = PORTS
$blind = $false
$listed = $null
$turn = 0
while (-not $parent.HasExited) {
    for ($number = 0; $number -lt $logs.Count; $number++) {
        $log = $logs[$number]
        # A log that cannot be read, such as that of an antivirus that is not there, is tried again each minute.
        if ($log.Rest -gt 0) { $log.Rest--; continue }
        # A new one each time: a reader does not see what came after it was made.
        $reader = $null
        try {
            $reader = Open $log '*'
            Look $number $log $reader
        }
        catch [IO.IOException] { exit 3 }
        catch {
            if (-not $log.Failed) { $out.WriteLine('{0} !', $number) }
            $log.Failed = $true
            $log.Rest = 120
            continue
        }
        finally { if ($null -ne $reader) { $reader.Dispose() } }
        $log.Failed = $false
    }
    if ($list -ne '') {
        # Each half minute, and at once when the list changed.
        $now = [IO.File]::GetLastWriteTimeUtc($list)
        if ($now -ne $listed -or $turn % 60 -eq 0) { $listed = $now; WatchAll }
    }
    if ($ports -and $turn % 4 -eq 0) {
        try { LookAtPorts; $blind = $false }
        catch [IO.IOException] { exit 3 }
        catch {
            if (-not $blind) { $out.WriteLine('+ !') }
            $blind = $true
        }
    }
    # Says that it is alive, every five seconds.
    if ($turn % 10 -eq 0) { $out.WriteLine('.') }
    $out.Flush()
    $turn++
    [Threading.Thread]::Sleep(500)
}
