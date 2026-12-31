# Writes each new record of the logs that are watched, one per line: the number of the log, that of the record, then the record.
# Also asks Windows to write there who opens or changes the files of a list, and what is added to the keys that start with a session (ADR 0034).
# Also says which programs wait on a port (ADR 0037), which go to other machines (ADR 0040), which processes read a file of the list (ADR 0047), and who listens to
# the keyboard, records the screen or reads what is copied (ADR 0048). And what the maker of each program that runs wrote in it (ADR 0052), and who keeps the
# processor busy (ADR 0058), and which script or installer a program of Windows opens (ADR 0064).
# Started by tw-sensor, which puts values in place of the words in capitals below. No quote other than ' can be used here,
# and no command of a module.
$ErrorActionPreference = 'Stop'
$parent = [Diagnostics.Process]::GetProcessById(PARENT)
$logs = @(
    @{ Name = 'Security'; Ids = @(1102, 4624, 4625, 4657, 4663, 4688, 4697, 4698, 4720, 4732); Failed = 0; At = [long]AT0 },
    @{ Name = 'System'; Ids = @(104); Failed = 0; At = [long]AT1 },
    @{ Name = 'Microsoft-Windows-Windows Defender/Operational'; Ids = @(1116, 5001, 5007, 5010, 5012); Failed = 0; At = [long]AT2 },
    @{ Name = 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall'; Ids = @(2003, 2004, 2005, 2082, 2097, 2099); Failed = 0; At = [long]AT3 }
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

# The processes that started lately, by their number: the firewall says who went out up to half a minute later, often once it is gone.
$ran = @{}
$ranBefore = @{}

function Remember($id, $at, $who) {
    if ($ran.Count -ge 4000) { $script:ranBefore = $ran; $script:ran = @{} }
    $one = @{ At = $at; Who = $who; Last = $ran[$id] }
    $ran[$id] = $one
    # Windows gives the number of a process that ended to another, sometimes within seconds: those of the last minute are kept, with the one before.
    $old = $at.AddSeconds(-60)
    while ($null -ne $one.Last) {
        if ($one.At -lt $old) { $one.Last = $null } else { $one = $one.Last }
    }
}

# The short name that Windows still gives to each file: C:\Users\RUNNER~1.
function Long($path) {
    if ($path -like '?:\*~*') { try { return [IO.Path]::GetFullPath($path) } catch { } }
    return $path
}

# The process that started it, its account, its program and its command.
function About($from, $user, $path, $command) {
    $path = Long $path
    $command = $ends.Replace([string]$command, ' ')
    if ($command.Length -gt 4000) { $command = $command.Substring(0, 4000) }
    '{0} {1} {2}|{3}' -f $from, $user, $path, $command
}

# From the record of a program that starts.
function Started($record) {
    $said = $record.Properties
    if ($said.Count -lt 10) { return }
    $user = [string]$said[9].Value
    # For the one who started it, unless it says for whom.
    if ($user -eq 'S-1-0-0') { $user = $said[0].Value }
    Remember ([int]$said[4].Value) $record.TimeCreated (About $said[7].Value $user $said[5].Value $said[8].Value)
    $by = if ($said.Count -gt 13) { $said[13].Value }
    if ($control) { Runs $said[4].Value $said[7].Value $user (Long $said[5].Value) $by }
    if ($downloads) { Reads $said[4].Value $said[7].Value $user (Long $said[5].Value) $by ([string]$said[8].Value) }
}

# What a program of Windows that opens scripts and installers is given, when its whole path is in the command.
$openers = '\\(wscript|cscript|mshta|msiexec|powershell|pwsh|cmd)\.exe$'
$given = [regex]::new('[a-z]:\\[^' + [char]34 + '<>|?*]+?\.(jse?|vb[se]|wsf|hta|ps1|bat|cmd|msi)(?=[' + [char]34 + '\s]|$)', 'IgnoreCase')

function Reads($id, $from, $user, $path, $by, $command) {
    if ($path -notmatch $openers) { return }
    $file = $given.Match($command)
    if (-not $file.Success) { return }
    if (-not $by) { $by = 'unknown' }
    $out.WriteLine('^ {0} {1} {2} {3}|{4}|{5}', $id, $from, $user, $path, $by, $file.Value)
}

# What each program says that it is: a tool that lets someone control this machine can have any name, and so can a miner.
$makers = @{}
$ofWindows = '^C:\\Windows\\(System32|SysWOW64|WinSxS|servicing|SystemApps|Microsoft\.NET)\\'

function Runs($id, $from, $user, $path, $by) {
    if ($path -notlike '?:\*' -or ($path -match $ofWindows -and $path -notmatch '\\(msra|quickassist|rserver3)\.exe$')) { return }
    $text = '|'
    try {
        $at = [IO.File]::GetLastWriteTimeUtc($path)
        $one = $makers[$path]
        if ($null -eq $one -or $one.At -ne $at) {
            $it = [Diagnostics.FileVersionInfo]::GetVersionInfo($path)
            $one = @{ At = $at; Text = $ends.Replace([string]$it.OriginalFilename + '|' + $it.ProductName, ' ') }
            if ($one.Text.Length -gt 300) { $one.Text = '|' }
            if ($makers.Count -ge 2000) { $makers.Clear() }
            $makers[$path] = $one
        }
        $text = $one.Text
    } catch { }
    if (-not $by) { $by = 'unknown' }
    $out.WriteLine('& {0} {1} {2} {3}|{4}|{5}', $id, $from, $user, $path, $text, $by)
}

# Those that run already.
function RunNow {
    $search = [Management.ManagementObjectSearcher]::new('SELECT Handle, ProcessId, ParentProcessId, ExecutablePath FROM Win32_Process')
    $all = @($search.Get())
    $paths = @{}
    foreach ($one in $all) { $paths[$one.ProcessId] = $one.ExecutablePath }
    foreach ($one in $all) {
        $path = $one.ExecutablePath
        if (-not $path -or $path -match $ofWindows) { continue }
        $user = '-'
        try { $user = $one.GetOwnerSid().Sid } catch { }
        Runs $one.ProcessId $one.ParentProcessId $user $path $paths[$one.ParentProcessId]
    }
}

# Says which process read a file, from the record of an opening: the sensor puts it together with who went out.
function Opened($record) {
    $said = $record.Properties
    # 1 is the right to read.
    if ($said.Count -lt 12 -or -not ([long]$said[9].Value -band 1)) { return }
    $who = About 0 $said[0].Value $said[11].Value $said[6].Value
    $out.WriteLine('< {0} {1}', $said[10].Value, $who)
}

# Defender writes 5007 for each of its own settings, hundreds after an update: only what it no longer looks at is wanted.
# The firewall writes the others for each rule: only those that are for no program and no service are.
function IsWanted($record) {
    if ($record.Id -eq 5007) { return $record.Properties.Count -gt 3 -and [string]$record.Properties[3].Value -like '*\Exclusions\*' }
    if (@(2004, 2005, 2097, 2099) -contains $record.Id) { return $record.Properties.Count -gt 4 -and -not ([string]$record.Properties[3].Value + $record.Properties[4].Value) }
    return $true
}

function Look($number, $log, $reader) {
    $reader.Seek('End', 0)
    $last = $reader.ReadEvent()
    if ($null -eq $last) {
        # Empty: whatever comes is new, the first one too.
        if ($log.At -lt 0) { $log.At = [long]0; $out.WriteLine('{0} 0 ', $number) }
        return
    }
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
                if ($log.Ids -contains $record.Id -and (IsWanted $record)) { Send $number $record }
                if ($number -eq 0) {
                    if ($record.Id -eq 4688 -and ($connections -or $listeners -or $control -or $downloads)) { Started $record }
                    if ($record.Id -eq 4663 -and $connections) { Opened $record }
                }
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

# The files where the firewall writes who goes out: how much of each was read (-1 for one that was just found), and the lines kept for the next look.
$ways = @{}
# Whether it writes it, and whether it says the number of the process, which old versions of Windows do not.
$tells = $null
$nameless = $false

# Looks for those files; returns whether the firewall is on and writes there, for the networks that this machine is on.
function FindWays {
    $policy = [Activator]::CreateInstance([type]::GetTypeFromProgID('HNetCfg.FwPolicy2'))
    $now = $policy.CurrentProfileTypes
    $all = $true
    foreach ($one in @(@(1, 'DomainProfile'), @(2, 'StandardProfile'), @(4, 'PublicProfile'))) {
        if (-not ($now -band $one[0])) { continue }
        $path = $null
        if ($policy.FirewallEnabled($one[0])) {
            $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\' + $one[1] + '\Logging')
            if ($null -ne $key) {
                if ($key.GetValue('LogSuccessfulConnections') -eq 1) { $path = $key.GetValue('LogFilePath') }
                $key.Dispose()
            }
        }
        if (-not $path) { $all = $false; continue }
        $path = [Environment]::ExpandEnvironmentVariables($path)
        if (-not $ways.ContainsKey($path)) { $ways[$path] = @{ Read = [long]-1; Kept = ''; Since = $null } }
    }
    return $all -and -not $nameless
}

function Size($path) {
    try { $file = [IO.File]::Open($path, 'Open', 'Read', 'ReadWrite, Delete') } catch { return [long]-1 }
    try { return $file.Length } finally { $file.Dispose() }
}

# The whole lines of a file, from a place.
function Tail($path, $from) {
    try { $file = [IO.File]::Open($path, 'Open', 'Read', 'ReadWrite, Delete') } catch { return '' }
    try {
        if ($file.Length -lt $from) { return '' }
        $null = $file.Seek($from, 0)
        $text = [IO.StreamReader]::new($file, [Text.Encoding]::ASCII).ReadToEnd()
        return $text.Substring(0, $text.LastIndexOf([char]10) + 1)
    } catch { return '' } finally { $file.Dispose() }
}

# Who had this number then; $null if nothing says it any more.
function WhoWent($id, $at) {
    if ($id -eq 4) { return '0 S-1-5-18 System|' }
    # The firewall writes whole seconds.
    $late = $at.AddSeconds(1)
    foreach ($one in $ran[$id], $ranBefore[$id]) {
        while ($null -ne $one) {
            if ($one.At -lt $late) { return $one.Who }
            $one = $one.Last
        }
    }
    if ($gone.ContainsKey($id)) { return $null }
    try {
        # It started before us.
        $process = [wmi]('Win32_Process.Handle=''' + $id + '''')
        $since = [Management.ManagementDateTimeConverter]::ToDateTime($process.CreationDate)
        if ($since -lt $late) {
            $path = $process.ExecutablePath
            if (-not $path) { $path = $process.Name }
            $who = About $process.ParentProcessId $process.GetOwnerSid().Sid $path $process.CommandLine
            Remember $id $since $who
            return $who
        }
    } catch { }
    $gone[$id] = $true
    return $null
}

# Says who went out before the last look, once for each address. What was written since waits for the next one: by then, the event log said which programs
# started.
function LookAtConnections {
    if ($turn % 120 -eq 2) {
        $all = FindWays
        if ($all -ne $tells) {
            $script:tells = $all
            $out.WriteLine($(if ($all) { '>' } else { '> !' }))
        }
    }
    $gone = @{}
    $told = @{}
    foreach ($path in @($ways.Keys)) {
        $way = $ways[$path]
        $lines = $way.Kept
        $since = $way.Since
        $way.Kept = ''
        $way.Since = $null
        $size = Size $path
        if ($size -ge 0 -and $size -ne $way.Read) {
            if ($way.Read -lt 0) {
                # The first look of this run: from the start of the machine if it just started, or two minutes back.
                $up = [Diagnostics.Stopwatch]::GetTimestamp() / [Diagnostics.Stopwatch]::Frequency
                $way.Since = [DateTime]::Now.AddSeconds(-$(if ($up -lt 600) { $up } else { 120 }))
                $way.Read = [Math]::Max([long]0, $size - 262144)
            } elseif ($size -lt $way.Read) {
                # It was full: Windows starts another, and keeps it beside.
                $way.Kept = Tail ($path + '.old') $way.Read
                $way.Read = [long]0
            }
            $new = Tail $path $way.Read
            $way.Read += $new.Length
            $way.Kept += $new
        }
        foreach ($line in $lines.Split([char]10)) {
            # date time ALLOW TCP from to port port size flags syn ack window type code info SEND process
            $said = $line.Trim([char]0, [char]13, [char]32).Split([char]32)
            if ($said.Count -lt 17 -or $said[2] -ne 'ALLOW' -or $said[3] -ne 'TCP' -or $said[16] -ne 'SEND') { continue }
            if ($said.Count -lt 18) { $script:nameless = $true; continue }
            $at = [DateTime]::ParseExact($said[0] + ' ' + $said[1], 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
            if ($null -ne $since -and $at -lt $since) { continue }
            $id = [int]$said[17]
            $who = WhoWent $id $at
            if ($null -eq $who) {
                if ($null -ne $since) { continue }
                $who = '0 - unknown|'
            }
            $line = '> {0} {1} {2} {3}' -f ($said[5] -replace '%.*'), $said[7], $id, $who
            if (-not $told.ContainsKey($line)) { $told[$line] = $true; $out.WriteLine($line) }
        }
    }
}

# How long each process had the processor at the last look, and for how many looks in a row it took about a quarter of it, or nearly a whole one of those there are.
$works = @{}
$worksAt = [long]0

# Says who does it for ten minutes, with the machines that it is connected to.
function Works($id) {
    $search = [Management.ManagementObjectSearcher]::new('root\StandardCimv2', 'SELECT RemoteAddress FROM MSFT_NetTCPConnection WHERE State = 5 AND OwningProcess = ' + $id)
    $to = @(foreach ($way in $search.Get()) { $way.RemoteAddress -replace '%.*' })
    if ($to.Count -eq 0) { return }
    $process = [wmi]('Win32_Process.Handle=''' + $id + '''')
    if (-not $process.ExecutablePath) { return }
    $by = 'unknown'
    try {
        $above = [wmi]('Win32_Process.Handle=''' + $process.ParentProcessId + '''')
        # Its number may be that of another by now.
        if ($above.ExecutablePath -and $above.CreationDate -le $process.CreationDate) { $by = $above.ExecutablePath }
    } catch { }
    $who = About $process.ParentProcessId $process.GetOwnerSid().Sid $process.ExecutablePath $process.CommandLine
    $out.WriteLine('% {0} {1} {2}|{3}', ($to[0..19] -join ','), $id, $who, $by)
}

function LookAtWork {
    $now = [Diagnostics.Stopwatch]::GetTimestamp()
    $much = [Math]::Max(0.8, [Environment]::ProcessorCount * 0.22) * ($now - $worksAt) / [Diagnostics.Stopwatch]::Frequency
    $before = $works
    $script:works = @{}
    $script:worksAt = $now
    foreach ($one in [Diagnostics.Process]::GetProcesses()) {
        try {
            $id = $one.Id
            if ($id -le 4) { continue }
            $used = $one.TotalProcessorTime.TotalSeconds
            $last = $before[$id]
            $times = if ($null -ne $last -and $used - $last.Used -ge $much) { $last.Times + 1 } else { 0 }
            $script:works[$id] = @{ Used = $used; Times = $times }
            if ($times -gt 0 -and $times % 10 -eq 0) { Works $id }
        }
        catch [IO.IOException] { throw }
        catch { }
        finally { $one.Dispose() }
    }
}

# Who listens to the keyboard, records the screen or reads what is copied: Windows says it to whoever asks two of its sources, in a file. No key and nothing that
# is copied is in it. A file that is full gives way to the other one: Number says which. Read is how many of its records were, and Size how long it was.
$trace = @{ Number = 0; File = ''; Read = 0; Size = [long]0; Next = 6; Copied = [DateTime]::MinValue; By = 0 }

function Logman($words) {
    $start = [Diagnostics.ProcessStartInfo]::new('C:\Windows\System32\logman.exe', $words)
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $run = [Diagnostics.Process]::Start($start)
    $null = $run.StandardOutput.ReadToEnd()
    $run.WaitForExit()
    return $run.ExitCode
}

# Asks for the other file, then reads the end of this one.
function TurnTrace {
    $old = @{ Number = $trace.Number; File = $trace.File }
    $new = 1 - $old.Number
    $file = 'TRACE-' + $new + '.etl'
    # A run that was killed can have left it.
    $null = Logman ('stop TracewardenTrace' + $new + ' -ets')
    [IO.File]::Delete($file)
    $sources = 'TRACE.txt'
    # The keyboard and the clipboard, among what the desktop does; then the pictures of the screen.
    [IO.File]::WriteAllLines($sources, @('{8c416c79-d49b-4f01-a467-e56d3aa8234c} 0xC0000000400 4', 'Microsoft-Windows-Graphics-Capture-Server 0xffffffffffffffff 4'))
    $how = 'create trace TracewardenTrace{0} -ets -o {1}{2}{1} -pf {1}{3}{1} -bs 4 -nb 4 16 -ft 3 -max 8' -f $new, [char]34, $file, $sources
    $done = Logman $how
    if ($done -ne 0) { throw ('logman: ' + $done) }
    if ($old.File -ne '') {
        $null = Logman ('stop TracewardenTrace' + $old.Number + ' -ets')
        ReadTrace
        [IO.File]::Delete($old.File)
    }
    $trace.Number = $new
    $trace.File = $file
    $trace.Read = 0
    $trace.Size = [long]0
}

function ReadTrace {
    $query = [Diagnostics.Eventing.Reader.EventLogQuery]::new($trace.File, 'FilePath', '*[System[EventID=1 or EventID=459 or EventID=460 or EventID=463 or EventID=1001 or EventID=1002]]')
    $reader = [Diagnostics.Eventing.Reader.EventLogReader]::new($query)
    $gone = @{}
    $told = @{}
    $count = 0
    try {
        while ($null -ne ($record = $reader.ReadEvent())) {
            $count++
            if ($count -gt $trace.Read) {
                $trace.Read = $count
                $said = Listens $record
                if ($null -ne $said -and -not $told.ContainsKey($said)) {
                    $told[$said] = $true
                    $id = [int]($said.Split(' ')[2])
                    $who = WhoWent $id $record.TimeCreated
                    if ($null -eq $who) { $who = '0 - unknown|' }
                    $out.WriteLine('* {0} {1}', $said, $who)
                }
            }
            $record.Dispose()
        }
    } finally { $reader.Dispose() }
}

# What a record says: the kind, the number of the copy, and the process.
function Listens($record) {
    $said = $record.Properties
    if ($record.Id -eq 1002) {
        # Asks to be told each key before all others.
        if ($said[0].Value -eq 13) { return 'keyboard 0 ' + $record.ProcessId }
    } elseif ($record.Id -eq 1001) {
        # Asks for the keyboard, or for the whole page where it is (0x20), and also when it is not in front (0x100, 0x1000).
        $how = [long]$said[3].Value
        if ($said[1].Value -eq 1 -and ($said[2].Value -eq 6 -or ($how -band 0x20)) -and ($how -band 0x1100)) { return 'keyboard 0 ' + $said[11].Value }
    } elseif ($record.Id -eq 463) {
        # Nobody pastes within a second, and who copied may look at it.
        if ($said[0].Value -ne $trace.By -and ($record.TimeCreated - $trace.Copied).TotalSeconds -le 1) { return 'clipboard {0} {1}' -f $said[4].Value, $said[0].Value }
    } elseif ($record.Id -ne 1) {
        $trace.Copied = $record.TimeCreated
        $trace.By = $said[0].Value
    } elseif ($record.ProviderName -like '*Capture*') {
        $id = [regex]::Match($record.ToXml(), 'Name=.processId.>(\w+)<', 'IgnoreCase')
        if ($id.Success) { return 'screen 0 ' + [int]$id.Groups[1].Value }
    }
}

function LookAtListeners {
    # Someone can end it: looked at every two minutes.
    if ($trace.File -ne '' -and $turn % 240 -eq 239 -and (Logman ('query TracewardenTrace' + $trace.Number + ' -ets')) -ne 0) {
        $out.WriteLine('* ! someone ended the trace')
        $trace.File = ''
    }
    if ($trace.File -eq '') {
        TurnTrace
        $out.WriteLine('*')
    }
    $size = Size $trace.File
    if ($size -eq $trace.Size) { return }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    ReadTrace
    $trace.Size = $size
    if ($size -gt 262144) { TurnTrace }
    # It is read from its start each time: never more than a hundredth of the time.
    $trace.Next = $turn + [Math]::Max(6, [int]($clock.ElapsedMilliseconds / 5))
}

$connections = CONNECTIONS
$listeners = LISTENERS
$control = CONTROL
$downloads = DOWNLOADS
$ports = PORTS
$working = WORK
$deaf = 0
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
            # Windows refuses now and then, for an instant: told once it lasts, with why.
            $log.Failed++
            if ($log.Failed -lt 4) { continue }
            if ($log.Failed -eq 4) { $out.WriteLine('{0} ! {1}', $number, $ends.Replace($_.Exception.GetBaseException().Message, ' ')) }
            $log.Rest = 120
            continue
        }
        finally { if ($null -ne $reader) { $reader.Dispose() } }
        $log.Failed = 0
    }
    if ($list -ne '') {
        # Each half minute, and at once when the list changed.
        $now = [IO.File]::GetLastWriteTimeUtc($list)
        if ($now -ne $listed -or $turn % 60 -eq 0) { $listed = $now; WatchAll }
    }
    if ($control -and $turn -eq 0) {
        try { RunNow } catch [IO.IOException] { exit 3 } catch { }
        $out.WriteLine('&')
    }
    if ($ports -and $turn % 4 -eq 0) {
        try { LookAtPorts; $blind = $false }
        catch [IO.IOException] { exit 3 }
        catch {
            if (-not $blind) { $out.WriteLine('+ !') }
            $blind = $true
        }
    }
    if ($connections -and $turn % 4 -eq 2) {
        try { LookAtConnections }
        catch [IO.IOException] { exit 3 }
        catch {
            if ($tells -ne $false) { $out.WriteLine('> !') }
            $tells = $false
        }
    }
    if ($working -and $turn % 120 -eq 60) {
        try { LookAtWork } catch [IO.IOException] { exit 3 } catch { }
    }
    if ($listeners -and $turn -ge $trace.Next) {
        try { LookAtListeners; $deaf = 0 }
        catch {
            # The file is being written: once is nothing.
            $deaf++
            if ($deaf -eq 4) { $out.WriteLine('* ! {0}', $ends.Replace($_.Exception.GetBaseException().Message, ' ')) }
            $trace.Next = $turn + $(if ($deaf -lt 4) { 6 } else { 120 })
        }
    }
    # Says that it is alive, every five seconds.
    if ($turn % 10 -eq 0) { $out.WriteLine('.') }
    $out.Flush()
    $turn++
    [Threading.Thread]::Sleep(500)
}
if ($trace.File -ne '') { $null = Logman ('stop TracewardenTrace' + $trace.Number + ' -ets') }
