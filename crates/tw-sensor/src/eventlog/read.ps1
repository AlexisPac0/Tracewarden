# Writes each new record of the logs that are watched, one per line: the number of the log, that of the record, then the record.
# Started by tw-sensor, which puts numbers in place of PARENT and AT0 to AT2. No quote other than ' can be used here, and no command of a module.
$ErrorActionPreference = 'Stop'
$parent = [Diagnostics.Process]::GetProcessById(PARENT)
$logs = @(
    @{ Name = 'Security'; Ids = @(1102, 4624, 4625, 4688, 4697, 4698, 4720, 4732); At = [long]AT0 },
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
    # Says that it is alive, every five seconds.
    if ($turn % 10 -eq 0) { $out.WriteLine('.') }
    $out.Flush()
    $turn++
    [Threading.Thread]::Sleep(500)
}
