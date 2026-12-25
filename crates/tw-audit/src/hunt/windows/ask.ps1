# Says what runs, what waits in WMI and which accounts this machine has, one per line. It only reads, and asks nothing of a module.
# No quote other than ' can be used here.
$ErrorActionPreference = 'Stop'
$out = [IO.StreamWriter]::new([Console]::OpenStandardOutput(), [Text.UTF8Encoding]::new($false))
$out.NewLine = [string][char]10
$plain = [regex]::new('[\x00-\x1f]+')

function Say {
    $fields = foreach ($field in $args) {
        $field = $plain.Replace([string]$field, ' ')
        if ($field.Length -gt 8000) { $field = $field.Substring(0, 8000) }
        $field
    }
    $out.WriteLine([string]::Join([string][char]31, [string[]]$fields))
}

function Ask($where, $question) {
    [Management.ManagementObjectSearcher]::new($where, $question).Get()
}

try {
    foreach ($one in Ask 'root\cimv2' 'SELECT ProcessId, ParentProcessId, ExecutablePath, Name, CommandLine FROM Win32_Process') {
        Say 'process' $one['ProcessId'] $one['ParentProcessId'] $one['ExecutablePath'] $one['Name'] $one['CommandLine']
    }
} catch { Say 'error' 'what runs' $_.Exception.Message }

# What runs a command or a script when something happens. The others write in a log or send a mail.
foreach ($where in 'root\subscription', 'root\default') {
    foreach ($kind in @('CommandLineEventConsumer', 'CommandLineTemplate', 'ExecutablePath'), @('ActiveScriptEventConsumer', 'ScriptText', 'ScriptFileName')) {
        try {
            foreach ($one in Ask $where ('SELECT * FROM ' + $kind[0])) {
                $what = $one[$kind[1]]
                if (-not $what) { $what = $one[$kind[2]] }
                Say 'wmi' $one['Name'] $what
            }
        } catch {
            # Nothing of this kind there.
            $why = $_.Exception
            while ($why.InnerException) { $why = $why.InnerException }
            if ($why.ErrorCode -ne 'InvalidClass' -and $why.ErrorCode -ne 'NotFound') { Say 'error' ('what waits in WMI, ' + $where) $why.Message }
        }
    }
}

try {
    foreach ($one in Ask 'root\cimv2' 'SELECT Name FROM Win32_UserAccount WHERE LocalAccount = TRUE') { Say 'account' $one['Name'] }
} catch { Say 'error' 'the accounts' $_.Exception.Message }
$out.Flush()
