# Says who signed each file whose path is given, one per line: the path, what Windows says of the signature, and whose it is.
# No quote other than ' can be used here.
$ErrorActionPreference = 'Stop'
$in = [IO.StreamReader]::new([Console]::OpenStandardInput(), [Text.UTF8Encoding]::new($false))
$out = [IO.StreamWriter]::new([Console]::OpenStandardOutput(), [Text.UTF8Encoding]::new($false))
$out.NewLine = [string][char]10
$out.AutoFlush = $true
$between = [string][char]31
# The one of Windows, by its full path: no other is looked for.
Import-Module ($PSHOME + '\Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1')
while ($null -ne ($path = $in.ReadLine())) {
    $status = 'Gone'
    $who = ''
    try {
        if ([IO.File]::Exists($path)) {
            $found = Get-AuthenticodeSignature -LiteralPath $path
            $status = [string]$found.Status
            if ($null -ne $found.SignerCertificate) { $who = $found.SignerCertificate.Subject -replace '[\x00-\x1f]+', ' ' }
        }
    } catch { $status = 'Error' }
    $out.WriteLine($path + $between + $status + $between + $who)
}
