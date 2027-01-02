param([string]$Setup)
$ErrorActionPreference='Continue'; $cli='C:\Program Files\Tracewarden\tracewarden.exe'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
Start-Process $Setup '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART' -Wait
& $cli packages; "code $LASTEXITCODE"; $w=[Diagnostics.Stopwatch]::StartNew(); & $cli packages --update; "code $LASTEXITCODE, $($w.ElapsedMilliseconds) ms"
$l="$env:LOCALAPPDATA\Tracewarden\malicious-packages.txt"; gci $l; $h=gc $l -TotalCount 3; $h; $name=($h[2] -split ' ')[0]
mkdir C:\tw-test\node_modules\x -Force | Out-Null; "{`"name`":`"$name`",`"version`":`"1.0.0`"}" | sc C:\tw-test\node_modules\x\package.json; & $cli packages C:\tw-test; "code $LASTEXITCODE"
$w.Restart(); & $cli packages; "code $LASTEXITCODE, $($w.ElapsedMilliseconds) ms"
