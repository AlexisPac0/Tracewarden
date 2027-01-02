param([string]$Setup)
$ErrorActionPreference='Continue'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
$cli='C:\Program Files\Tracewarden\tracewarden.exe'; $data='C:\ProgramData\Tracewarden'
Start-Process $Setup '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART' -Wait
for($i=0;$i -lt 40;$i++){ if((& $cli status 2>$null) -match 'connected: '){ break }; Start-Sleep 1 }; & $cli status | select -First 3
"######## loop"; $T0=Get-Date; $n=0; $bad=0; $shown=0
function Files { (gci $data -Recurse -Filter '*.etl' -EA SilentlyContinue | % { "$($_.Name)=$($_.Length)" }) -join ' ' }
while(((Get-Date)-$T0).TotalSeconds -lt 420){
  $n++; $o=(logman query -ets 2>&1 | Out-String); $c=$LASTEXITCODE
  if($o -notmatch 'TracewardenTrace'){ $bad++
    $a=(logman query TracewardenTrace0 -ets 2>&1 | Out-String); $ac=$LASTEXITCODE; $b=(logman query TracewardenTrace1 -ets 2>&1 | Out-String); $bc=$LASTEXITCODE
    "{0,6:n1} s  not in the list: exit {1}, {2} lines, by name 0:{3} 1:{4}  {5}" -f ((Get-Date)-$T0).TotalSeconds,$c,($o -split "`n").Count,$ac,$bc,(Files)
    if($shown -lt 2){ $shown++; $o.Trim(); '--'; $a.Trim(); '--'; $b.Trim() } }
  elseif($n % 60 -eq 1){ "{0,6:n1} s  there  {1}" -f ((Get-Date)-$T0).TotalSeconds,(Files) }
  if($n -eq 40 -or $n -eq 200){ Restart-Service TracewardenCore -Force -EA SilentlyContinue; "{0,6:n1} s  core started again" -f ((Get-Date)-$T0).TotalSeconds }
  if($n -eq 120){ 1..40 | % { Set-Clipboard "copy $_"; Start-Sleep -Milliseconds 40 }; "copies" }
  Start-Sleep -Milliseconds 300 }
"######## $bad times of $n"; logman query -ets | Out-String
gc "$data\sensor-state\tw-sensor.log" | select -Last 25 | % { $_.Substring(0,[Math]::Min(220,$_.Length)) }
"######## end"
