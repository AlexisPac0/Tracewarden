param([string]$Setup)
$ErrorActionPreference='Continue'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
$program='C:\Program Files\Tracewarden'; $cli="$program\tracewarden.exe"; $d='C:\tw'; mkdir $d -Force | Out-Null
function Get-Now { (& $cli status --json 2>$null) -join "`n" | ConvertFrom-Json }
function Get-Count($rule){ $one=(Get-Now).rules.rules | ? id -eq $rule; if($one){ [int]($one.alerts+$one.held_back) } else { 0 } }
function Latest { (Get-Now).alerts.latest | % { $v=@($_.key)+@($_.values) | % { if($_.value.text){$_.value.text}elseif($_.value.ip){$_.value.ip}elseif($null -ne $_.value.integer){$_.value.integer} }; "  $(([string]$_.time).Substring(0,19)) $($_.severity) $($_.feature) $($_.title) | $($v -join ', ')" } }
function Try-It($rule,$what,[scriptblock]$do,$most=60){ $before=Get-Count $rule; $t=Get-Date; $o=(& $do 2>&1 | Out-String); while(((Get-Date)-$t).TotalSeconds -lt $most){ if((Get-Count $rule) -gt $before){ "OK    $rule  {0,5:n1} s  $what" -f ((Get-Date)-$t).TotalSeconds; return }; Start-Sleep -Milliseconds 500 }; "MISS  $rule  $what  [$(($o -replace '\s+',' ').Trim())]" }
"$((Get-CimInstance Win32_OperatingSystem).Caption) $env:PROCESSOR_ARCHITECTURE, $env:NUMBER_OF_PROCESSORS processors"
Start-Process $Setup '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART' -Wait
for($i=0;$i -lt 40;$i++){ if((& $cli status 2>$null) -match 'connected: '){ break }; Start-Sleep 1 }
& $cli status | select -First 3
$code=@'
using System;using System.Net.Sockets;using System.Threading;using System.Reflection;
[assembly: AssemblyProduct("PRODUCT")]
class P{static void Main(string[] a){ if(a.Length==0) return; new TcpClient().Connect("127.0.0.1",9); }
}
'@
$spin=@'
using System;using System.Net;using System.Net.Sockets;using System.Threading;using System.Reflection;
[assembly: AssemblyProduct("PRODUCT")]
class P{static void Main(string[] a){ if(a.Length==0) return; var c=new TcpClient(); c.Connect(a[0],int.Parse(a[1])); var end=DateTime.UtcNow.AddSeconds(int.Parse(a[2])); int n=Math.Max(1,Environment.ProcessorCount/2);
 for(int i=0;i<n;i++){ new Thread(()=>{ while(DateTime.UtcNow<end); }).Start(); } while(DateTime.UtcNow<end) Thread.Sleep(500); GC.KeepAlive(c); }}
'@
function Build($path,$product){ mkdir (Split-Path $path) -Force | Out-Null; $s="$d\s.cs"; [IO.File]::WriteAllText($s,$spin.Replace('PRODUCT',$product)); & C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /nologo /out:$path $s 2>&1 | select -First 3 }
Build 'C:\Users\Public\Libraries\update.exe' 'Update'; Build 'C:\Program Files\Spinner\spinner.exe' 'Spinner'; Build "$env:APPDATA\svc\host.exe" 'cpuminer'
New-NetIPAddress -InterfaceAlias 'Loopback Pseudo-Interface 1' -IPAddress 203.0.113.7 -PrefixLength 32 -SkipAsSource $false 2>&1 | select -First 1 IPAddress | Out-String
$l=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Parse('203.0.113.7'),8443); $l.Start(50)
"== before anything"; "TW-EXE-013 $(Get-Count TW-EXE-013), TW-EXE-023 $(Get-Count TW-EXE-023)"
Try-It TW-EXE-013 'a miner whose file has another name, by what its maker wrote' { & "$env:APPDATA\svc\host.exe" }
Try-It TW-EXE-013 'an option of miners' { python -c pass --rig-id=1 }
Start-Process 'C:\Users\Public\Libraries\update.exe' '203.0.113.7 8443 780'; Start-Process 'C:\Program Files\Spinner\spinner.exe' '203.0.113.7 8443 780'; $t=Get-Date
Start-Sleep 20; Get-NetTCPConnection -RemoteAddress 203.0.113.7 -State Established | % { "  $($_.OwningProcess) $((Get-Process -Id $_.OwningProcess).Name)" }
while(((Get-Date)-$t).TotalSeconds -lt 800){ if((Get-Count TW-EXE-023) -gt 0){ break }; Start-Sleep 5 }; "busy from an odd place: $(Get-Count TW-EXE-023) after $([int]((Get-Date)-$t).TotalSeconds) s"
Start-Sleep 70; "with the honest one: $(Get-Count TW-EXE-023), TW-EXE-013 $(Get-Count TW-EXE-013)"; Latest | select -First 12
"== the journal"; gci C:\ProgramData\Tracewarden -Recurse -Filter *.jsonl* -EA SilentlyContinue | % { gc $_.FullName | sls 'scan.work' | % { $_.Line.Substring(0,[Math]::Min(700,$_.Line.Length)) } } | select -First 8
"== costs"; $all=Get-CimInstance Win32_Process; $s=$all | ? Name -eq tw-sensor.exe; $k=$all | ? { $_.ParentProcessId -eq $s.ProcessId -or $_.Name -eq 'tw-core.exe' }; foreach($x in @($s)+@($k)){ $p=Get-Process -Id $x.ProcessId; '  {0} {1:n1} s, {2:n0} MB' -f $x.Name,$p.TotalProcessorTime.TotalSeconds,($p.WorkingSet64/1MB) }
gci C:\ProgramData\Tracewarden -Recurse -Filter *.log -EA SilentlyContinue | % { gc $_.FullName | sls 'ERROR|WARN' } | select -Last 10
