param([string]$Setup)
$ErrorActionPreference='Continue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
$name='Tracewarden probe'
function Policy { [Activator]::CreateInstance([type]::GetTypeFromProgID('HNetCfg.FwPolicy2')) }
function Cut($exe) { $p=Policy; foreach($d in 1,2){ $r=[Activator]::CreateInstance([type]::GetTypeFromProgID('HNetCfg.FWRule')); $r.Name=$name; $r.Description='x'; $r.Direction=$d; $r.Action=0; $r.Profiles=0x7fffffff; $r.Enabled=$true; if($exe){$r.ApplicationName=$exe}; $p.Rules.Add($r) } }
function Uncut { $p=Policy; for($i=0;$i -lt 6;$i++){ $p.Rules.Remove($name) } }
function T($what,$block){ $w=[Diagnostics.Stopwatch]::StartNew(); try { $r=& $block; "R $what : OK $r ($($w.ElapsedMilliseconds) ms)" } catch { "R $what : FAILED $($_.Exception.GetBaseException().Message) ($($w.ElapsedMilliseconds) ms)" } }
# whatever happens, undone after 60 s
$undo="Start-Sleep 60; `$p=[Activator]::CreateInstance([type]::GetTypeFromProgID('HNetCfg.FwPolicy2')); for(`$i=0;`$i -lt 6;`$i++){`$p.Rules.Remove('$name')}"
Start-Process powershell -ArgumentList '-NoProfile','-Command',$undo -WindowStyle Hidden
"R fw enabled: $((1,2,4 | % { (Policy).FirewallEnabled($_) }) -join ' ') profiles now $((Policy).CurrentProfileTypes)"
function Open { $c=[Net.Sockets.TcpClient]::new(); $a=$c.BeginConnect('github.com',443,$null,$null); if(-not $a.AsyncWaitHandle.WaitOne(4000)){ $c.Close(); throw 'timeout' }; $c.EndConnect($a); $s=[Net.Security.SslStream]::new($c.GetStream(),$false); $s.ReadTimeout=4000; $s.WriteTimeout=4000; $s.AuthenticateAsClient('github.com'); ,@($c,$s) }
function Ask($o){ $b=[Text.Encoding]::ASCII.GetBytes("HEAD /robots.txt HTTP/1.1`r`nHost: github.com`r`nConnection: keep-alive`r`n`r`n"); $o[1].Write($b,0,$b.Length); $o[1].Flush(); $r=[byte[]]::new(8192); $n=$o[1].Read($r,0,8192); [Text.Encoding]::ASCII.GetString($r,0,[Math]::Min($n,15)) }
$l=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0); $l.Start(); $port=$l.LocalEndpoint.Port
function Loop { $c=[Net.Sockets.TcpClient]::new('127.0.0.1',$port); $s=$l.AcceptTcpClient(); $c.GetStream().WriteByte(7); $x=$s.GetStream().ReadByte(); $c.Close();$s.Close(); $x }
$held=Open
T 'held, before' { Ask $held }
T 'loopback, before' { Loop }
T 'cut' { Cut $null }
T 'held, 0 s after' { Ask $held }
T 'new' { $o=Open; Ask $o }
T 'dns' { [Net.Dns]::GetHostAddresses('example.org')[0] }
T 'ping' { (New-Object Net.NetworkInformation.Ping).Send('8.8.8.8',2000).Status }
T 'loopback' { Loop }
T 'curl' { & C:\Windows\System32\curl.exe -sS -m 4 -o NUL -w '%{http_code}' https://github.com 2>&1 }
T 'uncut' { Uncut }
T 'held, after' { Ask $held }
T 'new, after' { $o=Open; Ask $o }
"== one program only"
$me=(Get-Process -Id $PID).Path; "R me $me"
$held=Open; T 'held, before' { Ask $held }
T 'cut me' { Cut $me }
T 'held' { Ask $held }
T 'new' { $o=Open; Ask $o }
T 'curl' { & C:\Windows\System32\curl.exe -sS -m 6 -o NUL -w '%{http_code}' https://github.com 2>&1 }
T 'uncut' { Uncut }
T 'new, after' { $o=Open; Ask $o }
"R left: $(@((Policy).Rules | ? Name -eq $name).Count)"
"== a process that is ended with much to send"
$srv=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Any,0); 
"R boot: $([DateTime]::UtcNow.AddMilliseconds(-[Environment]::TickCount)) ; session $((Get-Process -Id $PID).SessionId)"
