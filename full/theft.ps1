param([string]$Setup)
$ErrorActionPreference='Continue'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
$program='C:\Program Files\Tracewarden'; $cli="$program\tracewarden.exe"; $data='C:\ProgramData\Tracewarden'; $d='C:\tw'; mkdir $d -Force | Out-Null
Add-Type -AssemblyName System.Windows.Forms,System.Drawing
function Shot($n){ try { $s=[Windows.Forms.Screen]::PrimaryScreen.Bounds; $b=[Drawing.Bitmap]::new($s.Width,$s.Height); [Drawing.Graphics]::FromImage($b).CopyFromScreen(0,0,0,0,$b.Size); $j=[IO.MemoryStream]::new(); $b.Save($j,[Drawing.Imaging.ImageFormat]::Jpeg); "PIC $n $([Convert]::ToBase64String($j.ToArray()))" } catch { "no shot: $_" } }
function Get-Now { (& $cli status --json 2>$null) -join "`n" | ConvertFrom-Json }
function Get-Count($rule){ $one=(Get-Now).rules.rules | ? id -eq $rule; if($one){ [int]($one.alerts+$one.held_back) } else { 0 } }
function Latest { (Get-Now).alerts.latest | % { $v=@($_.key)+@($_.values) | % { if($_.value.text){$_.value.text}elseif($_.value.ip){$_.value.ip}elseif($null -ne $_.value.integer){$_.value.integer} }; "  $(([string]$_.time).Substring(0,19)) $($_.severity) $($_.feature) $($_.title) | $($v -join ', ')" } }
function Tree { $all=Get-CimInstance Win32_Process; $s=$all | ? Name -eq tw-sensor.exe; $k=$all | ? { $_.ParentProcessId -eq $s.ProcessId }; foreach($x in @($s)+@($k)){ $p=Get-Process -Id $x.ProcessId; '  {0} {1:n1} s, {2:n0} MB' -f $x.Name,$p.TotalProcessorTime.TotalSeconds,($p.WorkingSet64/1MB) } }
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes
Add-Type -Namespace TwWin -Name U -MemberDefinition '[DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, uint m, IntPtr w, IntPtr l);'
$Ui=[Windows.Automation.AutomationElement]
function Find-Button($name,$secs=20){ $t=Get-Date; $c=[Windows.Automation.PropertyCondition]::new($Ui::ControlTypeProperty,[Windows.Automation.ControlType]::Button)
  while(((Get-Date)-$t).TotalSeconds -lt $secs){ foreach($w in $Ui::RootElement.FindAll('Children',[Windows.Automation.Condition]::TrueCondition)){ if($w.Current.Name -notmatch 'Tracewarden'){ continue }; foreach($x in $w.FindAll('Descendants',$c)){ if($x.Current.Name -like "*$name*"){ return $x } } }; Start-Sleep -Milliseconds 500 } }
function Box($name,$secs=25){ $t=Get-Date; while(((Get-Date)-$t).TotalSeconds -lt $secs){ $w=$Ui::RootElement.FindFirst('Children',[Windows.Automation.AndCondition]::new([Windows.Automation.PropertyCondition]::new($Ui::NameProperty,'Tracewarden'),[Windows.Automation.PropertyCondition]::new($Ui::ClassNameProperty,'#32770'))); if($w){ "box after $([int]((Get-Date)-$t).TotalSeconds) s:"; $w.FindAll('Descendants',[Windows.Automation.Condition]::TrueCondition) | ? { $_.Current.Name } | % { "    $($_.Current.ControlType.ProgrammaticName) $($_.Current.Name -replace '\s+',' ')" }; Shot $script:boxes; $script:boxes="$($script:boxes)x"; $b=$w.FindFirst('Descendants',[Windows.Automation.PropertyCondition]::new($Ui::NameProperty,$name)); if($b){ [void][TwWin.U]::PostMessage([IntPtr]$b.Current.NativeWindowHandle,0xF5,[IntPtr]::Zero,[IntPtr]::Zero); "  pressed $name" } else { "  no $name" }; return }; Start-Sleep -Milliseconds 400 }; "NO BOX" }; $script:boxes='97-box'
function Click($name,$secs=20){ $x=Find-Button $name $secs; if($x){ "clicked $($x.Current.Name)"; $x.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke() } else { "NOT FOUND $name" } }
$env:LC_ALL='fr_FR'; $conf="$data\config.toml"; $script:boxes='box'
# whatever happens, the network is back after 40 minutes; then each cut has its own guard
function Guard($secs){ Start-Process powershell -WindowStyle Hidden -ArgumentList '-NoProfile','-Command',"Start-Sleep $secs; & '$cli' internet on" }
function Up { for($i=0;$i -lt 40;$i++){ if((& $cli status 2>$null) -match 'connected: '){ break }; Start-Sleep 1 } }
function Mode($m){ "[theft]`nmode = `"$m`"" | sc $conf -Encoding ascii; Restart-Service TracewardenCore; Up; Start-Sleep 5 }
function List { (Get-Now).pauses.latest | % { "  $($_.role) $($_.exe) | $($_.outcome) | shut_out $($_.shut_out)" } | group | % { "  $($_.Count) x$($_.Name)" } }
function Net { $w=[Diagnostics.Stopwatch]::StartNew(); $o=(& C:\Windows\System32\curl.exe -sS -m 5 -o NUL -w '%{http_code}' https://github.com 2>&1) -join ' '; "$o ($($w.ElapsedMilliseconds) ms)" }
"$((Get-CimInstance Win32_OperatingSystem).Caption) $env:PROCESSOR_ARCHITECTURE"
Start-Process $Setup '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART' -Wait; Up; & $cli status | select-string 'pauses|network'; & $cli internet
# A profile of a browser with nothing in it, unless there is one.
$prof="$env:LOCALAPPDATA\Google\Chrome\User Data\Default"; mkdir "$prof\Network" -Force | Out-Null
foreach($f in "$prof\Login Data","$prof\Network\Cookies"){ if(-not (Test-Path $f)){ [IO.File]::WriteAllBytes($f,[byte[]]::new(4096)) } }
# What a thief does, with nothing to steal: it reads one byte of the empty file, and throws it away, then asks for connections and sends nothing.
@"
using System; using System.IO; using System.Net.Sockets; using System.Diagnostics; using System.Threading;
public class T { public static void Main(string[] a) {
  var log = new StreamWriter(a[1]) { AutoFlush = true }; var w = Stopwatch.StartNew(); var end = int.Parse(a[2]) * 1000;
  if (a[0] != "-") { using (var f = new FileStream(a[0], FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) { f.ReadByte(); } log.WriteLine("read " + w.ElapsedMilliseconds); }
  if (a.Length > 3) { log.WriteLine("done " + w.ElapsedMilliseconds); return; }
  while (w.ElapsedMilliseconds < end) { try { using (var c = new TcpClient()) { var t = c.BeginConnect("github.com", 443, null, null); if (!t.AsyncWaitHandle.WaitOne(2000)) throw new Exception("late"); c.EndConnect(t); log.WriteLine("out " + w.ElapsedMilliseconds); } } catch (Exception e) { log.WriteLine("refused " + w.ElapsedMilliseconds + " " + e.GetType().Name); } Thread.Sleep(200); }
  log.WriteLine("end " + w.ElapsedMilliseconds); } }
"@ | sc "$d\t.cs"; $csc="$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe"; if(-not (Test-Path $csc)){ $csc="$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\csc.exe" }
foreach($n in 'game','other','quick'){ & $csc /nologo "/out:$d\$n.exe" "$d\t.cs" | select -Last 2 }
Start-Sleep 45
function Steal($exe,$file,$secs,$more){ $l="$d\$exe.log"; Remove-Item $l -EA SilentlyContinue; $p=Start-Process "$d\$exe.exe" "`"$file`" $l $secs $more" -PassThru -WindowStyle Hidden; $null=$p.Handle; $p.WaitForExit($secs*1000+5000) | Out-Null; $t=gc $l -EA SilentlyContinue; "THEFT $exe : $(if($t[-1] -like 'end*'){'ran to its end'}else{'stopped'}); $(($t | sls '^out').Count) times out, $(($t | sls '^refused').Count) refused; last: $($t[-1])" }
"== simulation"; Steal game "$prof\Login Data" 8; Start-Sleep 3; & $cli pauses
"== for real"; Mode end; & $cli status | select-string 'pauses'
Steal game "$prof\Login Data" 12; Start-Sleep 2; List
Steal game '-' 4; Steal other '-' 3; "curl: $(Net)"
& $cli pauses | select -Last 4; Latest | select -First 4
"a user who is no administrator:"; $pw=ConvertTo-SecureString 'Tw-lab-2026!' -AsPlainText -Force; New-LocalUser tw-user -Password $pw | Out-Null; Add-LocalGroupMember Users tw-user -EA SilentlyContinue; icacls $d /grant 'tw-user:(OI)(CI)M' | Out-Null
$cred=[pscredential]::new("$env:COMPUTERNAME\tw-user",$pw)
function As-User($what,$name){ Start-Process $cli $what -Credential $cred -WorkingDirectory $d -Wait -WindowStyle Hidden -RedirectStandardOutput "$d\$name.out" -RedirectStandardError "$d\$name.err"; "  $what -> $(((gc "$d\$name.out","$d\$name.err" -EA SilentlyContinue) -join ' ').Trim() | % { $_.Substring(0,[Math]::Min(230,$_.Length)) })" }
As-User "resume $d\game.exe" a; As-User 'internet on' b; As-User 'pauses' c
& $cli resume "$d\nothing.exe"; & $cli resume "$d\game.exe"; Steal game '-' 3
"== one that is done at once"; Steal quick "$prof\Login Data" 3 fast; Start-Sleep 4; List
"== the cookies, by a script of PowerShell"; $s="[IO.File]::Open('$prof\Network\Cookies','Open','Read','ReadWrite, Delete') | % { `$null=`$_.ReadByte(); `$_.Dispose() }; for(`$i=0;`$i -lt 60;`$i++){ Add-Content $d\ps.log `$i; Start-Sleep -Milliseconds 200 }"; $p=Start-Process powershell -ArgumentList '-NoProfile','-Command',$s -PassThru -WindowStyle Hidden; $p.WaitForExit(16000) | Out-Null; "  it counted to $((gc $d\ps.log)[-1]) of 59"; & $cli pauses | select -Last 3; & $cli resume 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
"== honest"; foreach($b in 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe','C:\Program Files\Google\Chrome\Application\chrome.exe'){ if(Test-Path $b){ $p=Start-Process $b '--headless=new','--disable-gpu','--screenshot=C:\tw\b.png','https://example.com' -PassThru; $p.WaitForExit(40000) | Out-Null; "  $b $($p.ExitCode) $((gi C:\tw\b.png -EA SilentlyContinue).Length)"; Remove-Item C:\tw\b.png -EA SilentlyContinue } }; Start-Sleep 5; List
"== the network"; "before: $(Net)"; Guard 60; $w=[Diagnostics.Stopwatch]::StartNew(); & $cli internet off --yes; "  $($w.ElapsedMilliseconds) ms, code $LASTEXITCODE"; "cut: $(Net)"; & $cli internet; & $cli status | select-string network; $w.Restart(); & $cli internet on; "  $($w.ElapsedMilliseconds) ms, code $LASTEXITCODE"; "back: $(Net)"; Start-Sleep 3; & $cli internet
Guard 60; & $cli internet off --yes; Restart-Service TracewardenAct,TracewardenCore; Up; Start-Sleep 3; "after a restart of ours: $(& $cli internet)"
$pol=[Activator]::CreateInstance([type]::GetTypeFromProgID('HNetCfg.FwPolicy2')); $pol.Rules | ? Name -eq 'Tracewarden cut the network' | % { $_.Description='20260101000000' + $_.Description.Substring(14) }; Restart-Service TracewardenAct; Start-Sleep 6; "one made before the machine started: $(& $cli internet) $(Net)"
Guard 60; & $cli internet off --yes; Stop-Service TracewardenAct,TracewardenSensor,TracewardenCore; "without ours:"; & $cli internet on; Net; Start-Service TracewardenCore,TracewardenAct,TracewardenSensor; Up
"== the application"; $a=Start-Process "$program\tracewarden-app.exe" -PassThru; Start-Sleep 14; Shot 90-home; [void](Find-Button 'nothing has this name' 8)
Start-Sleep 60; Guard 120; Click 'Cut the network' 40; Start-Sleep 1; Click 'Cut it now'; Start-Sleep 6; Shot 91-cut; "  $(& $cli internet) $(Net)"; Click 'Give it back'; Box 'No'; Start-Sleep 4; Shot 92-no; "  $(& $cli internet)"; Click 'Give it back'; Box 'Yes'; Start-Sleep 6; Shot 93-back; "  $(& $cli internet) $(Net)"
Stop-Process -Id $a.Id; Steal game "$prof\Login Data" 6; $a=Start-Process "$program\tracewarden-app.exe" '--show','machine' -PassThru; Start-Sleep 14; [void](Find-Button 'nothing has this name' 6); Shot 94-stopped; Click 'Let it in again' 40; Box 'Yes'; Start-Sleep 5; Shot 95-in; Steal game '-' 3
Latest | select -First 8; Tree; Get-Service Tracewarden* | % { "  $($_.Name) $($_.Status)" }; gc "$data\logs\*.log" -EA SilentlyContinue | sls 'ERROR' | select -Last 12 | % { "  $($_.Line.Substring(0,[Math]::Min(260,$_.Line.Length)))" }; gci $data -Recurse -Filter *.log | % { $_.FullName }
Guard 40; & $cli internet off --yes; & powershell -NoProfile -ExecutionPolicy Bypass -File "$program\setup\packaging\windows\install.ps1" -Remove 2>&1 | select -Last 3; "after the removal: $(@(Get-NetFirewallRule -Group Tracewarden -EA SilentlyContinue).Count) rules left, $(Net)"; gci "$program" -EA SilentlyContinue | % Name
