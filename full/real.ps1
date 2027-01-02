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
$h=$env:USERPROFILE; mkdir "$h\Pictures\2026","$h\Documents\work" -Force | Out-Null
$text='All work and no play. '*40; function New-Files { Remove-Item "$h\Pictures\2026\*","$h\Documents\work\*" -EA SilentlyContinue; 1..150 | % { $text | sc "$h\Pictures\2026\$_.svg"; $text | sc "$h\Documents\work\$_.txt" } }; New-Files
Start-Process $Setup '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART' -Wait; Up
function Modes { $p=(Get-Now).pauses; "  mode $($p.mode) theft $($p.theft) " + (($p.threats | % { "$($_.threat): written $($_.is_written) real $($_.real_since) quiet $($_.trial.quiet_days) would $($_.trial.would) last $($_.trial.last.exe)" }) -join ' | ') + " $($p.trouble)" }
function Noise($what,$secs=40){ New-Files; Restart-Service TracewardenSensor; Up; Start-Sleep 25; $n=Start-Process powershell '-NoProfile -ExecutionPolicy Bypass -File full\noise.ps1' -PassThru; $t=Get-Date; $ended=$n.WaitForExit($secs*1000); "NOISE $what : ended $ended after $([int]((Get-Date)-$t).TotalSeconds) s, $(@(Get-ChildItem "$h\Pictures\2026\*.svg","$h\Documents\work\*.txt").Count) files of 300 saved"; $n | Stop-Process -Force -EA SilentlyContinue }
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
"######## at first"; & $cli stopping; Modes
Noise 'in a simulation' 25; Steal game "$prof\Login Data" 6; Start-Sleep 3; & $cli stopping; Modes
"######## chosen"; $pw=ConvertTo-SecureString 'Tw-lab-2026!' -AsPlainText -Force; New-LocalUser tw-user -Password $pw | Out-Null; Add-LocalGroupMember Users tw-user -EA SilentlyContinue; icacls $d /grant 'tw-user:(OI)(CI)M' | Out-Null
$cred=[pscredential]::new("$env:COMPUTERNAME\tw-user",$pw)
function As-User($what,$name){ Start-Process $cli $what -Credential $cred -WorkingDirectory $d -Wait -WindowStyle Hidden -RedirectStandardOutput "$d\$name.out" -RedirectStandardError "$d\$name.err"; "  $what -> $(((gc "$d\$name.out","$d\$name.err" -EA SilentlyContinue) -join ' ').Trim())" }
As-User 'stopping on' a; Modes; $w=[Diagnostics.Stopwatch]::StartNew(); & $cli stopping on; "  code $LASTEXITCODE, $($w.ElapsedMilliseconds) ms"; Modes; gc "$data\stopping.json"; icacls "$data\stopping.json"
Steal game "$prof\Login Data" 8; Start-Sleep 2; List; & $cli resume "$d\game.exe"
Noise 'for real, nothing restarted'; & $cli pauses | select -First 14; Steal game "$prof\Login Data" 10; Start-Sleep 2; List; & $cli resume "$d\game.exe"
& $cli stopping simulate; Modes; Steal other "$prof\Login Data" 5; Start-Sleep 2; List
"######## the configuration first"; "[theft]`nmode = `"simulate`"" | sc $conf -Encoding ascii; Restart-Service TracewardenCore; Up; Start-Sleep 4; & $cli stopping on; "  code $LASTEXITCODE"; & $cli stopping on ransomware; & $cli stopping; Remove-Item $conf; Restart-Service TracewardenCore; Up; Start-Sleep 4; Modes
'{' | sc "$data\stopping.json" -Encoding ascii; Start-Sleep 3; Modes; & $cli stopping | select -First 2; Remove-Item "$data\stopping.json"; Start-Sleep 3; Modes
"######## honest"; & $cli stopping on | Out-Null; New-Files; Compress-Archive "$h\Documents\work" "$env:TEMP\work.zip" -Force; robocopy "$h\Pictures" "$h\Pictures copy" /E /NFL /NDL /NJH /NJS | Out-Null; robocopy "$env:LOCALAPPDATA\Google" "$d\profile" /E /NFL /NDL /NJH /NJS | Out-Null
git clone -q --depth 1 https://github.com/psf/requests "$d\r"; python -m venv "$d\v"; & "$d\v\Scripts\pip.exe" install -q requests 2>&1 | select -Last 1; mkdir "$d\web" -Force | Out-Null; Push-Location "$d\web"; npm init -y | Out-Null; npm install --silent express | Out-Null; Pop-Location
if(Test-Path 'C:\Program Files\7-Zip\7z.exe'){ & 'C:\Program Files\7-Zip\7z.exe' a -px -mhe=on "$d\a.7z" "$h\Pictures" | select -Last 1 }; foreach($b in 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'){ if(Test-Path $b){ $p=Start-Process $b '--headless=new','--disable-gpu','--screenshot=C:\tw\b.png','https://example.com' -PassThru; $null=$p.WaitForExit(40000) } }
Start-Sleep 35; "stopped among honest programs:"; List; Modes
"######## the application"; & $cli stopping simulate | Out-Null; Start-Process "$program\tracewarden-app.exe" '--show','machine' -PassThru | Out-Null; Start-Sleep 14; Shot 1-machine; Click 'Stop them for real' 40; Start-Sleep 1; Shot 2-asks; Click 'Yes, stop them'; Box 'No'; Start-Sleep 4; Modes; Click 'Yes, stop them'; Box 'Yes'; Start-Sleep 6; Modes; Shot 3-done; Click 'Only tell me'; Box 'Yes'; Start-Sleep 5; Modes
"######## packages"; & $cli packages; "  code $LASTEXITCODE"; $list=(gci list -Recurse -Filter *.txt | select -First 1).FullName; $name=((gc $list -TotalCount 3)[2] -split ' ')[0]; mkdir "$d\pk\node_modules\x" -Force | Out-Null; "{`"name`":`"$name`",`"version`":`"1.0.0`"}" | sc "$d\pk\node_modules\x\package.json"
$w=[Diagnostics.Stopwatch]::StartNew(); & $cli packages --list $list; "  code $LASTEXITCODE, $($w.ElapsedMilliseconds) ms"; & $cli packages "$d\pk" --list $list; "  code $LASTEXITCODE"
"######## rest"; Latest | select -First 10; Tree; gci $data -Recurse -Filter *.log -EA SilentlyContinue | % { gc $_.FullName | sls 'ERROR|WARN' | ? { $_.Line -notmatch 'engine::alerts|asked to stop' } } | select -Last 8 | % { "  $($_.Line.Substring(0,[Math]::Min(260,$_.Line.Length)))" }
