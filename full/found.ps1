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
function Conf($t){ $t | sc $conf -Encoding ascii; Restart-Service TracewardenCore; Up; Start-Sleep 5 }
function List { (Get-Now).pauses.latest | % { "  $($_.tool) | $($_.role) $($_.exe) | $($_.outcome) | shut_out $($_.shut_out)" } | group | % { "  $($_.Count) x$($_.Name)" } }
function N { "TW-NET-026 $(Get-Count TW-NET-026), TW-NET-027 $(Get-Count TW-NET-027), TW-RSP-009 $(Get-Count TW-RSP-009)" }
function Rules { [Activator]::CreateInstance([type]::GetTypeFromProgID('HNetCfg.FwPolicy2')).Rules | ? Grouping -eq 'Tracewarden' | % { "    rule $($_.Action) dir $($_.Direction) $($_.ApplicationName) : $($_.Description)" } }
function Run-It($path,$secs=12,$more){ $name=[IO.Path]::GetFileNameWithoutExtension($path); $t0=Get-Date; $w=[Diagnostics.Stopwatch]::StartNew(); try { if($more){ $p=Start-Process $path $more -PassThru } else { $p=Start-Process $path -PassThru } } catch { "  cannot start $path : $($_.Exception.Message)"; return }
  $end=$null; while($w.Elapsed.TotalSeconds -lt $secs){ if($p.HasExited){ if(-not $end){ $end=$w.ElapsedMilliseconds } }; Start-Sleep -Milliseconds 50 }
  $left=Get-CimInstance Win32_Process | ? { $_.CreationDate -ge $t0.AddSeconds(-1) -and $_.ExecutablePath -and $_.ExecutablePath -notmatch '\\Windows\\|Tracewarden|\\Git\\' }
  "RUN $([IO.Path]::GetFileName($path)): $(if($end){"the first one ended after $end ms, code $($p.ExitCode)"}else{'still there'}); left: $(@($left | % { "$($_.Name)($($_.ProcessId))" }) -join ', ')" }
function Out-To($re){ Get-NetTCPConnection -State Established -EA SilentlyContinue | % { $q=Get-Process -Id $_.OwningProcess -EA SilentlyContinue; if($q.Path -match $re){ "    tcp $($q.Name) -> $($_.RemoteAddress):$($_.RemotePort)" } } | select -Unique }
"$((Get-CimInstance Win32_OperatingSystem).Caption) $env:PROCESSOR_ARCHITECTURE"
$dl='C:\dl'; mkdir $dl -Force | Out-Null
$from=[ordered]@{ 'AnyDesk.exe'='https://download.anydesk.com/AnyDesk.exe'; 'help.exe'='https://download.teamviewer.com/download/TeamViewerQS_x64.exe'; 'Supremo.exe'='https://www.nanosystems.it/public/download/Supremo.exe'; 'SplashtopSOS.exe'='https://download.splashtop.com/sos/SplashtopSOS.exe'; 'HopToDesk.exe'='https://www.hoptodesk.com/HopToDesk.exe'; 'dwagent.exe'='https://www.dwservice.net/download/dwagent.exe'; 'rd.exe'='https://github.com/rustdesk/rustdesk/releases/download/1.4.6/rustdesk-1.4.6-x86_64.exe'; 'tvsetup.exe'='https://download.teamviewer.com/download/TeamViewer_Setup_x64.exe' }
foreach($n in $from.Keys){ try { Invoke-WebRequest $from[$n] -OutFile "$dl\$n" -UseBasicParsing -TimeoutSec 90 } catch { "NO $n $($_.Exception.Message)" } }
Copy-Item "$dl\AnyDesk.exe" "$dl\facture.exe"
function Get-It($id){ $r=winget install --id $id --source winget --silent --accept-source-agreements --accept-package-agreements --disable-interactivity 2>&1 | select -Last 1; "  winget $id : $("$r".Trim())" }
"== there before Tracewarden $((Get-Date).ToString('HH:mm:ss'))"; Start-Process "$dl\rd.exe" '--silent-install'; Start-Sleep 45; Get-Service *rustdesk* | % { "  $($_.Name) $($_.Status)" }
Start-Process $Setup '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART' -Wait; Up; Start-Sleep 25; & $cli status | select-string 'pauses|approved'; N; Latest | select -First 4; Get-Service *rustdesk* | % { "  $($_.Name) $($_.Status)" }; List
gc "$data\sensor\control.json" -EA SilentlyContinue | % { $_.Substring([Math]::Max(0,$_.Length-200)) }
"== what is known"; Start-Sleep 20; N; & "$program\tracewarden.exe" events --help 2>&1 | select -First 3; gci $data -Recurse -Filter control.json -EA SilentlyContinue | % { $_.FullName; $t=gc $_.FullName -Raw; $t.Substring([Math]::Max(0,$t.IndexOf('"there"'))) }
gci $data -Recurse -EA SilentlyContinue | ? { -not $_.PSIsContainer } | % { "  $($_.FullName) $($_.Length)" }
gci $data -Recurse -Filter tw-*.log | % { "--- $($_.FullName)"; gc $_.FullName | select -Last 25 | % { $_.Substring(0,[Math]::Min(300,$_.Length)) } }
gci "$data\state" -Recurse | ? { -not $_.PSIsContainer -and $_.Name -notlike '*.log' } | % { $n=$_.FullName; try { $f=[IO.File]::Open($n,'Open','Read','ReadWrite, Delete'); $r=[IO.StreamReader]::new($f); while($null -ne ($l=$r.ReadLine())){ if($l -match 'proc.control'){ "$($n): " + $l.Substring(0,[Math]::Min(500,$l.Length)) } }; $r.Dispose() } catch { "$n $_" } }
Get-CimInstance Win32_Process | ? Name -match rustdesk | % { "  $($_.ProcessId) $($_.ExecutablePath) $($_.SessionId)" }
Restart-Service TracewardenSensor; Up; Start-Sleep 30; N; Latest | select -First 4

"== the script alone"
Get-CimInstance Win32_Process | ? { $_.Name -eq 'powershell.exe' } | % { "  $($_.ProcessId) $($_.ParentProcessId) $($_.CommandLine.Length)" }
$search=[Management.ManagementObjectSearcher]::new('SELECT Handle, ProcessId, ParentProcessId, ExecutablePath FROM Win32_Process'); $w=[Diagnostics.Stopwatch]::StartNew(); $n=0; foreach($one in $search.Get()){ $n++; if($one.ExecutablePath -match 'rustdesk'){ $u='-'; try { $u=$one.GetOwnerSid().Sid } catch { $u="ERR $_" }; "  $($one.ProcessId) $u $($one.ExecutablePath)" } }; "  $n processes in $($w.ElapsedMilliseconds) ms"
Start-Process "$dl\AnyDesk.exe"; Start-Sleep 8; N; List; gci $data -Recurse -Filter control.json | % { $t=gc $_.FullName -Raw; $t.Substring([Math]::Max(0,$t.IndexOf('"there"'))) }
gci $data -Recurse -Filter tw-*.log | % { "--- $($_.FullName)"; gc $_.FullName | select -Last 12 | % { $_.Substring(0,[Math]::Min(300,$_.Length)) } }
