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
function Say($x){ "  $((Get-Date).ToString('HH:mm:ss')) $x" }
function Probe($exe){ $t=Get-Date; $j=Start-Job { param($e) Start-Process $e; "started" } -ArgumentList $exe; if(Wait-Job $j -Timeout 45){ Say "$exe : $(Receive-Job $j) in $([int]((Get-Date)-$t).TotalSeconds) s" } else { Say "$exe HANGS"; Get-Process | ? { $_.Name -match 'OpenWith|notepad|dllhost|consent|PickerHost' } | % { "      $($_.Id) $($_.Name) $($_.Path) started $($_.StartTime)" } ; Get-Process | ? { @($_.Threads | ? { $_.ThreadState -eq 'Wait' -and $_.WaitReason -ne 'Suspended' }).Count -eq 0 -and $_.Threads.Count } | % { "      all suspended: $($_.Id) $($_.Name) $($_.Path)" }; Get-Process | ? { $_.MainWindowHandle -ne 0 } | % { "      window: $($_.Id) $($_.Name) responding $($_.Responding) '$($_.MainWindowTitle)'" }; Shot 99-hang }; Get-Process notepad*,OpenWith -EA SilentlyContinue | Stop-Process -Force -EA SilentlyContinue }
"== without"; Probe notepad; Probe 'C:\Windows\System32\notepad.exe'
Start-Process $Setup '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART' -Wait; Start-Sleep 40; & $cli status | select -First 3
"== with Tracewarden"; Probe notepad; Probe 'C:\Windows\System32\notepad.exe'; Probe notepad; Start-Sleep 10; "== end"
