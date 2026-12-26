param([string]$Setup)
$ErrorActionPreference='Continue'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
$program='C:\Program Files\Tracewarden'; $cli="$program\tracewarden.exe"
Add-Type -AssemblyName System.Windows.Forms,System.Drawing
Add-Type -Namespace W -Name K -MemberDefinition '[DllImport("user32.dll")] public static extern void keybd_event(byte k, byte s, uint f, System.UIntPtr e);'
function Keys([byte[]]$k){ $k | % { [W.K]::keybd_event($_,0,0,[UIntPtr]::Zero) }; [array]::Reverse($k); $k | % { [W.K]::keybd_event($_,0,2,[UIntPtr]::Zero) } }
function Shot($n){ try { $s=[Windows.Forms.Screen]::PrimaryScreen.Bounds; $b=[Drawing.Bitmap]::new($s.Width,$s.Height); [Drawing.Graphics]::FromImage($b).CopyFromScreen(0,0,0,0,$b.Size); $j=[IO.MemoryStream]::new(); $b.Save($j,[Drawing.Imaging.ImageFormat]::Jpeg); "PIC $n $([Convert]::ToBase64String($j.ToArray()))" } catch { "no shot: $_" } }
function Toasts { powershell -NoProfile -Command "[Console]::OutputEncoding=[Text.Encoding]::UTF8; `$null=[Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime]; [Windows.UI.Notifications.ToastNotificationManager]::History.GetHistory('Tracewarden') | % { (`$_.Content.GetElementsByTagName('text') | % InnerText) -join ' || ' }" }
"menus: $((Get-UICulture).Name)"; reg query 'HKCU\Control Panel\Desktop' /v PreferredUILanguages; reg query 'HKCU\Control Panel\Desktop\MuiCached' /v MachinePreferredUILanguages
$h=$env:USERPROFILE; $chrome="$env:LOCALAPPDATA\Google\Chrome\User Data\Default\Network"; mkdir "$h\.ssh",$chrome -Force | Out-Null; 'x' | sc "$h\.ssh\id_ed25519"; 'x' | sc "$h\.npmrc"; 'x' | sc "$chrome\Cookies"
Start-Process $Setup '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART' -Wait
for($i=0;$i -lt 40;$i++){ if((& $cli status 2>$null) -match 'connected: '){ break }; Start-Sleep 1 }; & $cli status | select -First 2
"== the sheet, as the machine is"; & $cli learn windows-logins | select -First 1
reg add 'HKCU\Control Panel\Desktop' /v PreferredUILanguages /t REG_MULTI_SZ /d fr-FR /f | Out-Null
"== the sheet, in a French Windows"; & $cli learn windows-logins | select -First 1
Get-Process tracewarden-notify -EA SilentlyContinue | Stop-Process -Force; Start-Sleep 1; $n=Start-Process "$program\tracewarden-notify.exe" -PassThru; Start-Sleep 6
"== attacks"; cmd /c type "$chrome\Cookies" | Out-Null; Start-Sleep 9; Shot 20-chrome
cmd /c type "$h\.ssh\id_ed25519" | Out-Null; net user tw-hidden "Tw-$([guid]::NewGuid().ToString().Substring(0,11))" /add | Out-Null; Start-Sleep 9
schtasks /create /tn tw-test /tr 'cmd /c exit' /sc once /st 23:59 /f | Out-Null; Start-Sleep 10; Shot 21-more
"== what was said"; Toasts
Keys 0x5B,0x4E; Start-Sleep 5; Shot 22-list; Keys 0x1B; Start-Sleep 2
Stop-Service TracewardenCore -Force; Start-Sleep 25; "== stopped"; Toasts | select -First 2; Shot 23-stopped
net user tw-hidden /delete | Out-Null; schtasks /delete /tn tw-test /f | Out-Null; "notifications still there: $(-not $n.HasExited)"
