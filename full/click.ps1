param([string]$Setup)
$ErrorActionPreference='Continue'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
$program='C:\Program Files\Tracewarden'; $cli="$program\tracewarden.exe"
Add-Type -AssemblyName System.Windows.Forms,System.Drawing,UIAutomationClient,UIAutomationTypes
Add-Type -Namespace W -Name K -MemberDefinition '[DllImport("user32.dll")] public static extern void keybd_event(byte k, byte s, uint f, System.UIntPtr e); [DllImport("user32.dll")] public static extern void mouse_event(uint f, int x, int y, uint d, System.UIntPtr e); [DllImport("user32.dll")] public static extern System.IntPtr GetForegroundWindow(); [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(System.IntPtr w, out uint p); [DllImport("user32.dll")] public static extern bool ShowWindow(System.IntPtr w, int n); [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();'
$null=[W.K]::SetProcessDPIAware()
function Keys([byte[]]$k){ $k | % { [W.K]::keybd_event($_,0,0,[UIntPtr]::Zero) }; [array]::Reverse($k); $k | % { [W.K]::keybd_event($_,0,2,[UIntPtr]::Zero) } }
function Shot($n){ try { $s=[Windows.Forms.Screen]::PrimaryScreen.Bounds; $b=[Drawing.Bitmap]::new($s.Width,$s.Height); [Drawing.Graphics]::FromImage($b).CopyFromScreen(0,0,0,0,$b.Size); $j=[IO.MemoryStream]::new(); $b.Save($j,[Drawing.Imaging.ImageFormat]::Jpeg); "PIC $n $([Convert]::ToBase64String($j.ToArray()))" } catch { "no shot: $_" } }
function Toasts { powershell -NoProfile -Command "[Console]::OutputEncoding=[Text.Encoding]::UTF8; `$null=[Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime]; [Windows.UI.Notifications.ToastNotificationManager]::History.GetHistory('Tracewarden') | % { `$_.Content.GetElementsByTagName('toast').Item(0).GetAttribute('launch') + ' <- ' + ((`$_.Content.GetElementsByTagName('text') | % InnerText) -join ' || ') }" }
function Front { $p=0; $null=[W.K]::GetWindowThreadProcessId([W.K]::GetForegroundWindow(),[ref]$p); "in front: $((Get-Process -Id $p -EA SilentlyContinue).ProcessName); applications: $(@(Get-Process tracewarden-app -EA SilentlyContinue).Count)" }
# opens the list of notifications and clicks with the mouse on the first one
function Click-Toast([string]$Name) {
  Get-Process WWAHost,OpenWith -EA SilentlyContinue | Stop-Process -Force; Start-Sleep 1
  Keys 0x5B,0x4E; Start-Sleep 4; Shot "$Name-list"; $x=780; $y=270
  [Windows.Forms.Cursor]::Position=[Drawing.Point]::new($x-8,$y); Start-Sleep -Milliseconds 300; [Windows.Forms.Cursor]::Position=[Drawing.Point]::new($x,$y); Start-Sleep -Milliseconds 300
  [W.K]::mouse_event(2,0,0,0,[UIntPtr]::Zero); Start-Sleep -Milliseconds 80; [W.K]::mouse_event(4,0,0,0,[UIntPtr]::Zero); Start-Sleep 8; Front; Shot "$Name-after"
}
reg add HKLM\SOFTWARE\Policies\Microsoft\Windows\OOBE /v DisablePrivacyExperience /t REG_DWORD /d 1 /f | Out-Null; Get-Process WWAHost -EA SilentlyContinue | Stop-Process -Force
$h=$env:USERPROFILE; $chrome="$env:LOCALAPPDATA\Google\Chrome\User Data\Default\Network"; mkdir "$h\.ssh",$chrome -Force | Out-Null; 'x' | sc "$h\.ssh\id_ed25519"; 'x' | sc "$h\.npmrc"; 'x' | sc "$chrome\Cookies"
reg add 'HKCU\Control Panel\Desktop' /v PreferredUILanguages /t REG_MULTI_SZ /d fr-FR /f | Out-Null
Start-Process $Setup '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART' -Wait
for($i=0;$i -lt 40;$i++){ if((& $cli status 2>$null) -match 'connected: '){ break }; Start-Sleep 1 }
reg query HKLM\SOFTWARE\Classes\tracewarden /s
Get-Process tracewarden-notify -EA SilentlyContinue | Stop-Process -Force; Start-Sleep 1; $n=Start-Process "$program\tracewarden-notify.exe" -PassThru; Start-Sleep 6
"== 1 closed"; cmd /c type "$h\.ssh\id_ed25519" | Out-Null; Start-Sleep 9; Toasts | select -First 1; Front; Click-Toast 1
"== 2 behind another window"; Start-Process conhost 'cmd /k title other' -WindowStyle Maximized; Start-Sleep 5; Front; Shot 2-behind; cmd /c type "$chrome\Cookies" | Out-Null; Start-Sleep 9; Toasts | select -First 1; Click-Toast 2
"== 3 minimised"; schtasks /create /tn tw-test /tr 'cmd /c exit' /sc once /st 23:59 /f | Out-Null; Start-Sleep 10; Toasts | select -First 1; Get-Process tracewarden-app | % { $null=[W.K]::ShowWindow($_.MainWindowHandle,6) }; Start-Sleep 2; Front; Click-Toast 3
"== 4 onedrive"; $o="$env:LOCALAPPDATA\Microsoft\OneDrive"; $k='HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce'; if(-not (Test-Path $k)){ New-Item $k -Force | Out-Null }
"already there:"; Get-ItemProperty $k | Out-String -Width 300
$all=[ordered]@{ 'Delete Cached Update Binary'="C:\Windows\system32\cmd.exe /q /c del /q `"$o\Update\OneDriveSetup.exe`""; 'Delete Cached Standalone Update Binary'="C:\Windows\system32\cmd.exe /q /c del /q `"$o\StandaloneUpdater\OneDriveSetup.exe`""; 'Uninstall 26.222.1116.0003'="C:\Windows\system32\cmd.exe /q /c rmdir /s /q `"$o\26.222.1116.0003`""; 'tw-evil'="C:\Windows\system32\cmd.exe /q /c del /q `"$o\a.exe`" & calc" }
foreach($n2 in $all.Keys){ Set-ItemProperty $k -Name $n2 -Value $all[$n2] }; Start-Sleep 10; (& $cli status) | Select-String 'start by itself' -Context 0,1 | % { $_.Line.Trim(); $_.Context.PostContext[0].Trim() }
foreach($n2 in $all.Keys){ Remove-ItemProperty $k -Name $n2 -EA SilentlyContinue }
schtasks /delete /tn tw-test /f | Out-Null; "notifications still there: $(-not $n.HasExited)"
