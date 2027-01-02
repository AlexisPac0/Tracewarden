$ErrorActionPreference='Continue'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
function Info($p){ try { $v=[Diagnostics.FileVersionInfo]::GetVersionInfo($p); 'orig {0} | product {1} | company {2}' -f $v.OriginalFilename,"$($v.ProductName)".Trim(),"$($v.CompanyName)".Trim() } catch { 'no info' } }
function Procs { Get-CimInstance Win32_Process | % { $_ } }
mkdir C:\dl -Force | Out-Null
$before=@{}; Procs | % { $before[[int]$_.ProcessId]=1 }; $svc=@{}; Get-CimInstance Win32_Service | % { $svc[$_.Name]=1 }
function New-Ones($what){ "#### $what"; Procs | ? { -not $before[[int]$_.ProcessId] -and $_.Name -notmatch '^(powershell|conhost|cmd|bash|winget|WmiPrvSE|svchost|msiexec|TrustedInstaller|TiWorker|dllhost|SearchFilter|SearchProtocol|backgroundTask|RuntimeBroker|curl|git|MsMpEng|MpCmdRun|taskhostw|sppsvc|slui|consent|WindowsPackageManagerServer|audiodg|smartscreen|OpenWith|rundll32|vds|VSSVC|CompatTelRunner|mousocoreworker|UsoClient|wuaucltcore|provjobd)' } | % { $before[[int]$_.ProcessId]=1; $o=try{ (Invoke-CimMethod $_ GetOwner).User }catch{''}; "  P $($_.Name) s$($_.SessionId) $o | $($_.ExecutablePath) | $(if($_.ExecutablePath){Info $_.ExecutablePath})" }
 Get-CimInstance Win32_Service | ? { -not $svc[$_.Name] } | % { $svc[$_.Name]=1; "  S $($_.Name) $($_.State) $($_.StartName) | $($_.PathName)" } }
New-Ones 'nothing' | Out-Null
$direct=[ordered]@{
 'AnyDesk.exe'='https://download.anydesk.com/AnyDesk.exe'
 'help.exe'='https://download.teamviewer.com/download/TeamViewerQS_x64.exe'
 'Supremo.exe'='https://www.nanosystems.it/public/download/Supremo.exe'
 'AeroAdmin.exe'='https://ulm.aeroadmin.com/AeroAdmin.exe'
 'getscreen.exe'='https://getscreen.me/download/getscreen.exe'
 'SplashtopSOS.exe'='https://download.splashtop.com/sos/SplashtopSOS.exe'
 'HopToDesk.exe'='https://www.hoptodesk.com/HopToDesk.exe'
 'Alpemix.exe'='https://www.alpemix.com/site/Alpemix.exe'
 'dwagent.exe'='https://www.dwservice.net/download/dwagent.exe'
}
foreach($n in $direct.Keys){ try { Invoke-WebRequest $direct[$n] -OutFile "C:\dl\$n" -UseBasicParsing -TimeoutSec 60; Start-Process "C:\dl\$n"; Start-Sleep 9; New-Ones "run $n" } catch { "NO $n $($_.Exception.Message)" } }
foreach($id in 'TeamViewer.TeamViewer','RustDesk.RustDesk','DucFabulous.UltraViewer','Zoho.ZohoAssist','Splashtop.SplashtopStreamer','NoMachine.NoMachine','Google.ChromeRemoteDesktopHost','Youqu.ToDesk','RemoteUtilities.Host','RemoteUtilities.Server','Famatech.Radmin.Server','RealVNC.VNCServer','GlavSoft.TightVNC','TigerVNC.TigerVNC','uvncbvba.UltraVNC','Parsec.Parsec','MMSOFTDesign.Pulseway','AOMEI.AnyViewer','IDrive.RemotePC','DmitryChapyshev.AspiaHost'){
 $r=winget install --id $id --source winget --silent --accept-source-agreements --accept-package-agreements --disable-interactivity 2>&1 | select -Last 1; Start-Sleep 6; New-Ones "winget $id : $("$r".Trim())" }
"== installed programs"
foreach($d in 'C:\Program Files','C:\Program Files (x86)',"$env:LOCALAPPDATA","$env:APPDATA","$env:ProgramData"){ gci $d -Directory -EA SilentlyContinue | ? Name -match 'anydesk|teamviewer|rustdesk|ultraviewer|zoho|splashtop|nomachine|google|todesk|remote|radmin|rserver|realvnc|vnc|parsec|pulseway|aomei|anyviewer|aspia|supremo|hoptodesk|dwagent|getscreen' | % { "-- $($_.FullName)"; gci $_.FullName -Recurse -Filter *.exe -EA SilentlyContinue | ? { $_.FullName -notmatch 'Chrome\\Application|GoogleUpdate|Crash' } | select -First 30 | % { "   $($_.FullName.Substring(2)) | $(Info $_.FullName)" } } }
