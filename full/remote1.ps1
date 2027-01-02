$ErrorActionPreference='Continue'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
function Info($p){ $v=[Diagnostics.FileVersionInfo]::GetVersionInfo($p); 'EXE {0} | orig {1} | product {2} | desc {3} | company {4}' -f [IO.Path]::GetFileName($p),$v.OriginalFilename,$v.ProductName,$v.FileDescription,$v.CompanyName }
"$((Get-CimInstance Win32_OperatingSystem).Caption) $env:PROCESSOR_ARCHITECTURE"
Get-AppxPackage -AllUsers *QuickAssist* | % { "APPX $($_.Name) $($_.InstallLocation)"; gci $_.InstallLocation -Recurse -Filter *.exe | % { Info $_.FullName; "   $($_.FullName)" } }
foreach($p in "$env:WINDIR\System32\quickassist.exe","$env:WINDIR\System32\msra.exe","$env:WINDIR\System32\mstsc.exe"){ if(Test-Path $p){ Info $p } }
mkdir C:\dl -Force | Out-Null
$direct=@{
 'AnyDesk.exe'='https://download.anydesk.com/AnyDesk.exe'
 'TeamViewerQS_x64.exe'='https://download.teamviewer.com/download/TeamViewerQS_x64.exe'
 'TeamViewer_Setup_x64.exe'='https://download.teamviewer.com/download/TeamViewer_Setup_x64.exe'
 'Supremo.exe'='https://www.nanosystems.it/public/download/Supremo.exe'
 'AeroAdmin.exe'='https://ulm.aeroadmin.com/AeroAdmin.exe'
 'UltraViewer_setup.exe'='https://dl2.ultraviewer.net/UltraViewer_setup_6.6_en.exe'
 'dwagent.exe'='https://www.dwservice.net/download/dwagent.exe'
 'iperiusremote.exe'='https://www.iperiusremote.com/download/iperiusremote.exe'
 'getscreen.exe'='https://getscreen.me/download/getscreen.exe'
 'SplashtopSOS.exe'='https://download.splashtop.com/sos/SplashtopSOS.exe'
 'HopToDesk.exe'='https://www.hoptodesk.com/HopToDesk.exe'
 'AweSun.exe'='https://dl-cdn.aweray.net/windows/AweSun_1.5.0.45028_x64.exe'
 'Alpemix.exe'='https://www.alpemix.com/site/Alpemix.exe'
 'GotoHTTP_x64.exe'='https://gotohttp.com/GotoHTTP_x64.exe'
 'ddsetup.exe'='https://distantdesktop.com/files/dd_setup.exe'
}
foreach($n in $direct.Keys){ try { Invoke-WebRequest $direct[$n] -OutFile "C:\dl\$n" -UseBasicParsing -TimeoutSec 60; if((gi "C:\dl\$n").Length -gt 100kb){ Info "C:\dl\$n" } else { "SMALL $n" } } catch { "NO $n $($_.Exception.Message)" } }
"== winget"
winget --version
foreach($w in 'anydesk','teamviewer','rustdesk','ultraviewer','supremo','hoptodesk','aeroadmin','dwservice','dwagent','zoho assist','splashtop','iperius','getscreen','remotepc','nomachine','isl light','logmein','goto resolve','gotomypc','anyviewer','todesk','remote utilities','radmin','realvnc','vnc server','tightvnc','tigervnc','ultravnc','parsec','sunlogin','awesun','pulseway','litemanager','distant desktop','dameware','mikogo','helpwire','rudesktop','simplehelp','alpemix','screenconnect','meshagent','netsupport','chrome remote desktop','action1','atera','remote desktop host','quick assist'){ "## $w"; winget search $w --source winget --accept-source-agreements --disable-interactivity 2>&1 | select -Skip 2 -First 7 | % { "$_".Trim() } | ? { $_ -and $_ -notmatch '^[-\\|/ ]+$' } }
