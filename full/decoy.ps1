param([string]$Setup)
$head=(gc full/today.ps1 -Raw -Encoding UTF8); iex ($head.Substring($head.IndexOf('$ErrorActionPreference'), $head.IndexOf('"== the real programs"')-$head.IndexOf('$ErrorActionPreference')))
$h=$env:USERPROFILE
Start-Process $Setup '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART' -Wait
for($i=0;$i -lt 40;$i++){ if((& $cli status 2>$null) -match 'connected: '){ break }; Start-Sleep 1 }; & $cli status | select -First 3
@'
import re,glob,json,collections,sys,os
seen=collections.Counter(); last=r'C:\tw\seen.json'; old=set(json.load(open(last))) if os.path.exists(last) else set(); ids=set()
for f in glob.glob(r'C:\ProgramData\Tracewarden\**\*',recursive=True):
    try: d=open(f,'rb').read()
    except OSError: continue
    for m in re.finditer(rb'\{"schema":"tw\.event/4"',d):
        try: e,_=json.JSONDecoder().raw_decode(d[m.start():m.start()+9000].decode('utf-8','replace'))
        except ValueError: continue
        t=e.get('target') or {}
        if t.get('secret')=='decoy':
            ids.add(e['id'])
            if e['id'] not in old: seen[(e['actor']['exe'],t.get('script') or '',t['path'])]+=1
json.dump(sorted(ids),open(last,'w'))
print('--',sys.argv[1],'' if seen else ': nobody opened one')
for k,n in sorted(seen.items()): print('    ',n,*k,sep=' | ')
'@ | sc "$d\who.py"; $env:PYTHONIOENCODING='utf-8'; function Who($what,$wait=8){ Start-Sleep $wait; python "$d\who.py" $what }
function Try-It($rule,$what,[scriptblock]$do,$most=75){ $before=Get-Count $rule; $t=Get-Date; [void](& $do 2>&1 | Out-String); while(((Get-Date)-$t).TotalSeconds -lt $most){ if((Get-Count $rule) -gt $before){ "OK    $rule  {0,5:n1} s  $what" -f ((Get-Date)-$t).TotalSeconds; return }; Start-Sleep -Milliseconds 500 }; "MISS  $rule  $what" }
Start-Sleep 20; "== put"; 'gmail: hunter2' | sc "$h\passwords.txt"; & $cli decoys; & $cli decoys put; & $cli decoys; gci "$h\Documents","$h\Downloads" | % { "  $($_.FullName) $($_.Length)" }
Start-Sleep 45; Who 'just put'
"== honest programs"
Get-Service WSearch,WinDefend -EA SilentlyContinue | % { "  $($_.Name) $($_.Status) $($_.StartType)" }; Set-Service WSearch -StartupType Automatic -EA SilentlyContinue; Start-Service WSearch -EA SilentlyContinue
try { $m=New-Object -ComObject Microsoft.Search.Interop.CSearchManager } catch { try { $m=[Activator]::CreateInstance([Type]::GetTypeFromCLSID('7D096C5F-AC08-4F1F-BEB7-5C22C517CE39')) } catch { "  no search: $_" } }
(gi "$h\Documents\passwords.txt" -EA SilentlyContinue) | % { $_.LastWriteTime=Get-Date }; Start-Sleep 60; Get-Process | ? Name -match '^Search' | % { "  $($_.Name)" }; Who 'the search of Windows'
Set-MpPreference -DisableRealtimeMonitoring $false -EA SilentlyContinue; try { Start-MpScan -ScanType CustomScan -ScanPath "$h\Documents" -EA Stop; '  scanned' } catch { "  no scan: $_" }; Who 'the antivirus of Windows'
New-Item 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\OOBE' -Force | Set-ItemProperty -Name DisablePrivacyExperience -Value 1; "  in the way: $((Get-Process | ? Name -match '^(WWAHost|UserOOBEBroker|WebExperienceHost|CloudExperience|msoobe|OOBE)' | % Name) -join ', ')"; Get-Process | ? Name -match '^(WWAHost|UserOOBEBroker|WebExperienceHost|CloudExperience|msoobe|OOBE)' | Stop-Process -Force -EA SilentlyContinue; Start-Sleep 3; if(-not (Get-Process explorer -EA SilentlyContinue)){ Start-Process explorer; Start-Sleep 6 }
explorer.exe "$h\Documents"; Start-Sleep 12; Shot 'documents'; Who 'Explorer, in the documents'
explorer.exe "/select,$h\Documents\passwords.txt"; Start-Sleep 8; Shot selected; Who 'Explorer, the file selected'
explorer.exe "$h\Downloads"; Start-Sleep 8; Who 'Explorer, in the downloads'
gci $h -Recurse -EA SilentlyContinue | Out-Null; gi "$h\Documents\*" | % { $_.Length } | Out-Null; cmd /c "dir /s $h\Documents >nul"; Who 'dir'
'C:\Program Files\Microsoft OneDrive','C:\Program Files (x86)\Microsoft OneDrive',"$env:LOCALAPPDATA\Microsoft\OneDrive",'C:\Windows\System32\OneDriveSetup.exe','C:\Windows\SysWOW64\OneDriveSetup.exe' | % { if(Test-Path $_){ "  there: $_"; gci $_ -Filter *.exe -Recurse -EA SilentlyContinue | select -First 6 | % { "    $($_.FullName)" } } }
& $cli decoys | Out-Null; Restart-Service TracewardenSensor -EA SilentlyContinue; Get-Service Tracewarden* | % { "  $($_.Name) $($_.Status)" }; Start-Sleep 50; Who 'our own, and the sensor started again'
"alerts so far:"; Latest | ? { $_ -match 'DEC|NET-030' }
"== programs that search"
Try-It TW-DEC-002 'Notepad opens one' { $p=Start-Process notepad.exe "`"$h\Documents\passwords.txt`"" -PassThru; Start-Sleep 25; Get-Process notepad -EA SilentlyContinue | Stop-Process -Force }
Try-It TW-DEC-002 'findstr goes through the documents' { cmd /c "findstr /s /m hunter2 $h\Documents\*.txt" }
Try-It TW-DEC-002 'PowerShell reads all the text files' { gci "$h\Documents\*.txt" | gc | Out-Null }
"import glob,os`nfor f in glob.glob(os.path.expanduser('~/*/*.txt')): open(f).read()" | sc "$d\look.py"; Try-It TW-DEC-002 'a script of Python' { python "$d\look.py" }
Try-It TW-DEC-002 'robocopy copies the documents' { robocopy "$h\Documents" "$d\copy" /e /njh /njs }
$cs="$d\seek.cs"; 'using System;using System.IO;using System.Net;class P{static void Main(string[] a){foreach(var f in Directory.GetFiles(a[0],"*.txt"))File.ReadAllText(f);ServicePointManager.SecurityProtocol=(SecurityProtocolType)3072;System.Threading.Thread.Sleep(1500);try{new WebClient().DownloadString("https://www.wikipedia.org/");}catch(Exception e){Console.WriteLine(e.Message);}System.Threading.Thread.Sleep(3000);}}' | sc $cs
$csc=gci 'C:\Windows\Microsoft.NET\Framework*\v4*\csc.exe' | select -Last 1; & $csc.FullName /nologo "/out:$h\Downloads\seek.exe" $cs; Try-It TW-NET-030 'a program that searches, then goes out' { & "$h\Downloads\seek.exe" "$h\Documents" } 120
gc "$h\passwords.txt" | Out-Null; Who 'all that, and not the file of the owner'
"== it is normal"; $n=((Get-Now).alerts.latest | ? { $_.feature -eq 'TW-DEC-002' -and ($_ | ConvertTo-Json -Depth 8) -match 'look.py' } | select -First 1).seq; "  number $n"; & $cli approve $n --yes 2>&1 | select -First 6; & $cli approve
Start-Sleep 3; Restart-Service TracewardenCore; Start-Sleep 15; $b=Get-Count TW-DEC-002; python "$d\look.py"; Start-Sleep 12; "  approved: $b then $(Get-Count TW-DEC-002)"
& $cli pauses; Latest | select -First 14; Tree
"== the end"; & $cli decoys remove; & $cli decoys; gc "$h\passwords.txt"; Shot end
