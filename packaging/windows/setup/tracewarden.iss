; The installer of Windows (ADR 0038). Built by build.ps1 from programs that are already compiled: see docs/INSTALL.md.
;
; It only carries the files and asks the questions: install.ps1 does the work, as from the sources. That script stays in the folder `setup` with the
; uninstaller, and the programs that it copied are not kept twice.
;
; Given by build.ps1: Version, as it is shown, and Numbers, the same as four numbers.

#define Root "..\..\.."
#define Script "{app}\setup\packaging\windows\install.ps1"

[Setup]
AppId={{6E0B5C0E-6B0B-4C55-9C5B-7A0D6B1F2C11}
AppName=Tracewarden
AppVersion={#Version}
AppPublisher=Alexis Pacaud
AppPublisherURL=https://github.com/AlexisPac0/Tracewarden
AppSupportURL=https://github.com/AlexisPac0/Tracewarden/issues
VersionInfoVersion={#Numbers}
; install.ps1 knows this folder only.
DefaultDirName={commonpf64}\Tracewarden
DisableDirPage=yes
DisableProgramGroupPage=yes
UninstallFilesDir={app}\setup
UninstallDisplayIcon={app}\setup\tracewarden.ico
SetupLogging=yes
SetupIconFile={#Root}\app\src-tauri\icons\icon.ico
OutputDir={#Root}\target\setup
OutputBaseFilename=tracewarden-setup-{#Version}
PrivilegesRequired=admin
MinVersion=10.0.17763
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; install.ps1 stops what runs.
CloseApplications=no
WizardStyle=modern
Compression=lzma2/max
SolidCompression=yes

[Languages]
Name: "en"; MessagesFile: "compiler:Default.isl"; InfoBeforeFile: "before.en.txt"
Name: "fr"; MessagesFile: "compiler:Languages\French.isl"; InfoBeforeFile: "before.fr.txt"

[CustomMessages]
en.Working=Starting to watch this PC...
fr.Working=Mise en place de la surveillance de ce PC...
en.Failed=Tracewarden could not be installed:%n%n%1%n%nThe details are in %2
fr.Failed=Tracewarden n'a pas pu être installé :%n%n%1%n%nLes détails sont dans %2
en.NotRemoved=Tracewarden could not be removed completely:%n%n%1
fr.NotRemoved=Tracewarden n'a pas pu être supprimé entièrement :%n%n%1
en.Open=Open Tracewarden
fr.Open=Ouvrir Tracewarden
en.NoWebView=This PC is watched, and shows notifications. The window of Tracewarden needs WebView2, which this Windows does not have. It is free, from Microsoft: https://developer.microsoft.com/microsoft-edge/webview2
fr.NoWebView=Ce PC est surveillé et affiche des notifications. La fenêtre de Tracewarden a besoin de WebView2, que ce Windows n'a pas. C'est gratuit, chez Microsoft : https://developer.microsoft.com/microsoft-edge/webview2

[Files]
Source: "{#Root}\packaging\windows\install.ps1"; DestDir: "{app}\setup\packaging\windows"; Flags: ignoreversion
Source: "{#Root}\app\src-tauri\icons\icon.ico"; DestDir: "{app}\setup"; DestName: "tracewarden.ico"; Flags: ignoreversion
Source: "{#Root}\LICENSE-*"; DestDir: "{app}\setup"; Flags: ignoreversion
Source: "{#Root}\target\third-party\THIRD-PARTY-LICENSES.txt"; DestDir: "{app}\setup"; Flags: ignoreversion
; The part of WebView2 that is in the application comes from a library which does not have its license.
Source: "LICENSE-WebView2.txt"; DestDir: "{app}\setup"; Flags: ignoreversion
; Where install.ps1 looks for them. It copies them, so they go afterwards.
Source: "{#Root}\target\release\tw-core.exe"; DestDir: "{app}\setup\target\release"; Flags: ignoreversion deleteafterinstall
Source: "{#Root}\target\release\tw-sensor.exe"; DestDir: "{app}\setup\target\release"; Flags: ignoreversion deleteafterinstall
Source: "{#Root}\target\release\tw-act.exe"; DestDir: "{app}\setup\target\release"; Flags: ignoreversion deleteafterinstall
Source: "{#Root}\target\release\tracewarden.exe"; DestDir: "{app}\setup\target\release"; Flags: ignoreversion deleteafterinstall
Source: "{#Root}\target\release\tracewarden-notify.exe"; DestDir: "{app}\setup\target\release"; Flags: ignoreversion deleteafterinstall
Source: "{#Root}\app\src-tauri\target\release\tracewarden-app.exe"; DestDir: "{app}\setup\app\src-tauri\target\release"; Flags: ignoreversion deleteafterinstall
Source: "{#Root}\app\src-tauri\icons\icon.png"; DestDir: "{app}\setup\app\src-tauri\icons"; Flags: ignoreversion deleteafterinstall
Source: "{#Root}\rules\TW-*.toml"; DestDir: "{app}\setup\rules"; Flags: ignoreversion recursesubdirs deleteafterinstall

[Run]
Filename: "{app}\tracewarden-app.exe"; Description: "{cm:Open}"; Flags: postinstall nowait skipifsilent runasoriginaluser; Check: CanOpen

[UninstallDelete]
Type: filesandordirs; Name: "{app}\setup"
Type: dirifempty; Name: "{app}"

[Code]
var
  Trouble: Boolean;

{ Runs install.ps1, and gives the last thing it said if it failed. }
function RunScript(Arguments: String; var Said: String): Boolean;
var
  Code, I: Integer;
  Output: TExecOutput;
begin
  Said := '';
  Result := ExecAndCaptureOutput(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
    '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + ExpandConstant('{#Script}') + '" ' + Arguments,
    ExpandConstant('{sys}'), SW_HIDE, ewWaitUntilTerminated, Code, Output);
  for I := 0 to GetArrayLength(Output.StdOut) - 1 do
    Log(Output.StdOut[I]);
  for I := 0 to GetArrayLength(Output.StdErr) - 1 do
  begin
    Log(Output.StdErr[I]);
    if I < 4 then
      Said := Said + Output.StdErr[I] + #13#10;
  end;
  if not Result then
    Said := SysErrorMessage(Code);
  Result := Result and (Code = 0);
end;

{ The web engine that the window is drawn with: part of Windows 11, and of most Windows 10. }
function HasWebView: Boolean;
var
  Version: String;
begin
  Result := (RegQueryStringValue(HKLM32, 'SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', Version)
    or RegQueryStringValue(HKCU, 'SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', Version))
    and (Version <> '') and (Version <> '0.0.0.0');
end;

function CanOpen: Boolean;
begin
  Result := (not Trouble) and HasWebView;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Said: String;
begin
  if CurStep = ssPostInstall then
  begin
    WizardForm.StatusLabel.Caption := CustomMessage('Working');
    WizardForm.FilenameLabel.Caption := '';
    WizardForm.ProgressGauge.Style := npbstMarquee;
    Trouble := not RunScript('', Said);
    WizardForm.ProgressGauge.Style := npbstNormal;
    if Trouble then
      SuppressibleMsgBox(FmtMessage(CustomMessage('Failed'), [Said, ExpandConstant('{log}')]), mbCriticalError, MB_OK, IDOK)
    else if not HasWebView then
      SuppressibleMsgBox(CustomMessage('NoWebView'), mbInformation, MB_OK, IDOK);
  end;
end;

{ Tells whoever runs it silently that it did not work. }
function GetCustomSetupExitCode: Integer;
begin
  if Trouble then
    Result := 10
  else
    Result := 0;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Said: String;
begin
  if CurUninstallStep = usUninstall then
    if not RunScript('-Remove', Said) then
      SuppressibleMsgBox(FmtMessage(CustomMessage('NotRemoved'), [Said]), mbError, MB_OK, IDOK);
end;
