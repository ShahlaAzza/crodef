#ifndef MyAppVersion
  #define MyAppVersion "0.1.2"
#endif
#ifndef MyAppNumericVersion
  #define MyAppNumericVersion "0.1.2"
#endif
#ifndef MyBundleDir
  #define MyBundleDir "..\..\app\build\windows\x64\runner\Release"
#endif
#ifndef MyOutputDir
  #define MyOutputDir "..\..\app\dist"
#endif
#ifndef MyOutputBaseFilename
  #define MyOutputBaseFilename "crodef-v0.1.2-windows-x64-setup"
#endif
#ifndef MyIconFile
  #define MyIconFile "..\..\app\windows\runner\resources\app_icon.ico"
#endif
#ifndef MyLicenseFile
  #define MyLicenseFile "..\..\LICENSE-MIT"
#endif
#ifndef MyNoticeFile
  #define MyNoticeFile "NOTICE.txt"
#endif

[Setup]
AppId={{9A3E4B72-6C1F-4D8A-B5E2-1F8C3D7A4E90}
AppName=Crodef
AppVersion={#MyAppVersion}
AppVerName=Crodef {#MyAppVersion}
VersionInfoVersion={#MyAppNumericVersion}.0
AppPublisher=Crodef Contributors
AppPublisherURL=https://github.com/ShahlaAzza/crodef
AppSupportURL=https://github.com/ShahlaAzza/crodef/issues
AppUpdatesURL=https://github.com/ShahlaAzza/crodef/releases
DefaultDirName={autopf}\Crodef
DefaultGroupName=Crodef
AllowNoIcons=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
OutputDir={#MyOutputDir}
OutputBaseFilename={#MyOutputBaseFilename}
SetupIconFile={#MyIconFile}
UninstallDisplayIcon={app}\crodef.exe
UninstallDisplayName=Crodef
LicenseFile={#MyLicenseFile}
InfoBeforeFile={#MyNoticeFile}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ChangesEnvironment=yes
CloseApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "autostart"; Description: "Start Crodef in the background (system tray) when signing in to Windows"; GroupDescription: "System Integration:"
Name: "addtopath"; Description: "Add Crodef (crodef and crodef-cli) to system PATH"; GroupDescription: "System Integration:"
Name: "firewall"; Description: "Allow Crodef on Private networks in Windows Firewall (TCP 22440)"; GroupDescription: "System Integration:"
#ifdef MyWinFspMsi
Name: "winfsp"; Description: "Install WinFsp 2.1+ runtime (required for Windows Explorer mounts)"; GroupDescription: "Dependencies:"; Check: NeedsWinFsp
#endif

[Files]
Source: "{#MyBundleDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#MyLicenseFile}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE-APACHE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\THIRD_PARTY_NOTICES.md"; DestDir: "{app}"; Flags: ignoreversion
#ifdef MyWinFspMsi
Source: "{#MyWinFspMsi}"; DestDir: "{tmp}"; DestName: "winfsp-setup.msi"; Flags: deleteafterinstall; Tasks: winfsp
#endif

[Icons]
Name: "{group}\Crodef"; Filename: "{app}\crodef.exe"
Name: "{group}\{cm:UninstallProgram,Crodef}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Crodef"; Filename: "{app}\crodef.exe"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "Crodef"; ValueData: """{app}\crodef.exe"" --background"; Flags: uninsdeletevalue; Tasks: autostart

[Run]
#ifdef MyWinFspMsi
Filename: "{sys}\msiexec.exe"; Parameters: "/i ""{tmp}\winfsp-setup.msi"" /qn /norestart"; StatusMsg: "Installing WinFsp 2.1+ runtime..."; Flags: waituntilterminated runhidden; Tasks: winfsp
#endif
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""Crodef P2P Filesystem (Port 22440)"""; Flags: waituntilterminated runhidden; Tasks: firewall
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall add rule name=""Crodef P2P Filesystem (Port 22440)"" dir=in action=allow protocol=TCP localport=22440 profile=private"; StatusMsg: "Configuring Windows Firewall rule for Private LAN..."; Flags: waituntilterminated runhidden; Tasks: firewall
Filename: "{app}\crodef.exe"; Description: "{cm:LaunchProgram,Crodef}"; Flags: runasoriginaluser nowait postinstall skipifsilent

[UninstallRun]
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""Crodef P2P Filesystem (Port 22440)"""; Flags: runhidden waituntilterminated; RunOnceId: "RemoveCrodefFirewallRule"

[Code]
const
  EnvRegKey = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment';

function IsWinFspInstalled(): Boolean;
var
  InstallDir: string;
begin
  Result := False;
  if RegQueryStringValue(HKLM32, 'SOFTWARE\WinFsp', 'InstallDir', InstallDir) then
  begin
    if FileExists(AddBackslash(InstallDir) + 'bin\winfsp-x64.dll') then
    begin
      Result := True;
      Exit;
    end;
  end;
  if RegQueryStringValue(HKLM64, 'SOFTWARE\WinFsp', 'InstallDir', InstallDir) then
  begin
    if FileExists(AddBackslash(InstallDir) + 'bin\winfsp-x64.dll') then
    begin
      Result := True;
      Exit;
    end;
  end;
  if FileExists(ExpandConstant('{commonpf32}\WinFsp\bin\winfsp-x64.dll')) or
     FileExists(ExpandConstant('{commonpf64}\WinFsp\bin\winfsp-x64.dll')) then
  begin
    Result := True;
  end;
end;

function NeedsWinFsp(): Boolean;
begin
  Result := not IsWinFspInstalled();
end;

procedure StopRunningCrodef();
var
  ResultCode: Integer;
begin
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM crodef.exe /T', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM crodef-cli.exe /T', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

function NormalizePathSegment(const Segment: string): string;
begin
  Result := Uppercase(RemoveBackslashUnlessRoot(Trim(Segment)));
end;

function PathContainsEntry(const PathValue, Entry: string): Boolean;
var
  Remaining, Segment, Target: string;
  SepPos: Integer;
begin
  Result := False;
  Target := NormalizePathSegment(Entry);
  if Target = '' then Exit;
  Remaining := PathValue;
  while Remaining <> '' do
  begin
    SepPos := Pos(';', Remaining);
    if SepPos > 0 then
    begin
      Segment := Copy(Remaining, 1, SepPos - 1);
      Delete(Remaining, 1, SepPos);
    end
    else
    begin
      Segment := Remaining;
      Remaining := '';
    end;
    if NormalizePathSegment(Segment) = Target then
    begin
      Result := True;
      Exit;
    end;
  end;
end;

procedure EnvAddPath(const Entry: string);
var
  OrigPath, NewPath: string;
begin
  if not RegQueryStringValue(HKLM, EnvRegKey, 'Path', OrigPath) then
  begin
    OrigPath := '';
  end;
  if PathContainsEntry(OrigPath, Entry) then Exit;
  NewPath := OrigPath;
  if (NewPath <> '') and (NewPath[Length(NewPath)] <> ';') then
    NewPath := NewPath + ';';
  NewPath := NewPath + Entry;
  RegWriteExpandStringValue(HKLM, EnvRegKey, 'Path', NewPath);
end;

procedure EnvRemovePath(const Entry: string);
var
  OrigPath, Remaining, Segment, Rebuilt, Target: string;
  SepPos: Integer;
begin
  if not RegQueryStringValue(HKLM, EnvRegKey, 'Path', OrigPath) then Exit;
  Target := NormalizePathSegment(Entry);
  if Target = '' then Exit;
  Remaining := OrigPath;
  Rebuilt := '';
  while Remaining <> '' do
  begin
    SepPos := Pos(';', Remaining);
    if SepPos > 0 then
    begin
      Segment := Copy(Remaining, 1, SepPos - 1);
      Delete(Remaining, 1, SepPos);
    end
    else
    begin
      Segment := Remaining;
      Remaining := '';
    end;
    if (Trim(Segment) <> '') and (NormalizePathSegment(Segment) <> Target) then
    begin
      if Rebuilt <> '' then
        Rebuilt := Rebuilt + ';';
      Rebuilt := Rebuilt + Segment;
    end;
  end;
  if Rebuilt <> OrigPath then
    RegWriteExpandStringValue(HKLM, EnvRegKey, 'Path', Rebuilt);
end;

function PrepareToInstall(var NeedsRestart: Boolean): string;
begin
  StopRunningCrodef();
  Result := '';
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('addtopath') then
  begin
    EnvAddPath(ExpandConstant('{app}'));
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
  begin
    StopRunningCrodef();
  end
  else if CurUninstallStep = usPostUninstall then
  begin
    EnvRemovePath(ExpandConstant('{app}'));
    RegDeleteValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Run', 'Crodef');
  end;
end;
