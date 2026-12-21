; Compiled by installer\windows\build.ps1, which passes AppVersion, BuildDir, SingBoxDir, XrayDir and LicensesDir.
#ifndef AppVersion
  #error Run installer\windows\build.ps1 instead of compiling this script directly
#endif
#ifndef FileVersion
  #error Run installer\windows\build.ps1 to provide the numeric file version
#endif
#ifndef LicensesDir
  #error Run installer\windows\build.ps1 to provide the licenses directory
#endif

#ifndef Arch
  #define Arch "amd64"
#endif

#define AppName "Rosetun"
#define GuiExe "rosetun-gui.exe"
#define HelperExe "rosetun-helper.exe"
; The helper's name up to 0.10. An upgrade removes that file.
#define PreviousHelperExe "rosetun-helper-privileged.exe"
#define TempHelperExe "rosetun-install-check.exe"

[Setup]
; Never change AppId: upgrades and the uninstaller find the installed copy by it.
AppId={{833B7718-C11A-4F97-9ABC-6967646F9DBB}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppName}
VersionInfoVersion={#FileVersion}
VersionInfoTextVersion={#AppVersion}
VersionInfoProductTextVersion={#AppVersion}
DefaultDirName={autopf}\{#AppName}
; Verification and protected ACLs keep this folder safe for the SYSTEM service.
DisableDirPage=auto
; An upgrade stays in its previously selected folder.
UsePreviousAppDir=yes
DisableProgramGroupPage=yes
PrivilegesRequired=admin
#if Arch == "arm64"
ArchitecturesAllowed=arm64
ArchitecturesInstallIn64BitMode=arm64
OutputBaseFilename=rosetun-{#AppVersion}-windows-arm64-setup
#else
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputBaseFilename=rosetun-{#AppVersion}-setup
#endif
MinVersion=10.0
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ShowLanguageDialog=auto
; The [Code] section stops the GUI and the service itself.
CloseApplications=no
UninstallDisplayName={#AppName}
UninstallDisplayIcon={app}\{#GuiExe}
SetupIconFile=..\..\crates\rosetun-gui\assets\rosetun.ico
SetupLogging=yes
; The uninstaller logs what it could not remove, such as another user's sign-in task.
UninstallLogging=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"

[CustomMessages]
english.PreparingEngine=Preparing the engine...
russian.PreparingEngine=Подготовка ядра...
english.ServiceFailed=The Rosetun service could not be set up (code %1). Restart the computer and run the installer again.
russian.ServiceFailed=Не удалось настроить службу Rosetun (код %1). Перезагрузите компьютер и запустите установщик ещё раз.
english.DirInvalid=Choose an absolute folder below the root of a drive (code %1).
russian.DirInvalid=Выберите абсолютный путь к папке, но не корень диска (код %1).
english.DirDrive=Use a local fixed drive with NTFS permissions (code %1).
russian.DirDrive=Нужен локальный постоянный диск с правами NTFS (код %1).
english.DirSystem=Do not install inside a user profile or the Windows folder. Choose Program Files or a safe folder on another drive.
russian.DirSystem=Нельзя устанавливать в профиль пользователя или папку Windows. Выберите Program Files или безопасную папку на другом диске.
english.DirReparse=This path contains a link or junction. Choose a regular folder.
russian.DirReparse=Путь содержит ссылку или точку соединения. Выберите обычную папку.
english.DirWritable=This folder, an ancestor, or an existing file can be changed by standard users. The SYSTEM service would be unsafe there. Choose Program Files or another folder.
russian.DirWritable=Эту папку, одну из папок выше или существующий файл могут менять обычные пользователи. Для службы с правами SYSTEM это небезопасно. Выберите Program Files или другую папку.
english.DirWhere=Problem folder: %1
russian.DirWhere=Проблема в папке: %1
english.DirRootHint=Standard users have broad rights on the root of this drive. Install to Program Files, or remove those rights from the drive root if you know why they were added.
russian.DirRootHint=У обычных пользователей широкие права на корень этого диска. Установите в Program Files или уберите эти права с корня диска, если знаете, зачем их добавляли.
english.DirOccupied=The folder is not empty. Choose an empty or new folder.
russian.DirOccupied=Папка не пустая. Выберите пустую или новую папку.
english.DirUnknown=Could not verify or secure the folder. Choose another folder or check its permissions.
russian.DirUnknown=Не удалось проверить или защитить папку. Выберите другую папку или проверьте права.
english.DirUpgrade=If this is an upgrade of an existing installation, uninstall Rosetun and install it again in a safe folder.
russian.DirUpgrade=Если вы обновляете установленную программу, удалите Rosetun и установите заново в безопасную папку.
english.DirFailed=Installation stopped: %1 %2
russian.DirFailed=Установка прервана: %1 %2
english.UninstallTitle=Remove Rosetun
russian.UninstallTitle=Удалить Rosetun
english.UninstallData=Also delete settings, subscriptions and rules
russian.UninstallData=Также удалить настройки, подписки и правила
english.UninstallOtherUsers=Other users' data on this computer will remain.
russian.UninstallOtherUsers=Данные других пользователей этого компьютера останутся.
english.UninstallRemove=Remove
russian.UninstallRemove=Удалить
english.UninstallCancel=Cancel
russian.UninstallCancel=Отмена
english.UninstallDataFailed=Could not delete user data at %1. Rosetun itself has already been removed.
russian.UninstallDataFailed=Не удалось удалить данные пользователя в %1. Сама программа уже удалена.
english.LockdownRemoveFailed=Could not remove Lockdown (code %1). Rosetun was kept so the network can be restored: restart the computer and run the uninstaller again, or run "rosetun reset-firewall" as administrator.
english.HoldFailed=Could not keep the network closed for the upgrade (code %1). While Rosetun is updated, the network may open. Continue?
russian.HoldFailed=Не удалось удержать сеть закрытой на время обновления (код %1). Пока Rosetun обновляется, сеть может открыться. Продолжить?
english.HoldCancelled=Installation cancelled. Rosetun was not changed.
russian.HoldCancelled=Установка отменена. Rosetun не изменён.
english.HoldKept=The upgrade did not finish, so the network stays closed to keep your address hidden. To open it, run "rosetun reset-firewall" as administrator, or run the installer again.
russian.HoldKept=Обновление не завершилось, поэтому сеть осталась закрытой, чтобы не открыть ваш адрес. Чтобы открыть её, выполните "rosetun reset-firewall" от администратора или запустите установщик ещё раз.
russian.LockdownRemoveFailed=Не удалось снять Lockdown (код %1). Rosetun оставлен, чтобы сеть можно было вернуть: перезагрузите компьютер и запустите удаление ещё раз или выполните "rosetun reset-firewall" от администратора.

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#BuildDir}\{#GuiExe}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BuildDir}\{#HelperExe}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BuildDir}\{#HelperExe}"; DestName: "{#TempHelperExe}"; Flags: dontcopy
Source: "{#BuildDir}\rosetun.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SingBoxDir}\sing-box.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SingBoxDir}\wintun.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#XrayDir}\xray.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#LicensesDir}\*"; DestDir: "{app}\licenses"; Flags: ignoreversion recursesubdirs

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#GuiExe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#GuiExe}"; Tasks: desktopicon

[Registry]
; rosetun:// links from a provider's page, for every user: HKCU of an elevated
; installer can be another account's profile.
Root: HKLM; Subkey: "Software\Classes\rosetun"; ValueType: string; ValueName: ""; ValueData: "URL:Rosetun"; Flags: uninsdeletekey
Root: HKLM; Subkey: "Software\Classes\rosetun"; ValueType: string; ValueName: "URL Protocol"; ValueData: ""
Root: HKLM; Subkey: "Software\Classes\rosetun\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: """{app}\{#GuiExe}"",0"
Root: HKLM; Subkey: "Software\Classes\rosetun\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#GuiExe}"" --open-url ""%1"""

[Run]
; Without runasoriginaluser the GUI would inherit the installer's elevation and
; keep its configuration in the wrong profile.
Filename: "{app}\{#GuiExe}"; Description: "{cm:LaunchProgram,{#AppName}}"; Flags: nowait postinstall skipifsilent runasoriginaluser; Check: ShouldLaunchGui
; The GUI that reconnects after a held upgrade starts from CurStepChanged.

[UninstallDelete]
; Created by the service, not by the installer.
Type: filesandordirs; Name: "{app}\data"

[Code]
const
  ServiceName = 'Rosetun';

var
  InstallHelperExtracted: Boolean;
  InstallFailurePath: String;
  DeleteUserData: Boolean;
  UserDataPath: String;
  InstallFailureCode: Integer;
  InstallFinalized: Boolean;
  NetworkHeld: Boolean;

function InstallSucceeded(): Boolean;
begin
  Result := InstallFinalized and (InstallFailureCode = 0);
end;

function ShouldLaunchGui(): Boolean;
begin
  Result := InstallSucceeded() and not NetworkHeld;
end;

function ShouldReconnectAfterUpgrade(): Boolean;
begin
  Result := InstallSucceeded() and NetworkHeld;
end;

function GetCustomSetupExitCode(): Integer;
begin
  Result := InstallFailureCode;
end;

function IsDriveRoot(const Path: String): Boolean;
begin
  Result := False;
  if Length(Path) <> 3 then
    Exit;
  Result := (Pos(Copy(Path, 1, 1), 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz') > 0)
    and (Path[2] = ':') and (Path[3] = '\');
end;

function InstallDirMessage(Code: Integer): String;
begin
  case Code of
    2: Result := CustomMessage('DirInvalid');
    3, 4: Result := FmtMessage(CustomMessage('DirDrive'), [IntToStr(Code)]);
    5: Result := CustomMessage('DirSystem');
    6: Result := CustomMessage('DirReparse');
    7, 8: Result := CustomMessage('DirWritable');
    9: Result := CustomMessage('DirOccupied');
  else
    Result := CustomMessage('DirUnknown');
  end;
  if Code = 2 then
    Result := FmtMessage(Result, [IntToStr(Code)]);
  if ((Code = 6) or (Code = 7) or (Code = 8)) and (InstallFailurePath <> '') then
  begin
    Result := Result + #13#10 + FmtMessage(CustomMessage('DirWhere'), [InstallFailurePath]);
    if IsDriveRoot(InstallFailurePath) then
      Result := Result + #13#10 + CustomMessage('DirRootHint');
  end;
end;

function RunInstallHelper(const Mode, Dir: String): Integer;
var
  Output: TExecOutput;
  I: Integer;
  NormalDir: String;
begin
  Result := 10;
  InstallFailurePath := '';
  if Pos('"', Dir) > 0 then
  begin
    Result := 2;
    Exit;
  end;
  NormalDir := Dir;
  while (Length(NormalDir) > 3) and (NormalDir[Length(NormalDir)] = '\') do
    Delete(NormalDir, Length(NormalDir), 1);
  try
    if not InstallHelperExtracted then
    begin
      ExtractTemporaryFile('{#TempHelperExe}');
      InstallHelperExtracted := True;
    end;
    if ExecAndCaptureOutput(ExpandConstant('{tmp}\{#TempHelperExe}'),
      Mode + ' "' + NormalDir + '"', '', SW_HIDE, ewWaitUntilTerminated, Result, Output) then
    begin
      for I := 0 to GetArrayLength(Output.StdOut) - 1 do
      begin
        if Copy(Output.StdOut[I], 1, 5) = 'path=' then
          InstallFailurePath := Copy(Output.StdOut[I], 6, Length(Output.StdOut[I]) - 5);
        Log(Output.StdOut[I]);
      end;
      for I := 0 to GetArrayLength(Output.StdErr) - 1 do
        Log(Output.StdErr[I]);
      if Output.Error then
      begin
        Log('Install helper output capture failed');
        Result := 10;
      end;
    end
    else
      Result := 10;
  except
    Log('Install directory helper failed: ' + GetExceptionMessage());
    Result := 10;
  end;
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  Code: Integer;
begin
  Result := True;
  if CurPageID = wpSelectDir then
  begin
    Code := RunInstallHelper('--verify-install-dir', WizardDirValue());
    if Code <> 0 then
    begin
      MsgBox(InstallDirMessage(Code), mbError, MB_OK);
      Result := False;
    end;
  end;
end;

procedure RunHidden(const FileName, Params: String; var ResultCode: Integer);
begin
  if not Exec(FileName, Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    ResultCode := -1;
end;

procedure StopRunningCopies();
var
  ResultCode: Integer;
begin
  // The GUI holds no state that a kill loses: the configuration is saved atomically.
  RunHidden(ExpandConstant('{sys}\taskkill.exe'), '/F /IM {#GuiExe}', ResultCode);
  // net stop waits for the service to stop and fails harmlessly when there is none.
  RunHidden(ExpandConstant('{sys}\net.exe'), 'stop ' + ServiceName, ResultCode);
end;

// Exit codes of the helper's --hold-for-upgrade.
const
  HoldPlaced = 0;
  HoldKept = 1;
  HoldNoKillSwitch = 3;
  HoldLockdownOn = 4;

// Before the running copy stops: with the kill switch on, the new helper
// holds the network closed with Lockdown's block until the new version
// connects. Nothing here talks to the old service.
function HoldNetwork(): Boolean;
var
  Code: Integer;
begin
  Result := True;
  Code := RunInstallHelper('--hold-for-upgrade', WizardDirValue());
  case Code of
    HoldPlaced, HoldKept:
      begin
        NetworkHeld := True;
        Log('The network is held closed for the upgrade');
      end;
    HoldNoKillSwitch, HoldLockdownOn:
      Log('The network is not held for the upgrade (code ' + IntToStr(Code) + ')');
  else
    begin
      Log('Could not hold the network for the upgrade, code ' + IntToStr(Code));
      // A silent upgrade (the in-app update) gets No: without the hold the
      // network would open while the service is replaced.
      Result := SuppressibleMsgBox(FmtMessage(CustomMessage('HoldFailed'), [IntToStr(Code)]),
        mbConfirmation, MB_YESNO, IDNO) = IDYES;
    end;
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  if not HoldNetwork() then
  begin
    Result := CustomMessage('HoldCancelled');
    Exit;
  end;
  StopRunningCopies();
end;

// A hold outlives a failed or cancelled upgrade on purpose: closed, not open.
procedure DeinitializeSetup();
begin
  if NetworkHeld and not InstallSucceeded() then
  begin
    Log('The upgrade did not finish; the network stays held closed');
    if not WizardSilent() then
      MsgBox(CustomMessage('HoldKept'), mbInformation, MB_OK);
  end;
end;

// Only after the service runs from the new file: an upgrade that breaks before
// that leaves the old service whole.
procedure RemovePreviousHelper();
var
  Path: String;
  Attempt: Integer;
begin
  Path := ExpandConstant('{app}\{#PreviousHelperExe}');
  if not FileExists(Path) then
    Exit;
  for Attempt := 1 to 20 do
  begin
    if DeleteFile(Path) then
    begin
      Log('Removed the previous helper ' + Path);
      Exit;
    end;
    Sleep(250);
  end;
  Log('Could not remove the previous helper ' + Path);
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
begin
  if CurStep = ssInstall then
  begin
    ResultCode := RunInstallHelper('--verify-install-dir', WizardDirValue());
    if ResultCode = 0 then
      ResultCode := RunInstallHelper('--secure-install-dir', WizardDirValue());
    if ResultCode <> 0 then
    begin
      SuppressibleMsgBox(FmtMessage(CustomMessage('DirFailed'), [InstallDirMessage(ResultCode),
        CustomMessage('DirUpgrade')]), mbError, MB_OK, IDOK);
      Log('Install directory validation failed with exit code ' + IntToStr(ResultCode));
      Abort;
    end;
  end;
  if CurStep = ssPostInstall then
  begin
    ResultCode := RunInstallHelper('--finalize-install-dir', WizardDirValue());
    if ResultCode <> 0 then
    begin
      SuppressibleMsgBox(FmtMessage(CustomMessage('DirFailed'), [InstallDirMessage(ResultCode),
        CustomMessage('DirUpgrade')]), mbError, MB_OK, IDOK);
      Log('Install directory finalization failed with exit code ' + IntToStr(ResultCode));
      InstallFailureCode := 3;
      Exit;
    end;
    InstallFinalized := True;
    WizardForm.StatusLabel.Caption := CustomMessage('PreparingEngine');
    // Defender scans a new executable on its first launch, which can outlast
    // the helper's timeouts. Doing it here keeps the scan out of the first connect.
    RunHidden(ExpandConstant('{app}\sing-box.exe'), 'version', ResultCode);
    RunHidden(ExpandConstant('{app}\xray.exe'), 'version', ResultCode);
    RunHidden(ExpandConstant('{app}\{#HelperExe}'), '--install-service', ResultCode);
    if ResultCode <> 0 then
    begin
      SuppressibleMsgBox(FmtMessage(CustomMessage('ServiceFailed'), [IntToStr(ResultCode)]),
        mbError, MB_OK, IDOK);
      Log('Service setup failed with exit code ' + IntToStr(ResultCode));
      InstallFailureCode := 4;
    end
    else
      RemovePreviousHelper();
    // With the network held closed, the GUI starts in any mode and
    // reconnects: the user was connected before the upgrade. Not a [Run]
    // entry: Setup runs those before this step, when the install is not
    // finalized and the service not installed, so its check never passed.
    // As the original user, as [Run]'s runasoriginaluser.
    if ShouldReconnectAfterUpgrade() then
    begin
      if ExecAsOriginalUser(ExpandConstant('{app}\{#GuiExe}'), '--after-upgrade', ExpandConstant('{app}'),
        SW_SHOWNORMAL, ewNoWait, ResultCode) then
        Log('Started the GUI to reconnect after the upgrade')
      else
        Log('Could not start the GUI after the upgrade: ' + SysErrorMessage(ResultCode));
    end
    // The in-app update runs Setup silently with /LAUNCH=1 and wants the
    // window back; [Run] entries skip a silent install.
    else if WizardSilent() and (ExpandConstant('{param:LAUNCH|0}') = '1') and ShouldLaunchGui() then
    begin
      if ExecAsOriginalUser(ExpandConstant('{app}\{#GuiExe}'), '', ExpandConstant('{app}'),
        SW_SHOWNORMAL, ewNoWait, ResultCode) then
        Log('Started the GUI after the silent update')
      else
        Log('Could not start the GUI after the silent update: ' + SysErrorMessage(ResultCode));
    end;
  end;
end;

// Lockdown's persistent filters outlive the program, so they go before any
// file: if they cannot, Rosetun stays, or nothing would be left to open the
// network. Runs only once the user has confirmed, so a cancelled uninstall
// keeps Lockdown on. An upgrade never runs the uninstaller.
function RemoveLockdown(): Boolean;
var
  ResultCode: Integer;
begin
  RunHidden(ExpandConstant('{app}\{#HelperExe}'), '--reset-firewall', ResultCode);
  Result := ResultCode = 0;
  if not Result and not UninstallSilent() then
    MsgBox(FmtMessage(CustomMessage('LockdownRemoveFailed'), [IntToStr(ResultCode)]), mbError, MB_OK);
end;

function InitializeUninstall(): Boolean;
var
  Form: TSetupForm;
  DataBox: TNewCheckBox;
  PathLabel, OtherUsersLabel: TNewStaticText;
  RemoveButton, CancelButton: TNewButton;
begin
  DeleteUserData := False;
  if UninstallSilent() then
  begin
    Result := RemoveLockdown();
    Exit;
  end;

  // The path belongs to the elevated uninstaller account, not necessarily
  // the account that launched setup. Show exactly which profile will be removed.
  UserDataPath := ExpandConstant('{userappdata}\{#AppName}');
  Form := CreateCustomForm(ScaleX(460), ScaleY(185), False, True);
  try
    Form.Caption := CustomMessage('UninstallTitle');
    DataBox := TNewCheckBox.Create(Form);
    DataBox.Parent := Form;
    DataBox.Left := ScaleX(16);
    DataBox.Top := ScaleY(16);
    DataBox.Width := Form.ClientWidth - ScaleX(32);
    DataBox.Caption := CustomMessage('UninstallData');
    DataBox.Checked := False;

    PathLabel := TNewStaticText.Create(Form);
    PathLabel.Parent := Form;
    PathLabel.Left := ScaleX(32);
    PathLabel.Top := ScaleY(46);
    PathLabel.Width := Form.ClientWidth - ScaleX(48);
    PathLabel.Height := ScaleY(42);
    PathLabel.WordWrap := True;
    PathLabel.Caption := UserDataPath;

    OtherUsersLabel := TNewStaticText.Create(Form);
    OtherUsersLabel.Parent := Form;
    OtherUsersLabel.Left := ScaleX(32);
    OtherUsersLabel.Top := ScaleY(94);
    OtherUsersLabel.Width := Form.ClientWidth - ScaleX(48);
    OtherUsersLabel.Height := ScaleY(30);
    OtherUsersLabel.WordWrap := True;
    OtherUsersLabel.Caption := CustomMessage('UninstallOtherUsers');

    RemoveButton := TNewButton.Create(Form);
    RemoveButton.Parent := Form;
    RemoveButton.Left := Form.ClientWidth - ScaleX(188);
    RemoveButton.Top := Form.ClientHeight - ScaleY(39);
    RemoveButton.Width := ScaleX(80);
    RemoveButton.Caption := CustomMessage('UninstallRemove');
    RemoveButton.ModalResult := mrOk;
    Form.ActiveControl := RemoveButton;

    CancelButton := TNewButton.Create(Form);
    CancelButton.Parent := Form;
    CancelButton.Left := Form.ClientWidth - ScaleX(98);
    CancelButton.Top := RemoveButton.Top;
    CancelButton.Width := ScaleX(80);
    CancelButton.Caption := CustomMessage('UninstallCancel');
    CancelButton.ModalResult := mrCancel;
    CancelButton.Cancel := True;

    Result := Form.ShowModal() = mrOk;
    // Not in one expression: Lockdown must not go when the user cancels.
    if Result then
      Result := RemoveLockdown();
    DeleteUserData := Result and DataBox.Checked;
  finally
    Form.Free();
  end;
end;

// Each user's autostart is a Task Scheduler task \Rosetun\Autostart-<SID>.
// Unlike their HKCU Run values, the elevated uninstaller can reach every
// user's task. A task that cannot be removed only fails to start later, so
// a failure is logged and the uninstall goes on.
procedure RemoveSignInTasks();
var
  Service, Root, Folder, Tasks: Variant;
  Names: array of String;
  I, Count: Integer;
begin
  try
    Service := CreateOleObject('Schedule.Service');
    Service.Connect();
    Root := Service.GetFolder('\');
  except
    Log('Task Scheduler is unavailable: ' + GetExceptionMessage());
    Exit;
  end;
  try
    Folder := Root.GetFolder('{#AppName}');
  except
    Log('No {#AppName} folder in Task Scheduler');
    Exit;
  end;
  try
    // 1 = TASK_ENUM_HIDDEN. Names first: deleting changes the collection.
    Tasks := Folder.GetTasks(1);
    Count := Tasks.Count;
    SetArrayLength(Names, Count);
    for I := 1 to Count do
      Names[I - 1] := Tasks.Item(I).Name;
  except
    Log('Could not list the sign-in tasks: ' + GetExceptionMessage());
    SetArrayLength(Names, 0);
  end;
  for I := 0 to GetArrayLength(Names) - 1 do
    if Pos('Autostart-', Names[I]) = 1 then
      try
        Folder.DeleteTask(Names[I], 0);
        Log('Removed sign-in task ' + Names[I]);
      except
        Log('Could not remove sign-in task ' + Names[I] + ': ' + GetExceptionMessage());
      end;
  try
    Root.DeleteFolder('{#AppName}', 0);
  except
    Log('Could not remove the {#AppName} folder from Task Scheduler: ' + GetExceptionMessage());
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  ResultCode: Integer;
begin
  if CurUninstallStep = usUninstall then
  begin
    RunHidden(ExpandConstant('{sys}\taskkill.exe'), '/F /IM {#GuiExe}', ResultCode);
    RunHidden(ExpandConstant('{app}\{#HelperExe}'), '--uninstall-service', ResultCode);
    RemoveSignInTasks();
    // Autostart of earlier versions was a Run value; only the current
    // user's is reachable here.
    RegDeleteValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Run', 'Rosetun');
    RegDeleteValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run', 'Rosetun');
  end;
  if (CurUninstallStep = usPostUninstall) and DeleteUserData then
  begin
    if not DelTree(UserDataPath, True, True, True) then
      MsgBox(FmtMessage(CustomMessage('UninstallDataFailed'), [UserDataPath]), mbError, MB_OK);
  end;
end;
