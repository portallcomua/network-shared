#define MyAppName "Network Shared"
#define MyAppVersion "2.8.1"
#define MyAppPublisher "UAServer"
#define MyAppExeName "Network-Shared.exe"

[Setup]
AppId={{A6C8C9C4-8F7B-4F8A-8E9C-28A280280280}}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\Network Shared
DefaultGroupName={#MyAppName}
OutputDir=..\dist
OutputBaseFilename=Network-Shared-Setup
SetupIconFile=..\icon.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
ArchitecturesInstallIn64BitMode=x64
PrivilegesRequired=admin
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
DisableProgramGroupPage=yes

[Languages]
Name: "ukrainian"; MessagesFile: "compiler:Languages\Ukrainian.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Створити ярлик на робочому столі"; GroupDescription: "Додаткові параметри:"; Flags: unchecked
Name: "autostart"; Description: "Запускати Network Shared разом із Windows"; GroupDescription: "Додаткові параметри:"; Flags: checkedonce

[Files]
Source: "..\dist\Network-Shared\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\Network Shared"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\Network Shared"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "NetworkShared"; ValueData: """{app}\{#MyAppExeName}"""; Tasks: autostart; Flags: uninsdeletevalue

[Run]
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall add rule name=""Network Shared UDP"" dir=in action=allow protocol=UDP localport=37020 profile=private,domain"; Flags: runhidden
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall add rule name=""Network Shared TCP"" dir=in action=allow protocol=TCP localport=8080-8110 profile=private,domain"; Flags: runhidden
Filename: "{app}\{#MyAppExeName}"; Description: "Запустити Network Shared"; Flags: postinstall nowait skipifsilent

[UninstallRun]
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""Network Shared UDP"""; Flags: runhidden
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""Network Shared TCP"""; Flags: runhidden
