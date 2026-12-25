; ============================================================================
; SIEM Lite - Güvenlik Logları Analiz Sistemi
; Inno Setup 6 Kurulum Sihirbazı Betiği (Klasik "İleri > İleri > Kur")
; Derlemek için: ISCC.exe installer\SiemLite.iss
; ============================================================================

#define MyAppName "SIEM Lite"
#define MyAppFullName "SIEM Lite - Güvenlik Logları Analiz Sistemi"
#define MyAppVersion "1.0.0"
#define MyAppPublisher "Emir Uluay"
#define MyAppExeName "SiemLite.exe"

[Setup]
AppId={{7C4E9F2A-8B1D-4E63-9F1A-3B8D5C2E7A91}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppFullName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\SIEM Lite
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=output
OutputBaseFilename=SIEMLite-Setup-{#MyAppVersion}-win-x64
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppFullName}
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "turkish"; MessagesFile: "compiler:Languages\Turkish.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Messages]
turkish.WelcomeLabel2=Bu sihirbaz bilgisayarınıza [name/ver] uygulamasını kuracaktır.%n%nGeliştirici: Emir Uluay%n%nSIEM Lite, Windows güvenlik olay günlüklerini (Security, System, Application) gerçek zamanlı toplayıp SQL tabanlı kurallarla Brute-Force, Password Spraying ve kritik güvenlik tehditlerini tespit eden canlı bir SOC analiz sistemidir.%n%nDevam etmek için İleri'ye tıklayın.
english.WelcomeLabel2=This will install [name/ver] on your computer.%n%nDeveloper: Emir Uluay%n%nSIEM Lite collects Windows Event Logs (Security, System, Application) in real time and detects Brute-Force, Password Spraying, and critical security threats using SQL analytics.%n%nClick Next to continue.

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
; Tek dosya self-contained .NET 8 uygulaması (tüm web arayüzü ve SQLite dahildir)
Source: "..\publish\win-x64\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion

; Kullanıcı SQL Server'a geçmek isterse düzenleyebileceği ayar dosyası (güncellemede mevcut ayar korunur)
Source: "..\publish\win-x64\appsettings.json"; DestDir: "{app}"; Flags: onlyifdoesntexist

; İsteğe bağlı SQL Server kurulum betikleri ve dokümantasyon
Source: "..\sql\*.sql"; DestDir: "{app}\sql"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Comment: "SIEM Lite Güvenlik Logları Analiz Sistemi"
Name: "{group}\Yapılandırma Dosyası (appsettings.json)"; Filename: "notepad.exe"; Parameters: """{app}\appsettings.json"""
Name: "{group}\{#MyAppName} Kaldır"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon; Comment: "SIEM Lite Güvenlik Logları Analiz Sistemi"

[Run]
; Kurulum sonunda "SIEM Lite'ı şimdi başlat" seçeneği (Yönetici yetkisiyle tarayıcıda açar)
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent shellexec

[Code]
// Kurulum veya kaldırma öncesinde arka planda (Sistem Tepsisinde) çalışan SiemLite.exe varsa kapat
function InitializeSetup(): Boolean;
var
  ResultCode: Integer;
begin
  Exec('taskkill.exe', '/F /IM SiemLite.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Result := True;
end;

function InitializeUninstall(): Boolean;
var
  ResultCode: Integer;
begin
  Exec('taskkill.exe', '/F /IM SiemLite.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Result := True;
end;
