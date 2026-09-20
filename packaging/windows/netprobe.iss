; NetProbe Windows installer (Inno Setup 6.1+).
;
; Produces a single NetProbe-<version>-Windows-Setup.exe that a user downloads
; and runs. It installs the GUI + CLI + sample data, creates shortcuts, and --
; the reason this installer exists at all -- makes sure the Npcap driver is
; present. On Windows every NetProbe capture path (live *and* offline PCAP)
; goes through wpcap.dll, which only exists once Npcap is installed, so without
; that driver the app can do nothing. A plain ZIP can't install a signed
; kernel driver; this installer can.
;
; Npcap is NOT redistributed inside this installer. The free Npcap license
; forbids bundling/redistribution (and its silent-install /S switch is an
; OEM-only paid feature), so instead we download the official installer from
; npcap.com at install time and launch it for the user to click through. That
; keeps us fully within Npcap's license and always fetches from the source.
;
; Build (see packaging/windows/README.md for the full recipe):
;   iscc /DAppVersion=1.3.1 /DStagingDir=<dir> /DSourceRoot=<repo> netprobe.iss
; where StagingDir is the output of
;   cmake --install build --config Release --component runtime --prefix <dir>

#ifndef AppVersion
  #error Define AppVersion, e.g. iscc /DAppVersion=1.3.1 ...
#endif
#ifndef StagingDir
  #error Define StagingDir (the cmake --install --prefix directory)
#endif
#ifndef SourceRoot
  #error Define SourceRoot (the repository root, for the icon and license)
#endif

; The Npcap release the installer offers to download. Bump this (and check the
; SHA-256 below) when a newer Npcap ships. npcap.com keeps old versions under
; /dist/ so a pinned URL keeps working.
#ifndef NpcapVersion
  #define NpcapVersion "1.79"
#endif
#define NpcapInstallerName "npcap-" + NpcapVersion + ".exe"
#define NpcapUrl "https://npcap.com/dist/" + NpcapInstallerName
; SHA-256 of the pinned Npcap installer, for tamper-evidence on the download.
; Leave empty to skip verification. To pin: download the installer, run
;   certutil -hashfile npcap-1.79.exe SHA256
; and paste the lowercased hex here.
#ifndef NpcapSha256
  #define NpcapSha256 ""
#endif

[Setup]
; AppId ties upgrades and the uninstaller together across versions -- keep it
; stable forever. Generated once for NetProbe; do not change it.
AppId={{5C2F8B41-9E3D-4A7C-B6F2-1D8A4E9C7B02}
AppName=NetProbe
AppVersion={#AppVersion}
AppPublisher=NetProbe project
AppPublisherURL=https://github.com/YehiaGewily/netprobe-cpp
AppSupportURL=https://github.com/YehiaGewily/netprobe-cpp/issues
AppUpdatesURL=https://github.com/YehiaGewily/netprobe-cpp/releases
DefaultDirName={autopf}\NetProbe
DefaultGroupName=NetProbe
DisableProgramGroupPage=yes
LicenseFile={#SourceRoot}\LICENSE
SetupIconFile={#SourceRoot}\resources\netprobe.ico
UninstallDisplayIcon={app}\NetProbe.exe
OutputBaseFilename=NetProbe-{#AppVersion}-Windows-Setup
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
; NetProbe is 64-bit only (links the x64 Npcap SDK). Refuse to install on
; anything that can't run x64 binaries rather than failing mysteriously later.
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; Admin is required both to write Program Files and to launch the Npcap driver
; installer, which itself needs elevation.
PrivilegesRequired=admin

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Additional shortcuts:"; Flags: unchecked

[Files]
; The whole release layout that `cmake --install` staged: NetProbe.exe,
; netprobe-cli.exe, data\, LICENSE, README.md, THIRD_PARTY_LICENSES.md.
Source: "{#StagingDir}\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion

[Icons]
Name: "{group}\NetProbe"; Filename: "{app}\NetProbe.exe"
Name: "{group}\NetProbe (uninstall)"; Filename: "{uninstallexe}"
Name: "{autodesktop}\NetProbe"; Filename: "{app}\NetProbe.exe"; Tasks: desktopicon

[Run]
; Offer to launch the app right after a successful install. nowait+skipifsilent
; so unattended installs don't hang waiting on the GUI to close.
Filename: "{app}\NetProbe.exe"; Description: "Launch NetProbe now"; Flags: nowait postinstall skipifsilent

[Code]
function VCRedistInstalled(): Boolean;
begin
  { The VC++ 2015-2022 x64 runtime records itself here once installed. NetProbe
    links the runtime dynamically (mixing a static CRT with the GoogleTest build
    is not worth the ABI risk), so a pristine Windows may lack it. }
  Result := RegKeyExists(HKLM, 'SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64') or
            RegKeyExists(HKLM, 'SOFTWARE\WOW6432Node\Microsoft\VisualStudio\14.0\VC\Runtimes\x64');
end;

function OnVCDownloadProgress(const Url, FileName: String; const Progress, ProgressMax: Int64): Boolean;
begin
  Result := True;
end;

procedure EnsureVCRedist();
var
  TmpFile: String;
  ResultCode: Integer;
begin
  if VCRedistInstalled() then
    exit;

  { Microsoft permits redistributing/installing vc_redist silently, and the
    aka.ms link always resolves to the current supported x64 runtime. This is
    quiet and quick, so no need to prompt the user. }
  TmpFile := ExpandConstant('{tmp}\vc_redist.x64.exe');
  try
    DownloadTemporaryFile('https://aka.ms/vs/17/release/vc_redist.x64.exe',
      'vc_redist.x64.exe', '', @OnVCDownloadProgress);
  except
    { Non-fatal: many machines already have the runtime, and if this one does
      not the app will report a missing-DLL error the user can act on. }
    exit;
  end;
  Exec(TmpFile, '/install /quiet /norestart', '', SW_SHOW,
    ewWaitUntilTerminated, ResultCode);
end;

function NpcapInstalled(): Boolean;
begin
  { Npcap records its presence under several keys depending on version and
    bitness. Any one of them means the driver is already there. }
  Result := RegKeyExists(HKLM, 'SOFTWARE\WOW6432Node\Npcap') or
            RegKeyExists(HKLM, 'SOFTWARE\Npcap') or
            RegKeyExists(HKLM, 'SYSTEM\CurrentControlSet\Services\npcap');
end;

function OnDownloadProgress(const Url, FileName: String; const Progress, ProgressMax: Int64): Boolean;
begin
  { Returning True lets the download continue; we don't drive a custom UI. }
  Result := True;
end;

procedure EnsureNpcap();
var
  TmpFile: String;
  ResultCode: Integer;
begin
  if NpcapInstalled() then
    exit;

  if MsgBox('NetProbe needs the Npcap driver to capture live traffic and to '
    + 'open .pcap files. It is not currently installed.' + #13#10 + #13#10
    + 'Download the official Npcap installer from npcap.com and launch it now?'
    + #13#10 + '(You will click through Npcap''s own installer -- the default '
    + 'options are fine.)', mbConfirmation, MB_YESNO) <> IDYES then
  begin
    MsgBox('Skipping Npcap. NetProbe will not be able to capture or open '
      + 'captures until you install Npcap from https://npcap.com/#download.',
      mbInformation, MB_OK);
    exit;
  end;

  TmpFile := ExpandConstant('{tmp}\{#NpcapInstallerName}');
  try
    DownloadTemporaryFile('{#NpcapUrl}', '{#NpcapInstallerName}',
      '{#NpcapSha256}', @OnDownloadProgress);
  except
    MsgBox('Could not download Npcap (' + GetExceptionMessage + ').' + #13#10
      + 'Install it manually from https://npcap.com/#download after setup '
      + 'finishes.', mbError, MB_OK);
    exit;
  end;

  { Launch Npcap's interactive installer and wait for it. The free edition does
    not support silent (/S) install, so the user clicks through it. }
  if not Exec(TmpFile, '', '', SW_SHOW, ewWaitUntilTerminated, ResultCode) then
    MsgBox('Failed to launch the Npcap installer. Install it manually from '
      + 'https://npcap.com/#download.', mbError, MB_OK);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  { Run after NetProbe's own files are in place so a user who cancels Npcap
    still has a working offline install path once they add the driver later. }
  if CurStep = ssPostInstall then
  begin
    EnsureVCRedist();
    EnsureNpcap();
  end;
end;
