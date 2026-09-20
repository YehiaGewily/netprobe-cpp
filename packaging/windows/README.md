# Windows installer

`netprobe.iss` is an [Inno Setup](https://jrsoftware.org/isinfo.php) script that
builds `NetProbe-<version>-Windows-Setup.exe`: a single installer a user
double-clicks to get NetProbe, its CLI, the sample capture, and the **Npcap
driver** — the one piece the plain ZIP cannot provide, since every capture path
on Windows (live and offline PCAP alike) goes through Npcap's `wpcap.dll`.

## What it does

1. Installs `NetProbe.exe`, `netprobe-cli.exe`, `data\`, and the docs into
   `Program Files\NetProbe`, with Start Menu (and optional desktop) shortcuts
   and an uninstaller.
2. On the final step it makes sure the two runtime prerequisites are present:
   - the **VC++ 2015–2022 x64 runtime** (NetProbe links the CRT dynamically) —
     downloaded from Microsoft's evergreen `aka.ms` link and installed silently
     if missing (Microsoft permits this);
   - the **Npcap driver** — if absent, it **downloads the official Npcap
     installer from npcap.com** and launches it for the user to click through.

Npcap is downloaded rather than bundled on purpose: the free Npcap license
forbids redistributing the installer, and its silent-install switch is a paid
OEM feature. Downloading from the official source at install time keeps
NetProbe's installer within that license. The trade-off is that Npcap install
needs an internet connection and a few clicks.

## Building it (CI does this automatically)

The GitHub Actions release job builds this on `windows-latest`. To build locally:

```powershell
# 1. Build NetProbe in Release (needs the Npcap SDK, see the root README).
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF
cmake --build build --config Release --parallel

# 2. Stage the release layout into a clean directory.
cmake --install build --config Release --component runtime --prefix build\staging

# 3. Install Inno Setup (once), then compile the installer.
choco install innosetup -y
& "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe" `
    /DAppVersion=1.3.1 `
    /DStagingDir="$(Resolve-Path build\staging)" `
    /DSourceRoot="$(Resolve-Path .)" `
    /O"package" `
    packaging\windows\netprobe.iss
```

The finished installer lands in `package\NetProbe-1.3.1-Windows-Setup.exe`.

## Pinning the Npcap version

`netprobe.iss` defaults to the Npcap version in the `NpcapVersion` define near
the top. To change it, or to add tamper-evidence, pass overrides:

```powershell
... /DNpcapVersion=1.80 /DNpcapSha256=<sha256-of-npcap-1.80.exe>
```

Get the hash with `certutil -hashfile npcap-1.80.exe SHA256` (lowercase it).
Leaving `NpcapSha256` empty skips verification but still fetches over HTTPS.
