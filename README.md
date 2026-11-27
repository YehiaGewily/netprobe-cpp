# NetProbe

**See what your computer is talking to on the internet.**

NetProbe is a free app that watches your network traffic and shows you, in plain view, which websites and services your computer is connecting to, how much data is going back and forth, and which app on your computer is doing it. You can watch live, or open a saved capture file to look at later.

It works on Windows, macOS, and Linux.

[![CI](https://github.com/YehiaGewily/netprobe-cpp/actions/workflows/ci.yml/badge.svg)](https://github.com/YehiaGewily/netprobe-cpp/actions/workflows/ci.yml) ![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey.svg) ![License](https://img.shields.io/badge/license-MIT-blue.svg)

| Live traffic | Connections | Open a saved file |
| --- | --- | --- |
| ![Packet list with a selected TLS ClientHello, its SNI decode, and hex dump](docs/assets/live-packets.png) | ![Per-connection flows table with service, RTT, and flow detail pane](docs/assets/flows.png) | ![Overview after opening the bundled sample capture](docs/assets/offline-pcap.png) |
| Every bit of data, as it happens | Who you're connected to, and how fast | Works without admin rights |

## Download

<p align="center">
  <a href="https://github.com/YehiaGewily/netprobe-cpp/releases/latest"><img src="https://img.shields.io/github/v/release/YehiaGewily/netprobe-cpp?label=Download%20latest&style=for-the-badge&color=4F8BF5&logo=github" alt="Download latest release"></a>
  &nbsp;
  <a href="https://yehia-gewily.me/netprobe-cpp/#download"><img src="https://img.shields.io/badge/Pick%20your%20version-website-2DD4EE?style=for-the-badge" alt="Download picker on the website"></a>
</p>

The easiest way is the **[download page on the website](https://yehia-gewily.me/netprobe-cpp/#download)** — it figures out what computer you have and gives you the right file. You can also grab files straight from [GitHub Releases](https://github.com/YehiaGewily/netprobe-cpp/releases/latest).

| Your computer | Download this | Then |
| --- | --- | --- |
| **Windows** | `NetProbe-<version>-Windows-Setup.exe` | Run it. It installs everything, including Npcap (a small free tool Windows needs to see network traffic). |
| **Mac** | `NetProbe-<version>-Darwin.dmg` | Open it and drag NetProbe into your Applications folder. |
| **Linux** | `NetProbe-<version>-Linux-x86_64.AppImage` | Make it runnable (`chmod +x`), then double-click it. |

There's also a plain ZIP for Windows and Linux if you prefer that.

**"Unknown app" warning?** NetProbe isn't signed with a paid certificate yet (see [SIGNING.md](SIGNING.md)), so your computer may warn you the first time. On Windows click **More info → Run anyway**. On Mac, right-click the app and choose **Open**. If you want to be sure the file is genuine, each release comes with a `SHA256SUMS.txt` file you can check it against.

See [CHANGELOG.md](CHANGELOG.md) for what's new.

## What it can do

- **Watch live or look back** — see traffic as it happens, or drag a saved `.pcap` / `.pcapng` file onto the window.
- **Show real website names** — not just numbers like `142.250.80.46`, but `google.com`, even for secure (HTTPS) connections.
- **Show which app is responsible** — see that it's Chrome, Spotify, or Discord making each connection.
- **Show where it's going** — the country and company behind each connection (needs a free add-on, see below).
- **Show how healthy a connection is** — speed, delay, and how often data had to be resent.
- **Four simple views** — Overview, Connections, Packets, and Statistics. Switch with the tabs or `Ctrl+1` to `Ctrl+4`.
- **Filter and save** — show only what you care about (for example `tcp port 443` for secure web traffic), and save your results to a file or spreadsheet.
- **Light and dark mode**, adjustable text size, and keyboard shortcuts. Your settings are remembered.

It understands a long list of network protocols and can see through many kinds of VPN-style tunnels. The full list is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## How to use it

1. **Try the sample first.** NetProbe comes with a small example file (`data/sample.pcap`). Open it with **File → Open PCAP…** to look around — no admin rights needed.
2. **To watch live traffic**, start NetProbe as an administrator (on Windows: right-click → **Run as administrator**). Then pick your network connection (Wi-Fi or Ethernet) from the menu at the top.
3. **Click any row** to see the full details of that packet or connection on the side.

**Want country and company names?** Download the free `GeoLite2-Country.mmdb` and `GeoLite2-ASN.mmdb` files from MaxMind and drop them into NetProbe's data folder. NetProbe tells you exactly where that folder is when it starts. More help in [data/README.md](data/README.md).

## Command-line version

There's also `netprobe-cli`, which does the same job without a window — handy on servers or in scripts. It comes with every download.

```bash
# See which network connections you can watch
netprobe-cli --list-devices

# Read a saved file and save the results as JSON
netprobe-cli -r capture.pcap -o flows.json

# Watch live for 60 seconds and save the results as a spreadsheet (CSV)
netprobe-cli -i eth0 -f "tcp port 443" --duration 60 -o flows.csv
```

| Option | What it does |
| --- | --- |
| `-r, --read <file>` | Read a saved capture file |
| `-i, --device <name>` | Watch a network connection live (needs admin) |
| `-f, --filter <filter>` | Only capture traffic that matches, like `tcp port 443` |
| `-o, --output <path>` | Where to save results (`-` prints them to the screen) |
| `--format <json\|csv>` | Pick the file type yourself |
| `--duration <sec>` | Stop after this many seconds |
| `--packet-count <n>` | Stop after this many packets |
| `--no-process` | Don't look up which app owns each connection |
| `--list-devices` | List network connections and quit |
| `-h, --help` | Show help |
| `-V, --version` | Show the version |

Press `Ctrl+C` to stop early — your results still get saved.

## Building it yourself

Most people don't need this — just download it above. But if you want to build from the source code:

**What you need first:**

- **Windows 10/11**: Visual Studio 2022 (with "Desktop development with C++"), the [Npcap driver](https://npcap.com/#download), and the Npcap SDK unzipped to `C:\Npcap-SDK`.
- **Ubuntu/Debian**: `sudo apt install build-essential cmake libgl1-mesa-dev libgtk-3-dev pkg-config`
- **Mac**: Xcode Command Line Tools and CMake.

**Then build it:**

```powershell
git clone https://github.com/YehiaGewily/netprobe-cpp.git
cd netprobe-cpp
.\build_project.bat
```

On Linux or Mac:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

## For developers

NetProbe is written in modern C++20 and is tested heavily: it's built and tested on all three systems on every change, and fed deliberately broken data to make sure it never crashes. If you want the technical details — how it's put together, the libraries it uses, how it's tested, and extra build options — see **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**.

Want to help? See [CONTRIBUTING.md](CONTRIBUTING.md). Found a security problem? Please report it privately — see [SECURITY.md](SECURITY.md).

## License

Free and open source under the MIT License — see [LICENSE](LICENSE). Release downloads also include [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) for the libraries NetProbe uses.
