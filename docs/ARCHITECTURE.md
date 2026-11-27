# How NetProbe Works

This page is for developers who want to understand NetProbe's insides. If you just want to use the app, the [README](../README.md) is all you need.

## Tech Stack

<p align="center">
  <img src="diagrams/05-tech-stack.svg" alt="NetProbe technology stack: C++20 core surrounded by its FetchContent-pinned dependencies" width="760">
</p>

- **Language**: C++20
- **Packet Capture**: [Npcap SDK](https://npcap.com/) (Windows) / libpcap (Linux/macOS)
- **UI Framework**: [Dear ImGui](https://github.com/ocornut/imgui) + [GLFW](https://www.glfw.org/) with docking
- **Plotting**: [ImPlot](https://github.com/epezent/implot)
- **Crypto** (QUIC Initial decryption): [Mbed TLS](https://github.com/Mbed-TLS/mbedtls) — HKDF-SHA256, AES-128-ECB, AES-128-GCM
- **GeoIP/ASN**: [libmaxminddb](https://github.com/maxmind/libmaxminddb)
- **File dialogs**: [Native File Dialog Extended](https://github.com/btzy/nativefiledialog-extended)
- **Build System**: CMake (all third-party deps pinned via `FetchContent`)
- **Tests / fuzzing / analysis**: GoogleTest + libFuzzer harness on the protocol parsers + clang-tidy

## Detailed Feature List

- **Link-layer aware**: decodes Ethernet, VLAN/QinQ, Linux cooked captures (`SLL`/`SLL2`, as produced by the `any` device), BSD/OpenBSD loopback, and raw-IP captures. Exported PCAPs preserve the original link type.
- **Protocols**: IPv4/IPv6, TCP, UDP, ARP, ICMP/ICMPv6, SCTP, and named non-IP frames (LLDP, EAPOL, PPPoE, MPLS).
- **Tunnel descent**: decodes GRE, IP-in-IP, 6in4, VXLAN, GENEVE, MPLS, and PPPoE, so flows are keyed on the real inner endpoints. Encrypted tunnels (ESP/IPsec, WireGuard, OpenVPN) are labelled as such.
- **TLS SNI on any port** (content-sniffed, not port-gated), with reassembly of ClientHellos split across TCP segments.
- **QUIC ClientHello SNI** for v1 (RFC 9000) and v2 (RFC 9369) on any UDP port, decrypting Initial packets and reassembling CRYPTO frames across multiple Initials.
- **Cleartext HTTP**: request line and `Host:` header.
- **DNS/mDNS**: A/AAAA/CNAME, PTR, SRV, TXT, and HTTPS/SVCB records.
- **Encrypted-DNS visibility**: detects DoH/DoT/DoQ and Encrypted Client Hello.
- **Flows table**: 12 sortable columns — byte totals, one-second rate, initial TCP RTT (SYN / SYN-ACK delta), duration, per-flow retransmission and out-of-order rates, service, hostname, owning process, country, and ASN.
- **Process resolution**: Windows (iphlpapi), Linux (`/proc/net/*` + `/proc/<pid>/fd/`), and macOS (`proc_pidfdinfo`). Running elevated widens coverage to other users' processes.
- **Inspector**: structured Frame → Tunnel → Network → Transport → Application decode plus an adaptive 16/8/4-byte `xxd`-style hex dump. Becomes an overlay drawer below 1100 scaled px.

## Architecture

NetProbe is built around a bounded **producer-consumer** pipeline. Capture runs on a backend-owned path, while the Dear ImGui frame loop drains packets, enriches them, and updates view models without blocking the capture thread.

<p align="center">
  <img src="diagrams/04-producer-consumer-threads.svg" alt="Producer-consumer threading: capture thread pushes into a bounded queue, UI thread drains it" width="720">
</p>

**Figure 1: Runtime Component Map**

<p align="center">
  <img src="diagrams/01-runtime-architecture.svg" alt="NetProbe runtime architecture: capture, core, and UI layers" width="760">
</p>

**Figure 2: Packet Decode And Enrichment Pipeline**

<p align="center">
  <img src="diagrams/02-packet-decode-pipeline.svg" alt="Packet decode pipeline: link, network, tunnel, transport, and application layers converging into flows" width="760">
</p>

**Figure 3: Live Capture Control Flow**

<p align="center">
  <img src="diagrams/03-live-capture-sequence.svg" alt="Live capture sequence: user starts capture, engine opens device and spawns a thread, queue feeds the UI frame loop" width="760">
</p>

**Figure 4: Offline PCAP Path**

```mermaid
flowchart LR
    file[".pcap / .pcapng file"] --> open["CaptureEngine::openFile"]
    open --> backend["pcap offline reader"]
    backend --> dlt["Snapshot link type<br/>for correct export DLT"]
    backend --> packets["Read packets until EOF"]
    packets --> session["Retain recent session packets"]
    packets --> queue["Push into PacketQueue"]
    queue --> ui["GuiLayer frame loop"]
    ui --> same["Same parser, DNS/SNI recovery,<br/>flow aggregation, and views as live mode"]
```

### Main Modules

- **Capture backend (`src/capture/`)**: `ICaptureBackend` hides the Npcap and libpcap implementations. `CaptureEngine` owns the backend, live capture thread, BPF application, offline reads, and a capped session buffer for PCAP export.
- **Packet queue (`src/core/PacketQueue.hpp`)**: thread-safe bounded queue (`std::mutex` + `std::condition_variable`). On overflow it drops the oldest packets so the UI stays close to live traffic; the dropped count is surfaced in the control bar.
- **Protocol stack (`src/core/`)**:
  - `LinkType` maps libpcap `DLT_*` values to supported encapsulations.
  - `ProtocolParser` is the stateless fast path: link layer -> IPv4/IPv6 -> tunnel descent -> transport -> application hints and service classification.
  - `TlsReassembler` buffers split TCP ClientHellos with size and expiry caps.
  - `QuicParser` decrypts QUIC v1/v2 Initial packets with mbedTLS and extracts TLS ClientHello data from CRYPTO frames.
  - `QuicTracker` stitches CRYPTO fragments across multiple Initial packets, keyed by connection id.
  - `DNSParser` extracts DNS/mDNS/LLMNR answers, feeds `HostnameCache`, and flags advertised ECH configs.
  - `FlowAggregator` collapses both directions of a conversation into one canonical key, tracks rates and byte totals, and measures initial TCP RTT from SYN/SYN-ACK timing.
  - `GeoIPResolver` and `ProcessResolver` add country/ASN and process ownership where platform data is available.
  - `AnalysisSession` drives the whole per-packet pipeline — decode, cross-packet SNI recovery, DNS harvesting, hostname attribution, process lookup, flow aggregation — and owns the stateful reassemblers, the name cache, and the flow table. The GUI and the headless CLI both run this same object, which keeps them from drifting apart.
  - `FlowExporter` serializes a flow snapshot to CSV or JSON.
- **GUI layer (`src/ui/`)**: `GuiLayer` owns the Dear ImGui dockspace, capture controls, settings, queue drain, and bounded packet history, layered over an `AnalysisSession`. `Dashboard`, `FlowsView`, `PacketView`, `PacketDetail`, and `StatsView` render those derived models.
- **Headless CLI (`src/cli/`)**: the same `CaptureEngine` and `AnalysisSession` with no window, exporting flows for scripts and pipelines.

## Quality

- **95 unit and integration tests** (GoogleTest) covering protocol parsing, link-type handling, tunnel descent, TLS/QUIC ClientHello reassembly, HTTP header extraction, DNS record coverage, canonical flow keying, RTT measurement, queue concurrency, GeoIP lookup, QUIC Initial decryption end-to-end, and both classic-PCAP + PCAPNG fixtures — including end-to-end tests that drive crafted capture files through the same pipeline the UI runs, and through the real `netprobe-cli` binary.
- **Adversarial input suite**: 40 named malformed-packet fixtures — headers claiming lengths the buffer does not contain, IPv4 IHL and total-length lies, IPv6 extension-header chains that overrun or self-reference, DNS compression-pointer loops and inflated record counts, truncated TLS records, QUIC connection-ID and token lengths beyond the packet — plus bad TCP option lengths, and an exhaustive check that every prefix of a valid frame parses without crashing. Each fixture pins the degraded result it must produce. The same fixtures seed the fuzz corpus (44 entries).
- **libFuzzer harness** on `ProtocolParser::parse`, `DNSParser::parseResponse`, and the stateful `TlsReassembler` / `QuicTracker`, across every supported link type. CI fuzzes every push for 60 seconds on Ubuntu + Clang and uploads any crash inputs as build artifacts.
- **AddressSanitizer + UndefinedBehaviorSanitizer** CI job runs the full test suite on every push.
- **clang-tidy static analysis** in CI over every first-party source, with `WarningsAsErrors` enabled. Disabled checks are listed in `.clang-tidy` with the reasoning recorded there.
- **Three-platform CI matrix** (Windows / Ubuntu / macOS) builds the app, runs the tests, and packages releases on tag pushes. Windows test runs use a 7-Zip-extracted Npcap user-mode DLL so the kernel-driver install is unnecessary in CI.

## Build Options

| Flag | Default | What it does |
| --- | --- | --- |
| `-DBUILD_TESTING=ON` | `ON` when top-level | Build the GoogleTest suite (`NetProbeTests`). |
| `-DENABLE_SANITIZERS=ON` | `OFF` | Build with `-fsanitize=address,undefined` (Clang/GCC only). |
| `-DBUILD_FUZZERS=ON` | `OFF` | Build the libFuzzer harness for the protocol parsers. Requires `clang` / `clang-cl`. |

To create the same ZIP layout used by Releases:

```bash
cpack --config build/CPackConfig.cmake -C Release -G ZIP -B package
```
