# NetProbe UI Redesign — "Focus Workspaces + One Inspector"

Status: plan, not implemented. Written to be executed in phases by a coding agent
(Antigravity). Each phase has a copy‑paste prompt at the bottom of this file.

---

## 1. Why the current UI feels narrow (diagnosis)

These are measured from the code (`src/ui/*`), not guessed.

| # | Problem | Evidence |
|---|---------|----------|
| 1 | **Five panels share one screen at all times.** | `GuiLayer::renderUI()` DockBuilder: top 50% = Dashboard/Statistics; bottom split 45% Flows / 55% right; right split 55% Live Packets / 45% Packet Detail. On a 1440×900 window, Flows gets ≈650×380 px and Live Packets shows ≈5 rows. |
| 2 | **The Flows table can't fit in its panel, so ImGui crushes it.** | 11 fixed columns total **1,053 px** (65+180+100+100+65+90+90+85+78+70+130) plus a stretch Host column, in a ≈650 px panel, **without `ImGuiTableFlags_ScrollX`**. Result: headers become `H...`, `Se...`, `By...`; Host shows `www`; RTT `12.0` loses its unit. |
| 3 | **Flow detail takes more width from the table that's already crushed.** | `renderFlowsTable()` opens a 330 px `##flowDetail` child *inside* the Flows window. |
| 4 | **Two different detail UIs.** | The flow detail sits inside Flows, and the packet detail is its own docked window. Each works differently. |
| 5 | **The Dashboard always takes half the height.** | 96 px KPI tiles + 260 px chart + Top Services stay on screen even while you're digging into packets. |
| 6 | **The hex dump and key/value labels get cut off.** | Hex is fixed at 16 bytes/row (~560 px of mono text). Flow detail key column is fixed 78 px, so `93.184.216.34 sent` is cut to `93.184.216.34 sen`. |
| 7 | **The control bar is crowded.** | `ADAPTER` label touches the left edge; transient status messages share the bar with the filter and the dropped badge. |
| 8 | **Fixed pixel columns break at 110–125% scale.** | `StatsView.cpp` `shareRow` nameCol 150/valueCol 90, `SameLine(220.0f)`, Dashboard `nameCol = 180`. |
| 9 | Small bug: scale menu ignores DPI. | `renderTopBar()` sets `FontScaleMain = m_uiScale`, but `applyTheme()` uses `m_uiScale * m_contentScale`. |

**Root cause:** the layout tries to show *everything at once* by splitting the screen,
so every piece gets too little space. Hiding things would lose information. The fix is to
**show one job at a time at full size, and give details one shared place**, while
every value still has a place on screen.

---

## 2. The concept

**Focus Workspaces + One Inspector + Pulse Strip.**

```
┌──────────────────────────────────────────────────────────────────────────────────┐
│ NetProbe  ● Live   Adapter [Wi‑Fi ▾] [■ Stop] [❚❚ Pause]  BPF [tcp port 443   ]  File View │ ← Command bar
├──────────────────────────────────────────────────────────────────────────────────┤
│ [Overview] [Flows 4] [Packets 16] [Statistics]   │ 16 pkts · 0.00 MB/s ▁▃▆▂ · peak 0.00 · 4 flows · HTTPS 8 · 0 dropped │ ← Pulse strip
├───────────────────────────────────────────────────────────────┬┬─────────────────┤
│                                                               ││ INSPECTOR       │
│   ACTIVE WORKSPACE — full width, full height                  ││ Flow › www.ex…  │
│                                                               ││ ▸ Summary       │
│   (Overview | Flows table | Packets table | Statistics)       ││ ▸ Traffic       │
│                                                               ││ ▸ Layers        │
│                                                               ││ ▸ Raw bytes     │
│                                                               ││ (drag ‖ resize) │
├───────────────────────────────────────────────────────────────┴┴─────────────────┤
│ ✓ Capture started · sample.pcap · BPF: tcp port 443 · 16/16 shown · ⚠ Encrypted DNS │ ← Status bar
└──────────────────────────────────────────────────────────────────────────────────┘
```

### 2.1 Pulse strip (always visible, one row ~30 px)
Shows the same numbers as the four KPI tiles (packets, throughput + peak, flows, top service + count)
plus the dropped‑packets badge and a small 60 s throughput sparkline. **The key numbers never leave the
screen**, and the Overview workspace still shows the large tiles and full chart.
Includes the workspace switcher (segmented tabs with live counts).

### 2.2 Four workspaces (one visible at a time, full size)
| Workspace | Contents (nothing removed) |
|-----------|----------------------------|
| **Overview** | KPI tiles, bandwidth chart (Total/TCP/UDP, fills leftover height, min 180 px), Top Services, **Name‑resolution summary** card, and a **Top 8 flows** mini‑list (click → selects flow in Inspector). Empty state stays here. |
| **Flows** | Full‑width flows table, all 12 columns visible by default. A toolbar has flow search, "Fit columns", and row density (Compact / Comfortable). |
| **Packets** | Full‑height packet table (≈25–30 rows at 900 px) with the existing toolbar: display filter, auto‑scroll, jump to latest, clear capture, flow‑filter chip, and count. |
| **Statistics** | Existing Name Resolution / Protocols / Top Talkers. Two columns ≥ 900 px wide, stacked below that. Label column widths come from measured text, not constants. |

### 2.3 One Inspector (right side, shared by all workspaces)
- Shows **the last thing you clicked**: a flow or a packet. The header has a breadcrumb:
  `Flow › www.example.com` or `Packet #15 › in flow www.example.com` (click the breadcrumb to go back to the flow).
- Merges `renderFlowDetail()` and `renderPacketDetail()`. Sections are `CollapsingHeader`s, and their open/closed state is saved:
  - **Flow:** Summary (host, service, endpoints, protocol, process, country, org) · Traffic
    (sent by each endpoint, packets, rate, init RTT, duration, retrans up/down, reordered up/down, encrypted tunnel note)
    · Rate sparkline (2 min) · Actions: *Show packets* (sets the packet flow filter and switches to Packets), *Copy*, *Clear*.
  - **Packet:** Header actions (Copy summary, Clear) · Frame · Tunnel (if any) · Network · Transport · Application ·
    encrypted‑tunnel warning · **Raw bytes**.
- **Resizable** with a drag splitter (min 280 px, max 55% of the window). **Ctrl+I** collapses it to a 22 px edge tab
  with a ◂ arrow, so it can't get lost. Width and open state are saved.
- **Adaptive hex dump:** bytes per row = the largest of 16 / 8 / 4 that fits the width (measured with the mono font).
  Narrow inspector → 8 bytes per row, still every byte, no horizontal clipping.
- **Adaptive key column:** width = widest key label (`CalcTextSize`) + padding, capped at 45% of the width. Long
  per‑endpoint labels become two lines ("Sent by" / "192.168.1.42") instead of being cut.

### 2.4 Status bar (bottom, one row)
Takes over transient status messages from the control bar and adds: the source (adapter name or opened
file name), the active BPF filter, "N / M shown", the dropped count, and a clickable **⚠ Encrypted DNS** badge.
If the encrypted‑DNS banner is dismissed, the badge stays, so the warning stays reachable.

---

## 3. The "not a single line lost" rules (apply to every table and label)

1. **Tables:** `ScrollX | ScrollY | RowBg | Borders | Resizable | Reorderable | Hideable | Sortable (where sorting exists)`
   and `TableSetupScrollFreeze(1, 1)` so the first column (Host / Time) and header row stay in place while scrolling sideways.
   **All columns visible by default.** Hideable only means the user *can* hide one from the header context menu, and the choice is saved.
2. With `ScrollX`, stretch columns don't work well. Every column gets an explicit `WidthFixed` default
   (Host 240, Service/Info 260, etc.) built with `scaled()`.
3. **Truncation always keeps the full value one hover away.** Add a helper `ellipsisCell(text, color)` that clips to the cell width
   with `…` and shows the full text in a tooltip when clipped. Use it for Host, Org, App/Process, Service/Info, SNI.
4. **"Fit columns"** button → `ImGui::TableSetColumnWidthAutoAll(table)` (imgui_internal), so one click shows every value in full.
5. **Density toggle** (Flows): *Comfortable* = current rows; *Compact* = shorter padding. It changes spacing only, never content.
6. No hard‑coded label x‑offsets (`SameLine(220.0f)`, `nameCol = 150/180`). Measure the widest label with `CalcTextSize`.
7. Every value from §5 (inventory) must still be on screen somewhere after each phase.

---

## 4. Responsive behavior

| Window content width | Behavior |
|----------------------|----------|
| ≥ 1500 px | Inspector docked inline (default width 380 × scale). |
| 1100–1499 px | Inspector docked inline, default 320 × scale. |
| < 1100 px | Inspector becomes an **overlay drawer** over the right side of the workspace (shadow, Esc closes). The workspace keeps full width. |
| < 900 px | Pulse strip hides the sparkline and shortens labels (`16 pkts`, `4 fl`). Statistics stacks columns. Command bar BPF input shrinks to a min of 140 px. |

All thresholds are in *scaled* px (`scaled()` × UI scale), so 125% scale behaves correctly.

---

## 5. Information inventory (checklist — must all survive)

**Command bar:** brand · capture state dot (Live/Paused/Idle, pulsing) · File menu (Open PCAP Ctrl+O, Save PCAP, Export Flows CSV, Exit) ·
View menu (Dark/Light theme, UI scale 90/100/110/125, Reset layout) · adapter combo · Start/Stop (+tooltips) · Pause/Resume (Space) ·
BPF filter (Enter to apply, tooltip) · status message (6 s expiry) · dropped badge (+tooltip).

**Notices:** encrypted DNS banner (two message variants, ECH aware, Dismiss).

**Overview:** 4 KPI tiles with sublines · bandwidth chart Total(shaded)/TCP/UDP, 60 s, current MB/s label, legend ·
Top Services (dot, name, bar, count, %) · empty state (waiting text, listening/stopped variants, privileges hint, drop hint,
Open PCAP…, Open bundled sample).

**Statistics:** Name resolution (plaintext DNS responses, encrypted DNS sightings, ECH advertised/not seen + tooltip) ·
Protocols (dot, name, count, bytes, bar, %) · Top Talkers top 15 (host, bytes, flow count, bar, %, tooltip with packets).

**Flows table (12 columns):** Host (+tooltip src→dst:port) · Country · Org (+tooltip) · Service (dot) · Proto:port (colored) · Pkts ·
Bytes (+share bar) · Rate (default sort desc) · RTT (colored <50/<200) · Retrans % (colored <2/<5, tooltip retrans/ooo/packets, `--` for non‑TCP) ·
Dur · App/process (+tooltip). Click toggles selection. Sorting.

**Flow detail:** host · service dot · Show packets · Clear selection · Endpoints · Protocol · Process · Country · Org ·
sent by src · sent by dst · Packets · Rate · Init RTT · Duration · Retrans up/down (TCP) · Reordered up/down (TCP) ·
encrypted tunnel warning · 2‑minute rate sparkline.

**Packets table (7 columns):** Time · Source IP · Dest IP · Protocol (colored) · Length · App · Service/Info (dot, service, SNI/info) ·
row context menu (Copy row, Copy source IP, Copy dest IP, Filter by this flow, Clear flow filter) · selection highlight ·
toolbar: display filter (/ to focus, x clear) · Auto‑scroll · Jump to latest · Clear capture · flow chip (Flow: ip:port, Clear) · "N / M packets" / "N packets shown".

**Packet detail:** PACKET #n · Copy summary · Clear selection · Frame (Timestamp, Link type, Wire length, Captured) ·
Tunnel (Encapsulation, Outer source, Outer dest) · Network (Source IP, Dest IP, Protocol) · Transport (ports, TCP flags, Sequence, Payload) ·
Application (Service, SNI, Info, Host header, Hostname, Process) · encrypted tunnel warning · RAW BYTES header + captured count · hex dump (offset, hex, ASCII).

**Shortcuts:** Ctrl+O · Space · / — plus new: Ctrl+1..4 workspaces · Ctrl+I inspector · Esc clear selection / close drawer.

---

## 6. Architecture changes (for the implementer)

- **Drop the dockspace for the main shell.** The 5‑way dock split is the root cause, and docking lets a user drag things back into
  a cramped layout. Build a fixed shell inside the existing `##NetProbeHost` window:
  command bar (menu bar + control row) → pulse strip → content row [workspace child | splitter | inspector child] → status bar.
  Leave `ImGuiConfigFlags_DockingEnable` on (harmless). Delete the `DockBuilder*` block and `m_layoutBuilt`.
- Convert `ImGui::Begin("Dashboard"/"Statistics"/"Flows"/"Live Packets"/"Packet Detail")` windows into **content functions that draw
  into the current child** (no Begin/End): `renderOverview()`, `renderStatsView()`, `renderFlowsTable()`, `renderPacketTable()`,
  `renderInspector()`.
- **Split selection from filtering.** Today `m_packetFlowFilter` means both "selected flow" and "filter packets". Introduce
  `std::optional<core::FlowKey> m_selectedFlow` (Inspector subject) and keep `m_packetFlowFilter` only for the Packets filter
  (set by *Show packets* or the context menu *Filter by this flow*). The flow rate sparkline follows `m_selectedFlow`.
- New state in `GuiLayer.hpp`:
  `enum class Workspace { Overview, Flows, Packets, Statistics }; Workspace m_workspace;`
  `enum class InspectorSubject { None, Flow, Packet }; InspectorSubject m_inspectorSubject;`
  `float m_inspectorWidth; bool m_inspectorOpen; bool m_flowsCompact;`
  Persist `workspace`, `inspector_width`, `inspector_open`, `flows_compact` in `netprobe-settings.ini` via existing
  `loadSettings()/saveSettings()`.
- Files:
  - `src/ui/Shell.cpp` — `renderUI()` layout, pulse strip, workspace switcher, splitter, status bar, responsive rules, shortcuts.
  - `src/ui/Inspector.cpp` — replaces `PacketDetail.cpp` and moves `renderFlowDetail()` out of `FlowsView.cpp`.
  - `src/ui/UiWidgets.hpp` — `ellipsisCell()`, `verticalSplitter()`, `sectionCard()` begin/end, `keyColumnWidth()`, adaptive hex.
  - Rename `Dashboard.cpp` → `Overview.cpp`.
  - Update the `src/ui/...` source list in `CMakeLists.txt` (~line 260).
- "View → Reset layout" now resets inspector width/open state and table column settings
  (`ImGui::TableFindByID(ImGui::GetID("FlowsTable"))` + `ImGui::TableResetSettings(table)`, same for PacketTable).
- Fix the scale menu bug: use `m_uiScale * m_contentScale`.
- **Don't touch** `src/core/*`, `src/capture/*`, `src/cli/*`, or tests. This is presentation only.

---

## 7. Phases & acceptance criteria

| Phase | Deliverable | Done when |
|-------|-------------|-----------|
| 0 | Branch + baseline screenshots | `feat/ui-workspaces` branch; screenshots of current UI at 1440×900 saved for comparison. |
| 1 | Shell: remove dockspace, command bar, pulse strip, workspace switcher, status bar, Ctrl+1..4 | App builds; each workspace fills the content area; KPI numbers visible in pulse strip on every workspace. |
| 2 | Inspector: merge flow + packet detail, splitter, Ctrl+I, selection/filter split, adaptive hex + key column | Clicking a flow or packet fills Inspector; *Show packets* switches workspace with filter chip; hex never clips at 280 px. |
| 3 | Tables: ScrollX + freeze, fixed widths, ellipsis+tooltip, Reorderable/Hideable, Fit columns, density | At 1440×900 with Inspector open, Flows header shows full names; horizontal scroll reveals every column; Host always visible. |
| 4 | Overview + Statistics responsive: fill height chart, Top 8 flows, measured label columns, stacking | No hard‑coded label offsets remain; 125% scale shows no clipped labels. |
| 5 | Responsive drawer, persistence, Reset layout, polish, README screenshots | Window at 1000×700: Inspector is a drawer, nothing clipped; settings survive restart; §5 checklist ticked item by item. |

---

## 8. Prompts for Antigravity (copy one at a time, verify, then send the next)

### Prompt 0 — Context (send first, once)

```
You are working on NetProbe, a C++20 network analyzer using Dear ImGui (docking branch) + ImPlot + GLFW.
Read these before doing anything:
- docs/UI_REDESIGN_PLAN.md   (the full plan; it is the source of truth)
- src/ui/GuiLayer.hpp, GuiLayer.cpp, Dashboard.cpp, FlowsView.cpp, PacketView.cpp, PacketDetail.cpp, StatsView.cpp, GuiTheme.hpp
- CMakeLists.txt around the src/ui source list (~line 260)

Rules for this whole job:
1. Presentation only. Do not modify src/core, src/capture, src/cli, or tests.
2. Nothing may be removed. Section 5 of the plan is an inventory of every value/control; every item must still be reachable on screen.
3. Match existing code style: 4-space indent inside namespace ui, the kText1/2/3, kAccent, kBgSurface palette from GuiTheme.hpp,
   scaled() for pixel sizes, explanatory comments of the same density as the current files.
4. Build with build_project.bat (Windows) after every phase and fix all warnings you introduce.
5. Do not commit, push, or create branches unless I say so. Do not add Co-Authored-By trailers.
6. Work one phase at a time. At the end of each phase, reply with: files changed, what you verified, and anything from Section 5 you are unsure about.

Confirm you have read the plan, summarize the target layout in 5 bullet points, and list any risks you see. Don't write code yet.
```

### Prompt 1 — Shell

```
Implement Phase 1 of docs/UI_REDESIGN_PLAN.md.

- Create src/ui/Shell.cpp and move GuiLayer::renderUI() there. Delete the DockBuilder block and m_layoutBuilt.
  Inside the existing ##NetProbeHost window lay out, top to bottom: menu bar (renderTopBar), control row (renderControlBar),
  encrypted-DNS banner, pulse strip, content row, status bar (fixed height = one frame height + padding, pinned to the bottom).
- Add enum class Workspace { Overview, Flows, Packets, Statistics } and m_workspace to GuiLayer.hpp.
- Pulse strip (one row): left = segmented workspace tabs with live counts ("Flows 4", "Packets 16");
  right = packets · throughput MB/s + tiny 60s sparkline (reuse m_bandwidthData, ImPlot with no axes, ~90×18 px) · peak ·
  flows · top service + count · dropped count (warning color when > 0, same tooltip as today).
- Content row for now = one child that fills the rest and calls the active workspace function.
  Convert renderCharts/renderStatsView/renderFlowsTable/renderPacketTable from ImGui::Begin/End windows into functions that draw
  into the current child (rename renderCharts -> renderOverview, rename Dashboard.cpp -> Overview.cpp, update CMakeLists.txt).
  Temporarily call renderPacketDetail content at the bottom of the Packets workspace so nothing is lost until Phase 2.
- Status bar: move status messages (m_captureStatus, 6 s expiry, error/success colors) out of the control bar into it, and add
  source (adapter label or opened file name — store the name in openPcapFile), active BPF filter text, and a clickable
  "Encrypted DNS" warning badge whenever encryptedDnsDominates() is true (click re-shows the banner).
- Fix the ADAPTER label touching the left edge (control row needs left padding).
- Shortcuts in handleShortcuts(): Ctrl+1..4 switch workspace (use IsKeyChordPressed like Ctrl+O; these work even while a text field is focused).
- Fix the UI-scale menu bug: FontScaleMain must be m_uiScale * m_contentScale.
- Persist m_workspace in netprobe-settings.ini via loadSettings/saveSettings.

Verify: build succeeds; open data/sample.pcap; each workspace fills the window; KPI numbers visible on all four; walk Section 5
Command bar / Notices / Overview items and confirm each is still present.
```

### Prompt 2 — Inspector

```
Implement Phase 2 of docs/UI_REDESIGN_PLAN.md.

- Create src/ui/Inspector.cpp with GuiLayer::renderInspector(). Move renderPacketDetail() content from PacketDetail.cpp and
  renderFlowDetail() from FlowsView.cpp into it; delete PacketDetail.cpp; update CMakeLists.txt.
- Selection model: add std::optional<core::FlowKey> m_selectedFlow and enum class InspectorSubject { None, Flow, Packet }.
  Clicking a flow row sets m_selectedFlow + subject Flow (click again clears). Clicking a packet sets m_selectedPacketIndex +
  subject Packet. m_packetFlowFilter is now ONLY the Packets filter, set by the Inspector "Show packets" button (which also
  switches m_workspace to Packets) and by the existing "Filter by this flow" context menu. The rate sparkline sampling in
  FlowsView must follow m_selectedFlow, and must keep sampling even when the Flows workspace is not visible (move the
  sampling into processQueue or the shell, not the table).
- Inspector header: breadcrumb. Flow: "Flow › <host>" + service dot. Packet: "Packet #n", and if the packet belongs to
  m_selectedFlow show "› in flow <host>" as a clickable link that switches the subject back to Flow.
- Sections as ImGui::CollapsingHeader (default open): Flow → Summary, Traffic, Rate (2 min sparkline), Actions.
  Packet → Frame, Tunnel (only if present), Network, Transport, Application, Raw bytes. Keep every field listed in Section 5.
- Key column width = max CalcTextSize of the keys in that table + padding, capped at 45% of available width.
  Replace "<ip> sent" keys with key "Sent by" and value "<bytes>  (<ip>)" so nothing truncates.
- Adaptive hex dump: compute char width with m_fontMono; bytes per row = 16 if it fits, else 8, else 4. Keep offset gutter and ASCII column.
- Layout: content row = [workspace child][6 px vertical splitter][inspector child]. Implement verticalSplitter() in a new
  src/ui/UiWidgets.hpp (InvisibleButton + ResizeEW cursor + drag delta; hover/active line in kAccent).
  Width clamps: min scaled(280), max 55% of content width. Ctrl+I toggles m_inspectorOpen; when closed draw a 22 px edge tab
  with a ◂ glyph (or "<" if the font lacks it) that reopens it. Esc clears the current subject.
- Empty inspector state: short hint text ("Select a flow or packet to inspect it.").
- Persist inspector_width and inspector_open.

Verify: select flow → Show packets → Packets workspace filtered with chip; select a packet → breadcrumb back to flow works;
drag inspector to 280 px and confirm hex shows all bytes with no horizontal clipping and no truncated keys.
```

### Prompt 3 — Tables that never lose data

```
Implement Phase 3 of docs/UI_REDESIGN_PLAN.md (Section 3 rules).

- FlowsTable and PacketTable flags: ScrollX | ScrollY | RowBg | Borders | Resizable | Reorderable | Hideable (+ Sortable on flows).
  Call ImGui::TableSetupScrollFreeze(1, 1). Replace every WidthStretch with WidthFixed defaults via scaled():
  Flows: Host 240, Country 70, Org 190, Service 110, Proto 95, Pkts 70, Bytes 95, Rate 95, RTT 85, Retrans 80, Dur 75, App 150.
  Packets: Time 110, Source IP 140, Dest IP 140, Protocol 75, Length 70, App 150, Service / Info 320.
  Keep the Flows default sort column/direction exactly as today (m_flowSortColumn = Rate, descending), and make sure
  sortFlowsCache still uses the column *index* correctly after columns are reordered (use ColumnIndex from sort specs, which is stable).
- Add ellipsisCell(const char* text, const ImVec4& color) to UiWidgets.hpp: clips to the cell width with "…" and, only when clipped,
  shows the full text in a tooltip. Use it for Host, Org, Service, App, Service/Info. Keep existing richer tooltips (Host src->dst,
  Retrans breakdown) — merge them so the full text is always included.
- The Bytes share bar must keep drawing correctly inside a scrolled/clipped cell.
- Flows toolbar (above table): search box filtering host/org/service/process/IP/port (case-insensitive, like the packet display filter,
  cached by signature like m_filterCacheSignature), "Fit columns" button (TableSetColumnWidthAutoAll on the table found with
  ImGui::TableFindByID(ImGui::GetID("FlowsTable")) — note the ID must be computed in the same ID stack as BeginTable),
  a Compact/Comfortable toggle (m_flowsCompact, persisted; it only changes CellPadding), and "N / M flows".
- Packets toolbar gets the same "Fit columns" button.
- View → Reset layout: reset inspector width/open to defaults and call ImGui::TableResetSettings on both tables.

Verify at a 1440×900 window with the inspector open at 380 px: header text is fully readable, horizontal scrolling reveals every
column while Host/Time stay pinned, hovering any truncated cell shows the full value, right-clicking a header lists all columns.
```

### Prompt 4 — Overview & Statistics

```
Implement Phase 4 of docs/UI_REDESIGN_PLAN.md.

Overview (src/ui/Overview.cpp):
- KPI tiles: keep all four with sublines. Tiles wrap to 2×2 when content width < scaled(760) instead of forcing a 150 px minimum.
- Bandwidth chart height = remaining height minus the lower row, min scaled(180), max scaled(360).
- Lower row, side by side when wide (≥ scaled(900)), stacked otherwise: Top Services card | Name resolution summary card
  (same three values as Statistics) | Top 8 flows card (host, service dot, bytes, rate; click selects the flow in the Inspector;
  "Open Flows" link switches workspace).
- Empty state unchanged.

Statistics (src/ui/StatsView.cpp):
- Two columns when content width ≥ scaled(900), otherwise stacked full width.
- Remove hard-coded offsets: shareRow name column = measured widest name in that list (capped at 40% of width, ellipsis + tooltip beyond),
  value column = measured widest value text. Name-resolution labels use measured width instead of SameLine(220.0f).
- Top Talkers: stop cutting hostnames at 21 chars by hand; use the ellipsis helper so the full name appears in the tooltip,
  and keep the existing tooltip content.
- Same for Dashboard/Overview Top Services (nameCol = 180 constant).

Verify at UI scale 125% and at 90%: no clipped labels anywhere in Overview or Statistics; all Section 5 Overview/Statistics items present.
```

### Prompt 5 — Responsive drawer, persistence, polish

```
Implement Phase 5 of docs/UI_REDESIGN_PLAN.md.

- Responsive rules from Section 4 (all thresholds in scaled px). Below scaled(1100) content width the inspector is an overlay drawer:
  drawn after the workspace as a child positioned at the right edge with a subtle left shadow (a few alpha rects), the workspace
  keeps full width, clicking outside or Esc closes it, selecting something opens it.
- Pulse strip below scaled(900): hide sparkline and use short labels; command bar BPF input shrinks down to scaled(140) min, the adapter
  combo down to scaled(180) min, with full names in tooltips.
- Persistence: confirm workspace, inspector_width, inspector_open, flows_compact, and CollapsingHeader states (ImGui ini) survive a restart.
- Keyboard: Ctrl+1..4, Ctrl+I, Esc, Space, /, Ctrl+O all work; add them to a "View → Keyboard shortcuts" menu section (disabled MenuItems
  showing the shortcut text) so they are discoverable.
- Go through Section 5 of docs/UI_REDESIGN_PLAN.md line by line and report each item as ✓ with where it now lives, or ✗ with a fix.
- Test windows: 1920×1080, 1440×900, 1280×720, 1000×700, in dark and light theme, with data/sample.pcap loaded.
- Take new screenshots for docs/assets/live-packets.png, flows.png, offline-pcap.png (same file names) and tell me before overwriting.
- Update the README "Features" bullets that mention the dashboard layout, and add a CHANGELOG "Unreleased" entry. Don't bump versions.
```

---

## 9. What to check yourself after each phase (5‑minute review)

1. Open `data/sample.pcap` (empty‑state button).
2. Count Flows header labels: all readable? Scroll right: all 12 columns?
3. Click `www.example.com` flow → Inspector → *Show packets* → packet `#15` → breadcrumb back.
4. Shrink the window to ~1000 px wide: does anything get cut off without a tooltip or scroll?
5. Switch to Light theme and 125% scale; repeat step 2.
6. Restart the app: same workspace and inspector width?
