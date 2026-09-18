#include "ui/GuiLayer.hpp"
#include "ui/GuiTheme.hpp"
#include "ui/UiWidgets.hpp"
#include "core/FlowAggregator.hpp"
#include "core/GeoIPResolver.hpp"
#include "core/LinkType.hpp"
#include "imgui.h"
#include "implot.h"
#include <GLFW/glfw3.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <string>
#include <utility>
#include <vector>

namespace ui {

    namespace {

        std::string formatTimestamp(int64_t micros) {
            const auto tp = std::chrono::sys_time<std::chrono::microseconds>{
                std::chrono::microseconds{micros}
            };
            const auto sec = std::chrono::floor<std::chrono::seconds>(tp);
            const auto millis = std::chrono::duration_cast<std::chrono::milliseconds>(tp - sec).count();
            const auto time_t_sec = std::chrono::system_clock::to_time_t(sec);
            std::tm tm_buf{};
#if defined(_WIN32)
            localtime_s(&tm_buf, &time_t_sec);
#else
            localtime_r(&time_t_sec, &tm_buf);
#endif
            char buf[64];
            std::snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d:%02d.%03lld",
                tm_buf.tm_year + 1900, tm_buf.tm_mon + 1, tm_buf.tm_mday,
                tm_buf.tm_hour, tm_buf.tm_min, tm_buf.tm_sec, static_cast<long long>(millis));
            return std::string(buf);
        }

        struct KvRow {
            std::string key;
            std::string value;
            std::optional<ImVec4> valueColor = std::nullopt;

            KvRow(std::string k, std::string v, std::optional<ImVec4> col = std::nullopt)
                : key(std::move(k)), value(std::move(v)), valueColor(col) {}
        };

        // Two-column table with adaptive key column width. The key column scales
        // to the widest key plus padding, capped at 45% of available width so
        // long keys never dominate the table.
        void renderAdaptiveKvTable(const char* tableId,
                                   const std::vector<KvRow>& rows,
                                   float padding = 16.0f) {
            if (rows.empty()) return;

            float maxKeyW = 0.0f;
            for (const auto& row : rows) {
                maxKeyW = std::max(maxKeyW, ImGui::CalcTextSize(row.key.c_str()).x);
            }

            const float availW = ImGui::GetContentRegionAvail().x;
            const float keyColW = std::min(maxKeyW + padding, availW * 0.45f);

            if (ImGui::BeginTable(tableId, 2, ImGuiTableFlags_None)) {
                ImGui::TableSetupColumn("Key", ImGuiTableColumnFlags_WidthFixed, keyColW);
                ImGui::TableSetupColumn("Value", ImGuiTableColumnFlags_WidthStretch);

                for (const auto& row : rows) {
                    ImGui::TableNextRow();
                    ImGui::TableSetColumnIndex(0);
                    ImGui::TextColored(kText3, "%s", row.key.c_str());

                    ImGui::TableSetColumnIndex(1);
                    if (row.value.empty() || row.value == "-") {
                        ImGui::TextDisabled("--");
                    } else {
                        const ImVec4 valCol = row.valueColor.value_or(kText1);
                        ImGui::TextColored(valCol, "%s", row.value.c_str());
                        if (ImGui::CalcTextSize(row.value.c_str()).x > ImGui::GetContentRegionAvail().x) {
                            ImGui::SetItemTooltip("%s", row.value.c_str());
                        }
                    }
                }
                ImGui::EndTable();
            }
        }

        // Adaptive hex dump: calculates character width in the mono font and
        // chooses 16, 8, or 4 bytes per row to fit the inspector width without
        // horizontal clipping.
        void renderAdaptiveHexDump(const std::vector<uint8_t>& bytes, ImFont* mono) {
            if (bytes.empty()) {
                ImGui::TextDisabled("No payload bytes captured.");
                return;
            }

            if (mono) ImGui::PushFont(mono);

            const float charW = ImGui::CalcTextSize("0").x;
            const float availW = ImGui::GetContentRegionAvail().x;

            // Character budgets:
            // 16 bytes: 6 gutter + 49 hex + 2 space + 18 ASCII = 75 chars
            // 8 bytes:  6 gutter + 24 hex + 2 space + 10 ASCII = 42 chars
            // 4 bytes:  6 gutter + 12 hex + 2 space + 6 ASCII  = 26 chars
            size_t bytesPerRow = 4;
            if (availW >= 75.0f * charW) {
                bytesPerRow = 16;
            } else if (availW >= 42.0f * charW) {
                bytesPerRow = 8;
            } else {
                bytesPerRow = 4;
            }

            char line[128];
            for (size_t row = 0; row < bytes.size(); row += bytesPerRow) {
                const size_t rowLen = std::min<size_t>(bytesPerRow, bytes.size() - row);

                // Gutter (hex offset)
                std::snprintf(line, sizeof(line), "%04zx  ", row);
                ImGui::TextColored(kText3, "%s", line);
                ImGui::SameLine(0.0f, 0.0f);

                // Hex bytes
                std::string hex;
                hex.reserve(bytesPerRow * 3 + 2);
                for (size_t i = 0; i < bytesPerRow; ++i) {
                    if (bytesPerRow == 16 && i == 8) hex.push_back(' ');
                    if (i < rowLen) {
                        char b[4];
                        std::snprintf(b, sizeof(b), "%02x ", bytes[row + i]);
                        hex.append(b);
                    } else {
                        hex.append("   ");
                    }
                }
                ImGui::TextColored(kText1, "%s", hex.c_str());
                ImGui::SameLine(0.0f, 8.0f);

                // ASCII representation
                std::string ascii;
                ascii.reserve(bytesPerRow + 2);
                ascii.push_back('|');
                for (size_t i = 0; i < rowLen; ++i) {
                    const uint8_t b = bytes[row + i];
                    ascii.push_back((b >= 0x20 && b < 0x7F) ? static_cast<char>(b) : '.');
                }
                ascii.push_back('|');
                ImGui::TextColored(kText2, "%s", ascii.c_str());
            }

            if (mono) ImGui::PopFont();
        }

    } // anonymous namespace

    void GuiLayer::renderInspector() {
        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(scaled(14.0f), scaled(12.0f)));

        if (m_inspectorSubject == InspectorSubject::None) {
            ImGui::TextColored(kText3, "INSPECTOR");
            ImGui::SameLine(ImGui::GetContentRegionAvail().x + ImGui::GetCursorPosX() - scaled(24.0f));
            if (ImGui::SmallButton("x##noneClose")) {
                m_inspectorOpen = false;
                m_drawerExplicitlyOpened = false;
            }
            ImGui::Dummy(ImVec2(0, scaled(12.0f)));
            ImGui::TextColored(kText3, "Select a flow or packet to inspect it.");
            ImGui::PopStyleVar();
            return;
        }

        // --- Flow Inspector -------------------------------------------------
        if (m_inspectorSubject == InspectorSubject::Flow) {
            refreshFlowsCache();
            const auto it = m_selectedFlow.has_value()
                ? std::find_if(m_flowsCache.begin(), m_flowsCache.end(),
                      [&](const auto& f) { return f.key == *m_selectedFlow; })
                : m_flowsCache.end();

            if (it == m_flowsCache.end() || !m_selectedFlow.has_value()) {
                m_inspectorSubject = InspectorSubject::None;
                ImGui::TextColored(kText3, "Select a flow or packet to inspect it.");
                ImGui::PopStyleVar();
                return;
            }

            const auto& flow = *it;
            const auto geoIt = m_flowGeoCache.find(flow.key.dstIP);
            static const core::GeoIPInfo kNoGeo{};
            const auto& geo = (geoIt != m_flowGeoCache.end()) ? geoIt->second : kNoGeo;

            // Breadcrumb header
            const float rightButtonsW = scaled(76.0f);
            const float maxHostW = std::max(scaled(80.0f),
                ImGui::GetContentRegionAvail().x - rightButtonsW - ImGui::CalcTextSize("Flow > ").x - scaled(20.0f));

            ImGui::TextColored(kText3, "Flow >");
            ImGui::SameLine();
            drawDot(serviceColor(flow.service), 3.5f);
            ImGui::SameLine();
            const std::string host = flow.hostname.empty() ? flow.key.dstIP : flow.hostname;
            ellipsisCell(host.c_str(), kText1, maxHostW);

            ImGui::SameLine(ImGui::GetContentRegionAvail().x + ImGui::GetCursorPosX() - rightButtonsW);
            if (ImGui::SmallButton("Clear##flowHeader")) {
                m_selectedFlow.reset();
                m_inspectorSubject = InspectorSubject::None;
                m_drawerExplicitlyOpened = false;
            }
            ImGui::SameLine();
            if (ImGui::SmallButton("x##flowClose")) {
                m_inspectorOpen = false;
                m_drawerExplicitlyOpened = false;
            }

            ImGui::Dummy(ImVec2(0, scaled(6.0f)));

            constexpr ImGuiTreeNodeFlags kHeaderFlags = ImGuiTreeNodeFlags_DefaultOpen;

            // 1. Summary
            if (ImGui::CollapsingHeader("Summary", kHeaderFlags)) {
                std::vector<KvRow> summaryRows = {
                    { "Host", host },
                    { "Service", flow.service.empty() ? "--" : flow.service },
                    { "Endpoints", flow.key.srcIP + ":" + std::to_string(flow.key.srcPort) +
                                   " -> " + flow.key.dstIP + ":" + std::to_string(flow.key.dstPort) },
                    { "Protocol", flow.key.protocol },
                    { "Process", flow.process.empty() ? "--" : flow.process },
                    { "Country", geo.country.empty() ? "--" : geo.country },
                    { "Org", core::organizationLabel(geo) }
                };
                renderAdaptiveKvTable("##flowSummary", summaryRows, scaled(16.0f));
                ImGui::Dummy(ImVec2(0, scaled(6.0f)));
            }

            // 2. Traffic
            if (ImGui::CollapsingHeader("Traffic", kHeaderFlags)) {
                std::vector<KvRow> trafficRows = {
                    { "Sent by", formatBytes(flow.bytesUp) + "  (" + flow.key.srcIP + ")" },
                    { "Sent by", formatBytes(flow.bytesDown) + "  (" + flow.key.dstIP + ")" },
                    { "Packets", std::to_string(flow.packets) },
                    { "Rate", formatBytes(static_cast<uint64_t>(flow.rateBytesPerSecond)) + "/s" },
                    { "Init RTT", flow.initialRttMicroseconds > 0
                        ? formatFloat(static_cast<double>(flow.initialRttMicroseconds) / 1000.0, 1) + " ms"
                        : std::string{"--"} },
                    { "Duration", formatDuration(flow.firstSeen, flow.lastSeen) }
                };
                if (flow.key.protocol == "TCP") {
                    trafficRows.push_back({ "Retrans", std::to_string(flow.retransmissionsUp) + " / " +
                        std::to_string(flow.retransmissionsDown) });
                    trafficRows.push_back({ "Reordered", std::to_string(flow.outOfOrderUp) + " / " +
                        std::to_string(flow.outOfOrderDown) });
                }
                renderAdaptiveKvTable("##flowTraffic", trafficRows, scaled(16.0f));

                if (flow.encryptedTunnel) {
                    ImGui::Spacing();
                    ImGui::TextColored(kWarning, "Encrypted tunnel");
                    ImGui::TextWrapped("This flow carries other traffic inside it. NetProbe can measure "
                                       "the tunnel but cannot see the conversations within.");
                }
                ImGui::Dummy(ImVec2(0, scaled(6.0f)));
            }

            // 3. Rate (2-minute sparkline)
            if (ImGui::CollapsingHeader("Rate", kHeaderFlags)) {
                ImGui::TextColored(kText3, "Bandwidth history (last 2 min)");
                ImGui::Dummy(ImVec2(0, scaled(2.0f)));
                if (ImPlot::BeginPlot("##flowRateSpark", ImVec2(-1, scaled(110.0f)),
                        ImPlotFlags_NoTitle | ImPlotFlags_NoMouseText | ImPlotFlags_NoLegend |
                        ImPlotFlags_NoBoxSelect | ImPlotFlags_NoFrame)) {
                    ImPlot::SetupAxes(nullptr, nullptr,
                        ImPlotAxisFlags_NoLabel | ImPlotAxisFlags_NoTickLabels | ImPlotAxisFlags_NoTickMarks,
                        ImPlotAxisFlags_NoLabel | ImPlotAxisFlags_NoTickLabels | ImPlotAxisFlags_NoTickMarks | ImPlotAxisFlags_AutoFit);
                    ImPlot::SetupAxisLimits(ImAxis_X1, glfwGetTime() - 120.0, glfwGetTime(), ImGuiCond_Always);
                    linearizeBuffer(m_flowRateHistory, m_scratchTime, m_scratchData);
                    if (!m_scratchData.empty()) {
                        ImPlot::PlotShaded("B/s", m_scratchTime.data(), m_scratchData.data(),
                            static_cast<int>(m_scratchData.size()), 0.0,
                            ImPlotSpec(ImPlotProp_FillColor, kAccent, ImPlotProp_FillAlpha, 0.18f));
                        ImPlot::PlotLine("B/s", m_scratchTime.data(), m_scratchData.data(),
                            static_cast<int>(m_scratchData.size()),
                            ImPlotSpec(ImPlotProp_LineColor, kAccent, ImPlotProp_LineWeight, 1.5f));
                    }
                    ImPlot::EndPlot();
                }
                ImGui::Dummy(ImVec2(0, scaled(6.0f)));
            }

            // 4. Actions
            if (ImGui::CollapsingHeader("Actions", kHeaderFlags)) {
                if (ImGui::Button("Show packets")) {
                    m_packetFlowFilter = flow.key;
                    m_workspace = Workspace::Packets;
                }
                ImGui::SetItemTooltip("Filter the Packets table to this flow and switch to the Packets workspace.");

                ImGui::SameLine();
                if (ImGui::Button("Copy summary")) {
                    const std::string summary =
                        "Host: " + host + "\n" +
                        "Endpoints: " + flow.key.srcIP + ":" + std::to_string(flow.key.srcPort) +
                        " -> " + flow.key.dstIP + ":" + std::to_string(flow.key.dstPort) + "\n" +
                        "Protocol: " + flow.key.protocol + "\n" +
                        "Service: " + flow.service + "\n" +
                        "Bytes: " + formatBytes(flow.bytesUp + flow.bytesDown) + "\n" +
                        "Packets: " + std::to_string(flow.packets);
                    ImGui::SetClipboardText(summary.c_str());
                }

                ImGui::SameLine();
                if (ImGui::Button("Clear##flowActions")) {
                    m_selectedFlow.reset();
                    m_inspectorSubject = InspectorSubject::None;
                }
            }
        }

        // --- Packet Inspector -----------------------------------------------
        else if (m_inspectorSubject == InspectorSubject::Packet) {
            if (m_selectedPacketIndex < 0 ||
                m_selectedPacketIndex >= static_cast<int>(m_packetHistory.size())) {
                m_inspectorSubject = InspectorSubject::None;
                ImGui::TextColored(kText3, "Select a flow or packet to inspect it.");
                ImGui::PopStyleVar();
                return;
            }

            const auto& record = m_packetHistory[static_cast<size_t>(m_selectedPacketIndex)];
            const auto& p = record.parsed;

            // Breadcrumb header
            ImGui::TextColored(kText3, "Packet #%d", m_selectedPacketIndex);

            // If packet belongs to selected flow, provide clickable breadcrumb back
            if (m_selectedFlow.has_value() && core::FlowAggregator::matches(p, *m_selectedFlow)) {
                ImGui::SameLine();
                ImGui::TextColored(kText3, "> in flow");
                ImGui::SameLine();
                const auto it = std::find_if(m_flowsCache.begin(), m_flowsCache.end(),
                    [&](const auto& f) { return f.key == *m_selectedFlow; });
                const std::string host = (it != m_flowsCache.end() && !it->hostname.empty())
                    ? it->hostname
                    : m_selectedFlow->dstIP;
                ImGui::PushStyleColor(ImGuiCol_Text, kAccent);
                if (ImGui::SmallButton(host.c_str())) {
                    m_inspectorSubject = InspectorSubject::Flow;
                    m_inspectorOpen = true;
                }
                ImGui::PopStyleColor();
                ImGui::SetItemTooltip("Switch inspector subject back to this flow.");
            }

            ImGui::SameLine(ImGui::GetContentRegionAvail().x + ImGui::GetCursorPosX() - scaled(76.0f));
            if (ImGui::SmallButton("Clear##pktHeader")) {
                m_selectedPacketIndex = -1;
                m_inspectorSubject = InspectorSubject::None;
                m_drawerExplicitlyOpened = false;
            }
            ImGui::SameLine();
            if (ImGui::SmallButton("x##pktClose")) {
                m_inspectorOpen = false;
                m_drawerExplicitlyOpened = false;
            }

            ImGui::Dummy(ImVec2(0, scaled(6.0f)));

            constexpr ImGuiTreeNodeFlags kHeaderFlags = ImGuiTreeNodeFlags_DefaultOpen;

            // Frame
            if (ImGui::CollapsingHeader("Frame", kHeaderFlags)) {
                std::vector<KvRow> frameRows = {
                    { "Timestamp", formatTimestamp(p.timestamp) },
                    { "Link type", core::linkTypeName(record.raw.linkType) },
                    { "Wire length", std::to_string(record.raw.length) + " bytes" },
                    { "Captured", std::to_string(record.raw.capturedLength) + " bytes" }
                };
                renderAdaptiveKvTable("##pktFrame", frameRows, scaled(16.0f));
                ImGui::Dummy(ImVec2(0, scaled(4.0f)));
            }

            // Tunnel (only if encapsulated)
            if (!p.tunnel.empty()) {
                if (ImGui::CollapsingHeader("Tunnel", kHeaderFlags)) {
                    std::vector<KvRow> tunnelRows = {
                        { "Encapsulation", p.tunnel, kWarning },
                        { "Outer source", p.outerSrcIP },
                        { "Outer dest", p.outerDstIP }
                    };
                    renderAdaptiveKvTable("##pktTunnel", tunnelRows, scaled(16.0f));
                    ImGui::Dummy(ImVec2(0, scaled(4.0f)));
                }
            }

            // Network
            if (ImGui::CollapsingHeader("Network", kHeaderFlags)) {
                std::vector<KvRow> netRows = {
                    { "Source IP", p.srcIP },
                    { "Dest IP", p.dstIP },
                    { "Protocol", p.protocol, protocolColor(p.protocol) }
                };
                renderAdaptiveKvTable("##pktNet", netRows, scaled(16.0f));
                ImGui::Dummy(ImVec2(0, scaled(4.0f)));
            }

            // Transport
            if (ImGui::CollapsingHeader("Transport", kHeaderFlags)) {
                std::vector<KvRow> transRows;
                if (p.srcPort != 0 || p.dstPort != 0) {
                    transRows.push_back({ "Ports", std::to_string(p.srcPort) + " -> " + std::to_string(p.dstPort) });
                }
                if (p.protocol == "TCP") {
                    std::string flags;
                    if (p.tcpSyn) flags += "SYN ";
                    if (p.tcpAck) flags += "ACK ";
                    if (p.tcpFin) flags += "FIN ";
                    if (p.tcpRst) flags += "RST ";
                    if (!flags.empty()) flags.pop_back();
                    transRows.push_back({ "TCP flags", flags.empty() ? std::string{"--"} : flags });
                    transRows.push_back({ "Sequence", std::to_string(p.tcpSeq) });
                }
                transRows.push_back({ "Payload", std::to_string(p.payloadLength) + " bytes" });
                renderAdaptiveKvTable("##pktTrans", transRows, scaled(16.0f));
                ImGui::Dummy(ImVec2(0, scaled(4.0f)));
            }

            // Application
            if (ImGui::CollapsingHeader("Application", kHeaderFlags)) {
                auto resolvedHost = m_session.lookupHostname(p.dstIP);
                if (!resolvedHost) {
                    resolvedHost = m_session.lookupHostname(p.srcIP);
                }
                std::vector<KvRow> appRows = {
                    { "Service", p.service, serviceColor(p.service) },
                    { "SNI", p.sni },
                    { "Info", p.info },
                    { "Host header", p.hostname },
                    { "Hostname", resolvedHost ? *resolvedHost : std::string{"--"} },
                    { "Process", record.process }
                };
                renderAdaptiveKvTable("##pktApp", appRows, scaled(16.0f));
                ImGui::Dummy(ImVec2(0, scaled(4.0f)));
            }

            // Encrypted tunnel warning
            if (p.encryptedTunnel) {
                ImGui::Spacing();
                ImGui::TextColored(kWarning,
                    "Payload is encrypted by the tunnel. The inner addresses and\n"
                    "protocols cannot be recovered without the tunnel's keys.");
            }

            // Raw bytes & Hex dump
            if (ImGui::CollapsingHeader("Raw bytes", kHeaderFlags)) {
                ImGui::TextColored(kText3, "PAYLOAD (%u bytes captured)", record.raw.capturedLength);
                ImGui::Dummy(ImVec2(0, scaled(4.0f)));
                renderAdaptiveHexDump(record.raw.payload, m_fontMono);
                ImGui::Dummy(ImVec2(0, scaled(4.0f)));
            }

            // Action: Copy summary
            ImGui::Spacing();
            if (ImGui::Button("Copy packet summary")) {
                std::string flags;
                if (p.tcpSyn) flags += "SYN ";
                if (p.tcpAck) flags += "ACK ";
                if (!flags.empty()) flags.pop_back();
                const std::string summary =
                    "Packet #" + std::to_string(m_selectedPacketIndex) + "\n" +
                    "Timestamp: " + formatTimestamp(p.timestamp) + "\n" +
                    "Source: " + p.srcIP + ":" + std::to_string(p.srcPort) + "\n" +
                    "Dest: " + p.dstIP + ":" + std::to_string(p.dstPort) + "\n" +
                    "Protocol: " + p.protocol + (flags.empty() ? "" : " [" + flags + "]") + "\n" +
                    "Service: " + p.service + "\n" +
                    "Length: " + std::to_string(record.raw.length) + " bytes";
                ImGui::SetClipboardText(summary.c_str());
            }
        }

        ImGui::PopStyleVar();
    }

} // namespace ui
