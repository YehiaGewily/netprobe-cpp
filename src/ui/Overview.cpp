#include "ui/GuiLayer.hpp"
#include "ui/GuiTheme.hpp"
#include "ui/UiWidgets.hpp"
#include "core/FlowAggregator.hpp"
#include "core/ResourcePaths.hpp"
#include "imgui.h"
#include "implot.h"
#include <GLFW/glfw3.h>

#include <algorithm>
#include <array>
#include <filesystem>
#include <string>
#include <utility>
#include <vector>

namespace ui {

    void GuiLayer::renderKpiStrip() {
        const float availW = ImGui::GetContentRegionAvail().x;
        const float spacing = scaled(12.0f);
        const bool wrap2x2 = availW < scaled(760.0f);
        const float tileW = wrap2x2
            ? std::max(100.0f, (availW - spacing) / 2.0f)
            : std::max(100.0f, (availW - spacing * 3.0f) / 4.0f);
        const float tileH = scaled(96.0f);

        struct Tile {
            const char* label;
            std::string value;
            std::string sub;
        };

        const std::string throughput = formatFloat(m_currentMbps, 2);
        const std::string flows = formatCount(m_activeFlowCount);
        const std::string packets = formatCount(m_totalPackets);
        const std::string topApp = m_topService.empty() ? std::string{"--"} : m_topService;
        const std::string topAppSub = m_topService.empty()
            ? std::string{"awaiting traffic"}
            : (std::to_string(m_topServiceCount) + " packets");

        const std::array<Tile, 4> tiles = {{
            {"PACKETS",      packets,    "captured this session"},
            {"THROUGHPUT",   throughput + " MB/s", "peak " + formatFloat(m_peakMbps, 2) + " MB/s"},
            {"FLOWS",        flows,      "active conversations"},
            {"TOP SERVICE",  topApp,     topAppSub},
        }};

        ImGui::PushStyleColor(ImGuiCol_ChildBg, kBgSurface);
        ImGui::PushStyleColor(ImGuiCol_Border, kBorderSoft);
        ImGui::PushStyleVar(ImGuiStyleVar_ChildRounding, 10.0f);
        ImGui::PushStyleVar(ImGuiStyleVar_ChildBorderSize, 1.0f);
        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(scaled(18.0f), scaled(16.0f)));
        ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(spacing, 0));

        for (size_t i = 0; i < tiles.size(); ++i) {
            const Tile& t = tiles[i];
            ImGui::PushID(static_cast<int>(i));
            if (ImGui::BeginChild("kpi", ImVec2(tileW, tileH), true,
                    ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse)) {
                // Gradient cap along the top edge. Each of the four tiles paints
                // one quarter-slice of the brand gradient, so the strip reads as
                // a single cyan→violet sweep left to right.
                const ImVec2 wp = ImGui::GetWindowPos();
                const float ww = ImGui::GetWindowSize().x;
                const float inset = scaled(10.0f); // clear the rounded corners
                const float sliceW = 1.0f / static_cast<float>(tiles.size());
                const float t0 = static_cast<float>(i) * sliceW;
                const float t1 = static_cast<float>(i + 1) * sliceW;
                drawGradientRectH(ImGui::GetWindowDrawList(),
                    ImVec2(wp.x + inset, wp.y),
                    ImVec2(wp.x + ww - inset, wp.y + scaled(3.0f)), 1.0f, t0, t1);

                ImGui::TextColored(kText3, "%s", t.label);
                ImGui::Spacing();
                const float maxValW = ImGui::GetContentRegionAvail().x;
                float valHeadlineW = 0.0f;
                if (m_fontHeadline) {
                    ImGui::PushFont(m_fontHeadline);
                    valHeadlineW = ImGui::CalcTextSize(t.value.c_str()).x;
                    ImGui::PopFont();
                } else {
                    valHeadlineW = ImGui::CalcTextSize(t.value.c_str()).x;
                }
                const bool useHeadline = m_fontHeadline && (valHeadlineW <= maxValW);

                if (useHeadline) ImGui::PushFont(m_fontHeadline);
                ellipsisCell(t.value.c_str(), kText1, maxValW);
                if (useHeadline) ImGui::PopFont();
                ImGui::TextColored(kText2, "%s", t.sub.c_str());
            }
            ImGui::EndChild();
            ImGui::PopID();

            if (wrap2x2) {
                if (i == 0 || i == 2) {
                    ImGui::SameLine(0.0f, spacing);
                } else if (i == 1) {
                    ImGui::Dummy(ImVec2(0.0f, spacing));
                }
            } else {
                if (i + 1 < tiles.size()) {
                    ImGui::SameLine(0.0f, spacing);
                }
            }
        }

        ImGui::PopStyleVar(4);
        ImGui::PopStyleColor(2);
    }

    // First-run hero shown until the first packet arrives: tells the user how
    // to get traffic on screen instead of presenting empty charts and tables.
    void GuiLayer::renderEmptyState() {
        const auto textCentered = [](const std::string& text, const ImVec4& color) {
            const float w = ImGui::CalcTextSize(text.c_str()).x;
            ImGui::SetCursorPosX(std::max(0.0f, (ImGui::GetWindowSize().x - w) * 0.5f));
            ImGui::TextColored(color, "%s", text.c_str());
        };

        ImGui::Dummy(ImVec2(0, ImGui::GetContentRegionAvail().y * 0.24f));

        if (m_fontHeadline) ImGui::PushFont(m_fontHeadline);
        textCentered("Waiting for traffic", kText1);
        if (m_fontHeadline) ImGui::PopFont();
        ImGui::Dummy(ImVec2(0, 4));

        if (m_captureActive) {
            textCentered(m_devices.empty()
                ? "Capture is running."
                : ("Listening on " + m_devices[m_selectedDeviceIndex].displayLabel() + "."),
                kText2);
            textCentered("If nothing appears, live capture may need elevated privileges.", kText3);
        } else {
            textCentered("Live capture is stopped. Press Start in the toolbar to begin.", kText2);
        }
        ImGui::Dummy(ImVec2(0, 6));
        textCentered("You can also drop a .pcap / .pcapng file anywhere in this window.", kText3);
        ImGui::Dummy(ImVec2(0, 14));

        // Centered action buttons. The sample path resolves against the
        // running executable, not the CWD, so the button works when the app
        // is launched by double-click or from a macOS .app bundle.
        const auto samplePath = core::resource("data/sample.pcap");
        const bool sampleAvailable = std::filesystem::exists(samplePath);
        const float openW = 130.0f;
        const float sampleW = sampleAvailable ? 180.0f : 0.0f;
        const float totalW = openW + (sampleAvailable ? sampleW + 10.0f : 0.0f);
        ImGui::SetCursorPosX(std::max(0.0f, (ImGui::GetWindowSize().x - totalW) * 0.5f));
        ImGui::BeginDisabled(!m_nfdInitialized);
        if (ImGui::Button("Open PCAP...", ImVec2(openW, 0))) {
            openPcapDialog();
        }
        ImGui::EndDisabled();
        if (sampleAvailable) {
            ImGui::SameLine(0.0f, 10.0f);
            if (ImGui::Button("Open bundled sample", ImVec2(sampleW, 0))) {
                openPcapFile(samplePath.string());
            }
        }
    }

    void GuiLayer::renderOverview() {
        if (m_totalPackets == 0) {
            renderEmptyState();
            return;
        }

        const float availW = ImGui::GetContentRegionAvail().x;
        const float availH = ImGui::GetContentRegionAvail().y;
        const bool wrap2x2 = availW < scaled(760.0f);
        const float kpiStripH = wrap2x2 ? (scaled(96.0f) * 2.0f + scaled(12.0f)) : scaled(96.0f);
        const bool wideLower = availW >= scaled(900.0f);
        const float lowerRowH = wideLower ? scaled(240.0f) : scaled(220.0f);

        // Chart height = remaining height minus the lower row, min scaled(180), max scaled(360)
        const float remainingForChart = availH - kpiStripH - lowerRowH - scaled(28.0f);
        const float chartHostH = std::clamp(remainingForChart, scaled(180.0f), scaled(360.0f));

        renderKpiStrip();
        ImGui::Dummy(ImVec2(0, scaled(8.0f)));

        // Bandwidth chart — minimal axes, filled total, TCP/UDP overlay lines.
        ImGui::PushStyleColor(ImGuiCol_ChildBg, kBgSurface);
        ImGui::PushStyleColor(ImGuiCol_Border, kBorderSoft);
        ImGui::PushStyleVar(ImGuiStyleVar_ChildRounding, 10.0f);
        ImGui::PushStyleVar(ImGuiStyleVar_ChildBorderSize, 1.0f);
        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(scaled(18.0f), scaled(16.0f)));

        if (ImGui::BeginChild("##bandwidthHost", ImVec2(0, chartHostH), true,
                ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse)) {
            ImGui::TextColored(kText3, "BANDWIDTH");
            ImGui::SameLine();
            ImGui::TextColored(kText3, " — last 60 seconds");

            const std::string currentLabel = formatFloat(m_currentMbps, 2) + " MB/s";
            const float labelWidth = ImGui::CalcTextSize(currentLabel.c_str()).x;
            ImGui::SameLine(ImGui::GetContentRegionAvail().x - labelWidth + ImGui::GetCursorPosX() - ImGui::GetStyle().ItemSpacing.x);
            ImGui::TextColored(kText1, "%s", currentLabel.c_str());

            ImGui::Dummy(ImVec2(0, 4));

            if (ImPlot::BeginPlot("##bandwidth", ImVec2(-1, -1),
                    ImPlotFlags_NoTitle | ImPlotFlags_NoMouseText |
                    ImPlotFlags_NoBoxSelect | ImPlotFlags_NoFrame)) {
                ImPlot::SetupAxes(nullptr, nullptr,
                    ImPlotAxisFlags_NoLabel | ImPlotAxisFlags_NoTickLabels | ImPlotAxisFlags_NoTickMarks | ImPlotAxisFlags_AutoFit,
                    ImPlotAxisFlags_NoLabel | ImPlotAxisFlags_NoTickMarks | ImPlotAxisFlags_AutoFit);
                ImPlot::SetupAxisLimits(ImAxis_X1, glfwGetTime() - 60.0, glfwGetTime(), ImGuiCond_Always);
                ImPlot::SetupLegend(ImPlotLocation_NorthEast, ImPlotLegendFlags_NoButtons);

                linearizeBuffer(m_bandwidthData, m_scratchTime, m_scratchData);
                if (!m_scratchData.empty()) {
                    ImPlot::PlotShaded("Total",
                        m_scratchTime.data(), m_scratchData.data(),
                        static_cast<int>(m_scratchData.size()), 0.0,
                        ImPlotSpec(ImPlotProp_FillColor, kAccent,
                                   ImPlotProp_FillAlpha, 0.18f));
                    ImPlot::PlotLine("Total",
                        m_scratchTime.data(), m_scratchData.data(),
                        static_cast<int>(m_scratchData.size()),
                        ImPlotSpec(ImPlotProp_LineColor, kAccent,
                                   ImPlotProp_LineWeight, 1.75f));
                }
                linearizeBuffer(m_tcpBandwidth, m_scratchTime, m_scratchData);
                if (!m_scratchData.empty()) {
                    ImPlot::PlotLine("TCP",
                        m_scratchTime.data(), m_scratchData.data(),
                        static_cast<int>(m_scratchData.size()),
                        ImPlotSpec(ImPlotProp_LineColor, protocolColor("TCP"),
                                   ImPlotProp_LineWeight, 1.25f));
                }
                linearizeBuffer(m_udpBandwidth, m_scratchTime, m_scratchData);
                if (!m_scratchData.empty()) {
                    ImPlot::PlotLine("UDP",
                        m_scratchTime.data(), m_scratchData.data(),
                        static_cast<int>(m_scratchData.size()),
                        ImPlotSpec(ImPlotProp_LineColor, protocolColor("UDP"),
                                   ImPlotProp_LineWeight, 1.25f));
                }
                ImPlot::EndPlot();
            }
        }
        ImGui::EndChild();
        ImGui::PopStyleVar(3);
        ImGui::PopStyleColor(2);

        ImGui::Dummy(ImVec2(0, scaled(8.0f)));

        // Lower row: Top Services | Name resolution summary | Top 8 flows
        const float cardSpacing = scaled(12.0f);
        const float cardW = wideLower ? ((availW - cardSpacing * 2.0f) / 3.0f) : availW;
        const float cardH = wideLower ? lowerRowH : scaled(220.0f);

        ImGui::PushStyleColor(ImGuiCol_ChildBg, kBgSurface);
        ImGui::PushStyleColor(ImGuiCol_Border, kBorderSoft);
        ImGui::PushStyleVar(ImGuiStyleVar_ChildRounding, 10.0f);
        ImGui::PushStyleVar(ImGuiStyleVar_ChildBorderSize, 1.0f);
        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(scaled(16.0f), scaled(14.0f)));

        // --- Card 1: Top Services ---
        if (ImGui::BeginChild("##topServicesCard", ImVec2(cardW, cardH), true)) {
            ImGui::TextColored(kText3, "TOP SERVICES");
            ImGui::Dummy(ImVec2(0, scaled(4.0f)));

            if (m_appCounts.empty()) {
                ImGui::TextColored(kText3, "Identified services will appear here once traffic is observed.");
            } else {
                std::vector<std::pair<std::string, int>> sorted(m_appCounts.begin(), m_appCounts.end());
                std::sort(sorted.begin(), sorted.end(),
                    [](const auto& a, const auto& b){ return a.second > b.second; });
                if (sorted.size() > 6) sorted.resize(6);

                const int maxCount = sorted.front().second;
                float maxNameW = 0.0f;
                float maxCountW = 0.0f;
                for (const auto& [name, count] : sorted) {
                    maxNameW = std::max(maxNameW, ImGui::CalcTextSize(name.c_str()).x);
                    maxCountW = std::max(maxCountW, ImGui::CalcTextSize(std::to_string(count).c_str()).x);
                }
                const float maxAllowedName = ImGui::GetContentRegionAvail().x * 0.38f;
                const float nameCol = std::min(maxNameW + scaled(16.0f), maxAllowedName);
                const float countCol = maxCountW + scaled(8.0f);
                const float pctCol = scaled(45.0f);

                if (ImGui::BeginTable("##topServicesTable", 4, ImGuiTableFlags_NoBordersInBody)) {
                    ImGui::TableSetupColumn("Name", ImGuiTableColumnFlags_WidthFixed, nameCol);
                    ImGui::TableSetupColumn("Bar", ImGuiTableColumnFlags_WidthStretch);
                    ImGui::TableSetupColumn("Count", ImGuiTableColumnFlags_WidthFixed, countCol);
                    ImGui::TableSetupColumn("Pct", ImGuiTableColumnFlags_WidthFixed, pctCol);

                    for (const auto& [name, count] : sorted) {
                        const float fraction = maxCount == 0
                            ? 0.0f
                            : static_cast<float>(count) / static_cast<float>(maxCount);
                        const float share = m_totalPackets == 0
                            ? 0.0f
                            : static_cast<float>(count) / static_cast<float>(m_totalPackets);

                        ImGui::TableNextRow();

                        ImGui::TableSetColumnIndex(0);
                        drawDot(serviceColor(name));
                        ImGui::SameLine();
                        ellipsisCell(name.c_str(), kText1, nameCol - scaled(16.0f));

                        ImGui::TableSetColumnIndex(1);
                        const ImVec2 barP = ImGui::GetCursorScreenPos();
                        const float barW = std::max(scaled(10.0f), ImGui::GetContentRegionAvail().x);
                        const float barH = scaled(6.0f);
                        const float trackY = barP.y + ImGui::GetTextLineHeight() * 0.5f - barH * 0.5f;
                        ImDrawList* dl = ImGui::GetWindowDrawList();
                        dl->AddRectFilled(
                            ImVec2(barP.x, trackY),
                            ImVec2(barP.x + barW, trackY + barH),
                            ImGui::GetColorU32(kBgInput), barH * 0.5f);
                        drawGradientRectH(dl,
                            ImVec2(barP.x, trackY),
                            ImVec2(barP.x + barW * fraction, trackY + barH),
                            1.0f, 0.0f, fraction);

                        ImGui::TableSetColumnIndex(2);
                        ImGui::TextColored(kText1, "%d", count);

                        ImGui::TableSetColumnIndex(3);
                        ImGui::TextColored(kText3, "%.1f%%", share * 100.0f);
                    }
                    ImGui::EndTable();
                }
            }
        }
        ImGui::EndChild();

        if (wideLower) {
            ImGui::SameLine(0.0f, cardSpacing);
        } else {
            ImGui::Dummy(ImVec2(0, cardSpacing));
        }

        // --- Card 2: Name resolution summary ---
        if (ImGui::BeginChild("##nameResolutionCard", ImVec2(cardW, cardH), true)) {
            ImGui::TextColored(kText3, "NAME RESOLUTION");
            ImGui::Dummy(ImVec2(0, scaled(6.0f)));

            const uint64_t plaintextDns = m_session.plaintextDnsResponses();
            const uint64_t encryptedDns = m_session.encryptedDnsPackets();

            if (plaintextDns == 0 && encryptedDns == 0) {
                ImGui::TextColored(kText3, "No DNS observed yet.");
            } else {
                const char* l1 = "Plaintext DNS responses";
                const char* l2 = "Encrypted DNS sightings";
                const char* l3 = "Encrypted Client Hello";
                const float labelCol = std::max({
                    ImGui::CalcTextSize(l1).x,
                    ImGui::CalcTextSize(l2).x,
                    ImGui::CalcTextSize(l3).x
                }) + scaled(20.0f);

                if (ImGui::BeginTable("##nameResolutionTable", 2, ImGuiTableFlags_NoBordersInBody)) {
                    ImGui::TableSetupColumn("Label", ImGuiTableColumnFlags_WidthFixed, labelCol);
                    ImGui::TableSetupColumn("Value", ImGuiTableColumnFlags_WidthStretch);

                    ImGui::TableNextRow();
                    ImGui::TableSetColumnIndex(0);
                    ImGui::TextColored(kText2, "%s", l1);
                    ImGui::TableSetColumnIndex(1);
                    ImGui::TextColored(kText1, "%s", formatCount(plaintextDns).c_str());

                    ImGui::TableNextRow();
                    ImGui::TableSetColumnIndex(0);
                    ImGui::TextColored(kText2, "%s", l2);
                    ImGui::TableSetColumnIndex(1);
                    ImGui::TextColored(encryptedDns > 0 ? kWarning : kText1,
                        "%s", formatCount(encryptedDns).c_str());

                    ImGui::TableNextRow();
                    ImGui::TableSetColumnIndex(0);
                    ImGui::TextColored(kText2, "%s", l3);
                    ImGui::TableSetColumnIndex(1);
                    if (m_session.echAdvertised()) {
                        ImGui::TextColored(kWarning, "advertised");
                        if (ImGui::IsItemHovered(ImGuiHoveredFlags_ForTooltip)) {
                            ImGui::SetTooltip(
                                "A DNS HTTPS record published an ECH config.\n"
                                "Clients honouring it encrypt the SNI, so those\n"
                                "connections show an IP instead of a hostname.");
                        }
                    } else {
                        ImGui::TextColored(kText1, "not seen");
                    }
                    ImGui::EndTable();
                }
            }
        }
        ImGui::EndChild();

        if (wideLower) {
            ImGui::SameLine(0.0f, cardSpacing);
        } else {
            ImGui::Dummy(ImVec2(0, cardSpacing));
        }

        // --- Card 3: Top 8 Flows ---
        if (ImGui::BeginChild("##topFlowsCard", ImVec2(cardW, cardH), true)) {
            ImGui::TextColored(kText3, "TOP FLOWS");
            const char* openBtnText = "Open Flows >";
            const float btnW = ImGui::CalcTextSize(openBtnText).x + scaled(16.0f);
            ImGui::SameLine(std::max(0.0f, ImGui::GetContentRegionAvail().x - btnW + ImGui::GetCursorPosX() - ImGui::GetStyle().ItemSpacing.x));
            if (ImGui::SmallButton(openBtnText)) {
                m_workspace = Workspace::Flows;
            }
            if (ImGui::IsItemHovered()) {
                ImGui::SetTooltip("Switch to the Flows workspace");
            }
            ImGui::Dummy(ImVec2(0, scaled(4.0f)));

            refreshFlowsCache();
            if (m_flowsCache.empty()) {
                ImGui::TextColored(kText3, "Active conversations will appear here once traffic is observed.");
            } else {
                std::vector<const core::Flow*> topFlows;
                topFlows.reserve(m_flowsCache.size());
                for (const auto& flow : m_flowsCache) topFlows.push_back(&flow);
                std::sort(topFlows.begin(), topFlows.end(), [](const core::Flow* a, const core::Flow* b) {
                    return (a->bytesUp + a->bytesDown) > (b->bytesUp + b->bytesDown);
                });
                if (topFlows.size() > 8) topFlows.resize(8);

                if (ImGui::BeginTable("##topFlowsTable", 3, ImGuiTableFlags_NoBordersInBody)) {
                    ImGui::TableSetupColumn("Host", ImGuiTableColumnFlags_WidthStretch);
                    ImGui::TableSetupColumn("Bytes", ImGuiTableColumnFlags_WidthFixed, scaled(65.0f));
                    ImGui::TableSetupColumn("Rate", ImGuiTableColumnFlags_WidthFixed, scaled(75.0f));

                    for (size_t i = 0; i < topFlows.size(); ++i) {
                        const auto* flow = topFlows[i];
                        const std::string& host = flow->hostname.empty() ? flow->key.dstIP : flow->hostname;
                        const uint64_t totalBytes = flow->bytesUp + flow->bytesDown;
                        const bool selected = m_selectedFlow && *m_selectedFlow == flow->key;

                        ImGui::PushID(static_cast<int>(i));
                        ImGui::TableNextRow();

                        ImGui::TableSetColumnIndex(0);
                        const ImVec2 rowStart = ImGui::GetCursorPos();
                        if (ImGui::Selectable("##selectTopFlow", selected,
                                ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowOverlap)) {
                            if (selected) {
                                m_selectedFlow.reset();
                                m_inspectorSubject = InspectorSubject::None;
                                m_drawerExplicitlyOpened = false;
                            } else {
                                m_selectedFlow = flow->key;
                                m_inspectorSubject = InspectorSubject::Flow;
                                m_inspectorOpen = true;
                            }
                        }
                        if (ImGui::IsItemHovered(ImGuiHoveredFlags_ForTooltip)) {
                            ImGui::SetTooltip("%s\n%s -> %s:%u\nClick to inspect flow",
                                host.c_str(), flow->key.srcIP.c_str(), flow->key.dstIP.c_str(), flow->key.dstPort);
                        }
                        ImGui::SetCursorPos(rowStart);
                        drawDot(serviceColor(flow->service));
                        ImGui::SameLine();
                        ellipsisCell(host.c_str(), kText1);

                        ImGui::TableSetColumnIndex(1);
                        ImGui::TextColored(kText2, "%s", formatBytes(totalBytes).c_str());

                        ImGui::TableSetColumnIndex(2);
                        const std::string rate = formatBytes(static_cast<uint64_t>(flow->rateBytesPerSecond)) + "/s";
                        ImGui::TextColored(kText3, "%s", rate.c_str());

                        ImGui::PopID();
                    }
                    ImGui::EndTable();
                }
            }
        }
        ImGui::EndChild();

        ImGui::PopStyleVar(3);
        ImGui::PopStyleColor(2);
    }

} // namespace ui
