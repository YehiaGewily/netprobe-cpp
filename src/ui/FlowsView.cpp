#include "ui/GuiLayer.hpp"
#include "ui/GuiTheme.hpp"
#include "ui/UiWidgets.hpp"
#include "core/FlowAggregator.hpp"
#include "core/FlowExporter.hpp"
#include "core/GeoIPResolver.hpp"
#include "imgui.h"
#include "imgui_internal.h"
#include "implot.h"
#include <GLFW/glfw3.h>

#include <algorithm>
#include <cctype>
#include <fstream>
#include <string>
#include <tuple>
#include <unordered_map>
#include <vector>

namespace ui {

    namespace {

        using core::organizationLabel;

        bool containsCI(const std::string& haystack, const std::string& needleLower) {
            if (needleLower.empty()) return true;
            if (haystack.size() < needleLower.size()) return false;
            for (size_t i = 0; i + needleLower.size() <= haystack.size(); ++i) {
                bool match = true;
                for (size_t j = 0; j < needleLower.size(); ++j) {
                    if (static_cast<char>(std::tolower(static_cast<unsigned char>(haystack[i + j]))) != needleLower[j]) {
                        match = false;
                        break;
                    }
                }
                if (match) return true;
            }
            return false;
        }

        uint64_t retransmissionsOf(const core::Flow& flow) {
            return flow.retransmissionsUp + flow.retransmissionsDown;
        }

        uint64_t outOfOrderOf(const core::Flow& flow) {
            return flow.outOfOrderUp + flow.outOfOrderDown;
        }

        // Retransmissions as a share of the flow's packets. A rate reads
        // better than a raw count: 20 retransmits out of 50 packets is a
        // broken connection, out of 500,000 it is noise.
        //
        // Reordering is deliberately kept out of this number. The two have
        // different causes — loss versus multipath or queueing — and merging
        // them produces a figure that cannot be acted on. Out-of-order counts
        // live in the tooltip and the detail pane.
        double retransmissionRateOf(const core::Flow& flow) {
            if (flow.packets == 0) return 0.0;
            return 100.0 * static_cast<double>(retransmissionsOf(flow))
                / static_cast<double>(flow.packets);
        }

    }

    bool GuiLayer::exportFlowsCsv(const std::string& path, std::string& error) {
        return core::FlowExporter::writeCsv(m_session.flows(currentUnixTimeMicroseconds()),
            path, error, &m_geoIPResolver);
    }

    bool GuiLayer::flowMatchesFilter(const core::Flow& flow, const core::GeoIPInfo& geo,
                                     const std::string& needleLower) const {
        if (needleLower.empty()) return true;
        if (containsCI(flow.hostname, needleLower)) return true;
        if (containsCI(flow.key.dstIP, needleLower)) return true;
        if (containsCI(flow.key.srcIP, needleLower)) return true;
        if (containsCI(flow.service, needleLower)) return true;
        if (containsCI(flow.process, needleLower)) return true;
        if (containsCI(flow.key.protocol, needleLower)) return true;
        if (containsCI(organizationLabel(geo), needleLower)) return true;
        if (containsCI(geo.country, needleLower)) return true;
        if (flow.key.dstPort != 0 && containsCI(std::to_string(flow.key.dstPort), needleLower)) return true;
        if (flow.key.srcPort != 0 && containsCI(std::to_string(flow.key.srcPort), needleLower)) return true;
        return false;
    }

    // Refresh the shared flow snapshot on a 0.5s cadence. Copying every flow,
    // resolving GeoIP, and sorting were previously done per frame in both the
    // Flows and Statistics views; at high flow counts that dominated the frame.
    void GuiLayer::refreshFlowsCache() {
        const double now = glfwGetTime();
        if (m_lastFlowsRefresh >= 0.0 && now - m_lastFlowsRefresh < 0.5) return;
        m_lastFlowsRefresh = now;

        m_flowsCache = m_session.flows(currentUnixTimeMicroseconds());
        m_activeFlowCount = m_flowsCache.size();
        m_flowsCacheVersion++;

        // The geo cache persists across refreshes so each destination IP is
        // resolved once; keep it from growing without bound on long captures.
        if (m_flowGeoCache.size() > 8192) m_flowGeoCache.clear();
        m_maxFlowBytes = 0;
        for (const auto& flow : m_flowsCache) {
            if (!m_flowGeoCache.contains(flow.key.dstIP)) {
                m_flowGeoCache.emplace(flow.key.dstIP, m_geoIPResolver.lookup(flow.key.dstIP));
            }
            m_maxFlowBytes = std::max<uint64_t>(m_maxFlowBytes, flow.bytesUp + flow.bytesDown);
        }
        m_flowSortDirty = true;
    }

    void GuiLayer::sortFlowsCache() {
        m_flowSortDirty = false;
        static const core::GeoIPInfo kNoGeo{};
        const auto geoFor = [this](const std::string& ip) -> const core::GeoIPInfo& {
            const auto it = m_flowGeoCache.find(ip);
            return it == m_flowGeoCache.end() ? kNoGeo : it->second;
        };
        const auto compareFlows = [this, &geoFor](const core::Flow& left, const core::Flow& right) {
            const std::string& leftHost = left.hostname.empty() ? left.key.dstIP : left.hostname;
            const std::string& rightHost = right.hostname.empty() ? right.key.dstIP : right.hostname;
            const auto& leftGeo = geoFor(left.key.dstIP);
            const auto& rightGeo = geoFor(right.key.dstIP);
            const std::string leftCountry = leftGeo.country.empty() ? "-" : leftGeo.country;
            const std::string rightCountry = rightGeo.country.empty() ? "-" : rightGeo.country;
            const std::string leftOrganization = organizationLabel(leftGeo);
            const std::string rightOrganization = organizationLabel(rightGeo);
            const uint64_t leftBytes = left.bytesUp + left.bytesDown;
            const uint64_t rightBytes = right.bytesUp + right.bytesDown;

            int comparison = 0;
            switch (m_flowSortColumn) {
            case 0: comparison = leftHost.compare(rightHost); break;
            case 1: comparison = leftCountry.compare(rightCountry); break;
            case 2: comparison = leftOrganization.compare(rightOrganization); break;
            case 3: comparison = left.service.compare(right.service); break;
            case 4: comparison = std::tie(left.key.protocol, left.key.dstPort) < std::tie(right.key.protocol, right.key.dstPort) ? -1
                : std::tie(right.key.protocol, right.key.dstPort) < std::tie(left.key.protocol, left.key.dstPort) ? 1 : 0; break;
            case 5: comparison = left.packets < right.packets ? -1 : left.packets > right.packets ? 1 : 0; break;
            case 6: comparison = leftBytes < rightBytes ? -1 : leftBytes > rightBytes ? 1 : 0; break;
            case 7: comparison = left.rateBytesPerSecond < right.rateBytesPerSecond ? -1
                : left.rateBytesPerSecond > right.rateBytesPerSecond ? 1 : 0; break;
            case 8: {
                // Unknown RTT (0) sorts to the bottom regardless of direction
                // so flows with measurements always cluster at the top.
                const int64_t lr = left.initialRttMicroseconds == 0 ? INT64_MAX : left.initialRttMicroseconds;
                const int64_t rr = right.initialRttMicroseconds == 0 ? INT64_MAX : right.initialRttMicroseconds;
                comparison = lr < rr ? -1 : lr > rr ? 1 : 0;
                break;
            }
            case 9: {
                const double leftRate = retransmissionRateOf(left);
                const double rightRate = retransmissionRateOf(right);
                comparison = leftRate < rightRate ? -1 : leftRate > rightRate ? 1 : 0;
                break;
            }
            case 10: comparison = (left.lastSeen - left.firstSeen) < (right.lastSeen - right.firstSeen) ? -1
                : (left.lastSeen - left.firstSeen) > (right.lastSeen - right.firstSeen) ? 1 : 0; break;
            case 11: comparison = left.process.compare(right.process); break;
            default: break;
            }
            if (comparison == 0) comparison = leftHost.compare(rightHost);
            return m_flowSortAscending ? comparison < 0 : comparison > 0;
        };
        std::sort(m_flowsCache.begin(), m_flowsCache.end(), compareFlows);
        m_flowsCacheVersion++;
    }

    void GuiLayer::renderFlowsTable() {
        refreshFlowsCache();
        static const core::GeoIPInfo kNoGeo{};
        const auto geoFor = [this](const std::string& ip) -> const core::GeoIPInfo& {
            const auto it = m_flowGeoCache.find(ip);
            return it == m_flowGeoCache.end() ? kNoGeo : it->second;
        };

        if (m_resetFlowsTableSettings) {
            if (auto* table = ImGui::TableFindByID(ImGui::GetID("FlowsTable"))) {
                ImGui::TableResetSettings(table);
            }
            m_resetFlowsTableSettings = false;
        }

        // Toolbar: search filter, fit columns button, density toggle, flow count
        ImGui::SetNextItemWidth(scaled(220.0f));
        ImGui::InputTextWithHint("##flowsFilter", "Search flows...", m_flowsFilter, sizeof(m_flowsFilter));
        ImGui::SetItemTooltip("Filter flows by host, org, country, service, process, IP, port, or protocol.");
        if (m_flowsFilter[0] != '\0') {
            ImGui::SameLine(0.0f, 4.0f);
            if (ImGui::SmallButton("x##clearFlowsFilter")) {
                m_flowsFilter[0] = '\0';
            }
        }

        ImGui::SameLine();
        if (ImGui::Button("Fit columns##flows")) {
            if (auto* table = ImGui::TableFindByID(ImGui::GetID("FlowsTable"))) {
                ImGui::TableSetColumnWidthAutoAll(table);
            }
        }
        ImGui::SetItemTooltip("Auto-fit all column widths to content");

        ImGui::SameLine();
        if (ImGui::Checkbox("Compact", &m_flowsCompact)) {
            saveSettings();
        }
        ImGui::SetItemTooltip("Compact row padding");

        const bool flowsFilterActive = m_flowsFilter[0] != '\0';
        if (flowsFilterActive) {
            std::string signature{m_flowsFilter};
            signature += "|" + std::to_string(m_flowsCache.size()) + "|" + std::to_string(m_flowsCacheVersion);
            if (m_flowsFilterSignature != signature) {
                m_flowsFilterSignature = std::move(signature);
                std::string needle{m_flowsFilter};
                for (char& c : needle) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));

                m_filteredFlowIndexes.clear();
                m_filteredFlowIndexes.reserve(m_flowsCache.size());
                for (size_t index = 0; index < m_flowsCache.size(); ++index) {
                    const auto& flow = m_flowsCache[index];
                    const auto& geo = geoFor(flow.key.dstIP);
                    if (flowMatchesFilter(flow, geo, needle)) {
                        m_filteredFlowIndexes.push_back(index);
                    }
                }
            }
        }
        const int rowCount = flowsFilterActive
            ? static_cast<int>(m_filteredFlowIndexes.size())
            : static_cast<int>(m_flowsCache.size());

        ImGui::SameLine();
        if (flowsFilterActive) {
            ImGui::TextDisabled("%d / %zu flows", rowCount, m_flowsCache.size());
        } else {
            ImGui::TextDisabled("%zu flows", m_flowsCache.size());
        }
        ImGui::Spacing();

        constexpr ImGuiTableFlags tableFlags = ImGuiTableFlags_ScrollX
            | ImGuiTableFlags_ScrollY
            | ImGuiTableFlags_RowBg
            | ImGuiTableFlags_Borders
            | ImGuiTableFlags_Resizable
            | ImGuiTableFlags_Reorderable
            | ImGuiTableFlags_Hideable
            | ImGuiTableFlags_Sortable;

        ImGui::PushStyleVar(ImGuiStyleVar_CellPadding,
            m_flowsCompact ? ImVec2(scaled(6.0f), scaled(2.0f)) : ImVec2(scaled(8.0f), scaled(5.0f)));

        if (ImGui::BeginTable("FlowsTable", 12, tableFlags)) {
            ImGui::TableSetupScrollFreeze(1, 1);
            ImGui::TableSetupColumn("Host", ImGuiTableColumnFlags_WidthFixed, scaled(240.0f));
            ImGui::TableSetupColumn("Country", ImGuiTableColumnFlags_WidthFixed, scaled(70.0f));
            ImGui::TableSetupColumn("Org", ImGuiTableColumnFlags_WidthFixed, scaled(190.0f));
            ImGui::TableSetupColumn("Service", ImGuiTableColumnFlags_WidthFixed, scaled(110.0f));
            ImGui::TableSetupColumn("Proto", ImGuiTableColumnFlags_WidthFixed, scaled(95.0f));
            ImGui::TableSetupColumn("Pkts", ImGuiTableColumnFlags_WidthFixed, scaled(70.0f));
            ImGui::TableSetupColumn("Bytes", ImGuiTableColumnFlags_WidthFixed, scaled(95.0f));
            ImGui::TableSetupColumn("Rate", ImGuiTableColumnFlags_WidthFixed | ImGuiTableColumnFlags_DefaultSort | ImGuiTableColumnFlags_PreferSortDescending, scaled(95.0f));
            ImGui::TableSetupColumn("RTT", ImGuiTableColumnFlags_WidthFixed, scaled(85.0f));
            ImGui::TableSetupColumn("Retrans", ImGuiTableColumnFlags_WidthFixed | ImGuiTableColumnFlags_PreferSortDescending, scaled(80.0f));
            ImGui::TableSetupColumn("Dur", ImGuiTableColumnFlags_WidthFixed, scaled(75.0f));
            ImGui::TableSetupColumn("App", ImGuiTableColumnFlags_WidthFixed, scaled(150.0f));
            ImGui::TableHeadersRow();

            if (ImGuiTableSortSpecs* sortSpecs = ImGui::TableGetSortSpecs(); sortSpecs && sortSpecs->SpecsDirty) {
                m_flowSortColumn = sortSpecs->Specs[0].ColumnIndex;
                m_flowSortAscending = sortSpecs->Specs[0].SortDirection == ImGuiSortDirection_Ascending;
                sortSpecs->SpecsDirty = false;
                m_flowSortDirty = true;
            }
            if (m_flowSortDirty) sortFlowsCache();

            ImGuiListClipper clipper;
            clipper.Begin(rowCount);
            while (clipper.Step()) {
                for (int index = clipper.DisplayStart; index < clipper.DisplayEnd; ++index) {
                    const size_t flowIndex = flowsFilterActive
                        ? m_filteredFlowIndexes[static_cast<size_t>(index)]
                        : static_cast<size_t>(index);
                    const auto& flow = m_flowsCache[flowIndex];
                    const std::string& host = flow.hostname.empty() ? flow.key.dstIP : flow.hostname;
                    const auto& geoInfo = geoFor(flow.key.dstIP);
                    const std::string country = geoInfo.country.empty() ? "-" : geoInfo.country;
                    const std::string organization = organizationLabel(geoInfo);
                    const uint64_t totalBytes = flow.bytesUp + flow.bytesDown;
                    const bool selected = m_selectedFlow && *m_selectedFlow == flow.key;

                    ImGui::PushID(static_cast<int>(flowIndex));
                    ImGui::TableNextRow();
                    ImGui::TableSetColumnIndex(0);
                    const ImVec2 cellStartPos = ImGui::GetCursorPos();
                    const bool rowClicked = ImGui::Selectable("##selectFlow", selected,
                        ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowOverlap);
                    if (rowClicked) {
                        // Click toggles: selecting an already-selected flow clears it.
                        if (selected) {
                            m_selectedFlow.reset();
                            m_inspectorSubject = InspectorSubject::None;
                            m_drawerExplicitlyOpened = false;
                        } else {
                            m_selectedFlow = flow.key;
                            m_inspectorSubject = InspectorSubject::Flow;
                            m_inspectorOpen = true;
                        }
                    }
                    ImGui::SetCursorPos(cellStartPos);
                    ellipsisCell(host.c_str(), kText1);
                    if (ImGui::IsItemHovered(ImGuiHoveredFlags_ForTooltip)) {
                        ImGui::SetTooltip("%s\n%s -> %s:%u", host.c_str(),
                            flow.key.srcIP.c_str(), flow.key.dstIP.c_str(), flow.key.dstPort);
                    }
                    ImGui::TableSetColumnIndex(1);
                    ImGui::TextUnformatted(country.c_str());
                    ImGui::TableSetColumnIndex(2);
                    ellipsisCell(organization.c_str(), kText1);
                    ImGui::TableSetColumnIndex(3);
                    if (flow.service.empty()) {
                        ImGui::TextDisabled("--");
                    } else {
                        drawDot(serviceColor(flow.service));
                        ImGui::SameLine();
                        ellipsisCell(flow.service.c_str(), kText1);
                    }
                    ImGui::TableSetColumnIndex(4);
                    const std::string protocolAndPort = flow.key.protocol + ":" + std::to_string(flow.key.dstPort);
                    ImGui::TextColored(protocolColor(flow.key.protocol), "%s", protocolAndPort.c_str());
                    ImGui::TableSetColumnIndex(5);
                    ImGui::Text("%llu", static_cast<unsigned long long>(flow.packets));
                    ImGui::TableSetColumnIndex(6);
                    // Bytes cell: number + a thin background bar showing share of the heaviest flow.
                    {
                        const std::string bytes = formatBytes(totalBytes);
                        const ImVec2 cellMin = ImGui::GetCursorScreenPos();
                        const float cellW = std::max(0.0f, ImGui::GetContentRegionAvail().x);
                        const float barH = 3.0f;
                        const float fraction = m_maxFlowBytes == 0
                            ? 0.0f
                            : static_cast<float>(totalBytes) / static_cast<float>(m_maxFlowBytes);
                        ImDrawList* dl = ImGui::GetWindowDrawList();
                        const float trackY = cellMin.y + ImGui::GetTextLineHeight() + 2.0f;
                        if (cellW > 2.0f) {
                            dl->AddRectFilled(
                                ImVec2(cellMin.x, trackY),
                                ImVec2(cellMin.x + cellW, trackY + barH),
                                ImGui::GetColorU32(ImVec4(kAccent.x, kAccent.y, kAccent.z, 0.10f)),
                                barH * 0.5f);
                            dl->AddRectFilled(
                                ImVec2(cellMin.x, trackY),
                                ImVec2(cellMin.x + cellW * fraction, trackY + barH),
                                ImGui::GetColorU32(kAccent),
                                barH * 0.5f);
                        }
                        ImGui::TextUnformatted(bytes.c_str());
                    }
                    ImGui::TableSetColumnIndex(7);
                    const std::string rate = formatBytes(static_cast<uint64_t>(flow.rateBytesPerSecond)) + "/s";
                    ImGui::TextUnformatted(rate.c_str());
                    ImGui::TableSetColumnIndex(8);
                    if (flow.initialRttMicroseconds > 0) {
                        const double ms = static_cast<double>(flow.initialRttMicroseconds) / 1000.0;
                        // Color the RTT cell by latency: green <50ms, amber <200ms, red beyond.
                        const ImVec4& rttColor = ms < 50.0 ? kSuccess
                                              : ms < 200.0 ? kWarning : kDanger;
                        ImGui::TextColored(rttColor, "%.1f ms", ms);
                    } else {
                        ImGui::TextDisabled("--");
                    }
                    ImGui::TableSetColumnIndex(9);
                    if (flow.key.protocol != "TCP") {
                        // Only TCP carries the sequence numbers this is derived from.
                        ImGui::TextDisabled("--");
                    } else {
                        const uint64_t retransmissions = retransmissionsOf(flow);
                        const double rateVal = retransmissionRateOf(flow);
                        // A couple of percent is where a connection stops
                        // feeling fast, so that is where the colour turns.
                        const ImVec4& rateColor = rateVal < 2.0 ? kSuccess
                                                : rateVal < 5.0 ? kWarning : kDanger;
                        ImGui::TextColored(rateColor, "%.1f%%", rateVal);
                        if ((retransmissions > 0 || outOfOrderOf(flow) > 0)
                            && ImGui::IsItemHovered(ImGuiHoveredFlags_ForTooltip)) {
                            ImGui::SetTooltip(
                                "%llu retransmitted, %llu out of order, of %llu packets",
                                static_cast<unsigned long long>(retransmissions),
                                static_cast<unsigned long long>(outOfOrderOf(flow)),
                                static_cast<unsigned long long>(flow.packets));
                        }
                    }
                    ImGui::TableSetColumnIndex(10);
                    const std::string duration = formatDuration(flow.firstSeen, flow.lastSeen);
                    ImGui::TextUnformatted(duration.c_str());
                    ImGui::TableSetColumnIndex(11);
                    if (flow.process.empty()) {
                        ImGui::TextDisabled("--");
                    } else {
                        ellipsisCell(flow.process.c_str(), kText1);
                    }
                    ImGui::PopID();
                }
            }

            ImGui::EndTable();
        }
        ImGui::PopStyleVar();
    }

} // namespace ui

