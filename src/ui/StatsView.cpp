#include "ui/GuiLayer.hpp"
#include "ui/GuiTheme.hpp"
#include "ui/UiWidgets.hpp"
#include "core/FlowAggregator.hpp"
#include "imgui.h"

#include <algorithm>
#include <string>
#include <unordered_map>
#include <vector>

namespace ui {

    namespace {

        // Label + count + thin share bar, with dynamic column widths.
        void shareRow(const std::string& name, const ImVec4& dotColor,
                      const std::string& valueText, float fraction, const std::string& shareText,
                      float nameCol, float valueCol, float pctCol,
                      const char* tooltipExtra = nullptr) {
            drawDot(dotColor);
            ImGui::SameLine();
            ellipsisCell(name.c_str(), kText1, std::max(10.0f, nameCol - 16.0f), tooltipExtra);
            ImGui::SameLine(nameCol);

            const ImVec2 barP = ImGui::GetCursorScreenPos();
            const float barW = std::max(10.0f,
                ImGui::GetContentRegionAvail().x - valueCol - pctCol);
            const float barH = 6.0f;
            const float trackY = barP.y + ImGui::GetTextLineHeight() * 0.5f - barH * 0.5f;
            ImDrawList* dl = ImGui::GetWindowDrawList();
            dl->AddRectFilled(
                ImVec2(barP.x, trackY),
                ImVec2(barP.x + barW, trackY + barH),
                ImGui::GetColorU32(kBgInput), barH * 0.5f);
            dl->AddRectFilled(
                ImVec2(barP.x, trackY),
                ImVec2(barP.x + barW * std::clamp(fraction, 0.0f, 1.0f), trackY + barH),
                ImGui::GetColorU32(kAccent), barH * 0.5f);
            ImGui::Dummy(ImVec2(barW, ImGui::GetTextLineHeight()));

            ImGui::SameLine();
            ImGui::TextColored(kText1, "%s", valueText.c_str());
            ImGui::SameLine(ImGui::GetContentRegionAvail().x + ImGui::GetCursorPosX() - pctCol);
            ImGui::TextColored(kText3, "%s", shareText.c_str());
        }

    }

    void GuiLayer::renderStatsView() {
        ImGui::PushStyleColor(ImGuiCol_ChildBg, kBgSurface);
        ImGui::PushStyleColor(ImGuiCol_Border, kBorderSoft);
        ImGui::PushStyleVar(ImGuiStyleVar_ChildRounding, 10.0f);
        ImGui::PushStyleVar(ImGuiStyleVar_ChildBorderSize, 1.0f);
        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(scaled(18.0f), scaled(16.0f)));

        const float availW = ImGui::GetContentRegionAvail().x;
        const bool twoCols = availW >= scaled(900.0f);
        const float spacing = scaled(12.0f);
        const float colW = twoCols ? ((availW - spacing) * 0.5f) : availW;
        const float child1H = twoCols ? 0.0f : scaled(400.0f);
        const float child2H = twoCols ? 0.0f : scaled(460.0f);

        // --- Protocol breakdown -------------------------------------------
        if (ImGui::BeginChild("##protocolStats", ImVec2(colW, child1H), true)) {
            // How hostnames are being resolved decides how much of the rest of
            // this view can be labelled at all, so it goes first.
            ImGui::TextColored(kText3, "NAME RESOLUTION");
            ImGui::Dummy(ImVec2(0, scaled(4.0f)));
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

                if (ImGui::BeginTable("##statsNameResolutionTable", 2, ImGuiTableFlags_NoBordersInBody)) {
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

            ImGui::Dummy(ImVec2(0, scaled(10.0f)));
            ImGui::Separator();
            ImGui::Dummy(ImVec2(0, scaled(6.0f)));

            ImGui::TextColored(kText3, "PROTOCOLS");
            ImGui::Dummy(ImVec2(0, scaled(6.0f)));

            if (m_protocolCounts.empty()) {
                ImGui::TextColored(kText3, "Protocol distribution will appear here once traffic is observed.");
            } else {
                std::vector<std::pair<std::string, uint64_t>> sorted(
                    m_protocolCounts.begin(), m_protocolCounts.end());
                std::sort(sorted.begin(), sorted.end(),
                    [](const auto& a, const auto& b) { return a.second > b.second; });

                const uint64_t maxCount = sorted.front().second;
                float maxNameW = 0.0f;
                float maxValueW = 0.0f;

                struct ProtoItem {
                    std::string name;
                    std::string valueText;
                    float fraction;
                    std::string shareText;
                };
                std::vector<ProtoItem> items;
                items.reserve(sorted.size());

                for (const auto& [name, count] : sorted) {
                    const float fraction = maxCount == 0
                        ? 0.0f
                        : static_cast<float>(count) / static_cast<float>(maxCount);
                    const float share = m_totalPackets == 0
                        ? 0.0f
                        : static_cast<float>(count) / static_cast<float>(m_totalPackets);
                    const uint64_t bytes = m_protocolBytes.contains(name)
                        ? m_protocolBytes.at(name) : 0;
                    const std::string valueText = formatCount(count) + "  " + formatBytes(bytes);
                    const std::string shareText = formatFloat(share * 100.0f, 1) + "%";

                    maxNameW = std::max(maxNameW, ImGui::CalcTextSize(name.c_str()).x);
                    maxValueW = std::max(maxValueW, ImGui::CalcTextSize(valueText.c_str()).x);
                    items.push_back({ name, valueText, fraction, shareText });
                }

                const float maxAllowedName = ImGui::GetContentRegionAvail().x * 0.40f;
                const float nameCol = std::min(maxNameW + scaled(16.0f), maxAllowedName);
                const float valueCol = maxValueW + scaled(8.0f);
                const float pctCol = scaled(50.0f);

                for (const auto& it : items) {
                    shareRow(it.name, protocolColor(it.name),
                        it.valueText, it.fraction, it.shareText,
                        nameCol, valueCol, pctCol);
                }
            }
        }
        ImGui::EndChild();

        if (twoCols) {
            ImGui::SameLine(0.0f, spacing);
        } else {
            ImGui::Dummy(ImVec2(0.0f, spacing));
        }

        // --- Top talkers ----------------------------------------------------
        if (ImGui::BeginChild("##topTalkers", ImVec2(colW, child2H), true)) {
            ImGui::TextColored(kText3, "TOP TALKERS");
            ImGui::SameLine();
            ImGui::TextColored(kText3, " — by bytes, per remote host");
            ImGui::Dummy(ImVec2(0, scaled(6.0f)));

            struct Talker {
                std::string host;
                uint64_t bytes = 0;
                uint64_t packets = 0;
                int flows = 0;
            };
            // Reuses the flow snapshot cached by refreshFlowsCache (0.5s
            // cadence) instead of taking a second full snapshot every frame.
            refreshFlowsCache();
            std::unordered_map<std::string, Talker> byHost;
            uint64_t totalBytes = 0;
            for (const auto& flow : m_flowsCache) {
                const std::string& host = flow.hostname.empty() ? flow.key.dstIP : flow.hostname;
                Talker& talker = byHost[host];
                talker.host = host;
                talker.bytes += flow.bytesUp + flow.bytesDown;
                talker.packets += flow.packets;
                talker.flows += 1;
                totalBytes += flow.bytesUp + flow.bytesDown;
            }

            if (byHost.empty()) {
                ImGui::TextColored(kText3, "Remote hosts will appear here once flows are observed.");
            } else {
                std::vector<Talker> talkers;
                talkers.reserve(byHost.size());
                for (auto& [_, talker] : byHost) talkers.push_back(std::move(talker));
                std::sort(talkers.begin(), talkers.end(),
                    [](const Talker& a, const Talker& b) { return a.bytes > b.bytes; });
                if (talkers.size() > 15) talkers.resize(15);

                const uint64_t maxBytes = talkers.front().bytes;
                float maxNameW = 0.0f;
                float maxValueW = 0.0f;

                struct TalkerItem {
                    std::string host;
                    std::string valueText;
                    float fraction;
                    std::string shareText;
                    std::string tooltip;
                };
                std::vector<TalkerItem> items;
                items.reserve(talkers.size());

                for (const auto& talker : talkers) {
                    const float fraction = maxBytes == 0
                        ? 0.0f
                        : static_cast<float>(talker.bytes) / static_cast<float>(maxBytes);
                    const float share = totalBytes == 0
                        ? 0.0f
                        : static_cast<float>(talker.bytes) / static_cast<float>(totalBytes);
                    const std::string valueText = formatBytes(talker.bytes) + "  (" + std::to_string(talker.flows) + " flows)";
                    const std::string shareText = formatFloat(share * 100.0f, 1) + "%";
                    const std::string tooltip = talker.host + "\n" + formatBytes(talker.bytes) +
                        " in " + std::to_string(talker.flows) + " flow(s), " +
                        formatCount(talker.packets) + " packets";

                    maxNameW = std::max(maxNameW, ImGui::CalcTextSize(talker.host.c_str()).x);
                    maxValueW = std::max(maxValueW, ImGui::CalcTextSize(valueText.c_str()).x);
                    items.push_back({ talker.host, valueText, fraction, shareText, tooltip });
                }

                const float maxAllowedName = ImGui::GetContentRegionAvail().x * 0.40f;
                const float nameCol = std::min(maxNameW + scaled(16.0f), maxAllowedName);
                const float valueCol = maxValueW + scaled(8.0f);
                const float pctCol = scaled(50.0f);

                for (const auto& it : items) {
                    shareRow(it.host, serviceColor(it.host),
                        it.valueText, it.fraction, it.shareText,
                        nameCol, valueCol, pctCol, it.tooltip.c_str());
                }
            }
        }
        ImGui::EndChild();

        ImGui::PopStyleVar(3);
        ImGui::PopStyleColor(2);
    }

} // namespace ui
