#include "ui/GuiLayer.hpp"
#include "ui/GuiTheme.hpp"
#include "ui/UiWidgets.hpp"
#include "imgui.h"
#include "implot.h"
#include <GLFW/glfw3.h>

#include <algorithm>
#include <string>

namespace ui {

    void GuiLayer::renderPulseStrip() {
        const float stripH = ImGui::GetFrameHeight() + scaled(12.0f);
        ImGui::PushStyleColor(ImGuiCol_ChildBg, kBgSurface);
        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(scaled(14.0f), scaled(5.0f)));
        ImGui::PushStyleVar(ImGuiStyleVar_ChildBorderSize, 0.0f);

        if (ImGui::BeginChild("##pulseStrip", ImVec2(0, stripH), false,
                ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse)) {

            const float availW = ImGui::GetContentRegionAvail().x;
            const bool narrow = (availW < scaled(900.0f));

            // --- Left: Segmented workspace tabs -----------------------------
            const struct TabDef {
                Workspace ws;
                const char* name;
                uint64_t count;
                bool showCount;
                const char* shortcut;
            } tabs[] = {
                { Workspace::Overview,   "Overview",   0,                   false, "Ctrl+1" },
                { Workspace::Flows,      "Flows",      m_activeFlowCount,   true,  "Ctrl+2" },
                { Workspace::Packets,    "Packets",    m_totalPackets,      true,  "Ctrl+3" },
                { Workspace::Statistics, "Statistics", 0,                   false, "Ctrl+4" }
            };

            ImGui::PushStyleVar(ImGuiStyleVar_FrameRounding, scaled(6.0f));
            ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(scaled(13.0f), scaled(4.0f)));
            ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(scaled(6.0f), 0.0f));
            ImGui::PushStyleVar(ImGuiStyleVar_FrameBorderSize, 1.0f);

            for (const auto& tab : tabs) {
                const bool isActive = (m_workspace == tab.ws);
                std::string label = tab.name;
                if (tab.showCount) {
                    label += "  " + formatCount(tab.count);
                }

                if (isActive) {
                    // Active: rich accented pill with crisp cyan border & glow
                    ImGui::PushStyleColor(ImGuiCol_Button,
                        ImVec4(kAccent.x, kAccent.y, kAccent.z, kIsDarkTheme ? 0.16f : 0.12f));
                    ImGui::PushStyleColor(ImGuiCol_ButtonHovered,
                        ImVec4(kAccent.x, kAccent.y, kAccent.z, kIsDarkTheme ? 0.24f : 0.18f));
                    ImGui::PushStyleColor(ImGuiCol_ButtonActive,
                        ImVec4(kAccent.x, kAccent.y, kAccent.z, kIsDarkTheme ? 0.32f : 0.25f));
                    ImGui::PushStyleColor(ImGuiCol_Border, kAccent);
                    ImGui::PushStyleColor(ImGuiCol_Text, kAccent);
                } else {
                    // Inactive: visible pill button with subtle dark surface & clean border
                    ImGui::PushStyleColor(ImGuiCol_Button, kBgInput);
                    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, kBgHover);
                    ImGui::PushStyleColor(ImGuiCol_ButtonActive, kBgActive);
                    ImGui::PushStyleColor(ImGuiCol_Border, kBorder);
                    ImGui::PushStyleColor(ImGuiCol_Text, kText2);
                }

                if (ImGui::Button(label.c_str())) {
                    m_workspace = tab.ws;
                }
                if (ImGui::IsItemHovered()) {
                    ImGui::SetTooltip("%s workspace (%s)", tab.name, tab.shortcut);
                }

                ImGui::PopStyleColor(5);
                ImGui::SameLine();
            }

            ImGui::PopStyleVar(4); // FrameRounding, FramePadding, ItemSpacing, FrameBorderSize

            // Vertical divider between tabs and telemetry
            ImGui::SameLine(0.0f, scaled(10.0f));
            ImGui::AlignTextToFramePadding();
            ImGui::TextColored(kBorder, "|");
            ImGui::SameLine(0.0f, scaled(10.0f));
            ImGui::AlignTextToFramePadding();

            // --- Right: Key pulse numbers -----------------------------------
            // Packets
            ImGui::TextColored(kText1, "%s", formatCount(m_totalPackets).c_str());
            ImGui::SameLine(0.0f, scaled(3.0f));
            ImGui::TextColored(kText3, "pkts");
            ImGui::SameLine(0.0f, scaled(8.0f));
            ImGui::TextColored(kText3, "·");
            ImGui::SameLine(0.0f, scaled(8.0f));

            // Throughput MB/s
            ImGui::TextColored(kText1, "%s MB/s", formatFloat(m_currentMbps, 2).c_str());

            // Tiny 60s sparkline (hidden when narrow < scaled(900))
            if (!narrow) {
                ImGui::SameLine(0.0f, scaled(6.0f));
                const ImVec2 sparkSize(scaled(85.0f), scaled(16.0f));
                ImPlot::PushStyleVar(ImPlotStyleVar_PlotPadding, ImVec2(0, 0));
                if (ImPlot::BeginPlot("##pulseSparkline", sparkSize,
                        ImPlotFlags_NoTitle | ImPlotFlags_NoLegend | ImPlotFlags_NoMouseText |
                        ImPlotFlags_NoInputs | ImPlotFlags_NoBoxSelect | ImPlotFlags_NoFrame)) {
                    ImPlot::SetupAxes(nullptr, nullptr,
                        ImPlotAxisFlags_NoLabel | ImPlotAxisFlags_NoTickLabels | ImPlotAxisFlags_NoTickMarks,
                        ImPlotAxisFlags_NoLabel | ImPlotAxisFlags_NoTickLabels | ImPlotAxisFlags_NoTickMarks);
                    ImPlot::SetupAxisLimits(ImAxis_X1, glfwGetTime() - 60.0, glfwGetTime(), ImGuiCond_Always);
                    linearizeBuffer(m_bandwidthData, m_scratchTime, m_scratchData);
                    if (!m_scratchData.empty()) {
                        ImPlot::PlotLine("##pulseTotal",
                            m_scratchTime.data(), m_scratchData.data(),
                            static_cast<int>(m_scratchData.size()),
                            ImPlotSpec(ImPlotProp_LineColor, kAccent,
                                       ImPlotProp_LineWeight, 1.25f));
                    }
                    ImPlot::EndPlot();
                }
                ImPlot::PopStyleVar();
            }

            // Peak rate
            ImGui::SameLine(0.0f, scaled(6.0f));
            ImGui::TextColored(kText3, "·");
            ImGui::SameLine(0.0f, scaled(8.0f));
            ImGui::TextColored(kText3, narrow ? "pk" : "peak");
            ImGui::SameLine(0.0f, scaled(3.0f));
            ImGui::TextColored(kText1, "%s", formatFloat(m_peakMbps, 2).c_str());

            // Flows
            ImGui::SameLine(0.0f, scaled(8.0f));
            ImGui::TextColored(kText3, "·");
            ImGui::SameLine(0.0f, scaled(8.0f));
            ImGui::TextColored(kText1, "%s", formatCount(m_activeFlowCount).c_str());
            ImGui::SameLine(0.0f, scaled(3.0f));
            ImGui::TextColored(kText3, narrow ? "fl" : "flows");

            // Top service
            if (!m_topService.empty()) {
                ImGui::SameLine(0.0f, scaled(8.0f));
                ImGui::TextColored(kText3, "·");
                ImGui::SameLine(0.0f, scaled(8.0f));
                drawDot(serviceColor(m_topService), 3.0f);
                ImGui::SameLine(0.0f, scaled(4.0f));
                ImGui::TextColored(kText1, "%s", m_topService.c_str());
                ImGui::SameLine(0.0f, scaled(3.0f));
                ImGui::TextColored(kText2, "%d", m_topServiceCount);
            }

            // Dropped count
            const size_t dropped = m_queue.droppedPackets();
            ImGui::SameLine(0.0f, scaled(8.0f));
            ImGui::TextColored(kText3, "·");
            ImGui::SameLine(0.0f, scaled(8.0f));
            if (dropped > 0) {
                ImGui::TextColored(kWarning, narrow ? "%s drp" : "%s dropped", formatCount(dropped).c_str());
                ImGui::SetItemTooltip("Packets evicted from the UI queue because capture outpaced the display.\nThe oldest packets are dropped first; counters keep running.");
            } else {
                ImGui::TextColored(kText3, narrow ? "0 drp" : "0 dropped");
            }
        }
        ImGui::EndChild();
        ImGui::PopStyleVar(2);
        ImGui::PopStyleColor();

        // Divider under pulse strip
        const ImVec2 lineP = ImGui::GetCursorScreenPos();
        const float lineW = ImGui::GetContentRegionAvail().x;
        ImGui::GetWindowDrawList()->AddLine(
            lineP, ImVec2(lineP.x + lineW, lineP.y),
            ImGui::GetColorU32(kBorderSoft), 1.0f);
        ImGui::Dummy(ImVec2(0, 1.0f));
    }

    void GuiLayer::renderStatusBar() {
        ImGui::PushStyleColor(ImGuiCol_ChildBg, kBgBase);
        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(scaled(16.0f), scaled(4.0f)));
        ImGui::PushStyleVar(ImGuiStyleVar_ChildBorderSize, 0.0f);
        const float barHeight = ImGui::GetFrameHeight() + scaled(8.0f);

        // Thin hairline above the status bar
        const ImVec2 lineP = ImGui::GetCursorScreenPos();
        const float lineW = ImGui::GetContentRegionAvail().x;
        ImGui::GetWindowDrawList()->AddLine(
            lineP, ImVec2(lineP.x + lineW, lineP.y),
            ImGui::GetColorU32(kBorderSoft), 1.0f);

        if (ImGui::BeginChild("##statusBar", ImVec2(0, barHeight), false,
                ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse)) {

            // Expire transient status message after 6 seconds
            if (!m_captureStatus.empty() && glfwGetTime() - m_captureStatusTime > 6.0) {
                m_captureStatus.clear();
            }

            // Left: Transient message or status indicator
            if (!m_captureStatus.empty()) {
                ImGui::TextColored(m_captureStatusIsError ? kDanger : kSuccess,
                    "%s", m_captureStatus.c_str());
            } else {
                ImGui::TextColored(m_captureActive ? (m_capturePaused ? kWarning : kSuccess) : kText3,
                    "%s", m_captureActive ? (m_capturePaused ? "Capture paused" : "Live capture active") : "Ready");
            }

            // Source: adapter label or opened pcap filename
            ImGui::SameLine(0.0f, scaled(12.0f));
            ImGui::TextColored(kText3, "·");
            ImGui::SameLine(0.0f, scaled(12.0f));

            if (!m_pcapFileName.empty()) {
                ImGui::TextColored(kAccent, "File: %s", m_pcapFileName.c_str());
                ImGui::SetItemTooltip("Capture file: %s", m_pcapFileName.c_str());
            } else if (!m_devices.empty()) {
                ImGui::TextColored(kText2, "%s", m_devices[m_selectedDeviceIndex].shortLabel().c_str());
                ImGui::SetItemTooltip("Adapter: %s\n%s",
                    m_devices[m_selectedDeviceIndex].displayLabel().c_str(),
                    m_devices[m_selectedDeviceIndex].name.c_str());
            } else {
                ImGui::TextDisabled("No adapter");
            }

            // Active BPF filter
            if (m_bpfFilter[0] != '\0') {
                ImGui::SameLine(0.0f, scaled(12.0f));
                ImGui::TextColored(kText3, "·");
                ImGui::SameLine(0.0f, scaled(12.0f));
                ImGui::TextColored(kText2, "BPF: %s", m_bpfFilter);
            }

            // Display filter / packet counts
            const bool displayFilterActive = m_displayFilter[0] != '\0';
            const bool anyFilter = m_packetFlowFilter.has_value() || displayFilterActive;
            ImGui::SameLine(0.0f, scaled(12.0f));
            ImGui::TextColored(kText3, "·");
            ImGui::SameLine(0.0f, scaled(12.0f));
            if (anyFilter) {
                ImGui::TextColored(kText2, "%zu / %zu shown",
                    m_filteredPacketIndexes.size(), m_packetHistory.size());
            } else {
                ImGui::TextColored(kText2, "%s shown",
                    formatCount(m_packetHistory.size()).c_str());
            }

            // Encrypted DNS warning badge (persistent whenever encrypted DNS dominates)
            if (encryptedDnsDominates()) {
                ImGui::SameLine(0.0f, scaled(14.0f));
                ImGui::PushStyleColor(ImGuiCol_Text, kWarning);
                if (ImGui::SmallButton("Encrypted DNS")) {
                    m_dnsNoticeDismissed = false;
                }
                ImGui::PopStyleColor();
                ImGui::SetItemTooltip("Encrypted DNS is active and hiding plaintext lookups.\nClick to view recommendations.");
            }
        }
        ImGui::EndChild();
        ImGui::PopStyleVar(2);
        ImGui::PopStyleColor();
    }

    void GuiLayer::sampleSelectedFlowRate() {
        if (m_selectedFlow.has_value()) {
            // Snapshot the key: refreshFlowsCache() is an opaque call as far as
            // static analysis is concerned, so re-reading m_selectedFlow after
            // it would be an unchecked optional access.
            const core::FlowKey selectedKey = *m_selectedFlow;
            if (!m_flowRateKey || !(*m_flowRateKey == selectedKey)) {
                m_flowRateKey = selectedKey;
                m_flowRateHistory.Erase();
                m_lastFlowSampleTime = 0.0;
            }
            const double now = glfwGetTime();
            if (m_lastFlowSampleTime < 0.0 || now - m_lastFlowSampleTime >= 0.5) {
                m_lastFlowSampleTime = now;
                refreshFlowsCache();
                float rate = 0.0f;
                for (const auto& flow : m_flowsCache) {
                    if (flow.key == selectedKey) {
                        rate = static_cast<float>(flow.rateBytesPerSecond);
                        break;
                    }
                }
                m_flowRateHistory.AddPoint(static_cast<float>(now), rate);
            }
        } else if (m_flowRateKey) {
            m_flowRateKey.reset();
            m_flowRateHistory.Erase();
        }
    }

    void GuiLayer::renderUI() {
        sampleSelectedFlowRate();
        handleShortcuts();

        // Host window that covers the entire main viewport
        const ImGuiViewport* viewport = ImGui::GetMainViewport();
        ImGui::SetNextWindowPos(viewport->WorkPos);
        ImGui::SetNextWindowSize(viewport->WorkSize);
        ImGui::SetNextWindowViewport(viewport->ID);

        const ImGuiWindowFlags hostFlags =
            ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoCollapse |
            ImGuiWindowFlags_NoResize | ImGuiWindowFlags_NoMove |
            ImGuiWindowFlags_NoBringToFrontOnFocus | ImGuiWindowFlags_NoNavFocus |
            ImGuiWindowFlags_NoDocking | ImGuiWindowFlags_MenuBar |
            ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse;

        ImGui::PushStyleVar(ImGuiStyleVar_WindowRounding, 0.0f);
        ImGui::PushStyleVar(ImGuiStyleVar_WindowBorderSize, 0.0f);
        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0, 0));
        ImGui::Begin("##NetProbeHost", nullptr, hostFlags);
        ImGui::PopStyleVar(3);

        renderTopBar();
        renderControlBar();
        renderEncryptedDnsNotice();
        renderPulseStrip();

        // The status bar has a known fixed height pinned to the bottom
        const float statusBarHeight = ImGui::GetFrameHeight() + scaled(8.0f) + 2.0f;
        const float contentHeight = std::max(100.0f, ImGui::GetContentRegionAvail().y - statusBarHeight);

        const float totalContentW = ImGui::GetContentRegionAvail().x;
        const bool isDrawerMode = (totalContentW < scaled(1100.0f));
        const float splitterWidth = scaled(6.0f);
        const float minInspectorW = scaled(280.0f);

        // Track selection snapshot before workspace renders to detect selection changes this frame
        const auto prevSelectedFlow = m_selectedFlow;
        const int prevSelectedPacket = m_selectedPacketIndex;
        const auto prevSubject = m_inspectorSubject;

        const ImVec2 contentScreenPos = ImGui::GetCursorScreenPos();

        if (isDrawerMode) {
            // --- Drawer Mode (< 1100 scaled px) -----------------------------
            // The workspace retains 100% full content width.
            const float workspaceW = totalContentW;

            ImGui::PushStyleColor(ImGuiCol_ChildBg, kBgBase);
            ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(scaled(16.0f), scaled(12.0f)));
            if (ImGui::BeginChild("##workspaceContent", ImVec2(workspaceW, contentHeight), false)) {
                switch (m_workspace) {
                    case Workspace::Overview:   renderOverview(); break;
                    case Workspace::Flows:      renderFlowsTable(); break;
                    case Workspace::Packets:    renderPacketTable(); break;
                    case Workspace::Statistics: renderStatsView(); break;
                }
            }
            ImGui::EndChild();
            ImGui::PopStyleVar();
            ImGui::PopStyleColor();

            const bool showDrawer = m_inspectorOpen &&
                (m_inspectorSubject != InspectorSubject::None || m_drawerExplicitlyOpened);

            const float maxDrawerW = std::max(minInspectorW, totalContentW - scaled(40.0f));
            const float drawerW = std::clamp(m_inspectorWidth, minInspectorW, maxDrawerW);
            const float drawerX = contentScreenPos.x + totalContentW - drawerW;
            const float drawerY = contentScreenPos.y;

            // Clicking outside the drawer rect closes it, unless a table row was clicked to select a new flow/packet
            if (showDrawer && ImGui::IsMouseClicked(ImGuiMouseButton_Left)) {
                const ImVec2 mousePos = ImGui::GetIO().MousePos;
                const bool clickedOutsideDrawer = (mousePos.x < drawerX &&
                    mousePos.y >= drawerY && mousePos.y <= drawerY + contentHeight);
                const bool selectionChanged = (m_selectedFlow != prevSelectedFlow ||
                    m_selectedPacketIndex != prevSelectedPacket ||
                    m_inspectorSubject != prevSubject);
                if (clickedOutsideDrawer && !selectionChanged) {
                    m_inspectorOpen = false;
                    m_drawerExplicitlyOpened = false;
                }
            }

            // Draw overlay drawer over the right side of the workspace
            if (showDrawer) {
                // Subtle left shadow (a series of alpha rects with quadratic falloff)
                ImDrawList* dl = ImGui::GetWindowDrawList();
                const float shadowW = scaled(14.0f);
                constexpr int kShadowSteps = 5;
                for (int i = 0; i < kShadowSteps; ++i) {
                    const float t0 = static_cast<float>(i) / kShadowSteps;
                    const float t1 = static_cast<float>(i + 1) / kShadowSteps;
                    const float x0 = drawerX - shadowW * (1.0f - t0);
                    const float x1 = drawerX - shadowW * (1.0f - t1);
                    const float alpha = 0.18f * (t1 * t1);
                    dl->AddRectFilled(
                        ImVec2(x0, drawerY),
                        ImVec2(x1, drawerY + contentHeight),
                        ImColor(0.0f, 0.0f, 0.0f, alpha));
                }

                // Inspector drawer child window
                ImGui::SetCursorScreenPos(ImVec2(drawerX, drawerY));
                ImGui::PushStyleColor(ImGuiCol_ChildBg, kBgSurface);
                ImGui::PushStyleColor(ImGuiCol_Border, kBorderSoft);
                ImGui::PushStyleVar(ImGuiStyleVar_ChildBorderSize, 1.0f);
                if (ImGui::BeginChild("##inspectorDrawer", ImVec2(drawerW, contentHeight), true)) {
                    renderInspector();
                }
                ImGui::EndChild();
                ImGui::PopStyleVar();
                ImGui::PopStyleColor(2);
            }
        } else {
            // --- Inline Mode (>= 1100 scaled px) ----------------------------
            const float maxInspectorW = std::max(minInspectorW, totalContentW * 0.55f);

            if (m_inspectorOpen) {
                m_inspectorWidth = std::clamp(m_inspectorWidth, minInspectorW, maxInspectorW);
                const float workspaceW = std::max(100.0f, totalContentW - splitterWidth - m_inspectorWidth);

                // Active workspace child
                ImGui::PushStyleColor(ImGuiCol_ChildBg, kBgBase);
                ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(scaled(16.0f), scaled(12.0f)));
                if (ImGui::BeginChild("##workspaceContent", ImVec2(workspaceW, contentHeight), false)) {
                    switch (m_workspace) {
                        case Workspace::Overview:   renderOverview(); break;
                        case Workspace::Flows:      renderFlowsTable(); break;
                        case Workspace::Packets:    renderPacketTable(); break;
                        case Workspace::Statistics: renderStatsView(); break;
                    }
                }
                ImGui::EndChild();
                ImGui::PopStyleVar();
                ImGui::PopStyleColor();

                ImGui::SameLine(0.0f, 0.0f);

                // Draggable vertical splitter
                verticalSplitter("##inspectorSplitter", &m_inspectorWidth, minInspectorW, maxInspectorW, splitterWidth, contentHeight);

                ImGui::SameLine(0.0f, 0.0f);

                // Inspector child
                ImGui::PushStyleColor(ImGuiCol_ChildBg, kBgSurface);
                ImGui::PushStyleColor(ImGuiCol_Border, kBorderSoft);
                ImGui::PushStyleVar(ImGuiStyleVar_ChildBorderSize, 1.0f);
                if (ImGui::BeginChild("##inspectorContent", ImVec2(m_inspectorWidth, contentHeight), true)) {
                    renderInspector();
                }
                ImGui::EndChild();
                ImGui::PopStyleVar();
                ImGui::PopStyleColor(2);
            } else {
                const float tabW = scaled(22.0f);
                const float workspaceW = std::max(100.0f, totalContentW - tabW);

                // Active workspace child
                ImGui::PushStyleColor(ImGuiCol_ChildBg, kBgBase);
                ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(scaled(16.0f), scaled(12.0f)));
                if (ImGui::BeginChild("##workspaceContent", ImVec2(workspaceW, contentHeight), false)) {
                    switch (m_workspace) {
                        case Workspace::Overview:   renderOverview(); break;
                        case Workspace::Flows:      renderFlowsTable(); break;
                        case Workspace::Packets:    renderPacketTable(); break;
                        case Workspace::Statistics: renderStatsView(); break;
                    }
                }
                ImGui::EndChild();
                ImGui::PopStyleVar();
                ImGui::PopStyleColor();

                ImGui::SameLine(0.0f, 0.0f);

                // Collapsed edge tab to reopen inspector
                ImGui::PushStyleColor(ImGuiCol_ChildBg, kBgSurface);
                ImGui::PushStyleColor(ImGuiCol_Border, kBorderSoft);
                ImGui::PushStyleVar(ImGuiStyleVar_ChildBorderSize, 1.0f);
                ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0, 0));
                if (ImGui::BeginChild("##inspectorCollapsedTab", ImVec2(tabW, contentHeight), true,
                        ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse)) {
                    ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0, 0, 0, 0));
                    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, kBgHover);
                    ImGui::PushStyleColor(ImGuiCol_ButtonActive, kBgActive);
                    ImGui::PushStyleColor(ImGuiCol_Text, kText2);
                    if (ImGui::Button("<##reopenInspector", ImVec2(tabW, contentHeight))) {
                        m_inspectorOpen = true;
                    }
                    ImGui::PopStyleColor(4);
                    if (ImGui::IsItemHovered()) {
                        ImGui::SetTooltip("Open Inspector (Ctrl+I)");
                    }
                }
                ImGui::EndChild();
                ImGui::PopStyleVar(2);
                ImGui::PopStyleColor(2);
            }
        }

        renderStatusBar();

        ImGui::End();
    }

} // namespace ui
