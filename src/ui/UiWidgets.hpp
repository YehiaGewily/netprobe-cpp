#pragma once

#include "imgui.h"
#include "ui/GuiTheme.hpp"
#include <algorithm>
#include <cstring>
#include <string>

namespace ui {

    // Draggable vertical splitter between workspace and inspector.
    // Width represents the right pane's width, so mouse movement to the left
    // increases the width and movement to the right decreases it.
    inline bool verticalSplitter(const char* str_id, float* width,
                                 float min_width, float max_width,
                                 float splitter_width, float height) {
        ImGui::InvisibleButton(str_id, ImVec2(splitter_width, height));
        const bool hovered = ImGui::IsItemHovered();
        const bool active = ImGui::IsItemActive();

        if (hovered || active) {
            ImGui::SetMouseCursor(ImGuiMouseCursor_ResizeEW);
        }

        if (active) {
            const float delta = ImGui::GetIO().MouseDelta.x;
            *width = std::clamp(*width - delta, min_width, max_width);
        }

        const ImVec2 pMin = ImGui::GetItemRectMin();
        const ImVec2 pMax = ImGui::GetItemRectMax();
        const float midX = (pMin.x + pMax.x) * 0.5f;
        ImDrawList* dl = ImGui::GetWindowDrawList();

        if (active) {
            dl->AddLine(ImVec2(midX, pMin.y), ImVec2(midX, pMax.y),
                        ImGui::GetColorU32(kAccent), 2.0f);
        } else if (hovered) {
            dl->AddLine(ImVec2(midX, pMin.y), ImVec2(midX, pMax.y),
                        ImGui::GetColorU32(kAccentSoft), 2.0f);
        } else {
            dl->AddLine(ImVec2(midX, pMin.y), ImVec2(midX, pMax.y),
                        ImGui::GetColorU32(kBorderSoft), 1.0f);
        }

        return active;
    }

    // Renders text clipped with an ellipsis ("…" or "...") if it exceeds the available
    // cell width or specified max_width. If clipped, hovering reveals the full text in a tooltip.
    // If tooltip_extra is provided, that tooltip is shown on hover regardless of clipping.
    // Returns true if the text was clipped.
    inline bool ellipsisCell(const char* text, const ImVec4& color, float max_width, const char* tooltip_extra = nullptr) {
        if (!text || text[0] == '\0') return false;

        const float availW = (max_width > 0.0f) ? max_width : ImGui::GetContentRegionAvail().x;
        const float fullW = ImGui::CalcTextSize(text).x;

        if (fullW <= availW || availW <= 0.0f) {
            ImGui::TextColored(color, "%s", text);
            if (tooltip_extra && tooltip_extra[0] != '\0' && ImGui::IsItemHovered(ImGuiHoveredFlags_ForTooltip)) {
                ImGui::SetTooltip("%s", tooltip_extra);
            }
            return false;
        }

        const char* ell = (ImGui::GetFont() && ImGui::GetFont()->IsGlyphInFont(static_cast<ImWchar>(0x2026)))
            ? "\xe2\x80\xa6"
            : "...";
        const float ellW = ImGui::CalcTextSize(ell).x;
        const float targetW = std::max(0.0f, availW - ellW);

        const size_t len = std::strlen(text);
        size_t low = 0;
        size_t high = len;
        size_t best = 0;

        while (low <= high) {
            size_t mid = low + (high - low) / 2;
            // Back up to a UTF-8 character boundary
            while (mid > 0 && (static_cast<unsigned char>(text[mid]) & 0xC0) == 0x80) {
                --mid;
            }
            const float w = ImGui::CalcTextSize(text, text + mid).x;
            if (w <= targetW) {
                best = mid;
                low = mid + 1;
                while (low <= high && (static_cast<unsigned char>(text[low]) & 0xC0) == 0x80) {
                    ++low;
                }
            } else {
                if (mid == 0) break;
                high = mid - 1;
            }
        }

        std::string display(text, best);
        display += ell;
        ImGui::TextColored(color, "%s", display.c_str());
        if (ImGui::IsItemHovered(ImGuiHoveredFlags_ForTooltip)) {
            if (tooltip_extra && tooltip_extra[0] != '\0') {
                ImGui::SetTooltip("%s", tooltip_extra);
            } else {
                ImGui::SetTooltip("%s", text);
            }
        }
        return true;
    }

    inline bool ellipsisCell(const char* text, const ImVec4& color, const char* tooltip_extra = nullptr) {
        return ellipsisCell(text, color, 0.0f, tooltip_extra);
    }

} // namespace ui

