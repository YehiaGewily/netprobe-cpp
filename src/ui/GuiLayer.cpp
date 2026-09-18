#include "ui/GuiLayer.hpp"
#include "ui/GuiTheme.hpp"
#include "ui/EmbeddedIcon.hpp"
#include "imgui.h"
#include "imgui_internal.h"
#include "imgui_impl_glfw.h"
#include "imgui_impl_opengl3.h"
#include "implot.h"
#include "nfd.h"
#include <GLFW/glfw3.h>
#ifdef _WIN32
#define GLFW_EXPOSE_NATIVE_WIN32
#include <GLFW/glfw3native.h>
#include <dwmapi.h>

#ifndef DWMWA_USE_IMMERSIVE_DARK_MODE
#define DWMWA_USE_IMMERSIVE_DARK_MODE 20
#endif
#ifndef DWMWA_CAPTION_COLOR
#define DWMWA_CAPTION_COLOR 35
#endif
#ifndef DWMWA_TEXT_COLOR
#define DWMWA_TEXT_COLOR 36
#endif
#ifndef DWMWA_BORDER_COLOR
#define DWMWA_BORDER_COLOR 34
#endif
#endif
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>

namespace ui {

    GuiLayer::GuiLayer(core::PacketQueue& queue) : m_queue(queue) {}

    GuiLayer::~GuiLayer() {
        // Persisting preferences touches the filesystem, and an exception
        // escaping a destructor terminates the process. Losing the saved
        // window geometry is an acceptable outcome; crashing on exit is not.
        try {
            captureWindowGeometry();
            saveSettings();
        } catch (...) {
            // Reported with fputs rather than iostreams: this runs during
            // shutdown, where anything that can throw defeats the point.
            std::fputs("NetProbe: could not save window geometry or preferences.\n", stderr);
        }

        if (m_window) {
            ImGui_ImplOpenGL3_Shutdown();
            ImGui_ImplGlfw_Shutdown();
            ImPlot::DestroyContext();
            ImGui::DestroyContext();
            glfwDestroyWindow(m_window);
            glfwTerminate();
        }
        if (m_nfdInitialized) {
            NFD_Quit();
        }
    }

    bool GuiLayer::init() {
        if (!glfwInit()) return false;

        // Settings are needed before window creation: they carry the saved
        // window geometry and maximized state from the previous run.
        loadSettings();

        const char* glsl_version = "#version 130";
        glfwWindowHint(GLFW_CONTEXT_VERSION_MAJOR, 3);
        glfwWindowHint(GLFW_CONTEXT_VERSION_MINOR, 0);
        glfwWindowHint(GLFW_VISIBLE, GLFW_FALSE);
        if (m_savedWindowMaximized) glfwWindowHint(GLFW_MAXIMIZED, GLFW_TRUE);

        // A saved size is already in physical pixels; the default size is
        // authored for 100% scale and multiplied by the primary monitor's
        // content scale so first launch isn't tiny on high-DPI displays.
        int width = 1440, height = 900;
        if (m_savedWindowW > 0 && m_savedWindowH > 0) {
            width = std::clamp(m_savedWindowW, 800, 16384);
            height = std::clamp(m_savedWindowH, 500, 16384);
        } else if (GLFWmonitor* primary = glfwGetPrimaryMonitor()) {
            float scaleX = 1.0f, scaleY = 1.0f;
            glfwGetMonitorContentScale(primary, &scaleX, &scaleY);
            width = static_cast<int>(width * scaleX);
            height = static_cast<int>(height * scaleY);
        }

        m_window = glfwCreateWindow(width, height, "NetProbe - Network Analyzer", nullptr, nullptr);
        if (!m_window) {
            glfwTerminate();
            return false;
        }

        // Restore the previous window position, but only when its center still
        // falls on a connected monitor — displays come and go between runs.
        if (m_hasSavedWindowPos && !m_savedWindowMaximized) {
            int monitorCount = 0;
            GLFWmonitor** monitors = glfwGetMonitors(&monitorCount);
            const int centerX = m_savedWindowX + width / 2;
            const int centerY = m_savedWindowY + height / 2;
            for (int i = 0; i < monitorCount; ++i) {
                int mx, my, mw, mh;
                glfwGetMonitorWorkarea(monitors[i], &mx, &my, &mw, &mh);
                if (centerX >= mx && centerX < mx + mw && centerY >= my && centerY < my + mh) {
                    glfwSetWindowPos(m_window, m_savedWindowX, m_savedWindowY);
                    break;
                }
            }
        }

        // Title-bar and taskbar icon — the embedded .ico covers Explorer /
        // shortcuts, but GLFW windows need an explicit set call to override
        // the default OS window icon while the app is running.
        GLFWimage icons[3];
        icons[0] = {kEmbeddedIcon16Size, kEmbeddedIcon16Size,
            const_cast<unsigned char*>(kEmbeddedIcon16Pixels)};
        icons[1] = {kEmbeddedIcon32Size, kEmbeddedIcon32Size,
            const_cast<unsigned char*>(kEmbeddedIcon32Pixels)};
        icons[2] = {kEmbeddedIcon48Size, kEmbeddedIcon48Size,
            const_cast<unsigned char*>(kEmbeddedIcon48Pixels)};
        glfwSetWindowIcon(m_window, 3, icons);
        updateWindowTitleBarTheme();
        glfwShowWindow(m_window);

        glfwMakeContextCurrent(m_window);
        glfwSwapInterval(1); // Enable vsync
        glfwSetWindowUserPointer(m_window, this);

        // Per-monitor DPI: pick up the content scale of whichever monitor the
        // window actually landed on, and re-theme when it moves to another.
        float contentScale = 1.0f;
        glfwGetWindowContentScale(m_window, &contentScale, nullptr);
        if (contentScale > 0.0f) m_contentScale = contentScale;
        glfwSetWindowContentScaleCallback(m_window,
            [](GLFWwindow* window, float xScale, float) {
                auto* gui = static_cast<GuiLayer*>(glfwGetWindowUserPointer(window));
                if (gui && xScale > 0.0f && std::abs(xScale - gui->m_contentScale) > 0.01f) {
                    gui->m_contentScale = xScale;
                    gui->applyTheme();
                }
            });
        glfwSetDropCallback(m_window, [](GLFWwindow* window, int pathCount, const char** paths) {
            auto* gui = static_cast<GuiLayer*>(glfwGetWindowUserPointer(window));
            if (gui && pathCount > 0 && paths[0]) {
                gui->openPcapFile(paths[0]);
            }
        });

        m_nfdInitialized = NFD_Init() == NFD_OKAY;
        if (!m_nfdInitialized) {
            std::cerr << "Native file dialog is unavailable: " << NFD_GetError() << '\n';
        }

        IMGUI_CHECKVERSION();
        ImGui::CreateContext();
        ImPlot::CreateContext();

        ImGuiIO& io = ImGui::GetIO();
        io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
        io.ConfigFlags |= ImGuiConfigFlags_DockingEnable;

        // Use a dedicated ini so a previously-saved imgui.ini with the legacy layout
        // doesn't override the new default dockspace on the first run.
        io.IniFilename = "netprobe-layout.ini";

        loadFonts();
        applyTheme();

        ImGui_ImplGlfw_InitForOpenGL(m_window, true);
        ImGui_ImplOpenGL3_Init(glsl_version);

        return true;
    }

    void GuiLayer::loadFonts() {
        ImGuiIO& io = ImGui::GetIO();
        ImFontConfig cfg;
        cfg.OversampleH = 3;
        cfg.OversampleV = 1;
        cfg.PixelSnapH = false;

        const std::filesystem::path regular  = "C:/Windows/Fonts/segoeui.ttf";
        const std::filesystem::path semibold = "C:/Windows/Fonts/seguisb.ttf";
        const std::filesystem::path mono     = "C:/Windows/Fonts/consola.ttf";

        // Build a persistent glyph range with default Latin + common UI symbols
        static ImVector<ImWchar> ranges;
        if (ranges.empty()) {
            ImFontGlyphRangesBuilder builder;
            builder.AddRanges(io.Fonts->GetGlyphRangesDefault());
            // Common symbols: arrows (←, ↑, →, ↓), geometric shapes (■, ▶, ▲, ▼, ●, ○), and dingbats (❚, ✕, ✓)
            static const ImWchar custom_ranges[] = {
                0x2190, 0x21FF, // Arrows
                0x25A0, 0x25FF, // Geometric shapes
                0x2700, 0x27BF, // Dingbats
                0
            };
            builder.AddRanges(custom_ranges);
            builder.BuildRanges(&ranges);
        }

        if (std::filesystem::exists(regular)) {
            m_fontDefault  = io.Fonts->AddFontFromFileTTF(regular.string().c_str(), 15.0f, &cfg, ranges.Data);
            m_fontSmall    = io.Fonts->AddFontFromFileTTF(regular.string().c_str(), 12.0f, &cfg, ranges.Data);
            const auto& semiPath = std::filesystem::exists(semibold) ? semibold : regular;
            m_fontHeadline = io.Fonts->AddFontFromFileTTF(semiPath.string().c_str(), 28.0f, &cfg, ranges.Data);
            m_fontBrand    = io.Fonts->AddFontFromFileTTF(semiPath.string().c_str(), 16.0f, &cfg, ranges.Data);
            m_fontMono     = std::filesystem::exists(mono)
                ? io.Fonts->AddFontFromFileTTF(mono.string().c_str(), 13.0f, &cfg, ranges.Data)
                : m_fontDefault;
        } else {
            // Fall back to the bundled bitmap font if Segoe UI is unavailable.
            m_fontDefault  = io.Fonts->AddFontDefault();
            m_fontSmall    = m_fontDefault;
            m_fontHeadline = m_fontDefault;
            m_fontBrand    = m_fontDefault;
            m_fontMono     = m_fontDefault;
        }
    }

    void GuiLayer::loadSettings() {
        std::ifstream file("netprobe-settings.ini");
        if (!file) return;
        std::string line;
        while (std::getline(file, line)) {
            const auto eq = line.find('=');
            if (eq == std::string::npos) continue;
            const std::string key = line.substr(0, eq);
            const std::string value = line.substr(eq + 1);
            if (key == "theme") {
                m_darkTheme = value != "light";
            } else if (key == "scale") {
                try {
                    m_uiScale = std::clamp(std::stof(value), 0.75f, 1.5f);
                } catch (...) {
                    m_uiScale = 1.0f;
                }
            } else if (key == "workspace") {
                if (value == "Overview") m_workspace = Workspace::Overview;
                else if (value == "Flows") m_workspace = Workspace::Flows;
                else if (value == "Packets") m_workspace = Workspace::Packets;
                else if (value == "Statistics") m_workspace = Workspace::Statistics;
            } else if (key == "inspector_width") {
                try {
                    m_inspectorWidth = std::clamp(std::stof(value), 200.0f, 2000.0f);
                } catch (...) {
                    m_inspectorWidth = 360.0f;
                }
            } else if (key == "inspector_open") {
                m_inspectorOpen = (value != "false" && value != "0");
            } else if (key == "flows_compact") {
                m_flowsCompact = (value != "false" && value != "0");
            } else if (key == "window") {
                int x = 0, y = 0, w = 0, h = 0, maximized = 0;
                // Extracted rather than scanf'd: type-safe, and it avoids the
                // MSVC deprecation of sscanf without reaching for the
                // Windows-only sscanf_s.
                std::istringstream fields(value);
                if (fields >> x >> y >> w >> h >> maximized) {
                    m_savedWindowX = x;
                    m_savedWindowY = y;
                    m_savedWindowW = w;
                    m_savedWindowH = h;
                    m_savedWindowMaximized = maximized != 0;
                    m_hasSavedWindowPos = true;
                }
            }
        }
    }

    void GuiLayer::saveSettings() const {
        std::ofstream file("netprobe-settings.ini", std::ios::trunc);
        if (!file) return;
        file << "theme=" << (m_darkTheme ? "dark" : "light") << '\n';
        file << "scale=" << m_uiScale << '\n';
        const char* wsName = [this]() {
            switch (m_workspace) {
                case Workspace::Overview:   return "Overview";
                case Workspace::Flows:      return "Flows";
                case Workspace::Packets:    return "Packets";
                case Workspace::Statistics: return "Statistics";
            }
            return "Overview";
        }();
        file << "workspace=" << wsName << '\n';
        file << "inspector_width=" << m_inspectorWidth << '\n';
        file << "inspector_open=" << (m_inspectorOpen ? "1" : "0") << '\n';
        file << "flows_compact=" << (m_flowsCompact ? "1" : "0") << '\n';
        if (m_savedWindowW > 0 && m_savedWindowH > 0) {
            file << "window=" << m_savedWindowX << ' ' << m_savedWindowY << ' '
                 << m_savedWindowW << ' ' << m_savedWindowH << ' '
                 << (m_savedWindowMaximized ? 1 : 0) << '\n';
        }
    }

    void GuiLayer::captureWindowGeometry() {
        if (!m_window) return;
        m_savedWindowMaximized = glfwGetWindowAttrib(m_window, GLFW_MAXIMIZED) == GLFW_TRUE;
        // While maximized (or minimized) the current rect is not the one worth
        // restoring — keep the last normal geometry already recorded.
        if (m_savedWindowMaximized
            || glfwGetWindowAttrib(m_window, GLFW_ICONIFIED) == GLFW_TRUE) {
            return;
        }
        glfwGetWindowPos(m_window, &m_savedWindowX, &m_savedWindowY);
        glfwGetWindowSize(m_window, &m_savedWindowW, &m_savedWindowH);
        m_hasSavedWindowPos = true;
    }

    void GuiLayer::setStatus(std::string message, bool isError) {
        m_captureStatus = std::move(message);
        m_captureStatusIsError = isError;
        m_captureStatusTime = glfwGetTime();
    }

    void GuiLayer::applyTheme() {
        applyPalette(m_darkTheme);

        ImGuiStyle& style = ImGui::GetStyle();
        // Rebuild from defaults so repeated calls (theme toggle, monitor DPI
        // change) never compound the ScaleAllSizes multiplication below.
        style = ImGuiStyle();
        style.FontScaleMain = m_uiScale * m_contentScale;

        style.WindowPadding     = ImVec2(18, 16);
        style.FramePadding      = ImVec2(12, 7);
        style.CellPadding       = ImVec2(10, 8);
        style.ItemSpacing       = ImVec2(10, 10);
        style.ItemInnerSpacing  = ImVec2(8, 6);
        style.IndentSpacing     = 22.0f;
        style.ScrollbarSize     = 10.0f;
        style.GrabMinSize       = 10.0f;

        style.WindowBorderSize  = 1.0f;
        style.ChildBorderSize   = 1.0f;
        style.FrameBorderSize   = 0.0f;
        style.PopupBorderSize   = 1.0f;
        style.TabBorderSize     = 0.0f;
        style.SeparatorTextBorderSize = 1.0f;

        style.WindowRounding    = 10.0f;
        style.ChildRounding     = 8.0f;
        style.FrameRounding     = 7.0f;
        style.PopupRounding     = 8.0f;
        style.GrabRounding      = 7.0f;
        style.TabRounding       = 6.0f;
        style.ScrollbarRounding = 6.0f;

        ImVec4* c = style.Colors;
        c[ImGuiCol_Text]                  = kText1;
        c[ImGuiCol_TextDisabled]          = kText3;
        c[ImGuiCol_WindowBg]              = kBgBase;
        c[ImGuiCol_ChildBg]               = kBgBase;
        c[ImGuiCol_PopupBg]               = kBgElevated;
        c[ImGuiCol_Border]                = kBorderSoft;
        c[ImGuiCol_BorderShadow]          = ImVec4(0, 0, 0, 0);
        c[ImGuiCol_FrameBg]               = kBgInput;
        c[ImGuiCol_FrameBgHovered]        = kBgHover;
        c[ImGuiCol_FrameBgActive]         = kBgActive;
        c[ImGuiCol_TitleBg]               = kBgBase;
        c[ImGuiCol_TitleBgActive]         = kBgBase;
        c[ImGuiCol_TitleBgCollapsed]      = kBgBase;
        c[ImGuiCol_MenuBarBg]             = kBgElevated;
        c[ImGuiCol_ScrollbarBg]           = ImVec4(0, 0, 0, 0);
        c[ImGuiCol_ScrollbarGrab]         = kBgActive;
        c[ImGuiCol_ScrollbarGrabHovered]  = kBorder;
        c[ImGuiCol_ScrollbarGrabActive]   = kAccentSoft;
        c[ImGuiCol_CheckMark]             = kAccent;
        c[ImGuiCol_SliderGrab]            = kAccent;
        c[ImGuiCol_SliderGrabActive]      = kAccent;
        c[ImGuiCol_Button]                = kBgInput;
        c[ImGuiCol_ButtonHovered]         = kBgHover;
        c[ImGuiCol_ButtonActive]          = kBgActive;
        c[ImGuiCol_Header]                = kAccentFaint;
        c[ImGuiCol_HeaderHovered]         = kAccentSoft;
        c[ImGuiCol_HeaderActive]          = kAccentSoft;
        c[ImGuiCol_Separator]             = kBorderSoft;
        c[ImGuiCol_SeparatorHovered]      = kBorder;
        c[ImGuiCol_SeparatorActive]       = kAccent;
        c[ImGuiCol_ResizeGrip]            = ImVec4(0, 0, 0, 0);
        c[ImGuiCol_ResizeGripHovered]     = kAccentSoft;
        c[ImGuiCol_ResizeGripActive]      = kAccent;
        c[ImGuiCol_Tab]                   = kBgBase;
        c[ImGuiCol_TabHovered]            = kBgElevated;
        c[ImGuiCol_TabActive]             = kBgSurface;
        c[ImGuiCol_TabUnfocused]          = kBgBase;
        c[ImGuiCol_TabUnfocusedActive]    = kBgSurface;
        c[ImGuiCol_DockingPreview]        = kAccentSoft;
        c[ImGuiCol_DockingEmptyBg]        = kBgBase;
        c[ImGuiCol_PlotLines]             = kAccent;
        c[ImGuiCol_PlotLinesHovered]      = kAccent;
        c[ImGuiCol_PlotHistogram]         = kAccent;
        c[ImGuiCol_PlotHistogramHovered]  = kAccent;
        c[ImGuiCol_TableHeaderBg]         = kBgBase;
        c[ImGuiCol_TableBorderStrong]     = kBorderSoft;
        c[ImGuiCol_TableBorderLight]      = kBorderSoft;
        c[ImGuiCol_TableRowBg]            = ImVec4(0, 0, 0, 0);
        c[ImGuiCol_TableRowBgAlt]         = kIsDarkTheme
            ? ImVec4(1, 1, 1, 0.015f)
            : ImVec4(0, 0, 0, 0.020f);
        c[ImGuiCol_TextSelectedBg]        = kAccentSoft;
        c[ImGuiCol_NavHighlight]          = kAccent;

        // All style metrics above are authored at 100% scale; stretch them to
        // the monitor's DPI so padding and spacing match the scaled fonts.
        style.ScaleAllSizes(m_contentScale);

        // ImPlot — minimal, removes most chrome.
        ImPlotStyle& ps = ImPlot::GetStyle();
        ps.PlotPadding   = ImVec2(8, 8);
        ps.LabelPadding  = ImVec2(4, 4);
        ps.LegendPadding = ImVec2(8, 6);
        ps.PlotBorderSize = 0.0f;
        ps.MajorTickLen  = ImVec2(0, 0);
        ps.MinorTickLen  = ImVec2(0, 0);
        ps.MajorTickSize = ImVec2(0, 0);
        ps.MinorTickSize = ImVec2(0, 0);
        ImVec4* pc = ps.Colors;
        pc[ImPlotCol_FrameBg]      = ImVec4(0, 0, 0, 0);
        pc[ImPlotCol_PlotBg]       = ImVec4(0, 0, 0, 0);
        pc[ImPlotCol_PlotBorder]   = ImVec4(0, 0, 0, 0);
        pc[ImPlotCol_AxisBg]       = ImVec4(0, 0, 0, 0);
        pc[ImPlotCol_AxisGrid]     = ImVec4(kBorder.x, kBorder.y, kBorder.z, 0.60f);
        pc[ImPlotCol_AxisText]     = kText3;
        pc[ImPlotCol_TitleText]    = kText1;
        pc[ImPlotCol_LegendBg]     = kBgElevated;
        pc[ImPlotCol_LegendBorder] = kBorderSoft;
        pc[ImPlotCol_LegendText]   = kText1;

        updateWindowTitleBarTheme();
    }

    void GuiLayer::updateWindowTitleBarTheme() {
#ifdef _WIN32
        if (!m_window) return;
        HWND hwnd = glfwGetWin32Window(m_window);
        if (!hwnd) return;

        // 1. Immersive dark mode for window caption & non-client controls (Win 10 20H1+ and Win 11)
        BOOL useDarkMode = m_darkTheme ? TRUE : FALSE;
        if (FAILED(DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &useDarkMode, sizeof(useDarkMode)))) {
            constexpr DWORD kDwmwaUseImmersiveDarkModeBefore20H1 = 19;
            DwmSetWindowAttribute(hwnd, kDwmwaUseImmersiveDarkModeBefore20H1, &useDarkMode, sizeof(useDarkMode));
        }

        // 2. Windows 11 custom title bar caption, text, and border coloring (Build 22000+)
        // Seamlessly blends the OS title bar into the app's top Command Bar (#12141B)
        COLORREF captionColor = m_darkTheme
            ? RGB(18, 20, 27)      // #12141B, matching kBgElevated
            : RGB(245, 247, 251);  // #F5F7FB, matching light theme base
        COLORREF textColor = m_darkTheme
            ? RGB(244, 246, 250)   // #F4F6FA, matching kText1
            : RGB(15, 23, 42);     // #0F172A, matching light kText1
        COLORREF borderColor = m_darkTheme
            ? RGB(26, 28, 36)      // #1A1C24, matching kBorderSoft
            : RGB(203, 213, 225);

        DwmSetWindowAttribute(hwnd, DWMWA_CAPTION_COLOR, &captionColor, sizeof(captionColor));
        DwmSetWindowAttribute(hwnd, DWMWA_TEXT_COLOR, &textColor, sizeof(textColor));
        DwmSetWindowAttribute(hwnd, DWMWA_BORDER_COLOR, &borderColor, sizeof(borderColor));
#endif
    }

    void GuiLayer::run() {
        while (!glfwWindowShouldClose(m_window)) {
            // While minimized there is nothing to draw: keep draining the
            // packet queue at a low rate so counters and flows stay current,
            // but skip rendering entirely.
            if (glfwGetWindowAttrib(m_window, GLFW_ICONIFIED) == GLFW_TRUE) {
                glfwWaitEventsTimeout(0.1);
                processQueue();
                continue;
            }

            // Frame pacing: run at full (vsync) rate only while live traffic
            // is streaming or the user recently interacted. Otherwise sleep on
            // the event queue — any input wakes the loop immediately, so the
            // UI stays responsive while an idle window stops burning CPU/GPU.
            const bool streaming = m_captureActive && !m_capturePaused;
            const bool recentInput = glfwGetTime() - m_lastInputTime < 0.75;
            if (streaming || recentInput) {
                glfwPollEvents();
            } else {
                glfwWaitEventsTimeout(1.0 / 15.0);
            }
            processQueue();

            // Track the last normal (non-maximized) window rect so it can be
            // persisted on exit.
            captureWindowGeometry();

            ImGui_ImplOpenGL3_NewFrame();
            ImGui_ImplGlfw_NewFrame();
            ImGui::NewFrame();

            const ImGuiIO& io = ImGui::GetIO();
            if (io.MouseDelta.x != 0.0f || io.MouseDelta.y != 0.0f
                || io.MouseWheel != 0.0f || io.MouseWheelH != 0.0f
                || ImGui::IsAnyMouseDown() || io.WantTextInput) {
                m_lastInputTime = glfwGetTime();
            }

            renderUI();

            ImGui::Render();
            int display_w, display_h;
            glfwGetFramebufferSize(m_window, &display_w, &display_h);
            glViewport(0, 0, display_w, display_h);
            glClearColor(kBgBase.x, kBgBase.y, kBgBase.z, 1.00f);
            glClear(GL_COLOR_BUFFER_BIT);
            ImGui_ImplOpenGL3_RenderDrawData(ImGui::GetDrawData());

            const char* ssPath = std::getenv("NETPROBE_SCREENSHOT");
            static int ssFrames = 0;
            if (ssPath && ++ssFrames == 8) {
#ifdef _WIN32
#pragma pack(push, 1)
                struct BMPHeader {
                    uint16_t type{0x4D42};
                    uint32_t size{0};
                    uint16_t reserved1{0};
                    uint16_t reserved2{0};
                    uint32_t offBits{54};
                    uint32_t dibSize{40};
                    int32_t width{0};
                    int32_t height{0};
                    uint16_t planes{1};
                    uint16_t bitCount{32};
                    uint32_t compression{0};
                    uint32_t sizeImage{0};
                    int32_t xPelsPerMeter{0};
                    int32_t yPelsPerMeter{0};
                    uint32_t clrUsed{0};
                    uint32_t clrImportant{0};
                };
#pragma pack(pop)
                std::vector<uint8_t> pixels(display_w * display_h * 4);
                glReadPixels(0, 0, display_w, display_h, GL_RGBA, GL_UNSIGNED_BYTE, pixels.data());
                for (size_t i = 0; i < pixels.size(); i += 4) {
                    std::swap(pixels[i], pixels[i + 2]);
                }
                BMPHeader hdr;
                hdr.size = 54 + static_cast<uint32_t>(pixels.size());
                hdr.width = display_w;
                hdr.height = display_h;
                hdr.sizeImage = static_cast<uint32_t>(pixels.size());
                std::ofstream out(ssPath, std::ios::binary);
                if (out) {
                    out.write(reinterpret_cast<const char*>(&hdr), sizeof(hdr));
                    out.write(reinterpret_cast<const char*>(pixels.data()), pixels.size());
                }
                if (std::getenv("NETPROBE_EXIT_AFTER_SCREENSHOT")) {
                    glfwSetWindowShouldClose(m_window, GLFW_TRUE);
                }
#endif
            }

            glfwSwapBuffers(m_window);
        }
    }

    void GuiLayer::setPaused(bool paused) {
        if (m_capturePaused == paused) return;
        m_capturePaused = paused;
        if (!paused) {
            // Packets that piled up while paused are stale — the engine
            // retains them for PCAP export, but the live view should resume
            // with fresh traffic instead of replaying the backlog.
            m_queue.clear();
            m_bytesThisSec = 0;
            m_tcpBytesThisSec = 0;
            m_udpBytesThisSec = 0;
            m_lastUpdateTime = glfwGetTime();
        }
    }

    void GuiLayer::linearizeBuffer(const ScrollingBuffer& buffer,
        std::vector<float>& time, std::vector<float>& data) {
        time.clear();
        data.clear();
        const size_t sampleCount = buffer.Data.size();
        if (sampleCount == 0) return;
        const size_t start = sampleCount == static_cast<size_t>(buffer.MaxSize)
            ? static_cast<size_t>(buffer.Offset)
            : 0;
        time.reserve(sampleCount);
        data.reserve(sampleCount);
        for (size_t i = 0; i < sampleCount; ++i) {
            const size_t index = (start + i) % sampleCount;
            time.push_back(buffer.Time[index]);
            data.push_back(buffer.Data[index]);
        }
    }

    void GuiLayer::processQueue() {
        if (m_capturePaused) return;

        // Process up to 1000 packets per frame to maintain responsiveness
        constexpr size_t maxPacketHistory = 10'000;
        int count = 0;
        double currentTime = glfwGetTime();

        while (count < 1000) {
            auto packetOpt = m_queue.try_pop();
            if (!packetOpt) break;

            // Decode, recover cross-packet SNI, harvest DNS answers, attribute
            // the owning process, and fold the packet into its flow.
            auto analyzed = m_session.feed(*packetOpt);

            // Keep the visual history bounded while retaining all-time counters separately.
            if (m_packetHistory.size() >= maxPacketHistory) {
                m_packetHistory.pop_front();
                if (m_selectedPacketIndex >= 0) --m_selectedPacketIndex;
            }
            m_packetHistory.push_back({*packetOpt, std::move(analyzed.parsed),
                std::move(analyzed.process)});
            ++m_packetHistoryVersion;
            const core::ParsedPacket& stored = m_packetHistory.back().parsed;

            ++m_totalPackets;
            m_bytesThisSec += stored.length;
            if (stored.protocol == "TCP") {
                m_tcpBytesThisSec += stored.length;
            } else if (stored.protocol == "UDP") {
                m_udpBytesThisSec += stored.length;
            }
            m_protocolCounts[stored.protocol]++;
            m_protocolBytes[stored.protocol] += stored.length;
            if (!stored.service.empty()) {
                m_appCounts[stored.service]++;
            }

            count++;
        }

        // Update bandwidth chart every 0.5s.
        if (currentTime - m_lastUpdateTime >= 0.5) {
            const auto toMbps = [](uint64_t bytes) {
                return static_cast<float>(bytes) / (1024.0f * 1024.0f) / 0.5f;
            };
            const float mbps = toMbps(m_bytesThisSec);
            m_bandwidthData.AddPoint((float)currentTime, mbps);
            m_tcpBandwidth.AddPoint((float)currentTime, toMbps(m_tcpBytesThisSec));
            m_udpBandwidth.AddPoint((float)currentTime, toMbps(m_udpBytesThisSec));
            m_currentMbps = mbps;
            if (mbps > m_peakMbps) m_peakMbps = mbps;
            m_bytesThisSec = 0;
            m_tcpBytesThisSec = 0;
            m_udpBytesThisSec = 0;
            m_lastUpdateTime = currentTime;
        }

        // Refresh KPI cache (cheap derived values).
        m_topService.clear();
        m_topServiceCount = 0;
        for (const auto& [name, c] : m_appCounts) {
            if (c > m_topServiceCount) { m_topService = name; m_topServiceCount = c; }
        }
    }

    void GuiLayer::handleShortcuts() {
        ImGuiIO& io = ImGui::GetIO();
        if (ImGui::IsKeyChordPressed(ImGuiMod_Ctrl | ImGuiKey_O)) {
            openPcapDialog();
        }
        if (ImGui::IsKeyChordPressed(ImGuiMod_Ctrl | ImGuiKey_I)) {
            toggleInspector();
        }
        if (ImGui::IsKeyChordPressed(ImGuiMod_Ctrl | ImGuiKey_1)) {
            m_workspace = Workspace::Overview;
        }
        if (ImGui::IsKeyChordPressed(ImGuiMod_Ctrl | ImGuiKey_2)) {
            m_workspace = Workspace::Flows;
        }
        if (ImGui::IsKeyChordPressed(ImGuiMod_Ctrl | ImGuiKey_3)) {
            m_workspace = Workspace::Packets;
        }
        if (ImGui::IsKeyChordPressed(ImGuiMod_Ctrl | ImGuiKey_4)) {
            m_workspace = Workspace::Statistics;
        }
        // Text-editing keys only act as shortcuts when no input field owns them.
        if (!io.WantTextInput) {
            if (ImGui::IsKeyPressed(ImGuiKey_Escape, false)) {
                if (m_inspectorSubject != InspectorSubject::None || m_selectedFlow.has_value() || m_selectedPacketIndex != -1) {
                    m_inspectorSubject = InspectorSubject::None;
                    m_selectedFlow.reset();
                    m_selectedPacketIndex = -1;
                    m_drawerExplicitlyOpened = false;
                } else {
                    const ImGuiViewport* vp = ImGui::GetMainViewport();
                    const bool isDrawerMode = vp ? (vp->WorkSize.x < scaled(1100.0f)) : false;
                    if (isDrawerMode) {
                        m_inspectorOpen = false;
                        m_drawerExplicitlyOpened = false;
                    }
                }
            }
            if (ImGui::IsKeyPressed(ImGuiKey_Space, false)) {
                setPaused(!m_capturePaused);
            }
            if (ImGui::IsKeyPressed(ImGuiKey_Slash, false)) {
                m_focusDisplayFilter = true;
            }
        }
    }

    void GuiLayer::toggleInspector() {
        const ImGuiViewport* vp = ImGui::GetMainViewport();
        const bool isDrawerMode = vp ? (vp->WorkSize.x < scaled(1100.0f)) : false;
        if (isDrawerMode) {
            const bool isCurrentlyShowing = m_inspectorOpen &&
                (m_inspectorSubject != InspectorSubject::None || m_drawerExplicitlyOpened);
            if (isCurrentlyShowing) {
                m_inspectorOpen = false;
                m_drawerExplicitlyOpened = false;
            } else {
                m_inspectorOpen = true;
                m_drawerExplicitlyOpened = true;
            }
        } else {
            m_inspectorOpen = !m_inspectorOpen;
        }
    }

    void GuiLayer::setDevices(const std::vector<DeviceInfo>& devices) {
        m_devices = devices;
    }

    void GuiLayer::clearCaptureView() {
        m_packetHistory.clear();
        ++m_packetHistoryVersion;
        m_filteredPacketIndexes.clear();
        m_filterCacheHistoryVersion = UINT64_MAX;
        m_flowsCache.clear();
        m_flowGeoCache.clear();
        m_lastFlowsRefresh = -1.0;
        m_maxFlowBytes = 0;
        m_activeFlowCount = 0;
        m_selectedPacketIndex = -1;
        m_selectedFlow.reset();
        m_inspectorSubject = InspectorSubject::None;
        m_drawerExplicitlyOpened = false;
        m_appCounts.clear();
        m_protocolCounts.clear();
        m_protocolBytes.clear();
        m_session.clear();
        m_packetFlowFilter.reset();
        m_flowRateHistory.Erase();
        m_flowRateKey.reset();
        m_bandwidthData.Erase();
        m_tcpBandwidth.Erase();
        m_udpBandwidth.Erase();
        m_bytesThisSec = 0;
        m_tcpBytesThisSec = 0;
        m_udpBytesThisSec = 0;
        m_totalPackets = 0;
        m_lastUpdateTime = glfwGetTime();
    }

    void GuiLayer::openPcapFile(const std::string& path) {
        if (path.empty()) return;
        clearCaptureView();
        setPaused(false);
        m_captureActive = false;
        m_pcapFileName = std::filesystem::path(path).filename().string();
        if (onPcapFileSelected) {
            onPcapFileSelected(path);
        }
    }

    void GuiLayer::openPcapDialog() {
        if (!m_nfdInitialized) return;
        const nfdu8filteritem_t filters[] = {
            {"Packet captures", "pcap,pcapng,cap"},
        };
        nfdu8char_t* selectedPath = nullptr;
        const nfdresult_t result = NFD_OpenDialogU8(&selectedPath, filters, 1, nullptr);
        if (result == NFD_OKAY) {
            openPcapFile(selectedPath);
            NFD_FreePathU8(selectedPath);
        } else if (result == NFD_ERROR) {
            std::cerr << "Unable to open file dialog: " << NFD_GetError() << '\n';
        }
    }

    void GuiLayer::renderTopBar() {
        ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(scaled(9.0f), scaled(5.0f)));
        ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(scaled(8.0f), 0.0f));

        if (!ImGui::BeginMenuBar()) {
            ImGui::PopStyleVar(2);
            return;
        }

        const float availW = ImGui::GetContentRegionAvail().x;
        const bool narrow = (availW < scaled(1150.0f));
        const bool veryNarrow = (availW < scaled(920.0f));

        // 1. Brand: NetProbe
        if (m_fontBrand) ImGui::PushFont(m_fontBrand);
        ImGui::AlignTextToFramePadding();
        ImGui::TextColored(kAccent, "NetProbe");
        if (m_fontBrand) ImGui::PopFont();

        // 2. Menus: File, View
        ImGui::SameLine(0.0f, scaled(8.0f));
        if (ImGui::BeginMenu("File")) {
            if (ImGui::MenuItem("Open PCAP...", "Ctrl+O", false, m_nfdInitialized)) {
                openPcapDialog();
            }
            if (ImGui::MenuItem("Save PCAP...", nullptr, false, m_nfdInitialized)) {
                const nfdu8filteritem_t filters[] = {
                    {"Packet captures", "pcap"},
                };
                nfdu8char_t* selectedPath = nullptr;
                const nfdresult_t result = NFD_SaveDialogU8(
                    &selectedPath, filters, 1, nullptr, "netprobe-session.pcap");
                if (result == NFD_OKAY) {
                    std::string error;
                    if (onPcapSaveRequested && onPcapSaveRequested(selectedPath, error)) {
                        setStatus("PCAP session saved.", false);
                    } else {
                        setStatus(error.empty() ? "Unable to save the PCAP session." : error, true);
                    }
                    NFD_FreePathU8(selectedPath);
                } else if (result == NFD_ERROR) {
                    setStatus(NFD_GetError() ? NFD_GetError() : "Unable to open the save dialog.", true);
                }
            }
            if (ImGui::MenuItem("Export Flows CSV...", nullptr, false, m_nfdInitialized)) {
                const nfdu8filteritem_t filters[] = {
                    {"CSV", "csv"},
                };
                nfdu8char_t* selectedPath = nullptr;
                const nfdresult_t result = NFD_SaveDialogU8(
                    &selectedPath, filters, 1, nullptr, "netprobe-flows.csv");
                if (result == NFD_OKAY) {
                    std::string error;
                    if (exportFlowsCsv(selectedPath, error)) {
                        setStatus("Flows exported to CSV.", false);
                    } else {
                        setStatus(error.empty() ? "Unable to export flows." : error, true);
                    }
                    NFD_FreePathU8(selectedPath);
                } else if (result == NFD_ERROR) {
                    setStatus(NFD_GetError() ? NFD_GetError() : "Unable to open the save dialog.", true);
                }
            }
            ImGui::Separator();
            if (ImGui::MenuItem("Exit", "Alt+F4")) glfwSetWindowShouldClose(m_window, true);
            ImGui::EndMenu();
        }
        if (ImGui::BeginMenu("View")) {
            if (ImGui::MenuItem("Dark theme", nullptr, m_darkTheme) && !m_darkTheme) {
                m_darkTheme = true;
                applyTheme();
                saveSettings();
            }
            if (ImGui::MenuItem("Light theme", nullptr, !m_darkTheme) && m_darkTheme) {
                m_darkTheme = false;
                applyTheme();
                saveSettings();
            }
            ImGui::Separator();
            if (ImGui::BeginMenu("UI scale")) {
                constexpr float scales[] = {0.9f, 1.0f, 1.1f, 1.25f};
                const char* labels[] = {"90%", "100%", "110%", "125%"};
                for (int i = 0; i < 4; ++i) {
                    const bool selected = std::abs(m_uiScale - scales[i]) < 0.01f;
                    if (ImGui::MenuItem(labels[i], nullptr, selected) && !selected) {
                        m_uiScale = scales[i];
                        applyTheme();
                        saveSettings();
                    }
                }
                ImGui::EndMenu();
            }
            ImGui::Separator();
            if (ImGui::MenuItem("Reset layout")) {
                m_workspace = Workspace::Overview;
                const float totalW = ImGui::GetWindowWidth();
                m_inspectorWidth = (totalW >= scaled(1500.0f)) ? 380.0f : 320.0f;
                m_inspectorOpen = true;
                m_flowsCompact = false;
                m_resetFlowsTableSettings = true;
                m_resetPacketTableSettings = true;
                saveSettings();
            }
            ImGui::Separator();
            if (ImGui::BeginMenu("Keyboard shortcuts")) {
                ImGui::MenuItem("Overview workspace", "Ctrl+1", false, false);
                ImGui::MenuItem("Flows workspace", "Ctrl+2", false, false);
                ImGui::MenuItem("Packets workspace", "Ctrl+3", false, false);
                ImGui::MenuItem("Statistics workspace", "Ctrl+4", false, false);
                ImGui::Separator();
                ImGui::MenuItem("Toggle Inspector", "Ctrl+I", false, false);
                ImGui::MenuItem("Clear selection / Close drawer", "Esc", false, false);
                ImGui::Separator();
                ImGui::MenuItem("Pause / Resume capture", "Space", false, false);
                ImGui::MenuItem("Focus packet filter", "/", false, false);
                ImGui::MenuItem("Open PCAP file...", "Ctrl+O", false, false);
                ImGui::EndMenu();
            }
            ImGui::EndMenu();
        }

        // 3. Subtle vertical divider
        ImGui::SameLine(0.0f, scaled(8.0f));
        ImGui::AlignTextToFramePadding();
        ImGui::TextColored(kBorderSoft, "|");
        ImGui::SameLine(0.0f, scaled(8.0f));

        // 4. Adapter Selector
        ImGui::AlignTextToFramePadding();
        ImGui::TextColored(kText3, "Adapter:");
        ImGui::SameLine(0.0f, scaled(4.0f));

        const float adapterW = veryNarrow ? scaled(130.0f) : (narrow ? scaled(170.0f) : scaled(230.0f));
        ImGui::SetNextItemWidth(adapterW);
        ImGui::PushStyleVar(ImGuiStyleVar_FrameRounding, scaled(6.0f));
        ImGui::PushStyleVar(ImGuiStyleVar_FrameBorderSize, 1.0f);
        ImGui::PushStyleColor(ImGuiCol_Border, kBorderSoft);

        const std::string currentAdapterLabel = m_devices.empty()
            ? "No adapters"
            : m_devices[m_selectedDeviceIndex].shortLabel();

        if (m_devices.empty()) {
            ImGui::BeginDisabled();
            ImGui::BeginCombo("##deviceCombo", "No adapters");
            ImGui::EndCombo();
            ImGui::EndDisabled();
        } else if (ImGui::BeginCombo("##deviceCombo", currentAdapterLabel.c_str())) {
            for (int n = 0; n < static_cast<int>(m_devices.size()); n++) {
                const bool is_selected = (m_selectedDeviceIndex == n);
                if (ImGui::Selectable(m_devices[n].shortLabel().c_str(), is_selected)) {
                    m_selectedDeviceIndex = n;
                    m_pcapFileName.clear();
                    clearCaptureView();
                    setPaused(false);
                    if (onDeviceSelected) {
                        onDeviceSelected(m_devices[n].name);
                        m_captureActive = true;
                        setStatus("Capture started.", false);
                    }
                }
                if (is_selected) ImGui::SetItemDefaultFocus();
            }
            ImGui::EndCombo();
        }
        ImGui::PopStyleColor();
        ImGui::PopStyleVar(2);
        if (!m_devices.empty()) {
            ImGui::SetItemTooltip("Adapter: %s\n%s",
                m_devices[m_selectedDeviceIndex].displayLabel().c_str(),
                m_devices[m_selectedDeviceIndex].name.c_str());
        }

        // 5. Start / Stop Button (Tactile rounded pill)
        ImGui::SameLine(0.0f, scaled(6.0f));
        ImGui::PushStyleVar(ImGuiStyleVar_FrameRounding, scaled(6.0f));
        ImGui::PushStyleVar(ImGuiStyleVar_FrameBorderSize, 1.0f);
        ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(scaled(11.0f), scaled(4.0f)));

        if (m_captureActive) {
            ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(kDanger.x, kDanger.y, kDanger.z, 0.18f));
            ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(kDanger.x, kDanger.y, kDanger.z, 0.30f));
            ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImVec4(kDanger.x, kDanger.y, kDanger.z, 0.42f));
            ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(kDanger.x, kDanger.y, kDanger.z, 0.70f));
            ImGui::PushStyleColor(ImGuiCol_Text, kDanger);

            if (ImGui::Button("Stop")) {
                if (onCaptureStopRequested) onCaptureStopRequested();
                m_captureActive = false;
                setStatus("Capture stopped.", false);
            }
            ImGui::PopStyleColor(5);
        } else {
            ImGui::BeginDisabled(m_devices.empty());
            ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(kSuccess.x, kSuccess.y, kSuccess.z, 0.18f));
            ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(kSuccess.x, kSuccess.y, kSuccess.z, 0.30f));
            ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImVec4(kSuccess.x, kSuccess.y, kSuccess.z, 0.42f));
            ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(kSuccess.x, kSuccess.y, kSuccess.z, 0.70f));
            ImGui::PushStyleColor(ImGuiCol_Text, kSuccess);

            if (ImGui::Button("Start")) {
                m_pcapFileName.clear();
                clearCaptureView();
                setPaused(false);
                if (onDeviceSelected) {
                    onDeviceSelected(m_devices[m_selectedDeviceIndex].name);
                    m_captureActive = true;
                    setStatus("Capture started.", false);
                }
            }
            ImGui::PopStyleColor(5);
            ImGui::EndDisabled();
        }
        ImGui::SetItemTooltip(m_captureActive
            ? "Stop the live capture (retained packets stay available for export)"
            : "Start capturing on the selected adapter");

        // 6. Pause / Resume Button
        ImGui::SameLine(0.0f, scaled(5.0f));
        if (m_capturePaused) {
            ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(kWarning.x, kWarning.y, kWarning.z, 0.18f));
            ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(kWarning.x, kWarning.y, kWarning.z, 0.30f));
            ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImVec4(kWarning.x, kWarning.y, kWarning.z, 0.42f));
            ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(kWarning.x, kWarning.y, kWarning.z, 0.70f));
            ImGui::PushStyleColor(ImGuiCol_Text, kWarning);

            if (ImGui::Button("Resume")) {
                setPaused(false);
            }
            ImGui::PopStyleColor(5);
            ImGui::SetItemTooltip("Resume live view updates (Space)");
        } else {
            ImGui::PushStyleColor(ImGuiCol_Button, kBgInput);
            ImGui::PushStyleColor(ImGuiCol_ButtonHovered, kBgHover);
            ImGui::PushStyleColor(ImGuiCol_ButtonActive, kBgActive);
            ImGui::PushStyleColor(ImGuiCol_Border, kBorderSoft);
            ImGui::PushStyleColor(ImGuiCol_Text, kText2);

            if (ImGui::Button("Pause")) {
                setPaused(true);
            }
            ImGui::PopStyleColor(5);
            ImGui::SetItemTooltip("Freeze the live view without stopping capture (Space)");
        }
        ImGui::PopStyleVar(3); // FrameRounding, FrameBorderSize, FramePadding

        // 7. Subtle divider before filter
        ImGui::SameLine(0.0f, scaled(8.0f));
        ImGui::AlignTextToFramePadding();
        ImGui::TextColored(kBorderSoft, "|");
        ImGui::SameLine(0.0f, scaled(8.0f));

        // 8. BPF Filter
        ImGui::AlignTextToFramePadding();
        ImGui::TextColored(kText3, "Filter:");
        ImGui::SameLine(0.0f, scaled(5.0f));

        const float bpfW = veryNarrow ? scaled(95.0f) : (narrow ? scaled(130.0f) : scaled(180.0f));
        ImGui::SetNextItemWidth(bpfW);
        ImGui::PushStyleVar(ImGuiStyleVar_FrameRounding, scaled(6.0f));
        ImGui::PushStyleVar(ImGuiStyleVar_FrameBorderSize, 1.0f);
        ImGui::PushStyleColor(ImGuiCol_Border, (m_bpfFilter[0] != '\0') ? kAccentSoft : kBorderSoft);

        if (ImGui::InputTextWithHint("##bpfFilter", "tcp port 443",
                m_bpfFilter, sizeof(m_bpfFilter), ImGuiInputTextFlags_EnterReturnsTrue)) {
            std::string error;
            if (onBpfFilterRequested && onBpfFilterRequested(m_bpfFilter, error)) {
                setStatus(m_bpfFilter[0] == '\0' ? "BPF filter cleared." : "BPF filter applied.", false);
            } else {
                setStatus(error.empty() ? "Unable to apply BPF filter." : error, true);
            }
        }
        ImGui::PopStyleColor();
        ImGui::PopStyleVar(2);

        if (m_bpfFilter[0] != '\0') {
            ImGui::SameLine(0.0f, scaled(4.0f));
            if (ImGui::SmallButton("x##clearBpf")) {
                m_bpfFilter[0] = '\0';
                std::string error;
                if (onBpfFilterRequested) onBpfFilterRequested(m_bpfFilter, error);
                setStatus("BPF filter cleared.", false);
            }
            ImGui::SetItemTooltip("Clear active BPF filter");
        } else {
            ImGui::SetItemTooltip("Capture filter (BPF syntax) — press Enter to apply.\nOnly affects what is captured, not what is shown.");
        }

        // 9. Right section: Inspector toggle + Status Pill Badge
        const float rightSectionW = scaled(200.0f);
        const float cursorX = ImGui::GetCursorPosX();
        const float targetRightX = ImGui::GetWindowWidth() - rightSectionW - scaled(16.0f);
        if (targetRightX > cursorX + scaled(16.0f)) {
            ImGui::SameLine(targetRightX);
        } else {
            ImGui::SameLine(0.0f, scaled(12.0f));
        }

        // Inspector Toggle Button
        {
            const ImGuiViewport* vp = ImGui::GetMainViewport();
            const bool isDrawerMode = vp ? (vp->WorkSize.x < scaled(1100.0f)) : false;
            const bool inspectorActive = isDrawerMode
                ? (m_inspectorOpen && (m_inspectorSubject != InspectorSubject::None || m_drawerExplicitlyOpened))
                : m_inspectorOpen;

            ImGui::PushStyleVar(ImGuiStyleVar_FrameRounding, scaled(6.0f));
            ImGui::PushStyleVar(ImGuiStyleVar_FrameBorderSize, 1.0f);
            ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(scaled(9.0f), scaled(3.5f)));
            if (inspectorActive) {
                ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(kAccent.x, kAccent.y, kAccent.z, 0.14f));
                ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(kAccent.x, kAccent.y, kAccent.z, 0.22f));
                ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImVec4(kAccent.x, kAccent.y, kAccent.z, 0.30f));
                ImGui::PushStyleColor(ImGuiCol_Border, kAccent);
                ImGui::PushStyleColor(ImGuiCol_Text, kAccent);
            } else {
                ImGui::PushStyleColor(ImGuiCol_Button, kBgInput);
                ImGui::PushStyleColor(ImGuiCol_ButtonHovered, kBgHover);
                ImGui::PushStyleColor(ImGuiCol_ButtonActive, kBgActive);
                ImGui::PushStyleColor(ImGuiCol_Border, kBorderSoft);
                ImGui::PushStyleColor(ImGuiCol_Text, kText3);
            }
            if (ImGui::Button("Inspector")) {
                toggleInspector();
            }
            ImGui::PopStyleColor(5);
            ImGui::PopStyleVar(3);
            ImGui::SetItemTooltip("%s the details inspector (Ctrl+I)", inspectorActive ? "Hide" : "Show");
        }

        // Status Pill Badge (Live / Paused / Idle)
        ImGui::SameLine(0.0f, scaled(8.0f));
        {
            const bool paused = m_capturePaused;
            const bool live = !paused && m_currentMbps > 0.0001f;
            const float pulse = live
                ? 0.55f + 0.45f * (0.5f + 0.5f * std::sin(static_cast<float>(glfwGetTime()) * 3.0f))
                : 1.0f;
            const ImVec4 dotColor = paused
                ? kWarning
                : live
                    ? ImVec4(kSuccess.x, kSuccess.y, kSuccess.z, pulse)
                    : ImVec4(kText3.x, kText3.y, kText3.z, 1.0f);
            const ImVec4 badgeBg = paused
                ? ImVec4(kWarning.x, kWarning.y, kWarning.z, 0.14f)
                : live
                    ? ImVec4(kSuccess.x, kSuccess.y, kSuccess.z, 0.14f)
                    : ImVec4(kBgInput.x, kBgInput.y, kBgInput.z, 0.80f);
            const ImVec4 badgeBorder = paused
                ? ImVec4(kWarning.x, kWarning.y, kWarning.z, 0.55f)
                : live
                    ? ImVec4(kSuccess.x, kSuccess.y, kSuccess.z, 0.55f)
                    : kBorderSoft;

            const char* label = paused ? "Paused" : live ? "Live" : "Idle";

            ImGui::PushStyleVar(ImGuiStyleVar_FrameRounding, scaled(10.0f));
            ImGui::PushStyleVar(ImGuiStyleVar_FrameBorderSize, 1.0f);
            ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(scaled(9.0f), scaled(3.5f)));
            ImGui::PushStyleColor(ImGuiCol_Button, badgeBg);
            ImGui::PushStyleColor(ImGuiCol_ButtonHovered, badgeBg);
            ImGui::PushStyleColor(ImGuiCol_ButtonActive, badgeBg);
            ImGui::PushStyleColor(ImGuiCol_Border, badgeBorder);
            ImGui::PushStyleColor(ImGuiCol_Text, dotColor);

            std::string badgeText = label;
            ImGui::SmallButton(badgeText.c_str());

            ImGui::PopStyleColor(5);
            ImGui::PopStyleVar(3);
            ImGui::SetItemTooltip(m_captureActive
                ? (paused ? "Capture is paused (Space to resume)" : "Live capture is streaming")
                : "Engine is idle (Select adapter and click Start)");
        }

        ImGui::EndMenuBar();
        ImGui::PopStyleVar(2);
    }

    void GuiLayer::renderControlBar() {
        // Unified directly into the top command bar (renderTopBar) to eliminate
        // fragmented rows and maximize vertical space for network data.
    }

    bool GuiLayer::encryptedDnsDominates() const {
        // A handful of DoH packets alongside healthy plaintext DNS is normal.
        // The notice is for the case where name resolution has genuinely moved
        // off the wire and the hostname columns are going to stay empty.
        //
        // The bar is low deliberately: a DoH connection is identified by its
        // ClientHello SNI, and browsers reuse one connection for every lookup,
        // so a handful of sightings can already mean all resolution is hidden.
        constexpr uint64_t minimumEvidence = 3;
        return m_session.encryptedDnsPackets() >= minimumEvidence
            && m_session.encryptedDnsPackets() > m_session.plaintextDnsResponses() * 2;
    }

    void GuiLayer::renderEncryptedDnsNotice() {
        // ECH alone is not banner-worthy — most Cloudflare-fronted domains
        // advertise it, so it would show on nearly every capture. It is reported
        // as a standing fact in the Statistics view instead.
        const bool show = !m_dnsNoticeDismissed && encryptedDnsDominates();
        if (!show) return;

        ImGui::PushStyleColor(ImGuiCol_ChildBg,
            ImVec4(kWarning.x, kWarning.y, kWarning.z, kIsDarkTheme ? 0.10f : 0.16f));
        ImGui::PushStyleColor(ImGuiCol_Border,
            ImVec4(kWarning.x, kWarning.y, kWarning.z, 0.45f));
        ImGui::PushStyleVar(ImGuiStyleVar_ChildRounding, 8.0f);
        ImGui::PushStyleVar(ImGuiStyleVar_ChildBorderSize, 1.0f);
        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(14, 8));

        const float height = ImGui::GetFrameHeight() + 20.0f;
        ImGui::SetCursorPosX(ImGui::GetCursorPosX() + 18.0f);
        ImGui::BeginChild("##dnsNotice",
            ImVec2(ImGui::GetContentRegionAvail().x - 18.0f, height), true,
            ImGuiWindowFlags_NoScrollbar);

        drawDot(kWarning, 4.0f);
        ImGui::SameLine();
        ImGui::TextColored(kText1, "Encrypted DNS in use.");
        ImGui::SameLine();
        ImGui::TextColored(kText2, m_session.echAdvertised()
            ? "Name resolution is hidden, and Encrypted Client Hello was advertised, so some hostnames will show only an IP."
            : "Name resolution is not visible on the wire, so hostnames come only from TLS/QUIC SNI and may be incomplete.");

        ImGui::SameLine(ImGui::GetContentRegionMax().x - 70.0f);
        if (ImGui::SmallButton("Dismiss")) {
            m_dnsNoticeDismissed = true;
        }

        ImGui::EndChild();
        ImGui::PopStyleVar(3);
        ImGui::PopStyleColor(2);
        ImGui::Dummy(ImVec2(0, 4));
    }

} // namespace ui
