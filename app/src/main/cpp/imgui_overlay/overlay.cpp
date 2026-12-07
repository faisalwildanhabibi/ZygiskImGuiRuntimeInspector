#include "imgui_overlay/overlay.h"
#include "imgui_overlay/menu_ui.h"
#include "hook/hook_manager.h"
#include "stealth/obfuscate.h"

#include <EGL/egl.h>
#include <GLES3/gl3.h>
#include <android/input.h>
#include <atomic>
#include <mutex>

#include "dobby.h"
#include "imgui.h"
#include "imgui_impl_opengl3.h"

namespace overlay {

namespace {

std::string g_package_name;
std::string g_app_data_dir;
std::atomic<bool> g_imgui_ready{false};
std::mutex g_render_mutex;

EGLBoolean (*orig_eglSwapBuffers)(EGLDisplay dpy, EGLSurface surface) = nullptr;
void (*orig_initializeMotionEvent)(void *thiz, void *event, const void *msg) = nullptr;

void HandleTouchEvent(const AInputEvent *event) {
    if (!g_imgui_ready.load() || !event) return;
    if (AInputEvent_getType(event) != AINPUT_EVENT_TYPE_MOTION) return;

    ImGuiIO &io = ImGui::GetIO();
    int32_t action = AMotionEvent_getAction(event) & AMOTION_EVENT_ACTION_MASK;
    float x = AMotionEvent_getX(event, 0);
    float y = AMotionEvent_getY(event, 0);

    io.AddMousePosEvent(x, y);
    if (action == AMOTION_EVENT_ACTION_DOWN || action == AMOTION_EVENT_ACTION_POINTER_DOWN) {
        io.AddMouseButtonEvent(0, true);
    } else if (action == AMOTION_EVENT_ACTION_UP || action == AMOTION_EVENT_ACTION_POINTER_UP ||
               action == AMOTION_EVENT_ACTION_CANCEL) {
        io.AddMouseButtonEvent(0, false);
    }
}

void HookedInitializeMotionEvent(void *thiz, void *event, const void *msg) {
    orig_initializeMotionEvent(thiz, event, msg);
    HandleTouchEvent(static_cast<const AInputEvent *>(event));
}

void SetupImGui(int width, int height) {
    IMGUI_CHECKVERSION();
    ImGui::CreateContext();

    ImGuiIO &io = ImGui::GetIO();
    io.IniFilename = nullptr;
    io.DisplaySize = ImVec2(static_cast<float>(width), static_cast<float>(height));

    ImGui::StyleColorsDark();
    ImGuiStyle &style = ImGui::GetStyle();
    float scale = (width > 1200) ? 2.4f : 1.8f;
    style.ScaleAllSizes(scale);
    io.FontGlobalScale = scale;

    ImGui_ImplOpenGL3_Init("#version 300 es");
    g_imgui_ready.store(true);
}

EGLBoolean HookedEglSwapBuffers(EGLDisplay dpy, EGLSurface surface) {
    std::lock_guard<std::mutex> lock(g_render_mutex);

    EGLint width = 0, height = 0;
    eglQuerySurface(dpy, surface, EGL_WIDTH, &width);
    eglQuerySurface(dpy, surface, EGL_HEIGHT, &height);

    if (width > 0 && height > 0) {
        if (!g_imgui_ready.load()) {
            SetupImGui(width, height);
        } else {
            ImGui::GetIO().DisplaySize = ImVec2(static_cast<float>(width), static_cast<float>(height));
        }

        ImGui_ImplOpenGL3_NewFrame();
        ImGui::NewFrame();

        menu_ui::Render();

        ImGui::Render();
        ImGui_ImplOpenGL3_RenderDrawData(ImGui::GetDrawData());
    }

    return orig_eglSwapBuffers(dpy, surface);
}

} // namespace

bool Initialize(const std::string &package_name, const std::string &app_data_dir) {
    g_package_name = package_name;
    g_app_data_dir = app_data_dir;

    void *egl_swap = DobbySymbolResolver(OBF("libEGL.so"), OBF("eglSwapBuffers"));
    if (!egl_swap) {
        return false;
    }

    if (!hook::InstallHook(egl_swap, reinterpret_cast<void *>(HookedEglSwapBuffers),
                           reinterpret_cast<void **>(&orig_eglSwapBuffers))) {
        return false;
    }

    void *init_motion = DobbySymbolResolver(
        OBF("libinput.so"),
        OBF("_ZN7android13InputConsumer21initializeMotionEventEPNS_11MotionEventEPKNS_12InputMessageE"));
    if (init_motion) {
        hook::InstallHook(init_motion, reinterpret_cast<void *>(HookedInitializeMotionEvent),
                          reinterpret_cast<void **>(&orig_initializeMotionEvent));
    }

    return true;
}

const std::string &GetPackageName() {
    return g_package_name;
}

const std::string &GetAppDataDir() {
    return g_app_data_dir;
}

} // namespace overlay
