#include "imgui_overlay/menu_ui.h"
#include "imgui_overlay/overlay.h"
#include "il2cpp/il2cpp_api.h"
#include "il2cpp/il2cpp_inspector.h"
#include "ue4/ue4_inspector.h"
#include "stealth/stealth.h"
#include "stealth/protection_detector.h"

#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

#include "imgui.h"

namespace menu_ui {

namespace {

bool g_menu_open = false;

std::vector<il2cpp_inspector::ImageEntry> g_images;
int g_selected_image = -1;

std::vector<il2cpp_inspector::ClassEntry> g_classes;
int g_selected_class = -1;
char g_class_filter[128] = "";

std::vector<il2cpp_inspector::MethodEntry> g_methods;
std::vector<il2cpp_inspector::FieldEntry> g_fields;

int g_selected_instance = -1;
int g_custom_patch_int = 9999;
std::string g_status_msg;

char g_ue4_pattern[256] = "F4 4F BE A9 FD 7B 01 A9";
std::vector<uintptr_t> g_ue4_scan_results;
char g_ue4_rva_hex[32] = "0x0";
char g_ue4_guobj_hex[32] = "0x0";
char g_ue4_fname_hex[32] = "0x0";
int g_ue4_selected_ptr = -1;
char g_ue4_manual_ptr_hex[32] = "0x0";
char g_ue4_field_off_hex[32] = "0x0";
int g_ue4_edit_int = 0;
float g_ue4_edit_float = 0.0f;
std::string g_ue4_status;

void RefreshImages() {
    g_images = il2cpp_inspector::GetImages();
    g_selected_image = -1;
    g_classes.clear();
    g_selected_class = -1;
    g_methods.clear();
    g_fields.clear();
}

void SelectClass(int idx) {
    g_selected_class = idx;
    if (idx >= 0 && idx < static_cast<int>(g_classes.size())) {
        Il2CppClass *klass = g_classes[idx].klass;
        g_methods = il2cpp_inspector::GetMethods(klass);
        g_fields = il2cpp_inspector::GetFields(klass);
    } else {
        g_methods.clear();
        g_fields.clear();
    }
}

void RenderExplorerTab() {
    if (ImGui::Button("Refresh Assemblies")) {
        RefreshImages();
    }
    ImGui::SameLine();
    if (ImGui::Button("Dump dump.cs")) {
        std::string out_dir = overlay::GetAppDataDir();
        std::string path = out_dir.empty() ? "/data/local/tmp/dump.cs" : (out_dir + "/files/dump.cs");
        size_t cnt = 0;
        if (il2cpp_inspector::DumpAllCs(path, cnt)) {
            char buf[256];
            std::snprintf(buf, sizeof(buf), "Dumped %zu classes to %s", cnt, path.c_str());
            g_status_msg = buf;
        } else {
            g_status_msg = "Dump failed (check path permissions)";
        }
    }

    if (!g_status_msg.empty()) {
        ImGui::TextWrapped("%s", g_status_msg.c_str());
    }

    if (g_images.empty()) {
        ImGui::TextDisabled("No assemblies loaded yet.");
        return;
    }

    const char *preview = (g_selected_image >= 0) ? g_images[g_selected_image].name.c_str() : "Select Assembly";
    if (ImGui::BeginCombo("Assembly", preview)) {
        for (int i = 0; i < static_cast<int>(g_images.size()); ++i) {
            bool sel = (i == g_selected_image);
            if (ImGui::Selectable(g_images[i].name.c_str(), sel)) {
                g_selected_image = i;
                g_classes = il2cpp_inspector::GetClasses(g_images[i].image, g_class_filter);
                g_selected_class = -1;
                g_methods.clear();
                g_fields.clear();
            }
        }
        ImGui::EndCombo();
    }

    if (g_selected_image >= 0) {
        if (ImGui::InputText("Filter Class", g_class_filter, sizeof(g_class_filter))) {
            g_classes = il2cpp_inspector::GetClasses(g_images[g_selected_image].image, g_class_filter);
            g_selected_class = -1;
        }

        ImGui::BeginChild("ClassList", ImVec2(0, 320), true);
        for (int i = 0; i < static_cast<int>(g_classes.size()); ++i) {
            std::string label = g_classes[i].ns.empty()
                                    ? g_classes[i].name
                                    : (g_classes[i].ns + "." + g_classes[i].name);
            if (ImGui::Selectable(label.c_str(), i == g_selected_class)) {
                SelectClass(i);
            }
        }
        ImGui::EndChild();
    }
}

void RenderMethodsTab() {
    if (g_selected_class < 0 || g_methods.empty()) {
        ImGui::TextDisabled("Select a class in Explorer tab first.");
        return;
    }

    ImGui::InputInt("Custom Int Patch", &g_custom_patch_int);
    bool safe_mode = stealth::IsSafeModeEnabled();
    if (safe_mode) {
        ImGui::TextColored(ImVec4(1.0f, 0.75f, 0.2f, 1.0f),
                           "Safe Mode Active: .text patching disabled (RASP/Anti-Cheat detected)");
    }

    ImGui::BeginChild("MethodList", ImVec2(0, 0), true);
    for (size_t i = 0; i < g_methods.size(); ++i) {
        const auto &m = g_methods[i];
        ImGui::PushID(static_cast<int>(i));

        ImGui::Text("%s%s %s(%u) [RVA: 0x%lx]",
                    m.is_static ? "static " : "",
                    m.return_type.c_str(),
                    m.name.c_str(),
                    m.param_count,
                    static_cast<unsigned long>(m.rva));

        if (!safe_mode) {
            bool traced = il2cpp_inspector::IsMethodTraced(m.info);
            if (ImGui::Button(traced ? "Untrace" : "Trace")) {
                il2cpp_inspector::ToggleTraceMethod(m.info, m.name);
            }
            ImGui::SameLine();
            if (ImGui::Button("Patch True")) {
                il2cpp_inspector::ApplyMethodPatch(m.info, hook::PatchPreset::ReturnTrue);
            }
            ImGui::SameLine();
            if (ImGui::Button("Patch False")) {
                il2cpp_inspector::ApplyMethodPatch(m.info, hook::PatchPreset::ReturnFalse);
            }
            ImGui::SameLine();
            if (ImGui::Button("Patch Int")) {
                il2cpp_inspector::ApplyMethodPatch(m.info, hook::PatchPreset::ReturnInt32, g_custom_patch_int);
            }
            if (il2cpp_inspector::IsMethodPatched(m.info)) {
                ImGui::SameLine();
                if (ImGui::Button("Restore")) {
                    il2cpp_inspector::RestoreMethodPatch(m.info);
                }
            }
            ImGui::SameLine();
        }
        if (m.param_count == 0 && m.is_static) {
            if (ImGui::Button("Invoke")) {
                std::string res;
                il2cpp_inspector::InvokeZeroArgMethod(m.info, nullptr, res);
                g_status_msg = m.name + " -> " + res;
            }
        }

        ImGui::Separator();
        ImGui::PopID();
    }
    ImGui::EndChild();
}

void RenderInspectorTab() {
    auto instances = il2cpp_inspector::GetCapturedInstances();
    if (ImGui::Button("Clear Instances")) {
        il2cpp_inspector::ClearCapturedInstances();
        g_selected_instance = -1;
    }

    const char *inst_preview = "Static / None";
    void *active_ptr = nullptr;
    if (g_selected_instance >= 0 && g_selected_instance < static_cast<int>(instances.size())) {
        inst_preview = instances[g_selected_instance].label.c_str();
        active_ptr = instances[g_selected_instance].ptr;
    }

    if (ImGui::BeginCombo("Captured Instance", inst_preview)) {
        if (ImGui::Selectable("Static / None", g_selected_instance == -1)) {
            g_selected_instance = -1;
        }
        for (int i = 0; i < static_cast<int>(instances.size()); ++i) {
            if (ImGui::Selectable(instances[i].label.c_str(), i == g_selected_instance)) {
                g_selected_instance = i;
            }
        }
        ImGui::EndCombo();
    }

    if (g_fields.empty()) {
        ImGui::TextDisabled("Select a class in Explorer tab to inspect fields.");
        return;
    }

    ImGui::BeginChild("FieldList", ImVec2(0, 0), true);
    for (size_t i = 0; i < g_fields.size(); ++i) {
        const auto &f = g_fields[i];
        ImGui::PushID(static_cast<int>(i));

        std::string val;
        il2cpp_inspector::ReadFieldValue(f, active_ptr, val);
        ImGui::Text("%s%s %s (0x%zx) = %s",
                    f.is_static ? "static " : "",
                    f.type_name.c_str(),
                    f.name.c_str(),
                    f.offset,
                    val.c_str());

        if (f.is_static || active_ptr != nullptr) {
            if (f.type_enum == il2cpp_api::IL2CPP_TYPE_BOOLEAN) {
                if (ImGui::Button("Set True")) il2cpp_inspector::WriteFieldBool(f, active_ptr, true);
                ImGui::SameLine();
                if (ImGui::Button("Set False")) il2cpp_inspector::WriteFieldBool(f, active_ptr, false);
            } else if (f.type_enum == il2cpp_api::IL2CPP_TYPE_I4) {
                static int edit_i = 0;
                ImGui::SetNextItemWidth(160);
                ImGui::InputInt("##intval", &edit_i);
                ImGui::SameLine();
                if (ImGui::Button("Apply Int")) il2cpp_inspector::WriteFieldInt(f, active_ptr, edit_i);
            } else if (f.type_enum == il2cpp_api::IL2CPP_TYPE_R4) {
                static float edit_f = 0.0f;
                ImGui::SetNextItemWidth(160);
                ImGui::InputFloat("##fltval", &edit_f);
                ImGui::SameLine();
                if (ImGui::Button("Apply Float")) il2cpp_inspector::WriteFieldFloat(f, active_ptr, edit_f);
            }
        }

        ImGui::Separator();
        ImGui::PopID();
    }
    ImGui::EndChild();
}

void RenderUe4Tab() {
    if (!ue4_inspector::IsInitialized()) {
        ImGui::TextDisabled("libUE4.so not detected in this process.");
        return;
    }

    ImGui::Text("libUE4.so Base: 0x%lx (Size: 0x%zx)",
                static_cast<unsigned long>(ue4_inspector::GetBaseAddress()),
                ue4_inspector::GetModuleSize());

    if (!g_ue4_status.empty()) {
        ImGui::TextWrapped("%s", g_ue4_status.c_str());
    }

    ImGui::Separator();
    ImGui::Text("Direct RVA Instrument & Patch:");
    ImGui::SetNextItemWidth(220);
    ImGui::InputText("RVA (hex)", g_ue4_rva_hex, sizeof(g_ue4_rva_hex));
    ImGui::SameLine();
    ImGui::SetNextItemWidth(160);
    ImGui::InputInt("Int##ue4", &g_custom_patch_int);

    uintptr_t parsed_rva = static_cast<uintptr_t>(std::strtoull(g_ue4_rva_hex, nullptr, 16));
    bool safe_mode = stealth::IsSafeModeEnabled();
    if (safe_mode) {
        ImGui::TextColored(ImVec4(1.0f, 0.75f, 0.2f, 1.0f),
                           "Safe Mode Active: RVA .text hooks/patches locked");
    } else if (parsed_rva != 0) {
        bool traced = ue4_inspector::IsRvaTraced(parsed_rva);
        if (ImGui::Button(traced ? "Untrace RVA" : "Trace RVA")) {
            ue4_inspector::ToggleTraceRva(parsed_rva, g_ue4_rva_hex);
        }
        ImGui::SameLine();
        if (ImGui::Button("Patch True##ue4")) {
            ue4_inspector::ApplyPatchRva(parsed_rva, hook::PatchPreset::ReturnTrue);
        }
        ImGui::SameLine();
        if (ImGui::Button("Patch False##ue4")) {
            ue4_inspector::ApplyPatchRva(parsed_rva, hook::PatchPreset::ReturnFalse);
        }
        ImGui::SameLine();
        if (ImGui::Button("Patch Int##ue4")) {
            ue4_inspector::ApplyPatchRva(parsed_rva, hook::PatchPreset::ReturnInt32, g_custom_patch_int);
        }
        if (ue4_inspector::IsRvaPatched(parsed_rva)) {
            ImGui::SameLine();
            if (ImGui::Button("Restore##ue4")) {
                ue4_inspector::RestorePatchRva(parsed_rva);
            }
        }
    }

    ImGui::Separator();
    ImGui::Text("AOB / Pattern Scanner (r-xp):");
    ImGui::InputText("Pattern", g_ue4_pattern, sizeof(g_ue4_pattern));
    if (ImGui::Button("Scan libUE4.so")) {
        g_ue4_scan_results = ue4_inspector::FindPattern(g_ue4_pattern, 32);
        char buf[64];
        std::snprintf(buf, sizeof(buf), "Found %zu matches", g_ue4_scan_results.size());
        g_ue4_status = buf;
    }

    if (!g_ue4_scan_results.empty()) {
        ImGui::BeginChild("Ue4ScanList", ImVec2(0, 140), true);
        for (size_t i = 0; i < g_ue4_scan_results.size(); ++i) {
            uintptr_t rva = g_ue4_scan_results[i];
            char lbl[48];
            std::snprintf(lbl, sizeof(lbl), "0x%lx", static_cast<unsigned long>(rva));
            if (ImGui::Selectable(lbl, false)) {
                std::snprintf(g_ue4_rva_hex, sizeof(g_ue4_rva_hex), "0x%lx",
                              static_cast<unsigned long>(rva));
            }
        }
        ImGui::EndChild();
    }

    ImGui::Separator();
    ImGui::Text("Pointer & Field Memory Editor:");
    auto ptrs = ue4_inspector::GetCapturedPtrs();
    const char *ptr_preview = "Manual Pointer";
    uintptr_t active_ptr = static_cast<uintptr_t>(std::strtoull(g_ue4_manual_ptr_hex, nullptr, 16));
    if (g_ue4_selected_ptr >= 0 && g_ue4_selected_ptr < static_cast<int>(ptrs.size())) {
        ptr_preview = ptrs[g_ue4_selected_ptr].label.c_str();
        active_ptr = ptrs[g_ue4_selected_ptr].ptr;
    }

    if (ImGui::BeginCombo("Captured x0", ptr_preview)) {
        if (ImGui::Selectable("Manual Pointer", g_ue4_selected_ptr == -1)) {
            g_ue4_selected_ptr = -1;
        }
        for (int i = 0; i < static_cast<int>(ptrs.size()); ++i) {
            if (ImGui::Selectable(ptrs[i].label.c_str(), i == g_ue4_selected_ptr)) {
                g_ue4_selected_ptr = i;
            }
        }
        ImGui::EndCombo();
    }
    if (g_ue4_selected_ptr == -1) {
        ImGui::InputText("Manual Ptr (hex)", g_ue4_manual_ptr_hex, sizeof(g_ue4_manual_ptr_hex));
    }
    ImGui::InputText("Field Offset (hex)", g_ue4_field_off_hex, sizeof(g_ue4_field_off_hex));
    uintptr_t field_off = static_cast<uintptr_t>(std::strtoull(g_ue4_field_off_hex, nullptr, 16));

    if (active_ptr != 0) {
        uintptr_t target_addr = active_ptr + field_off;
        int32_t cur_i = 0;
        float cur_f = 0.0f;
        ue4_inspector::ReadMemoryBytes(target_addr, &cur_i, sizeof(cur_i));
        ue4_inspector::ReadMemoryBytes(target_addr, &cur_f, sizeof(cur_f));
        ImGui::Text("Addr 0x%lx -> int32: %d | float: %.4f",
                    static_cast<unsigned long>(target_addr), cur_i, cur_f);

        ImGui::SetNextItemWidth(160);
        ImGui::InputInt("New Int", &g_ue4_edit_int);
        ImGui::SameLine();
        if (ImGui::Button("Write Int")) {
            ue4_inspector::WriteMemoryBytes(target_addr, &g_ue4_edit_int, sizeof(g_ue4_edit_int));
        }

        ImGui::SetNextItemWidth(160);
        ImGui::InputFloat("New Float", &g_ue4_edit_float);
        ImGui::SameLine();
        if (ImGui::Button("Write Float")) {
            ue4_inspector::WriteMemoryBytes(target_addr, &g_ue4_edit_float, sizeof(g_ue4_edit_float));
        }
    }

    ImGui::Separator();
    ImGui::Text("UObject Dumper (UE4.23+ FNamePool):");
    ImGui::InputText("GUObjectArray RVA", g_ue4_guobj_hex, sizeof(g_ue4_guobj_hex));
    ImGui::InputText("FNamePool RVA", g_ue4_fname_hex, sizeof(g_ue4_fname_hex));
    if (ImGui::Button("Dump UObjects")) {
        uintptr_t gu = static_cast<uintptr_t>(std::strtoull(g_ue4_guobj_hex, nullptr, 16));
        uintptr_t fn = static_cast<uintptr_t>(std::strtoull(g_ue4_fname_hex, nullptr, 16));
        std::string out_dir = overlay::GetAppDataDir();
        std::string path = out_dir.empty() ? "/data/local/tmp/ue4_objects.txt" : (out_dir + "/files/ue4_objects.txt");
        size_t cnt = 0;
        if (ue4_inspector::DumpUObjects(gu, fn, path, cnt)) {
            char buf[256];
            std::snprintf(buf, sizeof(buf), "Dumped %zu UObjects to %s", cnt, path.c_str());
            g_ue4_status = buf;
        } else {
            g_ue4_status = "UObject dump failed (verify RVAs & permissions)";
        }
    }
}

void RenderStealthTab() {
    ImGui::Text("Package: %s", overlay::GetPackageName().c_str());
    ImGui::Text("IL2CPP Ready: %s (Base: 0x%lx)",
                il2cpp_api::IsInitialized() ? "Yes" : "No",
                static_cast<unsigned long>(il2cpp_api::GetBaseAddress()));
    ImGui::Text("libUE4.so Ready: %s (Base: 0x%lx)",
                ue4_inspector::IsInitialized() ? "Yes" : "No",
                static_cast<unsigned long>(ue4_inspector::GetBaseAddress()));

    bool maps_filter = stealth::IsMapsFilterEnabled();
    if (ImGui::Checkbox("Filter /proc/self/maps, mountinfo & status", &maps_filter)) {
        stealth::SetMapsFilterEnabled(maps_filter);
    }

    bool safe_mode = stealth::IsSafeModeEnabled();
    if (ImGui::Checkbox("Safe Mode (Block .text Mutation on RASP)", &safe_mode)) {
        stealth::SetSafeMode(safe_mode);
    }

    ImGui::Separator();
    ImGui::Text("Protection & Security Radar:");
    if (ImGui::Button("Rescan Protections")) {
        stealth::ScanLoadedProtections();
    }
    const auto &rep = stealth::GetLastProtectionReport();
    if (rep.detections.empty()) {
        ImGui::TextColored(ImVec4(0.4f, 0.9f, 0.4f, 1.0f), "No known native RASP/Anti-Cheat/Packer detected.");
    } else {
        for (const auto &d : rep.detections) {
            ImGui::BulletText("[%s] %s (0x%lx)\n  %s",
                              stealth::CategoryToString(d.category),
                              d.vendor.c_str(),
                              static_cast<unsigned long>(d.base_address),
                              d.lib_name.c_str());
        }
    }

    ImGui::Separator();
    ImGui::Text("Active IL2CPP Traces:");
    auto traced = il2cpp_inspector::GetTracedMethods();
    for (const auto &t : traced) {
        ImGui::BulletText("%s | hits: %llu | last this: 0x%lx",
                          t.label.c_str(),
                          static_cast<unsigned long long>(t.hit_count),
                          static_cast<unsigned long>(reinterpret_cast<uintptr_t>(t.last_instance)));
    }

    ImGui::Text("Active UE4 RVA Traces:");
    auto ue4_traced = ue4_inspector::GetTracedRvas();
    for (const auto &t : ue4_traced) {
        ImGui::BulletText("%s | hits: %llu | last x0: 0x%lx",
                          t.label.c_str(),
                          static_cast<unsigned long long>(t.hit_count),
                          static_cast<unsigned long>(t.last_x0));
    }
}

} // namespace

void Render() {
    ImGui::SetNextWindowPos(ImVec2(40, 120), ImGuiCond_FirstUseEver);
    ImGui::SetNextWindowBgAlpha(0.85f);
    ImGui::Begin("##ToggleBtn", nullptr,
                 ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_AlwaysAutoResize);
    if (ImGui::Button(g_menu_open ? "Hide Runtime Tool" : "Runtime Tool")) {
        g_menu_open = !g_menu_open;
    }
    ImGui::End();

    if (!g_menu_open) {
        return;
    }

    ImGui::SetNextWindowSize(ImVec2(760, 640), ImGuiCond_FirstUseEver);
    if (ImGui::Begin("Zygisk ImGui Runtime Inspector (IL2CPP / UE4)", &g_menu_open)) {
        if (ImGui::BeginTabBar("MainTabs")) {
            if (ue4_inspector::IsInitialized()) {
                if (ImGui::BeginTabItem("UE4 Inspector")) {
                    RenderUe4Tab();
                    ImGui::EndTabItem();
                }
            }
            if (il2cpp_api::IsInitialized() || !ue4_inspector::IsInitialized()) {
                if (ImGui::BeginTabItem("IL2CPP Explorer")) {
                    RenderExplorerTab();
                    ImGui::EndTabItem();
                }
                if (ImGui::BeginTabItem("Methods & Patch")) {
                    RenderMethodsTab();
                    ImGui::EndTabItem();
                }
                if (ImGui::BeginTabItem("Object Inspector")) {
                    RenderInspectorTab();
                    ImGui::EndTabItem();
                }
            }
            if (!ue4_inspector::IsInitialized()) {
                if (ImGui::BeginTabItem("UE4 Inspector")) {
                    RenderUe4Tab();
                    ImGui::EndTabItem();
                }
            }
            if (ImGui::BeginTabItem("Stealth & Traces")) {
                RenderStealthTab();
                ImGui::EndTabItem();
            }
            ImGui::EndTabBar();
        }
    }
    ImGui::End();
}

} // namespace menu_ui
