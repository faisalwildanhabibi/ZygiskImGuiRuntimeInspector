#pragma once

#include "hook/hook_manager.h"
#include "il2cpp/il2cpp_api.h"

#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace il2cpp_inspector {

struct ImageEntry {
    std::string name;
    const Il2CppImage *image = nullptr;
};

struct ClassEntry {
    std::string name;
    std::string ns;
    Il2CppClass *klass = nullptr;
};

struct MethodEntry {
    std::string name;
    std::string return_type;
    uint32_t param_count = 0;
    uintptr_t rva = 0;
    bool is_static = false;
    const MethodInfo *info = nullptr;
};

struct FieldEntry {
    std::string name;
    std::string type_name;
    int type_enum = 0;
    size_t offset = 0;
    bool is_static = false;
    FieldInfo *info = nullptr;
};

struct TracedMethodState {
    const MethodInfo *info = nullptr;
    std::string label;
    uint64_t hit_count = 0;
    void *last_instance = nullptr;
    bool active = false;
};

struct CapturedInstance {
    void *ptr = nullptr;
    Il2CppClass *klass = nullptr;
    std::string label;
};

std::vector<ImageEntry> GetImages();
std::vector<ClassEntry> GetClasses(const Il2CppImage *image, const std::string &filter = "");
std::vector<MethodEntry> GetMethods(Il2CppClass *klass);
std::vector<FieldEntry> GetFields(Il2CppClass *klass);

bool DumpAllCs(const std::string &output_path, size_t &out_class_count);

bool ToggleTraceMethod(const MethodInfo *method, const std::string &label);
bool IsMethodTraced(const MethodInfo *method);
std::vector<TracedMethodState> GetTracedMethods();
std::vector<CapturedInstance> GetCapturedInstances();
void ClearCapturedInstances();

bool ApplyMethodPatch(const MethodInfo *method, hook::PatchPreset preset, int32_t custom_int = 0);
bool RestoreMethodPatch(const MethodInfo *method);
bool IsMethodPatched(const MethodInfo *method);

bool ReadFieldValue(const FieldEntry &field, void *instance, std::string &out_display);
bool WriteFieldInt(const FieldEntry &field, void *instance, int32_t value);
bool WriteFieldFloat(const FieldEntry &field, void *instance, float value);
bool WriteFieldBool(const FieldEntry &field, void *instance, bool value);

bool InvokeZeroArgMethod(const MethodInfo *method, void *instance, std::string &out_result);

} // namespace il2cpp_inspector
