#pragma once

#include "hook/hook_manager.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace ue4_inspector {

struct Ue4TraceEntry {
    uintptr_t rva = 0;
    std::string label;
    uint64_t hit_count = 0;
    uintptr_t last_x0 = 0;
    bool active = false;
};

struct Ue4CapturedPtr {
    uintptr_t ptr = 0;
    uintptr_t source_rva = 0;
    std::string label;
};

bool Initialize(uintptr_t base_address);
bool IsInitialized();
uintptr_t GetBaseAddress();
size_t GetModuleSize();

std::vector<uintptr_t> FindPattern(const std::string &ida_pattern, size_t max_results = 32);

bool ToggleTraceRva(uintptr_t rva, const std::string &label);
bool IsRvaTraced(uintptr_t rva);
std::vector<Ue4TraceEntry> GetTracedRvas();
std::vector<Ue4CapturedPtr> GetCapturedPtrs();
void ClearCapturedPtrs();

bool ApplyPatchRva(uintptr_t rva, hook::PatchPreset preset, int32_t custom_int = 0);
bool RestorePatchRva(uintptr_t rva);
bool IsRvaPatched(uintptr_t rva);

bool ReadMemoryBytes(uintptr_t addr, void *out, size_t size);
bool WriteMemoryBytes(uintptr_t addr, const void *data, size_t size);

bool DumpUObjects(uintptr_t guobject_rva, uintptr_t fnamepool_rva,
                  const std::string &output_path, size_t &out_count);

} // namespace ue4_inspector
