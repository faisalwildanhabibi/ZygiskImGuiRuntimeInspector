#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace hook {

void EnsureInitialized();
void *InstallHook(void *target, void *replacement, void **original);
void *InstallSymbolHook(const char *lib_name, const char *sym_name, void *replacement, void **original);
bool RemoveHook(void *stub);

enum class PatchPreset {
    ReturnTrue,
    ReturnFalse,
    ReturnInt32,
    NopRet
};

struct MemoryPatch {
    uintptr_t address = 0;
    std::vector<uint8_t> original_bytes;
    std::vector<uint8_t> patch_bytes;
    bool applied = false;

    bool Apply();
    bool Restore();
};

MemoryPatch CreateArm64ReturnPatch(uintptr_t address, PatchPreset preset, int32_t custom_int = 0);

} // namespace hook
