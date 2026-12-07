#include "hook/hook_manager.h"

#include <cstring>
#include <mutex>
#include <sys/mman.h>
#include <unistd.h>

#include "shadowhook.h"

namespace hook {

namespace {

std::once_flag g_sh_init_once;

bool WriteProtectedMemory(uintptr_t addr, const void *data, size_t size) {
    if (addr == 0 || data == nullptr || size == 0) {
        return false;
    }
    const long page_size = sysconf(_SC_PAGESIZE);
    const uintptr_t page_start = addr & ~(static_cast<uintptr_t>(page_size) - 1);
    const uintptr_t page_end = (addr + size + page_size - 1) & ~(static_cast<uintptr_t>(page_size) - 1);
    const size_t region_len = page_end - page_start;

    if (mprotect(reinterpret_cast<void *>(page_start), region_len,
                 PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        return false;
    }

    std::memcpy(reinterpret_cast<void *>(addr), data, size);
    __builtin___clear_cache(reinterpret_cast<char *>(addr),
                            reinterpret_cast<char *>(addr + size));

    mprotect(reinterpret_cast<void *>(page_start), region_len, PROT_READ | PROT_EXEC);
    return true;
}

} // namespace

void EnsureInitialized() {
    std::call_once(g_sh_init_once, []() {
        shadowhook_init(SHADOWHOOK_MODE_SHARED, false);
    });
}

void *InstallHook(void *target, void *replacement, void **original) {
    if (!target || !replacement) {
        return nullptr;
    }
    EnsureInitialized();
    return shadowhook_hook_func_addr(target, replacement, original);
}

void *InstallSymbolHook(const char *lib_name, const char *sym_name, void *replacement, void **original) {
    if (!lib_name || !sym_name || !replacement) {
        return nullptr;
    }
    EnsureInitialized();
    return shadowhook_hook_sym_name(lib_name, sym_name, replacement, original);
}

bool RemoveHook(void *stub) {
    if (!stub) {
        return false;
    }
    return shadowhook_unhook(stub) == 0;
}

bool MemoryPatch::Apply() {
    if (applied || address == 0 || patch_bytes.empty()) {
        return false;
    }
    if (original_bytes.empty()) {
        original_bytes.resize(patch_bytes.size());
        std::memcpy(original_bytes.data(), reinterpret_cast<const void *>(address),
                    patch_bytes.size());
    }
    if (WriteProtectedMemory(address, patch_bytes.data(), patch_bytes.size())) {
        applied = true;
        return true;
    }
    return false;
}

bool MemoryPatch::Restore() {
    if (!applied || address == 0 || original_bytes.empty()) {
        return false;
    }
    if (WriteProtectedMemory(address, original_bytes.data(), original_bytes.size())) {
        applied = false;
        return true;
    }
    return false;
}

MemoryPatch CreateArm64ReturnPatch(uintptr_t address, PatchPreset preset, int32_t custom_int) {
    MemoryPatch patch;
    patch.address = address;

    switch (preset) {
        case PatchPreset::ReturnTrue:
            patch.patch_bytes = {0x20, 0x00, 0x80, 0xD2, 0xC0, 0x03, 0x5F, 0xD6};
            break;
        case PatchPreset::ReturnFalse:
            patch.patch_bytes = {0x00, 0x00, 0x80, 0xD2, 0xC0, 0x03, 0x5F, 0xD6};
            break;
        case PatchPreset::NopRet:
            patch.patch_bytes = {0xC0, 0x03, 0x5F, 0xD6};
            break;
        case PatchPreset::ReturnInt32: {
            patch.patch_bytes = {0x40, 0x00, 0x00, 0x18, 0xC0, 0x03, 0x5F, 0xD6,
                                 0x00, 0x00, 0x00, 0x00};
            std::memcpy(&patch.patch_bytes[8], &custom_int, sizeof(custom_int));
            break;
        }
    }
    return patch;
}

} // namespace hook
