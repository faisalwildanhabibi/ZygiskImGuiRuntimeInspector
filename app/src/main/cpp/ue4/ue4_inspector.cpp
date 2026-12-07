#include "ue4/ue4_inspector.h"
#include "stealth/obfuscate.h"

#include <array>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <elf.h>
#include <link.h>
#include <mutex>
#include <unordered_map>

namespace ue4_inspector {

namespace {

struct ExecSegment {
    uintptr_t start = 0;
    uintptr_t end = 0;
};

uintptr_t g_base = 0;
size_t g_module_size = 0;
bool g_initialized = false;
std::vector<ExecSegment> g_exec_segments;

std::mutex g_state_mutex;
std::unordered_map<uintptr_t, Ue4TraceEntry> g_traced_rvas;
std::unordered_map<uintptr_t, hook::MemoryPatch> g_patched_rvas;
std::vector<Ue4CapturedPtr> g_captured_ptrs;

int CollectSegmentsCb(struct dl_phdr_info *info, size_t /*size*/, void * /*data*/) {
    if (!info->dlpi_name || std::strstr(info->dlpi_name, OBF("libUE4.so")) == nullptr) {
        return 0;
    }
    g_base = static_cast<uintptr_t>(info->dlpi_addr);
    uintptr_t max_end = g_base;
    g_exec_segments.clear();

    for (ElfW(Half) i = 0; i < info->dlpi_phnum; ++i) {
        const auto &ph = info->dlpi_phdr[i];
        if (ph.p_type != PT_LOAD) continue;
        uintptr_t seg_start = g_base + ph.p_vaddr;
        uintptr_t seg_end = seg_start + ph.p_memsz;
        if (seg_end > max_end) max_end = seg_end;
        if (ph.p_flags & PF_X) {
            g_exec_segments.push_back({seg_start, seg_end});
        }
    }
    g_module_size = (max_end > g_base) ? (max_end - g_base) : 0;
    return 1;
}

constexpr size_t kMaxUe4TraceSlots = 16;

struct Ue4TraceSlot {
    uintptr_t rva = 0;
    void *orig = nullptr;
    void *stub = nullptr;
    bool used = false;
};

std::array<Ue4TraceSlot, kMaxUe4TraceSlots> g_ue4_trace_slots{};

void RecordUe4TraceHit(size_t slot_idx, uintptr_t x0) {
    std::lock_guard<std::mutex> lock(g_state_mutex);
    uintptr_t rva = g_ue4_trace_slots[slot_idx].rva;
    auto it = g_traced_rvas.find(rva);
    if (it == g_traced_rvas.end() || !it->second.active) {
        return;
    }
    it->second.hit_count++;

    if (x0 != 0) {
        it->second.last_x0 = x0;
        bool exists = false;
        for (const auto &cp : g_captured_ptrs) {
            if (cp.ptr == x0) {
                exists = true;
                break;
            }
        }
        if (!exists && g_captured_ptrs.size() < 128) {
            char buf[96];
            std::snprintf(buf, sizeof(buf), "0x%lx (from +0x%lx)",
                          static_cast<unsigned long>(x0),
                          static_cast<unsigned long>(rva));
            g_captured_ptrs.push_back({x0, rva, buf});
        }
    }
}

template <size_t N>
uintptr_t Ue4TraceTrampoline(uintptr_t x0, uintptr_t x1, uintptr_t x2, uintptr_t x3,
                             uintptr_t x4, uintptr_t x5, uintptr_t x6, uintptr_t x7) {
    RecordUe4TraceHit(N, x0);
    using Fn = uintptr_t (*)(uintptr_t, uintptr_t, uintptr_t, uintptr_t,
                             uintptr_t, uintptr_t, uintptr_t, uintptr_t);
    return reinterpret_cast<Fn>(g_ue4_trace_slots[N].orig)(x0, x1, x2, x3, x4, x5, x6, x7);
}

template <size_t... Is>
constexpr auto MakeUe4Trampolines(std::index_sequence<Is...>) {
    return std::array<void *, sizeof...(Is)>{reinterpret_cast<void *>(&Ue4TraceTrampoline<Is>)...};
}

const auto kUe4Trampolines = MakeUe4Trampolines(std::make_index_sequence<kMaxUe4TraceSlots>{});

struct PatternByte {
    uint8_t val = 0;
    bool wildcard = false;
};

std::vector<PatternByte> ParseIdaPattern(const std::string &pat) {
    std::vector<PatternByte> out;
    size_t i = 0;
    while (i < pat.size()) {
        if (std::isspace(static_cast<unsigned char>(pat[i]))) {
            ++i;
            continue;
        }
        if (pat[i] == '?') {
            out.push_back({0, true});
            while (i < pat.size() && pat[i] == '?') ++i;
            continue;
        }
        if (i + 1 < pat.size() &&
            std::isxdigit(static_cast<unsigned char>(pat[i])) &&
            std::isxdigit(static_cast<unsigned char>(pat[i + 1]))) {
            char hex[3] = {pat[i], pat[i + 1], '\0'};
            uint8_t byte = static_cast<uint8_t>(std::strtoul(hex, nullptr, 16));
            out.push_back({byte, false});
            i += 2;
        } else {
            ++i;
        }
    }
    return out;
}

std::string ReadFNameUe423(uintptr_t fnamepool_addr, uint32_t name_index) {
    if (fnamepool_addr == 0) return "";
    uint32_t block = name_index >> 16;
    uint32_t offset = (name_index & 0xFFFF) * 2;

    uintptr_t blocks_ptr = fnamepool_addr + 0x10;
    uintptr_t block_addr = *reinterpret_cast<const uintptr_t *>(blocks_ptr + block * sizeof(uintptr_t));
    if (block_addr == 0) return "";

    const uint8_t *entry = reinterpret_cast<const uint8_t *>(block_addr + offset);
    uint16_t header = *reinterpret_cast<const uint16_t *>(entry);
    bool is_wide = (header & 1) != 0;
    uint16_t len = header >> 6;
    if (len == 0 || len > 512) return "";

    const char *str_ptr = reinterpret_cast<const char *>(entry + 2);
    if (is_wide) {
        return "<wide>";
    }
    return std::string(str_ptr, len);
}

} // namespace

bool Initialize(uintptr_t base_address) {
    if (g_initialized) return true;
    g_base = base_address;
    dl_iterate_phdr(CollectSegmentsCb, nullptr);
    g_initialized = (g_base != 0);
    return g_initialized;
}

bool IsInitialized() {
    return g_initialized;
}

uintptr_t GetBaseAddress() {
    return g_base;
}

size_t GetModuleSize() {
    return g_module_size;
}

std::vector<uintptr_t> FindPattern(const std::string &ida_pattern, size_t max_results) {
    std::vector<uintptr_t> results;
    if (!g_initialized) return results;

    auto pat = ParseIdaPattern(ida_pattern);
    if (pat.empty()) return results;

    for (const auto &seg : g_exec_segments) {
        if (seg.end <= seg.start || (seg.end - seg.start) < pat.size()) continue;
        const uint8_t *base_ptr = reinterpret_cast<const uint8_t *>(seg.start);
        size_t scan_len = (seg.end - seg.start) - pat.size();

        for (size_t i = 0; i <= scan_len; ++i) {
            bool match = true;
            for (size_t j = 0; j < pat.size(); ++j) {
                if (!pat[j].wildcard && base_ptr[i + j] != pat[j].val) {
                    match = false;
                    break;
                }
            }
            if (match) {
                results.push_back((seg.start + i) - g_base);
                if (results.size() >= max_results) return results;
            }
        }
    }
    return results;
}

bool ToggleTraceRva(uintptr_t rva, const std::string &label) {
    if (!g_initialized || rva == 0) return false;
    void *target = reinterpret_cast<void *>(g_base + rva);

    std::lock_guard<std::mutex> lock(g_state_mutex);
    auto it = g_traced_rvas.find(rva);
    if (it != g_traced_rvas.end()) {
        it->second.active = !it->second.active;
        return it->second.active;
    }

    for (size_t i = 0; i < kMaxUe4TraceSlots; ++i) {
        if (!g_ue4_trace_slots[i].used) {
            void *stub = hook::InstallHook(target, kUe4Trampolines[i],
                                           &g_ue4_trace_slots[i].orig);
            if (stub != nullptr) {
                g_ue4_trace_slots[i].rva = rva;
                g_ue4_trace_slots[i].stub = stub;
                g_ue4_trace_slots[i].used = true;
                g_traced_rvas[rva] = {rva, label, 0, 0, true};
                return true;
            }
            return false;
        }
    }
    return false;
}

bool IsRvaTraced(uintptr_t rva) {
    std::lock_guard<std::mutex> lock(g_state_mutex);
    auto it = g_traced_rvas.find(rva);
    return it != g_traced_rvas.end() && it->second.active;
}

std::vector<Ue4TraceEntry> GetTracedRvas() {
    std::lock_guard<std::mutex> lock(g_state_mutex);
    std::vector<Ue4TraceEntry> out;
    out.reserve(g_traced_rvas.size());
    for (const auto &kv : g_traced_rvas) {
        out.push_back(kv.second);
    }
    return out;
}

std::vector<Ue4CapturedPtr> GetCapturedPtrs() {
    std::lock_guard<std::mutex> lock(g_state_mutex);
    return g_captured_ptrs;
}

void ClearCapturedPtrs() {
    std::lock_guard<std::mutex> lock(g_state_mutex);
    g_captured_ptrs.clear();
}

bool ApplyPatchRva(uintptr_t rva, hook::PatchPreset preset, int32_t custom_int) {
    if (!g_initialized || rva == 0) return false;
    uintptr_t abs_addr = g_base + rva;

    std::lock_guard<std::mutex> lock(g_state_mutex);
    auto it = g_patched_rvas.find(rva);
    if (it != g_patched_rvas.end() && it->second.applied) {
        it->second.Restore();
    }
    auto patch = hook::CreateArm64ReturnPatch(abs_addr, preset, custom_int);
    if (patch.Apply()) {
        g_patched_rvas[rva] = std::move(patch);
        return true;
    }
    return false;
}

bool RestorePatchRva(uintptr_t rva) {
    std::lock_guard<std::mutex> lock(g_state_mutex);
    auto it = g_patched_rvas.find(rva);
    if (it != g_patched_rvas.end()) {
        bool ok = it->second.Restore();
        g_patched_rvas.erase(it);
        return ok;
    }
    return false;
}

bool IsRvaPatched(uintptr_t rva) {
    std::lock_guard<std::mutex> lock(g_state_mutex);
    auto it = g_patched_rvas.find(rva);
    return it != g_patched_rvas.end() && it->second.applied;
}

bool ReadMemoryBytes(uintptr_t addr, void *out, size_t size) {
    if (addr == 0 || !out || size == 0) return false;
    std::memcpy(out, reinterpret_cast<const void *>(addr), size);
    return true;
}

bool WriteMemoryBytes(uintptr_t addr, const void *data, size_t size) {
    if (addr == 0 || !data || size == 0) return false;
    std::memcpy(reinterpret_cast<void *>(addr), data, size);
    return true;
}

bool DumpUObjects(uintptr_t guobject_rva, uintptr_t fnamepool_rva,
                  const std::string &output_path, size_t &out_count) {
    out_count = 0;
    if (!g_initialized || guobject_rva == 0 || fnamepool_rva == 0) return false;

    uintptr_t obj_array_addr = g_base + guobject_rva;
    uintptr_t fnamepool_addr = g_base + fnamepool_rva;

    // FUObjectArray::ObjObjects (FChunkedFixedUObjectArray at +0x10)
    uintptr_t objects_ptr = *reinterpret_cast<const uintptr_t *>(obj_array_addr + 0x10);
    int32_t num_elements = *reinterpret_cast<const int32_t *>(obj_array_addr + 0x10 + 0x14);
    if (objects_ptr == 0 || num_elements <= 0 || num_elements > 500000) {
        return false;
    }

    FILE *fp = std::fopen(output_path.c_str(), "w");
    if (!fp) return false;

    constexpr int32_t kElementsPerChunk = 64 * 1024;
    constexpr size_t kFUObjectItemSize = 24;

    for (int32_t idx = 0; idx < num_elements; ++idx) {
        int32_t chunk_idx = idx / kElementsPerChunk;
        int32_t within_idx = idx % kElementsPerChunk;

        uintptr_t chunk_ptr = *reinterpret_cast<const uintptr_t *>(objects_ptr + chunk_idx * sizeof(uintptr_t));
        if (chunk_ptr == 0) continue;

        uintptr_t uobj = *reinterpret_cast<const uintptr_t *>(chunk_ptr + within_idx * kFUObjectItemSize);
        if (uobj == 0) continue;

        uint32_t name_idx = *reinterpret_cast<const uint32_t *>(uobj + 0x18);
        std::string name = ReadFNameUe423(fnamepool_addr, name_idx);
        if (!name.empty()) {
            std::fprintf(fp, "[%d] 0x%lx %s\n", idx, static_cast<unsigned long>(uobj), name.c_str());
            out_count++;
        }
    }

    std::fclose(fp);
    return true;
}

} // namespace ue4_inspector
