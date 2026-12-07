#include "il2cpp/il2cpp_inspector.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <mutex>

namespace il2cpp_inspector {

namespace {

std::mutex g_state_mutex;
std::unordered_map<uintptr_t, TracedMethodState> g_traced_methods;
std::unordered_map<uintptr_t, hook::MemoryPatch> g_patched_methods;
std::vector<CapturedInstance> g_captured_instances;

bool ContainsCaseInsensitive(const std::string &haystack, const std::string &needle) {
    if (needle.empty()) return true;
    auto it = std::search(
        haystack.begin(), haystack.end(),
        needle.begin(), needle.end(),
        [](char a, char b) {
            return std::tolower(static_cast<unsigned char>(a)) ==
                   std::tolower(static_cast<unsigned char>(b));
        });
    return it != haystack.end();
}

std::string SafeTypeName(const Il2CppType *type) {
    if (!type || !il2cpp_api::type_get_name) return "unknown";
    char *raw = il2cpp_api::type_get_name(type);
    if (!raw) return "unknown";
    std::string res(raw);
    if (il2cpp_api::free_mem) {
        il2cpp_api::free_mem(raw);
    }
    return res;
}

constexpr size_t kMaxTraceSlots = 16;

struct TraceSlot {
    uintptr_t addr = 0;
    void *orig = nullptr;
    void *stub = nullptr;
    bool used = false;
};

std::array<TraceSlot, kMaxTraceSlots> g_trace_slots{};

void RecordTraceHit(size_t slot_idx, uintptr_t x0) {
    std::lock_guard<std::mutex> lock(g_state_mutex);
    uintptr_t addr = g_trace_slots[slot_idx].addr;
    auto it = g_traced_methods.find(addr);
    if (it == g_traced_methods.end() || !it->second.active) {
        return;
    }
    it->second.hit_count++;

    const MethodInfo *mi = it->second.info;
    bool is_static = false;
    if (il2cpp_api::method_get_flags) {
        is_static = (il2cpp_api::method_get_flags(mi, nullptr) & il2cpp_api::METHOD_ATTRIBUTE_STATIC) != 0;
    }
    if (!is_static && x0 != 0) {
        void *inst = reinterpret_cast<void *>(x0);
        it->second.last_instance = inst;
        bool exists = false;
        for (const auto &ci : g_captured_instances) {
            if (ci.ptr == inst) {
                exists = true;
                break;
            }
        }
        if (!exists && g_captured_instances.size() < 128) {
            Il2CppClass *klass = mi->klass;
            const char *cname = (klass && il2cpp_api::class_get_name)
                                    ? il2cpp_api::class_get_name(klass)
                                    : "Object";
            char buf[128];
            std::snprintf(buf, sizeof(buf), "%s @ 0x%lx", cname ? cname : "Object",
                          static_cast<unsigned long>(x0));
            g_captured_instances.push_back({inst, klass, buf});
        }
    }
}

template <size_t N>
uintptr_t TraceTrampoline(uintptr_t x0, uintptr_t x1, uintptr_t x2, uintptr_t x3,
                          uintptr_t x4, uintptr_t x5, uintptr_t x6, uintptr_t x7) {
    RecordTraceHit(N, x0);
    using Fn = uintptr_t (*)(uintptr_t, uintptr_t, uintptr_t, uintptr_t,
                             uintptr_t, uintptr_t, uintptr_t, uintptr_t);
    return reinterpret_cast<Fn>(g_trace_slots[N].orig)(x0, x1, x2, x3, x4, x5, x6, x7);
}

template <size_t... Is>
constexpr auto MakeTrampolines(std::index_sequence<Is...>) {
    return std::array<void *, sizeof...(Is)>{reinterpret_cast<void *>(&TraceTrampoline<Is>)...};
}

const auto kTrampolines = MakeTrampolines(std::make_index_sequence<kMaxTraceSlots>{});

} // namespace

std::vector<ImageEntry> GetImages() {
    std::vector<ImageEntry> out;
    if (!il2cpp_api::IsInitialized()) return out;

    Il2CppDomain *domain = il2cpp_api::domain_get();
    if (!domain) return out;

    size_t count = 0;
    const Il2CppAssembly **assemblies = il2cpp_api::domain_get_assemblies(domain, &count);
    if (!assemblies) return out;

    out.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        const Il2CppImage *img = il2cpp_api::assembly_get_image(assemblies[i]);
        if (!img) continue;
        const char *name = il2cpp_api::image_get_name(img);
        out.push_back({name ? name : "unnamed", img});
    }
    return out;
}

std::vector<ClassEntry> GetClasses(const Il2CppImage *image, const std::string &filter) {
    std::vector<ClassEntry> out;
    if (!il2cpp_api::IsInitialized() || !image) return out;

    size_t count = il2cpp_api::image_get_class_count(image);
    for (size_t i = 0; i < count; ++i) {
        auto *klass = const_cast<Il2CppClass *>(il2cpp_api::image_get_class(image, i));
        if (!klass) continue;
        const char *name = il2cpp_api::class_get_name(klass);
        const char *ns = il2cpp_api::class_get_namespace(klass);
        std::string s_name = name ? name : "";
        std::string s_ns = ns ? ns : "";
        if (filter.empty() || ContainsCaseInsensitive(s_name, filter) ||
            ContainsCaseInsensitive(s_ns, filter)) {
            out.push_back({s_name, s_ns, klass});
        }
    }
    return out;
}

std::vector<MethodEntry> GetMethods(Il2CppClass *klass) {
    std::vector<MethodEntry> out;
    if (!il2cpp_api::IsInitialized() || !klass) return out;

    uintptr_t base = il2cpp_api::GetBaseAddress();
    void *iter = nullptr;
    while (const MethodInfo *m = il2cpp_api::class_get_methods(klass, &iter)) {
        const char *name = il2cpp_api::method_get_name(m);
        const Il2CppType *ret = il2cpp_api::method_get_return_type(m);
        uint32_t pcount = il2cpp_api::method_get_param_count(m);
        bool is_static = false;
        if (il2cpp_api::method_get_flags) {
            is_static = (il2cpp_api::method_get_flags(m, nullptr) & il2cpp_api::METHOD_ATTRIBUTE_STATIC) != 0;
        }
        uintptr_t ptr = reinterpret_cast<uintptr_t>(m->methodPointer);
        uintptr_t rva = (ptr > base && base != 0) ? (ptr - base) : 0;
        out.push_back({name ? name : "unnamed", SafeTypeName(ret), pcount, rva, is_static, m});
    }
    return out;
}

std::vector<FieldEntry> GetFields(Il2CppClass *klass) {
    std::vector<FieldEntry> out;
    if (!il2cpp_api::IsInitialized() || !klass) return out;

    void *iter = nullptr;
    while (FieldInfo *f = il2cpp_api::class_get_fields(klass, &iter)) {
        const char *name = il2cpp_api::field_get_name(f);
        const Il2CppType *type = il2cpp_api::field_get_type(f);
        int type_enum = type ? il2cpp_api::type_get_type(type) : 0;
        size_t offset = il2cpp_api::field_get_offset(f);
        int flags = il2cpp_api::field_get_flags(f);
        bool is_static = (flags & il2cpp_api::FIELD_ATTRIBUTE_STATIC) != 0;
        out.push_back({name ? name : "unnamed", SafeTypeName(type), type_enum, offset, is_static, f});
    }
    return out;
}

bool DumpAllCs(const std::string &output_path, size_t &out_class_count) {
    out_class_count = 0;
    if (!il2cpp_api::IsInitialized()) return false;

    FILE *fp = std::fopen(output_path.c_str(), "w");
    if (!fp) return false;

    auto images = GetImages();
    for (const auto &img : images) {
        std::fprintf(fp, "// Image: %s\n", img.name.c_str());
        auto classes = GetClasses(img.image);
        for (const auto &cls : classes) {
            out_class_count++;
            std::fprintf(fp, "\n// Namespace: %s\nclass %s\n{\n",
                         cls.ns.c_str(), cls.name.c_str());
            auto fields = GetFields(cls.klass);
            for (const auto &fld : fields) {
                std::fprintf(fp, "    %s%s %s; // 0x%zx\n",
                             fld.is_static ? "static " : "",
                             fld.type_name.c_str(), fld.name.c_str(), fld.offset);
            }
            auto methods = GetMethods(cls.klass);
            for (const auto &mtd : methods) {
                std::fprintf(fp, "    // RVA: 0x%lx\n    %s%s %s(/* %u params */);\n",
                             static_cast<unsigned long>(mtd.rva),
                             mtd.is_static ? "static " : "",
                             mtd.return_type.c_str(), mtd.name.c_str(), mtd.param_count);
            }
            std::fprintf(fp, "}\n");
        }
    }
    std::fclose(fp);
    return true;
}

bool ToggleTraceMethod(const MethodInfo *method, const std::string &label) {
    if (!method || !method->methodPointer) return false;
    uintptr_t addr = reinterpret_cast<uintptr_t>(method->methodPointer);

    std::lock_guard<std::mutex> lock(g_state_mutex);
    auto it = g_traced_methods.find(addr);
    if (it != g_traced_methods.end()) {
        it->second.active = !it->second.active;
        return it->second.active;
    }

    for (size_t i = 0; i < kMaxTraceSlots; ++i) {
        if (!g_trace_slots[i].used) {
            void *stub = hook::InstallHook(method->methodPointer, kTrampolines[i],
                                           &g_trace_slots[i].orig);
            if (stub != nullptr) {
                g_trace_slots[i].addr = addr;
                g_trace_slots[i].stub = stub;
                g_trace_slots[i].used = true;
                g_traced_methods[addr] = {method, label, 0, nullptr, true};
                return true;
            }
            return false;
        }
    }
    return false;
}

bool IsMethodTraced(const MethodInfo *method) {
    if (!method || !method->methodPointer) return false;
    std::lock_guard<std::mutex> lock(g_state_mutex);
    auto it = g_traced_methods.find(reinterpret_cast<uintptr_t>(method->methodPointer));
    return it != g_traced_methods.end() && it->second.active;
}

std::vector<TracedMethodState> GetTracedMethods() {
    std::lock_guard<std::mutex> lock(g_state_mutex);
    std::vector<TracedMethodState> out;
    out.reserve(g_traced_methods.size());
    for (const auto &kv : g_traced_methods) {
        out.push_back(kv.second);
    }
    return out;
}

std::vector<CapturedInstance> GetCapturedInstances() {
    std::lock_guard<std::mutex> lock(g_state_mutex);
    return g_captured_instances;
}

void ClearCapturedInstances() {
    std::lock_guard<std::mutex> lock(g_state_mutex);
    g_captured_instances.clear();
}

bool ApplyMethodPatch(const MethodInfo *method, hook::PatchPreset preset, int32_t custom_int) {
    if (!method || !method->methodPointer) return false;
    uintptr_t addr = reinterpret_cast<uintptr_t>(method->methodPointer);

    std::lock_guard<std::mutex> lock(g_state_mutex);
    auto it = g_patched_methods.find(addr);
    if (it != g_patched_methods.end() && it->second.applied) {
        it->second.Restore();
    }
    auto patch = hook::CreateArm64ReturnPatch(addr, preset, custom_int);
    if (patch.Apply()) {
        g_patched_methods[addr] = std::move(patch);
        return true;
    }
    return false;
}

bool RestoreMethodPatch(const MethodInfo *method) {
    if (!method || !method->methodPointer) return false;
    uintptr_t addr = reinterpret_cast<uintptr_t>(method->methodPointer);

    std::lock_guard<std::mutex> lock(g_state_mutex);
    auto it = g_patched_methods.find(addr);
    if (it != g_patched_methods.end()) {
        bool ok = it->second.Restore();
        g_patched_methods.erase(it);
        return ok;
    }
    return false;
}

bool IsMethodPatched(const MethodInfo *method) {
    if (!method || !method->methodPointer) return false;
    std::lock_guard<std::mutex> lock(g_state_mutex);
    auto it = g_patched_methods.find(reinterpret_cast<uintptr_t>(method->methodPointer));
    return it != g_patched_methods.end() && it->second.applied;
}

bool ReadFieldValue(const FieldEntry &field, void *instance, std::string &out_display) {
    if (!field.info) return false;
    if (!field.is_static && !instance) {
        out_display = "<no instance>";
        return false;
    }

    auto read_raw = [&](void *dst, size_t sz) -> bool {
        if (field.is_static) {
            if (!il2cpp_api::field_static_get_value) return false;
            il2cpp_api::field_static_get_value(field.info, dst);
            return true;
        }
        std::memcpy(dst, reinterpret_cast<const void *>(reinterpret_cast<uintptr_t>(instance) + field.offset), sz);
        return true;
    };

    char buf[128]{};
    switch (field.type_enum) {
        case il2cpp_api::IL2CPP_TYPE_BOOLEAN: {
            bool v = false;
            if (!read_raw(&v, sizeof(v))) return false;
            out_display = v ? "true" : "false";
            return true;
        }
        case il2cpp_api::IL2CPP_TYPE_I4: {
            int32_t v = 0;
            if (!read_raw(&v, sizeof(v))) return false;
            std::snprintf(buf, sizeof(buf), "%d", v);
            out_display = buf;
            return true;
        }
        case il2cpp_api::IL2CPP_TYPE_R4: {
            float v = 0.0f;
            if (!read_raw(&v, sizeof(v))) return false;
            std::snprintf(buf, sizeof(buf), "%.4f", v);
            out_display = buf;
            return true;
        }
        case il2cpp_api::IL2CPP_TYPE_I8: {
            int64_t v = 0;
            if (!read_raw(&v, sizeof(v))) return false;
            std::snprintf(buf, sizeof(buf), "%lld", static_cast<long long>(v));
            out_display = buf;
            return true;
        }
        default: {
            uintptr_t ptr = 0;
            if (!read_raw(&ptr, sizeof(ptr))) return false;
            std::snprintf(buf, sizeof(buf), "0x%lx", static_cast<unsigned long>(ptr));
            out_display = buf;
            return true;
        }
    }
}

bool WriteFieldInt(const FieldEntry &field, void *instance, int32_t value) {
    if (!field.info) return false;
    if (field.is_static) {
        if (!il2cpp_api::field_static_set_value) return false;
        il2cpp_api::field_static_set_value(field.info, &value);
        return true;
    }
    if (!instance) return false;
    *reinterpret_cast<int32_t *>(reinterpret_cast<uintptr_t>(instance) + field.offset) = value;
    return true;
}

bool WriteFieldFloat(const FieldEntry &field, void *instance, float value) {
    if (!field.info) return false;
    if (field.is_static) {
        if (!il2cpp_api::field_static_set_value) return false;
        il2cpp_api::field_static_set_value(field.info, &value);
        return true;
    }
    if (!instance) return false;
    *reinterpret_cast<float *>(reinterpret_cast<uintptr_t>(instance) + field.offset) = value;
    return true;
}

bool WriteFieldBool(const FieldEntry &field, void *instance, bool value) {
    if (!field.info) return false;
    if (field.is_static) {
        if (!il2cpp_api::field_static_set_value) return false;
        il2cpp_api::field_static_set_value(field.info, &value);
        return true;
    }
    if (!instance) return false;
    *reinterpret_cast<bool *>(reinterpret_cast<uintptr_t>(instance) + field.offset) = value;
    return true;
}

bool InvokeZeroArgMethod(const MethodInfo *method, void *instance, std::string &out_result) {
    if (!method || !il2cpp_api::IsInitialized()) return false;
    if (il2cpp_api::thread_attach && il2cpp_api::domain_get) {
        il2cpp_api::thread_attach(il2cpp_api::domain_get());
    }
    Il2CppException *exc = nullptr;
    Il2CppObject *ret = il2cpp_api::runtime_invoke(method, instance, nullptr, &exc);
    if (exc != nullptr) {
        out_result = "Exception thrown";
        return false;
    }
    char buf[64];
    std::snprintf(buf, sizeof(buf), "OK (ret=0x%lx)",
                  static_cast<unsigned long>(reinterpret_cast<uintptr_t>(ret)));
    out_result = buf;
    return true;
}

} // namespace il2cpp_inspector
