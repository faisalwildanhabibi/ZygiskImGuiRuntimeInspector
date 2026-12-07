#include "il2cpp/il2cpp_api.h"
#include "stealth/obfuscate.h"

#include <dlfcn.h>

namespace il2cpp_api {

namespace {
uintptr_t g_base = 0;
bool g_initialized = false;
} // namespace

Il2CppDomain *(*domain_get)() = nullptr;
const Il2CppAssembly **(*domain_get_assemblies)(const Il2CppDomain *, size_t *) = nullptr;
const Il2CppImage *(*assembly_get_image)(const Il2CppAssembly *) = nullptr;
const char *(*image_get_name)(const Il2CppImage *) = nullptr;
size_t (*image_get_class_count)(const Il2CppImage *) = nullptr;
const Il2CppClass *(*image_get_class)(const Il2CppImage *, size_t) = nullptr;

const char *(*class_get_name)(Il2CppClass *) = nullptr;
const char *(*class_get_namespace)(Il2CppClass *) = nullptr;
const MethodInfo *(*class_get_methods)(Il2CppClass *, void **) = nullptr;
FieldInfo *(*class_get_fields)(Il2CppClass *, void **) = nullptr;
Il2CppClass *(*class_get_parent)(Il2CppClass *) = nullptr;
const Il2CppType *(*class_get_type)(Il2CppClass *) = nullptr;

const char *(*method_get_name)(const MethodInfo *) = nullptr;
const Il2CppType *(*method_get_return_type)(const MethodInfo *) = nullptr;
uint32_t (*method_get_param_count)(const MethodInfo *) = nullptr;
const Il2CppType *(*method_get_param)(const MethodInfo *, uint32_t) = nullptr;
uint32_t (*method_get_flags)(const MethodInfo *, uint32_t *) = nullptr;

const char *(*field_get_name)(FieldInfo *) = nullptr;
const Il2CppType *(*field_get_type)(FieldInfo *) = nullptr;
size_t (*field_get_offset)(FieldInfo *) = nullptr;
int (*field_get_flags)(FieldInfo *) = nullptr;
void (*field_static_get_value)(FieldInfo *, void *) = nullptr;
void (*field_static_set_value)(FieldInfo *, void *) = nullptr;

char *(*type_get_name)(const Il2CppType *) = nullptr;
int (*type_get_type)(const Il2CppType *) = nullptr;

Il2CppObject *(*runtime_invoke)(const MethodInfo *, void *, void **, Il2CppException **) = nullptr;
Il2CppString *(*string_new)(const char *) = nullptr;
const char16_t *(*string_chars)(Il2CppString *) = nullptr;
int32_t (*string_length)(Il2CppString *) = nullptr;
Il2CppThread *(*thread_attach)(Il2CppDomain *) = nullptr;
void (*free_mem)(void *) = nullptr;

template <typename T>
static bool ResolveSym(void *handle, const char *name, T &out) {
    out = reinterpret_cast<T>(dlsym(handle, name));
    return out != nullptr;
}

bool Initialize(uintptr_t base_address) {
    if (g_initialized) {
        return true;
    }
    void *handle = dlopen(OBF("libil2cpp.so"), RTLD_NOLOAD);
    if (!handle) {
        return false;
    }

    bool ok = true;
    ok &= ResolveSym(handle, OBF("il2cpp_domain_get"), domain_get);
    ok &= ResolveSym(handle, OBF("il2cpp_domain_get_assemblies"), domain_get_assemblies);
    ok &= ResolveSym(handle, OBF("il2cpp_assembly_get_image"), assembly_get_image);
    ok &= ResolveSym(handle, OBF("il2cpp_image_get_name"), image_get_name);
    ok &= ResolveSym(handle, OBF("il2cpp_image_get_class_count"), image_get_class_count);
    ok &= ResolveSym(handle, OBF("il2cpp_image_get_class"), image_get_class);

    ok &= ResolveSym(handle, OBF("il2cpp_class_get_name"), class_get_name);
    ok &= ResolveSym(handle, OBF("il2cpp_class_get_namespace"), class_get_namespace);
    ok &= ResolveSym(handle, OBF("il2cpp_class_get_methods"), class_get_methods);
    ok &= ResolveSym(handle, OBF("il2cpp_class_get_fields"), class_get_fields);
    ResolveSym(handle, OBF("il2cpp_class_get_parent"), class_get_parent);
    ResolveSym(handle, OBF("il2cpp_class_get_type"), class_get_type);

    ok &= ResolveSym(handle, OBF("il2cpp_method_get_name"), method_get_name);
    ok &= ResolveSym(handle, OBF("il2cpp_method_get_return_type"), method_get_return_type);
    ok &= ResolveSym(handle, OBF("il2cpp_method_get_param_count"), method_get_param_count);
    ok &= ResolveSym(handle, OBF("il2cpp_method_get_param"), method_get_param);
    ResolveSym(handle, OBF("il2cpp_method_get_flags"), method_get_flags);

    ok &= ResolveSym(handle, OBF("il2cpp_field_get_name"), field_get_name);
    ok &= ResolveSym(handle, OBF("il2cpp_field_get_type"), field_get_type);
    ok &= ResolveSym(handle, OBF("il2cpp_field_get_offset"), field_get_offset);
    ok &= ResolveSym(handle, OBF("il2cpp_field_get_flags"), field_get_flags);
    ResolveSym(handle, OBF("il2cpp_field_static_get_value"), field_static_get_value);
    ResolveSym(handle, OBF("il2cpp_field_static_set_value"), field_static_set_value);

    ok &= ResolveSym(handle, OBF("il2cpp_type_get_name"), type_get_name);
    ok &= ResolveSym(handle, OBF("il2cpp_type_get_type"), type_get_type);

    ok &= ResolveSym(handle, OBF("il2cpp_runtime_invoke"), runtime_invoke);
    ResolveSym(handle, OBF("il2cpp_string_new"), string_new);
    ResolveSym(handle, OBF("il2cpp_string_chars"), string_chars);
    ResolveSym(handle, OBF("il2cpp_string_length"), string_length);
    ResolveSym(handle, OBF("il2cpp_thread_attach"), thread_attach);
    ResolveSym(handle, OBF("il2cpp_free"), free_mem);

    if (ok) {
        g_base = base_address;
        g_initialized = true;
    }
    return g_initialized;
}

bool IsInitialized() {
    return g_initialized;
}

uintptr_t GetBaseAddress() {
    return g_base;
}

} // namespace il2cpp_api
