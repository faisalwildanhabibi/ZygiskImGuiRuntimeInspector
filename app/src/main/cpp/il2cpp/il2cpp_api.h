#pragma once

#include <cstddef>
#include <cstdint>

struct Il2CppDomain;
struct Il2CppAssembly;
struct Il2CppImage;
struct Il2CppClass;
struct Il2CppObject {
    Il2CppClass *klass;
    void *monitor;
};
struct Il2CppType;
struct FieldInfo;
struct Il2CppString;
struct Il2CppException;
struct Il2CppThread;

struct MethodInfo {
    void *methodPointer;
    void *invoker_method;
    const char *name;
    Il2CppClass *klass;
};

namespace il2cpp_api {

enum Il2CppTypeEnum : int {
    IL2CPP_TYPE_VOID = 0x01,
    IL2CPP_TYPE_BOOLEAN = 0x02,
    IL2CPP_TYPE_CHAR = 0x03,
    IL2CPP_TYPE_I1 = 0x04,
    IL2CPP_TYPE_U1 = 0x05,
    IL2CPP_TYPE_I2 = 0x06,
    IL2CPP_TYPE_U2 = 0x07,
    IL2CPP_TYPE_I4 = 0x08,
    IL2CPP_TYPE_U4 = 0x09,
    IL2CPP_TYPE_I8 = 0x0a,
    IL2CPP_TYPE_U8 = 0x0b,
    IL2CPP_TYPE_R4 = 0x0c,
    IL2CPP_TYPE_R8 = 0x0d,
    IL2CPP_TYPE_STRING = 0x0e,
    IL2CPP_TYPE_VALUETYPE = 0x11,
    IL2CPP_TYPE_CLASS = 0x12,
    IL2CPP_TYPE_OBJECT = 0x1c,
};

constexpr int FIELD_ATTRIBUTE_STATIC = 0x0010;
constexpr int METHOD_ATTRIBUTE_STATIC = 0x0010;

bool Initialize(uintptr_t base_address);
bool IsInitialized();
uintptr_t GetBaseAddress();

extern Il2CppDomain *(*domain_get)();
extern const Il2CppAssembly **(*domain_get_assemblies)(const Il2CppDomain *domain, size_t *size);
extern const Il2CppImage *(*assembly_get_image)(const Il2CppAssembly *assembly);
extern const char *(*image_get_name)(const Il2CppImage *image);
extern size_t (*image_get_class_count)(const Il2CppImage *image);
extern const Il2CppClass *(*image_get_class)(const Il2CppImage *image, size_t index);

extern const char *(*class_get_name)(Il2CppClass *klass);
extern const char *(*class_get_namespace)(Il2CppClass *klass);
extern const MethodInfo *(*class_get_methods)(Il2CppClass *klass, void **iter);
extern FieldInfo *(*class_get_fields)(Il2CppClass *klass, void **iter);
extern Il2CppClass *(*class_get_parent)(Il2CppClass *klass);
extern const Il2CppType *(*class_get_type)(Il2CppClass *klass);

extern const char *(*method_get_name)(const MethodInfo *method);
extern const Il2CppType *(*method_get_return_type)(const MethodInfo *method);
extern uint32_t (*method_get_param_count)(const MethodInfo *method);
extern const Il2CppType *(*method_get_param)(const MethodInfo *method, uint32_t index);
extern uint32_t (*method_get_flags)(const MethodInfo *method, uint32_t *iflags);

extern const char *(*field_get_name)(FieldInfo *field);
extern const Il2CppType *(*field_get_type)(FieldInfo *field);
extern size_t (*field_get_offset)(FieldInfo *field);
extern int (*field_get_flags)(FieldInfo *field);
extern void (*field_static_get_value)(FieldInfo *field, void *value);
extern void (*field_static_set_value)(FieldInfo *field, void *value);

extern char *(*type_get_name)(const Il2CppType *type);
extern int (*type_get_type)(const Il2CppType *type);

extern Il2CppObject *(*runtime_invoke)(const MethodInfo *method, void *obj, void **params, Il2CppException **exc);
extern Il2CppString *(*string_new)(const char *str);
extern const char16_t *(*string_chars)(Il2CppString *str);
extern int32_t (*string_length)(Il2CppString *str);
extern Il2CppThread *(*thread_attach)(Il2CppDomain *domain);
extern void (*free_mem)(void *ptr);

} // namespace il2cpp_api
