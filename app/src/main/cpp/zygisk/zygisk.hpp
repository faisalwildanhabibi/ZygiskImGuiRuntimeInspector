#pragma once

#include <jni.h>

#define ZYGISK_API_VERSION 4

namespace zygisk {

struct Api;
class AppSpecializeArgs;
class ServerSpecializeArgs;

class ModuleBase {
public:
    virtual void onLoad([[maybe_unused]] Api *api, [[maybe_unused]] JNIEnv *env) {}
    virtual void preAppSpecialize([[maybe_unused]] AppSpecializeArgs *args) {}
    virtual void postAppSpecialize([[maybe_unused]] const AppSpecializeArgs *args) {}
    virtual void preServerSpecialize([[maybe_unused]] ServerSpecializeArgs *args) {}
    virtual void postServerSpecialize([[maybe_unused]] const ServerSpecializeArgs *args) {}
};

struct AppSpecializeArgs {
    jint &uid;
    jint &gid;
    jintArray &gids;
    jint &runtime_flags;
    jobjectArray &rlimits;
    jint &mount_external;
    jstring &se_info;
    jstring &nice_name;
    jstring &instruction_set;
    jstring &app_data_dir;

    jintArray *const fds_to_ignore = nullptr;
    jboolean *const is_child_zygote = nullptr;
    jboolean *const is_top_app = nullptr;
    jobjectArray *const pkg_data_info_list = nullptr;
    jobjectArray *const whitelisted_data_info_list = nullptr;
    jboolean *const mount_data_dirs = nullptr;
    jboolean *const mount_storage_dirs = nullptr;

    AppSpecializeArgs() = delete;
};

struct ServerSpecializeArgs {
    jint &uid;
    jint &gid;
    jintArray &gids;
    jint &runtime_flags;
    jlong &permitted_capabilities;
    jlong &effective_capabilities;

    ServerSpecializeArgs() = delete;
};

namespace internal {
struct api_table {
    void *impl;
    bool (*registerModule)(api_table *, long *);
    void (*hookJniNativeMethods)(JNIEnv *, const char *, JNINativeMethod *, int);
    void (*pltHookRegister)(dev_t, ino_t, const char *, void *, void **);
    bool (*exemptFd)(int);
    bool (*pltHookCommit)();
    int (*connectCompanion)(void *);
    void (*setOption)(void *, int);
    int (*getModuleDir)(void *);
    uint32_t (*getFlags)(void *);
};
} // namespace internal

enum Option : int {
    FORCE_DENYLIST_UNMOUNT = 0,
    DLCLOSE_MODULE_LIBRARY = 1,
};

enum StateFlag : uint32_t {
    PROCESS_GRANTED_ROOT = (1u << 0),
    PROCESS_ON_DENYLIST = (1u << 1),
};

struct Api {
    void hookJniNativeMethods(JNIEnv *env, const char *className, JNINativeMethod *methods, int numMethods) {
        tbl->hookJniNativeMethods(env, className, methods, numMethods);
    }
    void pltHookRegister(dev_t dev, ino_t inode, const char *symbol, void *newFunc, void **oldFunc) {
        tbl->pltHookRegister(dev, inode, symbol, newFunc, oldFunc);
    }
    bool pltHookCommit() {
        return tbl->pltHookCommit();
    }
    int connectCompanion() {
        return tbl->connectCompanion(tbl->impl);
    }
    void setOption(Option opt) {
        tbl->setOption(tbl->impl, opt);
    }
    int getModuleDir() {
        return tbl->getModuleDir(tbl->impl);
    }
    uint32_t getFlags() {
        return tbl->getFlags(tbl->impl);
    }
    bool exemptFd(int fd) {
        return tbl->exemptFd(fd);
    }

private:
    internal::api_table *tbl;
    template <class T> friend void entry_impl(internal::api_table *, JNIEnv *);
};

namespace internal {
template <class T>
void entry_impl(api_table *table, JNIEnv *env) {
    static T module;
    static Api api;
    api.tbl = table;
    static long module_abi[] = {
        ZYGISK_API_VERSION,
        reinterpret_cast<long>(static_cast<ModuleBase *>(&module)),
    };
    if (table->registerModule(table, module_abi)) {
        module.onLoad(&api, env);
    }
}
} // namespace internal

} // namespace zygisk

#define REGISTER_ZYGISK_MODULE(clazz) \
    extern "C" [[gnu::visibility("default")]] void zygisk_module_entry( \
        zygisk::internal::api_table *table, JNIEnv *env) { \
        zygisk::internal::entry_impl<clazz>(table, env); \
    }

#define REGISTER_ZYGISK_COMPANION(func) \
    extern "C" [[gnu::visibility("default")]] void zygisk_companion_entry(int client) { \
        func(client); \
    }
