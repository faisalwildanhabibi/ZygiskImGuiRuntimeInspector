#include "stealth/stealth.h"
#include "stealth/obfuscate.h"

#include <atomic>
#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <link.h>
#include <string>
#include <sys/syscall.h>
#include <unistd.h>

#include "dobby.h"

namespace stealth {

namespace {

std::atomic<bool> g_maps_filter_enabled{true};
std::atomic<bool> g_maps_hook_installed{false};

int (*orig_openat)(int dirfd, const char *pathname, int flags, ...) = nullptr;

struct PhdrSearchCtx {
    const char *target;
    uintptr_t base;
};

int PhdrCallback(struct dl_phdr_info *info, size_t /*size*/, void *data) {
    auto *ctx = static_cast<PhdrSearchCtx *>(data);
    if (info->dlpi_name && std::strstr(info->dlpi_name, ctx->target) != nullptr) {
        ctx->base = static_cast<uintptr_t>(info->dlpi_addr);
        return 1;
    }
    return 0;
}

bool IsTargetMapsPath(const char *pathname) {
    if (!pathname) return false;
    return std::strcmp(pathname, OBF("/proc/self/maps")) == 0 ||
           std::strcmp(pathname, OBF("/proc/self/smaps")) == 0 ||
           std::strcmp(pathname, OBF("/proc/self/mountinfo")) == 0 ||
           std::strcmp(pathname, OBF("/proc/self/mounts")) == 0 ||
           (std::strncmp(pathname, OBF("/proc/"), 6) == 0 &&
            (std::strstr(pathname, OBF("/maps")) != nullptr ||
             std::strstr(pathname, OBF("/mountinfo")) != nullptr));
}

bool IsTargetStatusPath(const char *pathname) {
    if (!pathname) return false;
    return std::strcmp(pathname, OBF("/proc/self/status")) == 0 ||
           (std::strncmp(pathname, OBF("/proc/"), 6) == 0 &&
            std::strstr(pathname, OBF("/status")) != nullptr);
}

bool ShouldHideMapsLine(const char *line) {
    return std::strstr(line, OBF("zygisk")) != nullptr ||
           std::strstr(line, OBF("magisk")) != nullptr ||
           std::strstr(line, OBF("kernelsu")) != nullptr ||
           std::strstr(line, OBF("apatch")) != nullptr ||
           std::strstr(line, OBF("riru")) != nullptr ||
           std::strstr(line, OBF("lsposed")) != nullptr ||
           std::strstr(line, OBF("dobby")) != nullptr ||
           std::strstr(line, OBF("memfd:maps_filtered")) != nullptr;
}

int CreateNormalizedStatusFd(int real_fd) {
    int mem_fd = static_cast<int>(syscall(__NR_memfd_create, OBF("status_norm"), 0));
    if (mem_fd < 0) {
        return real_fd;
    }

    FILE *fp = fdopen(real_fd, "r");
    if (!fp) {
        close(mem_fd);
        return -1;
    }

    char line[512];
    while (fgets(line, sizeof(line), fp) != nullptr) {
        if (std::strncmp(line, OBF("TracerPid:"), 10) == 0) {
            const char *clean = OBF("TracerPid:\t0\n");
            write(mem_fd, clean, std::strlen(clean));
        } else {
            write(mem_fd, line, std::strlen(line));
        }
    }
    fclose(fp);
    lseek(mem_fd, 0, SEEK_SET);
    return mem_fd;
}

int CreateFilteredMapsFd(int real_fd) {
    int mem_fd = static_cast<int>(syscall(__NR_memfd_create, OBF("maps_filtered"), 0));
    if (mem_fd < 0) {
        return real_fd;
    }

    FILE *fp = fdopen(real_fd, "r");
    if (!fp) {
        close(mem_fd);
        return -1;
    }

    char line[1024];
    while (fgets(line, sizeof(line), fp) != nullptr) {
        if (!ShouldHideMapsLine(line)) {
            size_t len = std::strlen(line);
            write(mem_fd, line, len);
        }
    }
    fclose(fp);
    lseek(mem_fd, 0, SEEK_SET);
    return mem_fd;
}

int HookedOpenat(int dirfd, const char *pathname, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = static_cast<mode_t>(va_arg(ap, int));
        va_end(ap);
    }

    int fd = (flags & O_CREAT)
                 ? orig_openat(dirfd, pathname, flags, mode)
                 : orig_openat(dirfd, pathname, flags);

    if (fd >= 0 && g_maps_filter_enabled.load() && (flags & O_ACCMODE) == O_RDONLY) {
        if (IsTargetMapsPath(pathname)) {
            int filtered = CreateFilteredMapsFd(fd);
            if (filtered >= 0) {
                return filtered;
            }
        } else if (IsTargetStatusPath(pathname)) {
            int normalized = CreateNormalizedStatusFd(fd);
            if (normalized >= 0) {
                return normalized;
            }
        }
    }
    return fd;
}

} // namespace

uintptr_t GetModuleBase(const char *lib_name) {
    if (!lib_name) return 0;
    PhdrSearchCtx ctx{lib_name, 0};
    dl_iterate_phdr(PhdrCallback, &ctx);
    return ctx.base;
}

uintptr_t WaitForLibrary(const char *lib_name, int timeout_ms) {
    int elapsed = 0;
    constexpr int kStepMs = 50;
    while (elapsed < timeout_ms) {
        uintptr_t base = GetModuleBase(lib_name);
        if (base != 0) {
            return base;
        }
        usleep(kStepMs * 1000);
        elapsed += kStepMs;
    }
    return 0;
}

bool InstallMapsFilter() {
    if (g_maps_hook_installed.load()) {
        return true;
    }
    void *sym = DobbySymbolResolver(OBF("libc.so"), OBF("openat"));
    if (!sym) {
        return false;
    }
    int res = DobbyHook(sym, reinterpret_cast<dobby_dummy_func_t>(HookedOpenat),
                        reinterpret_cast<dobby_dummy_func_t *>(&orig_openat));
    if (res == 0) {
        g_maps_hook_installed.store(true);
        return true;
    }
    return false;
}

void SetMapsFilterEnabled(bool enabled) {
    g_maps_filter_enabled.store(enabled);
}

bool IsMapsFilterEnabled() {
    return g_maps_filter_enabled.load();
}

} // namespace stealth
