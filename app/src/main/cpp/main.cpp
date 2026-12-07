#include "config.h"
#include "zygisk/zygisk.hpp"
#include "stealth/obfuscate.h"
#include "stealth/stealth.h"
#include "stealth/protection_detector.h"
#include "il2cpp/il2cpp_api.h"
#include "ue4/ue4_inspector.h"
#include "imgui_overlay/overlay.h"

#include <android/log.h>
#include <cstdio>
#include <cstring>
#include <pthread.h>
#include <string>
#include <unistd.h>

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "ZygiskIl2cpp", __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, "ZygiskIl2cpp", __VA_ARGS__)

namespace {

std::string g_target_package;
std::string g_app_data_dir;

void *InitWorker(void *) {
    stealth::InstallMapsFilter();
    auto pre_report = stealth::ScanLoadedProtections();
    if (pre_report.has_packer) {
        LOGI("Packer detected (%zu libs), delaying engine init for unpack stability",
             pre_report.detections.size());
        usleep(1500 * 1000);
    }

    uintptr_t egl_base = stealth::WaitForLibrary(OBF("libEGL.so"), 15000);
    if (egl_base != 0) {
        overlay::Initialize(g_target_package, g_app_data_dir);
    }

    constexpr int kMaxWaitMs = 25000;
    constexpr int kStepMs = 50;
    for (int elapsed = 0; elapsed < kMaxWaitMs; elapsed += kStepMs) {
        uintptr_t il2cpp_base = stealth::GetModuleBase(OBF("libil2cpp.so"));
        if (il2cpp_base != 0) {
            if (pre_report.has_packer) {
                usleep(1000 * 1000);
            }
            if (!il2cpp_api::Initialize(il2cpp_base)) {
                LOGE("Failed to resolve IL2CPP exports");
            } else {
                LOGI("IL2CPP initialized at base 0x%lx", static_cast<unsigned long>(il2cpp_base));
            }
            break;
        }

        uintptr_t ue4_base = stealth::GetModuleBase(OBF("libUE4.so"));
        if (ue4_base != 0) {
            if (pre_report.has_packer) {
                usleep(1000 * 1000);
            }
            if (!ue4_inspector::Initialize(ue4_base)) {
                LOGE("Failed to initialize UE4 inspector");
            } else {
                LOGI("libUE4.so initialized at base 0x%lx", static_cast<unsigned long>(ue4_base));
            }
            break;
        }

        usleep(kStepMs * 1000);
    }

    auto post_report = stealth::ScanLoadedProtections();
    if (post_report.recommend_safe_mode) {
        LOGI("RASP/Anti-Cheat detected (%zu libs); Safe Mode enabled", post_report.detections.size());
    }
    return nullptr;
}

void CompanionHandler(int client_fd) {
    char buf[256]{};
    std::strncpy(buf, DEFAULT_TARGET_PACKAGE, sizeof(buf) - 1);

    FILE *fp = std::fopen(RUNTIME_TARGET_CONFIG, "r");
    if (fp) {
        if (std::fgets(buf, sizeof(buf), fp) != nullptr) {
            size_t len = std::strlen(buf);
            while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r' || buf[len - 1] == ' ')) {
                buf[--len] = '\0';
            }
        }
        std::fclose(fp);
    }

    uint32_t len = static_cast<uint32_t>(std::strlen(buf));
    write(client_fd, &len, sizeof(len));
    if (len > 0) {
        write(client_fd, buf, len);
    }
}

std::string FetchTargetPackageFromCompanion(zygisk::Api *api) {
    int fd = api->connectCompanion();
    if (fd < 0) {
        return DEFAULT_TARGET_PACKAGE;
    }
    uint32_t len = 0;
    std::string result = DEFAULT_TARGET_PACKAGE;
    if (read(fd, &len, sizeof(len)) == sizeof(len) && len > 0 && len < 256) {
        std::string buf(len, '\0');
        if (read(fd, buf.data(), len) == static_cast<ssize_t>(len)) {
            result = buf;
        }
    }
    close(fd);
    return result;
}

} // namespace

class ZygiskIl2cppModule : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api *api, JNIEnv *env) override {
        this->api_ = api;
        this->env_ = env;
    }

    void preAppSpecialize(zygisk::AppSpecializeArgs *args) override {
        const char *pkg_raw = env_->GetStringUTFChars(args->nice_name, nullptr);
        std::string current_pkg = pkg_raw ? pkg_raw : "";
        if (pkg_raw) {
            env_->ReleaseStringUTFChars(args->nice_name, pkg_raw);
        }

        std::string configured_target = FetchTargetPackageFromCompanion(api_);
        if (current_pkg != configured_target) {
            api_->setOption(zygisk::Option::DLCLOSE_MODULE_LIBRARY);
            is_target_ = false;
            return;
        }

        is_target_ = true;
        g_target_package = current_pkg;

        if (args->app_data_dir) {
            const char *dir_raw = env_->GetStringUTFChars(args->app_data_dir, nullptr);
            if (dir_raw) {
                g_app_data_dir = dir_raw;
                env_->ReleaseStringUTFChars(args->app_data_dir, dir_raw);
            }
        }
    }

    void postAppSpecialize(const zygisk::AppSpecializeArgs * /*args*/) override {
        if (!is_target_) {
            return;
        }
        pthread_t tid{};
        if (pthread_create(&tid, nullptr, InitWorker, nullptr) == 0) {
            pthread_detach(tid);
        }
    }

private:
    zygisk::Api *api_ = nullptr;
    JNIEnv *env_ = nullptr;
    bool is_target_ = false;
};

REGISTER_ZYGISK_MODULE(ZygiskIl2cppModule)
REGISTER_ZYGISK_COMPANION(CompanionHandler)
