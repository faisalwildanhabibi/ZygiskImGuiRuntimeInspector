#include "stealth/protection_detector.h"
#include "stealth/obfuscate.h"

#include <atomic>
#include <cstring>
#include <link.h>
#include <mutex>

namespace stealth {

namespace {

struct KnownSignature {
    const char *substring;
    const char *vendor;
    ProtectionCategory category;
};

std::mutex g_report_mutex;
ProtectionReport g_last_report;
std::atomic<bool> g_safe_mode{false};

int PhdrScanCallback(struct dl_phdr_info *info, size_t /*size*/, void *data) {
    if (!info->dlpi_name || info->dlpi_name[0] == '\0') {
        return 0;
    }

    static const KnownSignature kSignatures[] = {
        {OBF("libanogs.so"), OBF("Tencent ACE (Anogs)"), ProtectionCategory::AntiCheat},
        {OBF("libtersafe.so"), OBF("Tencent ACE (Tersafe)"), ProtectionCategory::AntiCheat},
        {OBF("libtersafe2.so"), OBF("Tencent ACE (Tersafe2)"), ProtectionCategory::AntiCheat},
        {OBF("libTDataMaster.so"), OBF("Tencent TDM / ACE"), ProtectionCategory::AntiCheat},
        {OBF("libtp2.so"), OBF("Tencent TP2"), ProtectionCategory::AntiCheat},
        {OBF("libxigncode.so"), OBF("XIGNCODE3"), ProtectionCategory::AntiCheat},
        {OBF("libnprotect.so"), OBF("nProtect GameGuard"), ProtectionCategory::AntiCheat},
        {OBF("libpairipcore.so"), OBF("Google Play Pairip"), ProtectionCategory::Rasp},
        {OBF("libappsealing.so"), OBF("AppSealing RASP"), ProtectionCategory::Rasp},
        {OBF("libdexprotector.so"), OBF("DexProtector"), ProtectionCategory::Rasp},
        {OBF("libliapp.so"), OBF("LIAPP"), ProtectionCategory::Rasp},
        {OBF("libarxan.so"), OBF("Arxan / Digital.ai"), ProtectionCategory::Rasp},
        {OBF("libpromon.so"), OBF("Promon SHIELD"), ProtectionCategory::Rasp},
        {OBF("libguard.so"), OBF("AppGuard / Guardsquare"), ProtectionCategory::Rasp},
        {OBF("libjiagu.so"), OBF("360 Jiagu Packer"), ProtectionCategory::Packer},
        {OBF("libDexHelper.so"), OBF("Bangcle / SecNeo"), ProtectionCategory::Packer},
        {OBF("libexec.so"), OBF("Ijiami Packer"), ProtectionCategory::Packer},
        {OBF("libexecmain.so"), OBF("Ijiami Packer"), ProtectionCategory::Packer},
        {OBF("libprotectClass.so"), OBF("Tencent Legu Packer"), ProtectionCategory::Packer},
        {OBF("libsec.so"), OBF("Baidu / Generic Packer"), ProtectionCategory::Packer},
        {OBF("libsecexe.so"), OBF("Bangcle Packer"), ProtectionCategory::Packer},
        {OBF("libtup.so"), OBF("Tencent Legu (TUP)"), ProtectionCategory::Packer},
        {OBF("libnqshield.so"), OBF("NetQin Shield"), ProtectionCategory::Packer},
    };

    auto *report = static_cast<ProtectionReport *>(data);
    for (const auto &sig : kSignatures) {
        if (std::strstr(info->dlpi_name, sig.substring) != nullptr) {
            DetectedProtection entry;
            entry.lib_name = info->dlpi_name;
            entry.vendor = sig.vendor;
            entry.category = sig.category;
            entry.base_address = static_cast<uintptr_t>(info->dlpi_addr);
            report->detections.push_back(std::move(entry));

            if (sig.category == ProtectionCategory::AntiCheat) report->has_anti_cheat = true;
            if (sig.category == ProtectionCategory::Rasp) report->has_rasp = true;
            if (sig.category == ProtectionCategory::Packer) report->has_packer = true;
            break;
        }
    }
    return 0;
}

} // namespace

ProtectionReport ScanLoadedProtections() {
    ProtectionReport report;
    dl_iterate_phdr(PhdrScanCallback, &report);
    report.recommend_safe_mode = (report.has_anti_cheat || report.has_rasp);

    {
        std::lock_guard<std::mutex> lock(g_report_mutex);
        g_last_report = report;
    }
    if (report.recommend_safe_mode) {
        g_safe_mode.store(true);
    }
    return report;
}

const ProtectionReport &GetLastProtectionReport() {
    std::lock_guard<std::mutex> lock(g_report_mutex);
    return g_last_report;
}

const char *CategoryToString(ProtectionCategory cat) {
    switch (cat) {
        case ProtectionCategory::AntiCheat: return "Anti-Cheat";
        case ProtectionCategory::Rasp: return "RASP / Anti-Tamper";
        case ProtectionCategory::Packer: return "Packer / Protector";
    }
    return "Unknown";
}

void SetSafeMode(bool enabled) {
    g_safe_mode.store(enabled);
}

bool IsSafeModeEnabled() {
    return g_safe_mode.load();
}

} // namespace stealth
