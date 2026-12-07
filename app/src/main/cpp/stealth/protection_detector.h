#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace stealth {

enum class ProtectionCategory {
    AntiCheat,
    Rasp,
    Packer
};

struct DetectedProtection {
    std::string lib_name;
    std::string vendor;
    ProtectionCategory category;
    uintptr_t base_address = 0;
};

struct ProtectionReport {
    std::vector<DetectedProtection> detections;
    bool has_anti_cheat = false;
    bool has_rasp = false;
    bool has_packer = false;
    bool recommend_safe_mode = false;
};

ProtectionReport ScanLoadedProtections();
const ProtectionReport &GetLastProtectionReport();
const char *CategoryToString(ProtectionCategory cat);

void SetSafeMode(bool enabled);
bool IsSafeModeEnabled();

} // namespace stealth
