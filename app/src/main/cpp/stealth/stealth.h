#pragma once

#include <cstdint>
#include <string>

namespace stealth {

uintptr_t GetModuleBase(const char *lib_name);
uintptr_t WaitForLibrary(const char *lib_name, int timeout_ms = 15000);

bool InstallMapsFilter();
void SetMapsFilterEnabled(bool enabled);
bool IsMapsFilterEnabled();

} // namespace stealth
