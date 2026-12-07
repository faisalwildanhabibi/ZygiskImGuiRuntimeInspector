#pragma once

#include <string>

namespace overlay {

bool Initialize(const std::string &package_name, const std::string &app_data_dir);
const std::string &GetPackageName();
const std::string &GetAppDataDir();

} // namespace overlay
