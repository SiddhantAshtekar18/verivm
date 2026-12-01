#pragma once

#include <filesystem>
#include <string>
#include <vector>

namespace verivm {

struct GuestAssets {
    std::string kernel_path;
    std::string initrd_path;
    std::string rootfs_path;
};

std::string current_executable_dir();
std::string find_guest_kernel();
std::vector<std::filesystem::path> default_asset_search_dirs(const std::string& exe_dir);

bool resolve_guest_assets(const GuestAssets& overrides,
                          const std::vector<std::filesystem::path>& search_dirs,
                          GuestAssets& out,
                          std::string& err);

}  // namespace verivm
