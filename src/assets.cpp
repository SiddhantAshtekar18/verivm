#include "verivm/assets.hpp"

#include <cstdlib>
#include <limits.h>
#include <sys/utsname.h>
#include <unistd.h>

namespace fs = std::filesystem;

namespace verivm {

std::string current_executable_dir() {
    char buf[PATH_MAX] = {};
    const ssize_t len = ::readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (len <= 0) {
        return {};
    }
    buf[len] = '\0';
    return fs::path(buf).parent_path().string();
}

std::string find_guest_kernel() {
    struct utsname u {};
    if (::uname(&u) == 0) {
        const fs::path running = fs::path("/usr/lib/modules") / u.release / "vmlinuz";
        if (fs::exists(running)) {
            return running.string();
        }
    }
    std::error_code ec;
    if (fs::exists("/usr/lib/modules", ec)) {
        for (const auto& entry : fs::directory_iterator("/usr/lib/modules", ec)) {
            const fs::path candidate = entry.path() / "vmlinuz";
            if (fs::exists(candidate, ec)) {
                return candidate.string();
            }
        }
    }
    return {};
}

std::vector<fs::path> default_asset_search_dirs(const std::string& exe_dir) {
    std::vector<fs::path> dirs;
    if (const char* env_dir = std::getenv("VERIVM_ASSETS_DIR"); env_dir && *env_dir) {
        dirs.emplace_back(env_dir);
    }
    if (!exe_dir.empty()) {
        const fs::path base(exe_dir);
        dirs.push_back(base / "assets");
        dirs.push_back(base / "../share/verivm/assets");
    }
    if (const char* xdg = std::getenv("XDG_CACHE_HOME"); xdg && *xdg) {
        dirs.push_back(fs::path(xdg) / "verivm/assets");
    } else if (const char* home = std::getenv("HOME"); home && *home) {
        dirs.push_back(fs::path(home) / ".cache/verivm/assets");
    }
    return dirs;
}

namespace {

std::string find_file_in_dirs(const std::string& filename, const std::vector<fs::path>& dirs) {
    std::error_code ec;
    for (const auto& dir : dirs) {
        const fs::path candidate = dir / filename;
        if (fs::is_regular_file(candidate, ec)) {
            return candidate.string();
        }
    }
    return {};
}

}  // namespace

bool resolve_guest_assets(const GuestAssets& overrides,
                          const std::vector<fs::path>& search_dirs,
                          GuestAssets& out,
                          std::string& err) {
    out = overrides;
    if (out.kernel_path.empty()) {
        out.kernel_path = find_guest_kernel();
    }
    if (out.initrd_path.empty()) {
        out.initrd_path = find_file_in_dirs("initrd.img", search_dirs);
    }
    if (out.rootfs_path.empty()) {
        out.rootfs_path = find_file_in_dirs("rootfs.ext4", search_dirs);
    }

    if (out.kernel_path.empty()) {
        err = "guest kernel vmlinuz not found (pass --kernel <path>)";
        return false;
    }
    if (out.initrd_path.empty()) {
        err = "initrd.img not found (run scripts/build_guest_assets.py or pass --initrd <path>)";
        return false;
    }
    if (out.rootfs_path.empty()) {
        err = "rootfs.ext4 not found (run scripts/build_guest_assets.py or pass --rootfs <path>)";
        return false;
    }
    return true;
}

}  // namespace verivm
