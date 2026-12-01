#include "verivm/assets.hpp"
#include "verivm/qemu_backend.hpp"
#include "verivm/types.hpp"
#include "sys_util.hpp"

#include <filesystem>
#include <iostream>
#include <string>

namespace fs = std::filesystem;

int main(int argc, char* argv[]) {
    std::string socket_path = "/tmp/verivm-pool.sock";
    verivm::RunConfig base_cfg;
    base_cfg.memory_mb = 128;
    verivm::QemuPoolConfig pool_cfg;
    std::string err;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--socket" && i + 1 < argc) {
            socket_path = argv[++i];
        } else if (arg == "--slots" && i + 1 < argc) {
            if (!verivm::detail::parse_u32_arg("--slots", argv[++i], 1, pool_cfg.slots, err)) { std::cerr << err << "\n"; return 2; }
        } else if (arg == "--mem-mb" && i + 1 < argc) {
            if (!verivm::detail::parse_u32_arg("--mem-mb", argv[++i], 64, base_cfg.memory_mb, err)) { std::cerr << err << "\n"; return 2; }
        } else if (arg == "--cpus" && i + 1 < argc) {
            if (!verivm::detail::parse_u32_arg("--cpus", argv[++i], 1, base_cfg.cpus, err)) { std::cerr << err << "\n"; return 2; }
        } else if (arg == "--snapshot-dir" && i + 1 < argc) {
            pool_cfg.snapshot_dir = argv[++i];
        } else if (arg == "--kernel" && i + 1 < argc) {
            base_cfg.kernel_path = argv[++i];
        } else if (arg == "--initrd" && i + 1 < argc) {
            base_cfg.initrd_path = argv[++i];
        } else if (arg == "--rootfs" && i + 1 < argc) {
            base_cfg.rootfs_path = argv[++i];
        } else if (arg == "--low-mem") {
            base_cfg.low_memory = true;
        } else if (arg == "--help" || arg == "-h") {
            std::cout << "usage: verivm-pool --socket <path> [--slots N] [--mem-mb M] [--snapshot-dir DIR]\n";
            return 0;
        } else {
            std::cerr << "unknown option: " << arg << "\n";
            return 2;
        }
    }

    verivm::GuestAssets assets;
    if (!verivm::resolve_guest_assets({base_cfg.kernel_path, base_cfg.initrd_path, base_cfg.rootfs_path},
                                      verivm::default_asset_search_dirs(verivm::current_executable_dir()), assets, err)) {
        std::cerr << err << "\n";
        return 2;
    }
    base_cfg.kernel_path = assets.kernel_path;
    base_cfg.initrd_path = assets.initrd_path;
    base_cfg.rootfs_path = assets.rootfs_path;
    for (const auto& p : {base_cfg.kernel_path, base_cfg.initrd_path, base_cfg.rootfs_path}) {
        if (!fs::exists(p)) { std::cerr << "file not found: " << p << "\n"; return 2; }
    }
    if (pool_cfg.snapshot_dir.empty()) {
        std::error_code ec;
        pool_cfg.snapshot_dir = (fs::temp_directory_path(ec) / "verivm-snapshots").string();
    }

    const int rc = verivm::run_qemu_pool_server(socket_path, base_cfg, pool_cfg, err);
    if (rc != 0 && !err.empty()) std::cerr << "verivm-pool error: " << err << "\n";
    return rc;
}
