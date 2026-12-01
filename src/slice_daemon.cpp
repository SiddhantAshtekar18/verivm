#include "verivm/kvm_slice.hpp"
#include "sys_util.hpp"

#include <iostream>
#include <string>

int main(int argc, char* argv[]) {
    std::string socket_path = "/tmp/verivm-slice.sock";
    verivm::SlicePoolConfig cfg;
    std::string err;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--socket" && i + 1 < argc) {
            socket_path = argv[++i];
        } else if (arg == "--slots" && i + 1 < argc) {
            if (!verivm::detail::parse_u32_arg("--slots", argv[++i], 1, cfg.slots, err)) { std::cerr << err << "\n"; return 2; }
        } else if (arg == "--mem-kb" && i + 1 < argc) {
            if (!verivm::detail::parse_u32_arg("--mem-kb", argv[++i], 128, cfg.memory_kb, err)) { std::cerr << err << "\n"; return 2; }
        } else if (arg == "--max-exits" && i + 1 < argc) {
            std::uint32_t me = 2000000;
            if (!verivm::detail::parse_u32_arg("--max-exits", argv[++i], 1, me, err)) { std::cerr << err << "\n"; return 2; }
            cfg.max_exits = me;
        } else if (arg == "--help" || arg == "-h") {
            std::cout << "usage: verivm-sliced --socket <path> [--slots N] [--mem-kb KB] [--max-exits N]\n";
            return 0;
        } else {
            std::cerr << "unknown option: " << arg << "\n";
            return 2;
        }
    }

    const int rc = verivm::run_slice_pool_server(socket_path, cfg, err);
    if (rc != 0 && !err.empty()) std::cerr << "verivm-sliced error: " << err << "\n";
    return rc;
}
