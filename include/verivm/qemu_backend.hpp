#pragma once

#include "verivm/vmm_backend.hpp"

namespace verivm {

class QemuMicrovmBackend final : public VmmBackend {
public:
    [[nodiscard]] std::string name() const override { return "qemu-microvm-kvm"; }
    [[nodiscard]] ExecutionResult execute(const RunConfig& config,
                                          const std::string& workspace_disk_path) override;
    [[nodiscard]] ExecutionResult execute_prepared(const RunConfig& config,
                                                   const PreparedWorkspace& workspace) override;
};

struct QemuPoolConfig {
    std::uint32_t slots = 2;
    std::string snapshot_dir;
};

int run_qemu_pool_server(const std::string& socket_path,
                         const RunConfig& base_config,
                         const QemuPoolConfig& pool_config,
                         std::string& err);

}  // namespace verivm
