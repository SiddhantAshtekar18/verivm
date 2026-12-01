#pragma once

#include "verivm/vmm_backend.hpp"

namespace verivm {

class QemuMicrovmBackend final : public VmmBackend {
public:
    [[nodiscard]] std::string name() const override { return "qemu-microvm-kvm"; }
    [[nodiscard]] ExecutionResult execute(const RunConfig& config,
                                          const std::string& workspace_disk_path) override;
};

}  // namespace verivm
