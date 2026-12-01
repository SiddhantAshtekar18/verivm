#pragma once

#include "verivm/types.hpp"

#include <string>

namespace verivm {

class VmmBackend {
public:
    virtual ~VmmBackend() = default;
    [[nodiscard]] virtual std::string name() const = 0;
    [[nodiscard]] virtual ExecutionResult execute(const RunConfig& config,
                                                  const std::string& workspace_disk_path) = 0;
};

}  // namespace verivm
