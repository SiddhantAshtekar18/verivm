#pragma once

#include "verivm/types.hpp"
#include "verivm/workspace.hpp"

#include <string>

namespace verivm {

class VmmBackend {
public:
    virtual ~VmmBackend() = default;
    [[nodiscard]] virtual std::string name() const = 0;
    [[nodiscard]] virtual ExecutionResult execute(const RunConfig& config,
                                                  const std::string& workspace_disk_path) = 0;
    [[nodiscard]] virtual ExecutionResult execute_prepared(const RunConfig& config,
                                                           const PreparedWorkspace& workspace) {
        return execute(config, workspace.disk_image_path);
    }
};

}  // namespace verivm
