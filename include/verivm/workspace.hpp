#pragma once

#include "verivm/types.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace verivm {

struct PreparedWorkspace {
    std::string temp_dir;
    std::string disk_image_path;
    bool streamed = false;
    std::vector<std::uint8_t> stream_bundle;
    std::uint64_t staged_bytes = 0;
    std::size_t staged_files = 0;

    ~PreparedWorkspace();
    PreparedWorkspace() = default;
    PreparedWorkspace(const PreparedWorkspace&) = delete;
    PreparedWorkspace& operator=(const PreparedWorkspace&) = delete;
    PreparedWorkspace(PreparedWorkspace&& other) noexcept;
    PreparedWorkspace& operator=(PreparedWorkspace&& other) noexcept;
};

bool should_ignore_relative_path(const std::string& rel_path,
                                 const std::vector<std::string>& patterns);

bool prepare_workspace_disk(const RunConfig& config,
                            PreparedWorkspace& out,
                            std::string& err);

// Packs small/medium workspaces directly into memory for zero-disk virtio-serial streaming,
// falling back automatically to prepare_workspace_disk() when size/file bounds are exceeded.
bool prepare_workspace_auto(const RunConfig& config,
                            PreparedWorkspace& out,
                            std::string& err);

}  // namespace verivm
