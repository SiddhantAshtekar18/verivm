#pragma once

#include "verivm/vmm_backend.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace verivm {

struct SliceConfig {
    std::string payload_path;
    std::vector<std::uint8_t> payload_bytes;
    std::vector<std::uint8_t> input_bytes;
    std::uint32_t memory_mb = 8;
    std::uint32_t memory_kb = 0;  // If non-zero, overrides memory_mb cleanly down to 128 KiB.
    std::uint32_t timeout_ms = 2000;
    std::uint32_t max_output_bytes = 1024 * 1024;
    std::uint64_t max_exits = 2000000;
    std::string pool_socket_path;
};

struct SliceResult {
    bool vm_started = false;
    bool timed_out = false;
    bool faulted = false;
    int exit_code = -1;
    std::string stdout_text;
    std::string stderr_text;
    bool stdout_truncated = false;
    bool stderr_truncated = false;
    std::string internal_error;
    std::uint64_t setup_us = 0;
    std::uint64_t exec_us = 0;
    std::uint64_t total_us = 0;
    std::uint64_t kvm_exits = 0;
    std::uint64_t guest_mem_bytes = 0;
};

bool compile_cpp_slice(const std::string& src_path,
                       const std::string& include_dir,
                       std::vector<std::uint8_t>& out_elf,
                       std::string& err);

class KvmSliceBackend final : public VmmBackend {
public:
    [[nodiscard]] std::string name() const override { return "kvm-hardware-slice"; }
    [[nodiscard]] SliceResult run_slice(const SliceConfig& config) const;
    [[nodiscard]] std::vector<SliceResult> run_slice_batch(
        const SliceConfig& base_config,
        const std::vector<std::vector<std::uint8_t>>& inputs) const;
    [[nodiscard]] ExecutionResult execute(const RunConfig& config,
                                          const std::string& workspace_disk_path) override;
};

struct SlicePoolConfig {
    std::uint32_t slots = 4;
    std::uint32_t memory_kb = 256;
    std::uint64_t max_exits = 2000000;
};

int run_slice_pool_server(const std::string& socket_path,
                          const SlicePoolConfig& config,
                          std::string& err);

}  // namespace verivm
