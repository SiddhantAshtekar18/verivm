#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace verivm {

struct RunConfig {
    std::string workspace_path;
    std::string patch_path;
    std::string command;
    std::string kernel_path;
    std::string initrd_path;
    std::string rootfs_path;
    std::string qemu_binary = "qemu-system-x86_64";
    std::uint32_t cpus = 1;
    std::uint32_t memory_mb = 256;
    std::uint32_t workspace_size_mb = 16;
    std::uint32_t timeout_ms = 15000;
    std::uint32_t boot_timeout_ms = 10000;
    std::uint32_t max_output_bytes = 1024 * 1024;
    std::uint32_t max_procs = 128;
    std::uint32_t max_fsize_mb = 256;
    bool network_enabled = false;
    bool low_memory = false;
    std::string snapshot_dir;
    std::string vm_pool_socket;
    std::map<std::string, std::string> env;
    std::vector<std::string> ignore_patterns = {
        ".git", "__pycache__", ".pytest_cache", ".mypy_cache", "node_modules", "build"
    };
};

struct WorkspaceDiff {
    std::vector<std::string> added;
    std::vector<std::string> modified;
    std::vector<std::string> deleted;
};

struct ResourceMetrics {
    std::uint64_t workspace_prep_ms = 0;
    std::uint64_t total_wall_ms = 0;
    std::uint64_t vm_boot_wall_ms = 0;
    std::uint64_t guest_boot_ms = 0;
    std::uint64_t command_duration_ms = 0;
    std::uint64_t vm_shutdown_ms = 0;
    std::uint64_t guest_user_cpu_ms = 0;
    std::uint64_t guest_sys_cpu_ms = 0;
    std::uint64_t guest_max_rss_kb = 0;
    std::uint64_t host_vmm_cpu_ms = 0;
    std::uint64_t host_vmm_max_rss_kb = 0;
};

struct TestFrameworkSummary {
    std::string framework = "generic";
    bool detected = false;
    int total = 0;
    int passed = 0;
    int failed = 0;
    int errors = 0;
    int skipped = 0;
};

struct ExecutionResult {
    bool vm_started = false;
    bool timed_out = false;
    bool host_watchdog_triggered = false;
    int exit_code = -1;
    std::string kernel_release;
    std::string machine_arch;
    std::string stdout_text;
    std::string stderr_text;
    bool stdout_truncated = false;
    bool stderr_truncated = false;
    std::string internal_error;
    ResourceMetrics metrics;
    WorkspaceDiff workspace_diff;
};

struct VerificationReport {
    std::string status = "VM_ERROR";  // PASS | FAIL | TIMEOUT | VM_ERROR
    std::string backend_name;
    bool network_isolated = true;
    bool host_workspace_untouched = true;
    bool guest_non_root = true;
    std::uint32_t cpus = 1;
    std::uint32_t memory_mb = 256;
    std::string workspace_path;
    std::string command;
    ExecutionResult execution;
    TestFrameworkSummary test_summary;
};

}  // namespace verivm
