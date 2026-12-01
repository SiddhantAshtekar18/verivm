#include "verivm/assets.hpp"
#include "verivm/kvm_slice.hpp"
#include "verivm/qemu_backend.hpp"
#include "verivm/report.hpp"
#include "verivm/types.hpp"
#include "verivm/wire_protocol.hpp"
#include "verivm/workspace.hpp"
#include "sys_util.hpp"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <iostream>
#include <string>
#include <unistd.h>

namespace fs = std::filesystem;

namespace {

int run_doctor() {
    bool ok = true;
    const bool kvm_rw = (::access("/dev/kvm", R_OK | W_OK) == 0);
    std::cout << "kvm (/dev/kvm):  " << (kvm_rw ? "ok" : "unavailable") << "\n";
    ok = ok && kvm_rw;
    for (const char* tool : {"qemu-system-x86_64", "mkfs.ext4", "cpio", "gzip"}) {
        const std::string cmd = std::string("command -v ") + tool + " >/dev/null 2>&1";
        const bool found = (std::system(cmd.c_str()) == 0);
        std::cout << tool << ": " << (found ? "ok" : "missing") << "\n";
        ok = ok && found;
    }
    const std::string kernel = verivm::find_guest_kernel();
    std::cout << "guest kernel:    " << (kernel.empty() ? "not found" : kernel) << "\n";
    ok = ok && !kernel.empty();

    verivm::GuestAssets discovered;
    std::string asset_err;
    verivm::resolve_guest_assets({}, verivm::default_asset_search_dirs(verivm::current_executable_dir()), discovered, asset_err);
    std::cout << "guest initrd:    " << (discovered.initrd_path.empty() ? "not built yet" : discovered.initrd_path) << "\n";
    std::cout << "guest rootfs:    " << (discovered.rootfs_path.empty() ? "not built yet" : discovered.rootfs_path) << "\n";
    return ok ? 0 : 1;
}

void print_usage() {
    std::cout << "verivm 0.3.0\nusage:\n"
              << "  verivm doctor\n"
              << "  verivm run --workspace <dir> --cmd <command> [options]\n"
              << "  verivm slice (--src <file.cpp> | --bin <file.elf|.bin>) [options]\n\n"
              << "run options:\n"
              << "  --workspace <dir>       target directory to test\n"
              << "  --patch <file>          apply unified diff only inside sandbox copy\n"
              << "  --cmd <command>         shell command executed inside microVM\n"
              << "  --kernel <path>         guest vmlinuz (auto-detected if omitted)\n"
              << "  --initrd <path>         guest initrd.img (auto-detected if omitted)\n"
              << "  --rootfs <path>         guest rootfs.ext4 (auto-detected if omitted)\n"
              << "  --cpus <n>              vCPU count (default: 1)\n"
              << "  --mem-mb <n>            guest RAM in MiB (default: 256)\n"
              << "  --workspace-mb <n>      minimum workspace disk MiB (default: 16)\n"
              << "  --timeout-ms <n>        command timeout in ms (default: 15000)\n"
              << "  --boot-timeout-ms <n>   boot timeout in ms (default: 10000)\n"
              << "  --max-output-kb <n>     stdout/stderr cap per stream in KiB (default: 1024)\n"
              << "  --max-procs <n>         guest RLIMIT_NPROC limit (default: 128)\n"
              << "  --max-fsize-mb <n>      guest RLIMIT_FSIZE limit in MiB (default: 256)\n"
              << "  --low-mem               disable host THP & enable KSM merge hints\n"
              << "  --snapshot-dir <dir>    use/cache CoW microVM template snapshot in <dir>\n"
              << "  --vm-pool <sock>        dispatch job to a running verivm-pool socket\n"
              << "  --ignore <segment>      exclude path segment when staging (repeatable)\n"
              << "  --env KEY=VAL           guest env var (repeatable)\n"
              << "  --report-json <path>    write JSON report (or '-' for stdout)\n"
              << "  --report-md <path>      write Markdown report\n"
              << "  --report-junit <path>   write JUnit XML report\n"
              << "  --allow-network         attach user-mode NIC (off by default)\n\n"
              << "slice options (sub-2ms KVM slice with no OS kernel):\n"
              << "  --src <file.cpp>        freestanding C/C++ slice implementing slice_main()\n"
              << "  --bin <file.elf|.bin>   precompiled x86_64 ELF or flat binary\n"
              << "  --input <text>          input bytes passed via (RDI, RSI)\n"
              << "  --include <dir>         include dir for slice_guest.h\n"
              << "  --mem-mb <n>            guest memory in MiB (default: 8)\n"
              << "  --mem-kb <n>            guest memory in KiB (min: 128, overrides --mem-mb)\n"
              << "  --repeat <n>            run N isolated warm resets on one KVM VM\n"
              << "  --pool <sock>           execute on a running verivm-sliced warm pool socket\n"
              << "  --timeout-ms <n>        execution timeout in ms (default: 2000)\n";
}

bool parse_u32_flag(const char* flag, const std::string& val, std::uint32_t min_val, std::uint32_t& out) {
    std::string err;
    if (verivm::detail::parse_u32_arg(flag, val, min_val, out, err)) return true;
    std::cerr << err << "\n";
    return false;
}

std::string next_flag_val(int argc, char* argv[], int& idx, const char* flag) {
    if (idx + 1 >= argc) {
        std::cerr << "missing value for " << flag << "\n";
        std::exit(2);
    }
    return argv[++idx];
}

bool write_text_file(const std::string& path, const std::string& body) {
    const verivm::detail::ScopedFd fd(::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644));
    if (fd.fd < 0) return false;
    std::string err;
    return verivm::write_all_fd(fd.fd, body.data(), body.size(), 5000, err);
}

std::string find_slice_include_dir() {
    std::error_code ec;
    if (fs::is_regular_file("include/verivm/slice_guest.h", ec)) return "include";
    const fs::path exe_dir = fs::path(verivm::current_executable_dir());
    for (const auto& cand : {exe_dir / "../include", exe_dir / "../share/verivm/include"}) {
        if (fs::is_regular_file(cand / "verivm/slice_guest.h", ec)) return cand.string();
    }
    return "include";
}

int emit_report_and_exit(const verivm::VerificationReport& report,
                         const std::string& json_path,
                         const std::string& md_path,
                         const std::string& junit_path,
                         const nlohmann::json* slice_metrics = nullptr,
                         const std::string& extra_md = {}) {
    auto j = verivm::report_to_json(report);
    if (slice_metrics != nullptr) j["slice_metrics"] = *slice_metrics;
    const std::string json_str = j.dump(2);
    const std::string md_str = verivm::report_to_markdown(report) + extra_md;

    if (!json_path.empty()) {
        if (json_path == "-") std::cout << json_str << "\n";
        else if (!write_text_file(json_path, json_str + "\n")) { std::cerr << "failed writing JSON report to " << json_path << "\n"; return 4; }
    }
    if (!md_path.empty() && !write_text_file(md_path, md_str)) { std::cerr << "failed writing Markdown report to " << md_path << "\n"; return 4; }
    if (!junit_path.empty() && !write_text_file(junit_path, verivm::report_to_junit_xml(report))) {
        std::cerr << "failed writing JUnit XML report to " << junit_path << "\n";
        return 4;
    }
    if (json_path.empty()) std::cout << md_str;

    if (report.status == "PASS") return 0;
    if (report.status == "TIMEOUT") return 124;
    if (report.status == "VM_ERROR") return 3;
    return 1;
}

int handle_slice_command(int argc, char* argv[]) {
    std::string src_path, bin_path, include_dir = find_slice_include_dir(), input_text, json_path, md_path, junit_path;
    verivm::SliceConfig sc;
    sc.memory_mb = 8;
    std::uint32_t repeat = 1;

    for (int i = 2; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--src") src_path = next_flag_val(argc, argv, i, "--src");
        else if (arg == "--bin") bin_path = next_flag_val(argc, argv, i, "--bin");
        else if (arg == "--include") include_dir = next_flag_val(argc, argv, i, "--include");
        else if (arg == "--input") input_text = next_flag_val(argc, argv, i, "--input");
        else if (arg == "--mem-mb") { if (!parse_u32_flag("--mem-mb", next_flag_val(argc, argv, i, "--mem-mb"), 1, sc.memory_mb)) return 2; }
        else if (arg == "--mem-kb") { if (!parse_u32_flag("--mem-kb", next_flag_val(argc, argv, i, "--mem-kb"), 128, sc.memory_kb)) return 2; }
        else if (arg == "--repeat") { if (!parse_u32_flag("--repeat", next_flag_val(argc, argv, i, "--repeat"), 1, repeat)) return 2; }
        else if (arg == "--pool") sc.pool_socket_path = next_flag_val(argc, argv, i, "--pool");
        else if (arg == "--timeout-ms") { if (!parse_u32_flag("--timeout-ms", next_flag_val(argc, argv, i, "--timeout-ms"), 1, sc.timeout_ms)) return 2; }
        else if (arg == "--max-output-kb") {
            std::uint32_t kb = 1024;
            if (!parse_u32_flag("--max-output-kb", next_flag_val(argc, argv, i, "--max-output-kb"), 1, kb)) return 2;
            sc.max_output_bytes = kb * 1024U;
        }
        else if (arg == "--report-json") json_path = next_flag_val(argc, argv, i, "--report-json");
        else if (arg == "--report-md") md_path = next_flag_val(argc, argv, i, "--report-md");
        else if (arg == "--report-junit") junit_path = next_flag_val(argc, argv, i, "--report-junit");
        else { std::cerr << "unknown slice option: " << arg << "\n"; return 2; }
    }
    if (src_path.empty() == bin_path.empty()) { std::cerr << "specify exactly one of --src or --bin for verivm slice.\n"; return 2; }
    sc.input_bytes.assign(input_text.begin(), input_text.end());

    verivm::RunConfig cfg;
    cfg.workspace_path = src_path.empty() ? bin_path : src_path;
    cfg.command = cfg.workspace_path;
    cfg.memory_mb = sc.memory_kb > 0 ? std::max(1U, (sc.memory_kb + 512U) / 1024U) : sc.memory_mb;
    cfg.timeout_ms = sc.timeout_ms;

    verivm::ExecutionResult exec;
    std::string err;
    if (!src_path.empty()) {
        if (!verivm::compile_cpp_slice(src_path, include_dir, sc.payload_bytes, err)) {
            exec.internal_error = err;
            return emit_report_and_exit(verivm::build_report(cfg, "kvm-hardware-slice", exec), json_path, md_path, junit_path);
        }
    } else {
        sc.payload_path = bin_path;
    }

    verivm::KvmSliceBackend backend;
    verivm::SliceResult sr;
    std::uint64_t batch_total_us = 0;
    std::vector<std::uint64_t> warm_exec_us;
    if (repeat <= 1U) {
        sr = backend.run_slice(sc);
        batch_total_us = sr.total_us;
    } else {
        std::vector<std::vector<std::uint8_t>> inputs(repeat, sc.input_bytes);
        const auto batch = backend.run_slice_batch(sc, inputs);
        sr = batch.back();
        for (const auto& item : batch) {
            batch_total_us += item.total_us;
            if (!item.vm_started || item.timed_out || item.faulted || item.exit_code != 0) { sr = item; break; }
        }
        warm_exec_us.reserve(batch.size() - 1U);
        for (std::size_t idx = 1; idx < batch.size(); ++idx) warm_exec_us.push_back(batch[idx].total_us);
    }
    exec.vm_started = sr.vm_started; exec.timed_out = sr.timed_out; exec.exit_code = sr.exit_code;
    exec.kernel_release = "none (kvm-slice)"; exec.machine_arch = "x86_64";
    exec.stdout_text = sr.stdout_text; exec.stderr_text = sr.stderr_text;
    exec.stdout_truncated = sr.stdout_truncated; exec.stderr_truncated = sr.stderr_truncated;
    exec.internal_error = sr.internal_error;
    exec.metrics.vm_boot_wall_ms = (sr.setup_us + 500ULL) / 1000ULL;
    exec.metrics.command_duration_ms = (sr.exec_us + 500ULL) / 1000ULL;
    exec.metrics.total_wall_ms = (batch_total_us + 500ULL) / 1000ULL;

    nlohmann::json slice_metrics = {
        {"setup_us", sr.setup_us}, {"exec_us", sr.exec_us}, {"total_us", sr.total_us},
        {"kvm_exits", sr.kvm_exits}, {"guest_mem_bytes", sr.guest_mem_bytes},
        {"faulted", sr.faulted}, {"repeat_runs", repeat}, {"batch_total_us", batch_total_us},
    };
    std::string extra_md = "## Hardware Slice Microsecond Telemetry\n- **Setup:** " + std::to_string(sr.setup_us) +
                           " us\n- **Execution:** " + std::to_string(sr.exec_us) + " us\n- **Total:** " +
                           std::to_string(sr.total_us) + " us\n- **KVM Exits:** " + std::to_string(sr.kvm_exits) + "\n";
    if (!warm_exec_us.empty()) {
        std::sort(warm_exec_us.begin(), warm_exec_us.end());
        const auto wmin = warm_exec_us.front(), wmed = warm_exec_us[warm_exec_us.size() / 2], wmax = warm_exec_us.back();
        slice_metrics["warm_min_us"] = wmin;
        slice_metrics["warm_median_us"] = wmed;
        slice_metrics["warm_max_us"] = wmax;
        extra_md += "- **Warm Reset (n=" + std::to_string(repeat - 1U) + "):** min=" + std::to_string(wmin) +
                    " us, median=" + std::to_string(wmed) + " us, max=" + std::to_string(wmax) + " us\n";
    }
    return emit_report_and_exit(verivm::build_report(cfg, backend.name(), exec), json_path, md_path, junit_path, &slice_metrics, extra_md);
}

}  // namespace

int main(int argc, char* argv[]) {
    if (argc < 2) { print_usage(); return 2; }
    const std::string subcmd = argv[1];
    if (subcmd == "--help" || subcmd == "-h") { print_usage(); return 0; }
    if (subcmd == "--version") { std::cout << "verivm 0.3.0\n"; return 0; }
    if (subcmd == "doctor") return run_doctor();
    if (subcmd == "slice") return handle_slice_command(argc, argv);
    if (subcmd != "run") { std::cerr << "unknown command: " << subcmd << "\n"; print_usage(); return 2; }

    verivm::RunConfig cfg;
    std::string report_json_path, report_md_path, report_junit_path;
    for (int i = 2; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--workspace") cfg.workspace_path = next_flag_val(argc, argv, i, "--workspace");
        else if (arg == "--patch") cfg.patch_path = next_flag_val(argc, argv, i, "--patch");
        else if (arg == "--cmd") cfg.command = next_flag_val(argc, argv, i, "--cmd");
        else if (arg == "--kernel") cfg.kernel_path = next_flag_val(argc, argv, i, "--kernel");
        else if (arg == "--initrd") cfg.initrd_path = next_flag_val(argc, argv, i, "--initrd");
        else if (arg == "--rootfs") cfg.rootfs_path = next_flag_val(argc, argv, i, "--rootfs");
        else if (arg == "--cpus") { if (!parse_u32_flag("--cpus", next_flag_val(argc, argv, i, "--cpus"), 1, cfg.cpus)) return 2; }
        else if (arg == "--mem-mb") { if (!parse_u32_flag("--mem-mb", next_flag_val(argc, argv, i, "--mem-mb"), 64, cfg.memory_mb)) return 2; }
        else if (arg == "--workspace-mb") { if (!parse_u32_flag("--workspace-mb", next_flag_val(argc, argv, i, "--workspace-mb"), 4, cfg.workspace_size_mb)) return 2; }
        else if (arg == "--timeout-ms") { if (!parse_u32_flag("--timeout-ms", next_flag_val(argc, argv, i, "--timeout-ms"), 100, cfg.timeout_ms)) return 2; }
        else if (arg == "--boot-timeout-ms") { if (!parse_u32_flag("--boot-timeout-ms", next_flag_val(argc, argv, i, "--boot-timeout-ms"), 500, cfg.boot_timeout_ms)) return 2; }
        else if (arg == "--max-output-kb") {
            std::uint32_t kb = 1024;
            if (!parse_u32_flag("--max-output-kb", next_flag_val(argc, argv, i, "--max-output-kb"), 1, kb)) return 2;
            cfg.max_output_bytes = kb * 1024U;
        }
        else if (arg == "--max-procs") { if (!parse_u32_flag("--max-procs", next_flag_val(argc, argv, i, "--max-procs"), 16, cfg.max_procs)) return 2; }
        else if (arg == "--max-fsize-mb") { if (!parse_u32_flag("--max-fsize-mb", next_flag_val(argc, argv, i, "--max-fsize-mb"), 1, cfg.max_fsize_mb)) return 2; }
        else if (arg == "--ignore") cfg.ignore_patterns.push_back(next_flag_val(argc, argv, i, "--ignore"));
        else if (arg == "--report-json") report_json_path = next_flag_val(argc, argv, i, "--report-json");
        else if (arg == "--report-md") report_md_path = next_flag_val(argc, argv, i, "--report-md");
        else if (arg == "--report-junit") report_junit_path = next_flag_val(argc, argv, i, "--report-junit");
        else if (arg == "--allow-network") cfg.network_enabled = true;
        else if (arg == "--low-mem") cfg.low_memory = true;
        else if (arg == "--snapshot-dir") cfg.snapshot_dir = next_flag_val(argc, argv, i, "--snapshot-dir");
        else if (arg == "--vm-pool") cfg.vm_pool_socket = next_flag_val(argc, argv, i, "--vm-pool");
        else if (arg == "--env") {
            const std::string kv = next_flag_val(argc, argv, i, "--env");
            const auto eq = kv.find('=');
            if (eq == std::string::npos || eq == 0) { std::cerr << "invalid --env (expected KEY=VAL): " << kv << "\n"; return 2; }
            cfg.env[kv.substr(0, eq)] = kv.substr(eq + 1);
        } else { std::cerr << "unknown option: " << arg << "\n"; return 2; }
    }

    if (cfg.workspace_path.empty() || cfg.command.empty()) { std::cerr << "missing required flags (--workspace, --cmd).\n"; return 2; }
    if (cfg.vm_pool_socket.empty()) {
        verivm::GuestAssets assets;
        std::string asset_err;
        if (!verivm::resolve_guest_assets({cfg.kernel_path, cfg.initrd_path, cfg.rootfs_path},
                                          verivm::default_asset_search_dirs(verivm::current_executable_dir()), assets, asset_err)) {
            std::cerr << asset_err << "\n";
            return 2;
        }
        cfg.kernel_path = assets.kernel_path; cfg.initrd_path = assets.initrd_path; cfg.rootfs_path = assets.rootfs_path;
        for (const auto& p : {cfg.kernel_path, cfg.initrd_path, cfg.rootfs_path}) {
            if (!fs::exists(p)) { std::cerr << "file not found: " << p << "\n"; return 2; }
        }
    }

    verivm::PreparedWorkspace ws;
    std::string err;
    const auto prep_start = std::chrono::steady_clock::now();
    if (!verivm::prepare_workspace_auto(cfg, ws, err)) {
        verivm::ExecutionResult fail;
        fail.internal_error = err;
        emit_report_and_exit(verivm::build_report(cfg, "qemu-microvm-kvm", fail), report_json_path, report_md_path, report_junit_path);
        std::cerr << "workspace prep failed: " << err << "\n";
        return 3;
    }
    const auto prep_ms = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - prep_start).count());

    verivm::QemuMicrovmBackend backend;
    auto exec = backend.execute_prepared(cfg, ws);
    exec.metrics.workspace_prep_ms = prep_ms;
    return emit_report_and_exit(verivm::build_report(cfg, backend.name(), exec), report_json_path, report_md_path, report_junit_path);
}
