#include "verivm/assets.hpp"
#include "verivm/qemu_backend.hpp"
#include "verivm/report.hpp"
#include "verivm/types.hpp"
#include "verivm/workspace.hpp"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <unistd.h>

namespace fs = std::filesystem;

namespace {

bool has_command(const char* name) {
    const std::string cmd = std::string("command -v ") + name + " >/dev/null 2>&1";
    return std::system(cmd.c_str()) == 0;
}

int run_doctor() {
    bool ok = true;

    const bool kvm_rw = (::access("/dev/kvm", R_OK | W_OK) == 0);
    std::cout << "kvm (/dev/kvm):  " << (kvm_rw ? "ok" : "unavailable") << "\n";
    ok = ok && kvm_rw;

    for (const char* tool : {"qemu-system-x86_64", "mkfs.ext4", "cpio", "gzip"}) {
        const bool found = has_command(tool);
        std::cout << tool << ": " << (found ? "ok" : "missing") << "\n";
        ok = ok && found;
    }

    const std::string kernel = verivm::find_guest_kernel();
    std::cout << "guest kernel:    " << (kernel.empty() ? "not found" : kernel) << "\n";
    ok = ok && !kernel.empty();

    verivm::GuestAssets discovered;
    std::string asset_err;
    const auto dirs = verivm::default_asset_search_dirs(verivm::current_executable_dir());
    verivm::resolve_guest_assets({}, dirs, discovered, asset_err);
    std::cout << "guest initrd:    " << (discovered.initrd_path.empty() ? "not built yet" : discovered.initrd_path) << "\n";
    std::cout << "guest rootfs:    " << (discovered.rootfs_path.empty() ? "not built yet" : discovered.rootfs_path) << "\n";

    return ok ? 0 : 1;
}

void print_usage() {
    std::cout << "verivm 0.1.0\n"
              << "usage:\n"
              << "  verivm doctor\n"
              << "  verivm run --workspace <dir> --cmd <command> [options]\n\n"
              << "options:\n"
              << "  --workspace <dir>       target directory to test\n"
              << "  --patch <file>          apply unified diff only inside sandbox copy\n"
              << "  --cmd <command>         shell command executed inside microVM\n"
              << "  --kernel <path>         guest vmlinuz (auto-detected if omitted)\n"
              << "  --initrd <path>         guest initrd.img (auto-detected if omitted)\n"
              << "  --rootfs <path>         guest rootfs.ext4 (auto-detected if omitted)\n"
              << "  --cpus <n>              vCPU count (default: 1)\n"
              << "  --mem-mb <n>            guest RAM in MiB (default: 256)\n"
              << "  --workspace-mb <n>      minimum workspace disk MiB (default: 64)\n"
              << "  --timeout-ms <n>        command timeout in ms (default: 15000)\n"
              << "  --boot-timeout-ms <n>   boot timeout in ms (default: 10000)\n"
              << "  --env KEY=VAL           guest env var (repeatable)\n"
              << "  --report-json <path>    write JSON report (or '-' for stdout)\n"
              << "  --report-md <path>      write Markdown report\n"
              << "  --report-junit <path>   write JUnit XML report\n"
              << "  --allow-network         attach user-mode NIC (off by default)\n";
}

bool write_text_file(const std::string& path, const std::string& body) {
    std::ofstream out(path, std::ios::trunc);
    if (!out) {
        return false;
    }
    out << body;
    return static_cast<bool>(out);
}

}  // namespace

int main(int argc, char* argv[]) {
    if (argc < 2) {
        print_usage();
        return 2;
    }

    const std::string subcmd = argv[1];
    if (subcmd == "--help" || subcmd == "-h") {
        print_usage();
        return 0;
    }
    if (subcmd == "--version") {
        std::cout << "verivm 0.1.0\n";
        return 0;
    }
    if (subcmd == "doctor") {
        return run_doctor();
    }
    if (subcmd != "run") {
        std::cerr << "unknown command: " << subcmd << "\n";
        print_usage();
        return 2;
    }

    verivm::RunConfig cfg;
    std::string report_json_path;
    std::string report_md_path;
    std::string report_junit_path;

    auto next_val = [&](int& idx, const char* flag) -> std::string {
        if (idx + 1 >= argc) {
            std::cerr << "missing value for " << flag << "\n";
            std::exit(2);
        }
        return argv[++idx];
    };

    for (int i = 2; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--workspace") {
            cfg.workspace_path = next_val(i, "--workspace");
        } else if (arg == "--patch") {
            cfg.patch_path = next_val(i, "--patch");
        } else if (arg == "--cmd") {
            cfg.command = next_val(i, "--cmd");
        } else if (arg == "--kernel") {
            cfg.kernel_path = next_val(i, "--kernel");
        } else if (arg == "--initrd") {
            cfg.initrd_path = next_val(i, "--initrd");
        } else if (arg == "--rootfs") {
            cfg.rootfs_path = next_val(i, "--rootfs");
        } else if (arg == "--cpus") {
            cfg.cpus = static_cast<std::uint32_t>(std::stoul(next_val(i, "--cpus")));
        } else if (arg == "--mem-mb") {
            cfg.memory_mb = static_cast<std::uint32_t>(std::stoul(next_val(i, "--mem-mb")));
        } else if (arg == "--workspace-mb") {
            cfg.workspace_size_mb = static_cast<std::uint32_t>(std::stoul(next_val(i, "--workspace-mb")));
        } else if (arg == "--timeout-ms") {
            cfg.timeout_ms = static_cast<std::uint32_t>(std::stoul(next_val(i, "--timeout-ms")));
        } else if (arg == "--boot-timeout-ms") {
            cfg.boot_timeout_ms = static_cast<std::uint32_t>(std::stoul(next_val(i, "--boot-timeout-ms")));
        } else if (arg == "--report-json") {
            report_json_path = next_val(i, "--report-json");
        } else if (arg == "--report-md") {
            report_md_path = next_val(i, "--report-md");
        } else if (arg == "--report-junit") {
            report_junit_path = next_val(i, "--report-junit");
        } else if (arg == "--allow-network") {
            cfg.network_enabled = true;
        } else if (arg == "--env") {
            const std::string kv = next_val(i, "--env");
            const auto eq = kv.find('=');
            if (eq == std::string::npos || eq == 0) {
                std::cerr << "invalid --env (expected KEY=VAL): " << kv << "\n";
                return 2;
            }
            cfg.env[kv.substr(0, eq)] = kv.substr(eq + 1);
        } else {
            std::cerr << "unknown option: " << arg << "\n";
            return 2;
        }
    }

    if (cfg.workspace_path.empty() || cfg.command.empty()) {
        std::cerr << "missing required flags (--workspace, --cmd).\n";
        return 2;
    }

    verivm::GuestAssets assets;
    std::string asset_err;
    const auto search_dirs = verivm::default_asset_search_dirs(verivm::current_executable_dir());
    if (!verivm::resolve_guest_assets({cfg.kernel_path, cfg.initrd_path, cfg.rootfs_path},
                                      search_dirs, assets, asset_err)) {
        std::cerr << asset_err << "\n";
        return 2;
    }
    cfg.kernel_path = assets.kernel_path;
    cfg.initrd_path = assets.initrd_path;
    cfg.rootfs_path = assets.rootfs_path;

    for (const auto& p : {cfg.kernel_path, cfg.initrd_path, cfg.rootfs_path}) {
        if (!fs::exists(p)) {
            std::cerr << "file not found: " << p << "\n";
            return 2;
        }
    }

    verivm::PreparedWorkspace ws;
    std::string err;
    if (!verivm::prepare_workspace_disk(cfg, ws, err)) {
        verivm::ExecutionResult fail;
        fail.internal_error = err;
        const auto rep = verivm::build_report(cfg, "qemu-microvm-kvm", fail);
        const auto json_str = verivm::report_to_json(rep).dump(2);
        if (report_json_path == "-") {
            std::cout << json_str << "\n";
        } else if (!report_json_path.empty()) {
            write_text_file(report_json_path, json_str + "\n");
        }
        std::cerr << "workspace prep failed: " << err << "\n";
        return 3;
    }

    verivm::QemuMicrovmBackend backend;
    const auto exec = backend.execute(cfg, ws.disk_image_path);
    const auto report = verivm::build_report(cfg, backend.name(), exec);
    const std::string json_str = verivm::report_to_json(report).dump(2);
    const std::string md_str = verivm::report_to_markdown(report);

    if (!report_json_path.empty()) {
        if (report_json_path == "-") {
            std::cout << json_str << "\n";
        } else if (!write_text_file(report_json_path, json_str + "\n")) {
            std::cerr << "failed writing JSON report to " << report_json_path << "\n";
            return 4;
        }
    }
    if (!report_md_path.empty()) {
        if (!write_text_file(report_md_path, md_str)) {
            std::cerr << "failed writing Markdown report to " << report_md_path << "\n";
            return 4;
        }
    }
    if (!report_junit_path.empty()) {
        if (!write_text_file(report_junit_path, verivm::report_to_junit_xml(report))) {
            std::cerr << "failed writing JUnit XML report to " << report_junit_path << "\n";
            return 4;
        }
    }
    if (report_json_path.empty()) {
        std::cout << md_str;
    }

    if (report.status == "PASS") return 0;
    if (report.status == "TIMEOUT") return 124;
    if (report.status == "VM_ERROR") return 3;
    return 1;
}
