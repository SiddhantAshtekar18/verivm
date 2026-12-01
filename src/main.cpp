#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <sys/utsname.h>
#include <unistd.h>

namespace fs = std::filesystem;

namespace {

std::string find_guest_kernel() {
    struct utsname u {};
    if (::uname(&u) == 0) {
        const fs::path candidate = fs::path("/usr/lib/modules") / u.release / "vmlinuz";
        if (fs::exists(candidate)) {
            return candidate.string();
        }
    }
    std::error_code ec;
    if (fs::exists("/usr/lib/modules", ec)) {
        for (const auto& entry : fs::directory_iterator("/usr/lib/modules", ec)) {
            const fs::path candidate = entry.path() / "vmlinuz";
            if (fs::exists(candidate, ec)) {
                return candidate.string();
            }
        }
    }
    return {};
}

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

    const std::string kernel = find_guest_kernel();
    std::cout << "guest kernel:    " << (kernel.empty() ? "not found" : kernel) << "\n";
    ok = ok && !kernel.empty();

    return ok ? 0 : 1;
}

void print_usage() {
    std::cout << "verivm 0.1.0-dev\n"
              << "usage: verivm <command>\n\n"
              << "commands:\n"
              << "  doctor    check KVM, QEMU, and rootfs tools\n"
              << "  --version print version\n";
}

}  // namespace

int main(int argc, char* argv[]) {
    if (argc < 2) {
        print_usage();
        return 2;
    }

    const std::string cmd = argv[1];
    if (cmd == "doctor") {
        return run_doctor();
    }
    if (cmd == "--version") {
        std::cout << "verivm 0.1.0-dev\n";
        return 0;
    }
    if (cmd == "--help" || cmd == "-h") {
        print_usage();
        return 0;
    }

    std::cerr << "unknown command: " << cmd << "\n";
    return 2;
}
