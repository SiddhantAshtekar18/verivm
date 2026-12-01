#include "verivm/qemu_backend.hpp"
#include "verivm/wire_protocol.hpp"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <nlohmann/json.hpp>
#include <sstream>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;

namespace verivm {

namespace {

struct ScopedTempDir {
    fs::path path;
    ~ScopedTempDir() {
        if (!path.empty()) {
            std::error_code ec;
            fs::remove_all(path, ec);
        }
    }
};

std::string read_tail_file(const fs::path& p, std::size_t max_bytes = 4096) {
    std::ifstream in(p, std::ios::binary);
    if (!in) {
        return {};
    }
    std::ostringstream ss;
    ss << in.rdbuf();
    std::string content = ss.str();
    if (content.size() > max_bytes) {
        content = content.substr(content.size() - max_bytes);
    }
    return content;
}

void kill_and_reap(pid_t pgid) {
    if (pgid <= 0) {
        return;
    }
    ::kill(-pgid, SIGTERM);
    for (int i = 0; i < 10; ++i) {
        int st = 0;
        if (::waitpid(pgid, &st, WNOHANG) == pgid) {
            return;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    ::kill(-pgid, SIGKILL);
    int st = 0;
    ::waitpid(pgid, &st, 0);
}

int connect_unix_socket_with_wait(const std::string& sock_path,
                                  pid_t qemu_pid,
                                  std::uint32_t timeout_ms,
                                  bool& qemu_exited_early,
                                  std::string& err) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    qemu_exited_early = false;

    while (std::chrono::steady_clock::now() < deadline) {
        // Detect immediate QEMU launch failures instead of spinning for the full boot timeout.
        int st = 0;
        const pid_t w = ::waitpid(qemu_pid, &st, WNOHANG);
        if (w == qemu_pid) {
            qemu_exited_early = true;
            err = "QEMU exited before guest agent connected";
            return -1;
        }

        if (fs::exists(sock_path)) {
            const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
            if (fd >= 0) {
                struct sockaddr_un addr {};
                addr.sun_family = AF_UNIX;
                if (sock_path.size() >= sizeof(addr.sun_path)) {
                    ::close(fd);
                    err = "agent socket path exceeds sun_path limit";
                    return -1;
                }
                std::strncpy(addr.sun_path, sock_path.c_str(), sizeof(addr.sun_path) - 1);
                if (::connect(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) == 0) {
                    return fd;
                }
                ::close(fd);
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }

    err = "timed out waiting for QEMU microVM virtio-serial socket";
    return -1;
}

}  // namespace

ExecutionResult QemuMicrovmBackend::execute(const RunConfig& config,
                                            const std::string& workspace_disk_path) {
    ExecutionResult res;
    const auto wall_start = std::chrono::steady_clock::now();

    if (::access("/dev/kvm", R_OK | W_OK) != 0) {
        res.internal_error = std::string("/dev/kvm is not accessible: ") + std::strerror(errno);
        return res;
    }

    std::error_code ec;
    const fs::path sock_dir_base = fs::temp_directory_path(ec);
    std::string dir_tmpl = (sock_dir_base / "verivm-run-XXXXXX").string();
    std::vector<char> tmpl_buf(dir_tmpl.begin(), dir_tmpl.end());
    tmpl_buf.push_back('\0');
    char* created = ::mkdtemp(tmpl_buf.data());
    if (!created) {
        res.internal_error = std::string("failed to create temp runtime dir: ") + std::strerror(errno);
        return res;
    }

    ScopedTempDir runtime_dir{fs::path(created)};
    const std::string sock_path = (runtime_dir.path / "agent.sock").string();
    const fs::path qemu_log_path = runtime_dir.path / "qemu.log";

    const std::string smp_str = std::to_string(std::max(1U, config.cpus));
    const std::string mem_str = std::to_string(std::max(64U, config.memory_mb)) + "M";
    const std::string rootfs_drive = "id=rootfs,file=" + config.rootfs_path + ",format=raw,if=none,readonly=on";
    const std::string ws_drive = "id=ws,file=" + workspace_disk_path + ",format=raw,if=none";
    const std::string chardev_agent = "socket,id=agent,path=" + sock_path + ",server=on,wait=off";

    std::vector<std::string> argv_storage = {
        config.qemu_binary,
        "-M", "microvm,pcie=on,acpi=on",
        "-accel", "kvm",
        "-cpu", "host",
        "-smp", smp_str,
        "-m", mem_str,
        "-nographic",
        "-no-reboot",
        "-nodefaults",
        "-serial", "stdio",
        "-drive", rootfs_drive,
        "-device", "virtio-blk-pci,drive=rootfs",
        "-drive", ws_drive,
        "-device", "virtio-blk-pci,drive=ws",
        "-device", "virtio-serial-pci",
        "-chardev", chardev_agent,
        "-device", "virtserialport,chardev=agent,name=verivm.agent",
        "-kernel", config.kernel_path,
        "-initrd", config.initrd_path,
        "-append", "console=ttyS0 quiet panic=-1",
    };

    if (config.network_enabled) {
        argv_storage.push_back("-netdev");
        argv_storage.push_back("user,id=net0");
        argv_storage.push_back("-device");
        argv_storage.push_back("virtio-net-pci,netdev=net0");
    }

    const pid_t pid = ::fork();
    if (pid < 0) {
        res.internal_error = std::string("fork() failed: ") + std::strerror(errno);
        return res;
    }

    if (pid == 0) {
        // Put QEMU in its own process group so watchdog termination cleans up any child helpers.
        ::setpgid(0, 0);
        const int devnull = ::open("/dev/null", O_RDONLY);
        if (devnull >= 0) {
            ::dup2(devnull, STDIN_FILENO);
            if (devnull > STDERR_FILENO) {
                ::close(devnull);
            }
        }
        const int log_fd = ::open(qemu_log_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (log_fd >= 0) {
            ::dup2(log_fd, STDOUT_FILENO);
            ::dup2(log_fd, STDERR_FILENO);
            if (log_fd > STDERR_FILENO) {
                ::close(log_fd);
            }
        }

        std::vector<char*> c_args;
        c_args.reserve(argv_storage.size() + 1);
        for (auto& s : argv_storage) {
            c_args.push_back(s.data());
        }
        c_args.push_back(nullptr);
        ::execvp(c_args[0], c_args.data());
        ::_exit(127);
    }

    std::string err;
    bool qemu_exited_early = false;
    const int agent_fd = connect_unix_socket_with_wait(
        sock_path, pid, config.boot_timeout_ms, qemu_exited_early, err);
    if (agent_fd < 0) {
        if (!qemu_exited_early) {
            kill_and_reap(pid);
        }
        const std::string log_tail = read_tail_file(qemu_log_path);
        res.internal_error = err + (log_tail.empty() ? "" : ("\nQEMU log:\n" + log_tail));
        return res;
    }

    nlohmann::json hello;
    if (!read_frame(agent_fd, config.boot_timeout_ms, hello, err)) {
        ::close(agent_fd);
        kill_and_reap(pid);
        const std::string log_tail = read_tail_file(qemu_log_path);
        res.internal_error = "failed reading guest HELLO: " + err +
                             (log_tail.empty() ? "" : ("\nQEMU log:\n" + log_tail));
        return res;
    }

    res.vm_started = true;
    res.kernel_release = hello.value("kernel_release", "");
    res.machine_arch = hello.value("machine", "");
    res.metrics.guest_boot_ms = hello.value("guest_boot_ms", std::uint64_t{0});

    nlohmann::json env_obj = nlohmann::json::object();
    for (const auto& [k, v] : config.env) {
        env_obj[k] = v;
    }

    const nlohmann::json job = {
        {"type", "run_job"},
        {"command", config.command},
        {"timeout_ms", config.timeout_ms},
        {"max_output_bytes", config.max_output_bytes},
        {"env", env_obj},
    };

    if (!write_frame(agent_fd, job, 3000, err)) {
        ::close(agent_fd);
        kill_and_reap(pid);
        res.internal_error = "failed sending RUN_JOB to guest: " + err;
        return res;
    }

    // Host watchdog allows guest timeout + grace window to flush output and compute diffs.
    const std::uint32_t host_wait_ms = config.timeout_ms + 4000U;
    nlohmann::json result_msg;
    if (!read_frame(agent_fd, host_wait_ms, result_msg, err)) {
        ::close(agent_fd);
        kill_and_reap(pid);
        res.timed_out = true;
        res.host_watchdog_triggered = true;
        res.exit_code = 124;
        res.internal_error = "host watchdog terminated microVM: " + err;
        const auto wall_end = std::chrono::steady_clock::now();
        res.metrics.total_wall_ms = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(wall_end - wall_start).count());
        return res;
    }

    res.exit_code = result_msg.value("exit_code", -1);
    res.timed_out = result_msg.value("timed_out", false);
    res.stdout_text = result_msg.value("stdout", "");
    res.stderr_text = result_msg.value("stderr", "");
    res.stdout_truncated = result_msg.value("stdout_truncated", false);
    res.stderr_truncated = result_msg.value("stderr_truncated", false);
    res.metrics.command_duration_ms = result_msg.value("duration_ms", std::uint64_t{0});
    res.metrics.guest_user_cpu_ms = result_msg.value("user_cpu_ms", std::uint64_t{0});
    res.metrics.guest_sys_cpu_ms = result_msg.value("sys_cpu_ms", std::uint64_t{0});
    res.metrics.guest_max_rss_kb = result_msg.value("max_rss_kb", std::uint64_t{0});

    if (result_msg.contains("added") && result_msg["added"].is_array()) {
        res.workspace_diff.added = result_msg["added"].get<std::vector<std::string>>();
    }
    if (result_msg.contains("modified") && result_msg["modified"].is_array()) {
        res.workspace_diff.modified = result_msg["modified"].get<std::vector<std::string>>();
    }
    if (result_msg.contains("deleted") && result_msg["deleted"].is_array()) {
        res.workspace_diff.deleted = result_msg["deleted"].get<std::vector<std::string>>();
    }

    const nlohmann::json ack = {{"type", "ack"}};
    std::string ack_err;
    write_frame(agent_fd, ack, 1000, ack_err);
    ::close(agent_fd);

    const auto shutdown_deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(2500);
    bool reaped = false;
    while (std::chrono::steady_clock::now() < shutdown_deadline) {
        int st = 0;
        if (::waitpid(pid, &st, WNOHANG) == pid) {
            reaped = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
    }
    if (!reaped) {
        kill_and_reap(pid);
    }

    const auto wall_end = std::chrono::steady_clock::now();
    res.metrics.total_wall_ms = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(wall_end - wall_start).count());
    return res;
}

}  // namespace verivm
