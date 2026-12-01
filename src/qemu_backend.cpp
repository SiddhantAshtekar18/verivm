#include "verivm/qemu_backend.hpp"
#include "verivm/wire_protocol.hpp"
#include "sys_util.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <deque>
#include <fcntl.h>
#include <filesystem>
#include <memory>
#include <mutex>
#include <nlohmann/json.hpp>
#include <sys/file.h>
#include <sys/poll.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;

namespace verivm {

namespace {

using detail::ScopedFd;
using detail::ScopedTempDir;

std::string read_tail_file(const fs::path& p, std::size_t max_bytes = 4096) {
    const ScopedFd fd(::open(p.c_str(), O_RDONLY | O_CLOEXEC));
    if (fd.fd < 0) return {};
    struct stat st {};
    if (::fstat(fd.fd, &st) != 0 || st.st_size <= 0) return {};
    const std::size_t fsz = static_cast<std::size_t>(st.st_size);
    const std::size_t take = std::min(fsz, max_bytes);
    if (fsz > take && ::lseek(fd.fd, static_cast<off_t>(fsz - take), SEEK_SET) < 0) return {};
    std::string out(take, '\0');
    std::size_t off = 0;
    while (off < take) {
        const ssize_t r = ::read(fd.fd, out.data() + off, take - off);
        if (r > 0) off += static_cast<std::size_t>(r);
        else if (r < 0 && errno == EINTR) continue;
        else break;
    }
    out.resize(off);
    return out;
}

std::uint64_t read_proc_vmhwm_kb(pid_t pid) {
    char path[64];
    std::snprintf(path, sizeof(path), "/proc/%d/status", static_cast<int>(pid));
    const ScopedFd fd(::open(path, O_RDONLY | O_CLOEXEC));
    if (fd.fd < 0) return 0;
    char buf[2048];
    const ssize_t n = ::read(fd.fd, buf, sizeof(buf) - 1);
    if (n <= 0) return 0;
    buf[n] = '\0';
    const char* hit = std::strstr(buf, "\nVmHWM:");
    if (!hit && std::strncmp(buf, "VmHWM:", 6) == 0) hit = buf;
    if (!hit) return 0;
    unsigned long kb = 0;
    if (std::sscanf(hit + (hit == buf ? 6 : 7), "%lu", &kb) == 1) return kb;
    return 0;
}

std::string make_seed_hex() {
    std::uint8_t raw[32]{};
    if (::getrandom(raw, sizeof(raw), 0) != static_cast<ssize_t>(sizeof(raw))) {
        const auto ns = static_cast<std::uint64_t>(
            std::chrono::steady_clock::now().time_since_epoch().count());
        std::memcpy(raw, &ns, 8);
        std::memcpy(raw + 8, &ns, 8);
    }
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out(sizeof(raw) * 2, '0');
    for (std::size_t i = 0; i < sizeof(raw); ++i) {
        out[i * 2] = kHex[(raw[i] >> 4) & 0xF];
        out[i * 2 + 1] = kHex[raw[i] & 0xF];
    }
    return out;
}

void record_vmm_rusage(const struct rusage& ru, ResourceMetrics& metrics) {
    metrics.host_vmm_cpu_ms =
        static_cast<std::uint64_t>(ru.ru_utime.tv_sec) * 1000ULL +
        static_cast<std::uint64_t>(ru.ru_utime.tv_usec) / 1000ULL +
        static_cast<std::uint64_t>(ru.ru_stime.tv_sec) * 1000ULL +
        static_cast<std::uint64_t>(ru.ru_stime.tv_usec) / 1000ULL;
    metrics.host_vmm_max_rss_kb = static_cast<std::uint64_t>(ru.ru_maxrss);
}

void kill_and_reap(pid_t pgid, ResourceMetrics& metrics) {
    if (pgid <= 0) return;
    struct rusage ru {};
    ::kill(-pgid, SIGTERM);
    for (int i = 0; i < 25; ++i) {
        int st = 0;
        if (::wait4(pgid, &st, WNOHANG, &ru) == pgid) {
            record_vmm_rusage(ru, metrics);
            return;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    ::kill(-pgid, SIGKILL);
    int st = 0;
    if (::wait4(pgid, &st, 0, &ru) == pgid) record_vmm_rusage(ru, metrics);
}

void wait_reap_qemu(pid_t pid, std::uint32_t grace_ms, ResourceMetrics& metrics) {
    if (pid <= 0) return;
    const auto shutdown_deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(grace_ms);
    struct rusage ru {};
#ifdef SYS_pidfd_open
    const int pfd = static_cast<int>(::syscall(SYS_pidfd_open, pid, 0));
    if (pfd >= 0) {
        const ScopedFd pfd_guard(pfd);
        struct pollfd poll_pfd{pfd, POLLIN, 0};
        const int rem_ms = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(
            shutdown_deadline - std::chrono::steady_clock::now()).count());
        if (rem_ms > 0 && ::poll(&poll_pfd, 1, rem_ms) > 0) {
            int st = 0;
            if (::wait4(pid, &st, WNOHANG, &ru) == pid) {
                record_vmm_rusage(ru, metrics);
                return;
            }
        }
    }
#endif
    while (std::chrono::steady_clock::now() < shutdown_deadline) {
        int st = 0;
        if (::wait4(pid, &st, WNOHANG, &ru) == pid) {
            record_vmm_rusage(ru, metrics);
            return;
        }
        std::this_thread::sleep_for(std::chrono::microseconds(250));
    }
    kill_and_reap(pid, metrics);
}

int connect_unix_socket_with_wait(const std::string& sock_path,
                                  pid_t qemu_pid,
                                  std::uint32_t timeout_ms,
                                  bool& qemu_exited_early,
                                  std::string& err) {
    struct sockaddr_un addr {};
    if (!detail::init_sockaddr_un(sock_path, addr, err)) return -1;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    qemu_exited_early = false;
    int attempts = 0;

    while (std::chrono::steady_clock::now() < deadline) {
        if (qemu_pid > 0) {
            int st = 0;
            if (::waitpid(qemu_pid, &st, WNOHANG) == qemu_pid) {
                qemu_exited_early = true;
                err = "QEMU exited before socket connected";
                return -1;
            }
        }
        if (::access(sock_path.c_str(), F_OK) == 0) {
            const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
            if (fd >= 0) {
                if (::connect(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) == 0) return fd;
                ::close(fd);
            }
        }
        ++attempts;
        std::this_thread::sleep_for(std::chrono::microseconds(attempts < 40 ? 150 : (attempts < 80 ? 400 : 1000)));
    }
    err = "timed out waiting for socket: " + sock_path;
    return -1;
}

// Buffered chunk-reading QMP client avoids 1-byte read() syscalls over the control socket.
struct QmpConn {
    ScopedFd fd;
    std::string rx;

    bool read_line(std::uint32_t timeout_ms, std::string& line, std::string& err) {
        line.clear();
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        char buf[2048];
        for (;;) {
            const auto nl = rx.find('\n');
            if (nl != std::string::npos) {
                line.assign(rx.data(), nl);
                if (!line.empty() && line.back() == '\r') line.pop_back();
                rx.erase(0, nl + 1);
                return true;
            }
            if (rx.size() >= 256 * 1024) { err = "QMP line too long"; return false; }
            const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - std::chrono::steady_clock::now()).count();
            if (rem <= 0) { err = "timed out reading QMP line"; return false; }
            struct pollfd pfd{fd.fd, POLLIN, 0};
            const int prc = ::poll(&pfd, 1, static_cast<int>(rem));
            if (prc < 0) {
                if (errno == EINTR) continue;
                err = std::strerror(errno);
                return false;
            }
            if (prc == 0) { err = "timed out polling QMP socket"; return false; }
            const ssize_t r = ::read(fd.fd, buf, sizeof(buf));
            if (r > 0) rx.append(buf, static_cast<std::size_t>(r));
            else if (r == 0) { err = "QMP EOF"; return false; }
            else if (errno != EINTR && errno != EAGAIN) { err = std::strerror(errno); return false; }
        }
    }

    bool connect(const std::string& sock, pid_t pid, std::uint32_t timeout_ms, std::string& err) {
        bool exited = false;
        const int cfd = connect_unix_socket_with_wait(sock, pid, timeout_ms, exited, err);
        if (cfd < 0) return false;
        fd.reset(cfd);
        rx.clear();
        std::string greeting;
        return read_line(timeout_ms, greeting, err);
    }

    bool exec(const nlohmann::json& cmd, std::uint32_t timeout_ms, nlohmann::json& reply, std::string& err) {
        const std::string body = cmd.dump() + "\n";
        if (!write_all_fd(fd.fd, body.data(), body.size(), timeout_ms, err)) return false;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        for (;;) {
            const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - std::chrono::steady_clock::now()).count();
            if (rem <= 0) { err = "QMP command timed out waiting for reply"; return false; }
            std::string line;
            if (!read_line(static_cast<std::uint32_t>(rem), line, err)) return false;
            auto parsed = nlohmann::json::parse(line, nullptr, false);
            if (parsed.is_discarded()) continue;
            if (parsed.contains("return")) { reply = std::move(parsed); return true; }
            if (parsed.contains("error")) { err = "QMP error: " + parsed["error"].dump(); return false; }
        }
    }

    bool wait_migrate(std::uint32_t timeout_ms, int poll_ms, std::string& err) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        nlohmann::json reply;
        while (std::chrono::steady_clock::now() < deadline) {
            if (!exec({{"execute", "query-migrate"}}, 3000, reply, err)) return false;
            const std::string st = reply["return"].value("status", "");
            if (st == "completed") return true;
            if (st == "failed") { err = "snapshot migration failed: " + reply.dump(); return false; }
            std::this_thread::sleep_for(std::chrono::milliseconds(poll_ms));
        }
        err = "timed out waiting for snapshot migration";
        return false;
    }
};

nlohmann::json x_ignore_shared_cmd() {
    return {
        {"execute", "migrate-set-capabilities"},
        {"arguments", {{"capabilities", {{{"capability", "x-ignore-shared"}, {"state", true}}}}}},
    };
}

std::vector<std::string> build_qemu_argv(const RunConfig& config,
                                         const std::string& agent_sock_path,
                                         const std::string& workspace_disk_path,
                                         bool use_stream,
                                         const std::string& mem_backend_path,
                                         bool mem_share,
                                         const std::string& qmp_sock_path,
                                         bool incoming_defer) {
    std::error_code ec;
    const std::string mem_str = std::to_string(std::max(64U, config.memory_mb)) + "M";

    // Keep rtc=on on microvm so standard distro kernels avoid ~2.3s of rtc_cmos probe timeouts.
    std::string machine_opts = "microvm,pcie=on,acpi=on,rtc=on,pit=off,pic=off";
    if (config.low_memory || !mem_backend_path.empty()) machine_opts += ",mem-merge=on";
    if (!mem_backend_path.empty()) machine_opts += ",memory-backend=mem";

    std::vector<std::string> argv;
    argv.reserve(38);
    argv = {
        config.qemu_binary,
        "-M", machine_opts,
        "-accel", "kvm",
        "-cpu", "host",
        "-smp", std::to_string(std::max(1U, config.cpus)),
    };
    if (!mem_backend_path.empty()) {
        argv.push_back("-object");
        argv.push_back("memory-backend-file,id=mem,size=" + mem_str +
                       ",mem-path=" + mem_backend_path + ",share=" + (mem_share ? "on" : "off"));
    }
    argv.insert(argv.end(), {"-m", mem_str, "-nographic", "-no-reboot", "-nodefaults", "-serial", "stdio"});

    for (const char* fw : {"/usr/share/qemu/qboot.rom", "/usr/share/qemu/bios-microvm.bin"}) {
        if (fs::is_regular_file(fw, ec)) {
            argv.push_back("-bios");
            argv.push_back(fw);
            break;
        }
    }

    std::string cmdline = "console=ttyS0 quiet panic=-1 edd=off audit=0 tsc=reliable no_timer_check init_on_alloc=0";
    if (use_stream) cmdline += " verivm.ws=stream";

    argv.insert(argv.end(), {
        "-drive", "id=rootfs,file=" + config.rootfs_path + ",format=raw,if=none,readonly=on",
        "-device", "virtio-blk-pci,drive=rootfs",
    });
    if (!use_stream) {
        argv.insert(argv.end(), {
            "-drive", "id=ws,file=" + workspace_disk_path + ",format=raw,if=none",
            "-device", "virtio-blk-pci,drive=ws",
        });
    }
    argv.insert(argv.end(), {
        "-device", "virtio-serial-pci",
        "-chardev", "socket,id=agent,path=" + agent_sock_path + ",server=on,wait=off",
        "-device", "virtserialport,chardev=agent,name=verivm.agent",
        "-kernel", config.kernel_path,
        "-initrd", config.initrd_path,
        "-append", cmdline,
    });
    if (!qmp_sock_path.empty()) {
        argv.push_back("-qmp");
        argv.push_back("unix:" + qmp_sock_path + ",server=on,wait=off");
    }
    if (incoming_defer) {
        argv.push_back("-incoming");
        argv.push_back("defer");
    }
    if (config.network_enabled) {
        argv.insert(argv.end(), {"-netdev", "user,id=net0", "-device", "virtio-net-pci,netdev=net0"});
    }
    return argv;
}

pid_t spawn_qemu_process(std::vector<std::string>& argv_storage,
                         const fs::path& qemu_log_path,
                         bool disable_thp,
                         std::string& err) {
    const pid_t pid = ::fork();
    if (pid < 0) {
        err = std::string("fork() failed: ") + std::strerror(errno);
        return -1;
    }
    if (pid == 0) {
        ::setpgid(0, 0);
        if (disable_thp) ::prctl(PR_SET_THP_DISABLE, 1, 0, 0, 0);
        const int devnull = ::open("/dev/null", O_RDONLY);
        if (devnull >= 0) {
            ::dup2(devnull, STDIN_FILENO);
            if (devnull > STDERR_FILENO) ::close(devnull);
        }
        const int log_fd = ::open(qemu_log_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (log_fd >= 0) {
            ::dup2(log_fd, STDOUT_FILENO);
            ::dup2(log_fd, STDERR_FILENO);
            if (log_fd > STDERR_FILENO) ::close(log_fd);
        }
        std::vector<char*> c_args;
        c_args.reserve(argv_storage.size() + 1);
        for (auto& s : argv_storage) c_args.push_back(s.data());
        c_args.push_back(nullptr);
        ::execvp(c_args[0], c_args.data());
        ::_exit(127);
    }
    return pid;
}

struct SnapshotTemplate {
    fs::path mem_path;
    fs::path snap_path;
    std::string kernel_release;
    std::string machine;
    std::uint64_t guest_boot_ms = 0;
};

std::string compute_snapshot_key(const RunConfig& config) {
    std::uint64_t h = detail::kFnvOffsetBasis;
    auto mix_file = [&](const std::string& p) {
        detail::fnv1a_update(h, p.data(), p.size());
        struct stat st {};
        if (::stat(p.c_str(), &st) == 0) {
            detail::fnv1a_update(h, &st.st_size, sizeof(st.st_size));
            detail::fnv1a_update(h, &st.st_mtim, sizeof(st.st_mtim));
        }
    };
    mix_file(config.kernel_path);
    mix_file(config.initrd_path);
    mix_file(config.rootfs_path);
    const std::uint32_t cpus = std::max(1U, config.cpus);
    const std::uint32_t mem = std::max(64U, config.memory_mb);
    detail::fnv1a_update(h, &cpus, sizeof(cpus));
    detail::fnv1a_update(h, &mem, sizeof(mem));
    char buf[32];
    std::snprintf(buf, sizeof(buf), "tpl-%016llx", static_cast<unsigned long long>(h));
    return buf;
}

bool ensure_snapshot_template(const RunConfig& config,
                              const std::string& snapshot_dir_str,
                              SnapshotTemplate& out,
                              std::string& err) {
    std::error_code ec;
    const fs::path sdir(snapshot_dir_str);
    fs::create_directories(sdir, ec);
    if (ec) { err = "failed creating snapshot dir: " + ec.message(); return false; }

    const std::string key = compute_snapshot_key(config);
    const fs::path lock_path = sdir / (key + ".lock");
    ScopedFd lock_fd(::open(lock_path.c_str(), O_CREAT | O_RDWR, 0600));
    if (lock_fd.fd < 0 || ::flock(lock_fd.fd, LOCK_EX) != 0) {
        err = "failed locking snapshot template";
        return false;
    }

    out.mem_path = sdir / (key + ".mem");
    out.snap_path = sdir / (key + ".snap");
    const fs::path meta_path = sdir / (key + ".meta.json");

    if (fs::is_regular_file(out.mem_path, ec) &&
        fs::is_regular_file(out.snap_path, ec) &&
        fs::is_regular_file(meta_path, ec)) {
        const std::string raw = read_tail_file(meta_path, 65536);
        auto meta = nlohmann::json::parse(raw, nullptr, false);
        if (!meta.is_discarded()) {
            out.kernel_release = meta.value("kernel_release", "");
            out.machine = meta.value("machine", "");
            out.guest_boot_ms = meta.value("guest_boot_ms", std::uint64_t{0});
            return true;
        }
    }

    const fs::path tmp_mem = sdir / (key + ".mem.tmp");
    const fs::path tmp_snap = sdir / (key + ".snap.tmp");
    fs::remove(tmp_mem, ec);
    fs::remove(tmp_snap, ec);

    ScopedTempDir rt;
    if (!detail::make_temp_dir("verivm-tpl-XXXXXX", rt.path, err)) return false;
    const std::string agent_sock = (rt.path / "agent.sock").string();
    const std::string qmp_sock = (rt.path / "qmp.sock").string();

    auto argv_storage = build_qemu_argv(
        config, agent_sock, {}, true, tmp_mem.string(), true, qmp_sock, false);
    const pid_t pid = spawn_qemu_process(argv_storage, rt.path / "qemu.log", true, err);
    if (pid < 0) return false;

    ResourceMetrics ignored;
    auto abort_tpl = [&]() {
        kill_and_reap(pid, ignored);
        fs::remove(tmp_mem, ec);
        fs::remove(tmp_snap, ec);
        return false;
    };

    bool qemu_exited = false;
    ScopedFd agent_fd(connect_unix_socket_with_wait(agent_sock, pid, config.boot_timeout_ms, qemu_exited, err));
    nlohmann::json hello;
    if (agent_fd.fd < 0 || !read_frame(agent_fd.fd, config.boot_timeout_ms, hello, err)) {
        if (!qemu_exited) kill_and_reap(pid, ignored);
        fs::remove(tmp_mem, ec);
        return false;
    }

    QmpConn qmp;
    nlohmann::json reply;
    if (!qmp.connect(qmp_sock, pid, 3000, err) ||
        !qmp.exec({{"execute", "qmp_capabilities"}}, 3000, reply, err) ||
        !qmp.exec({{"execute", "stop"}}, 3000, reply, err) ||
        !qmp.exec(x_ignore_shared_cmd(), 3000, reply, err) ||
        !qmp.exec({{"execute", "migrate"}, {"arguments", {{"uri", "file:" + tmp_snap.string()}}}}, 10000, reply, err) ||
        !qmp.wait_migrate(10000, 2, err)) {
        return abort_tpl();
    }

    qmp.exec({{"execute", "quit"}}, 2000, reply, err);
    qmp.fd.reset();
    agent_fd.reset();
    wait_reap_qemu(pid, 2000, ignored);

    out.kernel_release = hello.value("kernel_release", "");
    out.machine = hello.value("machine", "");
    out.guest_boot_ms = hello.value("guest_boot_ms", std::uint64_t{0});

    const std::string meta_str = nlohmann::json{
        {"kernel_release", out.kernel_release},
        {"machine", out.machine},
        {"guest_boot_ms", out.guest_boot_ms},
    }.dump() + "\n";
    const fs::path tmp_meta = sdir / (key + ".meta.tmp");
    const ScopedFd mfd(::open(tmp_meta.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644));
    if (mfd.fd < 0 || !write_all_fd(mfd.fd, meta_str.data(), meta_str.size(), 1000, err)) return false;

    fs::rename(tmp_mem, out.mem_path, ec);
    fs::rename(tmp_snap, out.snap_path, ec);
    fs::rename(tmp_meta, meta_path, ec);
    return !ec;
}

struct ReadyQemuVm {
    ScopedTempDir runtime_dir;
    pid_t pid = -1;
    ScopedFd agent_fd;
    std::string kernel_release;
    std::string machine;
    std::uint64_t guest_boot_ms = 0;
    std::uint64_t boot_wall_ms = 0;
};

bool boot_or_restore_ready_vm(const RunConfig& config,
                              const std::string& workspace_disk_path,
                              bool use_stream,
                              const SnapshotTemplate* tpl,
                              ReadyQemuVm& vm,
                              std::string& err) {
    const auto t0 = std::chrono::steady_clock::now();
    if (!detail::make_temp_dir("verivm-run-XXXXXX", vm.runtime_dir.path, err)) return false;

    const std::string agent_sock = (vm.runtime_dir.path / "agent.sock").string();
    const std::string qmp_sock = (tpl != nullptr) ? (vm.runtime_dir.path / "qmp.sock").string() : std::string{};
    const fs::path qlog = vm.runtime_dir.path / "qemu.log";

    const bool disable_thp = (tpl != nullptr) || config.low_memory;
    auto argv_storage = build_qemu_argv(
        config, agent_sock, workspace_disk_path, use_stream,
        tpl ? tpl->mem_path.string() : std::string{}, false, qmp_sock, tpl != nullptr);

    vm.pid = spawn_qemu_process(argv_storage, qlog, disable_thp, err);
    if (vm.pid < 0) return false;

    ResourceMetrics ignored;
    auto fail_vm = [&](bool attach_log) {
        kill_and_reap(vm.pid, ignored);
        vm.pid = -1;
        if (attach_log) {
            const std::string tail = read_tail_file(qlog);
            if (!tail.empty()) err += "\nQEMU log:\n" + tail;
        }
        return false;
    };

    if (tpl != nullptr) {
        QmpConn qmp;
        nlohmann::json reply;
        if (!qmp.connect(qmp_sock, vm.pid, config.boot_timeout_ms, err) ||
            !qmp.exec({{"execute", "qmp_capabilities"}}, 3000, reply, err) ||
            !qmp.exec(x_ignore_shared_cmd(), 3000, reply, err) ||
            !qmp.exec({{"execute", "migrate-incoming"}, {"arguments", {{"uri", "file:" + tpl->snap_path.string()}}}}, 5000, reply, err) ||
            !qmp.wait_migrate(config.boot_timeout_ms, 1, err)) {
            return fail_vm(true);
        }
        bool qemu_exited = false;
        const int afd = connect_unix_socket_with_wait(agent_sock, vm.pid, config.boot_timeout_ms, qemu_exited, err);
        if (afd < 0) {
            if (!qemu_exited) kill_and_reap(vm.pid, ignored);
            vm.pid = -1;
            return false;
        }
        vm.agent_fd.reset(afd);
        if (!qmp.exec({{"execute", "cont"}}, 3000, reply, err)) return fail_vm(false);
        vm.kernel_release = tpl->kernel_release;
        vm.machine = tpl->machine;
        vm.guest_boot_ms = tpl->guest_boot_ms;
    } else {
        bool qemu_exited = false;
        const int afd = connect_unix_socket_with_wait(agent_sock, vm.pid, config.boot_timeout_ms, qemu_exited, err);
        if (afd < 0) {
            if (!qemu_exited) kill_and_reap(vm.pid, ignored);
            vm.pid = -1;
            const std::string tail = read_tail_file(qlog);
            if (!tail.empty()) err += "\nQEMU log:\n" + tail;
            return false;
        }
        vm.agent_fd.reset(afd);
        nlohmann::json hello;
        if (!read_frame(vm.agent_fd.fd, config.boot_timeout_ms, hello, err)) {
            vm.agent_fd.reset();
            err = "failed reading guest HELLO: " + err;
            return fail_vm(true);
        }
        vm.kernel_release = hello.value("kernel_release", "");
        vm.machine = hello.value("machine", "");
        vm.guest_boot_ms = hello.value("guest_boot_ms", std::uint64_t{0});
    }

    vm.boot_wall_ms = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
    return true;
}

nlohmann::json build_run_job_json(const RunConfig& config, bool use_stream, std::uint64_t staged_bytes) {
    nlohmann::json env_obj = nlohmann::json::object();
    for (const auto& [k, v] : config.env) env_obj[k] = v;
    const std::uint64_t ws_mb = std::max<std::uint64_t>(
        config.workspace_size_mb, (staged_bytes / (1024ULL * 1024ULL)) * 2ULL + 12ULL);
    return {
        {"type", "run_job"},
        {"command", config.command},
        {"timeout_ms", config.timeout_ms},
        {"max_output_bytes", config.max_output_bytes},
        {"max_procs", config.max_procs},
        {"max_fsize_mb", config.max_fsize_mb},
        {"workspace_mode", use_stream ? "stream" : "block"},
        {"workspace_mb", ws_mb},
        {"seed_hex", make_seed_hex()},
        {"env", env_obj},
    };
}

bool send_job_and_bundle(int fd,
                         const nlohmann::json& job,
                         const std::uint8_t* bundle_data,
                         std::uint32_t bundle_len,
                         bool include_bundle,
                         std::string& err) {
    if (!write_frame(fd, job, 3000, err)) return false;
    if (!include_bundle) return true;
    const std::uint32_t net_len = htonl(bundle_len);
    if (!write_all_fd(fd, &net_len, sizeof(net_len), 3000, err)) return false;
    return bundle_len == 0 || write_all_fd(fd, bundle_data, bundle_len, 5000, err);
}

void populate_result_from_json(const nlohmann::json& msg, ExecutionResult& res) {
    res.exit_code = msg.value("exit_code", -1);
    res.timed_out = msg.value("timed_out", false);
    res.stdout_text = msg.value("stdout", "");
    res.stderr_text = msg.value("stderr", "");
    res.stdout_truncated = msg.value("stdout_truncated", false);
    res.stderr_truncated = msg.value("stderr_truncated", false);
    res.metrics.command_duration_ms = msg.value("duration_ms", std::uint64_t{0});
    res.metrics.guest_user_cpu_ms = msg.value("user_cpu_ms", std::uint64_t{0});
    res.metrics.guest_sys_cpu_ms = msg.value("sys_cpu_ms", std::uint64_t{0});
    res.metrics.guest_max_rss_kb = msg.value("max_rss_kb", std::uint64_t{0});
    if (msg.contains("added") && msg["added"].is_array()) res.workspace_diff.added = msg["added"].get<std::vector<std::string>>();
    if (msg.contains("modified") && msg["modified"].is_array()) res.workspace_diff.modified = msg["modified"].get<std::vector<std::string>>();
    if (msg.contains("deleted") && msg["deleted"].is_array()) res.workspace_diff.deleted = msg["deleted"].get<std::vector<std::string>>();
}

ExecutionResult execute_qemu_direct(const RunConfig& config,
                                    const std::string& workspace_disk_path,
                                    const std::vector<std::uint8_t>* stream_bundle,
                                    std::uint64_t staged_bytes) {
    ExecutionResult res;
    const auto wall_start = std::chrono::steady_clock::now();
    if (::access("/dev/kvm", R_OK | W_OK) != 0) {
        res.internal_error = std::string("/dev/kvm is not accessible: ") + std::strerror(errno);
        return res;
    }

    const bool use_stream = (stream_bundle != nullptr);
    SnapshotTemplate tpl;
    const SnapshotTemplate* tpl_ptr = nullptr;
    std::string err;
    if (use_stream && !config.snapshot_dir.empty() && !config.network_enabled) {
        if (!ensure_snapshot_template(config, config.snapshot_dir, tpl, err)) {
            res.internal_error = err;
            return res;
        }
        tpl_ptr = &tpl;
    }

    ReadyQemuVm vm;
    if (!boot_or_restore_ready_vm(config, workspace_disk_path, use_stream, tpl_ptr, vm, err)) {
        res.internal_error = err;
        return res;
    }

    res.vm_started = true;
    res.kernel_release = vm.kernel_release;
    res.machine_arch = vm.machine;
    res.metrics.guest_boot_ms = vm.guest_boot_ms;
    res.metrics.vm_boot_wall_ms = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - wall_start).count());

    const nlohmann::json job = build_run_job_json(config, use_stream, staged_bytes);
    const std::uint8_t* bdata = use_stream ? stream_bundle->data() : nullptr;
    const auto blen = use_stream ? static_cast<std::uint32_t>(stream_bundle->size()) : 0U;
    if (!send_job_and_bundle(vm.agent_fd.fd, job, bdata, blen, use_stream, err)) {
        vm.agent_fd.reset();
        kill_and_reap(vm.pid, res.metrics);
        res.internal_error = "failed sending job/workspace to guest: " + err;
        return res;
    }

    nlohmann::json result_msg;
    if (!read_frame(vm.agent_fd.fd, config.timeout_ms + 4000U, result_msg, err)) {
        vm.agent_fd.reset();
        kill_and_reap(vm.pid, res.metrics);
        res.timed_out = true;
        res.host_watchdog_triggered = true;
        res.exit_code = 124;
        res.internal_error = "host watchdog terminated microVM: " + err;
        res.metrics.total_wall_ms = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - wall_start).count());
        return res;
    }

    populate_result_from_json(result_msg, res);
    const auto ack_start = std::chrono::steady_clock::now();
    std::string ack_err;
    write_frame(vm.agent_fd.fd, {{"type", "ack"}}, 1000, ack_err);
    vm.agent_fd.reset();
    wait_reap_qemu(vm.pid, 2500, res.metrics);

    const auto wall_end = std::chrono::steady_clock::now();
    res.metrics.vm_shutdown_ms = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(wall_end - ack_start).count());
    res.metrics.total_wall_ms = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(wall_end - wall_start).count());
    return res;
}

ExecutionResult execute_via_vm_pool(const RunConfig& config, const PreparedWorkspace& workspace) {
    ExecutionResult res;
    const auto wall_start = std::chrono::steady_clock::now();
    std::string err;
    const ScopedFd cfd(detail::connect_unix_socket(config.vm_pool_socket, err));
    if (cfd.fd < 0) { res.internal_error = err; return res; }

    const nlohmann::json job = build_run_job_json(config, true, workspace.staged_bytes);
    if (!send_job_and_bundle(cfd.fd, job, workspace.stream_bundle.data(),
                             static_cast<std::uint32_t>(workspace.stream_bundle.size()), true, err)) {
        res.internal_error = "failed writing job to vm pool: " + err;
        return res;
    }

    nlohmann::json pool_resp;
    if (!read_frame(cfd.fd, config.timeout_ms + config.boot_timeout_ms + 5000U, pool_resp, err)) {
        res.internal_error = "failed reading vm pool response: " + err;
        return res;
    }

    res.vm_started = pool_resp.value("vm_started", false);
    res.host_watchdog_triggered = pool_resp.value("host_watchdog_triggered", false);
    res.internal_error = pool_resp.value("internal_error", "");
    res.kernel_release = pool_resp.value("kernel_release", "");
    res.machine_arch = pool_resp.value("machine", "");
    res.metrics.guest_boot_ms = pool_resp.value("guest_boot_ms", std::uint64_t{0});
    res.metrics.vm_boot_wall_ms = pool_resp.value("vm_boot_wall_ms", std::uint64_t{0});
    res.metrics.host_vmm_max_rss_kb = pool_resp.value("host_vmm_max_rss_kb", std::uint64_t{0});
    populate_result_from_json(pool_resp, res);
    res.metrics.total_wall_ms = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - wall_start).count());
    return res;
}

volatile std::sig_atomic_t g_vm_pool_stop = 0;
void on_vm_pool_stop(int) { g_vm_pool_stop = 1; }

}  // namespace

ExecutionResult QemuMicrovmBackend::execute(const RunConfig& config,
                                            const std::string& workspace_disk_path) {
    return execute_qemu_direct(config, workspace_disk_path, nullptr, 0);
}

ExecutionResult QemuMicrovmBackend::execute_prepared(const RunConfig& config,
                                                     const PreparedWorkspace& workspace) {
    if (!config.vm_pool_socket.empty() && workspace.streamed && !config.network_enabled) {
        return execute_via_vm_pool(config, workspace);
    }
    return workspace.streamed
        ? execute_qemu_direct(config, {}, &workspace.stream_bundle, workspace.staged_bytes)
        : execute_qemu_direct(config, workspace.disk_image_path, nullptr, workspace.staged_bytes);
}

int run_qemu_pool_server(const std::string& socket_path,
                         const RunConfig& base_config,
                         const QemuPoolConfig& pool_config,
                         std::string& err) {
    if (::access("/dev/kvm", R_OK | W_OK) != 0) {
        err = std::string("/dev/kvm is not accessible: ") + std::strerror(errno);
        return 3;
    }

    ::signal(SIGPIPE, SIG_IGN);
    struct sigaction sa {};
    sa.sa_handler = on_vm_pool_stop;
    sigemptyset(&sa.sa_mask);
    ::sigaction(SIGINT, &sa, nullptr);
    ::sigaction(SIGTERM, &sa, nullptr);
    g_vm_pool_stop = 0;

    SnapshotTemplate tpl;
    const SnapshotTemplate* tpl_ptr = nullptr;
    if (!pool_config.snapshot_dir.empty()) {
        if (!ensure_snapshot_template(base_config, pool_config.snapshot_dir, tpl, err)) return 3;
        tpl_ptr = &tpl;
    }

    const ScopedFd listen_fd(detail::bind_listen_unix_socket(socket_path, 64, err));
    if (listen_fd.fd < 0) return err.find("invalid") != std::string::npos ? 2 : 3;

    const std::uint32_t target_slots = std::clamp(pool_config.slots, 1U, 64U);
    std::deque<std::unique_ptr<ReadyQemuVm>> ready_slots;
    std::mutex mu;
    std::condition_variable cv_ready, cv_replenish;
    std::atomic<std::uint64_t> active_jobs{0};

    auto spawn_one = [&]() -> std::unique_ptr<ReadyQemuVm> {
        auto vm = std::make_unique<ReadyQemuVm>();
        std::string berr;
        return boot_or_restore_ready_vm(base_config, {}, true, tpl_ptr, *vm, berr) ? std::move(vm) : nullptr;
    };

    {
        std::vector<std::unique_ptr<ReadyQemuVm>> init_vms(target_slots);
        std::vector<std::thread> booters;
        booters.reserve(target_slots);
        for (std::uint32_t i = 0; i < target_slots; ++i) {
            booters.emplace_back([&, i]() { init_vms[i] = spawn_one(); });
        }
        for (auto& t : booters) t.join();
        for (auto& v : init_vms) if (v) ready_slots.push_back(std::move(v));
        if (ready_slots.empty()) { err = "failed booting initial warm QEMU pool slots"; return 3; }
    }

    std::thread replenisher([&]() {
        std::uint32_t in_flight = 0;
        for (;;) {
            {
                std::unique_lock<std::mutex> lk(mu);
                cv_replenish.wait(lk, [&] { return g_vm_pool_stop != 0 || (ready_slots.size() + in_flight) < target_slots; });
                if (g_vm_pool_stop != 0) break;
                ++in_flight;
            }
            auto vm = spawn_one();
            std::lock_guard<std::mutex> lk(mu);
            --in_flight;
            if (vm && g_vm_pool_stop == 0) {
                ready_slots.push_back(std::move(vm));
                cv_ready.notify_one();
            } else if (vm) {
                ResourceMetrics rm;
                vm->agent_fd.reset();
                kill_and_reap(vm->pid, rm);
            }
        }
    });

    auto handle_client = [&](int client_fd) {
        struct Guard {
            std::atomic<std::uint64_t>& c;
            ~Guard() { c.fetch_sub(1, std::memory_order_acq_rel); }
        } guard{active_jobs};
        ScopedFd cfd(client_fd);

        std::string jerr;
        nlohmann::json job;
        std::uint32_t net_len = 0;
        if (!read_frame(cfd.fd, 5000, job, jerr) || !read_exact_fd(cfd.fd, &net_len, sizeof(net_len), 5000, jerr)) return;
        const std::uint32_t blen = ntohl(net_len);
        if (blen > kMaxFrameBytes) return;
        std::vector<std::uint8_t> bundle(blen);
        if (blen > 0 && !read_exact_fd(cfd.fd, bundle.data(), blen, 5000, jerr)) return;

        const auto dispatch_start = std::chrono::steady_clock::now();
        std::unique_ptr<ReadyQemuVm> vm;
        {
            std::unique_lock<std::mutex> lk(mu);
            cv_ready.wait(lk, [&] { return !ready_slots.empty() || g_vm_pool_stop != 0; });
            if (g_vm_pool_stop != 0 && ready_slots.empty()) return;
            vm = std::move(ready_slots.front());
            ready_slots.pop_front();
        }
        cv_replenish.notify_all();

        nlohmann::json resp = {
            {"kernel_release", vm->kernel_release},
            {"machine", vm->machine},
            {"guest_boot_ms", vm->guest_boot_ms},
            {"vm_boot_wall_ms", std::chrono::duration_cast<std::chrono::milliseconds>(
                                    std::chrono::steady_clock::now() - dispatch_start).count()},
            {"vm_started", true},
        };
        if (!send_job_and_bundle(vm->agent_fd.fd, job, bundle.data(), blen, true, jerr)) {
            vm->agent_fd.reset();
            ResourceMetrics rm;
            kill_and_reap(vm->pid, rm);
            resp["vm_started"] = false;
            resp["internal_error"] = "failed forwarding job to warm guest: " + jerr;
            write_frame(cfd.fd, resp, 3000, jerr);
            return;
        }

        nlohmann::json result_msg;
        const std::uint32_t job_timeout_ms = job.value("timeout_ms", 15000U);
        if (!read_frame(vm->agent_fd.fd, job_timeout_ms + 4000U, result_msg, jerr)) {
            vm->agent_fd.reset();
            ResourceMetrics rm;
            kill_and_reap(vm->pid, rm);
            resp["timed_out"] = true;
            resp["host_watchdog_triggered"] = true;
            resp["exit_code"] = 124;
            resp["internal_error"] = "host watchdog terminated warm microVM: " + jerr;
            resp["host_vmm_max_rss_kb"] = rm.host_vmm_max_rss_kb;
            write_frame(cfd.fd, resp, 3000, jerr);
            return;
        }

        const std::uint64_t hwm_kb = read_proc_vmhwm_kb(vm->pid);
        for (auto it = result_msg.begin(); it != result_msg.end(); ++it) resp[it.key()] = it.value();
        resp["host_vmm_max_rss_kb"] = hwm_kb;
        write_frame(cfd.fd, resp, 3000, jerr);

        write_frame(vm->agent_fd.fd, {{"type", "ack"}}, 1000, jerr);
        vm->agent_fd.reset();
        ResourceMetrics rm;
        wait_reap_qemu(vm->pid, 2500, rm);
    };

    while (g_vm_pool_stop == 0) {
        struct pollfd pfd{listen_fd.fd, POLLIN, 0};
        if (::poll(&pfd, 1, 100) <= 0) continue;
        const int client_fd = ::accept4(listen_fd.fd, nullptr, nullptr, SOCK_CLOEXEC);
        if (client_fd >= 0) {
            active_jobs.fetch_add(1, std::memory_order_acq_rel);
            std::thread(handle_client, client_fd).detach();
        }
    }

    ::unlink(socket_path.c_str());
    ::shutdown(listen_fd.fd, SHUT_RDWR);
    cv_ready.notify_all();
    cv_replenish.notify_all();
    replenisher.join();
    while (active_jobs.load(std::memory_order_acquire) > 0) std::this_thread::sleep_for(std::chrono::milliseconds(5));

    std::lock_guard<std::mutex> lk(mu);
    while (!ready_slots.empty()) {
        auto vm = std::move(ready_slots.front());
        ready_slots.pop_front();
        ResourceMetrics rm;
        vm->agent_fd.reset();
        kill_and_reap(vm->pid, rm);
    }
    return 0;
}

}  // namespace verivm
