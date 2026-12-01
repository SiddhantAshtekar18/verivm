#include "verivm/wire_protocol.hpp"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <linux/reboot.h>
#include <map>
#include <nlohmann/json.hpp>
#include <poll.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/reboot.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;

namespace {

constexpr uid_t kGuestNobodyUid = 65534;
constexpr gid_t kGuestNobodyGid = 65534;

struct FileEntry {
    bool is_dir = false;
    std::uint64_t size = 0;
    std::uint64_t hash = 0;
};

// Lightweight FNV-1a fingerprint so we can detect workspace mutations without pulling OpenSSL into initrd.
std::uint64_t hash_file_fnv1a(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    if (!in) {
        return 0;
    }
    std::uint64_t h = 14695981039346656037ULL;
    char buf[8192];
    while (in.read(buf, sizeof(buf)) || in.gcount() > 0) {
        const auto count = in.gcount();
        for (std::streamsize i = 0; i < count; ++i) {
            h ^= static_cast<std::uint8_t>(buf[i]);
            h *= 1099511628211ULL;
        }
    }
    return h;
}

std::map<std::string, FileEntry> snapshot_directory(const fs::path& root) {
    std::map<std::string, FileEntry> entries;
    std::error_code ec;
    if (!fs::exists(root, ec)) {
        return entries;
    }
    constexpr std::size_t kMaxEntries = 50000;
    for (fs::recursive_directory_iterator it(root, fs::directory_options::skip_permission_denied, ec), end;
         it != end && entries.size() < kMaxEntries;
         it.increment(ec)) {
        if (ec) {
            ec.clear();
            continue;
        }
        const auto rel = fs::relative(it->path(), root, ec).generic_string();
        if (ec || rel.empty() || rel == "." || rel == "lost+found") {
            if (it->is_directory(ec)) {
                it.disable_recursion_pending();
            }
            ec.clear();
            continue;
        }
        FileEntry entry;
        entry.is_dir = it->is_directory(ec);
        if (!entry.is_dir && it->is_regular_file(ec)) {
            entry.size = it->file_size(ec);
            entry.hash = hash_file_fnv1a(it->path());
        }
        entries.emplace(rel, entry);
    }
    return entries;
}

void compute_diff(const std::map<std::string, FileEntry>& before,
                  const std::map<std::string, FileEntry>& after,
                  std::vector<std::string>& added,
                  std::vector<std::string>& modified,
                  std::vector<std::string>& deleted) {
    for (const auto& [path, entry] : after) {
        auto it = before.find(path);
        if (it == before.end()) {
            added.push_back(path);
        } else if (it->second.is_dir != entry.is_dir ||
                   it->second.size != entry.size ||
                   it->second.hash != entry.hash) {
            modified.push_back(path);
        }
    }
    for (const auto& [path, _] : before) {
        if (after.find(path) == after.end()) {
            deleted.push_back(path);
        }
    }
}

void chown_workspace_tree(const fs::path& root, uid_t uid, gid_t gid) {
    ::lchown(root.c_str(), uid, gid);
    std::error_code ec;
    for (fs::recursive_directory_iterator it(root, fs::directory_options::skip_permission_denied, ec), end;
         it != end;
         it.increment(ec)) {
        if (ec) {
            ec.clear();
            continue;
        }
        ::lchown(it->path().c_str(), uid, gid);
    }
}

std::uint64_t read_kernel_boot_ms() {
    std::ifstream in("/proc/uptime");
    double up = 0.0;
    if (in >> up) {
        return static_cast<std::uint64_t>(up * 1000.0);
    }
    return 0;
}

void ensure_dir(const char* path, mode_t mode = 0755) {
    ::mkdir(path, mode);
}

std::string find_virtio_port(std::uint32_t timeout_ms) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        if (::access("/dev/vda", F_OK) == 0 && ::access("/dev/vdb", F_OK) == 0) {
            if (DIR* d = ::opendir("/dev")) {
                while (auto* e = ::readdir(d)) {
                    std::string name = e->d_name;
                    if (name.rfind("vport", 0) == 0) {
                        ::closedir(d);
                        return "/dev/" + name;
                    }
                }
                ::closedir(d);
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return {};
}

void set_nonblocking(int fd) {
    const int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
}

void apply_rlimit(int resource, rlim_t soft, rlim_t hard) {
    struct rlimit rl {soft, hard};
    ::setrlimit(resource, &rl);
}

// Cap retained output to protect host/guest memory, while callers keep draining pipes to avoid blocking the child.
void append_capped(std::string& dst, const char* data, std::size_t n, std::size_t cap, bool& truncated) {
    if (dst.size() >= cap) {
        truncated = true;
        return;
    }
    const std::size_t take = std::min(n, cap - dst.size());
    dst.append(data, take);
    if (take < n) {
        truncated = true;
    }
}

[[noreturn]] void shutdown_guest() {
    ::sync();
    ::reboot(LINUX_REBOOT_CMD_POWER_OFF);
    for (;;) {
        ::pause();
    }
}

struct JobExecOutcome {
    int exit_code = -1;
    bool timed_out = false;
    std::uint64_t duration_ms = 0;
    std::uint64_t user_cpu_ms = 0;
    std::uint64_t sys_cpu_ms = 0;
    std::uint64_t max_rss_kb = 0;
    std::string stdout_text;
    std::string stderr_text;
    bool stdout_truncated = false;
    bool stderr_truncated = false;
};

JobExecOutcome run_command_in_chroot(const std::string& command,
                                     std::uint32_t timeout_ms,
                                     std::size_t max_output_bytes,
                                     std::uint32_t max_procs,
                                     std::uint32_t max_fsize_mb,
                                     const std::map<std::string, std::string>& env) {
    JobExecOutcome out;
    int out_pipe[2] = {-1, -1};
    int err_pipe[2] = {-1, -1};
    if (::pipe(out_pipe) != 0 || ::pipe(err_pipe) != 0) {
        out.stderr_text = "failed to create guest pipes";
        return out;
    }

    const auto start = std::chrono::steady_clock::now();
    const pid_t child = ::fork();
    if (child < 0) {
        out.stderr_text = "failed to fork guest worker";
        ::close(out_pipe[0]);
        ::close(out_pipe[1]);
        ::close(err_pipe[0]);
        ::close(err_pipe[1]);
        return out;
    }

    if (child == 0) {
        // Isolate child into its own process group so timeouts reap spawned sub-processes too.
        ::setsid();
        ::setpgid(0, 0);
        ::dup2(out_pipe[1], STDOUT_FILENO);
        ::dup2(err_pipe[1], STDERR_FILENO);
        ::close(out_pipe[0]);
        ::close(out_pipe[1]);
        ::close(err_pipe[0]);
        ::close(err_pipe[1]);

        const int devnull = ::open("/dev/null", O_RDONLY);
        if (devnull >= 0) {
            ::dup2(devnull, STDIN_FILENO);
            if (devnull > STDERR_FILENO) {
                ::close(devnull);
            }
        }

        if (::chroot("/newroot") != 0 || ::chdir("/workspace") != 0) {
            const char msg[] = "verivm-guest-agent: chroot(/newroot) or chdir(/workspace) failed\n";
            [[maybe_unused]] auto w = ::write(STDERR_FILENO, msg, sizeof(msg) - 1);
            ::_exit(126);
        }

        // Enforce process/file limits and drop privileges so RLIMIT_NPROC/FSIZE are kernel-enforced.
        const rlim_t proc_lim = static_cast<rlim_t>(std::max(16U, max_procs));
        const rlim_t fsize_lim = static_cast<rlim_t>(std::max(1U, max_fsize_mb)) * 1024ULL * 1024ULL;
        apply_rlimit(RLIMIT_CORE, 0, 0);
        apply_rlimit(RLIMIT_NOFILE, 1024, 1024);
        apply_rlimit(RLIMIT_FSIZE, fsize_lim, fsize_lim);
        apply_rlimit(RLIMIT_NPROC, proc_lim, proc_lim);

        if (::setgid(kGuestNobodyGid) != 0 || ::setuid(kGuestNobodyUid) != 0) {
            const char msg[] = "verivm-guest-agent: failed dropping guest privileges\n";
            [[maybe_unused]] auto w = ::write(STDERR_FILENO, msg, sizeof(msg) - 1);
            ::_exit(126);
        }
        ::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);

        ::clearenv();
        ::setenv("PATH", "/usr/local/bin:/usr/bin:/bin", 1);
        ::setenv("HOME", "/tmp", 1);
        ::setenv("TMPDIR", "/tmp", 1);
        ::setenv("USER", "nobody", 1);
        ::setenv("TERM", "xterm-256color", 1);
        ::setenv("PYTHONDONTWRITEBYTECODE", "1", 1);
        ::setenv("PYTHONUNBUFFERED", "1", 1);
        for (const auto& [k, v] : env) {
            ::setenv(k.c_str(), v.c_str(), 1);
        }

        ::execl("/bin/sh", "sh", "-c", command.c_str(), static_cast<char*>(nullptr));
        const char msg[] = "verivm-guest-agent: failed to exec /bin/sh\n";
        [[maybe_unused]] auto w = ::write(STDERR_FILENO, msg, sizeof(msg) - 1);
        ::_exit(127);
    }

    ::close(out_pipe[1]);
    ::close(err_pipe[1]);
    set_nonblocking(out_pipe[0]);
    set_nonblocking(err_pipe[0]);

    bool out_open = true;
    bool err_open = true;
    bool child_reaped = false;
    int status = 0;
    struct rusage ru {};
    const auto deadline = start + std::chrono::milliseconds(timeout_ms);

    auto drain_fd = [&](int fd, std::string& dst, bool& trunc, bool& open_flag) {
        char buf[4096];
        for (;;) {
            const ssize_t n = ::read(fd, buf, sizeof(buf));
            if (n > 0) {
                append_capped(dst, buf, static_cast<std::size_t>(n), max_output_bytes, trunc);
            } else if (n == 0) {
                ::close(fd);
                open_flag = false;
                break;
            } else {
                if (errno == EINTR) {
                    continue;
                }
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    break;
                }
                ::close(fd);
                open_flag = false;
                break;
            }
        }
    };

    while (out_open || err_open || !child_reaped) {
        const auto now = std::chrono::steady_clock::now();
        if (!out.timed_out && now >= deadline) {
            out.timed_out = true;
            ::kill(-child, SIGTERM);
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
            ::kill(-child, SIGKILL);
        }

        if (!child_reaped) {
            const pid_t w = ::wait4(child, &status, WNOHANG, &ru);
            if (w == child) {
                child_reaped = true;
            }
        }

        std::vector<pollfd> pfds;
        if (out_open) {
            pfds.push_back(pollfd{out_pipe[0], POLLIN, 0});
        }
        if (err_open) {
            pfds.push_back(pollfd{err_pipe[0], POLLIN, 0});
        }

        if (!pfds.empty()) {
            int wait_ms = 25;
            if (!out.timed_out) {
                const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
                wait_ms = static_cast<int>(std::clamp<std::int64_t>(rem, 1, 50));
            }
            ::poll(pfds.data(), pfds.size(), wait_ms);
            if (out_open) {
                drain_fd(out_pipe[0], out.stdout_text, out.stdout_truncated, out_open);
            }
            if (err_open) {
                drain_fd(err_pipe[0], out.stderr_text, out.stderr_truncated, err_open);
            }
        } else if (!child_reaped) {
            const pid_t w = ::wait4(child, &status, 0, &ru);
            if (w == child) {
                child_reaped = true;
            }
        }

        if (out.timed_out && child_reaped && (out_open || err_open)) {
            if (out_open) {
                drain_fd(out_pipe[0], out.stdout_text, out.stdout_truncated, out_open);
                if (out_open) {
                    ::close(out_pipe[0]);
                    out_open = false;
                }
            }
            if (err_open) {
                drain_fd(err_pipe[0], out.stderr_text, out.stderr_truncated, err_open);
                if (err_open) {
                    ::close(err_pipe[0]);
                    err_open = false;
                }
            }
        }
    }

    const auto end = std::chrono::steady_clock::now();
    out.duration_ms = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(end - start).count());
    out.user_cpu_ms = static_cast<std::uint64_t>(ru.ru_utime.tv_sec) * 1000ULL +
                      static_cast<std::uint64_t>(ru.ru_utime.tv_usec) / 1000ULL;
    out.sys_cpu_ms = static_cast<std::uint64_t>(ru.ru_stime.tv_sec) * 1000ULL +
                     static_cast<std::uint64_t>(ru.ru_stime.tv_usec) / 1000ULL;
    out.max_rss_kb = static_cast<std::uint64_t>(ru.ru_maxrss);

    if (out.timed_out) {
        out.exit_code = 124;
    } else if (WIFEXITED(status)) {
        out.exit_code = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        out.exit_code = 128 + WTERMSIG(status);
    }

    return out;
}

}  // namespace

int main() {
    ensure_dir("/dev");
    ensure_dir("/proc");
    ensure_dir("/sys");
    ensure_dir("/newroot");

    ::mount("devtmpfs", "/dev", "devtmpfs", 0, nullptr);
    ::mount("proc", "/proc", "proc", 0, nullptr);
    ::mount("sysfs", "/sys", "sysfs", 0, nullptr);

    const std::uint64_t boot_ms = read_kernel_boot_ms();
    const std::string port_path = find_virtio_port(4000);
    if (port_path.empty()) {
        std::cerr << "verivm-guest-agent: missing /dev/vda, /dev/vdb, or /dev/vport*\n";
        shutdown_guest();
    }

    if (::mount("/dev/vda", "/newroot", "ext4", MS_RDONLY, nullptr) != 0) {
        std::cerr << "verivm-guest-agent: failed to mount /dev/vda: " << std::strerror(errno) << "\n";
        shutdown_guest();
    }

    ensure_dir("/newroot/dev");
    ensure_dir("/newroot/proc");
    ensure_dir("/newroot/sys");
    ensure_dir("/newroot/tmp", 01777);
    ensure_dir("/newroot/workspace");

    ::mount("devtmpfs", "/newroot/dev", "devtmpfs", 0, nullptr);
    ::mount("proc", "/newroot/proc", "proc", 0, nullptr);
    ::mount("sysfs", "/newroot/sys", "sysfs", 0, nullptr);
    ::mount("tmpfs", "/newroot/tmp", "tmpfs", 0, "mode=1777");

    if (::mount("/dev/vdb", "/newroot/workspace", "ext4", 0, nullptr) != 0) {
        std::cerr << "verivm-guest-agent: failed to mount /dev/vdb: " << std::strerror(errno) << "\n";
        shutdown_guest();
    }

    // Ensure non-root guest worker owns ephemeral workspace files and can create/edit/unlink freely.
    chown_workspace_tree("/newroot/workspace", kGuestNobodyUid, kGuestNobodyGid);

    const int agent_fd = ::open(port_path.c_str(), O_RDWR);
    if (agent_fd < 0) {
        std::cerr << "verivm-guest-agent: failed to open " << port_path << ": " << std::strerror(errno) << "\n";
        shutdown_guest();
    }

    struct utsname uts {};
    ::uname(&uts);

    const nlohmann::json hello = {
        {"type", "hello"},
        {"kernel_release", uts.release},
        {"machine", uts.machine},
        {"guest_boot_ms", boot_ms},
    };

    std::string err;
    if (!verivm::write_frame(agent_fd, hello, 3000, err)) {
        std::cerr << "verivm-guest-agent: write hello failed: " << err << "\n";
        ::close(agent_fd);
        shutdown_guest();
    }

    nlohmann::json job;
    if (!verivm::read_frame(agent_fd, 5000, job, err)) {
        std::cerr << "verivm-guest-agent: read run_job failed: " << err << "\n";
        ::close(agent_fd);
        shutdown_guest();
    }

    const std::string command = job.value("command", "true");
    const std::uint32_t timeout_ms = job.value("timeout_ms", 15000U);
    const std::size_t max_output_bytes = job.value("max_output_bytes", 1024U * 1024U);
    const std::uint32_t max_procs = job.value("max_procs", 128U);
    const std::uint32_t max_fsize_mb = job.value("max_fsize_mb", 256U);
    std::map<std::string, std::string> env;
    if (job.contains("env") && job["env"].is_object()) {
        for (const auto& [k, v] : job["env"].items()) {
            if (v.is_string()) {
                env.emplace(k, v.get<std::string>());
            }
        }
    }

    const auto before = snapshot_directory("/newroot/workspace");
    const auto outcome = run_command_in_chroot(
        command, timeout_ms, max_output_bytes, max_procs, max_fsize_mb, env);
    const auto after = snapshot_directory("/newroot/workspace");

    std::vector<std::string> added;
    std::vector<std::string> modified;
    std::vector<std::string> deleted;
    compute_diff(before, after, added, modified, deleted);

    const nlohmann::json result = {
        {"type", "result"},
        {"exit_code", outcome.exit_code},
        {"timed_out", outcome.timed_out},
        {"duration_ms", outcome.duration_ms},
        {"user_cpu_ms", outcome.user_cpu_ms},
        {"sys_cpu_ms", outcome.sys_cpu_ms},
        {"max_rss_kb", outcome.max_rss_kb},
        {"stdout", outcome.stdout_text},
        {"stderr", outcome.stderr_text},
        {"stdout_truncated", outcome.stdout_truncated},
        {"stderr_truncated", outcome.stderr_truncated},
        {"added", added},
        {"modified", modified},
        {"deleted", deleted},
    };

    if (!verivm::write_frame(agent_fd, result, 3000, err)) {
        std::cerr << "verivm-guest-agent: write result failed: " << err << "\n";
    } else {
        nlohmann::json ack;
        verivm::read_frame(agent_fd, 2000, ack, err);
    }

    ::close(agent_fd);
    ::umount("/newroot/workspace");
    ::umount("/newroot/tmp");
    ::umount("/newroot/sys");
    ::umount("/newroot/proc");
    ::umount("/newroot/dev");
    ::umount("/newroot");
    shutdown_guest();
}
