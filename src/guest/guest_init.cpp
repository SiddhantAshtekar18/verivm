#include "verivm/wire_protocol.hpp"
#include "../sys_util.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <linux/random.h>
#include <linux/reboot.h>
#include <map>
#include <nlohmann/json.hpp>
#include <poll.h>
#include <string_view>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/reboot.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <vector>

namespace {

constexpr uid_t kGuestNobodyUid = 65534;
constexpr gid_t kGuestNobodyGid = 65534;

struct FileEntry {
    bool is_dir = false;
    std::uint64_t size = 0;
    std::uint64_t hash = 0;
};

void log_err(const char* a, const char* b = nullptr) {
    if (a) { [[maybe_unused]] auto w1 = ::write(STDERR_FILENO, a, std::strlen(a)); }
    if (b) { [[maybe_unused]] auto w2 = ::write(STDERR_FILENO, b, std::strlen(b)); }
    [[maybe_unused]] auto w3 = ::write(STDERR_FILENO, "\n", 1);
}

void sleep_us(long us) {
    struct timespec req{us / 1000000L, (us % 1000000L) * 1000L};
    ::nanosleep(&req, nullptr);
}

std::uint64_t hash_file_fnv1a(const char* path) {
    const verivm::detail::ScopedFd fd(::open(path, O_RDONLY));
    if (fd.fd < 0) return 0;
    std::uint64_t h = verivm::detail::kFnvOffsetBasis;
    std::uint8_t buf[8192];
    for (;;) {
        const ssize_t n = ::read(fd.fd, buf, sizeof(buf));
        if (n > 0) verivm::detail::fnv1a_update(h, buf, static_cast<std::size_t>(n));
        else if (n == 0 || errno != EINTR) break;
    }
    return h;
}

void walk_snapshot_dir(const std::string& abs_dir,
                       const std::string& rel_prefix,
                       std::map<std::string, FileEntry>& entries,
                       std::size_t max_entries) {
    if (entries.size() >= max_entries) return;
    DIR* d = ::opendir(abs_dir.c_str());
    if (!d) return;
    while (auto* e = ::readdir(d)) {
        if (entries.size() >= max_entries) break;
        const char* name = e->d_name;
        if (std::strcmp(name, ".") == 0 || std::strcmp(name, "..") == 0) continue;
        if (rel_prefix.empty() && std::strcmp(name, "lost+found") == 0) continue;
        const std::string abs_child = abs_dir + "/" + name;
        const std::string rel_child = rel_prefix.empty() ? std::string(name) : (rel_prefix + "/" + name);
        struct stat st {};
        if (::lstat(abs_child.c_str(), &st) != 0) continue;
        FileEntry entry{S_ISDIR(st.st_mode), 0, 0};
        if (!entry.is_dir && S_ISREG(st.st_mode)) {
            entry.size = static_cast<std::uint64_t>(st.st_size);
            entry.hash = hash_file_fnv1a(abs_child.c_str());
        }
        entries.emplace(rel_child, entry);
        if (entry.is_dir) walk_snapshot_dir(abs_child, rel_child, entries, max_entries);
    }
    ::closedir(d);
}

std::map<std::string, FileEntry> snapshot_directory(const std::string& root) {
    std::map<std::string, FileEntry> entries;
    walk_snapshot_dir(root, "", entries, 50000);
    return entries;
}

void compute_diff(const std::map<std::string, FileEntry>& before,
                  const std::map<std::string, FileEntry>& after,
                  std::vector<std::string>& added,
                  std::vector<std::string>& modified,
                  std::vector<std::string>& deleted) {
    for (const auto& [path, entry] : after) {
        auto it = before.find(path);
        if (it == before.end()) added.push_back(path);
        else if (it->second.is_dir != entry.is_dir || it->second.size != entry.size || it->second.hash != entry.hash) {
            modified.push_back(path);
        }
    }
    for (const auto& [path, _] : before) {
        if (after.find(path) == after.end()) deleted.push_back(path);
    }
}

void seed_guest_urandom(const std::string& seed_hex) {
    if (seed_hex.size() < 16 || (seed_hex.size() % 2) != 0) return;
    struct { int entropy_count; int buf_size; std::uint8_t buf[64]; } info{};
    auto hex_val = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
        if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
        return -1;
    };
    const std::size_t n = std::min<std::size_t>(seed_hex.size() / 2, sizeof(info.buf));
    for (std::size_t i = 0; i < n; ++i) {
        const int hi = hex_val(seed_hex[i * 2]), lo = hex_val(seed_hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return;
        info.buf[i] = static_cast<std::uint8_t>((hi << 4) | lo);
    }
    const verivm::detail::ScopedFd fd(::open("/dev/urandom", O_WRONLY));
    if (fd.fd < 0) return;
    info.entropy_count = static_cast<int>(n * 8);
    info.buf_size = static_cast<int>(n);
    if (::ioctl(fd.fd, RNDADDENTROPY, &info) != 0) {
        [[maybe_unused]] auto w = ::write(fd.fd, info.buf, n);
    }
#ifdef RNDRESEEDCRNG
    [[maybe_unused]] const int reseeded = ::ioctl(fd.fd, RNDRESEEDCRNG, nullptr);
#endif
}

void chown_workspace_tree(const std::string& root) {
    ::lchown(root.c_str(), kGuestNobodyUid, kGuestNobodyGid);
    DIR* d = ::opendir(root.c_str());
    if (!d) return;
    while (auto* e = ::readdir(d)) {
        const char* name = e->d_name;
        if (std::strcmp(name, ".") == 0 || std::strcmp(name, "..") == 0) continue;
        const std::string child = root + "/" + name;
        struct stat st {};
        if (::lstat(child.c_str(), &st) == 0 && S_ISDIR(st.st_mode)) chown_workspace_tree(child);
        else ::lchown(child.c_str(), kGuestNobodyUid, kGuestNobodyGid);
    }
    ::closedir(d);
}

std::uint64_t read_kernel_boot_ms() {
    const verivm::detail::ScopedFd fd(::open("/proc/uptime", O_RDONLY));
    if (fd.fd < 0) return 0;
    char buf[64]{};
    const ssize_t n = ::read(fd.fd, buf, sizeof(buf) - 1);
    double up = 0.0;
    return (n > 0 && std::sscanf(buf, "%lf", &up) == 1 && up >= 0.0) ? static_cast<std::uint64_t>(up * 1000.0) : 0;
}

bool cmdline_has_token(const char* token) {
    const verivm::detail::ScopedFd fd(::open("/proc/cmdline", O_RDONLY));
    if (fd.fd < 0) return false;
    char buf[2048]{};
    const ssize_t n = ::read(fd.fd, buf, sizeof(buf) - 1);
    return n > 0 && std::strstr(buf, token) != nullptr;
}

std::string find_virtio_port(std::uint32_t timeout_ms, bool need_vdb) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        if (::access("/dev/vda", F_OK) == 0 && (!need_vdb || ::access("/dev/vdb", F_OK) == 0)) {
            if (DIR* d = ::opendir("/dev")) {
                while (auto* e = ::readdir(d)) {
                    if (std::strncmp(e->d_name, "vport", 5) == 0) {
                        std::string found = std::string("/dev/") + e->d_name;
                        ::closedir(d);
                        return found;
                    }
                }
                ::closedir(d);
            }
        }
        sleep_us(200);
    }
    return {};
}

bool is_safe_rel_path(std::string_view rel) {
    if (rel.empty() || rel.front() == '/' || rel.find('\0') != std::string_view::npos) return false;
    while (!rel.empty()) {
        const auto slash = rel.find('/');
        const auto seg = (slash == std::string_view::npos) ? rel : rel.substr(0, slash);
        if (seg.empty() || seg == "." || seg == "..") return false;
        if (slash == std::string_view::npos) break;
        rel.remove_prefix(slash + 1);
    }
    return true;
}

bool ensure_parent_dirs_owned(const std::string& base, std::string_view rel) {
    std::size_t pos = 0;
    for (;;) {
        const auto slash = rel.find('/', pos);
        if (slash == std::string_view::npos) return true;
        const std::string sub = base + "/" + std::string(rel.substr(0, slash));
        if (::mkdir(sub.c_str(), 0755) == 0) ::lchown(sub.c_str(), kGuestNobodyUid, kGuestNobodyGid);
        else if (errno != EEXIST) return false;
        pos = slash + 1;
    }
}

bool unpack_stream_workspace(const std::vector<std::uint8_t>& buf,
                             const std::string& dst_root,
                             std::map<std::string, FileEntry>& before,
                             std::string& err) {
    auto read_u16 = [&](std::size_t& off, std::uint16_t& v) {
        if (off + 2 > buf.size()) return false;
        v = static_cast<std::uint16_t>(buf[off]) | (static_cast<std::uint16_t>(buf[off + 1]) << 8);
        off += 2;
        return true;
    };
    auto read_u32 = [&](std::size_t& off, std::uint32_t& v) {
        if (off + 4 > buf.size()) return false;
        v = static_cast<std::uint32_t>(buf[off]) | (static_cast<std::uint32_t>(buf[off + 1]) << 8) |
            (static_cast<std::uint32_t>(buf[off + 2]) << 16) | (static_cast<std::uint32_t>(buf[off + 3]) << 24);
        off += 4;
        return true;
    };

    std::size_t off = 0;
    std::uint32_t magic = 0, dir_cnt = 0, file_cnt = 0;
    if (!read_u32(off, magic) || !read_u32(off, dir_cnt) || !read_u32(off, file_cnt)) { err = "truncated workspace header"; return false; }
    if (magic != 0x564D5753U || dir_cnt > 10000U || file_cnt > 10000U) { err = "invalid workspace bundle header"; return false; }

    for (std::uint32_t i = 0; i < dir_cnt; ++i) {
        std::uint16_t plen = 0;
        if (!read_u16(off, plen) || off + plen > buf.size()) { err = "truncated dir record"; return false; }
        const std::string rel(reinterpret_cast<const char*>(buf.data() + off), plen);
        off += plen;
        if (!is_safe_rel_path(rel) || !ensure_parent_dirs_owned(dst_root, rel)) { err = "unsafe or uncreatable dir path"; return false; }
        const std::string full = dst_root + "/" + rel;
        if (::mkdir(full.c_str(), 0755) == 0 || errno == EEXIST) ::lchown(full.c_str(), kGuestNobodyUid, kGuestNobodyGid);
        else { err = "failed creating workspace dir"; return false; }
        before.emplace(rel, FileEntry{true, 0, 0});
    }

    for (std::uint32_t i = 0; i < file_cnt; ++i) {
        std::uint16_t plen = 0;
        std::uint32_t mode = 0, dlen = 0;
        if (!read_u16(off, plen) || !read_u32(off, mode) || !read_u32(off, dlen) || off + plen + dlen > buf.size()) {
            err = "truncated file record";
            return false;
        }
        const std::string rel(reinterpret_cast<const char*>(buf.data() + off), plen);
        off += plen;
        const std::uint8_t* data = buf.data() + off;
        off += dlen;
        if (!is_safe_rel_path(rel) || !ensure_parent_dirs_owned(dst_root, rel)) { err = "unsafe file path in bundle"; return false; }

        const std::string full = dst_root + "/" + rel;
        const verivm::detail::ScopedFd fd(::open(full.c_str(), O_WRONLY | O_CREAT | O_TRUNC, static_cast<mode_t>(mode & 0777U)));
        if (fd.fd < 0) { err = "failed creating workspace file"; return false; }
        for (std::size_t woff = 0; woff < dlen;) {
            const ssize_t w = ::write(fd.fd, data + woff, dlen - woff);
            if (w > 0) woff += static_cast<std::size_t>(w);
            else if (w < 0 && errno == EINTR) continue;
            else { err = "failed writing workspace file"; return false; }
        }
        ::fchmod(fd.fd, static_cast<mode_t>(mode & 0777U));
        ::fchown(fd.fd, kGuestNobodyUid, kGuestNobodyGid);

        std::uint64_t h = verivm::detail::kFnvOffsetBasis;
        verivm::detail::fnv1a_update(h, data, dlen);
        before.emplace(rel, FileEntry{false, dlen, h});
    }
    return true;
}

void set_nonblocking(int fd) {
    if (const int f = ::fcntl(fd, F_GETFL, 0); f >= 0) ::fcntl(fd, F_SETFL, f | O_NONBLOCK);
}

void apply_rlimit(int resource, rlim_t lim) {
    struct rlimit rl{lim, lim};
    ::setrlimit(resource, &rl);
}

[[noreturn]] void shutdown_guest() {
    ::sync();
    ::reboot(LINUX_REBOOT_CMD_POWER_OFF);
    for (;;) ::pause();
}

struct JobExecOutcome {
    int exit_code = -1;
    bool timed_out = false;
    std::uint64_t duration_ms = 0, user_cpu_ms = 0, sys_cpu_ms = 0, max_rss_kb = 0;
    std::string stdout_text, stderr_text;
    bool stdout_truncated = false, stderr_truncated = false;
};

JobExecOutcome run_command_in_chroot(const std::string& command,
                                     std::uint32_t timeout_ms,
                                     std::size_t max_output_bytes,
                                     std::uint32_t max_procs,
                                     std::uint32_t max_fsize_mb,
                                     const std::map<std::string, std::string>& env) {
    JobExecOutcome out;
    int out_pipe[2] = {-1, -1}, err_pipe[2] = {-1, -1};
    if (::pipe(out_pipe) != 0 || ::pipe(err_pipe) != 0) { out.stderr_text = "failed to create guest pipes"; return out; }

    const auto start = std::chrono::steady_clock::now();
    const pid_t child = ::fork();
    if (child < 0) {
        out.stderr_text = "failed to fork guest worker";
        for (int fd : {out_pipe[0], out_pipe[1], err_pipe[0], err_pipe[1]}) if (fd >= 0) ::close(fd);
        return out;
    }
    if (child == 0) {
        ::setsid();
        ::setpgid(0, 0);
        ::dup2(out_pipe[1], STDOUT_FILENO);
        ::dup2(err_pipe[1], STDERR_FILENO);
        for (int fd : {out_pipe[0], out_pipe[1], err_pipe[0], err_pipe[1]}) ::close(fd);
        if (const int dn = ::open("/dev/null", O_RDONLY); dn >= 0) {
            ::dup2(dn, STDIN_FILENO);
            if (dn > STDERR_FILENO) ::close(dn);
        }
        if (::chroot("/newroot") != 0 || ::chdir("/workspace") != 0) {
            const char m[] = "verivm-guest-agent: chroot(/newroot) or chdir(/workspace) failed\n";
            [[maybe_unused]] auto w = ::write(STDERR_FILENO, m, sizeof(m) - 1);
            ::_exit(126);
        }
        apply_rlimit(RLIMIT_CORE, 0);
        apply_rlimit(RLIMIT_NOFILE, 1024);
        apply_rlimit(RLIMIT_FSIZE, static_cast<rlim_t>(std::max(1U, max_fsize_mb)) * 1024ULL * 1024ULL);
        apply_rlimit(RLIMIT_NPROC, static_cast<rlim_t>(std::max(16U, max_procs)));

        if (::setgid(kGuestNobodyGid) != 0 || ::setuid(kGuestNobodyUid) != 0) {
            const char m[] = "verivm-guest-agent: failed dropping guest privileges\n";
            [[maybe_unused]] auto w = ::write(STDERR_FILENO, m, sizeof(m) - 1);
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
        for (const auto& [k, v] : env) ::setenv(k.c_str(), v.c_str(), 1);
        ::execl("/bin/sh", "sh", "-c", command.c_str(), static_cast<char*>(nullptr));
        const char m[] = "verivm-guest-agent: failed to exec /bin/sh\n";
        [[maybe_unused]] auto w = ::write(STDERR_FILENO, m, sizeof(m) - 1);
        ::_exit(127);
    }

    ::close(out_pipe[1]);
    ::close(err_pipe[1]);
    set_nonblocking(out_pipe[0]);
    set_nonblocking(err_pipe[0]);
    bool out_open = true, err_open = true, child_reaped = false;
    int status = 0;
    struct rusage ru {};
    const auto deadline = start + std::chrono::milliseconds(timeout_ms);

    auto drain_fd = [&](int fd, std::string& dst, bool& trunc, bool& open_flag) {
        char buf[4096];
        for (;;) {
            const ssize_t n = ::read(fd, buf, sizeof(buf));
            if (n > 0) verivm::detail::append_capped(dst, buf, static_cast<std::size_t>(n), max_output_bytes, trunc);
            else if (n < 0 && errno == EINTR) continue;
            else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
            else { ::close(fd); open_flag = false; break; }
        }
    };

    while (out_open || err_open || !child_reaped) {
        const auto now = std::chrono::steady_clock::now();
        if (!out.timed_out && now >= deadline) {
            out.timed_out = true;
            ::kill(-child, SIGTERM);
            sleep_us(20000);
            ::kill(-child, SIGKILL);
        }
        if (!child_reaped && ::wait4(child, &status, WNOHANG, &ru) == child) child_reaped = true;

        pollfd pfds[2]{};
        nfds_t nfds = 0;
        if (out_open) pfds[nfds++] = {out_pipe[0], POLLIN, 0};
        if (err_open) pfds[nfds++] = {err_pipe[0], POLLIN, 0};
        if (nfds > 0) {
            const int wait_ms = out.timed_out ? 25
                : static_cast<int>(std::clamp<std::int64_t>(
                    std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count(), 1, 50));
            ::poll(pfds, nfds, wait_ms);
            if (out_open) drain_fd(out_pipe[0], out.stdout_text, out.stdout_truncated, out_open);
            if (err_open) drain_fd(err_pipe[0], out.stderr_text, out.stderr_truncated, err_open);
        } else if (!child_reaped && ::wait4(child, &status, 0, &ru) == child) {
            child_reaped = true;
        }
        if (out.timed_out && child_reaped && (out_open || err_open)) {
            if (out_open) { drain_fd(out_pipe[0], out.stdout_text, out.stdout_truncated, out_open); if (out_open) { ::close(out_pipe[0]); out_open = false; } }
            if (err_open) { drain_fd(err_pipe[0], out.stderr_text, out.stderr_truncated, err_open); if (err_open) { ::close(err_pipe[0]); err_open = false; } }
        }
    }

    out.duration_ms = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count());
    out.user_cpu_ms = static_cast<std::uint64_t>(ru.ru_utime.tv_sec) * 1000ULL + static_cast<std::uint64_t>(ru.ru_utime.tv_usec) / 1000ULL;
    out.sys_cpu_ms = static_cast<std::uint64_t>(ru.ru_stime.tv_sec) * 1000ULL + static_cast<std::uint64_t>(ru.ru_stime.tv_usec) / 1000ULL;
    out.max_rss_kb = static_cast<std::uint64_t>(ru.ru_maxrss);
    out.exit_code = out.timed_out ? 124 : (WIFEXITED(status) ? WEXITSTATUS(status) : (WIFSIGNALED(status) ? 128 + WTERMSIG(status) : -1));
    return out;
}

}  // namespace

int main() {
    ::mkdir("/dev", 0755); ::mkdir("/proc", 0755); ::mkdir("/sys", 0755); ::mkdir("/newroot", 0755);
    ::mount("devtmpfs", "/dev", "devtmpfs", 0, nullptr);
    ::mount("proc", "/proc", "proc", 0, nullptr);
    ::mount("sysfs", "/sys", "sysfs", 0, nullptr);

    const std::uint64_t boot_ms = read_kernel_boot_ms();
    const std::string port_path = find_virtio_port(4000, !cmdline_has_token("verivm.ws=stream"));
    if (port_path.empty() || ::mount("/dev/vda", "/newroot", "ext4", MS_RDONLY, nullptr) != 0) {
        log_err("verivm-guest-agent: missing /dev/vda or /dev/vport*", std::strerror(errno));
        shutdown_guest();
    }

    ::mkdir("/newroot/dev", 0755); ::mkdir("/newroot/proc", 0755); ::mkdir("/newroot/sys", 0755);
    ::mkdir("/newroot/tmp", 01777); ::mkdir("/newroot/workspace", 0755);
    ::mount("devtmpfs", "/newroot/dev", "devtmpfs", 0, nullptr);
    ::mount("proc", "/newroot/proc", "proc", 0, nullptr);
    ::mount("sysfs", "/newroot/sys", "sysfs", 0, nullptr);
    ::mount("tmpfs", "/newroot/tmp", "tmpfs", 0, "mode=1777");

    const verivm::detail::ScopedFd agent_fd(::open(port_path.c_str(), O_RDWR));
    if (agent_fd.fd < 0) { log_err("verivm-guest-agent: failed to open ", port_path.c_str()); shutdown_guest(); }

    struct utsname uts {};
    ::uname(&uts);
    std::string err;
    nlohmann::json job;
    if (!verivm::write_frame(agent_fd.fd, {{"type", "hello"}, {"kernel_release", uts.release},
                                           {"machine", uts.machine}, {"guest_boot_ms", boot_ms}}, 3000, err) ||
        !verivm::read_frame(agent_fd.fd, 5000, job, err)) {
        log_err("verivm-guest-agent: handshake/run_job failed: ", err.c_str());
        shutdown_guest();
    }

    const std::string command = job.value("command", "true");
    const std::uint32_t timeout_ms = job.value("timeout_ms", 15000U);
    const std::size_t max_output_bytes = job.value("max_output_bytes", 1024U * 1024U);
    const std::uint32_t max_procs = job.value("max_procs", 128U);
    const std::uint32_t max_fsize_mb = job.value("max_fsize_mb", 256U);
    const std::uint64_t ws_mb = std::max<std::uint64_t>(4ULL, job.value("workspace_mb", std::uint64_t{16}));
    if (const std::string seed_hex = job.value("seed_hex", ""); !seed_hex.empty()) seed_guest_urandom(seed_hex);

    std::map<std::string, std::string> env;
    if (job.contains("env") && job["env"].is_object()) {
        for (const auto& [k, v] : job["env"].items()) if (v.is_string()) env.emplace(k, v.get<std::string>());
    }

    std::map<std::string, FileEntry> before;
    if (job.value("workspace_mode", "block") == "stream") {
        std::uint32_t net_len = 0;
        if (!verivm::read_exact_fd(agent_fd.fd, &net_len, sizeof(net_len), 3000, err)) {
            log_err("verivm-guest-agent: failed reading workspace bundle len: ", err.c_str()); shutdown_guest();
        }
        const std::uint32_t blen = ntohl(net_len);
        if (blen > verivm::kMaxFrameBytes) { log_err("verivm-guest-agent: oversized bundle"); shutdown_guest(); }
        std::vector<std::uint8_t> bundle(blen);
        if (blen > 0 && !verivm::read_exact_fd(agent_fd.fd, bundle.data(), blen, 5000, err)) {
            log_err("verivm-guest-agent: failed reading bundle: ", err.c_str()); shutdown_guest();
        }
        char opts[96];
        std::snprintf(opts, sizeof(opts), "mode=0755,uid=65534,gid=65534,size=%lluM", static_cast<unsigned long long>(ws_mb));
        if (::mount("tmpfs", "/newroot/workspace", "tmpfs", 0, opts) != 0) {
            log_err("verivm-guest-agent: failed mounting tmpfs workspace: ", std::strerror(errno)); shutdown_guest();
        }
        ::lchown("/newroot/workspace", kGuestNobodyUid, kGuestNobodyGid);
        if (!unpack_stream_workspace(bundle, "/newroot/workspace", before, err)) {
            log_err("verivm-guest-agent: unpack workspace failed: ", err.c_str()); shutdown_guest();
        }
    } else {
        if (::mount("/dev/vdb", "/newroot/workspace", "ext4", 0, nullptr) != 0) {
            log_err("verivm-guest-agent: failed to mount /dev/vdb: ", std::strerror(errno)); shutdown_guest();
        }
        chown_workspace_tree("/newroot/workspace");
        before = snapshot_directory("/newroot/workspace");
    }

    const auto outcome = run_command_in_chroot(command, timeout_ms, max_output_bytes, max_procs, max_fsize_mb, env);
    const auto after = snapshot_directory("/newroot/workspace");
    std::vector<std::string> added, modified, deleted;
    compute_diff(before, after, added, modified, deleted);

    const nlohmann::json result = {
        {"type", "result"}, {"exit_code", outcome.exit_code}, {"timed_out", outcome.timed_out},
        {"duration_ms", outcome.duration_ms}, {"user_cpu_ms", outcome.user_cpu_ms},
        {"sys_cpu_ms", outcome.sys_cpu_ms}, {"max_rss_kb", outcome.max_rss_kb},
        {"stdout", outcome.stdout_text}, {"stderr", outcome.stderr_text},
        {"stdout_truncated", outcome.stdout_truncated}, {"stderr_truncated", outcome.stderr_truncated},
        {"added", added}, {"modified", modified}, {"deleted", deleted},
    };
    if (verivm::write_frame(agent_fd.fd, result, 3000, err)) {
        nlohmann::json ack;
        verivm::read_frame(agent_fd.fd, 2000, ack, err);
    } else {
        log_err("verivm-guest-agent: write result failed: ", err.c_str());
    }

    ::umount("/newroot/workspace"); ::umount("/newroot/tmp"); ::umount("/newroot/sys");
    ::umount("/newroot/proc"); ::umount("/newroot/dev"); ::umount("/newroot");
    shutdown_guest();
}
