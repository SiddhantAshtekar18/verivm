#pragma once

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <string>
#include <string_view>
#include <unistd.h>
#include <vector>

#ifndef VERIVM_GUEST_AGENT
#include <fcntl.h>
#include <filesystem>
#include <sys/socket.h>
#include <sys/un.h>
#endif

namespace verivm::detail {

struct ScopedFd {
    int fd = -1;
    ~ScopedFd() { reset(); }
    ScopedFd() = default;
    explicit ScopedFd(int f) : fd(f) {}
    ScopedFd(const ScopedFd&) = delete;
    ScopedFd& operator=(const ScopedFd&) = delete;
    ScopedFd(ScopedFd&& o) noexcept : fd(o.fd) { o.fd = -1; }
    ScopedFd& operator=(ScopedFd&& o) noexcept {
        if (this != &o) {
            reset();
            fd = o.fd;
            o.fd = -1;
        }
        return *this;
    }
    void reset(int next = -1) noexcept {
        if (fd >= 0) ::close(fd);
        fd = next;
    }
};

inline void append_capped(std::string& dst,
                          const void* data,
                          std::size_t n,
                          std::size_t cap,
                          bool& truncated) {
    if (dst.size() >= cap) {
        truncated = true;
        return;
    }
    const std::size_t take = std::min(n, cap - dst.size());
    dst.append(static_cast<const char*>(data), take);
    if (take < n) truncated = true;
}

inline constexpr std::uint64_t kFnvOffsetBasis = 14695981039346656037ULL;
inline void fnv1a_update(std::uint64_t& h, const void* data, std::size_t n) noexcept {
    const auto* p = static_cast<const std::uint8_t*>(data);
    for (std::size_t i = 0; i < n; ++i) {
        h ^= p[i];
        h *= 1099511628211ULL;
    }
}

#ifndef VERIVM_GUEST_AGENT

struct ScopedTempDir {
    std::filesystem::path path;
    ~ScopedTempDir() {
        if (!path.empty()) {
            std::error_code ec;
            std::filesystem::remove_all(path, ec);
        }
    }
};

inline bool make_temp_dir(const char* prefix, std::filesystem::path& out_dir, std::string& err) {
    std::error_code ec;
    std::string tmpl = (std::filesystem::temp_directory_path(ec) / prefix).string();
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back('\0');
    char* created = ::mkdtemp(buf.data());
    if (!created) {
        err = std::string("failed to create temp dir: ") + std::strerror(errno);
        return false;
    }
    out_dir = created;
    return true;
}

inline bool parse_u32_arg(const char* flag,
                          const std::string& val,
                          std::uint32_t min_val,
                          std::uint32_t& out,
                          std::string& err) {
    if (val.empty()) {
        err = std::string("invalid value for ") + flag + ": " + val;
        return false;
    }
    char* end = nullptr;
    errno = 0;
    const unsigned long parsed = std::strtoul(val.c_str(), &end, 10);
    if (errno != 0 || end != val.c_str() + val.size() || parsed < min_val ||
        parsed > std::numeric_limits<std::uint32_t>::max()) {
        err = std::string("invalid integer for ") + flag + ": " + val;
        return false;
    }
    out = static_cast<std::uint32_t>(parsed);
    return true;
}

inline bool init_sockaddr_un(const std::string& sock_path, struct sockaddr_un& addr, std::string& err) {
    if (sock_path.empty() || sock_path.size() >= sizeof(addr.sun_path)) {
        err = "invalid or overlong unix socket path";
        return false;
    }
    std::memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, sock_path.c_str(), sock_path.size() + 1);
    return true;
}

inline int connect_unix_socket(const std::string& sock_path, std::string& err) {
    struct sockaddr_un addr {};
    if (!init_sockaddr_un(sock_path, addr, err)) return -1;
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        err = std::string("socket failed: ") + std::strerror(errno);
        return -1;
    }
    if (::connect(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
        err = std::string("connect ") + sock_path + " failed: " + std::strerror(errno);
        ::close(fd);
        return -1;
    }
    return fd;
}

inline int bind_listen_unix_socket(const std::string& sock_path, int backlog, std::string& err) {
    struct sockaddr_un addr {};
    if (!init_sockaddr_un(sock_path, addr, err)) return -1;
    ::unlink(sock_path.c_str());
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        err = std::string("socket failed: ") + std::strerror(errno);
        return -1;
    }
    if (::bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0 ||
        ::listen(fd, backlog) != 0) {
        err = std::string("bind/listen ") + sock_path + " failed: " + std::strerror(errno);
        ::close(fd);
        return -1;
    }
    return fd;
}

#endif  // !VERIVM_GUEST_AGENT

}  // namespace verivm::detail
