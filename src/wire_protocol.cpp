#include "verivm/wire_protocol.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <poll.h>
#include <unistd.h>

namespace verivm {

namespace {

std::int64_t remaining_ms(std::chrono::steady_clock::time_point deadline) {
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) {
        return 0;
    }
    return std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
}

bool wait_for_fd(int fd, short events, std::int64_t timeout_ms, std::string& err) {
    struct pollfd pfd {};
    pfd.fd = fd;
    pfd.events = events;

    const int rc = ::poll(&pfd, 1, static_cast<int>(timeout_ms));
    if (rc < 0) {
        if (errno == EINTR) {
            return true;
        }
        err = std::string("poll failed: ") + std::strerror(errno);
        return false;
    }
    if (rc == 0) {
        err = "timed out waiting on channel";
        return false;
    }
    if ((pfd.revents & (POLLERR | POLLNVAL)) != 0) {
        err = "channel error or closed descriptor";
        return false;
    }
    // Only treat POLLHUP as EOF once no unread bytes remain on the socket.
    if ((events & POLLIN) != 0 && (pfd.revents & POLLHUP) != 0 && (pfd.revents & POLLIN) == 0) {
        err = "peer closed channel";
        return false;
    }
    return true;
}

}  // namespace

bool write_all_fd(int fd, const void* data, std::size_t size, std::uint32_t timeout_ms, std::string& err) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    const auto* ptr = static_cast<const std::uint8_t*>(data);
    std::size_t offset = 0;

    while (offset < size) {
        const ssize_t n = ::write(fd, ptr + offset, size - offset);
        if (n > 0) {
            offset += static_cast<std::size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            const auto rem = remaining_ms(deadline);
            if (rem <= 0) {
                err = "timed out writing to channel";
                return false;
            }
            if (!wait_for_fd(fd, POLLOUT, rem, err)) {
                return false;
            }
            continue;
        }
        err = std::string("write failed: ") + std::strerror(errno);
        return false;
    }
    return true;
}

bool read_exact_fd(int fd, void* data, std::size_t size, std::uint32_t timeout_ms, std::string& err) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    auto* ptr = static_cast<std::uint8_t*>(data);
    std::size_t offset = 0;

    while (offset < size) {
        const auto rem = remaining_ms(deadline);
        if (rem <= 0) {
            err = "timed out reading from channel";
            return false;
        }
        if (!wait_for_fd(fd, POLLIN, rem, err)) {
            return false;
        }
        const ssize_t n = ::read(fd, ptr + offset, size - offset);
        if (n > 0) {
            offset += static_cast<std::size_t>(n);
            continue;
        }
        if (n == 0) {
            err = "unexpected EOF reading frame";
            return false;
        }
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
            continue;
        }
        err = std::string("read failed: ") + std::strerror(errno);
        return false;
    }
    return true;
}

bool write_frame(int fd, const nlohmann::json& payload, std::uint32_t timeout_ms, std::string& err) {
    const std::string body = payload.dump();
    if (body.size() > kMaxFrameBytes) {
        err = "frame exceeds kMaxFrameBytes";
        return false;
    }
    const std::uint32_t net_len = htonl(static_cast<std::uint32_t>(body.size()));
    if (!write_all_fd(fd, &net_len, sizeof(net_len), timeout_ms, err)) {
        return false;
    }
    if (!body.empty() && !write_all_fd(fd, body.data(), body.size(), timeout_ms, err)) {
        return false;
    }
    return true;
}

bool read_frame(int fd, std::uint32_t timeout_ms, nlohmann::json& out, std::string& err) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    std::uint32_t net_len = 0;
    if (!read_exact_fd(fd, &net_len, sizeof(net_len), timeout_ms, err)) {
        return false;
    }
    const std::uint32_t len = ntohl(net_len);
    if (len > kMaxFrameBytes) {
        err = "incoming frame exceeds kMaxFrameBytes";
        return false;
    }
    std::string body(len, '\0');
    if (len > 0) {
        const auto rem = static_cast<std::uint32_t>(std::max<std::int64_t>(1, remaining_ms(deadline)));
        if (!read_exact_fd(fd, body.data(), len, rem, err)) {
            return false;
        }
    }
    auto parsed = nlohmann::json::parse(body, nullptr, false);
    if (parsed.is_discarded()) {
        err = "invalid JSON payload in wire frame";
        return false;
    }
    out = std::move(parsed);
    return true;
}

}  // namespace verivm
