#include "verivm/types.hpp"
#include "verivm/wire_protocol.hpp"

#include <arpa/inet.h>
#include <gtest/gtest.h>
#include <sys/socket.h>
#include <unistd.h>

namespace {

TEST(WireProtocolTest, RoundTripJsonMessage) {
    int fds[2] = {-1, -1};
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);

    const nlohmann::json msg = {
        {"type", "run_job"},
        {"command", "python3 -m unittest"},
        {"timeout_ms", 5000},
        {"env", {{"FOO", "bar"}}},
    };

    std::string err;
    ASSERT_TRUE(verivm::write_frame(fds[0], msg, 1000, err)) << err;
    nlohmann::json received;
    ASSERT_TRUE(verivm::read_frame(fds[1], 1000, received, err)) << err;
    EXPECT_EQ(received, msg);

    ::close(fds[0]);
    ::close(fds[1]);
}

TEST(WireProtocolTest, RejectsOversizedFrameHeader) {
    int fds[2] = {-1, -1};
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);

    const std::uint32_t bad_len = htonl(verivm::kMaxFrameBytes + 1024U);
    std::string err;
    ASSERT_TRUE(verivm::write_all_fd(fds[0], &bad_len, sizeof(bad_len), 1000, err)) << err;

    nlohmann::json out;
    EXPECT_FALSE(verivm::read_frame(fds[1], 1000, out, err));
    EXPECT_NE(err.find("kMaxFrameBytes"), std::string::npos);

    ::close(fds[0]);
    ::close(fds[1]);
}

TEST(WireProtocolTest, TimesOutOnSilentPeer) {
    int fds[2] = {-1, -1};
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);

    nlohmann::json out;
    std::string err;
    EXPECT_FALSE(verivm::read_frame(fds[1], 30, out, err));
    EXPECT_NE(err.find("timed out"), std::string::npos);

    ::close(fds[0]);
    ::close(fds[1]);
}

}  // namespace
