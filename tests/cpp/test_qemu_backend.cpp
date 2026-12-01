#include "verivm/qemu_backend.hpp"

#include <chrono>
#include <gtest/gtest.h>

namespace {

TEST(QemuBackendTest, ReportsNameAndFailsFastOnMissingBinary) {
    verivm::QemuMicrovmBackend backend;
    EXPECT_EQ(backend.name(), "qemu-microvm-kvm");

    verivm::RunConfig cfg;
    cfg.qemu_binary = "/nonexistent/qemu-system-x86_64";
    cfg.boot_timeout_ms = 5000;
    cfg.kernel_path = "/nonexistent/vmlinuz";
    cfg.initrd_path = "/nonexistent/initrd.img";
    cfg.rootfs_path = "/nonexistent/rootfs.ext4";

    const auto start = std::chrono::steady_clock::now();
    const auto res = backend.execute(cfg, "/nonexistent/ws.ext4");
    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - start).count();

    EXPECT_FALSE(res.vm_started);
    EXPECT_FALSE(res.internal_error.empty());
    // Should detect immediate exec exit rather than waiting for the 5s boot timeout.
    EXPECT_LT(elapsed_ms, 1500);
}

}  // namespace
