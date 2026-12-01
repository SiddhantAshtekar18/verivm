#include "verivm/assets.hpp"

#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>

namespace fs = std::filesystem;

namespace {

TEST(AssetsTest, ResolvesFromSearchDirsInPriorityOrder) {
    const fs::path base = fs::temp_directory_path() / "verivm-assets-test";
    fs::remove_all(base);
    const fs::path dir1 = base / "first";
    const fs::path dir2 = base / "second";
    fs::create_directories(dir1);
    fs::create_directories(dir2);

    std::ofstream(dir1 / "vmlinuz") << "k";
    std::ofstream(dir1 / "initrd.img") << "i1";
    std::ofstream(dir2 / "initrd.img") << "i2";
    std::ofstream(dir2 / "rootfs.ext4") << "r2";

    verivm::GuestAssets overrides;
    overrides.kernel_path = (dir1 / "vmlinuz").string();

    verivm::GuestAssets resolved;
    std::string err;
    ASSERT_TRUE(verivm::resolve_guest_assets(overrides, {dir1, dir2}, resolved, err)) << err;
    EXPECT_EQ(resolved.initrd_path, (dir1 / "initrd.img").string());
    EXPECT_EQ(resolved.rootfs_path, (dir2 / "rootfs.ext4").string());

    fs::remove_all(base);
}

TEST(AssetsTest, FailsClearlyWhenAssetsMissing) {
    const fs::path empty_dir = fs::temp_directory_path() / "verivm-assets-empty";
    fs::remove_all(empty_dir);
    fs::create_directories(empty_dir);

    verivm::GuestAssets overrides;
    overrides.kernel_path = "/dev/null";

    verivm::GuestAssets resolved;
    std::string err;
    EXPECT_FALSE(verivm::resolve_guest_assets(overrides, {empty_dir}, resolved, err));
    EXPECT_NE(err.find("initrd.img"), std::string::npos);

    fs::remove_all(empty_dir);
}

}  // namespace
