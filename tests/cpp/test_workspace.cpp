#include "verivm/workspace.hpp"

#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>

namespace fs = std::filesystem;

namespace {

TEST(WorkspaceFilterTest, IgnoresConfiguredSegments) {
    const std::vector<std::string> patterns = {".git", "__pycache__", "build"};
    EXPECT_TRUE(verivm::should_ignore_relative_path(".git/config", patterns));
    EXPECT_TRUE(verivm::should_ignore_relative_path("pkg/__pycache__/a.pyc", patterns));
    EXPECT_TRUE(verivm::should_ignore_relative_path("build/verivm", patterns));
    EXPECT_FALSE(verivm::should_ignore_relative_path("src/main.cpp", patterns));
}

TEST(WorkspacePackerTest, PacksFilesSkipsSymlinksAndCleansUp) {
    const fs::path temp_src = fs::temp_directory_path() / "verivm-test-ws-src";
    fs::remove_all(temp_src);
    fs::create_directories(temp_src / "sub");
    fs::create_directories(temp_src / ".git");

    {
        std::ofstream(temp_src / "app.py") << "print('ok')\n";
        std::ofstream(temp_src / "sub" / "test_app.py") << "assert True\n";
        std::ofstream(temp_src / ".git" / "config") << "ignored\n";
    }
    std::error_code ec;
    fs::create_symlink("/etc/hostname", temp_src / "escape_link", ec);

    verivm::RunConfig cfg;
    cfg.workspace_path = temp_src.string();
    cfg.workspace_size_mb = 8;

    fs::path temp_dir_recorded;
    {
        verivm::PreparedWorkspace ws;
        std::string err;
        ASSERT_TRUE(verivm::prepare_workspace_disk(cfg, ws, err)) << err;
        EXPECT_EQ(ws.staged_files, 2U);
        EXPECT_TRUE(fs::exists(ws.disk_image_path));
        EXPECT_GT(fs::file_size(ws.disk_image_path), 1024U * 1024U);
        temp_dir_recorded = ws.temp_dir;
    }

    EXPECT_FALSE(fs::exists(temp_dir_recorded));
    fs::remove_all(temp_src);
}

}  // namespace
