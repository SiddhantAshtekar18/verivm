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

TEST(WorkspacePackerTest, PacksStreamBundleWithoutTempDiskAndAppliesPatchSafely) {
    const fs::path base = fs::temp_directory_path() / "verivm-test-stream-ws";
    fs::remove_all(base);
    const fs::path src = base / "repo";
    fs::create_directories(src / "sub");
    fs::create_directories(src / ".git");
    {
        std::ofstream(src / "calc.py") << "def add(a, b):\n    return a - b\n";
        std::ofstream(src / "sub" / "helper.py") << "X = 1\n";
        std::ofstream(src / ".git" / "config") << "ignored\n";
    }
    std::error_code ec;
    fs::create_symlink("/etc/passwd", src / "bad_link", ec);

    verivm::RunConfig cfg;
    cfg.workspace_path = src.string();

    {
        verivm::PreparedWorkspace ws;
        std::string err;
        ASSERT_TRUE(verivm::prepare_workspace_auto(cfg, ws, err)) << err;
        EXPECT_TRUE(ws.streamed);
        EXPECT_TRUE(ws.disk_image_path.empty());
        EXPECT_TRUE(ws.temp_dir.empty());
        EXPECT_EQ(ws.staged_files, 2U);
        EXPECT_GT(ws.stream_bundle.size(), 12U);
    }

    const fs::path good_patch = base / "fix.patch";
    {
        std::ofstream(good_patch) << "--- a/calc.py\n"
                                  << "+++ b/calc.py\n"
                                  << "@@ -1,2 +1,2 @@\n"
                                  << " def add(a, b):\n"
                                  << "-    return a - b\n"
                                  << "+    return a + b\n";
    }
    cfg.patch_path = good_patch.string();
    {
        verivm::PreparedWorkspace ws;
        std::string err;
        ASSERT_TRUE(verivm::prepare_workspace_auto(cfg, ws, err)) << err;
        EXPECT_TRUE(ws.streamed);
        const std::string blob(ws.stream_bundle.begin(), ws.stream_bundle.end());
        EXPECT_NE(blob.find("return a + b"), std::string::npos);
    }

    fs::remove_all(base);
}

TEST(WorkspacePackerTest, AppliesPatchInStagingAndRejectsPathTraversal) {
    const fs::path base = fs::temp_directory_path() / "verivm-test-patch";
    fs::remove_all(base);
    const fs::path src = base / "src";
    fs::create_directories(src);
    {
        std::ofstream(src / "calc.py") << "def add(a, b):\n    return a - b\n";
    }

    const fs::path good_patch = base / "fix.patch";
    {
        std::ofstream(good_patch) << "--- a/calc.py\n"
                                  << "+++ b/calc.py\n"
                                  << "@@ -1,2 +1,2 @@\n"
                                  << " def add(a, b):\n"
                                  << "-    return a - b\n"
                                  << "+    return a + b\n";
    }

    verivm::RunConfig cfg;
    cfg.workspace_path = src.string();
    cfg.patch_path = good_patch.string();
    cfg.workspace_size_mb = 8;

    {
        verivm::PreparedWorkspace ws;
        std::string err;
        ASSERT_TRUE(verivm::prepare_workspace_disk(cfg, ws, err)) << err;
        EXPECT_TRUE(fs::exists(ws.disk_image_path));
    }

    // Source file on host must stay untouched.
    std::ifstream in(src / "calc.py");
    std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    EXPECT_NE(content.find("return a - b"), std::string::npos);

    const fs::path bad_patch = base / "evil.patch";
    {
        std::ofstream(bad_patch) << "--- a/../../escape.txt\n"
                                 << "+++ b/../../escape.txt\n"
                                 << "@@ -0,0 +1 @@\n"
                                 << "+pwned\n";
    }
    cfg.patch_path = bad_patch.string();
    {
        verivm::PreparedWorkspace ws;
        std::string err;
        EXPECT_FALSE(verivm::prepare_workspace_disk(cfg, ws, err));
        EXPECT_NE(err.find("git apply failed"), std::string::npos);
    }

    fs::remove_all(base);
}

}  // namespace
