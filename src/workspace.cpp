#include "verivm/workspace.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;

namespace verivm {

PreparedWorkspace::~PreparedWorkspace() {
    if (!temp_dir.empty()) {
        std::error_code ec;
        fs::remove_all(temp_dir, ec);
    }
}

PreparedWorkspace::PreparedWorkspace(PreparedWorkspace&& other) noexcept
    : temp_dir(std::move(other.temp_dir)),
      disk_image_path(std::move(other.disk_image_path)),
      staged_bytes(other.staged_bytes),
      staged_files(other.staged_files) {
    other.temp_dir.clear();
    other.disk_image_path.clear();
}

PreparedWorkspace& PreparedWorkspace::operator=(PreparedWorkspace&& other) noexcept {
    if (this != &other) {
        if (!temp_dir.empty()) {
            std::error_code ec;
            fs::remove_all(temp_dir, ec);
        }
        temp_dir = std::move(other.temp_dir);
        disk_image_path = std::move(other.disk_image_path);
        staged_bytes = other.staged_bytes;
        staged_files = other.staged_files;
        other.temp_dir.clear();
        other.disk_image_path.clear();
    }
    return *this;
}

bool should_ignore_relative_path(const std::string& rel_path,
                                 const std::vector<std::string>& patterns) {
    fs::path p(rel_path);
    for (const auto& part : p) {
        const std::string seg = part.string();
        for (const auto& pat : patterns) {
            if (!pat.empty() && seg == pat) {
                return true;
            }
        }
    }
    return false;
}

bool apply_patch_to_stage(const fs::path& stage,
                          const std::string& patch_path,
                          std::string& err) {
    std::error_code ec;
    const fs::path abs_patch = fs::weakly_canonical(patch_path, ec);
    if (ec || !fs::is_regular_file(abs_patch, ec)) {
        err = "patch file not found: " + patch_path;
        return false;
    }

    int err_pipe[2] = {-1, -1};
    if (::pipe(err_pipe) != 0) {
        err = std::string("failed to create pipe for git apply: ") + std::strerror(errno);
        return false;
    }

    const pid_t pid = ::fork();
    if (pid < 0) {
        ::close(err_pipe[0]);
        ::close(err_pipe[1]);
        err = std::string("failed to fork git apply: ") + std::strerror(errno);
        return false;
    }

    if (pid == 0) {
        ::dup2(err_pipe[1], STDOUT_FILENO);
        ::dup2(err_pipe[1], STDERR_FILENO);
        ::close(err_pipe[0]);
        ::close(err_pipe[1]);

        if (::chdir(stage.c_str()) != 0) {
            ::_exit(126);
        }
        // Keep git apply strictly confined to the non-git staging directory.
        const std::string ceiling = stage.parent_path().string();
        ::setenv("GIT_CEILING_DIRECTORIES", ceiling.c_str(), 1);

        const char* argv[] = {
            "git",
            "apply",
            "--whitespace=nowarn",
            abs_patch.c_str(),
            nullptr,
        };
        ::execvp("git", const_cast<char* const*>(argv));
        ::_exit(127);
    }

    ::close(err_pipe[1]);
    std::string output;
    char buf[1024];
    for (;;) {
        const ssize_t n = ::read(err_pipe[0], buf, sizeof(buf));
        if (n > 0) {
            output.append(buf, static_cast<std::size_t>(n));
        } else if (n == 0 || errno != EINTR) {
            break;
        }
    }
    ::close(err_pipe[0]);

    int status = 0;
    if (::waitpid(pid, &status, 0) < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        while (!output.empty() && (output.back() == '\n' || output.back() == '\r')) {
            output.pop_back();
        }
        err = output.empty() ? "git apply failed" : ("git apply failed: " + output);
        return false;
    }
    return true;
}

bool prepare_workspace_disk(const RunConfig& config,
                            PreparedWorkspace& out,
                            std::string& err) {
    std::error_code ec;
    const fs::path src = fs::weakly_canonical(config.workspace_path, ec);
    if (ec || !fs::exists(src, ec) || !fs::is_directory(src, ec)) {
        err = "workspace path does not exist or is not a directory: " + config.workspace_path;
        return false;
    }

    const fs::path base_tmp = fs::temp_directory_path(ec);
    std::string tmpl = (base_tmp / "verivm-ws-XXXXXX").string();
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back('\0');
    char* created = ::mkdtemp(buf.data());
    if (!created) {
        err = std::string("failed to create temp workspace staging dir: ") + std::strerror(errno);
        return false;
    }

    out.temp_dir = created;
    const fs::path stage = fs::path(out.temp_dir) / "stage";
    fs::create_directories(stage, ec);
    if (ec) {
        err = "failed to create staging directory: " + ec.message();
        return false;
    }

    for (fs::recursive_directory_iterator it(src, fs::directory_options::skip_permission_denied, ec), end;
         it != end;
         it.increment(ec)) {
        if (ec) {
            ec.clear();
            continue;
        }
        const fs::path rel = fs::relative(it->path(), src, ec);
        if (ec || rel.empty() || rel == ".") {
            continue;
        }
        const std::string rel_str = rel.generic_string();
        if (should_ignore_relative_path(rel_str, config.ignore_patterns)) {
            if (it->is_directory(ec)) {
                it.disable_recursion_pending();
            }
            continue;
        }

        // Never follow symlinks during staging so host files outside the workspace cannot leak into the image.
        if (it->is_symlink(ec)) {
            continue;
        }

        const fs::path dst = stage / rel;
        if (it->is_directory(ec)) {
            fs::create_directories(dst, ec);
        } else if (it->is_regular_file(ec)) {
            fs::create_directories(dst.parent_path(), ec);
            fs::copy_file(it->path(), dst, fs::copy_options::overwrite_existing, ec);
            if (!ec) {
                out.staged_bytes += it->file_size(ec);
                ++out.staged_files;
            }
        }
    }

    if (!config.patch_path.empty()) {
        if (!apply_patch_to_stage(stage, config.patch_path, err)) {
            return false;
        }
        out.staged_bytes = 0;
        out.staged_files = 0;
        for (fs::recursive_directory_iterator it(stage, fs::directory_options::skip_permission_denied, ec), end;
             it != end;
             it.increment(ec)) {
            if (!ec && it->is_regular_file(ec)) {
                out.staged_bytes += it->file_size(ec);
                ++out.staged_files;
            }
        }
    }

    const std::uint64_t required_mb = std::max<std::uint64_t>(
        config.workspace_size_mb,
        (out.staged_bytes / (1024ULL * 1024ULL)) * 2ULL + 12ULL);

    out.disk_image_path = (fs::path(out.temp_dir) / "workspace.ext4").string();
    const std::string size_arg = std::to_string(required_mb) + "M";

    const pid_t pid = ::fork();
    if (pid < 0) {
        err = std::string("failed to fork mkfs.ext4: ") + std::strerror(errno);
        return false;
    }
    if (pid == 0) {
        const int devnull = ::open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            ::dup2(devnull, STDOUT_FILENO);
            if (devnull > STDERR_FILENO) {
                ::close(devnull);
            }
        }
        // Ephemeral single-run workspaces never need crash recovery journals or root-reserved blocks.
        const char* argv[] = {
            "mkfs.ext4",
            "-O",
            "^has_journal",
            "-m",
            "0",
            "-d",
            stage.c_str(),
            "-L",
            "verivm-ws",
            "-q",
            "-F",
            out.disk_image_path.c_str(),
            size_arg.c_str(),
            nullptr,
        };
        ::execvp("mkfs.ext4", const_cast<char* const*>(argv));
        ::_exit(127);
    }

    int status = 0;
    if (::waitpid(pid, &status, 0) < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        err = "mkfs.ext4 failed creating workspace image";
        return false;
    }

    return true;
}

}  // namespace verivm
