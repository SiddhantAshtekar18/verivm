#include "verivm/workspace.hpp"
#include "sys_util.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <string_view>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>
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
    : temp_dir(std::exchange(other.temp_dir, {})),
      disk_image_path(std::exchange(other.disk_image_path, {})),
      streamed(std::exchange(other.streamed, false)),
      stream_bundle(std::move(other.stream_bundle)),
      staged_bytes(other.staged_bytes),
      staged_files(other.staged_files) {}

PreparedWorkspace& PreparedWorkspace::operator=(PreparedWorkspace&& other) noexcept {
    if (this != &other) {
        if (!temp_dir.empty()) {
            std::error_code ec;
            fs::remove_all(temp_dir, ec);
        }
        temp_dir = std::exchange(other.temp_dir, {});
        disk_image_path = std::exchange(other.disk_image_path, {});
        streamed = std::exchange(other.streamed, false);
        stream_bundle = std::move(other.stream_bundle);
        staged_bytes = other.staged_bytes;
        staged_files = other.staged_files;
    }
    return *this;
}

bool should_ignore_relative_path(const std::string& rel_path,
                                 const std::vector<std::string>& patterns) {
    std::string_view sv(rel_path);
    while (!sv.empty()) {
        const auto slash = sv.find('/');
        const std::string_view seg = (slash == std::string_view::npos) ? sv : sv.substr(0, slash);
        for (const auto& pat : patterns) {
            if (!pat.empty() && seg == pat) return true;
        }
        if (slash == std::string_view::npos) break;
        sv.remove_prefix(slash + 1);
    }
    return false;
}

namespace {

constexpr std::uint32_t kWsBundleMagic = 0x564D5753U;  // "VMWS"
constexpr std::uint64_t kMaxStreamRawBytes = 12ULL * 1024ULL * 1024ULL;
constexpr std::size_t kMaxStreamFiles = 4000;

void append_le16(std::vector<std::uint8_t>& out, std::uint16_t v) {
    out.push_back(static_cast<std::uint8_t>(v & 0xFFU));
    out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFFU));
}

void append_le32(std::vector<std::uint8_t>& out, std::uint32_t v) {
    out.push_back(static_cast<std::uint8_t>(v & 0xFFU));
    out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFFU));
    out.push_back(static_cast<std::uint8_t>((v >> 16) & 0xFFU));
    out.push_back(static_cast<std::uint8_t>((v >> 24) & 0xFFU));
}

bool canonical_workspace_dir(const std::string& workspace_path, fs::path& out, std::string& err) {
    std::error_code ec;
    out = fs::weakly_canonical(workspace_path, ec);
    if (ec || !fs::exists(out, ec) || !fs::is_directory(out, ec)) {
        err = "workspace path does not exist or is not a directory: " + workspace_path;
        return false;
    }
    return true;
}

bool apply_patch_to_stage(const fs::path& stage, const std::string& patch_path, std::string& err) {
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
        if (::chdir(stage.c_str()) != 0) ::_exit(126);
        const std::string ceiling = stage.parent_path().string();
        ::setenv("GIT_CEILING_DIRECTORIES", ceiling.c_str(), 1);
        const char* argv[] = {"git", "apply", "--whitespace=nowarn", abs_patch.c_str(), nullptr};
        ::execvp("git", const_cast<char* const*>(argv));
        ::_exit(127);
    }

    ::close(err_pipe[1]);
    std::string output;
    char buf[1024];
    for (;;) {
        const ssize_t n = ::read(err_pipe[0], buf, sizeof(buf));
        if (n > 0) output.append(buf, static_cast<std::size_t>(n));
        else if (n == 0 || errno != EINTR) break;
    }
    ::close(err_pipe[0]);

    int status = 0;
    if (::waitpid(pid, &status, 0) < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        while (!output.empty() && (output.back() == '\n' || output.back() == '\r')) output.pop_back();
        err = output.empty() ? "git apply failed" : ("git apply failed: " + output);
        return false;
    }
    return true;
}

bool stage_filtered_tree(const fs::path& src,
                         const fs::path& stage,
                         const RunConfig& config,
                         std::uint64_t byte_cap,
                         std::size_t file_cap,
                         std::uint64_t& staged_bytes,
                         std::size_t& staged_files,
                         bool& hit_cap,
                         std::string& err) {
    hit_cap = false;
    staged_bytes = 0;
    staged_files = 0;
    std::error_code ec;
    fs::create_directories(stage, ec);
    if (ec) {
        err = "failed to create staging directory: " + ec.message();
        return false;
    }

    for (fs::recursive_directory_iterator it(src, fs::directory_options::skip_permission_denied, ec), end;
         it != end;
         it.increment(ec)) {
        if (ec) { ec.clear(); continue; }
        const fs::path rel = fs::relative(it->path(), src, ec);
        if (ec || rel.empty() || rel == ".") continue;
        const std::string rel_str = rel.generic_string();
        if (should_ignore_relative_path(rel_str, config.ignore_patterns)) {
            if (it->is_directory(ec)) it.disable_recursion_pending();
            continue;
        }
        // Never follow symlinks during staging so host files outside the workspace cannot leak into the image.
        if (it->is_symlink(ec)) continue;

        const fs::path dst = stage / rel;
        if (it->is_directory(ec)) {
            fs::create_directories(dst, ec);
        } else if (it->is_regular_file(ec)) {
            const std::uint64_t sz = it->file_size(ec);
            if (!ec && (staged_bytes + sz > byte_cap || staged_files >= file_cap)) {
                hit_cap = true;
                return false;
            }
            fs::create_directories(dst.parent_path(), ec);
            fs::copy_file(it->path(), dst, fs::copy_options::overwrite_existing, ec);
            if (!ec) {
                staged_bytes += sz;
                ++staged_files;
            }
        }
    }

    if (!config.patch_path.empty()) {
        if (!apply_patch_to_stage(stage, config.patch_path, err)) return false;
        staged_bytes = 0;
        staged_files = 0;
        for (fs::recursive_directory_iterator it(stage, fs::directory_options::skip_permission_denied, ec), end;
             it != end;
             it.increment(ec)) {
            if (!ec && it->is_regular_file(ec)) {
                staged_bytes += it->file_size(ec);
                ++staged_files;
            }
        }
    }
    return true;
}

bool pack_directory_to_bundle(const fs::path& src,
                              const std::vector<std::string>& ignore_patterns,
                              bool apply_ignore,
                              PreparedWorkspace& out,
                              bool& too_large) {
    too_large = false;
    struct FileRec {
        std::string rel;
        std::uint32_t mode;
        fs::path abs;
        std::uint64_t size;
    };
    std::vector<std::string> dirs;
    std::vector<FileRec> files;
    std::error_code ec;

    for (fs::recursive_directory_iterator it(src, fs::directory_options::skip_permission_denied, ec), end;
         it != end;
         it.increment(ec)) {
        if (ec) { ec.clear(); continue; }
        const fs::path rel = fs::relative(it->path(), src, ec);
        if (ec || rel.empty() || rel == ".") continue;
        const std::string rel_str = rel.generic_string();
        if (apply_ignore && should_ignore_relative_path(rel_str, ignore_patterns)) {
            if (it->is_directory(ec)) it.disable_recursion_pending();
            continue;
        }
        if (it->is_symlink(ec)) continue;
        if (rel_str.size() > 4096) { too_large = true; return false; }

        if (it->is_directory(ec)) {
            dirs.push_back(rel_str);
            if (dirs.size() > kMaxStreamFiles) { too_large = true; return false; }
        } else if (it->is_regular_file(ec)) {
            const std::uint64_t sz = it->file_size(ec);
            if (ec || out.staged_bytes + sz > kMaxStreamRawBytes || files.size() >= kMaxStreamFiles) {
                too_large = true;
                return false;
            }
            struct stat st {};
            const std::uint32_t mode = (::lstat(it->path().c_str(), &st) == 0)
                                         ? static_cast<std::uint32_t>(st.st_mode & 0777U)
                                         : 0644U;
            out.staged_bytes += sz;
            ++out.staged_files;
            files.push_back({rel_str, mode, it->path(), sz});
        }
    }

    std::sort(dirs.begin(), dirs.end());
    out.stream_bundle.clear();
    out.stream_bundle.reserve(12 + out.staged_bytes + dirs.size() * 32 + files.size() * 48);
    append_le32(out.stream_bundle, kWsBundleMagic);
    append_le32(out.stream_bundle, static_cast<std::uint32_t>(dirs.size()));
    append_le32(out.stream_bundle, static_cast<std::uint32_t>(files.size()));

    for (const auto& d : dirs) {
        append_le16(out.stream_bundle, static_cast<std::uint16_t>(d.size()));
        out.stream_bundle.insert(out.stream_bundle.end(), d.begin(), d.end());
    }

    for (const auto& f : files) {
        append_le16(out.stream_bundle, static_cast<std::uint16_t>(f.rel.size()));
        append_le32(out.stream_bundle, f.mode);
        append_le32(out.stream_bundle, static_cast<std::uint32_t>(f.size));
        out.stream_bundle.insert(out.stream_bundle.end(), f.rel.begin(), f.rel.end());
        if (f.size > 0) {
            const detail::ScopedFd fd(::open(f.abs.c_str(), O_RDONLY | O_CLOEXEC));
            if (fd.fd < 0) return false;
            const std::size_t cur = out.stream_bundle.size();
            out.stream_bundle.resize(cur + f.size);
            std::size_t off = 0;
            while (off < f.size) {
                const ssize_t r = ::read(fd.fd, out.stream_bundle.data() + cur + off, f.size - off);
                if (r > 0) off += static_cast<std::size_t>(r);
                else if (r < 0 && errno == EINTR) continue;
                else return false;
            }
        }
    }

    if (out.stream_bundle.size() > 14ULL * 1024ULL * 1024ULL) {
        too_large = true;
        out.stream_bundle.clear();
        return false;
    }
    out.streamed = true;
    return true;
}

}  // namespace

bool prepare_workspace_disk(const RunConfig& config, PreparedWorkspace& out, std::string& err) {
    fs::path src;
    if (!canonical_workspace_dir(config.workspace_path, src, err)) return false;

    fs::path tmp_dir;
    if (!detail::make_temp_dir("verivm-ws-XXXXXX", tmp_dir, err)) return false;
    out.temp_dir = tmp_dir.string();

    const fs::path stage = tmp_dir / "stage";
    bool ignored_cap = false;
    if (!stage_filtered_tree(src, stage, config, UINT64_MAX, SIZE_MAX,
                             out.staged_bytes, out.staged_files, ignored_cap, err)) {
        return false;
    }

    const std::uint64_t required_mb = std::max<std::uint64_t>(
        config.workspace_size_mb, (out.staged_bytes / (1024ULL * 1024ULL)) * 2ULL + 12ULL);
    out.disk_image_path = (tmp_dir / "workspace.ext4").string();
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
            if (devnull > STDERR_FILENO) ::close(devnull);
        }
        // Ephemeral single-run workspaces never need crash recovery journals or root-reserved blocks.
        const char* argv[] = {
            "mkfs.ext4", "-O", "^has_journal", "-m", "0", "-d", stage.c_str(),
            "-L", "verivm-ws", "-q", "-F", out.disk_image_path.c_str(), size_arg.c_str(), nullptr,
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

bool prepare_workspace_auto(const RunConfig& config, PreparedWorkspace& out, std::string& err) {
    fs::path src;
    if (!canonical_workspace_dir(config.workspace_path, src, err)) return false;

    if (config.patch_path.empty()) {
        bool too_large = false;
        out.staged_bytes = 0;
        out.staged_files = 0;
        if (pack_directory_to_bundle(src, config.ignore_patterns, true, out, too_large)) return true;
        if (!too_large) {
            err = "failed reading workspace files for streaming";
            return false;
        }
        return prepare_workspace_disk(config, out, err);
    }

    // With --patch, stage in temp dir, apply git apply, stream if bounded, and clean up stage immediately.
    detail::ScopedTempDir cleanup;
    if (!detail::make_temp_dir("verivm-ws-patch-XXXXXX", cleanup.path, err)) {
        return prepare_workspace_disk(config, out, err);
    }
    bool hit_cap = false;
    std::uint64_t raw_bytes = 0;
    std::size_t raw_files = 0;
    const fs::path stage = cleanup.path / "stage";
    if (!stage_filtered_tree(src, stage, config, kMaxStreamRawBytes, kMaxStreamFiles,
                             raw_bytes, raw_files, hit_cap, err)) {
        return hit_cap ? prepare_workspace_disk(config, out, err) : false;
    }

    bool too_large = false;
    out.staged_bytes = 0;
    out.staged_files = 0;
    if (pack_directory_to_bundle(stage, {}, false, out, too_large)) return true;
    return prepare_workspace_disk(config, out, err);
}

}  // namespace verivm
