#include "verivm/kvm_slice.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <elf.h>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <linux/kvm.h>
#include <memory>
#include <mutex>
#include <pthread.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

namespace fs = std::filesystem;

namespace verivm {

namespace {

constexpr std::uint64_t kNullGuardSize = 0x1000ULL;
constexpr std::uint64_t kPml4Addr = 0x1000ULL;
constexpr std::uint64_t kPdptAddr = 0x2000ULL;
constexpr std::uint64_t kPdAddr = 0x3000ULL;
constexpr std::uint64_t kPt0Addr = 0x4000ULL;
constexpr std::uint64_t kGdtAddr = 0x5000ULL;
constexpr std::uint64_t kReturnTrampolineAddr = 0x6000ULL;
constexpr std::uint64_t kMinPayloadAddr = 0x8000ULL;
constexpr std::uint64_t kFlatLoadAddr = 0x10000ULL;

constexpr std::uint64_t kPtePresent = 1ULL << 0;
constexpr std::uint64_t kPteWrite = 1ULL << 1;
constexpr std::uint64_t kPtePageSize2M = 1ULL << 7;

constexpr std::uint16_t kPortStdout = 0xE9;
constexpr std::uint16_t kPortStderr = 0xEA;
constexpr std::uint16_t kPortExit = 0xF4;

void sigusr1_noop(int) {}

void ensure_sigusr1_handler() {
    static std::once_flag once;
    std::call_once(once, []() {
        struct sigaction sa {};
        sa.sa_handler = sigusr1_noop;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = 0;  // No SA_RESTART so KVM_RUN breaks immediately with EINTR.
        ::sigaction(SIGUSR1, &sa, nullptr);
    });
}

struct ScopedFd {
    int fd = -1;
    ~ScopedFd() {
        if (fd >= 0) {
            ::close(fd);
        }
    }
    ScopedFd() = default;
    explicit ScopedFd(int f) : fd(f) {}
    ScopedFd(const ScopedFd&) = delete;
    ScopedFd& operator=(const ScopedFd&) = delete;
};

struct ScopedMmap {
    void* ptr = MAP_FAILED;
    std::size_t size = 0;
    ~ScopedMmap() {
        if (ptr != MAP_FAILED && size > 0) {
            ::munmap(ptr, size);
        }
    }
};

void append_capped(std::string& dst, const std::uint8_t* data, std::size_t n, std::size_t cap, bool& trunc) {
    if (dst.size() >= cap) {
        trunc = true;
        return;
    }
    const std::size_t take = std::min(n, cap - dst.size());
    dst.append(reinterpret_cast<const char*>(data), take);
    if (take < n) {
        trunc = true;
    }
}

bool read_file_bytes(const std::string& path, std::vector<std::uint8_t>& out, std::string& err) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in) {
        err = "failed to open payload file: " + path;
        return false;
    }
    const auto sz = in.tellg();
    if (sz <= 0) {
        err = "payload file is empty: " + path;
        return false;
    }
    in.seekg(0, std::ios::beg);
    out.resize(static_cast<std::size_t>(sz));
    if (!in.read(reinterpret_cast<char*>(out.data()), sz)) {
        err = "failed reading payload file: " + path;
        return false;
    }
    return true;
}

bool load_payload_into_guest(const std::vector<std::uint8_t>& bytes,
                             std::uint8_t* guest_mem,
                             std::uint64_t guest_mem_size,
                             std::uint64_t& entry_rip,
                             std::uint64_t& max_end_addr,
                             std::string& err) {
    if (bytes.empty()) {
        err = "empty payload";
        return false;
    }

    const bool is_elf = bytes.size() >= sizeof(Elf64_Ehdr) &&
                        bytes[0] == ELFMAG0 && bytes[1] == ELFMAG1 &&
                        bytes[2] == ELFMAG2 && bytes[3] == ELFMAG3;
    if (!is_elf) {
        if (kFlatLoadAddr + bytes.size() >= guest_mem_size - 4096ULL) {
            err = "flat binary payload exceeds guest slice memory";
            return false;
        }
        std::memcpy(guest_mem + kFlatLoadAddr, bytes.data(), bytes.size());
        entry_rip = kFlatLoadAddr;
        max_end_addr = kFlatLoadAddr + bytes.size();
        return true;
    }

    const auto* ehdr = reinterpret_cast<const Elf64_Ehdr*>(bytes.data());
    if (ehdr->e_ident[EI_CLASS] != ELFCLASS64 || ehdr->e_machine != EM_X86_64) {
        err = "payload must be 64-bit x86_64 ELF";
        return false;
    }
    if (ehdr->e_phoff + static_cast<std::uint64_t>(ehdr->e_phnum) * ehdr->e_phentsize > bytes.size()) {
        err = "corrupt ELF program headers";
        return false;
    }

    max_end_addr = kMinPayloadAddr;
    bool loaded_any = false;
    for (std::uint16_t i = 0; i < ehdr->e_phnum; ++i) {
        const auto* ph = reinterpret_cast<const Elf64_Phdr*>(
            bytes.data() + ehdr->e_phoff + static_cast<std::size_t>(i) * ehdr->e_phentsize);
        if (ph->p_type != PT_LOAD || ph->p_memsz == 0) {
            continue;
        }
        if (ph->p_filesz > ph->p_memsz || ph->p_offset + ph->p_filesz > bytes.size()) {
            err = "invalid ELF PT_LOAD segment bounds";
            return false;
        }
        if (ph->p_vaddr < kMinPayloadAddr ||
            ph->p_vaddr + ph->p_memsz >= guest_mem_size - 65536ULL) {
            err = "ELF segment address outside guest slice bounds";
            return false;
        }
        std::memcpy(guest_mem + ph->p_vaddr, bytes.data() + ph->p_offset, ph->p_filesz);
        if (ph->p_memsz > ph->p_filesz) {
            std::memset(guest_mem + ph->p_vaddr + ph->p_filesz, 0, ph->p_memsz - ph->p_filesz);
        }
        max_end_addr = std::max(max_end_addr, ph->p_vaddr + ph->p_memsz);
        loaded_any = true;
    }

    if (!loaded_any || ehdr->e_entry < kMinPayloadAddr || ehdr->e_entry >= max_end_addr) {
        err = "invalid ELF entry point";
        return false;
    }
    entry_rip = ehdr->e_entry;
    return true;
}

void setup_identity_page_tables(std::uint8_t* guest_mem, std::uint64_t guest_mem_size) {
    auto* pml4 = reinterpret_cast<std::uint64_t*>(guest_mem + kPml4Addr);
    auto* pdpt = reinterpret_cast<std::uint64_t*>(guest_mem + kPdptAddr);
    auto* pd = reinterpret_cast<std::uint64_t*>(guest_mem + kPdAddr);
    auto* pt0 = reinterpret_cast<std::uint64_t*>(guest_mem + kPt0Addr);

    pml4[0] = kPdptAddr | kPtePresent | kPteWrite;
    pdpt[0] = kPdAddr | kPtePresent | kPteWrite;

    // First 2 MiB uses 4 KiB pages so page 0 (0x0..0xFFF) remains unmapped as a NULL guard page.
    pd[0] = kPt0Addr | kPtePresent | kPteWrite;
    pt0[0] = 0;  // Unmapped guard page
    for (std::uint64_t i = 1; i < 512; ++i) {
        pt0[i] = (i * 4096ULL) | kPtePresent | kPteWrite;
    }

    const std::uint64_t num_2m = std::min<std::uint64_t>(512, guest_mem_size / (2ULL * 1024ULL * 1024ULL));
    for (std::uint64_t i = 1; i < num_2m; ++i) {
        pd[i] = (i * 2ULL * 1024ULL * 1024ULL) | kPtePresent | kPteWrite | kPtePageSize2M;
    }

    auto* gdt = reinterpret_cast<std::uint64_t*>(guest_mem + kGdtAddr);
    gdt[0] = 0ULL;                 // Null descriptor (0x00)
    gdt[1] = 0x00AF9A000000FFFFULL; // 64-bit code segment (0x08)
    gdt[2] = 0x00CF92000000FFFFULL; // 64-bit data segment (0x10)
}

bool configure_vcpu_cpuid(int kvm_fd, int vcpu_fd, std::string& err) {
    for (std::uint32_t capacity = 128; capacity <= 1024; capacity *= 2) {
        const std::size_t bytes = sizeof(struct kvm_cpuid2) +
                                  static_cast<std::size_t>(capacity) * sizeof(struct kvm_cpuid_entry2);
        std::unique_ptr<struct kvm_cpuid2, void (*)(void*)> cpuid(
            static_cast<struct kvm_cpuid2*>(std::calloc(1, bytes)), &std::free);
        if (!cpuid) {
            err = "out of memory allocating kvm_cpuid2";
            return false;
        }
        cpuid->nent = capacity;
        if (::ioctl(kvm_fd, KVM_GET_SUPPORTED_CPUID, cpuid.get()) < 0) {
            if (errno == E2BIG) {
                continue;
            }
            err = std::string("KVM_GET_SUPPORTED_CPUID failed: ") + std::strerror(errno);
            return false;
        }
        if (::ioctl(vcpu_fd, KVM_SET_CPUID2, cpuid.get()) < 0) {
            err = std::string("KVM_SET_CPUID2 failed: ") + std::strerror(errno);
            return false;
        }
        return true;
    }
    err = "KVM_GET_SUPPORTED_CPUID exceeded max capacity";
    return false;
}

void setup_long_mode_sregs(struct kvm_sregs& sregs) {
    struct kvm_segment code {};
    code.base = 0;
    code.limit = 0xFFFFFFFF;
    code.selector = 0x08;
    code.type = 11;  // Execute/Read/Accessed
    code.present = 1;
    code.dpl = 0;
    code.db = 0;
    code.s = 1;
    code.l = 1;  // 64-bit long mode code segment
    code.g = 1;

    struct kvm_segment data {};
    data.base = 0;
    data.limit = 0xFFFFFFFF;
    data.selector = 0x10;
    data.type = 3;  // Read/Write/Accessed
    data.present = 1;
    data.dpl = 0;
    data.db = 1;
    data.s = 1;
    data.l = 0;
    data.g = 1;

    sregs.cs = code;
    sregs.ds = data;
    sregs.es = data;
    sregs.fs = data;
    sregs.gs = data;
    sregs.ss = data;

    sregs.gdt.base = kGdtAddr;
    sregs.gdt.limit = 23;

    sregs.cr0 = (1ULL << 0)   // PE
              | (1ULL << 1)   // MP (allow SSE/XMM)
              | (1ULL << 4)   // ET (hardwired on x86_64)
              | (1ULL << 5)   // NE
              | (1ULL << 31); // PG
    sregs.cr3 = kPml4Addr;
    sregs.cr4 = (1ULL << 5)   // PAE
              | (1ULL << 9)   // OSFXSR (SSE)
              | (1ULL << 10); // OSXMMEXCPT
    sregs.efer = (1ULL << 8)  // LME
               | (1ULL << 10); // LMA
}

}  // namespace

bool compile_cpp_slice(const std::string& src_path,
                       const std::string& include_dir,
                       std::vector<std::uint8_t>& out_elf,
                       std::string& err) {
    std::error_code ec;
    if (!fs::is_regular_file(src_path, ec)) {
        err = "slice source file not found: " + src_path;
        return false;
    }

    const fs::path base_tmp = fs::temp_directory_path(ec);
    std::string tmpl = (base_tmp / "verivm-slice-XXXXXX").string();
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back('\0');
    char* created = ::mkdtemp(buf.data());
    if (!created) {
        err = std::string("failed creating temp slice build dir: ") + std::strerror(errno);
        return false;
    }

    struct Cleanup {
        fs::path p;
        ~Cleanup() {
            std::error_code e;
            fs::remove_all(p, e);
        }
    } cleanup{fs::path(created)};

    const fs::path elf_path = cleanup.p / "slice.elf";
    int pipe_fd[2] = {-1, -1};
    if (::pipe(pipe_fd) != 0) {
        err = "pipe failed";
        return false;
    }

    const pid_t pid = ::fork();
    if (pid < 0) {
        ::close(pipe_fd[0]);
        ::close(pipe_fd[1]);
        err = "fork failed";
        return false;
    }

    if (pid == 0) {
        ::dup2(pipe_fd[1], STDOUT_FILENO);
        ::dup2(pipe_fd[1], STDERR_FILENO);
        ::close(pipe_fd[0]);
        ::close(pipe_fd[1]);

        const std::string inc_flag = "-I" + include_dir;
        const char* argv[] = {
            "g++",
            "-x", "c++",
            "-O2",
            "-std=c++20",
            "-ffreestanding",
            "-fno-pie",
            "-no-pie",
            "-nostdlib",
            "-fno-exceptions",
            "-fno-rtti",
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-m64",
            "-mno-red-zone",
            inc_flag.c_str(),
            "-Wl,--build-id=none",
            "-Wl,-z,max-page-size=0x1000",
            "-Wl,-Ttext=0x10000",
            "-Wl,-e,slice_main",
            src_path.c_str(),
            "-o",
            elf_path.c_str(),
            nullptr,
        };
        ::execvp("g++", const_cast<char* const*>(argv));
        ::_exit(127);
    }

    ::close(pipe_fd[1]);
    std::string compiler_out;
    char rbuf[1024];
    for (;;) {
        const ssize_t n = ::read(pipe_fd[0], rbuf, sizeof(rbuf));
        if (n > 0) {
            compiler_out.append(rbuf, static_cast<std::size_t>(n));
        } else if (n == 0 || errno != EINTR) {
            break;
        }
    }
    ::close(pipe_fd[0]);

    int status = 0;
    if (::waitpid(pid, &status, 0) < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        err = compiler_out.empty() ? "g++ slice compilation failed" : compiler_out;
        return false;
    }

    return read_file_bytes(elf_path.string(), out_elf, err);
}

SliceResult KvmSliceBackend::run_slice(const SliceConfig& config) const {
    SliceResult res;
    const auto t0 = std::chrono::steady_clock::now();

    std::vector<std::uint8_t> payload_storage;
    const std::vector<std::uint8_t>* payload_ptr = &config.payload_bytes;
    if (payload_ptr->empty()) {
        if (config.payload_path.empty()) {
            res.internal_error = "no slice payload provided";
            return res;
        }
        std::string err;
        if (!read_file_bytes(config.payload_path, payload_storage, err)) {
            res.internal_error = err;
            return res;
        }
        payload_ptr = &payload_storage;
    }

    ScopedFd kvm_fd(::open("/dev/kvm", O_RDWR | O_CLOEXEC));
    if (kvm_fd.fd < 0) {
        res.internal_error = std::string("/dev/kvm open failed: ") + std::strerror(errno);
        return res;
    }

    const int api_ver = ::ioctl(kvm_fd.fd, KVM_GET_API_VERSION, 0);
    if (api_ver != KVM_API_VERSION) {
        res.internal_error = "unsupported KVM API version";
        return res;
    }

    const std::uint32_t clamped_mb = std::clamp(config.memory_mb, 4U, 512U);
    const std::uint64_t mem_bytes = static_cast<std::uint64_t>(clamped_mb + (clamped_mb % 2U)) * 1024ULL * 1024ULL;
    res.guest_mem_bytes = mem_bytes;

    ScopedMmap guest_mmap;
    guest_mmap.size = static_cast<std::size_t>(mem_bytes);
    guest_mmap.ptr = ::mmap(nullptr, guest_mmap.size, PROT_READ | PROT_WRITE,
                            MAP_ANONYMOUS | MAP_PRIVATE | MAP_NORESERVE, -1, 0);
    if (guest_mmap.ptr == MAP_FAILED) {
        res.internal_error = std::string("guest mmap failed: ") + std::strerror(errno);
        return res;
    }

    ScopedFd vm_fd(::ioctl(kvm_fd.fd, KVM_CREATE_VM, 0));
    if (vm_fd.fd < 0) {
        res.internal_error = std::string("KVM_CREATE_VM failed: ") + std::strerror(errno);
        return res;
    }

    auto* guest_mem = static_cast<std::uint8_t*>(guest_mmap.ptr);
    setup_identity_page_tables(guest_mem, mem_bytes);

    auto* gdt = reinterpret_cast<std::uint64_t*>(guest_mem + kGdtAddr);
    gdt[0] = 0x0000000000000000ULL;
    gdt[1] = 0x00AF9A000000FFFFULL;  // 0x08: 64-bit code
    gdt[2] = 0x00AF92000000FFFFULL;  // 0x10: 64-bit data

    // Return trampoline at 0x6000: `outl %eax, $0xF4` (E7 F4) followed by `hlt` (F4).
    guest_mem[kReturnTrampolineAddr + 0] = 0xE7;
    guest_mem[kReturnTrampolineAddr + 1] = 0xF4;
    guest_mem[kReturnTrampolineAddr + 2] = 0xF4;

    std::uint64_t entry_rip = 0;
    std::uint64_t max_end_addr = 0;
    std::string load_err;
    if (!load_payload_into_guest(*payload_ptr, guest_mem, mem_bytes, entry_rip, max_end_addr, load_err)) {
        res.internal_error = load_err;
        return res;
    }

    std::uint64_t input_addr = 0;
    const std::uint64_t input_len = config.input_bytes.size();
    if (input_len > 0) {
        input_addr = (max_end_addr + 4095ULL) & ~4095ULL;
        if (input_addr + input_len >= mem_bytes - 65536ULL) {
            res.internal_error = "input payload exceeds guest slice memory";
            return res;
        }
        std::memcpy(guest_mem + input_addr, config.input_bytes.data(), input_len);
    }

    const std::uint64_t initial_rsp = mem_bytes - 16ULL;
    *reinterpret_cast<std::uint64_t*>(guest_mem + initial_rsp) = kReturnTrampolineAddr;

    struct kvm_userspace_memory_region region {};
    region.slot = 0;
    region.guest_phys_addr = 0;
    region.memory_size = mem_bytes;
    region.userspace_addr = reinterpret_cast<std::uint64_t>(guest_mem);
    if (::ioctl(vm_fd.fd, KVM_SET_USER_MEMORY_REGION, &region) < 0) {
        res.internal_error = std::string("KVM_SET_USER_MEMORY_REGION failed: ") + std::strerror(errno);
        return res;
    }

    ScopedFd vcpu_fd(::ioctl(vm_fd.fd, KVM_CREATE_VCPU, 0));
    if (vcpu_fd.fd < 0) {
        res.internal_error = std::string("KVM_CREATE_VCPU failed: ") + std::strerror(errno);
        return res;
    }

    const int vcpu_mmap_size = ::ioctl(kvm_fd.fd, KVM_GET_VCPU_MMAP_SIZE, 0);
    if (vcpu_mmap_size <= 0) {
        res.internal_error = "KVM_GET_VCPU_MMAP_SIZE failed";
        return res;
    }

    ScopedMmap run_mmap;
    run_mmap.size = static_cast<std::size_t>(vcpu_mmap_size);
    run_mmap.ptr = ::mmap(nullptr, run_mmap.size, PROT_READ | PROT_WRITE, MAP_SHARED, vcpu_fd.fd, 0);
    if (run_mmap.ptr == MAP_FAILED) {
        res.internal_error = std::string("vcpu kvm_run mmap failed: ") + std::strerror(errno);
        return res;
    }
    auto* run = static_cast<struct kvm_run*>(run_mmap.ptr);

    if (!configure_vcpu_cpuid(kvm_fd.fd, vcpu_fd.fd, res.internal_error)) {
        return res;
    }

    struct kvm_sregs sregs {};
    if (::ioctl(vcpu_fd.fd, KVM_GET_SREGS, &sregs) < 0) {
        res.internal_error = "KVM_GET_SREGS failed";
        return res;
    }
    setup_long_mode_sregs(sregs);
    if (::ioctl(vcpu_fd.fd, KVM_SET_SREGS, &sregs) < 0) {
        res.internal_error = std::string("KVM_SET_SREGS failed: ") + std::strerror(errno);
        return res;
    }

    struct kvm_regs regs {};
    regs.rip = entry_rip;
    regs.rsp = initial_rsp;
    regs.rdi = input_addr;
    regs.rsi = input_len;
    regs.rflags = 0x2;
    if (::ioctl(vcpu_fd.fd, KVM_SET_REGS, &regs) < 0) {
        res.internal_error = "KVM_SET_REGS failed";
        return res;
    }

    ensure_sigusr1_handler();
    const auto t_exec_start = std::chrono::steady_clock::now();
    res.setup_us = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(t_exec_start - t0).count());
    res.vm_started = true;

    std::mutex mu;
    std::condition_variable cv;
    bool finished = false;
    std::atomic<bool> timed_out_flag{false};
    const pthread_t vcpu_tid = ::pthread_self();

    std::thread watchdog([&]() {
        std::unique_lock<std::mutex> lock(mu);
        if (!cv.wait_for(lock, std::chrono::milliseconds(std::max(1U, config.timeout_ms)),
                         [&]() { return finished; })) {
            timed_out_flag.store(true, std::memory_order_release);
            __atomic_store_n(&run->immediate_exit, 1, __ATOMIC_RELEASE);
            ::pthread_kill(vcpu_tid, SIGUSR1);
        }
    });

    struct WatchdogJoin {
        std::mutex& mu;
        std::condition_variable& cv;
        bool& finished;
        std::thread& t;
        ~WatchdogJoin() {
            {
                std::lock_guard<std::mutex> lock(mu);
                finished = true;
            }
            cv.notify_all();
            if (t.joinable()) {
                t.join();
            }
        }
    } joiner{mu, cv, finished, watchdog};

    for (;;) {
        if (timed_out_flag.load(std::memory_order_acquire)) {
            res.timed_out = true;
            res.exit_code = 124;
            break;
        }
        if (res.kvm_exits >= config.max_exits) {
            res.timed_out = true;
            res.exit_code = 124;
            res.internal_error = "exceeded maximum KVM exits budget";
            break;
        }

        const int rc = ::ioctl(vcpu_fd.fd, KVM_RUN, 0);
        if (rc < 0) {
            if (errno == EINTR) {
                if (timed_out_flag.load(std::memory_order_acquire)) {
                    res.timed_out = true;
                    res.exit_code = 124;
                    break;
                }
                continue;
            }
            res.faulted = true;
            res.internal_error = std::string("KVM_RUN failed: ") + std::strerror(errno);
            break;
        }

        ++res.kvm_exits;

        if (run->exit_reason == KVM_EXIT_IO) {
            const auto* io_data = reinterpret_cast<const std::uint8_t*>(run) + run->io.data_offset;
            const std::size_t total_bytes = static_cast<std::size_t>(run->io.size) * run->io.count;

            if (run->io.direction == KVM_EXIT_IO_OUT && run->io.port == kPortStdout) {
                append_capped(res.stdout_text, io_data, total_bytes, config.max_output_bytes, res.stdout_truncated);
                continue;
            }
            if (run->io.direction == KVM_EXIT_IO_OUT && run->io.port == kPortStderr) {
                append_capped(res.stderr_text, io_data, total_bytes, config.max_output_bytes, res.stderr_truncated);
                continue;
            }
            if (run->io.direction == KVM_EXIT_IO_OUT && run->io.port == kPortExit) {
                if (run->io.size == 4 && run->io.count >= 1) {
                    std::uint32_t code = 0;
                    std::memcpy(&code, io_data, sizeof(code));
                    res.exit_code = static_cast<int>(code);
                } else {
                    res.exit_code = total_bytes > 0 ? static_cast<int>(io_data[0]) : 0;
                }
                break;
            }
            continue;
        }

        if (run->exit_reason == KVM_EXIT_HLT) {
            res.exit_code = 0;
            break;
        }

        if (run->exit_reason == KVM_EXIT_SHUTDOWN ||
            run->exit_reason == KVM_EXIT_FAIL_ENTRY ||
            run->exit_reason == KVM_EXIT_INTERNAL_ERROR) {
            res.faulted = true;
            res.exit_code = 139;
            res.internal_error = "guest hardware fault / triple fault (KVM exit reason=" +
                                 std::to_string(run->exit_reason) + ")";
            break;
        }

        res.faulted = true;
        res.internal_error = "unexpected KVM exit reason=" + std::to_string(run->exit_reason);
        break;
    }

    const auto t_end = std::chrono::steady_clock::now();
    res.exec_us = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(t_end - t_exec_start).count());
    res.total_us = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(t_end - t0).count());
    return res;
}

ExecutionResult KvmSliceBackend::execute(const RunConfig& config,
                                         const std::string& /*workspace_disk_path*/) {
    ExecutionResult out;
    SliceConfig sc;
    sc.memory_mb = std::clamp(config.memory_mb, 4U, 512U);
    sc.timeout_ms = config.timeout_ms;
    sc.max_output_bytes = config.max_output_bytes;

    std::string err;
    if (fs::is_regular_file(config.command)) {
        const fs::path p(config.command);
        if (p.extension() == ".cpp" || p.extension() == ".cc" || p.extension() == ".c") {
            std::string inc_dir = "include";
            std::error_code ec;
            if (!fs::is_regular_file("include/verivm/slice_guest.h", ec)) {
                char exe_buf[4096] = {};
                const ssize_t len = ::readlink("/proc/self/exe", exe_buf, sizeof(exe_buf) - 1);
                if (len > 0) {
                    exe_buf[len] = '\0';
                    const fs::path exe_dir = fs::path(exe_buf).parent_path();
                    for (const auto& cand : {
                             exe_dir / "../include",
                             exe_dir / "../share/verivm/include",
                         }) {
                        if (fs::is_regular_file(cand / "verivm/slice_guest.h", ec)) {
                            inc_dir = cand.string();
                            break;
                        }
                    }
                }
            }
            if (!compile_cpp_slice(p.string(), inc_dir, sc.payload_bytes, err)) {
                out.internal_error = err;
                return out;
            }
        } else {
            sc.payload_path = p.string();
        }
    } else {
        out.internal_error = "slice mode expects --cmd to be a .cpp/.c/.elf/.bin slice payload";
        return out;
    }

    const SliceResult sr = run_slice(sc);
    out.vm_started = sr.vm_started;
    out.timed_out = sr.timed_out;
    out.exit_code = sr.exit_code;
    out.kernel_release = "none (kvm-slice)";
    out.machine_arch = "x86_64";
    out.stdout_text = sr.stdout_text;
    out.stderr_text = sr.stderr_text;
    out.stdout_truncated = sr.stdout_truncated;
    out.stderr_truncated = sr.stderr_truncated;
    out.internal_error = sr.internal_error;
    out.metrics.vm_boot_wall_ms = (sr.setup_us + 500ULL) / 1000ULL;
    out.metrics.command_duration_ms = (sr.exec_us + 500ULL) / 1000ULL;
    out.metrics.total_wall_ms = (sr.total_us + 500ULL) / 1000ULL;
    return out;
}

}  // namespace verivm
