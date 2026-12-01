#include "verivm/kvm_slice.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <elf.h>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <linux/kvm.h>
#include <memory>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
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

thread_local struct kvm_run* tl_slice_run = nullptr;
thread_local volatile sig_atomic_t tl_slice_timed_out = 0;

void sigusr1_timeout_handler(int) {
    tl_slice_timed_out = 1;
    struct kvm_run* run = tl_slice_run;
    if (run != nullptr) {
        __atomic_store_n(&run->immediate_exit, 1, __ATOMIC_RELEASE);
    }
}

void ensure_sigusr1_handler() {
    static std::atomic<int> state{0};
    if (state.load(std::memory_order_acquire) == 2) {
        return;
    }
    int expected = 0;
    if (state.compare_exchange_strong(expected, 1, std::memory_order_acq_rel)) {
        struct sigaction sa {};
        sa.sa_handler = sigusr1_timeout_handler;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = 0;  // No SA_RESTART so KVM_RUN breaks immediately with EINTR.
        ::sigaction(SIGUSR1, &sa, nullptr);
        state.store(2, std::memory_order_release);
    } else {
        while (state.load(std::memory_order_acquire) != 2) {
        }
    }
}

class ScopedSliceTimer {
public:
    ScopedSliceTimer(struct kvm_run* run, std::uint32_t timeout_ms) {
        ensure_sigusr1_handler();
        tl_slice_run = run;
        tl_slice_timed_out = 0;
        __atomic_store_n(&run->immediate_exit, 0, __ATOMIC_RELEASE);

        struct sigevent sev {};
        sev.sigev_notify = SIGEV_THREAD_ID;
        sev.sigev_signo = SIGUSR1;
#if defined(sigev_notify_thread_id)
        sev.sigev_notify_thread_id = static_cast<pid_t>(::syscall(SYS_gettid));
#else
        sev._sigev_un._tid = static_cast<pid_t>(::syscall(SYS_gettid));
#endif
        if (::timer_create(CLOCK_MONOTONIC, &sev, &timer_) == 0) {
            created_ = true;
            const std::uint32_t ms = std::max(1U, timeout_ms);
            struct itimerspec its {};
            its.it_value.tv_sec = static_cast<time_t>(ms / 1000U);
            its.it_value.tv_nsec = static_cast<long>((ms % 1000U) * 1000000UL);
            ::timer_settime(timer_, 0, &its, nullptr);
        }
    }

    ~ScopedSliceTimer() {
        if (created_) {
            struct itimerspec off {};
            ::timer_settime(timer_, 0, &off, nullptr);
            tl_slice_run = nullptr;
            ::timer_delete(timer_);
        } else {
            tl_slice_run = nullptr;
        }
    }

    ScopedSliceTimer(const ScopedSliceTimer&) = delete;
    ScopedSliceTimer& operator=(const ScopedSliceTimer&) = delete;

private:
    timer_t timer_{};
    bool created_ = false;
};

std::uint64_t stack_reserve_bytes(std::uint64_t mem_bytes) {
    return std::min<std::uint64_t>(65536ULL, std::max<std::uint64_t>(8192ULL, mem_bytes / 8ULL));
}

std::uint64_t resolve_slice_mem_bytes(const SliceConfig& config) {
    const std::uint64_t kb =
        config.memory_kb > 0
            ? static_cast<std::uint64_t>(std::clamp(config.memory_kb, 128U, 512U * 1024U))
            : static_cast<std::uint64_t>(std::clamp(config.memory_mb, 1U, 512U)) * 1024ULL;
    if (kb <= 2048ULL) {
        return ((kb + 3ULL) / 4ULL) * 4096ULL;
    }
    constexpr std::uint64_t kTwoMb = 2ULL * 1024ULL * 1024ULL;
    const std::uint64_t raw = kb * 1024ULL;
    return ((raw + kTwoMb - 1ULL) / kTwoMb) * kTwoMb;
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
        const std::uint64_t reserve = stack_reserve_bytes(guest_mem_size);
        if (kFlatLoadAddr + bytes.size() >= guest_mem_size - reserve) {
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

    const std::uint64_t reserve = stack_reserve_bytes(guest_mem_size);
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
            ph->p_vaddr + ph->p_memsz >= guest_mem_size - reserve) {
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

    // First <= 2 MiB uses 4 KiB pages so page 0 remains an unmapped NULL guard page,
    // and accesses past configured guest_mem_size fault cleanly.
    pd[0] = kPt0Addr | kPtePresent | kPteWrite;
    pt0[0] = 0;  // Unmapped guard page
    const std::uint64_t pages_4k = std::min<std::uint64_t>(512ULL, guest_mem_size / 4096ULL);
    for (std::uint64_t i = 1; i < pages_4k; ++i) {
        pt0[i] = (i * 4096ULL) | kPtePresent | kPteWrite;
    }

    const std::uint64_t num_2m = std::min<std::uint64_t>(512, guest_mem_size / (2ULL * 1024ULL * 1024ULL));
    for (std::uint64_t i = 1; i < num_2m; ++i) {
        pd[i] = (i * 2ULL * 1024ULL * 1024ULL) | kPtePresent | kPteWrite | kPtePageSize2M;
    }

    auto* gdt = reinterpret_cast<std::uint64_t*>(guest_mem + kGdtAddr);
    gdt[0] = 0ULL;                  // Null descriptor (0x00)
    gdt[1] = 0x00AF9A000000FFFFULL; // 64-bit code segment (0x08)
    gdt[2] = 0x00AF92000000FFFFULL; // 64-bit data segment (0x10)
}

bool configure_vcpu_cpuid(int kvm_fd, int vcpu_fd, std::string& err) {
    // Fast path: 4 minimal long-mode + SSE CPUID leaves on stack (0 heap allocations, no enumeration ioctl).
    alignas(struct kvm_cpuid2) std::uint8_t fast_buf[
        sizeof(struct kvm_cpuid2) + 4 * sizeof(struct kvm_cpuid_entry2)]{};
    auto* fast = reinterpret_cast<struct kvm_cpuid2*>(fast_buf);
    auto* entries = reinterpret_cast<struct kvm_cpuid_entry2*>(fast_buf + sizeof(struct kvm_cpuid2));
    fast->nent = 4;
    entries[0].function = 0x0;
    entries[0].eax = 1;
    entries[1].function = 0x1;
    entries[1].edx = (1U << 0) | (1U << 6) | (1U << 24) | (1U << 25) | (1U << 26);  // FPU|PAE|FXSR|SSE|SSE2
    entries[2].function = 0x80000000U;
    entries[2].eax = 0x80000001U;
    entries[3].function = 0x80000001U;
    entries[3].edx = (1U << 29);  // LM
    if (::ioctl(vcpu_fd, KVM_SET_CPUID2, fast) == 0) {
        return true;
    }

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

namespace {

struct PreparedSliceVm {
    ScopedFd kvm_fd;
    ScopedFd vm_fd;
    ScopedFd vcpu_fd;
    ScopedMmap guest_mmap;
    ScopedMmap run_mmap;
    struct kvm_run* run = nullptr;
    struct kvm_sregs base_sregs {};
    std::uint64_t mem_bytes = 0;
    std::uint64_t entry_rip = 0;
    std::uint64_t max_end_addr = 0;
    std::uint64_t initial_rsp = 0;
    std::vector<std::uint8_t> clean_prefix;
};

bool resolve_payload(const SliceConfig& config,
                     std::vector<std::uint8_t>& storage,
                     const std::vector<std::uint8_t>*& out_ptr,
                     std::string& err) {
    out_ptr = &config.payload_bytes;
    if (!out_ptr->empty()) {
        return true;
    }
    if (config.payload_path.empty()) {
        err = "no slice payload provided";
        return false;
    }
    if (!read_file_bytes(config.payload_path, storage, err)) {
        return false;
    }
    out_ptr = &storage;
    return true;
}

bool prepare_slice_vm(const SliceConfig& config,
                      const std::vector<std::uint8_t>& payload,
                      PreparedSliceVm& vm,
                      std::string& err) {
    vm.kvm_fd.fd = ::open("/dev/kvm", O_RDWR | O_CLOEXEC);
    if (vm.kvm_fd.fd < 0) {
        err = std::string("/dev/kvm open failed: ") + std::strerror(errno);
        return false;
    }
    if (::ioctl(vm.kvm_fd.fd, KVM_GET_API_VERSION, 0) != KVM_API_VERSION) {
        err = "unsupported KVM API version";
        return false;
    }

    vm.mem_bytes = resolve_slice_mem_bytes(config);
    vm.guest_mmap.size = static_cast<std::size_t>(vm.mem_bytes);
    vm.guest_mmap.ptr = ::mmap(nullptr, vm.guest_mmap.size, PROT_READ | PROT_WRITE,
                               MAP_ANONYMOUS | MAP_PRIVATE | MAP_NORESERVE, -1, 0);
    if (vm.guest_mmap.ptr == MAP_FAILED) {
        err = std::string("guest mmap failed: ") + std::strerror(errno);
        return false;
    }

    vm.vm_fd.fd = ::ioctl(vm.kvm_fd.fd, KVM_CREATE_VM, 0);
    if (vm.vm_fd.fd < 0) {
        err = std::string("KVM_CREATE_VM failed: ") + std::strerror(errno);
        return false;
    }

    auto* guest_mem = static_cast<std::uint8_t*>(vm.guest_mmap.ptr);
    setup_identity_page_tables(guest_mem, vm.mem_bytes);

    // Return trampoline at 0x6000: `outl %eax, $0xF4` (E7 F4) followed by `hlt` (F4).
    guest_mem[kReturnTrampolineAddr + 0] = 0xE7;
    guest_mem[kReturnTrampolineAddr + 1] = 0xF4;
    guest_mem[kReturnTrampolineAddr + 2] = 0xF4;

    if (!load_payload_into_guest(payload, guest_mem, vm.mem_bytes, vm.entry_rip, vm.max_end_addr, err)) {
        return false;
    }
    vm.initial_rsp = vm.mem_bytes - 16ULL;

    struct kvm_userspace_memory_region region {};
    region.slot = 0;
    region.guest_phys_addr = 0;
    region.memory_size = vm.mem_bytes;
    region.userspace_addr = reinterpret_cast<std::uint64_t>(guest_mem);
    if (::ioctl(vm.vm_fd.fd, KVM_SET_USER_MEMORY_REGION, &region) < 0) {
        err = std::string("KVM_SET_USER_MEMORY_REGION failed: ") + std::strerror(errno);
        return false;
    }

    vm.vcpu_fd.fd = ::ioctl(vm.vm_fd.fd, KVM_CREATE_VCPU, 0);
    if (vm.vcpu_fd.fd < 0) {
        err = std::string("KVM_CREATE_VCPU failed: ") + std::strerror(errno);
        return false;
    }

    const int vcpu_mmap_size = ::ioctl(vm.kvm_fd.fd, KVM_GET_VCPU_MMAP_SIZE, 0);
    if (vcpu_mmap_size <= 0) {
        err = "KVM_GET_VCPU_MMAP_SIZE failed";
        return false;
    }

    vm.run_mmap.size = static_cast<std::size_t>(vcpu_mmap_size);
    vm.run_mmap.ptr = ::mmap(nullptr, vm.run_mmap.size, PROT_READ | PROT_WRITE, MAP_SHARED, vm.vcpu_fd.fd, 0);
    if (vm.run_mmap.ptr == MAP_FAILED) {
        err = std::string("vcpu kvm_run mmap failed: ") + std::strerror(errno);
        return false;
    }
    vm.run = static_cast<struct kvm_run*>(vm.run_mmap.ptr);

    if (!configure_vcpu_cpuid(vm.kvm_fd.fd, vm.vcpu_fd.fd, err)) {
        return false;
    }

    if (::ioctl(vm.vcpu_fd.fd, KVM_GET_SREGS, &vm.base_sregs) < 0) {
        err = "KVM_GET_SREGS failed";
        return false;
    }
    setup_long_mode_sregs(vm.base_sregs);
    if (::ioctl(vm.vcpu_fd.fd, KVM_SET_SREGS, &vm.base_sregs) < 0) {
        err = std::string("KVM_SET_SREGS failed: ") + std::strerror(errno);
        return false;
    }

    return true;
}

void reset_slice_guest_memory(PreparedSliceVm& vm) {
    auto* guest_mem = static_cast<std::uint8_t*>(vm.guest_mmap.ptr);
    std::memcpy(guest_mem, vm.clean_prefix.data(), vm.clean_prefix.size());

    const std::uint64_t end_addr = vm.clean_prefix.size();
    const std::uint64_t span = vm.mem_bytes - end_addr;
    if (span <= 2ULL * 1024ULL * 1024ULL) {
        std::memset(guest_mem + end_addr, 0, span);
        return;
    }

    const std::uint64_t reserve = stack_reserve_bytes(vm.mem_bytes);
    const std::uint64_t hole_start = (end_addr + 4095ULL) & ~4095ULL;
    const std::uint64_t hole_end = (vm.mem_bytes - reserve) & ~4095ULL;
    if (hole_start > end_addr) {
        std::memset(guest_mem + end_addr, 0, hole_start - end_addr);
    }
    if (hole_end > hole_start) {
        ::madvise(guest_mem + hole_start, hole_end - hole_start, MADV_DONTNEED);
    }
    std::memset(guest_mem + hole_end, 0, vm.mem_bytes - hole_end);
}

SliceResult execute_slice_iteration(PreparedSliceVm& vm,
                                    const std::vector<std::uint8_t>& input_bytes,
                                    std::uint32_t timeout_ms,
                                    std::uint32_t max_output_bytes,
                                    std::uint64_t max_exits,
                                    bool restore_clean,
                                    std::uint64_t init_setup_us) {
    SliceResult res;
    res.guest_mem_bytes = vm.mem_bytes;
    const auto t0 = std::chrono::steady_clock::now();

    auto* guest_mem = static_cast<std::uint8_t*>(vm.guest_mmap.ptr);
    if (restore_clean) {
        reset_slice_guest_memory(vm);
        if (::ioctl(vm.vcpu_fd.fd, KVM_SET_SREGS, &vm.base_sregs) < 0) {
            res.internal_error = std::string("KVM_SET_SREGS reset failed: ") + std::strerror(errno);
            return res;
        }
    }

    std::uint64_t input_addr = 0;
    const std::uint64_t input_len = input_bytes.size();
    const std::uint64_t reserve = stack_reserve_bytes(vm.mem_bytes);
    if (input_len > 0) {
        input_addr = (vm.max_end_addr + 4095ULL) & ~4095ULL;
        if (input_addr + input_len >= vm.mem_bytes - reserve) {
            res.internal_error = "input payload exceeds guest slice memory";
            return res;
        }
        std::memcpy(guest_mem + input_addr, input_bytes.data(), input_len);
    }

    *reinterpret_cast<std::uint64_t*>(guest_mem + vm.initial_rsp) = kReturnTrampolineAddr;

    struct kvm_regs regs {};
    regs.rip = vm.entry_rip;
    regs.rsp = vm.initial_rsp;
    regs.rdi = input_addr;
    regs.rsi = input_len;
    regs.rflags = 0x2;
    if (::ioctl(vm.vcpu_fd.fd, KVM_SET_REGS, &regs) < 0) {
        res.internal_error = "KVM_SET_REGS failed";
        return res;
    }

    ScopedSliceTimer timer(vm.run, timeout_ms);
    const auto t_exec_start = std::chrono::steady_clock::now();
    const auto iter_setup_us = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(t_exec_start - t0).count());
    res.setup_us = restore_clean ? iter_setup_us : (init_setup_us + iter_setup_us);
    res.vm_started = true;

    for (;;) {
        if (tl_slice_timed_out != 0) {
            res.timed_out = true;
            res.exit_code = 124;
            break;
        }
        if (res.kvm_exits >= max_exits) {
            res.timed_out = true;
            res.exit_code = 124;
            res.internal_error = "exceeded maximum KVM exits budget";
            break;
        }

        const int rc = ::ioctl(vm.vcpu_fd.fd, KVM_RUN, 0);
        if (rc < 0) {
            if (errno == EINTR) {
                if (tl_slice_timed_out != 0) {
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

        if (vm.run->exit_reason == KVM_EXIT_IO) {
            const auto* io_data = reinterpret_cast<const std::uint8_t*>(vm.run) + vm.run->io.data_offset;
            const std::size_t total_bytes = static_cast<std::size_t>(vm.run->io.size) * vm.run->io.count;

            if (vm.run->io.direction == KVM_EXIT_IO_OUT && vm.run->io.port == kPortStdout) {
                append_capped(res.stdout_text, io_data, total_bytes, max_output_bytes, res.stdout_truncated);
                continue;
            }
            if (vm.run->io.direction == KVM_EXIT_IO_OUT && vm.run->io.port == kPortStderr) {
                append_capped(res.stderr_text, io_data, total_bytes, max_output_bytes, res.stderr_truncated);
                continue;
            }
            if (vm.run->io.direction == KVM_EXIT_IO_OUT && vm.run->io.port == kPortExit) {
                if (vm.run->io.size == 4 && vm.run->io.count >= 1) {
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

        if (vm.run->exit_reason == KVM_EXIT_HLT) {
            res.exit_code = 0;
            break;
        }

        if (vm.run->exit_reason == KVM_EXIT_SHUTDOWN ||
            vm.run->exit_reason == KVM_EXIT_FAIL_ENTRY ||
            vm.run->exit_reason == KVM_EXIT_INTERNAL_ERROR) {
            res.faulted = true;
            res.exit_code = 139;
            res.internal_error = "guest hardware fault / triple fault (KVM exit reason=" +
                                 std::to_string(vm.run->exit_reason) + ")";
            break;
        }

        res.faulted = true;
        res.internal_error = "unexpected KVM exit reason=" + std::to_string(vm.run->exit_reason);
        break;
    }

    const auto t_end = std::chrono::steady_clock::now();
    res.exec_us = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(t_end - t_exec_start).count());
    res.total_us = res.setup_us + res.exec_us;
    return res;
}

}  // namespace

SliceResult KvmSliceBackend::run_slice(const SliceConfig& config) const {
    const auto t0 = std::chrono::steady_clock::now();
    std::vector<std::uint8_t> payload_storage;
    const std::vector<std::uint8_t>* payload_ptr = nullptr;
    SliceResult fail;
    if (!resolve_payload(config, payload_storage, payload_ptr, fail.internal_error)) {
        return fail;
    }

    PreparedSliceVm vm;
    if (!prepare_slice_vm(config, *payload_ptr, vm, fail.internal_error)) {
        return fail;
    }
    const auto init_us = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - t0).count());
    return execute_slice_iteration(vm, config.input_bytes, config.timeout_ms,
                                   config.max_output_bytes, config.max_exits, false, init_us);
}

std::vector<SliceResult> KvmSliceBackend::run_slice_batch(
    const SliceConfig& base_config,
    const std::vector<std::vector<std::uint8_t>>& inputs) const {
    std::vector<SliceResult> results;
    if (inputs.empty()) {
        return results;
    }
    results.reserve(inputs.size());

    const auto t0 = std::chrono::steady_clock::now();
    std::vector<std::uint8_t> payload_storage;
    const std::vector<std::uint8_t>* payload_ptr = nullptr;
    SliceResult fail;
    if (!resolve_payload(base_config, payload_storage, payload_ptr, fail.internal_error)) {
        results.resize(inputs.size(), fail);
        return results;
    }

    PreparedSliceVm vm;
    if (!prepare_slice_vm(base_config, *payload_ptr, vm, fail.internal_error)) {
        results.resize(inputs.size(), fail);
        return results;
    }

    if (inputs.size() > 1) {
        const auto* guest_mem = static_cast<const std::uint8_t*>(vm.guest_mmap.ptr);
        vm.clean_prefix.assign(guest_mem, guest_mem + vm.max_end_addr);
    }

    const auto init_us = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - t0).count());

    for (std::size_t i = 0; i < inputs.size(); ++i) {
        results.push_back(execute_slice_iteration(
            vm, inputs[i], base_config.timeout_ms, base_config.max_output_bytes,
            base_config.max_exits, i > 0, i == 0 ? init_us : 0ULL));
    }
    return results;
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
