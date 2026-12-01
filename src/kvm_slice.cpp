#include "verivm/kvm_slice.hpp"
#include "slice_layout.h"
#include "sys_util.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <deque>
#include <fcntl.h>
#include <filesystem>
#include <linux/kvm.h>
#include <memory>
#include <mutex>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

namespace fs = std::filesystem;

namespace verivm {

namespace {

using detail::ScopedFd;

void drain_guest_io_page(std::uint8_t* guest_mem, SliceResult& res, std::uint32_t max_output_bytes) {
    auto* io = reinterpret_cast<verivm_io_page*>(guest_mem + VERIVM_IO_PAGE_ADDR);
    if (io->magic != VERIVM_IO_MAGIC) return;
    const std::uint32_t out_n = std::min<std::uint32_t>(io->stdout_len, VERIVM_IO_CAP);
    if (out_n > 0) {
        detail::append_capped(res.stdout_text, io->stdout_buf, out_n, max_output_bytes, res.stdout_truncated);
        io->stdout_len = 0;
    }
    const std::uint32_t err_n = std::min<std::uint32_t>(io->stderr_len, VERIVM_IO_CAP);
    if (err_n > 0) {
        detail::append_capped(res.stderr_text, io->stderr_buf, err_n, max_output_bytes, res.stderr_truncated);
        io->stderr_len = 0;
    }
}

thread_local struct kvm_run* tl_slice_run = nullptr;
thread_local volatile sig_atomic_t tl_slice_timed_out = 0;

void sigusr1_timeout_handler(int) {
    tl_slice_timed_out = 1;
    if (struct kvm_run* run = tl_slice_run; run != nullptr) {
        __atomic_store_n(&run->immediate_exit, 1, __ATOMIC_RELEASE);
    }
}

void ensure_sigusr1_handler() {
    static std::atomic<int> state{0};
    if (state.load(std::memory_order_acquire) == 2) return;
    int expected = 0;
    if (state.compare_exchange_strong(expected, 1, std::memory_order_acq_rel)) {
        struct sigaction sa {};
        sa.sa_handler = sigusr1_timeout_handler;
        sigemptyset(&sa.sa_mask);  // No SA_RESTART so KVM_RUN breaks immediately with EINTR.
        ::sigaction(SIGUSR1, &sa, nullptr);
        state.store(2, std::memory_order_release);
    } else {
        while (state.load(std::memory_order_acquire) != 2) {}
    }
}

class ReusableSliceTimer {
public:
    ReusableSliceTimer() {
        ensure_sigusr1_handler();
        struct sigevent sev {};
        sev.sigev_notify = SIGEV_THREAD_ID;
        sev.sigev_signo = SIGUSR1;
#if defined(sigev_notify_thread_id)
        sev.sigev_notify_thread_id = static_cast<pid_t>(::syscall(SYS_gettid));
#else
        sev._sigev_un._tid = static_cast<pid_t>(::syscall(SYS_gettid));
#endif
        created_ = (::timer_create(CLOCK_MONOTONIC, &sev, &timer_) == 0);
    }
    ~ReusableSliceTimer() {
        disarm();
        if (created_) ::timer_delete(timer_);
    }
    void arm(struct kvm_run* run, std::uint32_t timeout_ms) {
        tl_slice_run = run;
        tl_slice_timed_out = 0;
        __atomic_store_n(&run->immediate_exit, 0, __ATOMIC_RELEASE);
        if (created_) {
            const std::uint32_t ms = std::max(1U, timeout_ms);
            struct itimerspec its {};
            its.it_value.tv_sec = static_cast<time_t>(ms / 1000U);
            its.it_value.tv_nsec = static_cast<long>((ms % 1000U) * 1000000UL);
            ::timer_settime(timer_, 0, &its, nullptr);
        }
    }
    void disarm() {
        if (created_) {
            struct itimerspec off {};
            ::timer_settime(timer_, 0, &off, nullptr);
        }
        tl_slice_run = nullptr;
    }
    ReusableSliceTimer(const ReusableSliceTimer&) = delete;
    ReusableSliceTimer& operator=(const ReusableSliceTimer&) = delete;

private:
    timer_t timer_{};
    bool created_ = false;
};

struct ScopedTimerArm {
    ReusableSliceTimer& timer;
    ScopedTimerArm(ReusableSliceTimer& t, struct kvm_run* run, std::uint32_t ms) : timer(t) { timer.arm(run, ms); }
    ~ScopedTimerArm() { timer.disarm(); }
};

struct ScopedMmap {
    void* ptr = MAP_FAILED;
    std::size_t size = 0;
    ~ScopedMmap() { if (ptr != MAP_FAILED && size > 0) ::munmap(ptr, size); }
};

bool read_file_bytes(const std::string& path, std::vector<std::uint8_t>& out, std::string& err) {
    const ScopedFd fd(::open(path.c_str(), O_RDONLY | O_CLOEXEC));
    if (fd.fd < 0) { err = "failed to open payload file: " + path; return false; }
    struct stat st {};
    if (::fstat(fd.fd, &st) != 0 || st.st_size <= 0) { err = "payload file is empty: " + path; return false; }
    const std::size_t sz = static_cast<std::size_t>(st.st_size);
    out.resize(sz);
    std::size_t off = 0;
    while (off < sz) {
        const ssize_t r = ::read(fd.fd, out.data() + off, sz - off);
        if (r > 0) off += static_cast<std::size_t>(r);
        else if (r < 0 && errno == EINTR) continue;
        else { err = "failed reading payload file: " + path; return false; }
    }
    return true;
}

bool load_payload_into_guest(const std::vector<std::uint8_t>& bytes,
                             std::uint8_t* guest_mem,
                             std::uint64_t guest_mem_size,
                             std::uint64_t& entry_rip,
                             std::uint64_t& max_end_addr,
                             std::string& err) {
    const char* msg = nullptr;
    if (verivm_slice_load_payload(bytes.data(), bytes.size(), guest_mem, guest_mem_size,
                                  &entry_rip, &max_end_addr, &msg) != 0) {
        err = msg ? msg : "invalid payload";
        return false;
    }
    return true;
}

bool configure_vcpu_cpuid(int kvm_fd, int vcpu_fd, std::string& err) {
    alignas(struct kvm_cpuid2) std::uint8_t fast_buf[
        sizeof(struct kvm_cpuid2) + 4 * sizeof(struct kvm_cpuid_entry2)];
    verivm_slice_fill_fast_cpuid(fast_buf);
    if (::ioctl(vcpu_fd, KVM_SET_CPUID2, fast_buf) == 0) return true;

    for (std::uint32_t cap = 128; cap <= 1024; cap *= 2) {
        const std::size_t bytes = sizeof(struct kvm_cpuid2) + cap * sizeof(struct kvm_cpuid_entry2);
        std::unique_ptr<struct kvm_cpuid2, void (*)(void*)> cpuid(
            static_cast<struct kvm_cpuid2*>(std::calloc(1, bytes)), &std::free);
        if (!cpuid) { err = "out of memory allocating kvm_cpuid2"; return false; }
        cpuid->nent = cap;
        if (::ioctl(kvm_fd, KVM_GET_SUPPORTED_CPUID, cpuid.get()) < 0) {
            if (errno == E2BIG) continue;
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

struct PreparedSliceVm {
    ScopedFd kvm_fd, vm_fd, vcpu_fd;
    ScopedMmap guest_mmap, run_mmap;
    struct kvm_run* run = nullptr;
    struct kvm_sregs base_sregs{};
    struct kvm_fpu base_fpu{};
    bool has_base_fpu = false;
    std::uint64_t mem_bytes = 0, entry_rip = 0, max_end_addr = 0, prev_max_end = 0, initial_rsp = 0;
    std::uint64_t prev_input_addr = 0, prev_input_len = 0, total_pages = 0;
    bool dirty_log_enabled = false, manual_dirty_protect = false;
    std::vector<std::uint64_t> dirty_bitmap;
    std::vector<std::uint8_t> clean_prefix, loaded_payload;
};

void clear_dirty_log(const PreparedSliceVm& vm) {
    if (!vm.manual_dirty_protect) return;
#ifdef KVM_CLEAR_DIRTY_LOG
    struct kvm_clear_dirty_log cl{};
    cl.num_pages = static_cast<std::uint32_t>(vm.total_pages);
    cl.dirty_bitmap = const_cast<std::uint64_t*>(vm.dirty_bitmap.data());
    ::ioctl(vm.vm_fd.fd, KVM_CLEAR_DIRTY_LOG, &cl);
#endif
}

bool resolve_payload(const SliceConfig& config,
                     std::vector<std::uint8_t>& storage,
                     const std::vector<std::uint8_t>*& out_ptr,
                     std::string& err) {
    if (!config.payload_bytes.empty()) { out_ptr = &config.payload_bytes; return true; }
    if (config.payload_path.empty()) { err = "no slice payload provided"; return false; }
    if (!read_file_bytes(config.payload_path, storage, err)) return false;
    out_ptr = &storage;
    return true;
}

bool prepare_slice_vm(const SliceConfig& config,
                      const std::vector<std::uint8_t>& payload,
                      bool enable_dirty_log,
                      PreparedSliceVm& vm,
                      std::string& err) {
    vm.kvm_fd.reset(::open("/dev/kvm", O_RDWR | O_CLOEXEC));
    if (vm.kvm_fd.fd < 0) { err = std::string("/dev/kvm open failed: ") + std::strerror(errno); return false; }
    if (::ioctl(vm.kvm_fd.fd, KVM_GET_API_VERSION, 0) != KVM_API_VERSION) { err = "unsupported KVM API version"; return false; }

    vm.mem_bytes = verivm_slice_align_mem_bytes(config.memory_mb, config.memory_kb);
    vm.total_pages = vm.mem_bytes / 4096ULL;
    vm.guest_mmap.size = static_cast<std::size_t>(vm.mem_bytes);
    vm.guest_mmap.ptr = ::mmap(nullptr, vm.guest_mmap.size, PROT_READ | PROT_WRITE,
                               MAP_ANONYMOUS | MAP_PRIVATE | MAP_NORESERVE, -1, 0);
    if (vm.guest_mmap.ptr == MAP_FAILED) { err = std::string("guest mmap failed: ") + std::strerror(errno); return false; }
    ::madvise(vm.guest_mmap.ptr, vm.guest_mmap.size, MADV_NOHUGEPAGE);

    vm.vm_fd.reset(::ioctl(vm.kvm_fd.fd, KVM_CREATE_VM, 0));
    if (vm.vm_fd.fd < 0) { err = std::string("KVM_CREATE_VM failed: ") + std::strerror(errno); return false; }

    if (enable_dirty_log) {
#ifdef KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2
        if (::ioctl(vm.kvm_fd.fd, KVM_CHECK_EXTENSION, KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2) > 0) {
            struct kvm_enable_cap cap{};
            cap.cap = KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2;
            cap.args[0] = 1;
            vm.manual_dirty_protect = (::ioctl(vm.vm_fd.fd, KVM_ENABLE_CAP, &cap) == 0);
        }
#endif
    }

    auto* guest_mem = static_cast<std::uint8_t*>(vm.guest_mmap.ptr);
    if (!payload.empty()) {
        if (!load_payload_into_guest(payload, guest_mem, vm.mem_bytes, vm.entry_rip, vm.max_end_addr, err)) return false;
        vm.prev_max_end = vm.max_end_addr;
    } else {
        vm.max_end_addr = vm.prev_max_end = VERIVM_SLICE_MIN_PAYLOAD_ADDR;
    }
    vm.initial_rsp = vm.mem_bytes - 16ULL;

    struct kvm_userspace_memory_region region{};
    region.flags = enable_dirty_log ? KVM_MEM_LOG_DIRTY_PAGES : 0U;
    region.memory_size = vm.mem_bytes;
    region.userspace_addr = reinterpret_cast<std::uint64_t>(guest_mem);
    if (::ioctl(vm.vm_fd.fd, KVM_SET_USER_MEMORY_REGION, &region) < 0) {
        if (enable_dirty_log) {
            enable_dirty_log = false;
            region.flags = 0;
            if (::ioctl(vm.vm_fd.fd, KVM_SET_USER_MEMORY_REGION, &region) < 0) {
                err = std::string("KVM_SET_USER_MEMORY_REGION failed: ") + std::strerror(errno);
                return false;
            }
        } else {
            err = std::string("KVM_SET_USER_MEMORY_REGION failed: ") + std::strerror(errno);
            return false;
        }
    }
    if (enable_dirty_log) {
        vm.dirty_log_enabled = true;
        vm.dirty_bitmap.assign((vm.total_pages + 63ULL) / 64ULL, 0ULL);
    }

    vm.vcpu_fd.reset(::ioctl(vm.vm_fd.fd, KVM_CREATE_VCPU, 0));
    const int vcpu_mmap_size = ::ioctl(vm.kvm_fd.fd, KVM_GET_VCPU_MMAP_SIZE, 0);
    if (vm.vcpu_fd.fd < 0 || vcpu_mmap_size <= 0) { err = "KVM_CREATE_VCPU / MMAP_SIZE failed"; return false; }

    vm.run_mmap.size = static_cast<std::size_t>(vcpu_mmap_size);
    vm.run_mmap.ptr = ::mmap(nullptr, vm.run_mmap.size, PROT_READ | PROT_WRITE, MAP_SHARED, vm.vcpu_fd.fd, 0);
    if (vm.run_mmap.ptr == MAP_FAILED) { err = std::string("vcpu kvm_run mmap failed: ") + std::strerror(errno); return false; }
    vm.run = static_cast<struct kvm_run*>(vm.run_mmap.ptr);

    if (!configure_vcpu_cpuid(vm.kvm_fd.fd, vm.vcpu_fd.fd, err)) return false;
    if (::ioctl(vm.vcpu_fd.fd, KVM_GET_SREGS, &vm.base_sregs) < 0) { err = "KVM_GET_SREGS failed"; return false; }
    verivm_slice_setup_tables_and_sregs(guest_mem, vm.mem_bytes, &vm.base_sregs);
    if (::ioctl(vm.vcpu_fd.fd, KVM_SET_SREGS, &vm.base_sregs) < 0) {
        err = std::string("KVM_SET_SREGS failed: ") + std::strerror(errno);
        return false;
    }
    vm.has_base_fpu = (::ioctl(vm.vcpu_fd.fd, KVM_GET_FPU, &vm.base_fpu) == 0);

    if (vm.dirty_log_enabled) {
        std::fill(vm.dirty_bitmap.begin(), vm.dirty_bitmap.end(), 0ULL);
        struct kvm_dirty_log dl{};
        dl.dirty_bitmap = vm.dirty_bitmap.data();
        if (::ioctl(vm.vm_fd.fd, KVM_GET_DIRTY_LOG, &dl) == 0) clear_dirty_log(vm);
    }
    return true;
}

void reset_slice_guest_memory(PreparedSliceVm& vm) {
    auto* guest_mem = static_cast<std::uint8_t*>(vm.guest_mmap.ptr);
    if (vm.dirty_log_enabled) {
        std::fill(vm.dirty_bitmap.begin(), vm.dirty_bitmap.end(), 0ULL);
        struct kvm_dirty_log dl{};
        dl.dirty_bitmap = vm.dirty_bitmap.data();
        if (::ioctl(vm.vm_fd.fd, KVM_GET_DIRTY_LOG, &dl) == 0) {
            verivm_slice_apply_dirty_bitmap(guest_mem, vm.mem_bytes, vm.clean_prefix.data(),
                                           vm.clean_prefix.size(), vm.dirty_bitmap.data(), vm.dirty_bitmap.size());
            if (vm.prev_input_len > 0ULL) {
                // Host writes to input_addr bypass EPT dirty bits; scrub old input explicitly.
                std::memset(guest_mem + vm.prev_input_addr, 0, vm.prev_input_len);
                vm.prev_input_len = 0;
            }
            clear_dirty_log(vm);
            return;
        }
    }

    std::memcpy(guest_mem, vm.clean_prefix.data(), vm.clean_prefix.size());
    const std::uint64_t end_addr = vm.clean_prefix.size();
    const std::uint64_t span = vm.mem_bytes - end_addr;
    if (span <= 2ULL * 1024ULL * 1024ULL) {
        std::memset(guest_mem + end_addr, 0, span);
        return;
    }
    const std::uint64_t hole_start = (end_addr + 4095ULL) & ~4095ULL;
    const std::uint64_t hole_end = (vm.mem_bytes - verivm_slice_stack_reserve(vm.mem_bytes)) & ~4095ULL;
    if (hole_start > end_addr) std::memset(guest_mem + end_addr, 0, hole_start - end_addr);
    if (hole_end > hole_start) ::madvise(guest_mem + hole_start, hole_end - hole_start, MADV_DONTNEED);
    std::memset(guest_mem + hole_end, 0, vm.mem_bytes - hole_end);
}

SliceResult execute_slice_iteration(PreparedSliceVm& vm,
                                    const std::vector<std::uint8_t>& input_bytes,
                                    std::uint32_t timeout_ms,
                                    std::uint32_t max_output_bytes,
                                    std::uint64_t max_exits,
                                    bool restore_clean,
                                    std::uint64_t init_setup_us,
                                    bool force_vcpu_reset = false) {
    SliceResult res;
    res.guest_mem_bytes = vm.mem_bytes;
    const auto t0 = std::chrono::steady_clock::now();
    auto* guest_mem = static_cast<std::uint8_t*>(vm.guest_mmap.ptr);

    if (restore_clean) reset_slice_guest_memory(vm);
    if (restore_clean || force_vcpu_reset) {
        if (::ioctl(vm.vcpu_fd.fd, KVM_SET_SREGS, &vm.base_sregs) < 0) {
            res.internal_error = std::string("KVM_SET_SREGS reset failed: ") + std::strerror(errno);
            return res;
        }
        if (vm.has_base_fpu) ::ioctl(vm.vcpu_fd.fd, KVM_SET_FPU, &vm.base_fpu);
    }

    std::uint64_t input_addr = 0;
    const std::uint64_t input_len = input_bytes.size();
    if (input_len > 0) {
        input_addr = (vm.max_end_addr + 4095ULL) & ~4095ULL;
        if (input_addr + input_len >= vm.mem_bytes - verivm_slice_stack_reserve(vm.mem_bytes)) {
            res.internal_error = "input payload exceeds guest slice memory";
            return res;
        }
        std::memcpy(guest_mem + input_addr, input_bytes.data(), input_len);
    }
    vm.prev_input_addr = input_addr;
    vm.prev_input_len = input_len;
    *reinterpret_cast<std::uint64_t*>(guest_mem + vm.initial_rsp) = VERIVM_SLICE_TRAMP_ADDR;

    struct kvm_regs regs{};
    regs.rip = vm.entry_rip;
    regs.rsp = vm.initial_rsp;
    regs.rdi = input_addr;
    regs.rsi = input_len;
    regs.rflags = 0x2;
    if (::ioctl(vm.vcpu_fd.fd, KVM_SET_REGS, &regs) < 0) {
        res.internal_error = "KVM_SET_REGS failed";
        return res;
    }

    thread_local ReusableSliceTimer tl_worker_timer;
    ScopedTimerArm timer(tl_worker_timer, vm.run, timeout_ms);
    const auto t_exec_start = std::chrono::steady_clock::now();
    const auto iter_setup_us = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(t_exec_start - t0).count());
    res.setup_us = restore_clean ? iter_setup_us : (init_setup_us + iter_setup_us);
    res.vm_started = true;

    for (;;) {
        if (tl_slice_timed_out != 0) { res.timed_out = true; res.exit_code = 124; break; }
        if (res.kvm_exits >= max_exits) {
            res.timed_out = true;
            res.exit_code = 124;
            res.internal_error = "exceeded maximum KVM exits budget";
            break;
        }
        const int rc = ::ioctl(vm.vcpu_fd.fd, KVM_RUN, 0);
        if (rc < 0) {
            if (errno == EINTR) {
                if (tl_slice_timed_out != 0) { res.timed_out = true; res.exit_code = 124; break; }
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
            if (vm.run->io.direction == KVM_EXIT_IO_OUT) {
                if (vm.run->io.port == VERIVM_PORT_FLUSH) { drain_guest_io_page(guest_mem, res, max_output_bytes); continue; }
                if (vm.run->io.port == VERIVM_PORT_STDOUT) { detail::append_capped(res.stdout_text, io_data, total_bytes, max_output_bytes, res.stdout_truncated); continue; }
                if (vm.run->io.port == VERIVM_PORT_STDERR) { detail::append_capped(res.stderr_text, io_data, total_bytes, max_output_bytes, res.stderr_truncated); continue; }
                if (vm.run->io.port == VERIVM_PORT_EXIT) {
                    if (vm.run->io.size == 4 && vm.run->io.count >= 1) {
                        std::uint32_t code = 0;
                        std::memcpy(&code, io_data, sizeof(code));
                        res.exit_code = static_cast<int>(code);
                    } else {
                        res.exit_code = total_bytes > 0 ? static_cast<int>(io_data[0]) : 0;
                    }
                    break;
                }
            }
            continue;
        }
        if (vm.run->exit_reason == KVM_EXIT_HLT) { res.exit_code = 0; break; }
        res.faulted = true;
        res.exit_code = 139;
        res.internal_error = "KVM hardware fault / unexpected exit reason=" + std::to_string(vm.run->exit_reason);
        break;
    }

    drain_guest_io_page(guest_mem, res, max_output_bytes);
    res.exec_us = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - t_exec_start).count());
    res.total_us = res.setup_us + res.exec_us;
    return res;
}

#pragma pack(push, 1)
struct PoolReqHdr { std::uint32_t payload_len, input_len, timeout_ms, max_output_bytes; };
struct PoolRespHdr {
    std::int32_t exit_code;
    std::uint32_t flags, stdout_len, stderr_len, err_len, setup_us, exec_us;
    std::uint64_t kvm_exits, guest_mem_bytes;
};
#pragma pack(pop)

constexpr std::uint32_t kPoolMaxPayloadBytes = 16U * 1024U * 1024U;
constexpr std::uint32_t kPoolMaxOutputBytes = 16U * 1024U * 1024U;

bool sock_read_exact(int fd, void* dst, std::size_t n) {
    auto* p = static_cast<std::uint8_t*>(dst);
    for (std::size_t off = 0; off < n;) {
        const ssize_t r = ::recv(fd, p + off, n - off, 0);
        if (r > 0) off += static_cast<std::size_t>(r);
        else if (r < 0 && errno == EINTR) continue;
        else return false;
    }
    return true;
}

bool sock_write_all(int fd, const void* src, std::size_t n) {
    const auto* p = static_cast<const std::uint8_t*>(src);
    for (std::size_t off = 0; off < n;) {
        const ssize_t w = ::send(fd, p + off, n - off, MSG_NOSIGNAL);
        if (w > 0) off += static_cast<std::size_t>(w);
        else if (w < 0 && errno == EINTR) continue;
        else return false;
    }
    return true;
}

SliceResult pool_roundtrip(int fd,
                           const std::vector<std::uint8_t>& payload,
                           const std::vector<std::uint8_t>& input,
                           std::uint32_t timeout_ms,
                           std::uint32_t max_output_bytes) {
    SliceResult res;
    const auto t0 = std::chrono::steady_clock::now();
    PoolReqHdr req{static_cast<std::uint32_t>(payload.size()), static_cast<std::uint32_t>(input.size()),
                   timeout_ms, max_output_bytes};
    if (!sock_write_all(fd, &req, sizeof(req)) ||
        (!payload.empty() && !sock_write_all(fd, payload.data(), payload.size())) ||
        (!input.empty() && !sock_write_all(fd, input.data(), input.size()))) {
        res.internal_error = "failed writing slice pool request";
        return res;
    }

    PoolRespHdr resp{};
    if (!sock_read_exact(fd, &resp, sizeof(resp))) {
        res.internal_error = "failed reading slice pool response header";
        return res;
    }
    if (resp.stdout_len > kPoolMaxOutputBytes || resp.stderr_len > kPoolMaxOutputBytes || resp.err_len > 65536U) {
        res.internal_error = "oversized slice pool response";
        return res;
    }
    res.stdout_text.resize(resp.stdout_len);
    res.stderr_text.resize(resp.stderr_len);
    res.internal_error.resize(resp.err_len);
    if ((resp.stdout_len > 0 && !sock_read_exact(fd, res.stdout_text.data(), resp.stdout_len)) ||
        (resp.stderr_len > 0 && !sock_read_exact(fd, res.stderr_text.data(), resp.stderr_len)) ||
        (resp.err_len > 0 && !sock_read_exact(fd, res.internal_error.data(), resp.err_len))) {
        res.internal_error = "truncated slice pool response body";
        return res;
    }

    res.vm_started = (resp.flags & 1U) != 0U;
    res.timed_out = (resp.flags & 2U) != 0U;
    res.faulted = (resp.flags & 4U) != 0U;
    res.stdout_truncated = (resp.flags & 8U) != 0U;
    res.stderr_truncated = (resp.flags & 16U) != 0U;
    res.exit_code = resp.exit_code;
    res.setup_us = resp.setup_us;
    res.exec_us = resp.exec_us;
    res.total_us = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - t0).count());
    res.kvm_exits = resp.kvm_exits;
    res.guest_mem_bytes = resp.guest_mem_bytes;
    return res;
}

volatile std::sig_atomic_t g_pool_stop = 0;
void on_pool_stop_signal(int) { g_pool_stop = 1; }

SliceResult execute_on_pooled_slot(PreparedSliceVm& slot,
                                   const std::vector<std::uint8_t>& payload,
                                   const std::vector<std::uint8_t>& input,
                                   std::uint32_t timeout_ms,
                                   std::uint32_t max_output_bytes,
                                   std::uint64_t max_exits) {
    if (!slot.loaded_payload.empty() && slot.loaded_payload == payload) {
        return execute_slice_iteration(slot, input, timeout_ms, max_output_bytes, max_exits, true, 0ULL, true);
    }

    const auto t_prep0 = std::chrono::steady_clock::now();
    auto* guest_mem = static_cast<std::uint8_t*>(slot.guest_mmap.ptr);
    if (!slot.loaded_payload.empty()) {
        reset_slice_guest_memory(slot);
        if (slot.prev_max_end > VERIVM_SLICE_MIN_PAYLOAD_ADDR) {
            std::memset(guest_mem + VERIVM_SLICE_MIN_PAYLOAD_ADDR, 0, slot.prev_max_end - VERIVM_SLICE_MIN_PAYLOAD_ADDR);
        }
    }

    SliceResult fail;
    fail.guest_mem_bytes = slot.mem_bytes;
    if (!load_payload_into_guest(payload, guest_mem, slot.mem_bytes, slot.entry_rip, slot.max_end_addr, fail.internal_error)) {
        slot.loaded_payload.clear();
        slot.prev_max_end = VERIVM_SLICE_MIN_PAYLOAD_ADDR;
        return fail;
    }
    slot.clean_prefix.assign(guest_mem, guest_mem + slot.max_end_addr);
    slot.prev_max_end = slot.max_end_addr;
    slot.loaded_payload = payload;

    const auto swap_us = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - t_prep0).count());
    return execute_slice_iteration(slot, input, timeout_ms, max_output_bytes, max_exits, false, swap_us, true);
}

}  // namespace

bool compile_cpp_slice(const std::string& src_path,
                       const std::string& include_dir,
                       std::vector<std::uint8_t>& out_elf,
                       std::string& err) {
    std::error_code ec;
    if (!fs::is_regular_file(src_path, ec)) { err = "slice source file not found: " + src_path; return false; }

    detail::ScopedTempDir cleanup;
    if (!detail::make_temp_dir("verivm-slice-XXXXXX", cleanup.path, err)) return false;

    const fs::path elf_path = cleanup.path / "slice.elf";
    int pipe_fd[2] = {-1, -1};
    if (::pipe(pipe_fd) != 0) { err = "pipe failed"; return false; }
    const pid_t pid = ::fork();
    if (pid < 0) { ::close(pipe_fd[0]); ::close(pipe_fd[1]); err = "fork failed"; return false; }
    if (pid == 0) {
        ::dup2(pipe_fd[1], STDOUT_FILENO);
        ::dup2(pipe_fd[1], STDERR_FILENO);
        ::close(pipe_fd[0]);
        ::close(pipe_fd[1]);
        const std::string inc_flag = "-I" + include_dir;
        const char* argv[] = {
            "g++", "-x", "c++", "-O2", "-std=c++20", "-ffreestanding", "-fno-pie", "-no-pie",
            "-nostdlib", "-fno-exceptions", "-fno-rtti", "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables", "-m64", "-mno-red-zone", inc_flag.c_str(),
            "-Wl,--build-id=none", "-Wl,-z,max-page-size=0x1000", "-Wl,-Ttext=0x10000",
            "-Wl,-e,slice_main", src_path.c_str(), "-o", elf_path.c_str(), nullptr,
        };
        ::execvp("g++", const_cast<char* const*>(argv));
        ::_exit(127);
    }

    ::close(pipe_fd[1]);
    std::string compiler_out;
    char rbuf[1024];
    for (;;) {
        const ssize_t n = ::read(pipe_fd[0], rbuf, sizeof(rbuf));
        if (n > 0) compiler_out.append(rbuf, static_cast<std::size_t>(n));
        else if (n == 0 || errno != EINTR) break;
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
    const auto t0 = std::chrono::steady_clock::now();
    std::vector<std::uint8_t> payload_storage;
    const std::vector<std::uint8_t>* payload_ptr = nullptr;
    SliceResult fail;
    if (!resolve_payload(config, payload_storage, payload_ptr, fail.internal_error)) return fail;

    if (!config.pool_socket_path.empty()) {
        const ScopedFd fd(detail::connect_unix_socket(config.pool_socket_path, fail.internal_error));
        if (fd.fd < 0) return fail;
        return pool_roundtrip(fd.fd, *payload_ptr, config.input_bytes, config.timeout_ms, config.max_output_bytes);
    }

    PreparedSliceVm vm;
    if (!prepare_slice_vm(config, *payload_ptr, false, vm, fail.internal_error)) return fail;
    const auto init_us = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - t0).count());
    return execute_slice_iteration(vm, config.input_bytes, config.timeout_ms,
                                   config.max_output_bytes, config.max_exits, false, init_us);
}

std::vector<SliceResult> KvmSliceBackend::run_slice_batch(
    const SliceConfig& base_config,
    const std::vector<std::vector<std::uint8_t>>& inputs) const {
    std::vector<SliceResult> results;
    if (inputs.empty()) return results;
    results.reserve(inputs.size());

    const auto t0 = std::chrono::steady_clock::now();
    std::vector<std::uint8_t> payload_storage;
    const std::vector<std::uint8_t>* payload_ptr = nullptr;
    SliceResult fail;
    if (!resolve_payload(base_config, payload_storage, payload_ptr, fail.internal_error)) {
        results.resize(inputs.size(), fail);
        return results;
    }

    if (!base_config.pool_socket_path.empty()) {
        const ScopedFd fd(detail::connect_unix_socket(base_config.pool_socket_path, fail.internal_error));
        if (fd.fd < 0) { results.resize(inputs.size(), fail); return results; }
        for (const auto& inp : inputs) {
            results.push_back(pool_roundtrip(fd.fd, *payload_ptr, inp, base_config.timeout_ms, base_config.max_output_bytes));
        }
        return results;
    }

    PreparedSliceVm vm;
    if (!prepare_slice_vm(base_config, *payload_ptr, inputs.size() > 1, vm, fail.internal_error)) {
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

ExecutionResult KvmSliceBackend::execute(const RunConfig&, const std::string&) {
    ExecutionResult out;
    out.internal_error = "KvmSliceBackend expects SliceConfig via run_slice()";
    return out;
}

int run_slice_pool_server(const std::string& socket_path,
                          const SlicePoolConfig& config,
                          std::string& err) {
    ::signal(SIGPIPE, SIG_IGN);
    struct sigaction sa{};
    sa.sa_handler = on_pool_stop_signal;
    sigemptyset(&sa.sa_mask);
    ::sigaction(SIGINT, &sa, nullptr);
    ::sigaction(SIGTERM, &sa, nullptr);
    g_pool_stop = 0;

    const std::uint32_t slot_count = std::clamp(config.slots, 1U, 1024U);
    SliceConfig slot_cfg;
    slot_cfg.memory_kb = std::max(128U, config.memory_kb);
    slot_cfg.max_exits = config.max_exits;

    std::vector<std::unique_ptr<PreparedSliceVm>> slots;
    slots.reserve(slot_count);
    std::deque<PreparedSliceVm*> free_slots;
    std::mutex pool_mu;
    std::condition_variable pool_cv;

    const std::vector<std::uint8_t> empty_payload;
    for (std::uint32_t i = 0; i < slot_count; ++i) {
        auto vm = std::make_unique<PreparedSliceVm>();
        if (!prepare_slice_vm(slot_cfg, empty_payload, true, *vm, err)) return 3;
        free_slots.push_back(vm.get());
        slots.push_back(std::move(vm));
    }

    const ScopedFd listen_fd(detail::bind_listen_unix_socket(socket_path, 128, err));
    if (listen_fd.fd < 0) return err.find("invalid") != std::string::npos ? 2 : 3;

    std::atomic<std::uint64_t> active_workers{0};
    auto handle_client = [&](int client_fd) {
        struct Guard {
            std::atomic<std::uint64_t>& c;
            ~Guard() { c.fetch_sub(1, std::memory_order_acq_rel); }
        } guard{active_workers};
        const ScopedFd cfd(client_fd);
        // Reuse buffers across sequential requests on persistent connections (0 hot-path heap allocs).
        std::vector<std::uint8_t> payload, input;

        for (;;) {
            if (g_pool_stop != 0) break;
            struct pollfd cpfd{cfd.fd, POLLIN, 0};
            const int cprc = ::poll(&cpfd, 1, 100);
            if (cprc == 0) continue;
            if (cprc < 0) { if (errno == EINTR) continue; break; }

            PoolReqHdr req{};
            if (!sock_read_exact(cfd.fd, &req, sizeof(req))) break;
            if (req.payload_len == 0 || req.payload_len > kPoolMaxPayloadBytes ||
                req.input_len > kPoolMaxPayloadBytes) break;

            payload.resize(req.payload_len);
            input.resize(req.input_len);
            if (!sock_read_exact(cfd.fd, payload.data(), payload.size()) ||
                (!input.empty() && !sock_read_exact(cfd.fd, input.data(), input.size()))) break;

            PreparedSliceVm* slot = nullptr;
            {
                std::unique_lock<std::mutex> lk(pool_mu);
                pool_cv.wait(lk, [&] { return !free_slots.empty() || g_pool_stop != 0; });
                if (g_pool_stop != 0 && free_slots.empty()) break;
                slot = free_slots.front();
                free_slots.pop_front();
            }

            const SliceResult sr = execute_on_pooled_slot(
                *slot, payload, input, std::max(1U, req.timeout_ms),
                std::clamp(req.max_output_bytes, 1024U, kPoolMaxOutputBytes), config.max_exits);
            {
                std::lock_guard<std::mutex> lk(pool_mu);
                free_slots.push_back(slot);
            }
            pool_cv.notify_one();

            PoolRespHdr resp{};
            resp.exit_code = sr.exit_code;
            resp.flags = (sr.vm_started ? 1U : 0U) | (sr.timed_out ? 2U : 0U) |
                         (sr.faulted ? 4U : 0U) | (sr.stdout_truncated ? 8U : 0U) |
                         (sr.stderr_truncated ? 16U : 0U);
            resp.stdout_len = static_cast<std::uint32_t>(sr.stdout_text.size());
            resp.stderr_len = static_cast<std::uint32_t>(sr.stderr_text.size());
            resp.err_len = static_cast<std::uint32_t>(std::min<std::size_t>(sr.internal_error.size(), 65535U));
            resp.setup_us = static_cast<std::uint32_t>(std::min<std::uint64_t>(sr.setup_us, UINT32_MAX));
            resp.exec_us = static_cast<std::uint32_t>(std::min<std::uint64_t>(sr.exec_us, UINT32_MAX));
            resp.kvm_exits = sr.kvm_exits;
            resp.guest_mem_bytes = sr.guest_mem_bytes;

            if (!sock_write_all(cfd.fd, &resp, sizeof(resp)) ||
                (resp.stdout_len > 0 && !sock_write_all(cfd.fd, sr.stdout_text.data(), resp.stdout_len)) ||
                (resp.stderr_len > 0 && !sock_write_all(cfd.fd, sr.stderr_text.data(), resp.stderr_len)) ||
                (resp.err_len > 0 && !sock_write_all(cfd.fd, sr.internal_error.data(), resp.err_len))) break;
        }
    };

    while (g_pool_stop == 0) {
        struct pollfd pfd{listen_fd.fd, POLLIN, 0};
        if (::poll(&pfd, 1, 100) <= 0) continue;
        const int client_fd = ::accept4(listen_fd.fd, nullptr, nullptr, SOCK_CLOEXEC);
        if (client_fd >= 0) {
            active_workers.fetch_add(1, std::memory_order_acq_rel);
            std::thread(handle_client, client_fd).detach();
        }
    }

    pool_cv.notify_all();
    ::unlink(socket_path.c_str());
    ::shutdown(listen_fd.fd, SHUT_RDWR);
    while (active_workers.load(std::memory_order_acquire) > 0) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return 0;
}

}  // namespace verivm
