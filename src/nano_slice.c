#define _GNU_SOURCE
#include <elf.h>
#include <linux/kvm.h>
#include <stddef.h>
#include <stdint.h>

#ifdef VERIVM_NANO_NOSTDLIB
#include <sys/syscall.h>

#ifndef O_RDONLY
#define O_RDONLY 0
#define O_RDWR 2
#define O_CLOEXEC 02000000
#define AT_FDCWD -100
#define SEEK_END 2
#define PROT_READ 1
#define PROT_WRITE 2
#define MAP_SHARED 0x01
#define MAP_PRIVATE 0x02
#define MAP_ANONYMOUS 0x20
#define MAP_NORESERVE 0x4000
#define MAP_FAILED ((void*)-1)
#define MADV_NOHUGEPAGE 15
#define CLOCK_MONOTONIC 1
#define ITIMER_REAL 0
#define SIGALRM 14
#define EINTR 4
#endif

static int g_errno = 0;
typedef long ssize_t;
typedef int sig_atomic_t;

static inline long nano_sys(long nr, long a1, long a2, long a3, long a4, long a5, long a6) {
    long ret;
    register long r10 __asm__("r10") = a4;
    register long r8 __asm__("r8") = a5;
    register long r9 __asm__("r9") = a6;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    if (ret < 0 && ret >= -4095) { g_errno = (int)(-ret); return -1; }
    return ret;
}

static inline int nano_open(const char* path, int flags) { return (int)nano_sys(SYS_openat, AT_FDCWD, (long)path, flags, 0, 0, 0); }
static inline int nano_close(int fd) { return (int)nano_sys(SYS_close, fd, 0, 0, 0, 0, 0); }
static inline ssize_t nano_write(int fd, const void* buf, size_t len) { return nano_sys(SYS_write, fd, (long)buf, (long)len, 0, 0, 0); }
static inline long long nano_lseek_end(int fd) { return (long long)nano_sys(SYS_lseek, fd, 0, SEEK_END, 0, 0, 0); }
static inline int nano_ioctl(int fd, unsigned long req, long arg) { return (int)nano_sys(SYS_ioctl, fd, (long)req, arg, 0, 0, 0); }
static inline int nano_munmap(void* addr, size_t len) { return (int)nano_sys(SYS_munmap, (long)addr, (long)len, 0, 0, 0, 0); }
static inline int nano_madvise(void* addr, size_t len, int adv) { return (int)nano_sys(SYS_madvise, (long)addr, (long)len, adv, 0, 0, 0); }
#define nano_errno g_errno

static void* nano_mmap(void* addr, size_t len, int prot, int flags, int fd, long off) {
    long r = nano_sys(SYS_mmap, (long)addr, (long)len, prot, flags, fd, off);
    return r < 0 ? MAP_FAILED : (void*)r;
}

struct nano_timespec { long tv_sec, tv_nsec; };
struct nano_timeval { long tv_sec, tv_usec; };
struct nano_itimerval { struct nano_timeval it_interval, it_value; };
struct nano_sigaction { void (*sa_handler)(int); unsigned long sa_flags; void (*sa_restorer)(void); uint64_t sa_mask; };
static inline int nano_setitimer_real(const struct nano_itimerval* itv) { return (int)nano_sys(SYS_setitimer, ITIMER_REAL, (long)itv, 0, 0, 0, 0); }

__attribute__((naked)) static void nano_sigreturn(void) { __asm__ volatile("mov $15, %eax\nsyscall\n"); }

static int nano_install_sigalrm(void (*fn)(int)) {
    struct nano_sigaction sa = {fn, 0x04000000UL, nano_sigreturn, 0};
    return (int)nano_sys(SYS_rt_sigaction, SIGALRM, (long)&sa, 0, sizeof(uint64_t), 0, 0);
}

static uint64_t now_us(void) {
    struct nano_timespec ts;
    nano_sys(SYS_clock_gettime, CLOCK_MONOTONIC, (long)&ts, 0, 0, 0, 0);
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000ULL;
}

static void* nano_memcpy(void* dst, const void* src, size_t n) {
    uint8_t* d = (uint8_t*)dst;
    const uint8_t* s = (const uint8_t*)src;
    while (n >= 8) { *(uint64_t*)d = *(const uint64_t*)s; d += 8; s += 8; n -= 8; }
    while (n--) *d++ = *s++;
    return dst;
}

static void* nano_memset(void* dst, int v, size_t n) {
    uint8_t* d = (uint8_t*)dst;
    uint8_t b = (uint8_t)v;
    uint64_t b8 = (uint64_t)b * 0x0101010101010101ULL;
    while (n >= 8) { *(uint64_t*)d = b8; d += 8; n -= 8; }
    while (n--) *d++ = b;
    return dst;
}

static size_t nano_strlen(const char* s) { size_t n = 0; while (s[n]) ++n; return n; }
static int nano_strcmp(const char* a, const char* b) {
    while (*a && *a == *b) { ++a; ++b; }
    return (int)(uint8_t)*a - (int)(uint8_t)*b;
}

#define memcpy nano_memcpy
#define memset nano_memset
#define strlen nano_strlen
#define strcmp nano_strcmp

#else  // !VERIVM_NANO_NOSTDLIB

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define nano_open(p, f)       open(p, f)
#define nano_close(fd)        close(fd)
#define nano_write(fd, b, l)  write(fd, b, l)
#define nano_lseek_end(fd)    ((long long)lseek(fd, 0, SEEK_END))
#define nano_ioctl(fd, r, a)  ioctl(fd, r, a)
#define nano_mmap(a, l, p, f, fd, o) mmap(a, l, p, f, fd, o)
#define nano_munmap(a, l)     munmap(a, l)
#define nano_madvise(a, l, v) madvise(a, l, v)
#define nano_itimerval itimerval
#define nano_setitimer_real(itv) setitimer(ITIMER_REAL, itv, NULL)
#define nano_errno errno

static int nano_install_sigalrm(void (*fn)(int)) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = fn;
    return sigaction(SIGALRM, &sa, NULL);
}

static uint64_t now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000ULL;
}

#endif  // VERIVM_NANO_NOSTDLIB

#include "slice_layout.h"

static void drain_nano_io_page(uint8_t* mem, char* outbuf, size_t outcap, size_t* outlen, int quiet) {
    struct verivm_io_page* io = (struct verivm_io_page*)(mem + VERIVM_IO_PAGE_ADDR);
    if (io->magic != VERIVM_IO_MAGIC) return;
    if (io->stdout_len > 0U) {
        size_t n = io->stdout_len <= VERIVM_IO_CAP ? io->stdout_len : VERIVM_IO_CAP;
        size_t take = n < (outcap - *outlen) ? n : (outcap - *outlen);
        if (take > 0U) { memcpy(outbuf + *outlen, io->stdout_buf, take); *outlen += take; }
        io->stdout_len = 0;
    }
    if (io->stderr_len > 0U && !quiet) {
        size_t n = io->stderr_len <= VERIVM_IO_CAP ? io->stderr_len : VERIVM_IO_CAP;
        ssize_t ignored = nano_write(2, io->stderr_buf, n);
        (void)ignored;
        io->stderr_len = 0;
    }
}

static volatile sig_atomic_t g_timed_out = 0;
static struct kvm_run* g_run = NULL;

static void on_sigalrm(int sig) {
    (void)sig;
    g_timed_out = 1;
    if (g_run != NULL) __atomic_store_n(&g_run->immediate_exit, 1, __ATOMIC_RELEASE);
}

static int setup_cpuid(int kvm_fd, int vcpu_fd) {
    _Alignas(struct kvm_cpuid2) uint8_t fast_buf[
        sizeof(struct kvm_cpuid2) + 4 * sizeof(struct kvm_cpuid_entry2)];
    verivm_slice_fill_fast_cpuid(fast_buf);
    if (nano_ioctl(vcpu_fd, KVM_SET_CPUID2, (long)fast_buf) == 0) return 0;

    for (uint32_t cap = 128; cap <= 1024; cap *= 2) {
        size_t sz = sizeof(struct kvm_cpuid2) + (size_t)cap * sizeof(struct kvm_cpuid_entry2);
        struct kvm_cpuid2* cpuid = (struct kvm_cpuid2*)nano_mmap(
            NULL, sz, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
        if (cpuid == MAP_FAILED) return -1;
        cpuid->nent = cap;
        if (nano_ioctl(kvm_fd, KVM_GET_SUPPORTED_CPUID, (long)cpuid) < 0) {
            int err = nano_errno;
            nano_munmap(cpuid, sz);
            if (err == 7 /* E2BIG */) continue;
            return -1;
        }
        int rc = nano_ioctl(vcpu_fd, KVM_SET_CPUID2, (long)cpuid);
        nano_munmap(cpuid, sz);
        return rc == 0 ? 0 : -1;
    }
    return -1;
}

static void sort_u64(uint64_t* a, size_t n) {
    for (size_t i = 1; i < n; ++i) {
        uint64_t k = a[i];
        size_t j = i;
        while (j > 0 && a[j - 1] > k) { a[j] = a[j - 1]; --j; }
        a[j] = k;
    }
}

static char* append_str(char* p, const char* s) { while (*s) *p++ = *s++; return p; }
static char* append_u64(char* p, uint64_t v) {
    char tmp[24];
    int n = 0;
    do { tmp[n++] = (char)('0' + (v % 10ULL)); v /= 10ULL; } while (v > 0ULL);
    while (n-- > 0) *p++ = tmp[n];
    return p;
}

static int parse_u32(const char* s, uint32_t min_v, uint32_t* out) {
    if (!s || !*s) return -1;
    uint64_t v = 0;
    for (const char* p = s; *p; ++p) {
        if (*p < '0' || *p > '9') return -1;
        v = v * 10ULL + (uint64_t)(*p - '0');
        if (v > 0xFFFFFFFFULL) return -1;
    }
    if (v < (uint64_t)min_v) return -1;
    *out = (uint32_t)v;
    return 0;
}

static void clear_dirty(int vm_fd, int manual_dirty, uint64_t total_pages, uint64_t* dirty_bmap) {
    if (!manual_dirty) return;
#ifdef KVM_CLEAR_DIRTY_LOG
    struct kvm_clear_dirty_log cl;
    memset(&cl, 0, sizeof(cl));
    cl.num_pages = (uint32_t)total_pages;
    cl.dirty_bitmap = dirty_bmap;
    nano_ioctl(vm_fd, KVM_CLEAR_DIRTY_LOG, (long)&cl);
#endif
}

static int nano_main(int argc, char** argv) {
    const char *bin_path = NULL, *input_text = "";
    uint32_t mem_kb = 256, timeout_ms = 2000, repeat = 1;
    int quiet = 0;

    for (int i = 1; i < argc; ++i) {
        const char* a = argv[i];
        if (strcmp(a, "--bin") == 0 && i + 1 < argc) bin_path = argv[++i];
        else if (strcmp(a, "--input") == 0 && i + 1 < argc) input_text = argv[++i];
        else if (strcmp(a, "--mem-kb") == 0 && i + 1 < argc) { if (parse_u32(argv[++i], 128, &mem_kb) != 0) return 2; }
        else if (strcmp(a, "--timeout-ms") == 0 && i + 1 < argc) { if (parse_u32(argv[++i], 1, &timeout_ms) != 0) return 2; }
        else if (strcmp(a, "--repeat") == 0 && i + 1 < argc) { if (parse_u32(argv[++i], 1, &repeat) != 0) return 2; }
        else if (strcmp(a, "--quiet") == 0) quiet = 1;
        else if (a[0] != '-' && !bin_path) bin_path = a;
        else return 2;
    }
    if (!bin_path) return 2;

    uint64_t mem_bytes = verivm_slice_align_mem_bytes(0, mem_kb);
    int bin_fd = nano_open(bin_path, O_RDONLY);
    if (bin_fd < 0) return 3;
    long long bin_sz = nano_lseek_end(bin_fd);
    if (bin_sz <= 0 || (uint64_t)bin_sz > mem_bytes) { nano_close(bin_fd); return 3; }
    uint8_t* payload = (uint8_t*)nano_mmap(NULL, (size_t)bin_sz, PROT_READ, MAP_PRIVATE, bin_fd, 0);
    nano_close(bin_fd);
    if (payload == MAP_FAILED) return 3;

    uint64_t t_start = now_us();
    int kvm_fd = nano_open("/dev/kvm", O_RDWR | O_CLOEXEC);
    int vm_fd = -1, vcpu_fd = -1, vcpu_sz = 0, rc_exit = 3;
    uint8_t* mem = (uint8_t*)MAP_FAILED;
    struct kvm_run* run = (struct kvm_run*)MAP_FAILED;
    void* scratch = MAP_FAILED;
    size_t scratch_bytes = 0;

    if (kvm_fd < 0) { nano_munmap(payload, (size_t)bin_sz); return 3; }
    vm_fd = nano_ioctl(kvm_fd, KVM_CREATE_VM, 0);
    if (vm_fd < 0) goto cleanup;

    int manual_dirty = 0;
    if (repeat > 1U) {
#ifdef KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2
        if (nano_ioctl(kvm_fd, KVM_CHECK_EXTENSION, KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2) > 0) {
            struct kvm_enable_cap cap;
            memset(&cap, 0, sizeof(cap));
            cap.cap = KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2;
            cap.args[0] = 1;
            manual_dirty = (nano_ioctl(vm_fd, KVM_ENABLE_CAP, (long)&cap) == 0);
        }
#endif
    }

    mem = (uint8_t*)nano_mmap(NULL, (size_t)mem_bytes, PROT_READ | PROT_WRITE,
                              MAP_ANONYMOUS | MAP_PRIVATE | MAP_NORESERVE, -1, 0);
    if (mem == MAP_FAILED) goto cleanup;
    nano_madvise(mem, (size_t)mem_bytes, MADV_NOHUGEPAGE);

    uint64_t entry_rip = 0, max_end = 0;
    int load_rc = verivm_slice_load_payload(payload, (size_t)bin_sz, mem, mem_bytes, &entry_rip, &max_end, NULL);
    nano_munmap(payload, (size_t)bin_sz);
    payload = NULL;
    if (load_rc != 0) goto cleanup;

    int dirty_enabled = (repeat > 1U) ? 1 : 0;
    struct kvm_userspace_memory_region reg;
    memset(&reg, 0, sizeof(reg));
    reg.flags = dirty_enabled ? KVM_MEM_LOG_DIRTY_PAGES : 0U;
    reg.memory_size = mem_bytes;
    reg.userspace_addr = (uint64_t)(uintptr_t)mem;
    if (nano_ioctl(vm_fd, KVM_SET_USER_MEMORY_REGION, (long)&reg) < 0) {
        if (!dirty_enabled) goto cleanup;
        dirty_enabled = 0;
        reg.flags = 0U;
        if (nano_ioctl(vm_fd, KVM_SET_USER_MEMORY_REGION, (long)&reg) < 0) goto cleanup;
    }

    vcpu_fd = nano_ioctl(vm_fd, KVM_CREATE_VCPU, 0);
    vcpu_sz = nano_ioctl(kvm_fd, KVM_GET_VCPU_MMAP_SIZE, 0);
    if (vcpu_fd < 0 || vcpu_sz <= 0) goto cleanup;
    run = (struct kvm_run*)nano_mmap(NULL, (size_t)vcpu_sz, PROT_READ | PROT_WRITE, MAP_SHARED, vcpu_fd, 0);
    if (run == MAP_FAILED || setup_cpuid(kvm_fd, vcpu_fd) != 0) goto cleanup;

    struct kvm_sregs base_sregs;
    if (nano_ioctl(vcpu_fd, KVM_GET_SREGS, (long)&base_sregs) < 0) goto cleanup;
    verivm_slice_setup_tables_and_sregs(mem, mem_bytes, &base_sregs);
    if (nano_ioctl(vcpu_fd, KVM_SET_SREGS, (long)&base_sregs) < 0) goto cleanup;

    uint64_t total_pages = mem_bytes / 4096ULL;
    size_t bmap_words = (size_t)((total_pages + 63ULL) / 64ULL);
    size_t prefix_aligned = (size_t)((max_end + 7ULL) & ~7ULL);
    size_t bmap_bytes = bmap_words * sizeof(uint64_t);
    uint8_t* clean_prefix = NULL;
    uint64_t* dirty_bmap = NULL;
    uint64_t* run_us = NULL;

    if (repeat > 1U) {
        scratch_bytes = prefix_aligned + bmap_bytes + (size_t)repeat * sizeof(uint64_t);
        scratch = nano_mmap(NULL, scratch_bytes, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
        if (scratch == MAP_FAILED) goto cleanup;
        clean_prefix = (uint8_t*)scratch;
        dirty_bmap = (uint64_t*)(clean_prefix + prefix_aligned);
        run_us = (uint64_t*)((uint8_t*)dirty_bmap + bmap_bytes);
        memcpy(clean_prefix, mem, (size_t)max_end);
        if (dirty_enabled) {
            struct kvm_dirty_log dl;
            memset(&dl, 0, sizeof(dl));
            dl.dirty_bitmap = dirty_bmap;
            if (nano_ioctl(vm_fd, KVM_GET_DIRTY_LOG, (long)&dl) == 0) clear_dirty(vm_fd, manual_dirty, total_pages, dirty_bmap);
        }
    }

    size_t in_len = strlen(input_text);
    uint64_t in_addr = 0;
    if (in_len > 0U) {
        in_addr = (max_end + 4095ULL) & ~4095ULL;
        if (in_addr + in_len >= mem_bytes - verivm_slice_stack_reserve(mem_bytes)) goto cleanup;
    }

    nano_install_sigalrm(on_sigalrm);
    g_run = run;
    uint64_t setup_us = now_us() - t_start;
    int final_exit = 0;
    char outbuf[4096];
    size_t outlen = 0;

    for (uint32_t iter = 0; iter < repeat; ++iter) {
        uint64_t it0 = now_us();
        if (iter > 0U && clean_prefix) {
            int ok_log = 0;
            if (dirty_enabled && dirty_bmap) {
                memset(dirty_bmap, 0, bmap_bytes);
                struct kvm_dirty_log dl;
                memset(&dl, 0, sizeof(dl));
                dl.dirty_bitmap = dirty_bmap;
                if (nano_ioctl(vm_fd, KVM_GET_DIRTY_LOG, (long)&dl) == 0) {
                    verivm_slice_apply_dirty_bitmap(mem, mem_bytes, clean_prefix, (size_t)max_end, dirty_bmap, bmap_words);
                    clear_dirty(vm_fd, manual_dirty, total_pages, dirty_bmap);
                    ok_log = 1;
                }
            }
            if (!ok_log) {
                memcpy(mem, clean_prefix, (size_t)max_end);
                memset(mem + max_end, 0, (size_t)(mem_bytes - max_end));
            }
            if (nano_ioctl(vcpu_fd, KVM_SET_SREGS, (long)&base_sregs) < 0) { final_exit = 3; break; }
        }
        if (in_len > 0U) memcpy(mem + in_addr, input_text, in_len);

        uint64_t initial_rsp = mem_bytes - 16ULL;
        *(uint64_t*)(mem + initial_rsp) = VERIVM_SLICE_TRAMP_ADDR;
        struct kvm_regs regs;
        memset(&regs, 0, sizeof(regs));
        regs.rip = entry_rip; regs.rsp = initial_rsp; regs.rdi = in_addr; regs.rsi = in_len; regs.rflags = 2ULL;
        if (nano_ioctl(vcpu_fd, KVM_SET_REGS, (long)&regs) < 0) { final_exit = 3; break; }

        g_timed_out = 0;
        __atomic_store_n(&run->immediate_exit, 0, __ATOMIC_RELEASE);
        struct nano_itimerval itv;
        memset(&itv, 0, sizeof(itv));
        itv.it_value.tv_sec = (long)(timeout_ms / 1000U);
        itv.it_value.tv_usec = (long)((timeout_ms % 1000U) * 1000U);
        nano_setitimer_real(&itv);

        outlen = 0;
        int code = 1;
        for (;;) {
            if (g_timed_out) { code = 124; break; }
            int rc = nano_ioctl(vcpu_fd, KVM_RUN, 0);
            if (rc < 0) {
                if (nano_errno == EINTR) { if (g_timed_out) { code = 124; break; } continue; }
                code = 139;
                break;
            }
            if (run->exit_reason == KVM_EXIT_IO && run->io.direction == KVM_EXIT_IO_OUT) {
                const uint8_t* p = (const uint8_t*)run + run->io.data_offset;
                if (run->io.port == VERIVM_PORT_FLUSH) drain_nano_io_page(mem, outbuf, sizeof(outbuf), &outlen, quiet);
                else if (run->io.port == VERIVM_PORT_STDOUT) {
                    size_t nb = (size_t)run->io.count * run->io.size;
                    size_t take = nb < (sizeof(outbuf) - outlen) ? nb : (sizeof(outbuf) - outlen);
                    if (take > 0U) { memcpy(outbuf + outlen, p, take); outlen += take; }
                } else if (run->io.port == VERIVM_PORT_STDERR && !quiet) {
                    ssize_t ignored = nano_write(2, p, (size_t)run->io.count * run->io.size);
                    (void)ignored;
                } else if (run->io.port == VERIVM_PORT_EXIT) {
                    if (run->io.size == 4 && run->io.count >= 1U) {
                        uint32_t tmp32 = 0;
                        memcpy(&tmp32, p, sizeof(tmp32));
                        code = (int)tmp32;
                    } else code = (int)p[0];
                    break;
                }
            } else if (run->exit_reason == KVM_EXIT_HLT) { code = 0; break; }
            else { code = 139; break; }
        }

        drain_nano_io_page(mem, outbuf, sizeof(outbuf), &outlen, quiet);
        struct nano_itimerval off;
        memset(&off, 0, sizeof(off));
        nano_setitimer_real(&off);
        if (run_us) run_us[iter] = now_us() - it0;
        final_exit = code;
        if (code != 0 && repeat > 1U) break;
    }

    if (!quiet && outlen > 0U) { ssize_t ignored = nano_write(1, outbuf, outlen); (void)ignored; }
    if (!quiet && repeat > 1U && run_us) {
        uint64_t total_exec = now_us() - t_start;
        sort_u64(run_us, repeat);
        char msg[256];
        char* p = append_str(msg, "verivm-nano repeat=");
        p = append_u64(p, repeat); p = append_str(p, " mem_kb="); p = append_u64(p, mem_kb);
        p = append_str(p, " setup_us="); p = append_u64(p, setup_us);
        p = append_str(p, " warm_min_us="); p = append_u64(p, run_us[0]);
        p = append_str(p, " warm_median_us="); p = append_u64(p, run_us[repeat / 2U]);
        p = append_str(p, " warm_max_us="); p = append_u64(p, run_us[repeat - 1U]);
        p = append_str(p, " batch_total_us="); p = append_u64(p, total_exec);
        *p++ = '\n';
        ssize_t ignored = nano_write(2, msg, (size_t)(p - msg));
        (void)ignored;
    }
    rc_exit = final_exit;

cleanup:
    if (payload) nano_munmap(payload, (size_t)bin_sz);
    if (scratch != MAP_FAILED) nano_munmap(scratch, scratch_bytes);
    if (run != MAP_FAILED) nano_munmap(run, (size_t)vcpu_sz);
    if (vcpu_fd >= 0) nano_close(vcpu_fd);
    if (mem != MAP_FAILED) nano_munmap(mem, (size_t)mem_bytes);
    if (vm_fd >= 0) nano_close(vm_fd);
    nano_close(kvm_fd);
    return rc_exit;
}

#ifdef VERIVM_NANO_NOSTDLIB
__attribute__((used)) static void nano_entry_c(long* sp) {
    int rc = nano_main((int)sp[0], (char**)(sp + 1));
    nano_sys(SYS_exit_group, rc, 0, 0, 0, 0, 0);
    for (;;) __asm__ volatile("hlt");
}
__attribute__((naked)) void _start(void) {
    __asm__ volatile("mov %rsp, %rdi\nand $-16, %rsp\ncall nano_entry_c\n");
}
#else
int main(int argc, char** argv) { return nano_main(argc, argv); }
#endif
