#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/kvm.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

enum {
    NANO_PML4_ADDR = 0x1000ULL,
    NANO_PDPT_ADDR = 0x2000ULL,
    NANO_PD_ADDR = 0x3000ULL,
    NANO_PT0_ADDR = 0x4000ULL,
    NANO_GDT_ADDR = 0x5000ULL,
    NANO_TRAMP_ADDR = 0x6000ULL,
    NANO_MIN_ELF_ADDR = 0x8000ULL,
    NANO_FLAT_LOAD_ADDR = 0x10000ULL,
    NANO_PORT_STDOUT = 0xE9U,
    NANO_PORT_STDERR = 0xEAU,
    NANO_PORT_EXIT = 0xF4U
};

static volatile sig_atomic_t g_timed_out = 0;
static struct kvm_run* g_run = NULL;

static void on_sigalrm(int sig) {
    (void)sig;
    g_timed_out = 1;
    if (g_run != NULL) {
        __atomic_store_n(&g_run->immediate_exit, 1, __ATOMIC_RELEASE);
    }
}

static uint64_t now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000ULL;
}

static uint64_t stack_reserve(uint64_t mem_bytes) {
    uint64_t r = mem_bytes / 8ULL;
    if (r < 8192ULL) r = 8192ULL;
    if (r > 65536ULL) r = 65536ULL;
    return r;
}

static int setup_cpuid(int kvm_fd, int vcpu_fd) {
    struct {
        struct kvm_cpuid2 hdr;
        struct kvm_cpuid_entry2 e[4];
    } fast;
    memset(&fast, 0, sizeof(fast));
    fast.hdr.nent = 4;
    fast.e[0].function = 0x0U;
    fast.e[0].eax = 1U;
    fast.e[1].function = 0x1U;
    fast.e[1].edx = (1U << 0) | (1U << 6) | (1U << 24) | (1U << 25) | (1U << 26);
    fast.e[2].function = 0x80000000U;
    fast.e[2].eax = 0x80000001U;
    fast.e[3].function = 0x80000001U;
    fast.e[3].edx = (1U << 29);
    if (ioctl(vcpu_fd, KVM_SET_CPUID2, &fast.hdr) == 0) {
        return 0;
    }

    for (uint32_t cap = 128; cap <= 1024; cap *= 2) {
        size_t sz = sizeof(struct kvm_cpuid2) + (size_t)cap * sizeof(struct kvm_cpuid_entry2);
        struct kvm_cpuid2* cpuid = (struct kvm_cpuid2*)calloc(1, sz);
        if (!cpuid) return -1;
        cpuid->nent = cap;
        if (ioctl(kvm_fd, KVM_GET_SUPPORTED_CPUID, cpuid) < 0) {
            int err = errno;
            free(cpuid);
            if (err == E2BIG) continue;
            return -1;
        }
        int rc = ioctl(vcpu_fd, KVM_SET_CPUID2, cpuid);
        free(cpuid);
        return rc == 0 ? 0 : -1;
    }
    return -1;
}

static void setup_tables_and_sregs(uint8_t* mem, uint64_t mem_bytes, struct kvm_sregs* sregs) {
    uint64_t* pml4 = (uint64_t*)(mem + NANO_PML4_ADDR);
    uint64_t* pdpt = (uint64_t*)(mem + NANO_PDPT_ADDR);
    uint64_t* pd = (uint64_t*)(mem + NANO_PD_ADDR);
    uint64_t* pt0 = (uint64_t*)(mem + NANO_PT0_ADDR);

    pml4[0] = NANO_PDPT_ADDR | 3ULL;
    pdpt[0] = NANO_PD_ADDR | 3ULL;
    pd[0] = NANO_PT0_ADDR | 3ULL;
    pt0[0] = 0ULL;  // Unmapped page-0 NULL guard

    uint64_t pages_4k = mem_bytes / 4096ULL;
    if (pages_4k > 512ULL) pages_4k = 512ULL;
    for (uint64_t i = 1; i < pages_4k; ++i) {
        pt0[i] = (i * 4096ULL) | 3ULL;
    }

    uint64_t num_2m = mem_bytes / (2ULL * 1024ULL * 1024ULL);
    if (num_2m > 512ULL) num_2m = 512ULL;
    for (uint64_t i = 1; i < num_2m; ++i) {
        pd[i] = (i * 2ULL * 1024ULL * 1024ULL) | 0x83ULL;
    }

    uint64_t* gdt = (uint64_t*)(mem + NANO_GDT_ADDR);
    gdt[0] = 0ULL;
    gdt[1] = 0x00AF9A000000FFFFULL;
    gdt[2] = 0x00CF92000000FFFFULL;

    mem[NANO_TRAMP_ADDR + 0] = 0xE7U;  // outl %eax, $0xF4
    mem[NANO_TRAMP_ADDR + 1] = 0xF4U;
    mem[NANO_TRAMP_ADDR + 2] = 0xF4U;  // hlt

    struct kvm_segment code;
    struct kvm_segment data;
    memset(&code, 0, sizeof(code));
    memset(&data, 0, sizeof(data));
    code.limit = 0xFFFFFFFFU;
    code.selector = 0x08U;
    code.type = 11;
    code.present = 1;
    code.s = 1;
    code.l = 1;
    code.g = 1;

    data.limit = 0xFFFFFFFFU;
    data.selector = 0x10U;
    data.type = 3;
    data.present = 1;
    data.db = 1;
    data.s = 1;
    data.g = 1;

    sregs->cs = code;
    sregs->ds = data;
    sregs->es = data;
    sregs->fs = data;
    sregs->gs = data;
    sregs->ss = data;
    sregs->gdt.base = NANO_GDT_ADDR;
    sregs->gdt.limit = 23;
    sregs->cr0 = (1ULL << 0) | (1ULL << 1) | (1ULL << 4) | (1ULL << 5) | (1ULL << 31);
    sregs->cr3 = NANO_PML4_ADDR;
    sregs->cr4 = (1ULL << 5) | (1ULL << 9) | (1ULL << 10);
    sregs->efer = (1ULL << 8) | (1ULL << 10);
}

static int load_payload(const uint8_t* bytes,
                        size_t len,
                        uint8_t* mem,
                        uint64_t mem_bytes,
                        uint64_t* entry_rip,
                        uint64_t* max_end) {
    uint64_t reserve = stack_reserve(mem_bytes);
    int is_elf = len >= sizeof(Elf64_Ehdr) &&
                 bytes[0] == ELFMAG0 && bytes[1] == ELFMAG1 &&
                 bytes[2] == ELFMAG2 && bytes[3] == ELFMAG3;
    if (!is_elf) {
        if (NANO_FLAT_LOAD_ADDR + (uint64_t)len >= mem_bytes - reserve) {
            return -1;
        }
        memcpy(mem + NANO_FLAT_LOAD_ADDR, bytes, len);
        *entry_rip = NANO_FLAT_LOAD_ADDR;
        *max_end = NANO_FLAT_LOAD_ADDR + (uint64_t)len;
        return 0;
    }

    const Elf64_Ehdr* ehdr = (const Elf64_Ehdr*)bytes;
    if (ehdr->e_ident[EI_CLASS] != ELFCLASS64 || ehdr->e_machine != EM_X86_64) {
        return -1;
    }
    if (ehdr->e_phoff + (uint64_t)ehdr->e_phnum * ehdr->e_phentsize > (uint64_t)len) {
        return -1;
    }

    uint64_t end = NANO_MIN_ELF_ADDR;
    int loaded = 0;
    for (uint16_t i = 0; i < ehdr->e_phnum; ++i) {
        const Elf64_Phdr* ph = (const Elf64_Phdr*)(bytes + ehdr->e_phoff + (size_t)i * ehdr->e_phentsize);
        if (ph->p_type != PT_LOAD || ph->p_memsz == 0) continue;
        if (ph->p_filesz > ph->p_memsz || ph->p_offset + ph->p_filesz > (uint64_t)len) return -1;
        if (ph->p_vaddr < NANO_MIN_ELF_ADDR || ph->p_vaddr + ph->p_memsz >= mem_bytes - reserve) {
            return -1;
        }
        memcpy(mem + ph->p_vaddr, bytes + ph->p_offset, (size_t)ph->p_filesz);
        if (ph->p_memsz > ph->p_filesz) {
            memset(mem + ph->p_vaddr + ph->p_filesz, 0, (size_t)(ph->p_memsz - ph->p_filesz));
        }
        if (ph->p_vaddr + ph->p_memsz > end) end = ph->p_vaddr + ph->p_memsz;
        loaded = 1;
    }
    if (!loaded || ehdr->e_entry < NANO_MIN_ELF_ADDR || ehdr->e_entry >= end) {
        return -1;
    }
    *entry_rip = ehdr->e_entry;
    *max_end = end;
    return 0;
}

static int cmp_u64(const void* a, const void* b) {
    uint64_t va = *(const uint64_t*)a;
    uint64_t vb = *(const uint64_t*)b;
    return (va > vb) - (va < vb);
}

static int parse_u32(const char* s, uint32_t min_v, uint32_t* out) {
    char* end = NULL;
    unsigned long v = strtoul(s, &end, 10);
    if (!s[0] || !end || *end != '\0' || v < min_v || v > 0xFFFFFFFFUL) return -1;
    *out = (uint32_t)v;
    return 0;
}

int main(int argc, char** argv) {
    const char* bin_path = NULL;
    const char* input_text = "";
    uint32_t mem_kb = 256;
    uint32_t timeout_ms = 2000;
    uint32_t repeat = 1;
    int quiet = 0;

    for (int i = 1; i < argc; ++i) {
        const char* a = argv[i];
        if (strcmp(a, "--bin") == 0 && i + 1 < argc) {
            bin_path = argv[++i];
        } else if (strcmp(a, "--input") == 0 && i + 1 < argc) {
            input_text = argv[++i];
        } else if (strcmp(a, "--mem-kb") == 0 && i + 1 < argc) {
            if (parse_u32(argv[++i], 128, &mem_kb) != 0) return 2;
        } else if (strcmp(a, "--timeout-ms") == 0 && i + 1 < argc) {
            if (parse_u32(argv[++i], 1, &timeout_ms) != 0) return 2;
        } else if (strcmp(a, "--repeat") == 0 && i + 1 < argc) {
            if (parse_u32(argv[++i], 1, &repeat) != 0) return 2;
        } else if (strcmp(a, "--quiet") == 0) {
            quiet = 1;
        } else if (a[0] != '-' && bin_path == NULL) {
            bin_path = a;
        } else {
            return 2;
        }
    }

    if (!bin_path) return 2;

    uint64_t mem_bytes = ((uint64_t)mem_kb + 3ULL) / 4ULL * 4096ULL;
    if (mem_bytes > 2ULL * 1024ULL * 1024ULL) {
        uint64_t two_m = 2ULL * 1024ULL * 1024ULL;
        mem_bytes = ((mem_bytes + two_m - 1ULL) / two_m) * two_m;
    }

    int bin_fd = open(bin_path, O_RDONLY);
    if (bin_fd < 0) return 3;
    struct stat st;
    if (fstat(bin_fd, &st) < 0 || st.st_size <= 0 || (uint64_t)st.st_size > mem_bytes) {
        close(bin_fd);
        return 3;
    }
    uint8_t* payload = (uint8_t*)malloc((size_t)st.st_size);
    if (!payload) {
        close(bin_fd);
        return 3;
    }
    ssize_t nr = read(bin_fd, payload, (size_t)st.st_size);
    close(bin_fd);
    if (nr != st.st_size) {
        free(payload);
        return 3;
    }

    uint64_t t_start = now_us();
    int kvm_fd = open("/dev/kvm", O_RDWR | O_CLOEXEC);
    if (kvm_fd < 0) {
        free(payload);
        return 3;
    }

    int vm_fd = ioctl(kvm_fd, KVM_CREATE_VM, 0);
    if (vm_fd < 0) {
        close(kvm_fd);
        free(payload);
        return 3;
    }

    uint8_t* mem = (uint8_t*)mmap(NULL, (size_t)mem_bytes, PROT_READ | PROT_WRITE,
                                  MAP_ANONYMOUS | MAP_PRIVATE | MAP_NORESERVE, -1, 0);
    if (mem == MAP_FAILED) {
        close(vm_fd);
        close(kvm_fd);
        free(payload);
        return 3;
    }

    uint64_t entry_rip = 0;
    uint64_t max_end = 0;
    if (load_payload(payload, (size_t)nr, mem, mem_bytes, &entry_rip, &max_end) != 0) {
        free(payload);
        munmap(mem, (size_t)mem_bytes);
        close(vm_fd);
        close(kvm_fd);
        return 3;
    }
    free(payload);

    struct kvm_userspace_memory_region reg;
    memset(&reg, 0, sizeof(reg));
    reg.memory_size = mem_bytes;
    reg.userspace_addr = (uint64_t)(uintptr_t)mem;
    if (ioctl(vm_fd, KVM_SET_USER_MEMORY_REGION, &reg) < 0) {
        munmap(mem, (size_t)mem_bytes);
        close(vm_fd);
        close(kvm_fd);
        return 3;
    }

    int vcpu_fd = ioctl(vm_fd, KVM_CREATE_VCPU, 0);
    int vcpu_sz = ioctl(kvm_fd, KVM_GET_VCPU_MMAP_SIZE, 0);
    if (vcpu_fd < 0 || vcpu_sz <= 0) {
        if (vcpu_fd >= 0) close(vcpu_fd);
        munmap(mem, (size_t)mem_bytes);
        close(vm_fd);
        close(kvm_fd);
        return 3;
    }

    struct kvm_run* run = (struct kvm_run*)mmap(NULL, (size_t)vcpu_sz, PROT_READ | PROT_WRITE, MAP_SHARED, vcpu_fd, 0);
    if (run == MAP_FAILED || setup_cpuid(kvm_fd, vcpu_fd) != 0) {
        if (run != MAP_FAILED) munmap(run, (size_t)vcpu_sz);
        close(vcpu_fd);
        munmap(mem, (size_t)mem_bytes);
        close(vm_fd);
        close(kvm_fd);
        return 3;
    }

    struct kvm_sregs base_sregs;
    if (ioctl(vcpu_fd, KVM_GET_SREGS, &base_sregs) < 0) {
        munmap(run, (size_t)vcpu_sz);
        close(vcpu_fd);
        munmap(mem, (size_t)mem_bytes);
        close(vm_fd);
        close(kvm_fd);
        return 3;
    }
    setup_tables_and_sregs(mem, mem_bytes, &base_sregs);
    if (ioctl(vcpu_fd, KVM_SET_SREGS, &base_sregs) < 0) {
        munmap(run, (size_t)vcpu_sz);
        close(vcpu_fd);
        munmap(mem, (size_t)mem_bytes);
        close(vm_fd);
        close(kvm_fd);
        return 3;
    }

    uint8_t* clean_prefix = NULL;
    if (repeat > 1U) {
        clean_prefix = (uint8_t*)malloc((size_t)max_end);
        if (!clean_prefix) {
            munmap(run, (size_t)vcpu_sz);
            close(vcpu_fd);
            munmap(mem, (size_t)mem_bytes);
            close(vm_fd);
            close(kvm_fd);
            return 3;
        }
        memcpy(clean_prefix, mem, (size_t)max_end);
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sigalrm;
    sigaction(SIGALRM, &sa, NULL);
    g_run = run;

    uint64_t* run_us = (repeat > 1U) ? (uint64_t*)calloc(repeat, sizeof(uint64_t)) : NULL;
    size_t in_len = strlen(input_text);
    uint64_t in_addr = 0;
    if (in_len > 0U) {
        in_addr = (max_end + 4095ULL) & ~4095ULL;
        if (in_addr + in_len >= mem_bytes - stack_reserve(mem_bytes)) {
            free(run_us);
            free(clean_prefix);
            munmap(run, (size_t)vcpu_sz);
            close(vcpu_fd);
            munmap(mem, (size_t)mem_bytes);
            close(vm_fd);
            close(kvm_fd);
            return 3;
        }
    }

    uint64_t setup_us = now_us() - t_start;
    int final_exit = 0;
    char outbuf[4096];
    size_t outlen = 0;

    for (uint32_t iter = 0; iter < repeat; ++iter) {
        uint64_t it0 = now_us();
        if (iter > 0U && clean_prefix) {
            memcpy(mem, clean_prefix, (size_t)max_end);
            memset(mem + max_end, 0, (size_t)(mem_bytes - max_end));
            if (ioctl(vcpu_fd, KVM_SET_SREGS, &base_sregs) < 0) {
                final_exit = 3;
                break;
            }
        }
        if (in_len > 0U) {
            memcpy(mem + in_addr, input_text, in_len);
        }

        uint64_t initial_rsp = mem_bytes - 16ULL;
        *(uint64_t*)(mem + initial_rsp) = NANO_TRAMP_ADDR;

        struct kvm_regs regs;
        memset(&regs, 0, sizeof(regs));
        regs.rip = entry_rip;
        regs.rsp = initial_rsp;
        regs.rdi = in_addr;
        regs.rsi = in_len;
        regs.rflags = 2ULL;
        if (ioctl(vcpu_fd, KVM_SET_REGS, &regs) < 0) {
            final_exit = 3;
            break;
        }

        g_timed_out = 0;
        __atomic_store_n(&run->immediate_exit, 0, __ATOMIC_RELEASE);
        struct itimerval itv;
        memset(&itv, 0, sizeof(itv));
        itv.it_value.tv_sec = timeout_ms / 1000U;
        itv.it_value.tv_usec = (suseconds_t)((timeout_ms % 1000U) * 1000U);
        setitimer(ITIMER_REAL, &itv, NULL);

        outlen = 0;
        int code = 1;
        for (;;) {
            if (g_timed_out) {
                code = 124;
                break;
            }
            int rc = ioctl(vcpu_fd, KVM_RUN, 0);
            if (rc < 0) {
                if (errno == EINTR) {
                    if (g_timed_out) {
                        code = 124;
                        break;
                    }
                    continue;
                }
                code = 139;
                break;
            }
            if (run->exit_reason == KVM_EXIT_IO && run->io.direction == KVM_EXIT_IO_OUT) {
                const uint8_t* p = (const uint8_t*)run + run->io.data_offset;
                if (run->io.port == NANO_PORT_STDOUT) {
                    for (uint32_t c = 0; c < run->io.count && outlen < sizeof(outbuf); ++c) {
                        for (uint32_t b = 0; b < run->io.size && outlen < sizeof(outbuf); ++b) {
                            outbuf[outlen++] = (char)p[c * run->io.size + b];
                        }
                    }
                } else if (run->io.port == NANO_PORT_STDERR && !quiet) {
                    ssize_t ignored = write(2, p, (size_t)run->io.count * run->io.size);
                    (void)ignored;
                } else if (run->io.port == NANO_PORT_EXIT) {
                    if (run->io.size == 4 && run->io.count >= 1U) {
                        uint32_t tmp32 = 0;
                        memcpy(&tmp32, p, sizeof(tmp32));
                        code = (int)tmp32;
                    } else {
                        code = (int)p[0];
                    }
                    break;
                }
            } else if (run->exit_reason == KVM_EXIT_HLT) {
                code = 0;
                break;
            } else {
                code = 139;
                break;
            }
        }

        struct itimerval off;
        memset(&off, 0, sizeof(off));
        setitimer(ITIMER_REAL, &off, NULL);
        if (run_us) run_us[iter] = now_us() - it0;
        final_exit = code;
        if (code != 0 && repeat > 1U) {
            break;
        }
    }

    if (!quiet && outlen > 0U) {
        ssize_t ignored = write(1, outbuf, outlen);
        (void)ignored;
    }
    if (!quiet && repeat > 1U && run_us) {
        uint64_t total_exec = now_us() - t_start;
        qsort(run_us, repeat, sizeof(uint64_t), cmp_u64);
        uint64_t min_u = run_us[0];
        uint64_t med_u = run_us[repeat / 2U];
        uint64_t max_u = run_us[repeat - 1U];
        fprintf(stderr,
                "verivm-nano repeat=%u mem_kb=%u setup_us=%llu warm_min_us=%llu warm_median_us=%llu warm_max_us=%llu batch_total_us=%llu\n",
                repeat, mem_kb, (unsigned long long)setup_us,
                (unsigned long long)min_u, (unsigned long long)med_u,
                (unsigned long long)max_u, (unsigned long long)total_exec);
    }

    free(run_us);
    free(clean_prefix);
    munmap(run, (size_t)vcpu_sz);
    close(vcpu_fd);
    munmap(mem, (size_t)mem_bytes);
    close(vm_fd);
    close(kvm_fd);
    return final_exit;
}
