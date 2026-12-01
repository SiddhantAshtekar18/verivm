#pragma once

#include "verivm/slice_guest.h"

#include <elf.h>
#include <linux/kvm.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
#include <cstring>
#endif

enum {
    VERIVM_SLICE_PML4_ADDR = 0x1000ULL,
    VERIVM_SLICE_PDPT_ADDR = 0x2000ULL,
    VERIVM_SLICE_PD_ADDR = 0x3000ULL,
    VERIVM_SLICE_PT0_ADDR = 0x4000ULL,
    VERIVM_SLICE_GDT_ADDR = 0x5000ULL,
    VERIVM_SLICE_TRAMP_ADDR = 0x6000ULL,
    VERIVM_SLICE_MIN_PAYLOAD_ADDR = 0x8000ULL,
    VERIVM_SLICE_FLAT_LOAD_ADDR = 0x10000ULL
};

static inline uint64_t verivm_slice_stack_reserve(uint64_t mem_bytes) {
    uint64_t r = mem_bytes / 8ULL;
    if (r < 8192ULL) r = 8192ULL;
    if (r > 65536ULL) r = 65536ULL;
    return r;
}

static inline uint64_t verivm_slice_align_mem_bytes(uint32_t mem_mb, uint32_t mem_kb) {
    uint64_t kb;
    if (mem_kb > 0U) {
        kb = mem_kb < 128U ? 128ULL : (mem_kb > 512U * 1024U ? 512ULL * 1024ULL : (uint64_t)mem_kb);
    } else {
        uint64_t clamped_mb = mem_mb < 1U ? 1ULL : (mem_mb > 512U ? 512ULL : (uint64_t)mem_mb);
        kb = clamped_mb * 1024ULL;
    }
    if (kb <= 2048ULL) return ((kb + 3ULL) / 4ULL) * 4096ULL;
    uint64_t two_mb = 2ULL * 1024ULL * 1024ULL;
    return ((kb * 1024ULL + two_mb - 1ULL) / two_mb) * two_mb;
}

static inline int verivm_slice_load_payload(const uint8_t* bytes,
                                            size_t len,
                                            uint8_t* mem,
                                            uint64_t mem_bytes,
                                            uint64_t* entry_rip,
                                            uint64_t* max_end,
                                            const char** err_msg) {
    if (!bytes || len == 0U) {
        if (err_msg) *err_msg = "empty payload";
        return -1;
    }
    uint64_t reserve = verivm_slice_stack_reserve(mem_bytes);
    int is_elf = len >= sizeof(Elf64_Ehdr) &&
                 bytes[0] == ELFMAG0 && bytes[1] == ELFMAG1 &&
                 bytes[2] == ELFMAG2 && bytes[3] == ELFMAG3;
    if (!is_elf) {
        if (VERIVM_SLICE_FLAT_LOAD_ADDR + (uint64_t)len >= mem_bytes - reserve) {
            if (err_msg) *err_msg = "flat binary payload exceeds guest slice memory";
            return -1;
        }
        memcpy(mem + VERIVM_SLICE_FLAT_LOAD_ADDR, bytes, len);
        *entry_rip = VERIVM_SLICE_FLAT_LOAD_ADDR;
        *max_end = VERIVM_SLICE_FLAT_LOAD_ADDR + (uint64_t)len;
        return 0;
    }

    const Elf64_Ehdr* ehdr = (const Elf64_Ehdr*)bytes;
    if (ehdr->e_ident[EI_CLASS] != ELFCLASS64 || ehdr->e_machine != EM_X86_64) {
        if (err_msg) *err_msg = "payload must be 64-bit x86_64 ELF";
        return -1;
    }
    if (ehdr->e_phoff + (uint64_t)ehdr->e_phnum * ehdr->e_phentsize > (uint64_t)len) {
        if (err_msg) *err_msg = "corrupt ELF program headers";
        return -1;
    }

    uint64_t end = VERIVM_SLICE_MIN_PAYLOAD_ADDR;
    int loaded = 0;
    for (uint16_t i = 0; i < ehdr->e_phnum; ++i) {
        const Elf64_Phdr* ph = (const Elf64_Phdr*)(bytes + ehdr->e_phoff + (size_t)i * ehdr->e_phentsize);
        if (ph->p_type != PT_LOAD || ph->p_memsz == 0) continue;
        if (ph->p_filesz > ph->p_memsz || ph->p_offset + ph->p_filesz > (uint64_t)len) {
            if (err_msg) *err_msg = "invalid ELF PT_LOAD segment bounds";
            return -1;
        }
        if (ph->p_vaddr < VERIVM_SLICE_MIN_PAYLOAD_ADDR || ph->p_vaddr + ph->p_memsz >= mem_bytes - reserve) {
            if (err_msg) *err_msg = "ELF segment address outside guest slice bounds";
            return -1;
        }
        memcpy(mem + ph->p_vaddr, bytes + ph->p_offset, (size_t)ph->p_filesz);
        if (ph->p_memsz > ph->p_filesz) {
            memset(mem + ph->p_vaddr + ph->p_filesz, 0, (size_t)(ph->p_memsz - ph->p_filesz));
        }
        if (ph->p_vaddr + ph->p_memsz > end) end = ph->p_vaddr + ph->p_memsz;
        loaded = 1;
    }
    if (!loaded || ehdr->e_entry < VERIVM_SLICE_MIN_PAYLOAD_ADDR || ehdr->e_entry >= end) {
        if (err_msg) *err_msg = "invalid ELF entry point";
        return -1;
    }
    *entry_rip = ehdr->e_entry;
    *max_end = end;
    return 0;
}

static inline void verivm_slice_setup_tables_and_sregs(uint8_t* mem,
                                                       uint64_t mem_bytes,
                                                       struct kvm_sregs* sregs) {
    uint64_t* pml4 = (uint64_t*)(mem + VERIVM_SLICE_PML4_ADDR);
    uint64_t* pdpt = (uint64_t*)(mem + VERIVM_SLICE_PDPT_ADDR);
    uint64_t* pd = (uint64_t*)(mem + VERIVM_SLICE_PD_ADDR);
    uint64_t* pt0 = (uint64_t*)(mem + VERIVM_SLICE_PT0_ADDR);
    const uint64_t p = 1ULL << 0, w = 1ULL << 1, a = 1ULL << 5, d = 1ULL << 6, ps = 1ULL << 7;

    pml4[0] = VERIVM_SLICE_PDPT_ADDR | p | w;
    pdpt[0] = VERIVM_SLICE_PD_ADDR | p | w;
    pd[0] = VERIVM_SLICE_PT0_ADDR | p | w | a | d;

    // Unmap NULL (0) and internal page tables (1..4); map GDT & trampoline (5..6) read-only for CR0.WP.
    for (uint64_t i = 0; i <= 4; ++i) pt0[i] = 0;
    uint64_t pages_4k = mem_bytes / 4096ULL;
    if (pages_4k > 512ULL) pages_4k = 512ULL;
    for (uint64_t i = 5; i < pages_4k; ++i) {
        uint64_t flags = (i <= 6) ? (p | a) : (p | w | a | d);
        pt0[i] = (i * 4096ULL) | flags;
    }
    uint64_t num_2m = mem_bytes / (2ULL * 1024ULL * 1024ULL);
    if (num_2m > 512ULL) num_2m = 512ULL;
    for (uint64_t i = 1; i < num_2m; ++i) {
        pd[i] = (i * 2ULL * 1024ULL * 1024ULL) | p | w | a | d | ps;
    }

    uint64_t* gdt = (uint64_t*)(mem + VERIVM_SLICE_GDT_ADDR);
    gdt[0] = 0ULL;
    gdt[1] = 0x00AF9A000000FFFFULL;
    gdt[2] = 0x00AF92000000FFFFULL;

    // Return trampoline at 0x6000: `outl %eax, $0xF4` (E7 F4) + `hlt` (F4).
    mem[VERIVM_SLICE_TRAMP_ADDR + 0] = 0xE7;
    mem[VERIVM_SLICE_TRAMP_ADDR + 1] = 0xF4;
    mem[VERIVM_SLICE_TRAMP_ADDR + 2] = 0xF4;

    struct kvm_segment code, data;
    memset(&code, 0, sizeof(code));
    memset(&data, 0, sizeof(data));
    code.limit = data.limit = 0xFFFFFFFFU;
    code.present = data.present = 1;
    code.s = data.s = 1;
    code.g = data.g = 1;
    code.selector = 0x08; code.type = 11; code.l = 1;
    data.selector = 0x10; data.type = 3;  data.db = 1;

    sregs->cs = code;
    sregs->ds = sregs->es = sregs->fs = sregs->gs = sregs->ss = data;
    sregs->gdt.base = VERIVM_SLICE_GDT_ADDR;
    sregs->gdt.limit = 23;
    sregs->cr0 = (1ULL << 0) | (1ULL << 1) | (1ULL << 4) | (1ULL << 5) | (1ULL << 16) | (1ULL << 31);
    sregs->cr3 = VERIVM_SLICE_PML4_ADDR;
    sregs->cr4 = (1ULL << 5) | (1ULL << 9) | (1ULL << 10);
    sregs->efer = (1ULL << 8) | (1ULL << 10);
}

static inline void verivm_slice_fill_fast_cpuid(uint8_t* fast_buf) {
    struct kvm_cpuid2* hdr = (struct kvm_cpuid2*)fast_buf;
    struct kvm_cpuid_entry2* e = (struct kvm_cpuid_entry2*)(fast_buf + sizeof(struct kvm_cpuid2));
    memset(fast_buf, 0, sizeof(struct kvm_cpuid2) + 4 * sizeof(struct kvm_cpuid_entry2));
    hdr->nent = 4;
    e[0].function = 0x0U;        e[0].eax = 1U;
    e[1].function = 0x1U;        e[1].edx = (1U << 0) | (1U << 6) | (1U << 24) | (1U << 25) | (1U << 26);
    e[2].function = 0x80000000U; e[2].eax = 0x80000001U;
    e[3].function = 0x80000001U; e[3].edx = (1U << 29);
}

static inline void verivm_slice_apply_dirty_bitmap(uint8_t* mem,
                                                   uint64_t mem_bytes,
                                                   const uint8_t* clean_prefix,
                                                   size_t prefix_len,
                                                   const uint64_t* dirty_bmap,
                                                   size_t bmap_words) {
    for (size_t w = 0; w < bmap_words; ++w) {
        uint64_t word = dirty_bmap[w];
        while (word != 0ULL) {
            int bit = __builtin_ctzll(word);
            uint64_t pg = (uint64_t)w * 64ULL + (uint64_t)bit;
            uint64_t off = pg * 4096ULL;
            if (off < mem_bytes) {
                uint64_t plen = (mem_bytes - off) < 4096ULL ? (mem_bytes - off) : 4096ULL;
                if (off < (uint64_t)prefix_len) {
                    uint64_t clen = ((uint64_t)prefix_len - off) < plen ? ((uint64_t)prefix_len - off) : plen;
                    memcpy(mem + off, clean_prefix + off, (size_t)clen);
                    if (clen < plen) memset(mem + off + clen, 0, (size_t)(plen - clen));
                } else {
                    memset(mem + off, 0, (size_t)plen);
                }
            }
            word &= (word - 1ULL);
        }
    }
}
