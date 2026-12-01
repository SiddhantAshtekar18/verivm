#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    VERIVM_PORT_FLUSH = 0xE8,
    VERIVM_PORT_STDOUT = 0xE9,
    VERIVM_PORT_STDERR = 0xEA,
    VERIVM_PORT_EXIT = 0xF4,
    VERIVM_IO_PAGE_ADDR = 0x7000U,
    VERIVM_IO_MAGIC = 0x564D494FU,
    VERIVM_IO_CAP = 2040U
};

struct verivm_io_page {
    uint32_t magic;
    uint32_t stdout_len;
    uint32_t stderr_len;
    uint32_t reserved;
    char stdout_buf[VERIVM_IO_CAP];
    char stderr_buf[VERIVM_IO_CAP];
};

static inline void verivm_outb(uint16_t port, uint8_t val) {
    __asm__ volatile("outb %0, %1" : : "a"(val), "Nd"(port));
}

static inline void verivm_outl(uint16_t port, uint32_t val) {
    __asm__ volatile("outl %0, %1" : : "a"(val), "Nd"(port));
}

static inline volatile struct verivm_io_page* verivm_io_get(void) {
    volatile struct verivm_io_page* p =
        (volatile struct verivm_io_page*)(uintptr_t)VERIVM_IO_PAGE_ADDR;
    if (p->magic != VERIVM_IO_MAGIC) {
        p->stdout_len = 0;
        p->stderr_len = 0;
        p->reserved = 0;
        p->magic = VERIVM_IO_MAGIC;
    }
    return p;
}

static inline void slice_write_stream(int is_stderr, const char* buf, size_t len) {
    if (!buf || len == 0) {
        return;
    }
    volatile struct verivm_io_page* io = verivm_io_get();
    for (size_t i = 0; i < len; ++i) {
        uint32_t cur = is_stderr ? io->stderr_len : io->stdout_len;
        if (cur >= VERIVM_IO_CAP) {
            verivm_outl(VERIVM_PORT_FLUSH, is_stderr ? 2U : 1U);
            cur = is_stderr ? io->stderr_len : io->stdout_len;
            if (cur >= VERIVM_IO_CAP) {
                verivm_outb(is_stderr ? VERIVM_PORT_STDERR : VERIVM_PORT_STDOUT, (uint8_t)buf[i]);
                continue;
            }
        }
        if (is_stderr) {
            io->stderr_buf[cur] = buf[i];
            io->stderr_len = cur + 1U;
        } else {
            io->stdout_buf[cur] = buf[i];
            io->stdout_len = cur + 1U;
        }
    }
}

static inline size_t verivm_strlen(const char* s) {
    size_t n = 0;
    while (s && s[n] != '\0') {
        ++n;
    }
    return n;
}

static inline void slice_write(const char* buf, size_t len) {
    slice_write_stream(0, buf, len);
}

static inline void slice_print(const char* s) {
    if (s) {
        slice_write_stream(0, s, verivm_strlen(s));
    }
}

static inline void slice_eprint(const char* s) {
    if (s) {
        slice_write_stream(1, s, verivm_strlen(s));
    }
}

static inline void slice_print_i64(long long v) {
    char tmp[32];
    char out[32];
    int tidx = 0;
    int oidx = 0;
    unsigned long long uv = 0;
    if (v < 0) {
        out[oidx++] = '-';
        uv = (unsigned long long)(-(v + 1)) + 1ULL;
    } else {
        uv = (unsigned long long)v;
    }
    if (uv == 0) {
        out[oidx++] = '0';
    } else {
        while (uv > 0) {
            tmp[tidx++] = (char)('0' + (uv % 10ULL));
            uv /= 10ULL;
        }
        while (tidx > 0) {
            out[oidx++] = tmp[--tidx];
        }
    }
    slice_write_stream(0, out, (size_t)oidx);
}

#ifdef __cplusplus
[[noreturn]]
#endif
static inline void slice_exit(int code) {
    verivm_outl(VERIVM_PORT_EXIT, (uint32_t)code);
    for (;;) {
        __asm__ volatile("hlt");
    }
}

#define SLICE_STR_INNER(x) #x
#define SLICE_STR(x) SLICE_STR_INNER(x)
#define SLICE_ASSERT(cond)                                                          \
    do {                                                                            \
        if (!(cond)) {                                                              \
            slice_eprint("SLICE_ASSERT failed at line " SLICE_STR(__LINE__) ": "    \
                         #cond "\n");                                               \
            slice_exit(1);                                                          \
        }                                                                           \
    } while (0)

#ifdef __cplusplus
}
#endif
