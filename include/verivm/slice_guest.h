#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    VERIVM_PORT_STDOUT = 0xE9,
    VERIVM_PORT_STDERR = 0xEA,
    VERIVM_PORT_EXIT = 0xF4
};

static inline void verivm_outb(uint16_t port, uint8_t val) {
    __asm__ volatile("outb %0, %1" : : "a"(val), "Nd"(port));
}

static inline void verivm_outl(uint16_t port, uint32_t val) {
    __asm__ volatile("outl %0, %1" : : "a"(val), "Nd"(port));
}

static inline void slice_write(const char* buf, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        verivm_outb(VERIVM_PORT_STDOUT, (uint8_t)buf[i]);
    }
}

static inline void slice_print(const char* s) {
    while (s && *s) {
        verivm_outb(VERIVM_PORT_STDOUT, (uint8_t)*s++);
    }
}

static inline void slice_eprint(const char* s) {
    while (s && *s) {
        verivm_outb(VERIVM_PORT_STDERR, (uint8_t)*s++);
    }
}

static inline void slice_print_i64(long long v) {
    char buf[32];
    int idx = 0;
    unsigned long long uv = 0;
    if (v < 0) {
        verivm_outb(VERIVM_PORT_STDOUT, '-');
        uv = (unsigned long long)(-(v + 1)) + 1ULL;
    } else {
        uv = (unsigned long long)v;
    }
    if (uv == 0) {
        verivm_outb(VERIVM_PORT_STDOUT, '0');
        return;
    }
    while (uv > 0) {
        buf[idx++] = (char)('0' + (uv % 10ULL));
        uv /= 10ULL;
    }
    while (idx > 0) {
        verivm_outb(VERIVM_PORT_STDOUT, (uint8_t)buf[--idx]);
    }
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
