#include "verivm/slice_guest.h"

#include <cstdint>

static const char* kBanner = "running freestanding C++20 hardware VM slice\n";

int add_i32(int a, int b) {
    return a + b;
}

long long sum_input_bytes(const char* data, size_t len) {
    long long acc = 0;
    for (size_t i = 0; i < len; ++i) {
        acc += static_cast<unsigned char>(data[i]);
    }
    return acc;
}

extern "C" int slice_main(const char* input, size_t len) {
    slice_print(kBanner);
    SLICE_ASSERT(add_i32(19, 23) == 42);

    if (len > 0) {
        slice_print("input_sum=");
        slice_print_i64(sum_input_bytes(input, len));
        slice_print("\n");
    }

    slice_print("ALL_SLICE_TESTS_PASSED\n");
    return 0;
}
