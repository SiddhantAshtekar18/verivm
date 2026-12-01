#include "verivm/kvm_slice.hpp"

#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <unistd.h>

namespace fs = std::filesystem;

namespace {

bool kvm_available() {
    return ::access("/dev/kvm", R_OK | W_OK) == 0;
}

std::string find_include_dir() {
    const fs::path candidate = fs::path(__FILE__).parent_path().parent_path().parent_path() / "include";
    return candidate.string();
}

TEST(KvmSliceTest, FailsClearlyOnEmptyPayload) {
    verivm::KvmSliceBackend backend;
    verivm::SliceConfig cfg;
    const auto res = backend.run_slice(cfg);
    EXPECT_FALSE(res.vm_started);
    EXPECT_FALSE(res.internal_error.empty());
}

TEST(KvmSliceTest, ExecutesFlatMachineCodeInHardwareSlice) {
    if (!kvm_available()) {
        GTEST_SKIP() << "/dev/kvm unavailable";
    }

    // x86_64 machine code:
    //   mov al, 'O'; out 0xE9, al
    //   mov al, 'K'; out 0xE9, al
    //   mov eax, 42; ret  (returns via host trampoline at 0x6000)
    const std::vector<std::uint8_t> code = {
        0xB0, 0x4F, 0xE6, 0xE9,
        0xB0, 0x4B, 0xE6, 0xE9,
        0xB8, 0x2A, 0x00, 0x00, 0x00,
        0xC3,
    };

    verivm::KvmSliceBackend backend;
    verivm::SliceConfig cfg;
    cfg.payload_bytes = code;
    cfg.memory_mb = 4;
    cfg.timeout_ms = 1000;

    const auto res = backend.run_slice(cfg);
    EXPECT_TRUE(res.vm_started) << res.internal_error;
    EXPECT_FALSE(res.timed_out);
    EXPECT_FALSE(res.faulted);
    EXPECT_EQ(res.exit_code, 42);
    EXPECT_EQ(res.stdout_text, "OK");
    EXPECT_LT(res.total_us, 50000ULL);
}

TEST(KvmSliceTest, CompilesAndRunsCppSliceWithInputAndGlobals) {
    if (!kvm_available()) {
        GTEST_SKIP() << "/dev/kvm unavailable";
    }

    const fs::path src = fs::path(__FILE__).parent_path().parent_path().parent_path() /
                         "examples" / "slice_sample" / "math_slice.cpp";
    std::vector<std::uint8_t> elf;
    std::string err;
    ASSERT_TRUE(verivm::compile_cpp_slice(src.string(), find_include_dir(), elf, err)) << err;

    verivm::KvmSliceBackend backend;
    verivm::SliceConfig cfg;
    cfg.payload_bytes = std::move(elf);
    const std::string payload_in = "ABC";  // 65 + 66 + 67 = 198
    cfg.input_bytes.assign(payload_in.begin(), payload_in.end());
    cfg.memory_mb = 8;

    const auto res = backend.run_slice(cfg);
    EXPECT_TRUE(res.vm_started) << res.internal_error;
    EXPECT_EQ(res.exit_code, 0);
    EXPECT_NE(res.stdout_text.find("input_sum=198"), std::string::npos);
    EXPECT_NE(res.stdout_text.find("ALL_SLICE_TESTS_PASSED"), std::string::npos);
}

TEST(KvmSliceTest, TrapsNullPointerDereferenceSafely) {
    if (!kvm_available()) {
        GTEST_SKIP() << "/dev/kvm unavailable";
    }

    // xor rax, rax; mov byte ptr [rax], 1; ret
    const std::vector<std::uint8_t> bad_code = {
        0x48, 0x31, 0xC0,
        0xC6, 0x00, 0x01,
        0xC3,
    };

    verivm::KvmSliceBackend backend;
    verivm::SliceConfig cfg;
    cfg.payload_bytes = bad_code;
    cfg.timeout_ms = 500;

    const auto res = backend.run_slice(cfg);
    EXPECT_TRUE(res.vm_started);
    EXPECT_TRUE(res.faulted);
    EXPECT_NE(res.exit_code, 0);
}

TEST(KvmSliceTest, TerminatesInfiniteLoopViaWatchdogTimeout) {
    if (!kvm_available()) {
        GTEST_SKIP() << "/dev/kvm unavailable";
    }

    // jmp $ (EB FE)
    const std::vector<std::uint8_t> loop_code = {0xEB, 0xFE};

    verivm::KvmSliceBackend backend;
    verivm::SliceConfig cfg;
    cfg.payload_bytes = loop_code;
    cfg.timeout_ms = 40;

    const auto res = backend.run_slice(cfg);
    EXPECT_TRUE(res.vm_started);
    EXPECT_TRUE(res.timed_out);
    EXPECT_EQ(res.exit_code, 124);
    EXPECT_LT(res.total_us, 1000000ULL);
}

TEST(KvmSliceTest, RunsMinimal128KiBSliceAndResetsDirtyMemoryAcrossBatch) {
    if (!kvm_available()) {
        GTEST_SKIP() << "/dev/kvm unavailable";
    }

    // Mutates guest memory at 0x14000 (above payload + input page) on every run:
    //   mov ebx, 0x14000
    //   mov eax, [rbx]
    //   inc eax
    //   mov [rbx], eax
    //   ret  (returns updated counter via 0x6000 trampoline)
    // Without clean memory restoration between batch runs, exit_code would increment (1, 2, 3...).
    const std::vector<std::uint8_t> code = {
        0xBB, 0x00, 0x40, 0x01, 0x00,
        0x8B, 0x03,
        0xFF, 0xC0,
        0x89, 0x03,
        0xC3,
    };

    verivm::KvmSliceBackend backend;
    verivm::SliceConfig cfg;
    cfg.payload_bytes = code;
    cfg.memory_kb = 128;
    cfg.timeout_ms = 500;

    std::vector<std::vector<std::uint8_t>> inputs(5, {'x'});
    const auto results = backend.run_slice_batch(cfg, inputs);
    ASSERT_EQ(results.size(), 5U);
    for (const auto& res : results) {
        EXPECT_TRUE(res.vm_started) << res.internal_error;
        EXPECT_FALSE(res.timed_out);
        EXPECT_FALSE(res.faulted);
        EXPECT_EQ(res.guest_mem_bytes, 128ULL * 1024ULL);
        EXPECT_EQ(res.exit_code, 1);
    }
    // Warm snapshot reset iterations should avoid full VM setup cost.
    EXPECT_LT(results.back().total_us, 5000ULL);
}

TEST(KvmSliceTest, TrapsPageTableAndReadOnlyTrampolineWrites) {
    if (!kvm_available()) {
        GTEST_SKIP() << "/dev/kvm unavailable";
    }

    // Attempt write to unmapped page table page 0x4000: mov qword ptr [0x4000], 0; ret
    const std::vector<std::uint8_t> pt_write = {
        0x48, 0xC7, 0x04, 0x25, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xC3,
    };
    verivm::KvmSliceBackend backend;
    verivm::SliceConfig cfg;
    cfg.payload_bytes = pt_write;
    cfg.memory_kb = 128;
    cfg.timeout_ms = 500;
    const auto res_pt = backend.run_slice(cfg);
    EXPECT_TRUE(res_pt.vm_started);
    EXPECT_TRUE(res_pt.faulted);
    EXPECT_NE(res_pt.exit_code, 0);

    // Attempt write to read-only return trampoline 0x6000 (enforced by CR0.WP):
    // mov byte ptr [0x6000], 0xCC; ret
    const std::vector<std::uint8_t> tramp_write = {
        0xC6, 0x04, 0x25, 0x00, 0x60, 0x00, 0x00, 0xCC,
        0xC3,
    };
    cfg.payload_bytes = tramp_write;
    const auto res_tramp = backend.run_slice(cfg);
    EXPECT_TRUE(res_tramp.vm_started);
    EXPECT_TRUE(res_tramp.faulted);
    EXPECT_NE(res_tramp.exit_code, 0);
}

TEST(KvmSliceTest, ResetsFourMiBDirtyPagesAndScrubsInputsAcrossBatch) {
    if (!kvm_available()) {
        GTEST_SKIP() << "/dev/kvm unavailable";
    }

    // Reads input[0] (or 0 if len == 0), then dirties high memory at 0x200000 (2 MiB)
    // and mutates a byte there before returning old value + input[0].
    //   xor eax, eax
    //   test rsi, rsi
    //   jz +3
    //   movzx eax, byte ptr [rdi]
    //   mov ebx, 0x200000
    //   add eax, [rbx]
    //   mov dword ptr [rbx], 99
    //   ret
    const std::vector<std::uint8_t> code = {
        0x31, 0xC0,
        0x48, 0x85, 0xF6,
        0x74, 0x03,
        0x0F, 0xB6, 0x07,
        0xBB, 0x00, 0x00, 0x20, 0x00,
        0x03, 0x03,
        0xC7, 0x03, 0x63, 0x00, 0x00, 0x00,
        0xC3,
    };

    verivm::KvmSliceBackend backend;
    verivm::SliceConfig cfg;
    cfg.payload_bytes = code;
    cfg.memory_mb = 4;
    cfg.timeout_ms = 500;

    std::vector<std::vector<std::uint8_t>> inputs = {{'A'}, {}, {'B'}, {}};
    const auto results = backend.run_slice_batch(cfg, inputs);
    ASSERT_EQ(results.size(), 4U);
    EXPECT_EQ(results[0].exit_code, 'A');
    EXPECT_EQ(results[1].exit_code, 0);
    EXPECT_EQ(results[2].exit_code, 'B');
    EXPECT_EQ(results[3].exit_code, 0);
}

}  // namespace
