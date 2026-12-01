#include "verivm/report.hpp"

#include <gtest/gtest.h>

namespace {

TEST(ReportParserTest, ParsesUnittestPytestAndCtest) {
    const auto ut = verivm::parse_test_output(
        "",
        "Ran 5 tests in 0.010s\n\nFAILED (failures=2, skipped=1)\n",
        1);
    EXPECT_TRUE(ut.detected);
    EXPECT_EQ(ut.framework, "python-unittest");
    EXPECT_EQ(ut.total, 5);
    EXPECT_EQ(ut.passed, 2);
    EXPECT_EQ(ut.failed, 2);
    EXPECT_EQ(ut.skipped, 1);

    const auto pt = verivm::parse_test_output(
        "=== 3 passed, 1 failed in 0.12s ===\n",
        "",
        1);
    EXPECT_TRUE(pt.detected);
    EXPECT_EQ(pt.framework, "pytest");
    EXPECT_EQ(pt.passed, 3);
    EXPECT_EQ(pt.failed, 1);
    EXPECT_EQ(pt.total, 4);

    const auto ct = verivm::parse_test_output(
        "100% tests passed, 0 tests failed out of 6\n",
        "",
        0);
    EXPECT_TRUE(ct.detected);
    EXPECT_EQ(ct.framework, "ctest");
    EXPECT_EQ(ct.passed, 6);
    EXPECT_EQ(ct.failed, 0);

    const auto ct4 = verivm::parse_test_output(
        "100% tests passed out of 2\n",
        "",
        0);
    EXPECT_TRUE(ct4.detected);
    EXPECT_EQ(ct4.framework, "ctest");
    EXPECT_EQ(ct4.total, 2);
    EXPECT_EQ(ct4.passed, 2);
    EXPECT_EQ(ct4.failed, 0);
}

TEST(ReportBuilderTest, RendersJsonAndMarkdown) {
    verivm::RunConfig cfg;
    cfg.workspace_path = "/tmp/demo";
    cfg.command = "python3 -m unittest";

    verivm::ExecutionResult exec;
    exec.vm_started = true;
    exec.exit_code = 0;
    exec.kernel_release = "7.3.6-arch1-2";
    exec.machine_arch = "x86_64";
    exec.stderr_text = "Ran 2 tests in 0.001s\n\nOK\n";
    exec.workspace_diff.added = {"artifact.txt"};

    const auto rep = verivm::build_report(cfg, "qemu-microvm-kvm", exec);
    EXPECT_EQ(rep.status, "PASS");
    const auto j = verivm::report_to_json(rep);
    EXPECT_EQ(j["status"], "PASS");
    EXPECT_EQ(j["isolation_proof"]["network_isolated"], true);

    const auto md = verivm::report_to_markdown(rep);
    EXPECT_NE(md.find("# VeriVM Verification Report: `PASS`"), std::string::npos);
    EXPECT_NE(md.find("artifact.txt"), std::string::npos);
}

TEST(ReportBuilderTest, RendersEscapedJunitXmlForVerboseUnittestAndFailures) {
    verivm::RunConfig cfg;
    cfg.workspace_path = "/tmp/demo";
    cfg.command = "python3 -m unittest -v";

    verivm::ExecutionResult exec;
    exec.vm_started = true;
    exec.exit_code = 1;
    exec.kernel_release = "7.3.6-arch1-2";
    exec.metrics.command_duration_ms = 250;
    exec.stdout_text = "x < y & \"z\"\n";
    exec.stderr_text =
        "test_ok (test_calc.TestCalc) ... ok\n"
        "test_fail (test_calc.TestCalc) ... FAIL\n"
        "Ran 2 tests in 0.002s\n\nFAILED (failures=1)\n";

    const auto rep = verivm::build_report(cfg, "qemu-microvm-kvm", exec);
    const auto xml = verivm::report_to_junit_xml(rep);
    EXPECT_NE(xml.find("<testsuites tests=\"2\" failures=\"1\" errors=\"0\" skipped=\"0\""), std::string::npos);
    EXPECT_NE(xml.find("<testcase classname=\"test_calc.TestCalc\" name=\"test_ok\""), std::string::npos);
    EXPECT_NE(xml.find("<failure message=\"FAIL\">"), std::string::npos);
    EXPECT_NE(xml.find("x &lt; y &amp; &quot;z&quot;"), std::string::npos);
}

}  // namespace
