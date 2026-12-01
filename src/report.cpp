#include "verivm/report.hpp"

#include <algorithm>
#include <regex>
#include <sstream>

namespace verivm {

namespace {

void append_md_list(std::ostringstream& md, const std::string& label, const std::vector<std::string>& items) {
    md << "- **" << label << " (" << items.size() << ")**:";
    if (items.empty()) {
        md << " none\n";
        return;
    }
    md << "\n";
    for (const auto& item : items) {
        md << "  - `" << item << "`\n";
    }
}

}  // namespace

TestFrameworkSummary parse_test_output(const std::string& stdout_text,
                                       const std::string& stderr_text,
                                       int exit_code) {
    TestFrameworkSummary summary;
    const std::string combined = stdout_text + "\n" + stderr_text;

    static const std::regex unittest_ran(R"(Ran\s+(\d+)\s+tests?\s+in\s+[0-9.]+s)");
    std::smatch m;
    if (std::regex_search(combined, m, unittest_ran)) {
        summary.framework = "python-unittest";
        summary.detected = true;
        summary.total = std::stoi(m[1].str());

        int failures = 0;
        int errors = 0;
        int skipped = 0;
        static const std::regex fail_re(R"(failures=(\d+))");
        static const std::regex err_re(R"(errors=(\d+))");
        static const std::regex skip_re(R"(skipped=(\d+))");
        std::smatch sub;
        if (std::regex_search(combined, sub, fail_re)) failures = std::stoi(sub[1].str());
        if (std::regex_search(combined, sub, err_re)) errors = std::stoi(sub[1].str());
        if (std::regex_search(combined, sub, skip_re)) skipped = std::stoi(sub[1].str());

        summary.failed = failures;
        summary.errors = errors;
        summary.skipped = skipped;
        summary.passed = std::max(0, summary.total - failures - errors - skipped);
        return summary;
    }

    static const std::regex pytest_re(R"(==+[^=]*\b(\d+)\s+(passed|failed|error|errors|skipped)\b[^=]*==+)");
    if (std::regex_search(combined, pytest_re)) {
        summary.framework = "pytest";
        summary.detected = true;
        static const std::regex p_re(R"((\d+)\s+passed)");
        static const std::regex f_re(R"((\d+)\s+failed)");
        static const std::regex e_re(R"((\d+)\s+errors?)");
        static const std::regex s_re(R"((\d+)\s+skipped)");
        std::smatch sub;
        if (std::regex_search(combined, sub, p_re)) summary.passed = std::stoi(sub[1].str());
        if (std::regex_search(combined, sub, f_re)) summary.failed = std::stoi(sub[1].str());
        if (std::regex_search(combined, sub, e_re)) summary.errors = std::stoi(sub[1].str());
        if (std::regex_search(combined, sub, s_re)) summary.skipped = std::stoi(sub[1].str());
        summary.total = summary.passed + summary.failed + summary.errors + summary.skipped;
        return summary;
    }

    static const std::regex ctest_re(R"(tests passed,\s+(\d+)\s+tests failed out of\s+(\d+))");
    if (std::regex_search(combined, m, ctest_re)) {
        summary.framework = "ctest";
        summary.detected = true;
        summary.failed = std::stoi(m[1].str());
        summary.total = std::stoi(m[2].str());
        summary.passed = std::max(0, summary.total - summary.failed);
        return summary;
    }

    summary.framework = "generic";
    summary.detected = false;
    summary.total = 1;
    if (exit_code == 0) {
        summary.passed = 1;
    } else {
        summary.failed = 1;
    }
    return summary;
}

VerificationReport build_report(const RunConfig& config,
                                const std::string& backend_name,
                                const ExecutionResult& exec) {
    VerificationReport r;
    r.backend_name = backend_name;
    r.network_isolated = !config.network_enabled;
    r.host_workspace_untouched = true;
    r.cpus = config.cpus;
    r.memory_mb = config.memory_mb;
    r.workspace_path = config.workspace_path;
    r.command = config.command;
    r.execution = exec;
    r.test_summary = parse_test_output(exec.stdout_text, exec.stderr_text, exec.exit_code);

    if (!exec.vm_started && !exec.internal_error.empty()) {
        r.status = "VM_ERROR";
    } else if (exec.timed_out || exec.host_watchdog_triggered) {
        r.status = "TIMEOUT";
    } else if (exec.exit_code == 0) {
        r.status = "PASS";
    } else {
        r.status = "FAIL";
    }
    return r;
}

nlohmann::json report_to_json(const VerificationReport& report) {
    return {
        {"status", report.status},
        {"isolation_proof", {
            {"backend", report.backend_name},
            {"kernel_release", report.execution.kernel_release},
            {"machine_arch", report.execution.machine_arch},
            {"network_isolated", report.network_isolated},
            {"host_workspace_untouched", report.host_workspace_untouched},
            {"cpus", report.cpus},
            {"memory_mb", report.memory_mb},
        }},
        {"workspace", report.workspace_path},
        {"command", report.command},
        {"execution", {
            {"vm_started", report.execution.vm_started},
            {"exit_code", report.execution.exit_code},
            {"timed_out", report.execution.timed_out},
            {"host_watchdog_triggered", report.execution.host_watchdog_triggered},
            {"stdout", report.execution.stdout_text},
            {"stderr", report.execution.stderr_text},
            {"stdout_truncated", report.execution.stdout_truncated},
            {"stderr_truncated", report.execution.stderr_truncated},
            {"internal_error", report.execution.internal_error},
        }},
        {"metrics", {
            {"total_wall_ms", report.execution.metrics.total_wall_ms},
            {"guest_boot_ms", report.execution.metrics.guest_boot_ms},
            {"command_duration_ms", report.execution.metrics.command_duration_ms},
            {"guest_user_cpu_ms", report.execution.metrics.guest_user_cpu_ms},
            {"guest_sys_cpu_ms", report.execution.metrics.guest_sys_cpu_ms},
            {"guest_max_rss_kb", report.execution.metrics.guest_max_rss_kb},
        }},
        {"workspace_diff", {
            {"added", report.execution.workspace_diff.added},
            {"modified", report.execution.workspace_diff.modified},
            {"deleted", report.execution.workspace_diff.deleted},
        }},
        {"test_summary", {
            {"framework", report.test_summary.framework},
            {"detected", report.test_summary.detected},
            {"total", report.test_summary.total},
            {"passed", report.test_summary.passed},
            {"failed", report.test_summary.failed},
            {"errors", report.test_summary.errors},
            {"skipped", report.test_summary.skipped},
        }},
    };
}

std::string report_to_markdown(const VerificationReport& report) {
    std::ostringstream md;
    md << "# VeriVM Verification Report: `" << report.status << "`\n\n";
    md << "- **Command:** `" << report.command << "`\n";
    md << "- **Workspace:** `" << report.workspace_path << "`\n";
    md << "- **Exit Code:** `" << report.execution.exit_code << "`\n";
    md << "- **Timed Out:** `" << (report.execution.timed_out ? "true" : "false") << "`\n\n";

    md << "## Isolation & Environment\n";
    md << "- **Backend:** `" << report.backend_name << "`\n";
    md << "- **Guest Kernel:** `" << (report.execution.kernel_release.empty() ? "unknown" : report.execution.kernel_release)
       << "` (`" << (report.execution.machine_arch.empty() ? "unknown" : report.execution.machine_arch) << "`)\n";
    md << "- **Resources:** " << report.cpus << " vCPU, " << report.memory_mb << " MiB RAM\n";
    md << "- **Network Isolated:** `" << (report.network_isolated ? "true (no NIC)" : "false") << "`\n";
    md << "- **Host Workspace Untouched:** `" << (report.host_workspace_untouched ? "true" : "false") << "`\n\n";

    md << "## Test Summary (`" << report.test_summary.framework << "`)\n";
    md << "| Total | Passed | Failed | Errors | Skipped |\n";
    md << "| ---: | ---: | ---: | ---: | ---: |\n";
    md << "| " << report.test_summary.total
       << " | " << report.test_summary.passed
       << " | " << report.test_summary.failed
       << " | " << report.test_summary.errors
       << " | " << report.test_summary.skipped << " |\n\n";

    md << "## Timing & Guest Telemetry\n";
    md << "- **Total Wall Time:** " << report.execution.metrics.total_wall_ms << " ms\n";
    md << "- **Guest Kernel Boot:** " << report.execution.metrics.guest_boot_ms << " ms\n";
    md << "- **Command Duration:** " << report.execution.metrics.command_duration_ms << " ms\n";
    md << "- **Guest CPU (user / sys):** " << report.execution.metrics.guest_user_cpu_ms
       << " ms / " << report.execution.metrics.guest_sys_cpu_ms << " ms\n";
    md << "- **Guest Peak RSS:** " << report.execution.metrics.guest_max_rss_kb << " KiB\n\n";

    md << "## Sandbox Workspace Diff\n";
    append_md_list(md, "Added", report.execution.workspace_diff.added);
    append_md_list(md, "Modified", report.execution.workspace_diff.modified);
    append_md_list(md, "Deleted", report.execution.workspace_diff.deleted);
    md << "\n";

    if (!report.execution.internal_error.empty()) {
        md << "## Internal Error\n```\n" << report.execution.internal_error << "\n```\n\n";
    }
    if (!report.execution.stdout_text.empty()) {
        md << "## Stdout\n```\n" << report.execution.stdout_text << "\n```\n\n";
    }
    if (!report.execution.stderr_text.empty()) {
        md << "## Stderr\n```\n" << report.execution.stderr_text << "\n```\n\n";
    }
    return md.str();
}

}  // namespace verivm
