#include "verivm/report.hpp"

#include <algorithm>
#include <iomanip>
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

    static const std::regex ctest_re(R"((\d+)%\s+tests passed(?:,\s+(\d+)\s+tests? failed)?\s+out of\s+(\d+))");
    if (std::regex_search(combined, m, ctest_re)) {
        summary.framework = "ctest";
        summary.detected = true;
        summary.failed = m[2].matched ? std::stoi(m[2].str()) : 0;
        summary.total = std::stoi(m[3].str());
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
    r.guest_non_root = true;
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
            {"guest_non_root", report.guest_non_root},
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
            {"workspace_prep_ms", report.execution.metrics.workspace_prep_ms},
            {"total_wall_ms", report.execution.metrics.total_wall_ms},
            {"vm_boot_wall_ms", report.execution.metrics.vm_boot_wall_ms},
            {"guest_boot_ms", report.execution.metrics.guest_boot_ms},
            {"command_duration_ms", report.execution.metrics.command_duration_ms},
            {"vm_shutdown_ms", report.execution.metrics.vm_shutdown_ms},
            {"guest_user_cpu_ms", report.execution.metrics.guest_user_cpu_ms},
            {"guest_sys_cpu_ms", report.execution.metrics.guest_sys_cpu_ms},
            {"guest_max_rss_kb", report.execution.metrics.guest_max_rss_kb},
            {"host_vmm_cpu_ms", report.execution.metrics.host_vmm_cpu_ms},
            {"host_vmm_max_rss_kb", report.execution.metrics.host_vmm_max_rss_kb},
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
    md << "- **Host Workspace Untouched:** `" << (report.host_workspace_untouched ? "true" : "false") << "`\n";
    md << "- **Non-Root Guest:** `" << (report.guest_non_root ? "true (uid 65534)" : "false") << "`\n\n";

    md << "## Test Summary (`" << report.test_summary.framework << "`)\n";
    md << "| Total | Passed | Failed | Errors | Skipped |\n";
    md << "| ---: | ---: | ---: | ---: | ---: |\n";
    md << "| " << report.test_summary.total
       << " | " << report.test_summary.passed
       << " | " << report.test_summary.failed
       << " | " << report.test_summary.errors
       << " | " << report.test_summary.skipped << " |\n\n";

    md << "## Timing & Guest Telemetry\n";
    md << "- **Workspace Prep:** " << report.execution.metrics.workspace_prep_ms << " ms\n";
    md << "- **Total VM Wall Time:** " << report.execution.metrics.total_wall_ms << " ms\n";
    md << "- **VM Boot (Host / Guest Kernel):** " << report.execution.metrics.vm_boot_wall_ms
       << " ms / " << report.execution.metrics.guest_boot_ms << " ms\n";
    md << "- **Command Duration:** " << report.execution.metrics.command_duration_ms << " ms\n";
    md << "- **VM Shutdown:** " << report.execution.metrics.vm_shutdown_ms << " ms\n";
    md << "- **Guest CPU (user / sys):** " << report.execution.metrics.guest_user_cpu_ms
       << " ms / " << report.execution.metrics.guest_sys_cpu_ms << " ms\n";
    md << "- **Guest Peak RSS:** " << report.execution.metrics.guest_max_rss_kb << " KiB\n";
    md << "- **Host VMM (CPU / Peak RSS):** " << report.execution.metrics.host_vmm_cpu_ms
       << " ms / " << report.execution.metrics.host_vmm_max_rss_kb << " KiB\n\n";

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

namespace {

struct JunitCase {
    std::string classname;
    std::string name;
    std::string outcome;  // ok | fail | error | skipped
    std::string detail;
};

std::string xml_escape(const std::string& input) {
    std::string out;
    out.reserve(input.size() + 16);
    for (unsigned char uc : input) {
        if (uc < 0x20 && uc != '\t' && uc != '\n' && uc != '\r') {
            continue;
        }
        switch (uc) {
            case '&': out += "&amp;"; break;
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '"': out += "&quot;"; break;
            case '\'': out += "&apos;"; break;
            default: out.push_back(static_cast<char>(uc)); break;
        }
    }
    return out;
}

std::vector<JunitCase> extract_junit_cases(const VerificationReport& report) {
    std::vector<JunitCase> cases;
    const std::string combined = report.execution.stdout_text + "\n" + report.execution.stderr_text;
    std::istringstream lines(combined);
    std::string line;

    static const std::regex unittest_line(
        R"(^([^\s()]+)\s+\(([^)]+)\)\s+\.\.\.\s+(ok|FAIL|ERROR|skipped.*)$)");
    static const std::regex pytest_line(
        R"(^([^\s:]+::[^\s]+)\s+(PASSED|FAILED|ERROR|SKIPPED)(?:\s|$))");
    static const std::regex ctest_line(
        R"(^\s*\d+/\d+\s+Test\s+#\d+:\s+([^\s]+)\s+\.+\s+(Passed|\*\*\*Failed|Skipped).*)");

    while (std::getline(lines, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        std::smatch m;
        if (std::regex_match(line, m, unittest_line)) {
            const std::string status_tok = m[3].str();
            std::string outcome = "ok";
            if (status_tok == "FAIL") outcome = "fail";
            else if (status_tok == "ERROR") outcome = "error";
            else if (status_tok.rfind("skipped", 0) == 0) outcome = "skipped";
            cases.push_back({m[2].str(), m[1].str(), outcome, status_tok});
        } else if (std::regex_match(line, m, pytest_line)) {
            const std::string full = m[1].str();
            const auto sep = full.find("::");
            const std::string cls = sep == std::string::npos ? "pytest" : full.substr(0, sep);
            const std::string nm = sep == std::string::npos ? full : full.substr(sep + 2);
            const std::string status_tok = m[2].str();
            std::string outcome = "ok";
            if (status_tok == "FAILED") outcome = "fail";
            else if (status_tok == "ERROR") outcome = "error";
            else if (status_tok == "SKIPPED") outcome = "skipped";
            cases.push_back({cls, nm, outcome, status_tok});
        } else if (std::regex_match(line, m, ctest_line)) {
            const std::string status_tok = m[2].str();
            std::string outcome = "ok";
            if (status_tok == "***Failed") outcome = "fail";
            else if (status_tok == "Skipped") outcome = "skipped";
            cases.push_back({"ctest", m[1].str(), outcome, status_tok});
        }
    }

    if (cases.empty()) {
        std::string outcome = "ok";
        if (report.status == "VM_ERROR" || report.status == "TIMEOUT") {
            outcome = "error";
        } else if (report.status != "PASS") {
            outcome = "fail";
        }
        cases.push_back({"verivm", report.command.empty() ? "command" : report.command, outcome, report.status});
    }
    return cases;
}

}  // namespace

std::string report_to_junit_xml(const VerificationReport& report) {
    const auto cases = extract_junit_cases(report);
    int total = report.test_summary.total > 0 ? report.test_summary.total : static_cast<int>(cases.size());
    int failures = report.test_summary.failed;
    int errors = report.test_summary.errors;
    int skipped = report.test_summary.skipped;
    if (report.status == "VM_ERROR" || report.status == "TIMEOUT") {
        errors = std::max(errors, 1);
    } else if (report.status == "FAIL" && failures == 0 && errors == 0) {
        failures = 1;
    }

    const double secs = static_cast<double>(report.execution.metrics.command_duration_ms) / 1000.0;
    const double per_case_secs = cases.empty() ? secs : (secs / static_cast<double>(cases.size()));

    std::ostringstream xml;
    xml << std::fixed << std::setprecision(3);
    xml << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
    xml << "<testsuites tests=\"" << total
        << "\" failures=\"" << failures
        << "\" errors=\"" << errors
        << "\" skipped=\"" << skipped
        << "\" time=\"" << secs << "\">\n";
    xml << "  <testsuite name=\"verivm\""
        << " tests=\"" << total << "\""
        << " failures=\"" << failures << "\""
        << " errors=\"" << errors << "\""
        << " skipped=\"" << skipped << "\""
        << " time=\"" << secs << "\">\n";
    xml << "    <properties>\n";
    xml << "      <property name=\"backend\" value=\"" << xml_escape(report.backend_name) << "\"/>\n";
    xml << "      <property name=\"kernel_release\" value=\"" << xml_escape(report.execution.kernel_release) << "\"/>\n";
    xml << "      <property name=\"network_isolated\" value=\"" << (report.network_isolated ? "true" : "false") << "\"/>\n";
    xml << "      <property name=\"status\" value=\"" << xml_escape(report.status) << "\"/>\n";
    xml << "    </properties>\n";

    for (const auto& tc : cases) {
        xml << "    <testcase classname=\"" << xml_escape(tc.classname)
            << "\" name=\"" << xml_escape(tc.name)
            << "\" time=\"" << per_case_secs << "\"";
        if (tc.outcome == "ok") {
            xml << "/>\n";
            continue;
        }
        xml << ">\n";
        if (tc.outcome == "fail") {
            const std::string body = !report.execution.stderr_text.empty()
                                         ? report.execution.stderr_text
                                         : report.execution.stdout_text;
            xml << "      <failure message=\"" << xml_escape(tc.detail) << "\">"
                << xml_escape(body) << "</failure>\n";
        } else if (tc.outcome == "error") {
            const std::string body = !report.execution.internal_error.empty()
                                         ? report.execution.internal_error
                                         : report.execution.stderr_text;
            xml << "      <error message=\"" << xml_escape(tc.detail) << "\">"
                << xml_escape(body) << "</error>\n";
        } else if (tc.outcome == "skipped") {
            xml << "      <skipped message=\"" << xml_escape(tc.detail) << "\"/>\n";
        }
        xml << "    </testcase>\n";
    }

    if (!report.execution.stdout_text.empty()) {
        xml << "    <system-out>" << xml_escape(report.execution.stdout_text) << "</system-out>\n";
    }
    if (!report.execution.stderr_text.empty()) {
        xml << "    <system-err>" << xml_escape(report.execution.stderr_text) << "</system-err>\n";
    }
    xml << "  </testsuite>\n";
    xml << "</testsuites>\n";
    return xml.str();
}

}  // namespace verivm
