#include "verivm/report.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <string_view>

namespace verivm {

namespace {

bool parse_uint_sv(std::string_view sv, int& out) {
    if (sv.empty()) return false;
    long val = 0;
    for (char c : sv) {
        if (c < '0' || c > '9') return false;
        val = val * 10 + (c - '0');
        if (val > 1000000000L) return false;
    }
    out = static_cast<int>(val);
    return true;
}

bool parse_int_after_token(std::string_view text, std::string_view token, int& out) {
    const auto pos = text.find(token);
    if (pos == std::string_view::npos) return false;
    std::size_t i = pos + token.size();
    while (i < text.size() && text[i] == ' ') ++i;
    std::size_t start = i;
    while (i < text.size() && std::isdigit(static_cast<unsigned char>(text[i]))) ++i;
    return parse_uint_sv(text.substr(start, i - start), out);
}

bool parse_int_before_token(std::string_view line, std::string_view token, int& out) {
    const auto pos = line.find(token);
    if (pos == std::string_view::npos || pos == 0) return false;
    std::size_t end = pos;
    while (end > 0 && line[end - 1] == ' ') --end;
    std::size_t start = end;
    while (start > 0 && std::isdigit(static_cast<unsigned char>(line[start - 1]))) --start;
    return parse_uint_sv(line.substr(start, end - start), out);
}

template <typename Fn>
void for_each_line_pair(std::string_view a, std::string_view b, Fn&& fn) {
    auto walk = [&](std::string_view s) {
        while (!s.empty()) {
            const auto nl = s.find('\n');
            std::string_view line = (nl == std::string_view::npos) ? s : s.substr(0, nl);
            if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
            if (fn(line)) return true;
            if (nl == std::string_view::npos) break;
            s.remove_prefix(nl + 1);
        }
        return false;
    };
    if (!walk(a)) walk(b);
}

bool match_unittest_ran_line(std::string_view line, int& total) {
    const auto ran_pos = line.find("Ran ");
    if (ran_pos == std::string_view::npos) return false;
    std::size_t i = ran_pos + 4;
    while (i < line.size() && line[i] == ' ') ++i;
    std::size_t d0 = i;
    while (i < line.size() && std::isdigit(static_cast<unsigned char>(line[i]))) ++i;
    if (!parse_uint_sv(line.substr(d0, i - d0), total)) return false;
    while (i < line.size() && line[i] == ' ') ++i;
    if (line.substr(i, 5) == "tests") i += 5;
    else if (line.substr(i, 4) == "test") i += 4;
    else return false;
    while (i < line.size() && line[i] == ' ') ++i;
    if (line.substr(i, 3) != "in ") return false;
    i += 3;
    while (i < line.size() && line[i] == ' ') ++i;
    bool has_digit = false;
    while (i < line.size() && (std::isdigit(static_cast<unsigned char>(line[i])) || line[i] == '.')) {
        if (std::isdigit(static_cast<unsigned char>(line[i]))) has_digit = true;
        ++i;
    }
    return has_digit && i < line.size() && line[i] == 's';
}

bool match_pytest_summary(std::string_view line, TestFrameworkSummary& summary) {
    if (line.find("==") == std::string_view::npos) return false;
    int p = 0, f = 0, e = 0, sk = 0;
    const bool hp = parse_int_before_token(line, " passed", p);
    const bool hf = parse_int_before_token(line, " failed", f);
    const bool he = parse_int_before_token(line, " error", e);
    const bool hsk = parse_int_before_token(line, " skipped", sk);
    if (!hp && !hf && !he && !hsk) return false;
    summary.framework = "pytest";
    summary.detected = true;
    summary.passed = p;
    summary.failed = f;
    summary.errors = e;
    summary.skipped = sk;
    summary.total = p + f + e + sk;
    return true;
}

bool match_ctest_summary(std::string_view line, TestFrameworkSummary& summary) {
    int pct = 0;
    if (!parse_int_before_token(line, "% tests passed", pct)) return false;
    const auto out_pos = line.find(" out of ");
    if (out_pos == std::string_view::npos) return false;
    int total = 0;
    if (!parse_int_after_token(line.substr(out_pos), "out of ", total)) return false;
    int failed = 0;
    parse_int_before_token(line.substr(0, out_pos), " failed", failed);
    if (failed == 0) {
        // Handle "N tests failed" vs "1 test failed".
        auto fpos = line.find(" test failed");
        if (fpos == std::string_view::npos) fpos = line.find(" tests failed");
        if (fpos != std::string_view::npos && fpos < out_pos) {
            parse_int_before_token(line.substr(0, fpos + 1), " ", failed);
        }
    }
    summary.framework = "ctest";
    summary.detected = true;
    summary.total = total;
    summary.failed = failed;
    summary.passed = std::max(0, total - failed);
    return true;
}

void append_md_list(std::string& md, std::string_view label, const std::vector<std::string>& items) {
    md += "- **";
    md.append(label);
    md += " (" + std::to_string(items.size()) + ")**:";
    if (items.empty()) {
        md += " none\n";
        return;
    }
    md += "\n";
    for (const auto& item : items) {
        md += "  - `";
        md += item;
        md += "`\n";
    }
}

void append_xml_escaped(std::string& out, std::string_view input) {
    for (unsigned char uc : input) {
        if (uc < 0x20 && uc != '\t' && uc != '\n' && uc != '\r') continue;
        switch (uc) {
            case '&': out += "&amp;"; break;
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '"': out += "&quot;"; break;
            case '\'': out += "&apos;"; break;
            default: out.push_back(static_cast<char>(uc)); break;
        }
    }
}

struct JunitCase {
    std::string classname;
    std::string name;
    std::string outcome;  // ok | fail | error | skipped
    std::string detail;
};

std::vector<JunitCase> extract_junit_cases(const VerificationReport& report) {
    std::vector<JunitCase> cases;
    for_each_line_pair(report.execution.stdout_text, report.execution.stderr_text, [&](std::string_view line) {
        // unittest verbose: "<name> (<cls>) ... ok|FAIL|ERROR|skipped..."
        const auto sep_dots = line.find(" ... ");
        if (sep_dots != std::string_view::npos && sep_dots > 3) {
            const auto lp = line.find(" (");
            const auto rp = (lp != std::string_view::npos) ? line.find(')', lp + 2) : std::string_view::npos;
            if (lp != std::string_view::npos && rp != std::string_view::npos && rp + 1 <= sep_dots &&
                line.substr(0, lp).find(' ') == std::string_view::npos) {
                const std::string_view st = line.substr(sep_dots + 5);
                std::string outcome;
                if (st == "ok") outcome = "ok";
                else if (st == "FAIL") outcome = "fail";
                else if (st == "ERROR") outcome = "error";
                else if (st.rfind("skipped", 0) == 0) outcome = "skipped";
                if (!outcome.empty()) {
                    cases.push_back({std::string(line.substr(lp + 2, rp - lp - 2)),
                                     std::string(line.substr(0, lp)), outcome, std::string(st)});
                    return false;
                }
            }
        }
        // pytest verbose: "<cls>::<name> PASSED|FAILED|ERROR|SKIPPED..."
        const auto colons = line.find("::");
        if (colons != std::string_view::npos && colons > 0) {
            const auto sp = line.find(' ');
            if (sp != std::string_view::npos && colons < sp) {
                std::string_view rest = line.substr(sp + 1);
                while (!rest.empty() && rest.front() == ' ') rest.remove_prefix(1);
                const auto tok_end = rest.find(' ');
                const std::string_view tok = (tok_end == std::string_view::npos) ? rest : rest.substr(0, tok_end);
                std::string outcome;
                if (tok == "PASSED") outcome = "ok";
                else if (tok == "FAILED") outcome = "fail";
                else if (tok == "ERROR") outcome = "error";
                else if (tok == "SKIPPED") outcome = "skipped";
                if (!outcome.empty()) {
                    cases.push_back({std::string(line.substr(0, colons)),
                                     std::string(line.substr(colons + 2, sp - colons - 2)),
                                     outcome, std::string(tok)});
                    return false;
                }
            }
        }
        // ctest verbose: "1/2 Test #1: <name> .... Passed|***Failed|Skipped"
        const auto thash = line.find(" Test #");
        if (thash != std::string_view::npos) {
            const auto colon = line.find(": ", thash);
            if (colon != std::string_view::npos) {
                std::size_t ns = colon + 2;
                std::size_t ne = ns;
                while (ne < line.size() && line[ne] != ' ') ++ne;
                std::size_t stp = ne;
                while (stp < line.size() && (line[stp] == ' ' || line[stp] == '.')) ++stp;
                const std::string_view tail = line.substr(stp);
                std::string outcome;
                std::string detail;
                if (tail.rfind("Passed", 0) == 0) { outcome = "ok"; detail = "Passed"; }
                else if (tail.rfind("***Failed", 0) == 0) { outcome = "fail"; detail = "***Failed"; }
                else if (tail.rfind("Skipped", 0) == 0) { outcome = "skipped"; detail = "Skipped"; }
                if (!outcome.empty() && ne > ns) {
                    cases.push_back({"ctest", std::string(line.substr(ns, ne - ns)), outcome, detail});
                }
            }
        }
        return false;
    });

    if (cases.empty()) {
        std::string outcome = "ok";
        if (report.status == "VM_ERROR" || report.status == "TIMEOUT") outcome = "error";
        else if (report.status != "PASS") outcome = "fail";
        cases.push_back({"verivm", report.command.empty() ? "command" : report.command, outcome, report.status});
    }
    return cases;
}

}  // namespace

TestFrameworkSummary parse_test_output(const std::string& stdout_text,
                                       const std::string& stderr_text,
                                       int exit_code) {
    TestFrameworkSummary summary;
    int total = 0;
    bool found_unittest = false;
    for_each_line_pair(stdout_text, stderr_text, [&](std::string_view line) {
        if (match_unittest_ran_line(line, total)) {
            found_unittest = true;
            return true;
        }
        return false;
    });
    if (found_unittest) {
        summary.framework = "python-unittest";
        summary.detected = true;
        summary.total = total;
        int failures = 0, errors = 0, skipped = 0;
        for (std::string_view s : {std::string_view(stdout_text), std::string_view(stderr_text)}) {
            int v = 0;
            if (parse_int_after_token(s, "failures=", v)) failures = v;
            if (parse_int_after_token(s, "errors=", v)) errors = v;
            if (parse_int_after_token(s, "skipped=", v)) skipped = v;
        }
        summary.failed = failures;
        summary.errors = errors;
        summary.skipped = skipped;
        summary.passed = std::max(0, total - failures - errors - skipped);
        return summary;
    }

    bool matched = false;
    for_each_line_pair(stdout_text, stderr_text, [&](std::string_view line) {
        if (match_pytest_summary(line, summary) || match_ctest_summary(line, summary)) {
            matched = true;
            return true;
        }
        return false;
    });
    if (matched) return summary;

    summary.framework = "generic";
    summary.total = 1;
    summary.passed = (exit_code == 0) ? 1 : 0;
    summary.failed = (exit_code == 0) ? 0 : 1;
    return summary;
}

VerificationReport build_report(const RunConfig& config,
                                const std::string& backend_name,
                                const ExecutionResult& exec) {
    VerificationReport r;
    r.backend_name = backend_name;
    r.network_isolated = !config.network_enabled;
    r.cpus = config.cpus;
    r.memory_mb = config.memory_mb;
    r.workspace_path = config.workspace_path;
    r.command = config.command;
    r.execution = exec;
    r.test_summary = parse_test_output(exec.stdout_text, exec.stderr_text, exec.exit_code);
    if (!exec.vm_started && !exec.internal_error.empty()) r.status = "VM_ERROR";
    else if (exec.timed_out || exec.host_watchdog_triggered) r.status = "TIMEOUT";
    else r.status = (exec.exit_code == 0) ? "PASS" : "FAIL";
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
    const auto& m = report.execution.metrics;
    const auto& ts = report.test_summary;
    std::string md;
    md.reserve(1024 + report.execution.stdout_text.size() + report.execution.stderr_text.size());
    md += "# VeriVM Verification Report: `" + report.status + "`\n\n";
    md += "- **Command:** `" + report.command + "`\n";
    md += "- **Workspace:** `" + report.workspace_path + "`\n";
    md += "- **Exit Code:** `" + std::to_string(report.execution.exit_code) + "`\n";
    md += "- **Timed Out:** `" + std::string(report.execution.timed_out ? "true" : "false") + "`\n\n";

    md += "## Isolation & Environment\n";
    md += "- **Backend:** `" + report.backend_name + "`\n";
    md += "- **Guest Kernel:** `" + (report.execution.kernel_release.empty() ? "unknown" : report.execution.kernel_release)
        + "` (`" + (report.execution.machine_arch.empty() ? "unknown" : report.execution.machine_arch) + "`)\n";
    md += "- **Resources:** " + std::to_string(report.cpus) + " vCPU, " + std::to_string(report.memory_mb) + " MiB RAM\n";
    md += "- **Network Isolated:** `" + std::string(report.network_isolated ? "true (no NIC)" : "false") + "`\n";
    md += "- **Host Workspace Untouched:** `" + std::string(report.host_workspace_untouched ? "true" : "false") + "`\n";
    md += "- **Non-Root Guest:** `" + std::string(report.guest_non_root ? "true (uid 65534)" : "false") + "`\n\n";

    md += "## Test Summary (`" + ts.framework + "`)\n";
    md += "| Total | Passed | Failed | Errors | Skipped |\n| ---: | ---: | ---: | ---: | ---: |\n";
    md += "| " + std::to_string(ts.total) + " | " + std::to_string(ts.passed) + " | "
        + std::to_string(ts.failed) + " | " + std::to_string(ts.errors) + " | "
        + std::to_string(ts.skipped) + " |\n\n";

    md += "## Timing & Guest Telemetry\n";
    md += "- **Workspace Prep:** " + std::to_string(m.workspace_prep_ms) + " ms\n";
    md += "- **Total VM Wall Time:** " + std::to_string(m.total_wall_ms) + " ms\n";
    md += "- **VM Boot (Host / Guest Kernel):** " + std::to_string(m.vm_boot_wall_ms)
        + " ms / " + std::to_string(m.guest_boot_ms) + " ms\n";
    md += "- **Command Duration:** " + std::to_string(m.command_duration_ms) + " ms\n";
    md += "- **VM Shutdown:** " + std::to_string(m.vm_shutdown_ms) + " ms\n";
    md += "- **Guest CPU (user / sys):** " + std::to_string(m.guest_user_cpu_ms)
        + " ms / " + std::to_string(m.guest_sys_cpu_ms) + " ms\n";
    md += "- **Guest Peak RSS:** " + std::to_string(m.guest_max_rss_kb) + " KiB\n";
    md += "- **Host VMM (CPU / Peak RSS):** " + std::to_string(m.host_vmm_cpu_ms)
        + " ms / " + std::to_string(m.host_vmm_max_rss_kb) + " KiB\n\n";

    md += "## Sandbox Workspace Diff\n";
    append_md_list(md, "Added", report.execution.workspace_diff.added);
    append_md_list(md, "Modified", report.execution.workspace_diff.modified);
    append_md_list(md, "Deleted", report.execution.workspace_diff.deleted);
    md += "\n";

    if (!report.execution.internal_error.empty()) md += "## Internal Error\n```\n" + report.execution.internal_error + "\n```\n\n";
    if (!report.execution.stdout_text.empty()) md += "## Stdout\n```\n" + report.execution.stdout_text + "\n```\n\n";
    if (!report.execution.stderr_text.empty()) md += "## Stderr\n```\n" + report.execution.stderr_text + "\n```\n\n";
    return md;
}

std::string report_to_junit_xml(const VerificationReport& report) {
    const auto cases = extract_junit_cases(report);
    const int total = report.test_summary.total > 0 ? report.test_summary.total : static_cast<int>(cases.size());
    int failures = report.test_summary.failed;
    int errors = report.test_summary.errors;
    const int skipped = report.test_summary.skipped;
    if (report.status == "VM_ERROR" || report.status == "TIMEOUT") errors = std::max(errors, 1);
    else if (report.status == "FAIL" && failures == 0 && errors == 0) failures = 1;

    char sec_buf[32], case_buf[32];
    const double secs = static_cast<double>(report.execution.metrics.command_duration_ms) / 1000.0;
    const double per_case = cases.empty() ? secs : (secs / static_cast<double>(cases.size()));
    std::snprintf(sec_buf, sizeof(sec_buf), "%.3f", secs);
    std::snprintf(case_buf, sizeof(case_buf), "%.3f", per_case);

    std::string xml;
    xml.reserve(1024 + report.execution.stdout_text.size() + report.execution.stderr_text.size());
    xml += "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
    const std::string attrs = " tests=\"" + std::to_string(total) + "\" failures=\"" + std::to_string(failures) +
                              "\" errors=\"" + std::to_string(errors) + "\" skipped=\"" + std::to_string(skipped) +
                              "\" time=\"" + sec_buf + "\"";
    xml += "<testsuites" + attrs + ">\n  <testsuite name=\"verivm\"" + attrs + ">\n    <properties>\n";
    xml += "      <property name=\"backend\" value=\""; append_xml_escaped(xml, report.backend_name); xml += "\"/>\n";
    xml += "      <property name=\"kernel_release\" value=\""; append_xml_escaped(xml, report.execution.kernel_release); xml += "\"/>\n";
    xml += "      <property name=\"network_isolated\" value=\"" + std::string(report.network_isolated ? "true" : "false") + "\"/>\n";
    xml += "      <property name=\"status\" value=\""; append_xml_escaped(xml, report.status); xml += "\"/>\n";
    xml += "    </properties>\n";

    for (const auto& tc : cases) {
        xml += "    <testcase classname=\""; append_xml_escaped(xml, tc.classname);
        xml += "\" name=\""; append_xml_escaped(xml, tc.name);
        xml += "\" time=\""; xml += case_buf; xml += "\"";
        if (tc.outcome == "ok") { xml += "/>\n"; continue; }
        xml += ">\n";
        if (tc.outcome == "fail") {
            const auto& body = !report.execution.stderr_text.empty() ? report.execution.stderr_text : report.execution.stdout_text;
            xml += "      <failure message=\""; append_xml_escaped(xml, tc.detail); xml += "\">";
            append_xml_escaped(xml, body); xml += "</failure>\n";
        } else if (tc.outcome == "error") {
            const auto& body = !report.execution.internal_error.empty() ? report.execution.internal_error : report.execution.stderr_text;
            xml += "      <error message=\""; append_xml_escaped(xml, tc.detail); xml += "\">";
            append_xml_escaped(xml, body); xml += "</error>\n";
        } else if (tc.outcome == "skipped") {
            xml += "      <skipped message=\""; append_xml_escaped(xml, tc.detail); xml += "\"/>\n";
        }
        xml += "    </testcase>\n";
    }
    if (!report.execution.stdout_text.empty()) {
        xml += "    <system-out>"; append_xml_escaped(xml, report.execution.stdout_text); xml += "</system-out>\n";
    }
    if (!report.execution.stderr_text.empty()) {
        xml += "    <system-err>"; append_xml_escaped(xml, report.execution.stderr_text); xml += "</system-err>\n";
    }
    xml += "  </testsuite>\n</testsuites>\n";
    return xml;
}

}  // namespace verivm
