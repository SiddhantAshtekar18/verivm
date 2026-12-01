#pragma once

#include "verivm/types.hpp"

#include <nlohmann/json.hpp>
#include <string>

namespace verivm {

TestFrameworkSummary parse_test_output(const std::string& stdout_text,
                                       const std::string& stderr_text,
                                       int exit_code);

VerificationReport build_report(const RunConfig& config,
                                const std::string& backend_name,
                                const ExecutionResult& exec);

nlohmann::json report_to_json(const VerificationReport& report);
std::string report_to_markdown(const VerificationReport& report);
std::string report_to_junit_xml(const VerificationReport& report);

}  // namespace verivm
