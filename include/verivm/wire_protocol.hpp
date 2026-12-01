#pragma once

#include <cstdint>
#include <nlohmann/json.hpp>
#include <string>

namespace verivm {

// Bound incoming payloads so a corrupt/adversarial guest cannot OOM the host.
inline constexpr std::uint32_t kMaxFrameBytes = 16U * 1024U * 1024U;

bool write_all_fd(int fd, const void* data, std::size_t size, std::uint32_t timeout_ms, std::string& err);
bool read_exact_fd(int fd, void* data, std::size_t size, std::uint32_t timeout_ms, std::string& err);

bool write_frame(int fd, const nlohmann::json& payload, std::uint32_t timeout_ms, std::string& err);
bool read_frame(int fd, std::uint32_t timeout_ms, nlohmann::json& out, std::string& err);

}  // namespace verivm
