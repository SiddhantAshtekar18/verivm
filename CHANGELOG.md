# Changelog

## [0.1.0] - 2026-12-01

- C++20 KVM microVM runner (`verivm`) using `qemu-system-x86_64 -M microvm` and `VmmBackend` abstraction.
- Static C++20 PID-1 guest agent (`verivm-guest-agent`) with length-prefixed JSON `virtio-serial` protocol.
- Rootless `ext4` guest rootfs and ephemeral workspace disk packer (`mkfs.ext4 -d`) with symlink filtering.
- Host and guest process-group timeout watchdogs, `wait4`/`rusage` metrics, and FNV-1a workspace diffs.
- JSON and Markdown verification reports (`python-unittest`, `pytest`, `ctest` parsers).
- Python SDK (`python/verivm`) and stdio MCP server (`verivm.mcp_server`).
