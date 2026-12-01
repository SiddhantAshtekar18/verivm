# Changelog

## [Unreleased]

- Add `--profile cpp` to `scripts/build_guest_assets.py` (packages `g++`/`gcc`, binutils, `make`, `ninja`, `cmake`, `ctest`, and core C/C++/Linux headers so C++ repos compile and test inside KVM).
- Fix CTest summary and JUnit testcase parsing for CMake 4.x (`100% tests passed out of N` without `, 0 tests failed`).
- Add `CMakeLists.txt` `install()` targets, static release build option (`-DVERIVM_STATIC=ON`), `scripts/package_release.sh`, and `.github/workflows/release.yml` to publish Linux x86_64 release tarballs with SHA-256 checksums.
- Support ephemeral `--patch <file>` verification (`patch_text`/`patch_path` in Python SDK and `patch` in MCP `verify_code_in_microvm`) applied only inside the microVM staging copy.
- Add JUnit XML report emission (`--report-junit` CLI flag, `report_to_junit_xml`, and `VerificationReport.to_junit_xml()`).
- Auto-discover `initrd.img` and `rootfs.ext4` from `VERIVM_ASSETS_DIR`, `<exe_dir>/assets`, and `~/.cache/verivm/assets` (`--initrd` and `--rootfs` are now optional).
- Show discovered guest asset paths in `verivm doctor`.

## [0.1.0] - 2026-12-01

- C++20 KVM microVM runner (`verivm`) using `qemu-system-x86_64 -M microvm` and `VmmBackend` abstraction.
- Static C++20 PID-1 guest agent (`verivm-guest-agent`) with length-prefixed JSON `virtio-serial` protocol.
- Rootless `ext4` guest rootfs and ephemeral workspace disk packer (`mkfs.ext4 -d`) with symlink filtering.
- Host and guest process-group timeout watchdogs, `wait4`/`rusage` metrics, and FNV-1a workspace diffs.
- JSON and Markdown verification reports (`python-unittest`, `pytest`, `ctest` parsers).
- Python SDK (`python/verivm`) and stdio MCP server (`verivm.mcp_server`).
