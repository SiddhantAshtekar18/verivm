# verivm

KVM microVM test runner in C++20 and Python for verifying code changes inside an isolated guest kernel.

When an AI coding tool (or local script) edits code, `verivm` packs a rootless copy of the workspace into an ephemeral `ext4` image, boots a disposable Linux guest via `qemu-system-x86_64 -M microvm` over `/dev/kvm` with networking disabled by default, runs the test suite, and returns a structured JSON/Markdown report without touching the host directory.

## Requirements (Linux)

- `/dev/kvm` read/write access and `qemu-system-x86_64`
- C++20 toolchain (`g++`/`clang++`, `cmake`, `ninja`, `nlohmann_json`, `gtest`)
- `e2fsprogs` (`mkfs.ext4`), `cpio`, `gzip`, `python3`

## Install from GitHub Releases

Download `verivm-<tag>-linux-x86_64.tar.gz` and `SHA256SUMS.txt` from Releases:

```bash
sha256sum -c SHA256SUMS.txt
tar -xzf verivm-<tag>-linux-x86_64.tar.gz
cd verivm-<tag>-linux-x86_64
python3 share/verivm/scripts/build_guest_assets.py \
  --out bin/assets \
  --guest-agent bin/verivm-guest-agent
./bin/verivm doctor
```

## Build from Source

```bash
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
./build/verivm doctor
```

Build the rootless guest initramfs and `rootfs.ext4` (use `--profile cpp` to include `g++`, `cmake`, `ninja`, and `ctest`):

```bash
python3 scripts/build_guest_assets.py \
  --out build/assets \
  --guest-agent build/verivm-guest-agent \
  --profile minimal
```

## Run a Verification Job

```bash
./build/verivm run \
  --workspace ./examples/sample_repo \
  --cmd "python3 -m unittest discover -s tests -v" \
  --report-json report.json \
  --report-md report.md \
  --report-junit report.xml
```

Verify a proposed patch inside the microVM without modifying the host repo:

```bash
./build/verivm run \
  --workspace ./my_repo \
  --patch ./proposed.patch \
  --cmd "python3 -m unittest -v"
```

`verivm run` auto-detects the guest kernel, `initrd.img`, and `rootfs.ext4` from `VERIVM_ASSETS_DIR`, `<exe_dir>/assets`, or `~/.cache/verivm/assets` unless overridden with `--kernel`, `--initrd`, or `--rootfs`.

## Python SDK & MCP Server

```python
from verivm import MicroVM, MicroVMConfig

vm = MicroVM(MicroVMConfig.from_build_dir("./build"))
report = vm.verify("./examples/sample_repo", "python3 -m unittest discover -s tests -v")
print(report.status, report.test_summary)
```

Start the stdio MCP server (`verify_code_in_microvm`, `microvm_doctor`):

```bash
PYTHONPATH=python python3 -m verivm.mcp_server --build-dir ./build
```

## Integration Tests & Sanitizers

```bash
# Real KVM end-to-end suite (pass/fail, workspace diff, isolation, timeout kill, MCP)
PYTHONPATH=python python3 -m unittest discover -s tests/integration -v

# ASan + UBSan build
cmake -B build-san -G Ninja -DCMAKE_BUILD_TYPE=Debug -DVERIVM_SANITIZERS=ON
cmake --build build-san
ctest --test-dir build-san --output-on-failure
```

See [ARCHITECTURE.md](ARCHITECTURE.md) for the isolation model and wire protocol, and [CHANGELOG.md](CHANGELOG.md) for release notes.
