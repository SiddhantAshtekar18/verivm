# verivm

KVM microVM and hardware VM slice verification runner in C++20 and Python for running untrusted tests and freestanding workloads in strong isolation.

When an AI coding tool (or local script) edits code, `verivm` offers two hardware-isolated `/dev/kvm` execution modes without touching the host directory:

1. **Full Linux MicroVM (`verivm run`)**: Packs a rootless ephemeral `ext4` copy of the workspace, boots a disposable Linux kernel via `qemu-system-x86_64 -M microvm` with networking disabled by default, drops guest execution to non-root `uid/gid 65534` with kernel `RLIMIT` guards, and returns structured JSON, Markdown, and JUnit XML reports.
2. **Hardware KVM Slice (`verivm slice`)**: Launches a minimal Hyperlight-style 64-bit KVM vCPU directly over `/dev/kvm` (no guest Linux kernel, no QEMU, no filesystem) for sub-millisecond execution of freestanding C++20 functions or raw ELF/flat machine-code binaries.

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

## Run a Hardware KVM Slice (No Guest OS Kernel)

Run a freestanding C++20 slice directly inside `/dev/kvm` with `0xE9`/`0xEA`/`0xF4` port I/O, unmapped page-0 NULL guard, and microsecond watchdog preemption:

```bash
./build/verivm slice \
  --src ./examples/slice_sample/math_slice.cpp \
  --input "ABC" \
  --report-json -
```

Or run a precompiled freestanding ELF binary (`--bin slice.elf`) to skip compilation overhead cleanly under ~1 ms inside KVM.

## Python SDK & MCP Server

```python
from verivm import MicroVM, MicroVMConfig

vm = MicroVM(MicroVMConfig.from_build_dir("./build"))
report = vm.verify("./examples/sample_repo", "python3 -m unittest discover -s tests -v")
print(report.status, report.test_summary)

slice_report = vm.verify_slice("./examples/slice_sample/math_slice.cpp", input_text="ABC")
print(slice_report.status, slice_report.slice_metrics)
```

Start the stdio MCP server (`verify_code_in_microvm`, `verify_slice_in_kvm`, `microvm_doctor`):

```bash
PYTHONPATH=python python3 -m verivm.mcp_server --build-dir ./build
```

## Performance (Cold MicroVM vs Hardware KVM Slice)

Measured on Linux KVM (`7.3.6-arch1-2` host kernel, `QEMU 11.1.3 -M microvm`) using [scripts/benchmark.py](scripts/benchmark.py) and `verivm slice --bin`:

| Mode & Workload | Guest/Slice Setup (median) | Execution Time (median) | End-to-End CLI Wall (median) |
| :--- | ---: | ---: | ---: |
| `verivm slice --bin math_slice.elf` (10 runs) | **0.64 ms** (`644 us`) | **0.38 ms** (`381 us`) | **14.5 ms** (`1.04 ms` VM slice total) |
| `verivm run` — `true` (5 cold QEMU runs) | 180.0 ms | 3.0 ms | 453.1 ms (`448.0 ms` VM wall) |
| `verivm run` — `unittest discover` (5 cold QEMU runs) | 180.0 ms | 278.0 ms | 723.3 ms (`718.0 ms` VM wall) |

Run locally:

```bash
python3 scripts/benchmark.py --runs 5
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
