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

Or run a precompiled freestanding ELF/flat binary (`--bin slice.elf`) with `--mem-kb 128` (`128 KiB` guest floor) and warm snapshot reset (`--repeat 100`), or use the zero-C++-stdlib static `verivm-nano` binary (`~1.65 MiB` host MaxRSS):

```bash
# Full C++ CLI with 128 KiB guest RAM & 100 warm clean resets (~41 us/run):
./build/verivm slice --bin slice.bin --mem-kb 128 --repeat 100 --report-json -

# Zero-C++-runtime static floor runner (~1.65 MiB total host+guest MaxRSS):
./build/verivm-nano --bin slice.bin --input "VERIVM" --mem-kb 128 --repeat 1000
```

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

## Performance & Memory Floor (QEMU MicroVM vs Hardware KVM Slice)

Measured on Linux KVM (`7.3.6-arch1-2` host kernel, `QEMU 11.1.3 -M microvm` with `qboot.rom`) using [scripts/benchmark.py](scripts/benchmark.py) and `posix_spawn` + `wait4`:

| Mode & Workload | Guest RAM Floor | Host MaxRSS | Guest/Slice Setup (median) | Execution Time (median) | End-to-End Cold / Batch |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `verivm-nano` — 56B asm warm reset (`--repeat 1000`) | **128 KiB** | **~1.65 MiB** (`1,692 KB`) | **0.37 ms** (`368 us`) | **40 us** | **41.9 ms** (1,000 runs total) |
| `verivm-nano` — 56B asm single cold shot | **128 KiB** | **~1.65 MiB** (`1,624–1,692 KB`) | **~0.37 ms** | **~0.15 ms** | **9.5–18.3 ms** (incl. kernel `vm_fd` SRCU close) |
| `verivm slice` — 56B asm (`--mem-kb 128 --repeat 100`) | **128 KiB** | **~4.98 MiB** (`5,096 KB`) | 6 us (warm) | **41 us** | **5.10 ms** (100 runs total; `12.7 ms` single CLI) |
| `verivm run` — `true` (5 cold QEMU `qboot` runs) | 128–256 MiB | — | 170.0 ms | 3.0 ms | 456.7 ms (`451.0 ms` VM wall) |
| `verivm run` — `unittest discover` (`--mem-mb 128` min floor) | 128 MiB | **~183.5 MiB** (`187,928 KB`) | 180.0 ms | 324.0 ms | 792.0 ms (742.8 ms @ 256 MiB) |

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
