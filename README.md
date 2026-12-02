# verivm

KVM microVM and hardware VM slice verification runner in C++20 and Python for running untrusted tests and freestanding workloads in strong isolation.

When an AI coding tool (or local script) edits code, `verivm` offers two hardware-isolated `/dev/kvm` execution modes without touching the host directory:

1. **Full Linux MicroVM (`verivm run`)**: Streams small/medium workspaces over `virtio-serial` into an isolated in-guest `tmpfs` (or packs a rootless ephemeral `ext4` image for large trees), boots or CoW-clones a disposable Linux kernel via `qemu-system-x86_64 -M microvm` with networking disabled by default, drops guest execution to non-root `uid/gid 65534` with kernel `RLIMIT` guards, and returns structured JSON, Markdown, and JUnit XML reports.
2. **Hardware KVM Slice (`verivm slice`, `verivm-sliced`, `verivm-nano`)**: Launches a minimal Hyperlight-style 64-bit KVM vCPU directly over `/dev/kvm` (no guest Linux kernel, no QEMU, no filesystem) for sub-100 us pooled execution and `68 KiB` host-RSS bare-metal isolation.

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

Or run a precompiled freestanding ELF/flat binary (`--bin slice.elf`) with `--mem-kb 128` (`128 KiB` guest floor), dirty-page warm reset (`--repeat 100`), the sub-100 us persistent slot daemon (`verivm-sliced`), or the zero-stdlib raw-syscall `verivm-nano` binary (`68-72 KiB` live RSS):

```bash
# Full C++ CLI with 128 KiB guest RAM & 100 warm clean resets (~9 us median/run):
./build/verivm slice --bin slice.elf --mem-kb 128 --repeat 100 --report-json -

# Persistent KVM slot pool daemon (~26.1 us p50 wire latency, ~1.26 ms CLI cold):
./build/verivm-sliced --socket /tmp/verivm-slice.sock --slots 4 --mem-kb 256
./build/verivm slice --bin slice.elf --pool /tmp/verivm-slice.sock --report-json -

# Zero-stdlib raw-syscall KVM runner (68-72 KiB live RSS / VmHWM):
./build/verivm-nano --bin slice.bin --input "VERIVM" --mem-kb 128 --repeat 1000
```

## CoW Snapshot Restore & Disposable VM Pool (`--snapshot-dir`, `verivm-pool`)

For full Linux microVMs (`verivm run`), Copy-on-Write VM snapshots and a pre-warmed single-use pool cut startup latency and multi-VM host RAM:

```bash
# Cache/restore from an immutable CoW RAM template (~49 ms restore, ~37.5 MiB PSS @ 40 VMs):
./build/verivm run --workspace ./examples/sample_repo --cmd "python3 -m unittest discover -s tests -v" \
  --mem-mb 128 --snapshot-dir /tmp/verivm-snaps

# Pre-warmed single-use microVM pool (~32.5 ms p50 CLI for `true`, ~152.7 ms for `unittest`):
./build/verivm-pool --socket /tmp/verivm-pool.sock --slots 4 --mem-mb 128 --snapshot-dir /tmp/verivm-snaps
./build/verivm run --workspace ./examples/sample_repo --cmd "python3 -m unittest discover -s tests -v" \
  --mem-mb 128 --vm-pool /tmp/verivm-pool.sock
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

## Desktop GUI (`verivm-gui`), TUI (`verivm-tui`) & Unified CLI (`verivm-ctl`)

Launch the native GTK4 + Libadwaita desktop GUI, the matching `curses` interactive TUI, or use the streamlined `verivm-ctl` shortcuts (mirrors every GUI tab: Linux VM, KVM Slice, Pools & Snapshots, Doctor):

```bash
# Native GTK4 + Libadwaita desktop app (requires PyGObject GTK4/Adw on host)
PYTHONPATH=python python3 -m verivm.gui

# Matching interactive terminal UI (TUI)
PYTHONPATH=python python3 -m verivm.ctl tui

# Unified shortcut CLI
PYTHONPATH=python python3 -m verivm.ctl doctor
PYTHONPATH=python python3 -m verivm.ctl vm ./examples/sample_repo "python3 -m unittest discover -s tests -v" --tier snapshot --mem-mb 128
PYTHONPATH=python python3 -m verivm.ctl slice ./examples/slice_sample/math_slice.cpp "ABC" --mem-kb 128 --repeat 10
```

## Performance & Memory Floor (QEMU MicroVM vs Hardware KVM Slice)

Measured on Linux KVM (`7.3.4-1-cachyos` host kernel, `7.3.6-arch1-2` guest kernel, `QEMU 11.1.3 -M microvm` with `qboot.rom`) using [scripts/benchmark_suite.py](scripts/benchmark_suite.py):

| Mode & Workload | Guest RAM | Host RSS / PSS | Setup / Boot (p50) | Exec / Dispatch (p50) | End-to-End p50 |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `verivm-sliced` — Unix socket wire dispatch (`n=100`) | 256 KiB | **27.8 KiB/slot PSS** (`300` slots) | pre-warmed | **26.1 us** (`p99=73.8 us`) | **26.1 us** wire (**1.26 ms** CLI) |
| `verivm slice` — C++ slice 4 MiB warm reset (`--repeat 100`) | 4 MiB | dirty-bitmap reset | 4 us (warm) | 5 us | **9 us** (`max=13 us`, `1.36 ms`/100 runs) |
| `verivm-nano` — `-nostdlib` flat asm (`--repeat 1000`) | **128 KiB** | **68–72 KiB** live RSS / `VmHWM` | 399 us | **42 us** | **46.0 ms** (1,000 runs; **13.1 ms** cold CLI) |
| `verivm run --vm-pool` — `true` (`4` pre-warmed CoW slots) | 128 MiB | **78.6 MiB** `maxrss` (**31.1 MiB** PSS @ 20 idle) | **0 ms** (pool hit) | 27.0 ms | **32.5 ms** CLI (`30.0 ms` total wall) |
| `verivm run --vm-pool` — `unittest discover` (`--mem-mb 256`) | 256 MiB | **99.4 MiB** `maxrss` | **0 ms** (pool hit) | 148.0 ms | **152.7 ms** CLI (`151.0 ms` total wall) |
| `verivm run --snapshot-dir` — CoW clone `true` (`40` concurrent @ `128 MiB`) | 128 MiB | **37.5 MiB PSS** (`36.5 MiB` private, `0` THP) | **49.0 ms** VM boot | 14.0 ms | **98.6 ms** CLI (**40/40** in `1,246 MiB` drop) |
| `verivm run` — cold `true` (streamed `virtio-serial` + `tmpfs`) | 128 MiB | **171.0 MiB** `maxrss` | 400.0 ms (160 ms guest) | 3.0 ms | **425.9 ms** CLI (`0 ms` ws prep) |
| `verivm run` — cold `unittest discover` (`--mem-mb 256`) | 256 MiB | **212.8 MiB** `maxrss` | 390.0 ms (150 ms guest) | 67.0 ms (`.pyc`) | **496.1 ms** CLI |

Run locally and validate against regression thresholds:

```bash
python3 scripts/benchmark.py --runs 5
python3 scripts/benchmark_suite.py --runs 15 --qemu-runs 5 --out benchmarks/history/local.json --check-regression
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
