# Changelog

## [0.3.1] - 2026-12-02

- **Native GTK4 + Libadwaita Desktop GUI (`verivm-gui`)**: Add native Wayland/GTK4 desktop app ([python/verivm/gui.py](python/verivm/gui.py)) covering all execution tiers (Linux VM runner w/ presets, patch/workspace pickers, live CLI preview; Tier 1 KVM slice runner; `verivm-pool` / `verivm-sliced` pool manager + CoW snapshot cache purge; live `verivm doctor` & specs), with clean headless guard.
- **Interactive Terminal UI (`verivm-tui`) & Unified CLI (`verivm-ctl`)**: Add shared controller ([python/verivm/ctl.py](python/verivm/ctl.py)), 4-tab `curses` TUI, and ergonomic shortcuts (`verivm-ctl vm|slice|pool|doctor|ui|tui`), plus packaged launcher installation (`verivm-gui`, `verivm-tui`, `verivm-ctl`, `verivm-mcp`) via [CMakeLists.txt](CMakeLists.txt) and [python/pyproject.toml](python/pyproject.toml).
- **Clean Build Hygiene**: Eliminate `-Wunused-result` warnings on `lchown`/`fchown` in [src/guest/guest_init.cpp](src/guest/guest_init.cpp) under `_FORTIFY_SOURCE` toolchains.

## [0.3.0] - 2026-12-01

- **Sub-100 us Pooled Hardware KVM Slices (`verivm-sliced`, `--pool`)**: Add persistent KVM warm-slot pool daemon ([src/slice_daemon.cpp](src/slice_daemon.cpp), `verivm slice --pool <sock>`), dirty-bitmap warm resets via `KVM_MEM_LOG_DIRTY_PAGES` + `KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2` (`9 us` median / `13 us` max on 4 MiB slices), `KVM_SET_FPU` + input scrubbing across pooled jobs, and `26.1 us` p50 Unix-socket wire dispatch (`27.8 KiB/slot` PSS at `300` slots).
- **Zero-Stdlib `verivm-nano` & Hardened Slice Memory Map**: Rewrite `verivm-nano` with `VERIVM_NANO_NOSTDLIB` raw x86_64 syscalls (`13,040 B` ELF, `68-72 KiB` live host RSS / `VmHWM`, `0` THP via `MADV_NOHUGEPAGE`, `13.1 ms` cold CLI, `42 us` warm repeat), unmap page-table range `0x1000..0x4FFF` alongside `0x0..0xFFF`, and enforce read-only GDT/trampoline via `CR0.WP`.
- **CoW VM Template Snapshots & Pre-Warmed Disposable Pool (`--snapshot-dir`, `verivm-pool`, `--low-mem`)**: Cache immutable booted templates (`share=on` -> `share=off` `MAP_PRIVATE` CoW + QMP `x-ignore-shared=true` + `PR_SET_THP_DISABLE=1` + `mem-merge=on`), add strictly single-use `verivm-pool` daemon (`32.5 ms` p50 `true` CLI, `152.7 ms` `unittest`, `31.1 MiB` PSS / `17.9 MiB` host `MemAvailable` drop @ 20 idle slots, `40/40` concurrent `128 MiB` CoW clones @ `37.5 MiB` PSS), and inject 256 bits of fresh host entropy (`RNDADDENTROPY` + `RNDRESEEDCRNG`) per clone.
- **Zero-Disk `VMWS` Workspace Streaming & Lean Guest Rootfs**: Stream small/medium workspaces (`<= 12 MiB` / `<= 4000` files) directly over `virtio-serial` into an in-guest non-root `tmpfs` (`500`-file prep dropped from `57 ms` to `12 ms`) with strict traversal/symlink hardening and automatic `mkfs.ext4` fallback; strip PID-1 `verivm-guest-agent` (`200 us` port polling, `-Os -Wl,--gc-sections`) and precompile guest Python stdlib `.pyc` bytecode (`unittest` guest execution `280 ms` -> `67 ms`).
- **Code Reduction (`-23.3%` Production LOC)**: Consolidate OS wrappers and slice layout definitions ([src/sys_util.hpp](src/sys_util.hpp), [src/slice_layout.h](src/slice_layout.h)), reducing production codebase from `6,215` to `4,765` code LOC and `verivm` binary size from `893,368 B` to `656,360 B` with zero dependency additions.
- **Reproducible Benchmark & Regression Harness**: Add [scripts/benchmark_suite.py](scripts/benchmark_suite.py) and archived milestone captures ([benchmarks/history/00_baseline.json](benchmarks/history/00_baseline.json) through [benchmarks/history/07_mincode.json](benchmarks/history/07_mincode.json)) tracking CLI wall latency, host `smaps_rollup` (`Rss`/`Pss`/`Private_Dirty`/`AnonHugePages`), kernel `SecPageTables`, `MemAvailable` deltas, concurrent density, and automated regression checks (`--check-regression`).

## [0.2.0] - 2026-12-01

- Add Hyperlight-style sub-millisecond KVM hardware VM slice engine (`KvmSliceBackend`, `verivm slice --src/--bin --mem-kb --repeat`, `include/verivm/slice_guest.h`, `MicroVM.verify_slice`, MCP `verify_slice_in_kvm`) plus zero-C++-stdlib static `verivm-nano` floor binary (`~1.65 MiB` host MaxRSS, `128 KiB` guest RAM floor, zero-thread POSIX timer watchdogs, stack 4-leaf CPUID, and ~40 us warm snapshot resets).
- Harden guest sandbox execution: drop workload UID/GID to non-root `65534:65534` (`PR_SET_NO_NEW_PRIVS`, recursive `/workspace` `chown`) and enforce kernel `RLIMIT_CORE`, `RLIMIT_NOFILE`, `RLIMIT_FSIZE`, and `RLIMIT_NPROC` limits (`--max-procs`, `--max-fsize-mb`).
- Cut cold guest kernel boot latency from ~2.55 s to ~170 ms (end-to-end `true` cold run ~457 ms) via `rtc=on,pit=off,pic=off`, preferring `qboot.rom` (`bios-microvm.bin` fallback), kernel boot cmdline tuning, `1 ms`/`2 ms` virtio-serial polling, `-O ^has_journal -m 0` `ext4` image optimizations (`16 MiB` default workspace), stripped guest rootfs binaries, `wait4` host VMM RSS/CPU telemetry, and `scripts/benchmark.py`.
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
