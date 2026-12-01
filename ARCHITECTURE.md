# Architecture

## Isolation Model

VeriVM assumes the workspace code under test may be buggy or untrusted:

1. **Guest kernel boundary (`QemuMicrovmBackend`)**: each run boots `qemu-system-x86_64 -M microvm,pcie=on,acpi=on,rtc=on,pit=off,pic=off -accel kvm` using a dedicated Linux kernel (`vmlinuz`) and initramfs (`initrd.img`), auto-preferring `qboot.rom` (`bios-microvm.bin` fallback).
2. **Storage isolation**:
   - `/dev/vda` (`rootfs.ext4`, built with `-O ^has_journal -m 0` and stripped binaries) is attached read-only (`readonly=on`).
   - `/dev/vdb` (`workspace.ext4`, default `16 MiB`, `-O ^has_journal -m 0`) is created rootlessly via `mkfs.ext4 -d` from a filtered copy of the target directory (skipping `.git`, build caches, and symlinks) and destroyed after execution. No `virtiofs` or `9p` host mounts are exposed.
3. **Non-root guest privilege drop & kernel `RLIMIT` guards**: PID-1 guest init recursively `chown`s `/newroot/workspace` to `65534:65534` (`nobody:nogroup`), drops privileges via `setgid(65534)` + `setuid(65534)` and `PR_SET_NO_NEW_PRIVS`, and applies `RLIMIT_CORE=0`, `RLIMIT_NOFILE=1024`, `RLIMIT_FSIZE`, and `RLIMIT_NPROC` before executing the workload.
4. **Default-deny network**: `-nodefaults` omits NIC devices unless `--allow-network` is explicitly passed.
5. **Watchdogs & telemetry**: the host launches QEMU in its own process group (`setpgid`), reaps it via `wait4` (capturing `host_vmm_max_rss_kb`, `host_vmm_cpu_ms`, `vm_boot_wall_ms`, and `vm_shutdown_ms`), and kills the group if `boot_timeout` or `timeout_ms + grace` expires; inside the guest, PID 1 forks the job into its own process group (`setsid`/`setpgid`) and reaps runaway child processes on timeout.

## Hardware KVM Slice Architecture (`KvmSliceBackend` & `verivm-nano`)

For workloads that do not need a Linux OS or filesystem (`verivm slice` and the zero-C++-stdlib static binary `verivm-nano`), execution talks directly to `/dev/kvm` via Linux `ioctl`s without QEMU:

1. **Direct `/dev/kvm` VM & vCPU setup**: opens `/dev/kvm`, maps guest RAM down to a `128 KiB` floor (`--mem-kb 128`, `KVM_SET_USER_MEMORY_REGION`), configures a 4-leaf long-mode + SSE CPUID table on stack (`KVM_SET_CPUID2`, falling back to `KVM_GET_SUPPORTED_CPUID` only if needed), GDT (`0x5000`), and 64-bit long mode (`CR0`/`CR3`/`CR4`/`EFER` + 4-level identity page tables at `0x1000..0x4000` mapping only configured pages).
2. **NULL guard page & zero ambient authority**: virtual page 0 (`0x0..0xFFF`) and all pages past configured guest memory remain unmapped (`0`) in `PT0` so out-of-bounds or NULL pointer accesses fault cleanly; there are no block devices, network interfaces, or host filesystem mounts.
3. **Minimal port I/O hypercall ABI (`include/verivm/slice_guest.h`)**:
   - Port `0xE9`: write byte(s) to captured guest stdout (bounded by `max_output_bytes`).
   - Port `0xEA`: write byte(s) to captured guest stderr.
   - Port `0xF4`: terminate slice with 8-bit/32-bit exit status (`ret` from `slice_main` jumps to a host-installed `out 0xF4, eax` trampoline at `0x6000`).
4. **Zero-thread watchdog & warm snapshot reset**: per-thread POSIX timers (`timer_create(SIGEV_THREAD_ID)` in `kvm_slice.cpp`, `setitimer(SIGALRM)` in `verivm-nano`) deliver preemption with `run->immediate_exit = 1` without spawning worker threads; `--repeat <N>` (`run_slice_batch`) restores clean guest pages + registers between iterations in ~40 us per run without kernel `vm_fd` SRCU teardown overhead.

## Guest ↔ Host Protocol (`virtio-serial`)

Control traffic runs over a `virtserialport` (`/dev/vport*p1`) backed by a host Unix socket rather than parsing `ttyS0` console logs:

- Frame format: `uint32_be length` + UTF-8 JSON (capped at `16 MiB`).
- Flow: `hello` (kernel release, boot time) → `run_job` (command, timeout, env) → `result` (exit code, stdout/stderr, `rusage`, FNV-1a workspace diff) → `ack` → guest `sync()` + `LINUX_REBOOT_CMD_POWER_OFF`.

## Scope Notes

- Currently Linux KVM (`x86_64`) via `QemuMicrovmBackend`, abstracted behind `VmmBackend` in `include/verivm/vmm_backend.hpp` so additional hypervisors or guest artifact profiles (e.g. C++ toolchain, Wine, Android) can be added cleanly in later releases.
- iOS `.ipa` and non-Apple macOS guests are out of scope due to framework and licensing constraints.
