# Architecture

## Isolation Model

VeriVM assumes the workspace code under test may be buggy or untrusted:

1. **Guest kernel boundary (`QemuMicrovmBackend`)**: each run boots `qemu-system-x86_64 -M microvm,pcie=on,acpi=on,rtc=on,pit=off,pic=off -accel kvm` using a dedicated Linux kernel (`vmlinuz`) and initramfs (`initrd.img`), auto-preferring `qboot.rom` (`bios-microvm.bin` fallback).
2. **Storage & workspace streaming isolation**:
   - `/dev/vda` (`rootfs.ext4`, built with `-O ^has_journal -m 0`, stripped binaries, and precompiled Python `.pyc` bytecode) is attached read-only (`readonly=on`).
   - Small/medium workspaces (`<= 12 MiB` and `<= 4000` filtered files) are serialized on host into a length-checked `VMWS` bundle and streamed directly over `virtio-serial` into an in-guest `tmpfs` mount (`uid=65534`, eliminating `mkfs.ext4` and `/dev/vdb` attachment). Larger workspaces fall back automatically to an ephemeral rootless `mkfs.ext4 -d` block image (`/dev/vdb`). All guest workspace paths are strictly validated against traversal (`..`, NUL, symlinks), and no `virtiofs` or `9p` host mounts are exposed.
3. **CoW VM templates & disposable VM pool (`--snapshot-dir`, `verivm-pool`)**:
   - `--snapshot-dir` caches an immutable booted-and-paused template (`vmstate` + `share=on` RAM backing file, keyed by kernel/initrd/rootfs/mem/cpus hash). Clones mmap the backing RAM read-only Copy-on-Write (`share=off`) with `x-ignore-shared`, `PR_SET_THP_DISABLE=1`, and KSM merge hints, restoring in ~50 ms while sharing clean kernel/rootfs RAM across VMs (~38 MiB PSS / ~37 MiB private dirty at 40 concurrent 128 MiB VMs).
   - `verivm-pool` maintains N pre-warmed single-use clones over a Unix socket (`--vm-pool`), injecting 256 bits of fresh host `getrandom()` entropy into guest `/dev/urandom` via `RNDADDENTROPY` + `RNDRESEEDCRNG` per job before workspace streaming, then reaping each used VM unconditionally (never reusing guest state across jobs).
4. **Non-root guest privilege drop & kernel `RLIMIT` guards**: PID-1 guest init sets `/workspace` ownership to `65534:65534` (`nobody:nogroup`), drops privileges via `setgid(65534)` + `setuid(65534)` and `PR_SET_NO_NEW_PRIVS`, and applies `RLIMIT_CORE=0`, `RLIMIT_NOFILE=1024`, `RLIMIT_FSIZE`, and `RLIMIT_NPROC` before executing the workload.
5. **Default-deny network**: `-nodefaults` omits NIC devices unless `--allow-network` is explicitly passed.
6. **Watchdogs & telemetry**: the host launches QEMU in its own process group (`setpgid`), reaps it via `wait4` (capturing `host_vmm_max_rss_kb`, `host_vmm_cpu_ms`, `vm_boot_wall_ms`, and `vm_shutdown_ms`), and kills the group if `boot_timeout` or `timeout_ms + grace` expires; inside the guest, PID 1 forks the job into its own process group (`setsid`/`setpgid`) and reaps runaway child processes on timeout.

## Hardware KVM Slice Architecture (`KvmSliceBackend`, `verivm-nano`, `verivm-sliced`)

For workloads that do not need a Linux OS or filesystem (`verivm slice`, persistent slot daemon `verivm-sliced`, and the zero-stdlib raw-syscall binary `verivm-nano`), execution talks directly to `/dev/kvm` via Linux `ioctl`s without QEMU:

1. **Direct `/dev/kvm` VM & vCPU setup**: opens `/dev/kvm`, maps guest RAM down to a `128 KiB` floor (`--mem-kb 128`, `KVM_SET_USER_MEMORY_REGION`, `MADV_NOHUGEPAGE`), configures a 4-leaf long-mode + SSE CPUID table on stack (`KVM_SET_CPUID2`, falling back to `KVM_GET_SUPPORTED_CPUID` only if needed), GDT (`0x5000`), shared IO page (`0x7000`), and 64-bit long mode (`CR0`/`CR3`/`CR4`/`EFER` + 4-level identity page tables at `0x1000..0x4000`).
2. **Hardened guest memory map & zero ambient authority**: virtual page 0 (`0x0..0xFFF`, NULL guard), internal page-table pages `0x1000..0x4000`, and pages past configured guest memory have `PTE = 0`; the GDT (`0x5000`) and return trampoline (`0x6000`) are mapped read-only and enforced by `CR0.WP`; there are no block devices, network interfaces, or host filesystem mounts.
3. **Minimal port I/O hypercall ABI (`include/verivm/slice_guest.h`)**:
   - Port `0xE9`: write byte(s) to captured guest stdout (bounded by `max_output_bytes`).
   - Port `0xEA`: write byte(s) to captured guest stderr.
   - Port `0xF4`: terminate slice with 8-bit/32-bit exit status (`ret` from `slice_main` jumps to a host-installed `out 0xF4, eax` trampoline at `0x6000`).
4. **Zero-thread watchdog & dirty-bitmap warm reset**: per-thread POSIX timers (`timer_create(SIGEV_THREAD_ID)` reused across iterations in `kvm_slice.cpp`, `rt_sigaction` + `setitimer(SIGALRM)` in `verivm-nano`) deliver preemption with `run->immediate_exit = 1` without spawning worker threads; `--repeat <N>` and `verivm-sliced` (`KVM_MEM_LOG_DIRTY_PAGES` + `KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2`) scrub inputs and restore only dirtied 4 KiB pages + registers/FPU state across runs (`~9–10 us` reset on 4 MiB slices, `~26 us` full Unix-socket dispatch on `verivm-sliced`).

## Guest ↔ Host Protocol (`virtio-serial`)

Control traffic runs over a `virtserialport` (`/dev/vport*p1`) backed by a host Unix socket rather than parsing `ttyS0` console logs:

- Frame format: `uint32_be length` + UTF-8 JSON (capped at `16 MiB`).
- Flow: `hello` (kernel release, boot time) → `run_job` (command, timeout, env) → `result` (exit code, stdout/stderr, `rusage`, FNV-1a workspace diff) → `ack` → guest `sync()` + `LINUX_REBOOT_CMD_POWER_OFF`.

## Scope Notes

- Currently Linux KVM (`x86_64`) via `QemuMicrovmBackend`, abstracted behind `VmmBackend` in `include/verivm/vmm_backend.hpp` so additional hypervisors or guest artifact profiles (e.g. C++ toolchain, Wine, Android) can be added cleanly in later releases.
- iOS `.ipa` and non-Apple macOS guests are out of scope due to framework and licensing constraints.
