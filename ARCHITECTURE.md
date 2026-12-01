# Architecture

## Isolation Model

VeriVM assumes the workspace code under test may be buggy or untrusted:

1. **Guest kernel boundary**: each run boots `qemu-system-x86_64 -M microvm,pcie=on,acpi=on -accel kvm` using a dedicated Linux kernel (`vmlinuz`) and initramfs (`initrd.img`).
2. **Storage isolation**:
   - `/dev/vda` (`rootfs.ext4`) is attached read-only (`readonly=on`).
   - `/dev/vdb` (`workspace.ext4`) is created rootlessly via `mkfs.ext4 -d` from a filtered copy of the target directory (skipping `.git`, build caches, and symlinks) and destroyed after execution. No `virtiofs` or `9p` host mounts are exposed.
3. **Default-deny network**: `-nodefaults` omits NIC devices unless `--allow-network` is explicitly passed.
4. **Watchdogs**: the host launches QEMU in its own process group (`setpgid`) and kills the group if `boot_timeout` or `timeout_ms + grace` expires; inside the guest, PID 1 forks the job into its own process group (`setsid`/`setpgid`) and reaps runaway child processes on timeout.

## Guest ↔ Host Protocol (`virtio-serial`)

Control traffic runs over a `virtserialport` (`/dev/vport*p1`) backed by a host Unix socket rather than parsing `ttyS0` console logs:

- Frame format: `uint32_be length` + UTF-8 JSON (capped at `16 MiB`).
- Flow: `hello` (kernel release, boot time) → `run_job` (command, timeout, env) → `result` (exit code, stdout/stderr, `rusage`, FNV-1a workspace diff) → `ack` → guest `sync()` + `LINUX_REBOOT_CMD_POWER_OFF`.

## Scope Notes

- Currently Linux KVM (`x86_64`) via `QemuMicrovmBackend`, abstracted behind `VmmBackend` in `include/verivm/vmm_backend.hpp` so additional hypervisors or guest artifact profiles (e.g. C++ toolchain, Wine, Android) can be added cleanly in later releases.
- iOS `.ipa` and non-Apple macOS guests are out of scope due to framework and licensing constraints.
