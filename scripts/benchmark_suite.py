#!/usr/bin/env python3
"""Reproducible VeriVM performance, memory (RSS/PSS/Private_Dirty/Kernel), and VM density benchmark suite."""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import socket
import statistics
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any


REPO_ROOT = Path(__file__).resolve().parents[1]


def percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    idx = (len(sorted_vals) - 1) * (pct / 100.0)
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return sorted_vals[lo]
    frac = idx - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


def summarize(vals: list[float]) -> dict[str, float]:
    s = sorted(vals)
    return {
        "n": len(s),
        "min": round(s[0], 3),
        "p50": round(percentile(s, 50.0), 3),
        "p95": round(percentile(s, 95.0), 3),
        "p99": round(percentile(s, 99.0), 3),
        "max": round(s[-1], 3),
        "mean": round(statistics.mean(s), 3),
        "stdev": round(statistics.stdev(s), 3) if len(s) > 1 else 0.0,
    }


def read_meminfo_kb() -> dict[str, int]:
    out: dict[str, int] = {}
    for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].endswith(":"):
            key = parts[0][:-1]
            try:
                out[key] = int(parts[1])
            except ValueError:
                pass
    return out


def read_smaps_rollup_kb(pid: int) -> dict[str, int] | None:
    p = Path(f"/proc/{pid}/smaps_rollup")
    try:
        text = p.read_text(encoding="utf-8")
    except OSError:
        return None
    fields: dict[str, int] = {}
    for line in text.splitlines():
        m = re.match(r"^([A-Za-z_]+):\s+(\d+)\s+kB$", line.strip())
        if m:
            fields[m.group(1)] = int(m.group(2))
    return fields


def read_status_kb(pid: int) -> dict[str, int] | None:
    p = Path(f"/proc/{pid}/status")
    try:
        text = p.read_text(encoding="utf-8")
    except OSError:
        return None
    fields: dict[str, int] = {}
    for line in text.splitlines():
        m = re.match(r"^(Vm(?:Peak|Size|HWM|RSS|Data|Stk|Exe|Lib|PTE|Swap)):\s+(\d+)\s+kB$", line.strip())
        if m:
            fields[m.group(1)] = int(m.group(2))
    return fields


def find_child_pids(ppid: int) -> list[int]:
    children: list[int] = []
    task_dir = Path(f"/proc/{ppid}/task")
    try:
        for tid_dir in task_dir.iterdir():
            cfile = tid_dir / "children"
            if cfile.exists():
                for tok in cfile.read_text(encoding="utf-8").split():
                    children.append(int(tok))
    except OSError:
        pass
    return children


def compile_posix_spawn_helper(scratch_dir: Path) -> Path:
    src = scratch_dir / "spawn_meas.c"
    exe = scratch_dir / "spawn_meas"
    src.write_text(
        r"""
#define _GNU_SOURCE
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
extern char **environ;
int main(int argc, char **argv) {
    if (argc < 2) return 2;
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    pid_t pid = 0;
    if (posix_spawn(&pid, argv[1], NULL, NULL, &argv[1], environ) != 0) return 1;
    int st = 0;
    struct rusage ru;
    if (wait4(pid, &st, 0, &ru) != pid) return 1;
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double ms = (t1.tv_sec - t0.tv_sec) * 1000.0 + (t1.tv_nsec - t0.tv_nsec) / 1e6;
    int code = WIFEXITED(st) ? WEXITSTATUS(st) : (128 + WTERMSIG(st));
    printf("{\"exit\":%d,\"wall_ms\":%.4f,\"max_rss_kb\":%ld,\"user_ms\":%.3f,\"sys_ms\":%.3f}\n",
           code, ms, ru.ru_maxrss,
           ru.ru_utime.tv_sec * 1000.0 + ru.ru_utime.tv_usec / 1000.0,
           ru.ru_stime.tv_sec * 1000.0 + ru.ru_stime.tv_usec / 1000.0);
    return 0;
}
""",
        encoding="utf-8",
    )
    subprocess.run(["gcc", "-O2", str(src), "-o", str(exe)], check=True)
    return exe


def build_asm_slice_bins(scratch_dir: Path) -> dict[str, Path]:
    asm = scratch_dir / "bench_slice.S"
    asm.write_text(
        r"""
.code64
.section .text
.globl _start
_start:
    mov $'A', %al
    out %al, $0xE9
    mov $'S', %al
    out %al, $0xE9
    mov $'M', %al
    out %al, $0xE9
    mov $':', %al
    out %al, $0xE9
    xor %ebx, %ebx
    xor %ecx, %ecx
.Lloop:
    cmp %rsi, %rcx
    jge .Ldone
    movzbq (%rdi, %rcx, 1), %rax
    add %eax, %ebx
    out %al, $0xE9
    inc %rcx
    jmp .Lloop
.Ldone:
    mov $'\n', %al
    out %al, $0xE9
    cmp $473, %ebx
    setne %al
    movzbl %al, %eax
    ret
""",
        encoding="utf-8",
    )
    obj = scratch_dir / "bench_slice.o"
    elf = scratch_dir / "bench_slice.elf"
    flat = scratch_dir / "bench_slice.bin"
    subprocess.run(["as", "--64", str(asm), "-o", str(obj)], check=True)
    subprocess.run(["ld", "--build-id=none", "-Ttext=0x10000", "-e", "_start", str(obj), "-o", str(elf)], check=True)
    subprocess.run(["objcopy", "-O", "binary", "-j", ".text", str(elf), str(flat)], check=True)

    # Also build a minimal 1-exit flat slice (`ret` with exit 0) to measure pure VMM overhead.
    noop_asm = scratch_dir / "noop_slice.S"
    noop_asm.write_text(".code64\n.globl _start\n_start:\n xor %eax, %eax\n ret\n", encoding="utf-8")
    noop_obj = scratch_dir / "noop_slice.o"
    noop_elf = scratch_dir / "noop_slice.elf"
    noop_flat = scratch_dir / "noop_slice.bin"
    subprocess.run(["as", "--64", str(noop_asm), "-o", str(noop_obj)], check=True)
    subprocess.run(["ld", "--build-id=none", "-Ttext=0x10000", "-e", "_start", str(noop_obj), "-o", str(noop_elf)], check=True)
    subprocess.run(["objcopy", "-O", "binary", "-j", ".text", str(noop_elf), str(noop_flat)], check=True)

    return {"elf": elf, "flat": flat, "noop_flat": noop_flat}


def compile_kvm_hold_helper(scratch_dir: Path) -> Path:
    src = scratch_dir / "kvm_hold.c"
    exe = scratch_dir / "kvm_hold"
    src.write_text(
        r"""
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/kvm.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

int main(int argc, char **argv) {
    uint32_t mem_kb = (argc >= 2) ? (uint32_t)strtoul(argv[1], NULL, 10) : 128;
    if (mem_kb < 128) mem_kb = 128;
    uint64_t mem_bytes = ((uint64_t)mem_kb + 3ULL) / 4ULL * 4096ULL;

    int kvm_fd = open("/dev/kvm", O_RDWR | O_CLOEXEC);
    if (kvm_fd < 0) return 3;
    int vm_fd = ioctl(kvm_fd, KVM_CREATE_VM, 0);
    if (vm_fd < 0) return 3;
    uint8_t *mem = mmap(NULL, mem_bytes, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    if (mem == MAP_FAILED) return 3;
    madvise(mem, mem_bytes, MADV_NOHUGEPAGE);

    uint64_t *pml4 = (uint64_t *)(mem + 0x1000);
    uint64_t *pdpt = (uint64_t *)(mem + 0x2000);
    uint64_t *pd   = (uint64_t *)(mem + 0x3000);
    uint64_t *pt0  = (uint64_t *)(mem + 0x4000);
    pml4[0] = 0x2003ULL; pdpt[0] = 0x3003ULL; pd[0] = 0x4003ULL;
    uint64_t pages = mem_bytes / 4096ULL;
    if (pages > 512) pages = 512;
    for (uint64_t i = 1; i < pages; ++i) pt0[i] = (i * 4096ULL) | 3ULL;
    uint64_t *gdt = (uint64_t *)(mem + 0x5000);
    gdt[1] = 0x00AF9A000000FFFFULL; gdt[2] = 0x00CF92000000FFFFULL;
    mem[0x10000] = 0xB0; mem[0x10001] = 'R'; mem[0x10002] = 0xE6; mem[0x10003] = 0xE9; mem[0x10004] = 0xF4;

    struct kvm_userspace_memory_region reg = {0, 0, 0, mem_bytes, (uint64_t)(uintptr_t)mem};
    if (ioctl(vm_fd, KVM_SET_USER_MEMORY_REGION, &reg) < 0) return 3;
    int vcpu_fd = ioctl(vm_fd, KVM_CREATE_VCPU, 0);
    int vcpu_sz = ioctl(kvm_fd, KVM_GET_VCPU_MMAP_SIZE, 0);
    struct kvm_run *run = mmap(NULL, (size_t)vcpu_sz, PROT_READ | PROT_WRITE, MAP_SHARED, vcpu_fd, 0);

    struct { struct kvm_cpuid2 h; struct kvm_cpuid_entry2 e[4]; } cp;
    memset(&cp, 0, sizeof(cp));
    cp.h.nent = 4;
    cp.e[0].function = 0; cp.e[0].eax = 1;
    cp.e[1].function = 1; cp.e[1].edx = (1U << 0) | (1U << 6) | (1U << 24) | (1U << 25) | (1U << 26);
    cp.e[2].function = 0x80000000U; cp.e[2].eax = 0x80000001U;
    cp.e[3].function = 0x80000001U; cp.e[3].edx = (1U << 29);
    if (ioctl(vcpu_fd, KVM_SET_CPUID2, &cp.h) < 0) return 3;

    struct kvm_sregs sr;
    ioctl(vcpu_fd, KVM_GET_SREGS, &sr);
    struct kvm_segment cs = {0}, ds = {0};
    cs.limit = 0xFFFFFFFFU; cs.selector = 0x08; cs.type = 11; cs.present = 1; cs.s = 1; cs.l = 1; cs.g = 1;
    ds.limit = 0xFFFFFFFFU; ds.selector = 0x10; ds.type = 3;  ds.present = 1; ds.db = 1; ds.s = 1; ds.g = 1;
    sr.cs = cs; sr.ds = ds; sr.es = ds; sr.fs = ds; sr.gs = ds; sr.ss = ds;
    sr.gdt.base = 0x5000; sr.gdt.limit = 23;
    sr.cr0 = (1ULL << 0) | (1ULL << 1) | (1ULL << 4) | (1ULL << 5) | (1ULL << 31);
    sr.cr3 = 0x1000;
    sr.cr4 = (1ULL << 5) | (1ULL << 9) | (1ULL << 10);
    sr.efer = (1ULL << 8) | (1ULL << 10);
    if (ioctl(vcpu_fd, KVM_SET_SREGS, &sr) < 0) return 3;

    struct kvm_regs r = {0};
    r.rip = 0x10000; r.rsp = mem_bytes - 16ULL; r.rflags = 2;
    ioctl(vcpu_fd, KVM_SET_REGS, &r);

    while (ioctl(vcpu_fd, KVM_RUN, 0) == 0) {
        if (run->exit_reason == KVM_EXIT_HLT) break;
    }

    if (write(1, "1", 1) != 1) return 3;
    char ch = 0;
    while (read(0, &ch, 1) > 0) {}

    munmap(run, (size_t)vcpu_sz);
    close(vcpu_fd);
    munmap(mem, mem_bytes);
    close(vm_fd);
    close(kvm_fd);
    return 0;
}
""",
        encoding="utf-8",
    )
    subprocess.run(["gcc", "-Os", "-static", str(src), "-o", str(exe)], check=True)
    return exe


def bench_qemu_cold(
    verivm_bin: Path,
    workspace: Path,
    cmd: str,
    mem_mb: int,
    runs: int,
    extra_args: list[str] | None = None,
) -> dict[str, Any]:
    rows: list[dict[str, float]] = []
    extra = extra_args or []
    for _ in range(runs):
        t0 = time.monotonic()
        p = subprocess.run(
            [
                str(verivm_bin),
                "run",
                "--workspace",
                str(workspace),
                "--mem-mb",
                str(mem_mb),
                "--workspace-mb",
                "4",
                "--cmd",
                cmd,
                *extra,
                "--report-json",
                "-",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        cli_ms = (time.monotonic() - t0) * 1000.0
        j = json.loads(p.stdout)
        m = j["metrics"]
        rows.append({
            "cli_wall_ms": cli_ms,
            "workspace_prep_ms": float(m["workspace_prep_ms"]),
            "vm_boot_wall_ms": float(m["vm_boot_wall_ms"]),
            "guest_boot_ms": float(m["guest_boot_ms"]),
            "command_duration_ms": float(m["command_duration_ms"]),
            "vm_shutdown_ms": float(m["vm_shutdown_ms"]),
            "total_wall_ms": float(m["total_wall_ms"]),
            "guest_max_rss_kb": float(m["guest_max_rss_kb"]),
            "host_vmm_max_rss_kb": float(m["host_vmm_max_rss_kb"]),
            "host_vmm_cpu_ms": float(m["host_vmm_cpu_ms"]),
        })
    return {k: summarize([r[k] for r in rows]) for k in rows[0].keys()}


def bench_qemu_guest_meminfo(verivm_bin: Path, mem_mb: int, extra_args: list[str] | None = None) -> dict[str, int]:
    extra = extra_args or []
    p = subprocess.run(
        [
            str(verivm_bin),
            "run",
            "--workspace",
            str(REPO_ROOT / "examples" / "sample_repo"),
            "--mem-mb",
            str(mem_mb),
            "--workspace-mb",
            "4",
            "--cmd",
            "cat /proc/meminfo | head -n 26",
            *extra,
            "--report-json",
            "-",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    out: dict[str, int] = {}
    for line in json.loads(p.stdout)["execution"]["stdout"].splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].endswith(":"):
            try:
                out[parts[0][:-1]] = int(parts[1])
            except ValueError:
                pass
    return out


def bench_qemu_concurrent(
    verivm_bin: Path,
    n_vms: int,
    mem_mb: int,
    extra_args: list[str] | None = None,
) -> dict[str, Any]:
    extra = extra_args or []
    mem_before = read_meminfo_kb()
    procs: list[subprocess.Popen[str]] = []
    t0 = time.monotonic()
    for _ in range(n_vms):
        procs.append(
            subprocess.Popen(
                [
                    str(verivm_bin),
                    "run",
                    "--workspace",
                    str(REPO_ROOT / "examples" / "sample_repo"),
                    "--mem-mb",
                    str(mem_mb),
                    "--workspace-mb",
                    "4",
                    "--cmd",
                    "sleep 3",
                    *extra,
                    "--report-json",
                    "-",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
        )

    time.sleep(1.8)
    qemu_pids: list[int] = []
    for p in procs:
        qemu_pids.extend(find_child_pids(p.pid))

    rollups = [r for pid in qemu_pids if (r := read_smaps_rollup_kb(pid)) is not None]
    mem_during = read_meminfo_kb()

    ok = 0
    for p in procs:
        out, _ = p.communicate(timeout=45)
        if p.returncode == 0 and '"status": "PASS"' in out:
            ok += 1
    wall_ms = (time.monotonic() - t0) * 1000.0

    rss_list = [float(r.get("Rss", 0)) for r in rollups]
    pss_list = [float(r.get("Pss", 0)) for r in rollups]
    priv_list = [float(r.get("Private_Dirty", 0) + r.get("Private_Clean", 0)) for r in rollups]
    shared_list = [float(r.get("Shared_Clean", 0) + r.get("Shared_Dirty", 0)) for r in rollups]
    huge_list = [float(r.get("AnonHugePages", 0)) for r in rollups]
    return {
        "requested_vms": n_vms,
        "observed_live_qemu": len(rollups),
        "succeeded_vms": ok,
        "configured_guest_mb_each": mem_mb,
        "total_wall_ms": round(wall_ms, 2),
        "host_mem_available_drop_kb": max(0, mem_before.get("MemAvailable", 0) - mem_during.get("MemAvailable", 0)),
        "kernel_sec_pt_delta_kb": max(0, mem_during.get("SecPageTables", 0) - mem_before.get("SecPageTables", 0)),
        "per_vm_rss_kb": summarize(rss_list) if rss_list else {},
        "per_vm_pss_kb": summarize(pss_list) if pss_list else {},
        "per_vm_private_kb": summarize(priv_list) if priv_list else {},
        "per_vm_shared_kb": summarize(shared_list) if shared_list else {},
        "per_vm_anon_huge_kb": summarize(huge_list) if huge_list else {},
        "sum_rss_kb": int(sum(rss_list)),
        "sum_pss_kb": int(sum(pss_list)),
        "sum_private_kb": int(sum(priv_list)),
    }


def bench_qemu_idle_cpu(verivm_bin: Path, mem_mb: int, extra_args: list[str] | None = None) -> dict[str, Any]:
    extra = extra_args or []
    res = {}
    for cmd in ("true", "sleep 2"):
        cpu_vals = []
        for _ in range(3):
            p = subprocess.run(
                [
                    str(verivm_bin),
                    "run",
                    "--workspace",
                    str(REPO_ROOT / "examples" / "sample_repo"),
                    "--mem-mb",
                    str(mem_mb),
                    "--workspace-mb",
                    "4",
                    "--cmd",
                    cmd,
                    *extra,
                    "--report-json",
                    "-",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            cpu_vals.append(float(json.loads(p.stdout)["metrics"]["host_vmm_cpu_ms"]))
        res[cmd] = summarize(cpu_vals)
    idle_delta_ms_per_sec = max(0.0, (res["sleep 2"]["p50"] - res["true"]["p50"]) / 2.0)
    res["idle_cpu_ms_per_sec"] = round(idle_delta_ms_per_sec, 3)
    return res


def bench_workspace_500_files(verivm_bin: Path, scratch_dir: Path, extra_args: list[str] | None = None) -> dict[str, Any]:
    ws = scratch_dir / "ws_500"
    ws.mkdir(exist_ok=True)
    for i in range(500):
        sub = ws / f"pkg_{i // 25}"
        sub.mkdir(exist_ok=True)
        (sub / f"mod_{i}.py").write_text(f"def fn_{i}():\n    return {i}\n", encoding="utf-8")
    return bench_qemu_cold(verivm_bin, ws, "true", 128, 3, extra_args)


def bench_slice_suite(build_dir: Path, spawn_meas: Path, bins: dict[str, Path], runs: int) -> dict[str, Any]:
    nano_bin = build_dir / "verivm-nano"
    verivm_bin = build_dir / "verivm"

    nano_cold_rows = []
    verivm_slice_rows = []
    for _ in range(runs):
        r1 = subprocess.run(
            [str(spawn_meas), str(nano_bin), "--bin", str(bins["flat"]), "--input", "VERIVM", "--mem-kb", "128", "--quiet"],
            capture_output=True,
            text=True,
            check=True,
        )
        nano_cold_rows.append(json.loads(r1.stdout.strip()))

        r2 = subprocess.run(
            [
                str(spawn_meas),
                str(verivm_bin),
                "slice",
                "--bin",
                str(bins["flat"]),
                "--input",
                "VERIVM",
                "--mem-kb",
                "128",
                "--report-json",
                "/dev/null",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        verivm_slice_rows.append(json.loads(r2.stdout.strip()))

    warm_p = subprocess.run(
        [str(nano_bin), "--bin", str(bins["flat"]), "--input", "VERIVM", "--mem-kb", "128", "--repeat", "1000"],
        capture_output=True,
        text=True,
        check=True,
    )

    cpp_128k_p = subprocess.run(
        [
            str(verivm_bin),
            "slice",
            "--src",
            str(REPO_ROOT / "examples" / "slice_sample" / "math_slice.cpp"),
            "--input",
            "ABC",
            "--mem-kb",
            "128",
            "--repeat",
            "100",
            "--report-json",
            "-",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    cpp_128k_metrics = json.loads(cpp_128k_p.stdout)["slice_metrics"]

    # Also test 4 MiB warm reset to capture memory-reset scaling
    cpp_4m_p = subprocess.run(
        [
            str(verivm_bin),
            "slice",
            "--src",
            str(REPO_ROOT / "examples" / "slice_sample" / "math_slice.cpp"),
            "--input",
            "ABC",
            "--mem-mb",
            "4",
            "--repeat",
            "100",
            "--report-json",
            "-",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    cpp_4m_metrics = json.loads(cpp_4m_p.stdout)["slice_metrics"]

    # Measure 128 KiB and 4 MiB slice live smaps + VmHWM (verifies zero 2 MiB THP bloat and tiny nostdlib footprint)
    def measure_live_nano(mem_kb: int) -> dict[str, int]:
        stats: dict[str, int] = {}
        with tempfile.NamedTemporaryFile(suffix=".bin") as tf:
            Path(tf.name).write_bytes(b"\xeb\xfe")
            lp = subprocess.Popen(
                [str(nano_bin), "--bin", tf.name, "--mem-kb", str(mem_kb), "--timeout-ms", "800", "--quiet"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            time.sleep(0.15)
            ru = read_smaps_rollup_kb(lp.pid)
            st = read_status_kb(lp.pid)
            if ru:
                for k in ("Rss", "Pss", "Private_Dirty", "AnonHugePages"):
                    stats[k] = ru.get(k, 0)
            if st:
                for k in ("VmHWM", "VmRSS", "VmPeak", "VmPTE"):
                    if k in st:
                        stats[k] = st[k]
            lp.wait(timeout=5)
        return stats

    noop_128k_rss = measure_live_nano(128)
    noop_4m_rss = measure_live_nano(4096)

    out: dict[str, Any] = {
        "nano_cold_128kib": {
            "wall_ms": summarize([r["wall_ms"] for r in nano_cold_rows]),
            "max_rss_kb": summarize([float(r["max_rss_kb"]) for r in nano_cold_rows]),
        },
        "verivm_slice_cold_128kib": {
            "wall_ms": summarize([r["wall_ms"] for r in verivm_slice_rows]),
            "max_rss_kb": summarize([float(r["max_rss_kb"]) for r in verivm_slice_rows]),
        },
        "nano_warm_1000_raw": warm_p.stderr.strip(),
        "cpp_slice_warm_100_128kib": cpp_128k_metrics,
        "cpp_slice_warm_100_4mib": cpp_4m_metrics,
        "nano_128kib_live_smaps_kb": noop_128k_rss,
        "nano_4mib_live_smaps_kb": noop_4m_rss,
    }

    sliced_bin = build_dir / "verivm-sliced"
    if sliced_bin.exists():
        # Benchmark sub-ms pooled daemon if built
        with tempfile.TemporaryDirectory(prefix="verivm-sliced-bench-") as dtd:
            sock_path = Path(dtd) / "slice.sock"
            srv = subprocess.Popen(
                [str(sliced_bin), "--socket", str(sock_path), "--slots", "4", "--mem-kb", "256"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                deadline = time.monotonic() + 3.0
                while not sock_path.exists() and time.monotonic() < deadline:
                    time.sleep(0.005)
                # Compile math_slice once to ELF
                elf_p = Path(dtd) / "math_slice.elf"
                subprocess.run(
                    [
                        "g++", "-x", "c++", "-O2", "-std=c++20", "-ffreestanding", "-fno-pie", "-no-pie",
                        "-nostdlib", "-fno-exceptions", "-fno-rtti", "-fno-stack-protector",
                        "-fno-asynchronous-unwind-tables", "-m64", "-mno-red-zone",
                        f"-I{REPO_ROOT / 'include'}",
                        "-Wl,--build-id=none", "-Wl,-z,max-page-size=0x1000", "-Wl,-Ttext=0x10000",
                        "-Wl,-e,slice_main",
                        str(REPO_ROOT / "examples" / "slice_sample" / "math_slice.cpp"),
                        "-o", str(elf_p),
                    ],
                    check=True,
                )
                pooled_cli_ms = []
                for _ in range(runs):
                    r = subprocess.run(
                        [
                            str(spawn_meas),
                            str(verivm_bin),
                            "slice",
                            "--bin",
                            str(elf_p),
                            "--input",
                            "ABC",
                            "--pool",
                            str(sock_path),
                            "--report-json",
                            "/dev/null",
                        ],
                        capture_output=True,
                        text=True,
                        check=True,
                    )
                    pooled_cli_ms.append(json.loads(r.stdout.strip())["wall_ms"])

                # Also measure direct wire socket latency (no CLI process spawn)
                payload = elf_p.read_bytes()
                inp = b"ABC"
                wire_us = []
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.connect(str(sock_path))
                import struct
                for _ in range(100):
                    tw0 = time.perf_counter_ns()
                    req = struct.pack("<IIII", len(payload), len(inp), 500, 65536) + payload + inp
                    s.sendall(req)
                    hdr = b""
                    while len(hdr) < 44:
                        c = s.recv(44 - len(hdr))
                        if not c:
                            break
                        hdr += c
                    ec, flags, out_len, err_len, resp_err_len, setup_us, exec_us, exits, gmem = struct.unpack("<iIIIIIIQQ", hdr)
                    rem = out_len + err_len + resp_err_len
                    while rem > 0:
                        rem -= len(s.recv(rem))
                    wire_us.append((time.perf_counter_ns() - tw0) / 1000.0)
                s.close()
                out["sliced_pool_cli_cold_ms"] = summarize(pooled_cli_ms)
                out["sliced_pool_wire_us"] = summarize(wire_us)
            finally:
                srv.terminate()
                srv.wait(timeout=5)

        # Measure multi-slot pooled density inside verivm-sliced daemon (1, 10, 100, 300 slots)
        slot_density_rows: list[dict[str, Any]] = []
        for slots in (1, 10, 100, 300):
            mem_before = read_meminfo_kb()
            with tempfile.TemporaryDirectory(prefix=f"verivm-sliced-den-{slots}-") as dtd:
                sock_p = Path(dtd) / "slice.sock"
                t_start = time.monotonic()
                dsrv = subprocess.Popen(
                    [str(sliced_bin), "--socket", str(sock_p), "--slots", str(slots), "--mem-kb", "128"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                try:
                    deadline = time.monotonic() + 20.0
                    while not sock_p.exists() and dsrv.poll() is None and time.monotonic() < deadline:
                        time.sleep(0.005)
                    ready_ms = (time.monotonic() - t_start) * 1000.0
                    time.sleep(0.05)
                    ru = read_smaps_rollup_kb(dsrv.pid) or {}
                    mem_during = read_meminfo_kb()
                    rss_kb = ru.get("Rss", 0)
                    pss_kb = ru.get("Pss", 0)
                    priv_kb = ru.get("Private_Dirty", 0) + ru.get("Private_Clean", 0)
                    slot_density_rows.append({
                        "slots": slots,
                        "ready_ms": round(ready_ms, 2),
                        "daemon_rss_kb": rss_kb,
                        "daemon_pss_kb": pss_kb,
                        "daemon_private_kb": priv_kb,
                        "per_slot_pss_kb": round(pss_kb / slots, 2),
                        "per_slot_private_kb": round(priv_kb / slots, 2),
                        "host_mem_available_drop_kb": max(0, mem_before.get("MemAvailable", 0) - mem_during.get("MemAvailable", 0)),
                        "kernel_sec_pt_delta_kb": max(0, mem_during.get("SecPageTables", 0) - mem_before.get("SecPageTables", 0)),
                    })
                finally:
                    dsrv.terminate()
                    dsrv.wait(timeout=5)
        out["sliced_daemon_slot_density"] = slot_density_rows

    return out


def bench_qemu_snapshot(
    verivm_bin: Path,
    workspace: Path,
    mem_mb: int,
    cmd: str,
    runs: int,
) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="verivm-snap-bench-") as sdir:
        extra = ["--snapshot-dir", sdir]
        # First call builds immutable template (vmstate + base RAM file).
        template_build = bench_qemu_cold(verivm_bin, workspace, cmd, mem_mb, 1, extra_args=extra)
        # Subsequent calls restore via host CoW mmap(share=off) + PR_SET_THP_DISABLE=1.
        warm_restores = bench_qemu_cold(verivm_bin, workspace, cmd, mem_mb, runs, extra_args=extra)
        return {
            "template_build": template_build,
            "warm_restores": warm_restores,
        }


def bench_qemu_pool(
    verivm_bin: Path,
    pool_bin: Path,
    workspace: Path,
    mem_mb: int,
    cmd: str,
    runs: int,
    spawn_meas: Path,
) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="verivm-qpool-bench-") as dtd:
        sock = Path(dtd) / "vm.sock"
        sdir = Path(dtd) / "snaps"
        rep_file = Path(dtd) / "rep.json"
        srv = subprocess.Popen(
            [str(pool_bin), "--socket", str(sock), "--slots", "4", "--mem-mb", str(mem_mb), "--snapshot-dir", str(sdir)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + 20.0
            while not sock.exists() and srv.poll() is None and time.monotonic() < deadline:
                time.sleep(0.02)
            # Let all 4 pooled CoW clones finish warming before timed steady-state dispatches.
            time.sleep(0.8)
            rows: list[dict[str, float]] = []
            for _ in range(runs):
                r = subprocess.run(
                    [
                        str(spawn_meas),
                        str(verivm_bin),
                        "run",
                        "--workspace",
                        str(workspace),
                        "--mem-mb",
                        str(mem_mb),
                        "--workspace-mb",
                        "4",
                        "--cmd",
                        cmd,
                        "--vm-pool",
                        str(sock),
                        "--report-json",
                        str(rep_file),
                    ],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                sm = json.loads(r.stdout.strip())
                m = json.loads(rep_file.read_text(encoding="utf-8"))["metrics"]
                rows.append({
                    "cli_wall_ms": float(sm["wall_ms"]),
                    "total_wall_ms": float(m["total_wall_ms"]),
                    "vm_boot_wall_ms": float(m["vm_boot_wall_ms"]),
                    "command_duration_ms": float(m["command_duration_ms"]),
                    "guest_max_rss_kb": float(m["guest_max_rss_kb"]),
                    "host_vmm_max_rss_kb": float(m["host_vmm_max_rss_kb"]),
                })
                # Allow asynchronous CoW refill of the consumed slot so runs reflect warm pool hits.
                time.sleep(0.25)
            return {k: summarize([row[k] for row in rows]) for k in rows[0].keys()}
        finally:
            srv.terminate()
            srv.wait(timeout=5)


def bench_qemu_pool_idle_density(
    pool_bin: Path,
    counts: list[int],
    mem_mb: int,
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="verivm-qpool-den-") as dtd:
        sdir = Path(dtd) / "snaps"
        for n in counts:
            mem_before = read_meminfo_kb()
            sock = Path(dtd) / f"vm-{n}.sock"
            t0 = time.monotonic()
            srv = subprocess.Popen(
                [str(pool_bin), "--socket", str(sock), "--slots", str(n), "--mem-mb", str(mem_mb), "--snapshot-dir", str(sdir)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                deadline = time.monotonic() + 30.0
                pids: list[int] = []
                while time.monotonic() < deadline and srv.poll() is None:
                    pids = find_child_pids(srv.pid)
                    if sock.exists() and len(pids) >= n:
                        break
                    time.sleep(0.05)
                time.sleep(0.4)
                pids = find_child_pids(srv.pid)
                ready_ms = (time.monotonic() - t0) * 1000.0
                rollups = [r for pid in pids if (r := read_smaps_rollup_kb(pid)) is not None]
                mem_during = read_meminfo_kb()
                rss_list = [float(r.get("Rss", 0)) for r in rollups]
                pss_list = [float(r.get("Pss", 0)) for r in rollups]
                priv_list = [float(r.get("Private_Dirty", 0) + r.get("Private_Clean", 0)) for r in rollups]
                shared_list = [float(r.get("Shared_Clean", 0) + r.get("Shared_Dirty", 0)) for r in rollups]
                huge_list = [float(r.get("AnonHugePages", 0)) for r in rollups]
                rows.append({
                    "slots": n,
                    "observed_live_qemu": len(rollups),
                    "ready_all_ms": round(ready_ms, 2),
                    "host_mem_available_drop_kb": max(0, mem_before.get("MemAvailable", 0) - mem_during.get("MemAvailable", 0)),
                    "kernel_sec_pt_delta_kb": max(0, mem_during.get("SecPageTables", 0) - mem_before.get("SecPageTables", 0)),
                    "kernel_pt_delta_kb": max(0, mem_during.get("PageTables", 0) - mem_before.get("PageTables", 0)),
                    "per_vm_rss_kb": summarize(rss_list) if rss_list else {},
                    "per_vm_pss_kb": summarize(pss_list) if pss_list else {},
                    "per_vm_private_kb": summarize(priv_list) if priv_list else {},
                    "per_vm_shared_kb": summarize(shared_list) if shared_list else {},
                    "per_vm_anon_huge_kb": summarize(huge_list) if huge_list else {},
                    "sum_rss_kb": int(sum(rss_list)),
                    "sum_pss_kb": int(sum(pss_list)),
                    "sum_private_kb": int(sum(priv_list)),
                })
            finally:
                srv.terminate()
                srv.wait(timeout=10)
    return rows


def check_regression(report: dict[str, Any]) -> list[str]:
    failures: list[str] = []

    def check_lt(name: str, val: float | None, limit: float) -> None:
        if val is None:
            failures.append(f"missing metric for regression check: {name}")
        elif val >= limit:
            failures.append(f"regression: {name}={val} >= limit {limit}")

    cold_true = report.get("qemu_cold_true_128mb", {}).get("cli_wall_ms", {}).get("p50")
    check_lt("qemu_cold_true_128mb.cli_wall_ms.p50", cold_true, 600.0)

    snap_true = report.get("qemu_snapshot_true_128mb", {}).get("warm_restores", {}).get("cli_wall_ms", {}).get("p50")
    if "qemu_snapshot_true_128mb" in report:
        check_lt("qemu_snapshot_true_128mb.warm_restores.cli_wall_ms.p50", snap_true, 200.0)

    pool_true = report.get("qemu_pool_true_128mb", {}).get("cli_wall_ms", {}).get("p50")
    if "qemu_pool_true_128mb" in report:
        check_lt("qemu_pool_true_128mb.cli_wall_ms.p50", pool_true, 50.0)

    ks = report.get("kvm_slice", {})
    check_lt("kvm_slice.cpp_slice_warm_100_4mib.warm_median_us", ks.get("cpp_slice_warm_100_4mib", {}).get("warm_median_us"), 50.0)
    check_lt("kvm_slice.nano_128kib_live_smaps_kb.Rss", ks.get("nano_128kib_live_smaps_kb", {}).get("Rss"), 512.0)
    check_lt("kvm_slice.nano_4mib_live_smaps_kb.AnonHugePages", ks.get("nano_4mib_live_smaps_kb", {}).get("AnonHugePages"), 1.0)
    if "sliced_pool_wire_us" in ks:
        check_lt("kvm_slice.sliced_pool_wire_us.p50", ks["sliced_pool_wire_us"].get("p50"), 150.0)
    if "sliced_daemon_slot_density" in ks and ks["sliced_daemon_slot_density"]:
        last_slot = ks["sliced_daemon_slot_density"][-1]
        check_lt("kvm_slice.sliced_daemon_slot_density.per_slot_private_kb", last_slot.get("per_slot_private_kb"), 256.0)
    return failures


def bench_kvm_hold_density(hold_exe: Path, counts: list[int], mem_kb: int = 128) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for n in counts:
        mem_before = read_meminfo_kb()
        t0 = time.monotonic()
        procs: list[subprocess.Popen[bytes]] = []
        ready = 0
        failed = 0
        for _ in range(n):
            p = subprocess.Popen(
                [str(hold_exe), str(mem_kb)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
            procs.append(p)
        for p in procs:
            assert p.stdout is not None
            b = p.stdout.read(1)
            if b == b"1":
                ready += 1
            else:
                failed += 1
        spawn_ms = (time.monotonic() - t0) * 1000.0
        mem_during = read_meminfo_kb()

        rollups = [r for p in procs if p.poll() is None and (r := read_smaps_rollup_kb(p.pid)) is not None]

        for p in procs:
            if p.stdin is not None:
                try:
                    p.stdin.close()
                except OSError:
                    pass
        for p in procs:
            p.wait(timeout=20)

        rss_list = [float(r.get("Rss", 0)) for r in rollups]
        pss_list = [float(r.get("Pss", 0)) for r in rollups]
        priv_list = [float(r.get("Private_Dirty", 0) + r.get("Private_Clean", 0)) for r in rollups]
        shared_list = [float(r.get("Shared_Clean", 0) + r.get("Shared_Dirty", 0)) for r in rollups]

        results.append({
            "requested_vms": n,
            "ready_vms": ready,
            "failed_vms": failed,
            "configured_guest_kb_each": mem_kb,
            "spawn_ready_all_ms": round(spawn_ms, 2),
            "host_mem_available_drop_kb": max(0, mem_before.get("MemAvailable", 0) - mem_during.get("MemAvailable", 0)),
            "kernel_sec_pt_delta_kb": max(0, mem_during.get("SecPageTables", 0) - mem_before.get("SecPageTables", 0)),
            "kernel_pt_delta_kb": max(0, mem_during.get("PageTables", 0) - mem_before.get("PageTables", 0)),
            "kernel_stack_delta_kb": max(0, mem_during.get("KernelStack", 0) - mem_before.get("KernelStack", 0)),
            "per_vm_rss_kb": summarize(rss_list) if rss_list else {},
            "per_vm_pss_kb": summarize(pss_list) if pss_list else {},
            "per_vm_private_kb": summarize(priv_list) if priv_list else {},
            "per_vm_shared_kb": summarize(shared_list) if shared_list else {},
            "sum_rss_kb": int(sum(rss_list)),
            "sum_pss_kb": int(sum(pss_list)),
            "sum_private_kb": int(sum(priv_list)),
        })
        if failed > 0:
            break
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description="VeriVM Full Performance & Density Benchmark Suite")
    parser.add_argument("--build-dir", type=Path, default=REPO_ROOT / "build")
    parser.add_argument("--runs", type=int, default=15)
    parser.add_argument("--qemu-runs", type=int, default=5)
    parser.add_argument("--out", type=Path, help="Output JSON path")
    parser.add_argument("--max-hold", type=int, default=300)
    parser.add_argument("--skip-density", action="store_true")
    parser.add_argument("--check-regression", action="store_true", help="Fail non-zero if regression thresholds are violated")
    parser.add_argument("--check-report", type=Path, help="Validate an existing JSON benchmark report without running")
    parser.add_argument("--label", default="")
    args = parser.parse_args()

    if args.check_report is not None:
        existing = json.loads(args.check_report.read_text(encoding="utf-8"))
        errs = check_regression(existing)
        if errs:
            for e in errs:
                print(f"FAIL: {e}")
            return 1
        print(f"regression check PASSED: {args.check_report}")
        return 0
    if args.out is None:
        parser.error("--out is required unless --check-report is specified")

    verivm_bin = args.build_dir / "verivm"
    pool_bin = args.build_dir / "verivm-pool"
    sample_ws = REPO_ROOT / "examples" / "sample_repo"
    with tempfile.TemporaryDirectory(prefix="verivm-suite-") as tmp:
        td = Path(tmp)
        spawn_meas = compile_posix_spawn_helper(td)
        bins = build_asm_slice_bins(td)
        hold_exe = compile_kvm_hold_helper(td)

        report: dict[str, Any] = {
            "label": args.label,
            "timestamp_epoch": int(time.time()),
            "host": {
                "uname": dict(zip(["sysname", "nodename", "release", "version", "machine"], os.uname())),
                "meminfo_start_kb": read_meminfo_kb(),
            },
            "qemu_cold_true_128mb": bench_qemu_cold(verivm_bin, sample_ws, "true", 128, args.qemu_runs),
            "qemu_cold_unittest_256mb": bench_qemu_cold(
                verivm_bin, sample_ws, "python3 -m unittest discover -s tests -v", 256, args.qemu_runs
            ),
            "qemu_cold_500_files_128mb": bench_workspace_500_files(verivm_bin, td),
            "qemu_snapshot_true_128mb": bench_qemu_snapshot(verivm_bin, sample_ws, 128, "true", args.qemu_runs),
            "qemu_snapshot_unittest_256mb": bench_qemu_snapshot(
                verivm_bin, sample_ws, 256, "python3 -m unittest discover -s tests -v", args.qemu_runs
            ),
            "qemu_guest_meminfo_128mb": bench_qemu_guest_meminfo(verivm_bin, 128),
            "qemu_idle_cpu_128mb": bench_qemu_idle_cpu(verivm_bin, 128),
            "kvm_slice": bench_slice_suite(args.build_dir, spawn_meas, bins, args.runs),
        }
        if pool_bin.exists():
            report["qemu_pool_true_128mb"] = bench_qemu_pool(
                verivm_bin, pool_bin, sample_ws, 128, "true", args.runs, spawn_meas
            )
            report["qemu_pool_unittest_256mb"] = bench_qemu_pool(
                verivm_bin, pool_bin, sample_ws, 256, "python3 -m unittest discover -s tests -v", args.qemu_runs, spawn_meas
            )
        if not args.skip_density:
            report["qemu_concurrent"] = [
                bench_qemu_concurrent(verivm_bin, 1, 128),
                bench_qemu_concurrent(verivm_bin, 10, 128),
                bench_qemu_concurrent(verivm_bin, 20, 128),
            ]
            with tempfile.TemporaryDirectory(prefix="verivm-snap-den-") as sdir:
                # Warm CoW template once outside concurrent race window.
                bench_qemu_cold(verivm_bin, sample_ws, "true", 128, 1, extra_args=["--snapshot-dir", sdir])
                snap_den = [
                    bench_qemu_concurrent(verivm_bin, 1, 128, extra_args=["--snapshot-dir", sdir]),
                    bench_qemu_concurrent(verivm_bin, 10, 128, extra_args=["--snapshot-dir", sdir]),
                    bench_qemu_concurrent(verivm_bin, 20, 128, extra_args=["--snapshot-dir", sdir]),
                ]
                avail_kb = read_meminfo_kb().get("MemAvailable", 0)
                if avail_kb > 3 * 1024 * 1024:
                    snap_den.append(
                        bench_qemu_concurrent(verivm_bin, 40, 128, extra_args=["--snapshot-dir", sdir])
                    )
                report["qemu_snapshot_concurrent"] = snap_den
            if pool_bin.exists():
                report["qemu_pool_idle_density"] = bench_qemu_pool_idle_density(pool_bin, [1, 10, 20], 128)
            report["kvm_hold_density"] = bench_kvm_hold_density(hold_exe, [1, 10, 100, args.max_hold], 128)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"wrote benchmark report to {args.out}")
    if args.check_regression:
        errs = check_regression(report)
        if errs:
            for e in errs:
                print(f"FAIL: {e}")
            return 1
        print("regression check PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
