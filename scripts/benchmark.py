#!/usr/bin/env python3
"""Measure cold microVM boot, command execution, and total wall timings."""

from __future__ import annotations

import argparse
import json
import statistics
import subprocess
import time
from pathlib import Path


def run_iteration(verivm_bin: Path, workspace: Path, cmd: str, initrd: Path | None, rootfs: Path | None) -> dict[str, float]:
    cli_cmd = [
        str(verivm_bin),
        "run",
        "--workspace",
        str(workspace),
        "--cmd",
        cmd,
        "--report-json",
        "-",
    ]
    if initrd is not None:
        cli_cmd.extend(["--initrd", str(initrd)])
    if rootfs is not None:
        cli_cmd.extend(["--rootfs", str(rootfs)])

    t0 = time.monotonic()
    proc = subprocess.run(cli_cmd, capture_output=True, text=True, check=True)
    cli_ms = (time.monotonic() - t0) * 1000.0
    rep = json.loads(proc.stdout)
    metrics = rep["metrics"]
    return {
        "cli_wall_ms": cli_ms,
        "vm_wall_ms": float(metrics["total_wall_ms"]),
        "guest_boot_ms": float(metrics["guest_boot_ms"]),
        "command_ms": float(metrics["command_duration_ms"]),
    }


def main() -> int:
    repo = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description="Benchmark VeriVM cold microVM timings")
    parser.add_argument("--verivm", type=Path, default=repo / "build" / "verivm")
    parser.add_argument("--workspace", type=Path, default=repo / "examples" / "sample_repo")
    parser.add_argument("--cmd", default="python3 -m unittest discover -s tests -v")
    parser.add_argument("--initrd", type=Path, default=None)
    parser.add_argument("--rootfs", type=Path, default=None)
    parser.add_argument("--runs", type=int, default=5)
    args = parser.parse_args()

    samples = [
        run_iteration(args.verivm, args.workspace, args.cmd, args.initrd, args.rootfs)
        for _ in range(args.runs)
    ]

    print(f"Benchmark ({args.runs} cold microVM runs) | cmd={args.cmd!r}")
    for key in ("guest_boot_ms", "command_ms", "vm_wall_ms", "cli_wall_ms"):
        vals = [s[key] for s in samples]
        print(
            f"  {key:15s} min={min(vals):6.1f} ms  median={statistics.median(vals):6.1f} ms  max={max(vals):6.1f} ms"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
