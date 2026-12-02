"""Shared VeriVM controller, unified shortcut CLI (`verivm-ctl`), and curses TUI (`verivm-tui`)."""

from __future__ import annotations

import argparse
import curses
import os
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import textwrap
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from verivm.runner import VerificationReport


VERSION = "0.3.1"
DEFAULT_POOL_SOCKET = "/tmp/verivm-pool.sock"
DEFAULT_SLICE_SOCKET = "/tmp/verivm-slice.sock"
DEFAULT_SNAPSHOT_DIR = "/tmp/verivm-snaps"


@dataclass
class VeriVmInstallation:
    """Resolved binary, asset, and example locations for VeriVM."""

    verivm_bin: Path
    pool_bin: Path | None
    sliced_bin: Path | None
    nano_bin: Path | None
    assets_minimal: Path | None
    assets_cpp: Path | None
    share_dir: Path | None
    examples_dir: Path | None
    repo_root: Path | None

    @classmethod
    def discover(cls, build_dir: str | Path | None = None) -> "VeriVmInstallation":
        """Locate VeriVM binaries from --build-dir, $VERIVM_BUILD_DIR, repo ./build, or $PATH."""
        candidates: list[Path] = []
        if build_dir:
            candidates.append(Path(build_dir).resolve())
        elif env_bdir := os.environ.get("VERIVM_BUILD_DIR"):
            candidates.append(Path(env_bdir).resolve())

        pkg_root = Path(__file__).resolve().parents[2]
        if (pkg_root / "build" / "verivm").is_file():
            candidates.append(pkg_root / "build")
        if (Path.cwd() / "build" / "verivm").is_file():
            candidates.append((Path.cwd() / "build").resolve())

        which_verivm = shutil.which("verivm")
        exe_dir = Path(which_verivm).resolve().parent if which_verivm else None

        bin_dir: Path | None = None
        for cand in candidates:
            if (cand / "verivm").is_file():
                bin_dir = cand
                break
        if bin_dir is None and exe_dir is not None:
            bin_dir = exe_dir
        if bin_dir is None:
            raise FileNotFoundError(
                "Could not locate `verivm` binary on PATH or in ./build (pass --build-dir)."
            )

        def find_tool(name: str) -> Path | None:
            local = bin_dir / name
            if local.is_file() and os.access(local, os.X_OK):
                return local
            found = shutil.which(name)
            return Path(found).resolve() if found else None

        prefix_share = bin_dir.parent / "share" / "verivm"
        share_dir = prefix_share if prefix_share.is_dir() else (pkg_root if (pkg_root / "include").is_dir() else None)

        repo_root: Path | None = None
        for root_cand in (pkg_root, Path.cwd().resolve(), bin_dir.parent):
            if (root_cand / "examples" / "sample_repo").is_dir():
                repo_root = root_cand
                break

        def find_assets(sub: str) -> Path | None:
            dirs = [bin_dir / sub, bin_dir.parent / "share" / "verivm" / sub]
            if repo_root is not None:
                dirs.append(repo_root / "build" / sub)
            if sub == "assets":
                cache = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "verivm" / "assets"
                dirs.append(cache)
            for d in dirs:
                if (d / "initrd.img").is_file() and (d / "rootfs.ext4").is_file():
                    return d
            return None

        examples_dir = repo_root / "examples" if repo_root is not None else None
        return cls(
            verivm_bin=find_tool("verivm") or (bin_dir / "verivm"),
            pool_bin=find_tool("verivm-pool"),
            sliced_bin=find_tool("verivm-sliced"),
            nano_bin=find_tool("verivm-nano"),
            assets_minimal=find_assets("assets"),
            assets_cpp=find_assets("assets-cpp"),
            share_dir=share_dir,
            examples_dir=examples_dir,
            repo_root=repo_root,
        )


@dataclass
class VmRunRequest:
    """Parameters mirroring all Linux MicroVM controls across GUI, TUI, and CLI."""

    workspace: str
    command: str
    tier: str = "cold"  # "cold" | "snapshot" | "pool"
    profile: str = "minimal"  # "minimal" | "cpp"
    patch_path: str = ""
    cpus: int = 1
    memory_mb: int = 256
    timeout_ms: int = 15000
    snapshot_dir: str = DEFAULT_SNAPSHOT_DIR
    pool_socket: str = DEFAULT_POOL_SOCKET
    low_mem: bool = False
    allow_network: bool = False
    env_vars: dict[str, str] = field(default_factory=dict)


@dataclass
class SliceRunRequest:
    """Parameters mirroring all Hardware KVM Slice controls across GUI, TUI, and CLI."""

    target: str
    input_text: str = ""
    mem_kb: int = 256
    repeat: int = 1
    timeout_ms: int = 2000
    pool_socket: str = ""
    use_nano: bool = False


def is_unix_socket_alive(sock_path: str) -> bool:
    """Return True if a Unix domain socket accepts a connection."""
    p = Path(sock_path)
    if not p.exists():
        return False
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(0.25)
    try:
        sock.connect(sock_path)
        return True
    except OSError:
        return False
    finally:
        sock.close()


def format_command_preview(cmd: list[str]) -> str:
    """Render a copy-pasteable shell string from argv."""
    return " ".join(shlex.quote(arg) for arg in cmd)


class VeriVmController:
    """Unified execution, daemon lifecycle, and telemetry facade for VeriVM."""

    def __init__(self, install: VeriVmInstallation) -> None:
        self.install = install
        self._daemons: dict[str, subprocess.Popen[bytes]] = {}

    def doctor(self) -> tuple[bool, str]:
        """Run `verivm doctor` and return (healthy, formatted output)."""
        proc = subprocess.run([str(self.install.verivm_bin), "doctor"], capture_output=True, text=True, check=False)
        out = (proc.stdout + proc.stderr).strip()
        extra = [
            f"version:         {VERSION}",
            f"verivm binary:   {self.install.verivm_bin}",
            f"verivm-pool:     {self.install.pool_bin or 'not found'}",
            f"verivm-sliced:   {self.install.sliced_bin or 'not found'}",
            f"verivm-nano:     {self.install.nano_bin or 'not found'}",
            f"cpp rootfs:      {self.install.assets_cpp or 'not built (--profile cpp)'}",
        ]
        return proc.returncode == 0, out + "\n" + "\n".join(extra)

    def build_vm_argv(self, req: VmRunRequest) -> list[str]:
        """Construct the `verivm run` argv (without report temp paths) for execution or preview."""
        cmd = [
            str(self.install.verivm_bin),
            "run",
            "--workspace",
            req.workspace,
            "--cmd",
            req.command,
            "--cpus",
            str(max(1, int(req.cpus))),
            "--mem-mb",
            str(max(64, int(req.memory_mb))),
            "--timeout-ms",
            str(max(100, int(req.timeout_ms))),
        ]
        if req.profile == "cpp":
            if self.install.assets_cpp is None:
                raise FileNotFoundError("C++ rootfs profile not found (build with `build_guest_assets.py --profile cpp`).")
            cmd.extend(
                [
                    "--initrd",
                    str(self.install.assets_cpp / "initrd.img"),
                    "--rootfs",
                    str(self.install.assets_cpp / "rootfs.ext4"),
                ]
            )
        elif self.install.assets_minimal is not None:
            cmd.extend(
                [
                    "--initrd",
                    str(self.install.assets_minimal / "initrd.img"),
                    "--rootfs",
                    str(self.install.assets_minimal / "rootfs.ext4"),
                ]
            )
        if req.patch_path.strip():
            cmd.extend(["--patch", req.patch_path.strip()])
        if req.tier == "snapshot":
            cmd.extend(["--snapshot-dir", req.snapshot_dir or DEFAULT_SNAPSHOT_DIR])
        elif req.tier == "pool":
            cmd.extend(["--vm-pool", req.pool_socket or DEFAULT_POOL_SOCKET])
        if req.low_mem:
            cmd.append("--low-mem")
        if req.allow_network:
            cmd.append("--allow-network")
        for k, v in req.env_vars.items():
            cmd.extend(["--env", f"{k}={v}"])
        return cmd

    def build_slice_argv(self, req: SliceRunRequest) -> list[str]:
        """Construct the `verivm slice` or `verivm-nano` argv."""
        target_path = Path(req.target)
        if req.use_nano:
            if self.install.nano_bin is None:
                raise FileNotFoundError("`verivm-nano` binary not found.")
            return [
                str(self.install.nano_bin),
                "--bin",
                str(target_path),
                "--input",
                req.input_text,
                "--mem-kb",
                str(max(128, int(req.mem_kb))),
                "--timeout-ms",
                str(max(1, int(req.timeout_ms))),
                "--repeat",
                str(max(1, int(req.repeat))),
            ]

        is_bin = target_path.suffix in {".bin", ".elf"}
        if not is_bin and target_path.is_file():
            try:
                is_bin = target_path.read_bytes()[:4] == b"\x7fELF"
            except OSError:
                is_bin = False
        cmd = [
            str(self.install.verivm_bin),
            "slice",
            "--bin" if is_bin else "--src",
            str(target_path),
            "--input",
            req.input_text,
            "--mem-kb",
            str(max(128, int(req.mem_kb))),
            "--timeout-ms",
            str(max(1, int(req.timeout_ms))),
        ]
        if self.install.share_dir and (self.install.share_dir / "include" / "verivm" / "slice_guest.h").is_file():
            cmd.extend(["--include", str(self.install.share_dir / "include")])
        if int(req.repeat) > 1:
            cmd.extend(["--repeat", str(int(req.repeat))])
        if req.pool_socket.strip():
            cmd.extend(["--pool", req.pool_socket.strip()])
        return cmd

    def _run_with_reports(self, cmd_base: list[str]) -> tuple[VerificationReport | None, str, int]:
        """Execute a `verivm` command requesting JSON + Markdown + JUnit reports."""
        with tempfile.TemporaryDirectory(prefix="verivm-ui-") as tmp:
            rep_json = Path(tmp) / "report.json"
            rep_md = Path(tmp) / "report.md"
            rep_junit = Path(tmp) / "report.xml"
            cmd = [*cmd_base, "--report-json", str(rep_json), "--report-md", str(rep_md), "--report-junit", str(rep_junit)]
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
            if not rep_json.exists():
                msg = (proc.stderr or proc.stdout or f"verivm exited with code {proc.returncode}").strip()
                return None, msg, proc.returncode
            import json

            raw = json.loads(rep_json.read_text(encoding="utf-8"))
            md = rep_md.read_text(encoding="utf-8") if rep_md.exists() else ""
            junit = rep_junit.read_text(encoding="utf-8") if rep_junit.exists() else ""
            return VerificationReport(raw=raw, markdown=md, junit_xml=junit), proc.stderr.strip(), proc.returncode

    def run_vm(self, req: VmRunRequest) -> tuple[VerificationReport | None, str, int]:
        """Run a Tier 2/3 Linux microVM verification job."""
        return self._run_with_reports(self.build_vm_argv(req))

    def run_slice(self, req: SliceRunRequest) -> tuple[VerificationReport | None, str, int]:
        """Run a Tier 1 hardware KVM slice (`verivm slice` or `verivm-nano`)."""
        argv = self.build_slice_argv(req)
        if not req.use_nano:
            return self._run_with_reports(argv)

        proc = subprocess.run(argv, capture_output=True, text=True, check=False)
        out = (proc.stdout + ("\n" + proc.stderr if proc.stderr else "")).strip()
        metrics_kv: dict[str, Any] = {}
        for tok in proc.stdout.strip().split():
            if "=" in tok:
                k, v = tok.split("=", 1)
                metrics_kv[k] = int(v) if v.isdigit() else v
        status = "PASS" if proc.returncode == 0 else ("TIMEOUT" if proc.returncode == 124 else "FAIL")
        raw = {
            "status": status,
            "backend": "verivm-nano",
            "command": format_command_preview(argv),
            "execution": {"exit_code": proc.returncode, "timed_out": proc.returncode == 124, "stdout": proc.stdout, "stderr": proc.stderr},
            "slice_metrics": metrics_kv,
        }
        return VerificationReport(raw=raw, markdown=out), proc.stderr.strip(), proc.returncode

    def daemon_status(self, kind: str, socket_path: str) -> dict[str, Any]:
        """Return live state for `vm` (`verivm-pool`) or `slice` (`verivm-sliced`)."""
        proc = self._daemons.get(kind)
        managed_alive = proc is not None and proc.poll() is None
        sock_alive = is_unix_socket_alive(socket_path)
        return {
            "kind": kind,
            "socket": socket_path,
            "running": sock_alive or managed_alive,
            "managed_pid": proc.pid if managed_alive else None,
            "external": sock_alive and not managed_alive,
        }

    def start_daemon(
        self,
        kind: str,
        socket_path: str,
        slots: int,
        mem_val: int,
        snapshot_dir: str = DEFAULT_SNAPSHOT_DIR,
        low_mem: bool = False,
        profile: str = "minimal",
    ) -> tuple[bool, str]:
        """Start `verivm-pool` (`vm`) or `verivm-sliced` (`slice`) in background and wait for socket."""
        st = self.daemon_status(kind, socket_path)
        if st["running"]:
            return True, f"{kind} pool already active at {socket_path}"

        if kind == "vm":
            if self.install.pool_bin is None:
                return False, "`verivm-pool` binary not found."
            assets = self.install.assets_cpp if profile == "cpp" else self.install.assets_minimal
            cmd = [
                str(self.install.pool_bin),
                "--socket",
                socket_path,
                "--slots",
                str(max(1, min(64, int(slots)))),
                "--mem-mb",
                str(max(64, int(mem_val))),
                "--snapshot-dir",
                snapshot_dir or DEFAULT_SNAPSHOT_DIR,
            ]
            if assets is not None:
                cmd.extend(["--initrd", str(assets / "initrd.img"), "--rootfs", str(assets / "rootfs.ext4")])
            if low_mem:
                cmd.append("--low-mem")
        elif kind == "slice":
            if self.install.sliced_bin is None:
                return False, "`verivm-sliced` binary not found."
            cmd = [
                str(self.install.sliced_bin),
                "--socket",
                socket_path,
                "--slots",
                str(max(1, min(1024, int(slots)))),
                "--mem-kb",
                str(max(128, int(mem_val))),
            ]
        else:
            return False, f"unknown daemon kind: {kind}"

        Path(socket_path).unlink(missing_ok=True)
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, start_new_session=True)
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            if is_unix_socket_alive(socket_path):
                self._daemons[kind] = proc
                return True, f"Started {kind} pool (pid={proc.pid}, sock={socket_path})"
            if proc.poll() is not None:
                err_txt = proc.stderr.read().decode("utf-8", errors="replace").strip() if proc.stderr else ""
                return False, err_txt or f"{kind} pool exited with status {proc.returncode}"
            time.sleep(0.05)
        self._terminate_proc(proc)
        return False, f"Timed out waiting for {kind} pool socket {socket_path}"

    def stop_daemon(self, kind: str, socket_path: str) -> str:
        """Stop a managed daemon cleanly (or report if externally owned)."""
        proc = self._daemons.pop(kind, None)
        if proc is None:
            if is_unix_socket_alive(socket_path):
                return f"Socket {socket_path} is owned by an external process; stop it manually."
            return f"{kind} pool is not running."
        self._terminate_proc(proc)
        Path(socket_path).unlink(missing_ok=True)
        return f"Stopped {kind} pool (pid={proc.pid})."

    def shutdown_all(self) -> None:
        """Terminate all daemons spawned by this controller."""
        for kind, proc in list(self._daemons.items()):
            self._terminate_proc(proc)
            self._daemons.pop(kind, None)

    @staticmethod
    def _terminate_proc(proc: subprocess.Popen[bytes]) -> None:
        if proc.poll() is not None:
            return
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except OSError:
            proc.terminate()
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                proc.kill()
            proc.wait()

    @staticmethod
    def snapshot_stats(snapshot_dir: str) -> tuple[int, int]:
        """Return (template_file_count, total_bytes) in `snapshot_dir`."""
        d = Path(snapshot_dir)
        if not d.is_dir():
            return 0, 0
        files = [p for p in d.iterdir() if p.is_file()]
        return len(files), sum(p.stat().st_size for p in files)

    @staticmethod
    def purge_snapshots(snapshot_dir: str) -> int:
        """Remove cached CoW snapshot template files in `snapshot_dir`."""
        d = Path(snapshot_dir)
        if not d.is_dir():
            return 0
        removed = 0
        for p in d.iterdir():
            if p.is_file():
                p.unlink(missing_ok=True)
                removed += 1
        return removed

    def presets(self) -> list[dict[str, str]]:
        """Built-in runnable presets matching the bundled repository examples."""
        items: list[dict[str, str]] = []
        ex = self.install.examples_dir
        if ex is not None and (ex / "sample_repo").is_dir():
            items.append(
                {
                    "name": "Python unittest (sample_repo)",
                    "workspace": str(ex / "sample_repo"),
                    "command": "python3 -m unittest discover -s tests -v",
                    "profile": "minimal",
                    "tier": "snapshot",
                    "mem_mb": "128",
                }
            )
        if ex is not None and (ex / "cpp_sample").is_dir():
            items.append(
                {
                    "name": "C++20 CMake + CTest (cpp_sample)",
                    "workspace": str(ex / "cpp_sample"),
                    "command": "cmake -B bld -G Ninja && cmake --build bld && ctest --test-dir bld --output-on-failure",
                    "profile": "cpp",
                    "tier": "cold",
                    "mem_mb": "512",
                }
            )
        if Path("/tmp/untrusted").is_dir():
            items.append(
                {
                    "name": "Untrusted Isolation Demo (/tmp/untrusted)",
                    "workspace": "/tmp/untrusted",
                    "command": "python3 job.py",
                    "profile": "minimal",
                    "tier": "snapshot",
                    "mem_mb": "128",
                }
            )
        return items


def format_report_summary(report: VerificationReport) -> str:
    """Format a compact multi-section report text used by TUI and CLI."""
    iso = report.isolation_proof
    backend = iso.get("backend") or report.raw.get("backend", "?")
    kernel = iso.get("kernel_release") or "none (kvm-slice)"
    lines = [
        f"Status: {report.status}  |  Exit: {report.exit_code}  |  Timeout: {report.timed_out}",
        f"Backend: {backend}  |  Kernel: {kernel}  |  Net-Isolated: {iso.get('network_isolated', True)}  |  Non-Root: {iso.get('guest_non_root', True)}",
    ]
    ts = report.test_summary
    if ts:
        lines.append(
            f"Tests ({ts.get('framework', 'generic')}): total={ts.get('total', 0)} passed={ts.get('passed', 0)} "
            f"failed={ts.get('failed', 0)} errors={ts.get('errors', 0)} skipped={ts.get('skipped', 0)}"
        )
    m = report.metrics
    sm = report.slice_metrics
    if sm:
        parts = [f"{k}={v}" for k, v in sm.items() if k in ("setup_us", "exec_us", "total_us", "warm_min_us", "warm_median_us", "warm_max_us", "kvm_exits", "guest_mem_bytes")]
        lines.append("Slice Telemetry: " + ", ".join(parts))
    elif m:
        lines.append(
            f"Timing: wall={m.get('total_wall_ms', 0)} ms (boot={m.get('vm_boot_wall_ms', 0)} ms, "
            f"guest={m.get('guest_boot_ms', 0)} ms, cmd={m.get('command_duration_ms', 0)} ms, ws={m.get('workspace_prep_ms', 0)} ms)"
        )
        lines.append(
            f"Memory: guest_max_rss={m.get('guest_max_rss_kb', 0)} KiB, host_vmm_max_rss={m.get('host_vmm_max_rss_kb', 0)} KiB"
        )
    diff = report.workspace_diff
    if any(diff.get(k) for k in ("added", "modified", "deleted")):
        lines.append(
            f"Workspace Diff: +{len(diff.get('added', []))} added, ~{len(diff.get('modified', []))} modified, -{len(diff.get('deleted', []))} deleted"
        )
        for kind in ("added", "modified", "deleted"):
            for entry in diff.get(kind, [])[:10]:
                lines.append(f"  [{kind}] {entry}")
    if report.stdout.strip():
        lines.extend(["--- STDOUT ---", report.stdout.rstrip()])
    if report.stderr.strip():
        lines.extend(["--- STDERR ---", report.stderr.rstrip()])
    return "\n".join(lines)


class VeriVmTui:
    """Curses-based terminal UI mirroring the 4 tabs of `verivm-gui`."""

    TABS = ["1:Linux VM", "2:KVM Slice", "3:Pools & Snaps", "4:Doctor & Specs"]

    def __init__(self, ctrl: VeriVmController) -> None:
        self.ctrl = ctrl
        self.tab = 0
        self.selected = 0
        self.scroll = 0
        self.status_line = "Arrows: navigate | Enter: edit/run | Tab/1-4: switch view | r: run | q: quit"

        ex = ctrl.install.examples_dir
        default_ws = str(ex / "sample_repo") if ex and (ex / "sample_repo").is_dir() else str(Path.cwd())
        default_slice = str(ex / "slice_sample" / "math_slice.cpp") if ex and (ex / "slice_sample" / "math_slice.cpp").is_file() else ""

        self.vm_fields: list[list[Any]] = [
            ["Workspace", default_ws, "text"],
            ["Command", "python3 -m unittest discover -s tests -v", "text"],
            ["Tier", "cold", ["cold", "snapshot", "pool"]],
            ["Profile", "minimal", ["minimal", "cpp"]],
            ["Memory MiB", "128", "text"],
            ["Timeout ms", "15000", "text"],
            ["Patch file", "", "text"],
            ["Snapshot dir", DEFAULT_SNAPSHOT_DIR, "text"],
            ["Low-Mem THP off", False, "bool"],
            ["Allow Network", False, "bool"],
        ]
        self.slice_fields: list[list[Any]] = [
            ["Source/Bin", default_slice, "text"],
            ["Input text", "ABC", "text"],
            ["Memory KiB", "128", "text"],
            ["Repeat runs", "10", "text"],
            ["Timeout ms", "2000", "text"],
            ["Pool socket", "", "text"],
            ["Use verivm-nano", False, "bool"],
        ]
        self.pool_fields: list[list[Any]] = [
            ["VM Pool Socket", DEFAULT_POOL_SOCKET, "text"],
            ["VM Pool Slots", "2", "text"],
            ["VM Pool RAM MiB", "128", "text"],
            ["Slice Pool Socket", DEFAULT_SLICE_SOCKET, "text"],
            ["Slice Pool Slots", "4", "text"],
            ["Slice RAM KiB", "256", "text"],
            ["Snapshot Dir", DEFAULT_SNAPSHOT_DIR, "text"],
        ]
        self.output_text = "Press `r` (or select [Run]) to execute a VM or KVM slice.\n"
        self.refresh_doctor()

    def refresh_doctor(self) -> None:
        _, doc = self.ctrl.doctor()
        self.doctor_text = doc

    def _active_fields(self) -> list[list[Any]]:
        if self.tab == 0:
            return self.vm_fields
        if self.tab == 1:
            return self.slice_fields
        if self.tab == 2:
            return self.pool_fields
        return []

    def _actions_for_tab(self) -> list[tuple[str, Any]]:
        if self.tab == 0:
            return [("[ Run Linux MicroVM ]", self._exec_vm)] + [
                (f"[ Preset: {p['name']} ]", lambda preset=p: self._apply_preset(preset)) for p in self.ctrl.presets()
            ]
        if self.tab == 1:
            return [("[ Run KVM Slice ]", self._exec_slice)]
        if self.tab == 2:
            return [
                ("[ Toggle VM Pool Daemon ]", lambda: self._toggle_pool("vm")),
                ("[ Toggle Slice Pool Daemon ]", lambda: self._toggle_pool("slice")),
                ("[ Purge Cached Snapshots ]", self._purge_snaps),
            ]
        return [("[ Refresh Doctor ]", self.refresh_doctor)]

    def _apply_preset(self, preset: dict[str, str]) -> None:
        self.vm_fields[0][1] = preset["workspace"]
        self.vm_fields[1][1] = preset["command"]
        self.vm_fields[2][1] = preset["tier"]
        self.vm_fields[3][1] = preset["profile"]
        self.vm_fields[4][1] = preset["mem_mb"]
        self.status_line = f"Loaded preset: {preset['name']}"

    def _exec_vm(self) -> None:
        self.status_line = "Running Linux microVM..."
        req = VmRunRequest(
            workspace=self.vm_fields[0][1],
            command=self.vm_fields[1][1],
            tier=self.vm_fields[2][1],
            profile=self.vm_fields[3][1],
            memory_mb=int(self.vm_fields[4][1] or 256),
            timeout_ms=int(self.vm_fields[5][1] or 15000),
            patch_path=self.vm_fields[6][1],
            snapshot_dir=self.vm_fields[7][1],
            pool_socket=self.pool_fields[0][1],
            low_mem=bool(self.vm_fields[8][1]),
            allow_network=bool(self.vm_fields[9][1]),
        )
        rep, err, _ = self.ctrl.run_vm(req)
        self.scroll = 0
        self.output_text = format_report_summary(rep) if rep else f"Error:\n{err}"
        self.status_line = f"Done: {rep.status if rep else 'ERROR'}"

    def _exec_slice(self) -> None:
        self.status_line = "Running KVM hardware slice..."
        req = SliceRunRequest(
            target=self.slice_fields[0][1],
            input_text=self.slice_fields[1][1],
            mem_kb=int(self.slice_fields[2][1] or 128),
            repeat=int(self.slice_fields[3][1] or 1),
            timeout_ms=int(self.slice_fields[4][1] or 2000),
            pool_socket=self.slice_fields[5][1],
            use_nano=bool(self.slice_fields[6][1]),
        )
        rep, err, _ = self.ctrl.run_slice(req)
        self.scroll = 0
        self.output_text = format_report_summary(rep) if rep else f"Error:\n{err}"
        self.status_line = f"Done: {rep.status if rep else 'ERROR'}"

    def _toggle_pool(self, kind: str) -> None:
        if kind == "vm":
            sock = self.pool_fields[0][1]
            st = self.ctrl.daemon_status("vm", sock)
            if st["running"]:
                self.status_line = self.ctrl.stop_daemon("vm", sock)
            else:
                ok, msg = self.ctrl.start_daemon(
                    "vm",
                    sock,
                    int(self.pool_fields[1][1] or 2),
                    int(self.pool_fields[2][1] or 128),
                    self.pool_fields[6][1],
                    bool(self.vm_fields[8][1]),
                    self.vm_fields[3][1],
                )
                self.status_line = msg if ok else f"Failed: {msg}"
        else:
            sock = self.pool_fields[3][1]
            st = self.ctrl.daemon_status("slice", sock)
            if st["running"]:
                self.status_line = self.ctrl.stop_daemon("slice", sock)
            else:
                ok, msg = self.ctrl.start_daemon(
                    "slice",
                    sock,
                    int(self.pool_fields[4][1] or 4),
                    int(self.pool_fields[5][1] or 256),
                )
                self.status_line = msg if ok else f"Failed: {msg}"

    def _purge_snaps(self) -> None:
        n = self.ctrl.purge_snapshots(self.pool_fields[6][1])
        self.status_line = f"Removed {n} cached snapshot file(s) from {self.pool_fields[6][1]}"

    def _prompt_value(self, stdscr: curses.window, label: str, current: str) -> str:
        h, w = stdscr.getmaxyx()
        curses.echo()
        curses.curs_set(1)
        stdscr.move(h - 1, 0)
        stdscr.clrtoeol()
        prompt = f"{label} [{current}]: "
        stdscr.addnstr(h - 1, 0, prompt, w - 1)
        stdscr.refresh()
        raw = stdscr.getstr(h - 1, min(len(prompt), w - 2), max(1, w - len(prompt) - 2))
        curses.noecho()
        curses.curs_set(0)
        val = raw.decode("utf-8", errors="replace").strip()
        return val if val else current

    def run(self) -> int:
        try:
            return curses.wrapper(self._loop)
        finally:
            self.ctrl.shutdown_all()

    def _loop(self, stdscr: curses.window) -> int:
        curses.curs_set(0)
        if curses.has_colors():
            curses.start_color()
            curses.use_default_colors()
            curses.init_pair(1, curses.COLOR_CYAN, -1)
            curses.init_pair(2, curses.COLOR_GREEN, -1)
            curses.init_pair(3, curses.COLOR_BLACK, curses.COLOR_CYAN)

        while True:
            stdscr.erase()
            h, w = stdscr.getmaxyx()
            header = f" VeriVM v{VERSION} Interactive TUI "
            tab_bar = "  ".join(f"[{t}]" if i == self.tab else f" {t} " for i, t in enumerate(self.TABS))
            stdscr.addnstr(0, 0, header.ljust(w), w - 1, curses.A_BOLD)
            stdscr.addnstr(1, 0, tab_bar, w - 1, curses.color_pair(1) if curses.has_colors() else curses.A_BOLD)
            stdscr.hline(2, 0, curses.ACS_HLINE, w)

            fields = self._active_fields()
            actions = self._actions_for_tab()
            total_items = len(fields) + len(actions)
            if total_items > 0:
                self.selected = max(0, min(self.selected, total_items - 1))

            row = 3
            if self.tab in (0, 1, 2):
                for idx, item in enumerate(fields):
                    if row >= h - 4:
                        break
                    label, val, kind = item
                    shown = ("ON" if val else "OFF") if kind == "bool" else f"<{val}>" if isinstance(kind, list) else str(val)
                    line = f"  {label:<18}: {shown}"
                    attr = curses.A_REVERSE if idx == self.selected else curses.A_NORMAL
                    stdscr.addnstr(row, 0, line, w - 1, attr)
                    row += 1
                if self.tab == 2 and row < h - 4:
                    vm_st = self.ctrl.daemon_status("vm", self.pool_fields[0][1])
                    sl_st = self.ctrl.daemon_status("slice", self.pool_fields[3][1])
                    scnt, sbytes = self.ctrl.snapshot_stats(self.pool_fields[6][1])
                    st_line = (
                        f"  Status -> VM Pool: {'ACTIVE' if vm_st['running'] else 'stopped'} | "
                        f"Slice Pool: {'ACTIVE' if sl_st['running'] else 'stopped'} | "
                        f"Snapshots: {scnt} files ({sbytes // (1024 * 1024)} MiB)"
                    )
                    stdscr.addnstr(row, 0, st_line, w - 1, curses.color_pair(2) if curses.has_colors() else curses.A_BOLD)
                    row += 1
                for aidx, (alabel, _) in enumerate(actions):
                    if row >= h - 4:
                        break
                    attr = (curses.A_REVERSE | curses.A_BOLD) if (len(fields) + aidx) == self.selected else curses.A_BOLD
                    stdscr.addnstr(row, 2, alabel, w - 3, attr)
                    row += 1
                stdscr.hline(row, 0, curses.ACS_HLINE, w)
                row += 1
                body_lines = self.output_text.splitlines()
            else:
                spec_lines = [
                    "v0.3.1 Tier Performance Floor:",
                    "  Tier 1 (verivm-sliced / verivm-nano): 26.1 us wire | 9 us dirty reset | 68 KiB live RSS | 27.8 KiB/slot PSS",
                    "  Tier 2 (verivm-pool / --snapshot-dir): 32.5 ms CLI pool | 98.6 ms CoW snap | 31-38 MiB PSS | 40/40 @ 128 MiB",
                    "  Tier 3 (verivm run cold): 425.9 ms true | 496.1 ms unittest | VMWS stream -> non-root tmpfs",
                    "",
                    *self.doctor_text.splitlines(),
                ]
                body_lines = spec_lines

            avail = max(1, h - row - 2)
            wrapped: list[str] = []
            for bl in body_lines:
                wrapped.extend(textwrap.wrap(bl, max(20, w - 2)) or [""])
            max_scroll = max(0, len(wrapped) - avail)
            self.scroll = max(0, min(self.scroll, max_scroll))
            for i in range(avail):
                if self.scroll + i >= len(wrapped):
                    break
                stdscr.addnstr(row + i, 1, wrapped[self.scroll + i], w - 2)

            stdscr.addnstr(h - 1, 0, self.status_line[: w - 1].ljust(w - 1), w - 1, curses.A_REVERSE)
            stdscr.refresh()

            ch = stdscr.getch()
            if ch in (ord("q"), 27):
                return 0
            if ch in (ord("\t"),):
                self.tab = (self.tab + 1) % len(self.TABS)
                self.selected = 0
                self.scroll = 0
            elif ch in (ord("1"), ord("2"), ord("3"), ord("4")):
                self.tab = ch - ord("1")
                self.selected = 0
                self.scroll = 0
            elif ch in (curses.KEY_UP, ord("k")):
                self.selected = max(0, self.selected - 1)
            elif ch in (curses.KEY_DOWN, ord("j")):
                self.selected = min(max(0, total_items - 1), self.selected + 1)
            elif ch == curses.KEY_NPAGE:
                self.scroll = min(max_scroll, self.scroll + avail)
            elif ch == curses.KEY_PPAGE:
                self.scroll = max(0, self.scroll - avail)
            elif ch == ord("r"):
                if self.tab == 0:
                    self._exec_vm()
                elif self.tab == 1:
                    self._exec_slice()
                else:
                    self.refresh_doctor()
            elif ch in (ord("\n"), ord("\r"), curses.KEY_ENTER, ord(" ")):
                if self.selected < len(fields):
                    item = fields[self.selected]
                    if item[2] == "bool":
                        item[1] = not bool(item[1])
                    elif isinstance(item[2], list):
                        opts = item[2]
                        item[1] = opts[(opts.index(item[1]) + 1) % len(opts)]
                    else:
                        item[1] = self._prompt_value(stdscr, item[0], str(item[1]))
                elif (self.selected - len(fields)) < len(actions):
                    actions[self.selected - len(fields)][1]()


def _add_common_flags(p: argparse.ArgumentParser) -> None:
    p.add_argument("--build-dir", default=None, help="Directory containing verivm binaries")


def main_ctl(argv: list[str] | None = None, default_cmd: str = "tui") -> int:
    """Entrypoint for `verivm-ctl` and `verivm-tui`."""
    parser = argparse.ArgumentParser(
        prog="verivm-ctl",
        description="VeriVM v0.3.1 unified CLI, interactive TUI, and GUI launcher",
    )
    _add_common_flags(parser)
    sub = parser.add_subparsers(dest="subcmd")

    sub.add_parser("tui", help="Launch interactive terminal UI (default for verivm-tui)")
    sub.add_parser("ui", help="Launch native GTK4 Libadwaita desktop GUI")
    sub.add_parser("gui", help="Alias for `ui`")
    sub.add_parser("doctor", help="Inspect host KVM, QEMU, binaries, and guest assets")

    p_vm = sub.add_parser("vm", help="Run a Linux microVM job cleanly without verbose asset flags")
    p_vm.add_argument("workspace", nargs="?", default=".", help="Workspace directory (default: .)")
    p_vm.add_argument("command", nargs="?", default="python3 -m unittest discover -s tests -v", help="Command inside microVM")
    p_vm.add_argument("--tier", choices=("cold", "snapshot", "pool"), default="cold")
    p_vm.add_argument("--cpp", action="store_true", help="Use C++20/CMake/GTest guest rootfs profile")
    p_vm.add_argument("--patch", default="", help="Apply unified patch only inside microVM staging")
    p_vm.add_argument("--cpus", type=int, default=1)
    p_vm.add_argument("--mem-mb", type=int, default=256)
    p_vm.add_argument("--timeout-ms", type=int, default=15000)
    p_vm.add_argument("--snapshot-dir", default=DEFAULT_SNAPSHOT_DIR)
    p_vm.add_argument("--vm-pool", default=DEFAULT_POOL_SOCKET)
    p_vm.add_argument("--low-mem", action="store_true")
    p_vm.add_argument("--allow-network", action="store_true")
    p_vm.add_argument("--json", action="store_true", help="Print full JSON report")

    p_sl = sub.add_parser("slice", help="Run an OS-free Tier 1 KVM hardware slice")
    p_sl.add_argument("target", help="Freestanding .cpp source or precompiled .elf/.bin")
    p_sl.add_argument("input_text", nargs="?", default="", help="Optional input bytes passed to slice_main")
    p_sl.add_argument("--mem-kb", type=int, default=256)
    p_sl.add_argument("--repeat", type=int, default=1)
    p_sl.add_argument("--timeout-ms", type=int, default=2000)
    p_sl.add_argument("--pool", default="", help="verivm-sliced Unix socket path")
    p_sl.add_argument("--nano", action="store_true", help="Execute binary directly with `verivm-nano`")
    p_sl.add_argument("--json", action="store_true")

    p_pool = sub.add_parser("pool", help="Manage `verivm-pool` / `verivm-sliced` or snapshot cache")
    p_pool.add_argument("action", choices=("start", "stop", "status", "purge-snapshots"))
    p_pool.add_argument("--kind", choices=("vm", "slice"), default="vm")
    p_pool.add_argument("--socket", default="")
    p_pool.add_argument("--slots", type=int, default=4)
    p_pool.add_argument("--mem", type=int, default=0, help="MiB for vm pool, KiB for slice pool")
    p_pool.add_argument("--snapshot-dir", default=DEFAULT_SNAPSHOT_DIR)
    p_pool.add_argument("--low-mem", action="store_true")
    p_pool.add_argument("--cpp", action="store_true")

    args = parser.parse_args(argv)
    cmd = args.subcmd or default_cmd
    ctrl = VeriVmController(VeriVmInstallation.discover(args.build_dir))

    if cmd in ("ui", "gui"):
        from verivm.gui import launch_gui

        return launch_gui(args.build_dir)
    if cmd == "tui":
        return VeriVmTui(ctrl).run()
    if cmd == "doctor":
        ok, text = ctrl.doctor()
        print(text)
        return 0 if ok else 1
    if cmd == "vm":
        mem = args.mem_mb if (not args.cpp or args.mem_mb != 256) else 512
        req = VmRunRequest(
            workspace=args.workspace,
            command=args.command,
            tier=args.tier,
            profile="cpp" if args.cpp else "minimal",
            patch_path=args.patch,
            cpus=args.cpus,
            memory_mb=mem,
            timeout_ms=args.timeout_ms,
            snapshot_dir=args.snapshot_dir,
            pool_socket=args.vm_pool,
            low_mem=args.low_mem,
            allow_network=args.allow_network,
        )
        rep, err, rc = ctrl.run_vm(req)
        if rep is None:
            print(err, file=sys.stderr)
            return rc or 3
        print(rep.to_json() if args.json else format_report_summary(rep))
        return 0 if rep.passed else (124 if rep.timed_out else 1)
    if cmd == "slice":
        req = SliceRunRequest(
            target=args.target,
            input_text=args.input_text,
            mem_kb=args.mem_kb,
            repeat=args.repeat,
            timeout_ms=args.timeout_ms,
            pool_socket=args.pool,
            use_nano=args.nano,
        )
        rep, err, rc = ctrl.run_slice(req)
        if rep is None:
            print(err, file=sys.stderr)
            return rc or 3
        print(rep.to_json() if args.json else format_report_summary(rep))
        return 0 if rep.passed else (124 if rep.timed_out else 1)
    if cmd == "pool":
        sock = args.socket or (DEFAULT_POOL_SOCKET if args.kind == "vm" else DEFAULT_SLICE_SOCKET)
        if args.action == "status":
            st = ctrl.daemon_status(args.kind, sock)
            scnt, sbytes = ctrl.snapshot_stats(args.snapshot_dir)
            print(f"{args.kind} pool ({sock}): {'ACTIVE' if st['running'] else 'stopped'}")
            print(f"Snapshot cache ({args.snapshot_dir}): {scnt} file(s), {sbytes // (1024 * 1024)} MiB")
            return 0
        if args.action == "purge-snapshots":
            n = ctrl.purge_snapshots(args.snapshot_dir)
            print(f"Removed {n} snapshot file(s) from {args.snapshot_dir}")
            return 0
        if args.action == "start":
            mem = args.mem or (128 if args.kind == "vm" else 256)
            ok, msg = ctrl.start_daemon(
                args.kind, sock, args.slots, mem, args.snapshot_dir, args.low_mem, "cpp" if args.cpp else "minimal"
            )
            print(msg, file=sys.stdout if ok else sys.stderr)
            if not ok:
                return 1
            print("Press Ctrl+C to stop daemon...")
            try:
                while ctrl.daemon_status(args.kind, sock)["running"]:
                    time.sleep(0.5)
            except KeyboardInterrupt:
                ctrl.shutdown_all()
            return 0
        print(ctrl.stop_daemon(args.kind, sock))
        return 0

    return 2


def main_tui() -> int:
    """Entrypoint for `verivm-tui`."""
    return main_ctl(sys.argv[1:], default_cmd="tui")


def main() -> int:
    """Entrypoint for `verivm-ctl`."""
    return main_ctl(sys.argv[1:], default_cmd="tui")


if __name__ == "__main__":
    raise SystemExit(main())
