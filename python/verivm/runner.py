from __future__ import annotations

import json
import os
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


def detect_host_kernel() -> str:
    release = os.uname().release
    candidate = Path("/usr/lib/modules") / release / "vmlinuz"
    if candidate.exists():
        return str(candidate)
    mod_root = Path("/usr/lib/modules")
    if mod_root.exists():
        for entry in sorted(mod_root.iterdir()):
            kern = entry / "vmlinuz"
            if kern.exists():
                return str(kern)
    raise FileNotFoundError("could not locate a guest vmlinuz under /usr/lib/modules")


@dataclass
class MicroVMConfig:
    verivm_bin: Path
    initrd_path: Path
    rootfs_path: Path
    kernel_path: Path | None = None
    cpus: int = 1
    memory_mb: int = 256
    workspace_mb: int = 16
    timeout_ms: int = 15000
    boot_timeout_ms: int = 10000
    max_procs: int = 128
    max_output_kb: int = 1024
    allow_network: bool = False

    def __post_init__(self) -> None:
        self.verivm_bin = Path(self.verivm_bin)
        self.initrd_path = Path(self.initrd_path)
        self.rootfs_path = Path(self.rootfs_path)
        if self.kernel_path is None:
            self.kernel_path = Path(detect_host_kernel())
        else:
            self.kernel_path = Path(self.kernel_path)

    @classmethod
    def from_build_dir(cls, build_dir: str | Path) -> "MicroVMConfig":
        bdir = Path(build_dir)
        return cls(
            verivm_bin=bdir / "verivm",
            initrd_path=bdir / "assets" / "initrd.img",
            rootfs_path=bdir / "assets" / "rootfs.ext4",
        )


@dataclass
class VerificationReport:
    raw: dict[str, Any]
    markdown: str
    junit_xml: str = ""

    @property
    def status(self) -> str:
        return str(self.raw.get("status", "VM_ERROR"))

    @property
    def passed(self) -> bool:
        return self.status == "PASS"

    @property
    def exit_code(self) -> int:
        return int(self.raw.get("execution", {}).get("exit_code", -1))

    @property
    def timed_out(self) -> bool:
        return bool(self.raw.get("execution", {}).get("timed_out", False))

    @property
    def stdout(self) -> str:
        return str(self.raw.get("execution", {}).get("stdout", ""))

    @property
    def stderr(self) -> str:
        return str(self.raw.get("execution", {}).get("stderr", ""))

    @property
    def metrics(self) -> dict[str, Any]:
        return dict(self.raw.get("metrics", {}))

    @property
    def workspace_diff(self) -> dict[str, list[str]]:
        return dict(self.raw.get("workspace_diff", {}))

    @property
    def test_summary(self) -> dict[str, Any]:
        return dict(self.raw.get("test_summary", {}))

    @property
    def isolation_proof(self) -> dict[str, Any]:
        return dict(self.raw.get("isolation_proof", {}))

    @property
    def slice_metrics(self) -> dict[str, Any]:
        return dict(self.raw.get("slice_metrics", {}))

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.raw, indent=indent)

    def to_markdown(self) -> str:
        return self.markdown

    def to_junit_xml(self) -> str:
        return self.junit_xml


@dataclass
class MicroVM:
    config: MicroVMConfig
    default_env: dict[str, str] = field(default_factory=dict)

    def doctor(self) -> tuple[bool, str]:
        proc = subprocess.run(
            [str(self.config.verivm_bin), "doctor"],
            capture_output=True,
            text=True,
            check=False,
        )
        return proc.returncode == 0, proc.stdout + proc.stderr

    def _run_report_cmd(self, cmd_base: list[str]) -> VerificationReport:
        with tempfile.TemporaryDirectory(prefix="verivm-py-") as tmp:
            rep_json = Path(tmp) / "report.json"
            rep_md = Path(tmp) / "report.md"
            rep_junit = Path(tmp) / "report.xml"
            cmd = [
                *cmd_base,
                "--report-json",
                str(rep_json),
                "--report-md",
                str(rep_md),
                "--report-junit",
                str(rep_junit),
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
            if not rep_json.exists():
                raise RuntimeError(
                    f"verivm failed before writing report (rc={proc.returncode}): {proc.stderr.strip()}"
                )
            raw = json.loads(rep_json.read_text(encoding="utf-8"))
            md = rep_md.read_text(encoding="utf-8") if rep_md.exists() else ""
            junit = rep_junit.read_text(encoding="utf-8") if rep_junit.exists() else ""
            return VerificationReport(raw=raw, markdown=md, junit_xml=junit)

    def verify_slice(
        self,
        src_or_bin: str | Path,
        *,
        input_text: str = "",
        mem_mb: int = 8,
        mem_kb: int | None = None,
        timeout_ms: int = 2000,
        repeat: int = 1,
        is_binary: bool | None = None,
        pool_socket: str | Path | None = None,
    ) -> VerificationReport:
        target = Path(src_or_bin).resolve()
        if is_binary is None:
            is_binary = target.suffix in {".bin", ".elf"}
            if not is_binary and target.is_file():
                with target.open("rb") as fh:
                    is_binary = fh.read(4) == b"\x7fELF"
        flag = "--bin" if is_binary else "--src"
        cmd = [
            str(self.config.verivm_bin),
            "slice",
            flag,
            str(target),
            "--input",
            input_text,
            "--mem-mb",
            str(mem_mb),
            "--timeout-ms",
            str(timeout_ms),
            "--max-output-kb",
            str(self.config.max_output_kb),
        ]
        if mem_kb is not None:
            cmd.extend(["--mem-kb", str(mem_kb)])
        if repeat > 1:
            cmd.extend(["--repeat", str(repeat)])
        if pool_socket is not None:
            cmd.extend(["--pool", str(pool_socket)])
        return self._run_report_cmd(cmd)

    def verify(
        self,
        workspace: str | Path,
        command: str,
        *,
        patch_path: str | Path | None = None,
        patch_text: str | None = None,
        env: dict[str, str] | None = None,
        timeout_ms: int | None = None,
        cpus: int | None = None,
        memory_mb: int | None = None,
        allow_network: bool | None = None,
        snapshot_dir: str | Path | None = None,
        vm_pool_socket: str | Path | None = None,
        low_mem: bool = False,
    ) -> VerificationReport:
        if patch_path is not None and patch_text is not None:
            raise ValueError("pass either patch_path or patch_text, not both")

        ws_path = Path(workspace).resolve()
        merged_env = dict(self.default_env)
        if env:
            merged_env.update(env)

        with tempfile.TemporaryDirectory(prefix="verivm-py-patch-") as tmp:
            effective_patch: Path | None = Path(patch_path).resolve() if patch_path is not None else None
            if patch_text is not None:
                effective_patch = Path(tmp) / "changes.patch"
                effective_patch.write_text(patch_text, encoding="utf-8")

            cmd = [
                str(self.config.verivm_bin),
                "run",
                "--workspace",
                str(ws_path),
                "--cmd",
                command,
                "--kernel",
                str(self.config.kernel_path),
                "--initrd",
                str(self.config.initrd_path),
                "--rootfs",
                str(self.config.rootfs_path),
                "--cpus",
                str(cpus if cpus is not None else self.config.cpus),
                "--mem-mb",
                str(memory_mb if memory_mb is not None else self.config.memory_mb),
                "--workspace-mb",
                str(self.config.workspace_mb),
                "--timeout-ms",
                str(timeout_ms if timeout_ms is not None else self.config.timeout_ms),
                "--boot-timeout-ms",
                str(self.config.boot_timeout_ms),
                "--max-procs",
                str(self.config.max_procs),
                "--max-output-kb",
                str(self.config.max_output_kb),
            ]
            if effective_patch is not None:
                cmd.extend(["--patch", str(effective_patch)])
            if allow_network if allow_network is not None else self.config.allow_network:
                cmd.append("--allow-network")
            if low_mem:
                cmd.append("--low-mem")
            if snapshot_dir is not None:
                cmd.extend(["--snapshot-dir", str(snapshot_dir)])
            if vm_pool_socket is not None:
                cmd.extend(["--vm-pool", str(vm_pool_socket)])
            for k, v in merged_env.items():
                cmd.extend(["--env", f"{k}={v}"])
            return self._run_report_cmd(cmd)
