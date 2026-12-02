"""Minimal zero-dependency stdio JSON-RPC 2.0 MCP server for VeriVM."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from verivm.runner import MicroVM, MicroVMConfig


TOOLS_SPEC = [
    {
        "name": "verify_code_in_microvm",
        "description": (
            "Run build or test commands for a workspace inside an isolated Linux KVM microVM "
            "with no network access and an ephemeral workspace disk, returning a verification report."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Path to workspace directory on host"},
                "command": {"type": "string", "description": "Shell command to run inside microVM"},
                "patch": {"type": "string", "description": "Optional unified diff/patch applied only inside sandbox"},
                "timeout_ms": {"type": "integer", "description": "Execution timeout in ms", "default": 15000},
                "memory_mb": {"type": "integer", "description": "Guest memory in MiB", "default": 256},
                "cpus": {"type": "integer", "description": "Guest vCPU count", "default": 1},
            },
            "required": ["workspace", "command"],
        },
    },
    {
        "name": "verify_slice_in_kvm",
        "description": (
            "Execute a freestanding C++20 source or raw ELF/flat binary inside a sub-millisecond "
            "KVM hardware VM slice with zero guest OS kernel and zero network access."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "src_or_bin": {
                    "type": "string",
                    "description": "Path to a freestanding C++20 slice file or compiled ELF/flat binary",
                },
                "input_text": {
                    "type": "string",
                    "description": "Optional input payload mapped read-only into guest slice memory",
                    "default": "",
                },
                "timeout_ms": {"type": "integer", "description": "Slice timeout in ms", "default": 2000},
                "memory_mb": {"type": "integer", "description": "Guest slice RAM in MiB", "default": 8},
            },
            "required": ["src_or_bin"],
        },
    },
    {
        "name": "microvm_doctor",
        "description": "Check host KVM, QEMU microvm binary, guest kernel, and guest assets readiness.",
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
]


class VeriVmMcpServer:
    def __init__(self, vm: MicroVM) -> None:
        self.vm = vm

    def handle_request(self, req: dict[str, Any]) -> dict[str, Any] | None:
        method = req.get("method")
        req_id = req.get("id")
        params = req.get("params") or {}

        if method == "notifications/initialized":
            return None

        if req_id is None:
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "verivm-mcp", "version": "0.3.1"},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS_SPEC}}

        if method == "tools/call":
            name = params.get("name")
            arguments = params.get("arguments") or {}
            try:
                result = self._call_tool(name, arguments)
                return {"jsonrpc": "2.0", "id": req_id, "result": result}
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": f"tool error: {exc}"}],
                        "isError": True,
                    },
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    @staticmethod
    def _format_report_result(report: Any) -> dict[str, Any]:
        payload = report.to_markdown() + "\n### Raw JSON\n```json\n" + report.to_json() + "\n```\n"
        return {
            "content": [{"type": "text", "text": payload}],
            "isError": not report.passed,
        }

    def _call_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "microvm_doctor":
            ok, text = self.vm.doctor()
            return {
                "content": [{"type": "text", "text": text}],
                "isError": not ok,
            }

        if name == "verify_code_in_microvm":
            report = self.vm.verify(
                workspace=args["workspace"],
                command=args["command"],
                patch_text=args.get("patch"),
                timeout_ms=args.get("timeout_ms"),
                memory_mb=args.get("memory_mb"),
                cpus=args.get("cpus"),
            )
            return self._format_report_result(report)

        if name == "verify_slice_in_kvm":
            report = self.vm.verify_slice(
                src_or_bin=args["src_or_bin"],
                input_text=args.get("input_text", ""),
                timeout_ms=int(args.get("timeout_ms", 2000)),
                mem_mb=int(args.get("memory_mb", 8)),
            )
            return self._format_report_result(report)

        raise ValueError(f"Unknown tool: {name}")


def serve_stdio(vm: MicroVM) -> int:
    server = VeriVmMcpServer(vm)
    for line in sys.stdin:
        stripped = line.strip()
        if not stripped:
            continue
        try:
            req = json.loads(stripped)
        except json.JSONDecodeError as exc:
            resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue

        resp = server.handle_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Run VeriVM stdio MCP server")
    parser.add_argument("--build-dir", required=True, type=Path, help="Build dir with verivm and assets/")
    args = parser.parse_args()
    vm = MicroVM(MicroVMConfig.from_build_dir(args.build_dir))
    return serve_stdio(vm)


if __name__ == "__main__":
    raise SystemExit(main())
