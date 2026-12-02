from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "python"))

from verivm import MicroVM, MicroVMConfig  # noqa: E402


def resolve_build_dir() -> Path:
    env_dir = os.environ.get("VERIVM_BUILD_DIR")
    if env_dir:
        return Path(env_dir)
    return REPO_ROOT / "build"


class RealMicroVmIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.build_dir = resolve_build_dir()
        cls.vm = MicroVM(MicroVMConfig.from_build_dir(cls.build_dir))
        ok, diag = cls.vm.doctor()
        if not ok:
            raise RuntimeError(f"host not ready for KVM integration tests:\n{diag}")

    def test_passing_suite_and_report_parsing(self) -> None:
        report = self.vm.verify(
            workspace=REPO_ROOT / "examples" / "sample_repo",
            command="python3 -m unittest discover -s tests -v",
            timeout_ms=15000,
        )
        self.assertEqual(report.status, "PASS", report.to_markdown())
        self.assertTrue(report.passed)
        self.assertEqual(report.exit_code, 0)
        self.assertFalse(report.timed_out)
        self.assertTrue(report.isolation_proof["network_isolated"])
        self.assertTrue(report.isolation_proof["host_workspace_untouched"])
        self.assertTrue(bool(report.isolation_proof["kernel_release"]))
        self.assertEqual(report.test_summary["framework"], "python-unittest")
        self.assertEqual(report.test_summary["total"], 2)
        self.assertEqual(report.test_summary["passed"], 2)
        self.assertEqual(report.test_summary["failed"], 0)
        self.assertGreater(report.metrics["total_wall_ms"], 0)

        root = ET.fromstring(report.to_junit_xml())
        self.assertEqual(root.attrib["tests"], "2")
        self.assertEqual(root.attrib["failures"], "0")
        suite = root.find("testsuite")
        self.assertIsNotNone(suite)
        cases = suite.findall("testcase")
        self.assertEqual(len(cases), 2)

    def test_failing_code_caught_with_exact_report(self) -> None:
        with tempfile.TemporaryDirectory(prefix="verivm-fail-") as tmp:
            ws = Path(tmp)
            (ws / "buggy.py").write_text("def mul(a, b):\n    return a + b\n")
            (ws / "test_buggy.py").write_text(
                "import unittest\n"
                "from buggy import mul\n"
                "class T(unittest.TestCase):\n"
                "    def test_ok(self):\n"
                "        self.assertEqual(mul(0, 0), 0)\n"
                "    def test_broken(self):\n"
                "        self.assertEqual(mul(3, 4), 12)\n"
            )
            report = self.vm.verify(ws, "python3 -m unittest -v", timeout_ms=15000)
            self.assertEqual(report.status, "FAIL")
            self.assertFalse(report.passed)
            self.assertEqual(report.exit_code, 1)
            self.assertEqual(report.test_summary["framework"], "python-unittest")
            self.assertEqual(report.test_summary["total"], 2)
            self.assertEqual(report.test_summary["passed"], 1)
            self.assertEqual(report.test_summary["failed"], 1)

    def test_host_workspace_untouched_and_diff_captured(self) -> None:
        with tempfile.TemporaryDirectory(prefix="verivm-diff-") as tmp:
            ws = Path(tmp)
            keep_file = ws / "keep.txt"
            mod_file = ws / "calc.py"
            del_file = ws / "to_delete.txt"
            keep_file.write_text("unchanged\n")
            mod_file.write_text("VALUE = 1\n")
            del_file.write_text("bye\n")

            cmd = (
                "python3 -c \""
                "from pathlib import Path; "
                "Path('created.txt').write_text('new'); "
                "Path('calc.py').write_text('VALUE = 999\\n'); "
                "Path('to_delete.txt').unlink()"
                "\""
            )
            report = self.vm.verify(ws, cmd, timeout_ms=15000)
            self.assertEqual(report.status, "PASS", report.to_markdown())
            self.assertEqual(report.workspace_diff["added"], ["created.txt"])
            self.assertEqual(report.workspace_diff["modified"], ["calc.py"])
            self.assertEqual(report.workspace_diff["deleted"], ["to_delete.txt"])

            self.assertFalse((ws / "created.txt").exists())
            self.assertEqual(mod_file.read_text(), "VALUE = 1\n")
            self.assertTrue(del_file.exists())
            self.assertEqual(keep_file.read_text(), "unchanged\n")

    def test_network_and_host_filesystem_isolation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="verivm-iso-") as tmp:
            ws = Path(tmp)
            (ws / "probe.py").write_text(
                "import os, socket\n"
                "assert os.geteuid() == 65534, f'expected non-root uid 65534, got {os.geteuid()}'\n"
                "os_rel = open('/etc/os-release').read()\n"
                "assert 'ID=verivm' in os_rel, os_rel\n"
                "assert not os.path.exists('/home/sid'), 'host home leaked'\n"
                "net_blocked = False\n"
                "try:\n"
                "    s = socket.create_connection(('1.1.1.1', 80), timeout=1)\n"
                "    s.close()\n"
                "except OSError:\n"
                "    net_blocked = True\n"
                "assert net_blocked, 'network was reachable'\n"
                "print('ISOLATION_VERIFIED')\n"
            )
            report = self.vm.verify(ws, "python3 probe.py", timeout_ms=15000)
            self.assertEqual(report.status, "PASS", report.to_markdown())
            self.assertIn("ISOLATION_VERIFIED", report.stdout)
            self.assertTrue(report.isolation_proof["guest_non_root"])
            self.assertGreater(report.metrics["host_vmm_max_rss_kb"], 0)
            self.assertGreater(report.metrics["vm_boot_wall_ms"], 0)

    def test_infinite_loop_timeout_killed_cleanly(self) -> None:
        with tempfile.TemporaryDirectory(prefix="verivm-timeout-") as tmp:
            ws = Path(tmp)
            report = self.vm.verify(ws, "python3 -c 'while True: pass'", timeout_ms=1000)
            self.assertEqual(report.status, "TIMEOUT", report.to_markdown())
            self.assertTrue(report.timed_out)
            self.assertEqual(report.exit_code, 124)

    def test_mcp_server_end_to_end(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT / "python")
        proc = subprocess.Popen(
            [sys.executable, "-m", "verivm.mcp_server", "--build-dir", str(self.build_dir)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        assert proc.stdin is not None and proc.stdout is not None
        try:
            requests = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "verify_code_in_microvm",
                        "arguments": {
                            "workspace": str(REPO_ROOT / "examples" / "sample_repo"),
                            "command": "python3 -m unittest discover -s tests -v",
                        },
                    },
                },
            ]
            for req in requests:
                proc.stdin.write(json.dumps(req) + "\n")
            proc.stdin.flush()
            proc.stdin.close()

            lines = [json.loads(line) for line in proc.stdout if line.strip()]
            self.assertEqual(len(lines), 3)
            self.assertEqual(lines[0]["id"], 1)
            self.assertEqual(lines[0]["result"]["serverInfo"]["name"], "verivm-mcp")

            tool_names = [t["name"] for t in lines[1]["result"]["tools"]]
            self.assertIn("verify_code_in_microvm", tool_names)
            self.assertIn("microvm_doctor", tool_names)

            call_res = lines[2]["result"]
            self.assertFalse(call_res["isError"], call_res)
            self.assertIn("# VeriVM Verification Report: `PASS`", call_res["content"][0]["text"])
        finally:
            if proc.stdout is not None:
                proc.stdout.close()
            if proc.stderr is not None:
                proc.stderr.close()
            proc.wait(timeout=20)
            self.assertEqual(proc.returncode, 0)

    def test_patch_mode_verifies_fix_without_mutating_host(self) -> None:
        with tempfile.TemporaryDirectory(prefix="verivm-patch-") as tmp:
            ws = Path(tmp)
            buggy_src = "def add(a, b):\n    return a - b\n"
            (ws / "calc.py").write_text(buggy_src)
            (ws / "test_calc.py").write_text(
                "import unittest\n"
                "from calc import add\n"
                "class T(unittest.TestCase):\n"
                "    def test_add(self):\n"
                "        self.assertEqual(add(2, 3), 5)\n"
            )

            # Without the patch, tests fail inside microVM.
            base_report = self.vm.verify(ws, "python3 -m unittest -v", timeout_ms=15000)
            self.assertEqual(base_report.status, "FAIL")

            # Applying an AI-generated patch tests the fix inside microVM while leaving host buggy.
            fix_patch = (
                "--- a/calc.py\n"
                "+++ b/calc.py\n"
                "@@ -1,2 +1,2 @@\n"
                " def add(a, b):\n"
                "-    return a - b\n"
                "+    return a + b\n"
            )
            patched_report = self.vm.verify(
                ws,
                "python3 -m unittest -v",
                patch_text=fix_patch,
                timeout_ms=15000,
            )
            self.assertEqual(patched_report.status, "PASS", patched_report.to_markdown())
            self.assertEqual((ws / "calc.py").read_text(), buggy_src)

    def test_cpp_guest_profile_compiles_and_runs_ctest(self) -> None:
        cpp_assets = self.build_dir / "assets-cpp"
        if not (cpp_assets / "rootfs.ext4").exists():
            self.skipTest("assets-cpp/rootfs.ext4 not built")
        cpp_cfg = MicroVMConfig(
            verivm_bin=self.build_dir / "verivm",
            initrd_path=cpp_assets / "initrd.img",
            rootfs_path=cpp_assets / "rootfs.ext4",
            memory_mb=512,
            timeout_ms=25000,
        )
        cpp_vm = MicroVM(cpp_cfg)
        report = cpp_vm.verify(
            REPO_ROOT / "examples" / "cpp_sample",
            "cmake -B /tmp/b -G Ninja && cmake --build /tmp/b && ctest --test-dir /tmp/b --output-on-failure",
        )
        self.assertEqual(report.status, "PASS", report.to_markdown())
        self.assertEqual(report.test_summary["framework"], "ctest")
        self.assertEqual(report.test_summary["total"], 2)
        self.assertEqual(report.test_summary["passed"], 2)
        root = ET.fromstring(report.to_junit_xml())
        self.assertEqual(root.attrib["tests"], "2")
        self.assertEqual(len(root.find("testsuite").findall("testcase")), 2)

    def test_hardware_kvm_slice_sub_50ms(self) -> None:
        report = self.vm.verify_slice(
            REPO_ROOT / "examples" / "slice_sample" / "math_slice.cpp",
            input_text="ABC",
        )
        self.assertEqual(report.status, "PASS", report.to_markdown())
        self.assertEqual(report.exit_code, 0)
        self.assertIn("input_sum=198", report.stdout)
        self.assertIn("ALL_SLICE_TESTS_PASSED", report.stdout)
        self.assertEqual(report.isolation_proof["backend"], "kvm-hardware-slice")
        self.assertGreater(report.slice_metrics["kvm_exits"], 0)
        self.assertGreater(report.slice_metrics["total_us"], 0)
        self.assertLess(report.slice_metrics["total_us"], 50000)

        from verivm.mcp_server import VeriVmMcpServer

        srv = VeriVmMcpServer(self.vm)
        tools_resp = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        tool_names = [t["name"] for t in tools_resp["result"]["tools"]]
        self.assertIn("verify_slice_in_kvm", tool_names)

        call_resp = srv.handle_request({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "verify_slice_in_kvm",
                "arguments": {
                    "src_or_bin": str(REPO_ROOT / "examples" / "slice_sample" / "math_slice.cpp"),
                    "input_text": "XYZ",
                },
            },
        })
        self.assertFalse(call_resp["result"]["isError"], call_resp)
        self.assertIn("input_sum=267", call_resp["result"]["content"][0]["text"])

    def test_nano_floor_128kib_and_warm_batch(self) -> None:
        report = self.vm.verify_slice(
            REPO_ROOT / "examples" / "slice_sample" / "math_slice.cpp",
            input_text="ABC",
            mem_kb=128,
            repeat=10,
        )
        self.assertEqual(report.status, "PASS", report.to_markdown())
        self.assertEqual(report.slice_metrics["guest_mem_bytes"], 128 * 1024)
        self.assertEqual(report.slice_metrics["repeat_runs"], 10)
        self.assertLess(report.slice_metrics["warm_median_us"], 5000)

        nano_bin = self.build_dir / "verivm-nano"
        if not nano_bin.exists():
            self.skipTest("verivm-nano binary not built")
        with tempfile.TemporaryDirectory(prefix="verivm-nano-") as tmp:
            flat = Path(tmp) / "ok.bin"
            # mov al, 'O'; out 0xE9, al; mov al, 'K'; out 0xE9, al; xor eax, eax; ret
            flat.write_bytes(b"\xB0\x4F\xE6\xE9\xB0\x4B\xE6\xE9\x31\xC0\xC3")
            proc = subprocess.run(
                [str(nano_bin), "--bin", str(flat), "--mem-kb", "128", "--repeat", "20"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout, "OK")
            self.assertIn("mem_kb=128", proc.stderr)

    def test_slice_pool_daemon_sub_ms_and_cross_payload_isolation(self) -> None:
        import time

        sliced_bin = self.build_dir / "verivm-sliced"
        if not sliced_bin.exists():
            self.skipTest("verivm-sliced binary not built")
        with tempfile.TemporaryDirectory(prefix="verivm-sliced-test-") as tmp:
            td = Path(tmp)
            sock = td / "slice.sock"
            mut_bin = td / "mut.bin"
            # Reads dword at 0x14000, increments it, stores back, returns old+1 (must ALWAYS be 1 across resets).
            mut_bin.write_bytes(b"\xBB\x00\x40\x01\x00\x8B\x03\xFF\xC0\x89\x03\xC3")

            srv = subprocess.Popen(
                [str(sliced_bin), "--socket", str(sock), "--slots", "2", "--mem-kb", "256"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                deadline = time.monotonic() + 3.0
                while not sock.exists() and time.monotonic() < deadline:
                    time.sleep(0.005)
                self.assertTrue(sock.exists(), "verivm-sliced failed creating socket")

                # 1. Run compiled C++ math_slice via pool
                r1 = self.vm.verify_slice(
                    REPO_ROOT / "examples" / "slice_sample" / "math_slice.cpp",
                    input_text="ABC",
                    pool_socket=sock,
                )
                self.assertEqual(r1.status, "PASS", r1.to_markdown())
                self.assertIn("input_sum=198", r1.stdout)
                self.assertLess(r1.slice_metrics["total_us"], 10000)

                # 2. Swap to a different binary that mutates 0x14000 twice; dirty state must reset every run.
                r2 = self.vm.verify_slice(mut_bin, is_binary=True, pool_socket=sock)
                self.assertEqual(r2.exit_code, 1)
                r3 = self.vm.verify_slice(mut_bin, is_binary=True, pool_socket=sock)
                self.assertEqual(r3.exit_code, 1)
                self.assertLess(r3.slice_metrics["exec_us"], 1000)
            finally:
                srv.terminate()
                srv.wait(timeout=5)

    def test_cow_snapshot_restore_and_isolation(self) -> None:
        ws = REPO_ROOT / "examples" / "sample_repo"
        with tempfile.TemporaryDirectory(prefix="verivm-snap-") as tmp:
            # First run builds immutable CoW template (vmstate + base RAM file).
            r1 = self.vm.verify(
                workspace=ws,
                command="python3 -m unittest discover -s tests -v",
                memory_mb=128,
                snapshot_dir=tmp,
            )
            self.assertEqual(r1.status, "PASS", r1.to_markdown())
            self.assertTrue(r1.isolation_proof["guest_non_root"])
            self.assertTrue(r1.isolation_proof["network_isolated"])
            self.assertTrue(r1.isolation_proof["host_workspace_untouched"])

            # Subsequent CoW clones must restore fast, reseed urandom uniquely, and enforce UID 65534.
            rand_cmd = (
                "python3 -c 'import os; print(\"UID\", os.getuid()); "
                "print(\"RAND\", os.urandom(16).hex())' && "
                "python3 -m unittest discover -s tests -v"
            )
            r2 = self.vm.verify(workspace=ws, command=rand_cmd, memory_mb=128, snapshot_dir=tmp)
            r3 = self.vm.verify(workspace=ws, command=rand_cmd, memory_mb=128, snapshot_dir=tmp)
            for r in (r2, r3):
                self.assertEqual(r.status, "PASS", r.to_markdown())
                self.assertIn("UID 65534", r.stdout)
                self.assertLess(r.metrics["vm_boot_wall_ms"], 250)
            rand2 = [ln for ln in r2.stdout.splitlines() if ln.startswith("RAND ")][0]
            rand3 = [ln for ln in r3.stdout.splitlines() if ln.startswith("RAND ")][0]
            self.assertNotEqual(rand2, rand3)

            # Applying a breaking patch inside one CoW clone must isolate cleanly from the host and template.
            bad_patch = (
                "--- a/calc.py\n"
                "+++ b/calc.py\n"
                "@@ -1,3 +1,3 @@\n"
                " def add(a: int, b: int) -> int:\n"
                "-    return a + b\n"
                "+    return a - b\n"
                " \n"
            )
            r4 = self.vm.verify(
                workspace=ws,
                command="python3 -m unittest discover -s tests -v",
                patch_text=bad_patch,
                memory_mb=128,
                snapshot_dir=tmp,
            )
            self.assertEqual(r4.status, "FAIL")
            self.assertTrue(r4.isolation_proof["host_workspace_untouched"])

    def test_warm_qemu_pool_dispatch_and_single_use(self) -> None:
        pool_bin = self.build_dir / "verivm-pool"
        if not pool_bin.exists():
            self.skipTest("verivm-pool binary not built")
        ws = REPO_ROOT / "examples" / "sample_repo"
        with tempfile.TemporaryDirectory(prefix="verivm-qpool-") as tmp:
            sock = Path(tmp) / "vm.sock"
            snap_dir = Path(tmp) / "snaps"
            srv = subprocess.Popen(
                [
                    str(pool_bin),
                    "--socket",
                    str(sock),
                    "--slots",
                    "2",
                    "--mem-mb",
                    "128",
                    "--snapshot-dir",
                    str(snap_dir),
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                text=True,
            )
            try:
                deadline = time.monotonic() + 15.0
                while not sock.exists():
                    if time.monotonic() >= deadline or srv.poll() is not None:
                        self.fail("verivm-pool did not create socket in time")
                    time.sleep(0.05)

                r1 = self.vm.verify(
                    workspace=ws,
                    command="python3 -m unittest discover -s tests -v",
                    memory_mb=128,
                    vm_pool_socket=sock,
                )
                self.assertEqual(r1.status, "PASS", r1.to_markdown())
                self.assertEqual(r1.metrics["vm_boot_wall_ms"], 0)
                self.assertTrue(r1.isolation_proof["guest_non_root"])

                # Leave guest-side filesystem artifacts in slot A; next job gets a fresh single-use slot.
                r2 = self.vm.verify(
                    workspace=ws,
                    command="touch /tmp/pool_marker && echo '# dirty' >> calc.py",
                    memory_mb=128,
                    vm_pool_socket=sock,
                )
                self.assertEqual(r2.status, "PASS", r2.to_markdown())
                self.assertIn("calc.py", r2.workspace_diff["modified"])

                # Verify single-use isolation (no leaked /tmp/pool_marker or mutated workspace) and fast dispatch.
                time.sleep(0.25)
                r3 = self.vm.verify(
                    workspace=ws,
                    command="test ! -e /tmp/pool_marker && true",
                    memory_mb=128,
                    vm_pool_socket=sock,
                )
                self.assertEqual(r3.status, "PASS", r3.stderr)
                self.assertLess(r3.metrics["total_wall_ms"], 60)

                r4 = self.vm.verify(
                    workspace=ws,
                    command="python3 -m unittest discover -s tests -v",
                    memory_mb=128,
                    vm_pool_socket=sock,
                )
                self.assertEqual(r4.status, "PASS", r4.to_markdown())
            finally:
                srv.terminate()
                srv.wait(timeout=5)

    def test_ctl_cli_and_tui_smoke(self) -> None:
        from verivm.ctl import VeriVmController, VeriVmInstallation, VeriVmTui, main_ctl

        install = VeriVmInstallation.discover(self.build_dir)
        ctrl = VeriVmController(install)
        ok, doc = ctrl.doctor()
        self.assertTrue(ok, doc)
        self.assertIn("0.3.1", doc)

        tui = VeriVmTui(ctrl)
        self.assertEqual(len(tui.TABS), 4)

        rc_slice = main_ctl(
            [
                "--build-dir",
                str(self.build_dir),
                "slice",
                str(REPO_ROOT / "examples" / "slice_sample" / "math_slice.cpp"),
                "ABC",
                "--mem-kb",
                "128",
            ]
        )
        self.assertEqual(rc_slice, 0)

        rc_vm = main_ctl(
            [
                "--build-dir",
                str(self.build_dir),
                "vm",
                str(REPO_ROOT / "examples" / "sample_repo"),
                "python3 -m unittest discover -s tests -v",
                "--mem-mb",
                "128",
            ]
        )
        self.assertEqual(rc_vm, 0)

        import verivm.gui as gui_mod

        self.assertTrue(callable(gui_mod.launch_gui))


if __name__ == "__main__":
    unittest.main()
