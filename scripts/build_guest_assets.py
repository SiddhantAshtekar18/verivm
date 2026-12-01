#!/usr/bin/env python3
"""Rootless builder for guest initrd.img and rootfs.ext4 images."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

DEFAULT_TOOLS = [
    "bash",
    "python3",
    "env",
    "ls",
    "cat",
    "rm",
    "mkdir",
    "cp",
    "mv",
    "head",
    "tail",
    "grep",
    "find",
    "wc",
    "sort",
    "uniq",
    "touch",
    "chmod",
    "echo",
    "printf",
    "true",
    "false",
    "sleep",
    "kill",
    "uname",
    "pwd",
    "basename",
    "dirname",
    "mktemp",
    "date",
    "stat",
    "diff",
    "sed",
    "awk",
]

PYTHON_SKIP_DIRS = {
    "test",
    "__pycache__",
    "idlelib",
    "tkinter",
    "turtledemo",
    "ensurepip",
    "site-packages",
    "venv",
}


def resolve_binary_closure(binaries: list[Path]) -> set[Path]:
    files: set[Path] = set()
    for bin_path in binaries:
        if not bin_path.exists():
            continue
        files.add(bin_path)
        files.add(bin_path.resolve())
        out = subprocess.check_output(["ldd", str(bin_path.resolve())], text=True)
        for line in out.splitlines():
            for token in line.split():
                if token.startswith("/") and os.path.exists(token):
                    p = Path(token)
                    files.add(p)
                    files.add(p.resolve())
    return files


def map_stage_rel(abs_path: Path) -> Path:
    s = str(abs_path)
    if s.startswith("/usr/lib64/"):
        return Path("usr/lib") / abs_path.relative_to("/usr/lib64")
    if s.startswith("/lib64/"):
        return Path("usr/lib") / abs_path.relative_to("/lib64")
    if s.startswith("/lib/"):
        return Path("usr/lib") / abs_path.relative_to("/lib")
    if s.startswith("/bin/"):
        return Path("usr/bin") / abs_path.relative_to("/bin")
    return abs_path.relative_to("/")


def copy_with_parent(src: Path, dst_root: Path) -> None:
    real = src.resolve()
    real_rel = map_stage_rel(real)
    real_dst = dst_root / real_rel
    real_dst.parent.mkdir(parents=True, exist_ok=True)
    if not real_dst.exists():
        shutil.copy2(real, real_dst)

    # Keep SONAME symlinks intact (e.g. libreadline.so.8 -> libreadline.so.8.x).
    src_rel = map_stage_rel(src)
    if src_rel != real_rel:
        link_dst = dst_root / src_rel
        link_dst.parent.mkdir(parents=True, exist_ok=True)
        if not link_dst.exists() and not link_dst.is_symlink():
            link_dst.symlink_to(Path("/") / real_rel)


def build_initrd(guest_agent: Path, out_path: Path) -> None:
    if not guest_agent.exists():
        raise FileNotFoundError(f"guest agent binary not found: {guest_agent}")

    with tempfile.TemporaryDirectory(prefix="verivm-initrd-") as tmp:
        root = Path(tmp)
        for d in ("dev", "proc", "sys", "tmp", "newroot"):
            (root / d).mkdir(parents=True, exist_ok=True)
        init_dst = root / "init"
        shutil.copy2(guest_agent, init_dst)
        init_dst.chmod(0o755)

        cpio = subprocess.Popen(
            ["cpio", "-o", "-H", "newc", "--quiet"],
            cwd=root,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )
        all_paths = ["."]
        for dirpath, dirnames, filenames in os.walk(root):
            rel_dir = os.path.relpath(dirpath, root)
            for name in sorted(dirnames) + sorted(filenames):
                rel = name if rel_dir == "." else os.path.join(rel_dir, name)
                all_paths.append(rel)
        cpio_input = ("\n".join(all_paths) + "\n").encode("utf-8")
        cpio_out, _ = cpio.communicate(cpio_input)
        if cpio.returncode != 0:
            raise RuntimeError("cpio failed while building initrd.img")

        gzip_out = subprocess.check_output(["gzip", "-9", "-c"], input=cpio_out)
        out_path.write_bytes(gzip_out)


def dir_size_bytes(path: Path) -> int:
    total = 0
    for root, _, files in os.walk(path):
        for name in files:
            p = Path(root) / name
            if not p.is_symlink():
                total += p.stat().st_size
    return total


def build_rootfs(out_path: Path, include_site_packages: bool = False) -> None:
    resolved_bins: list[Path] = []
    for name in DEFAULT_TOOLS:
        found = shutil.which(name)
        if found:
            resolved_bins.append(Path(found))

    closure = resolve_binary_closure(resolved_bins)

    with tempfile.TemporaryDirectory(prefix="verivm-rootfs-") as tmp:
        stage = Path(tmp)
        for d in ("usr/bin", "usr/lib", "dev", "proc", "sys", "tmp", "workspace", "etc", "root"):
            (stage / d).mkdir(parents=True, exist_ok=True)
        (stage / "tmp").chmod(0o1777)

        for link_name, target in (
            ("bin", "usr/bin"),
            ("sbin", "usr/bin"),
            ("lib", "usr/lib"),
            ("lib64", "usr/lib"),
            ("usr/sbin", "bin"),
            ("usr/lib64", "lib"),
        ):
            link = stage / link_name
            if not link.exists():
                link.symlink_to(target)

        for src in sorted(closure):
            copy_with_parent(src, stage)

        sh_link = stage / "usr/bin/sh"
        if not sh_link.exists():
            sh_link.symlink_to("bash")

        py_stdlib_src = Path(os.__file__).resolve().parent
        py_stdlib_dst = stage / py_stdlib_src.relative_to("/")
        skip_dirs = set(PYTHON_SKIP_DIRS)
        if include_site_packages:
            skip_dirs.discard("site-packages")

        for root_dir, dirs, files in os.walk(py_stdlib_src):
            dirs[:] = [d for d in dirs if d not in skip_dirs]
            rel_sub = Path(root_dir).relative_to(py_stdlib_src)
            target_dir = py_stdlib_dst / rel_sub
            target_dir.mkdir(parents=True, exist_ok=True)
            for fname in files:
                if fname.endswith(".pyc"):
                    continue
                src_file = Path(root_dir) / fname
                dst_file = target_dir / fname
                if src_file.is_symlink():
                    dst_file.symlink_to(os.readlink(src_file))
                elif src_file.is_file():
                    shutil.copy2(src_file, dst_file)

        dynload_dir = py_stdlib_dst / "lib-dynload"
        if dynload_dir.exists():
            dyn_libs = resolve_binary_closure(list(dynload_dir.glob("*.so")))
            stage_str = str(stage)
            for src in sorted(dyn_libs):
                s = str(src)
                if not s.startswith(stage_str) and "lib-dynload" not in s:
                    copy_with_parent(src, stage)

        (stage / "etc/passwd").write_text("root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/tmp:/bin/sh\n")
        (stage / "etc/group").write_text("root:x:0:\nnogroup:x:65534:\n")
        (stage / "etc/hosts").write_text("127.0.0.1 localhost\n::1 localhost\n")
        (stage / "etc/os-release").write_text('NAME="VeriVM Guest"\nID=verivm\nVERSION_ID="0.1.0"\n')

        payload_mb = max(32, int((dir_size_bytes(stage) / (1024 * 1024)) * 1.45) + 16)
        subprocess.run(
            ["mkfs.ext4", "-d", str(stage), "-L", "verivm-rootfs", "-q", "-F", str(out_path), f"{payload_mb}M"],
            check=True,
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="Build VeriVM initrd.img and rootfs.ext4")
    parser.add_argument("--out", required=True, type=Path, help="Output directory")
    parser.add_argument("--guest-agent", required=True, type=Path, help="Static verivm-guest-agent path")
    parser.add_argument("--include-site-packages", action="store_true", help="Include host Python site-packages")
    args = parser.parse_args()

    args.out.mkdir(parents=True, exist_ok=True)
    initrd_path = args.out / "initrd.img"
    rootfs_path = args.out / "rootfs.ext4"

    build_initrd(args.guest_agent, initrd_path)
    build_rootfs(rootfs_path, include_site_packages=args.include_site_packages)

    print(f"built {initrd_path} ({initrd_path.stat().st_size / (1024 * 1024):.2f} MiB)")
    print(f"built {rootfs_path} ({rootfs_path.stat().st_size / (1024 * 1024):.2f} MiB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
