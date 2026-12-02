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

CPP_TOOLS = [
    "gcc",
    "g++",
    "cc",
    "c++",
    "as",
    "ld",
    "ld.bfd",
    "ar",
    "nm",
    "ranlib",
    "strip",
    "objcopy",
    "make",
    "ninja",
    "cmake",
    "ctest",
]

CPP_INCLUDE_DIRS = [
    "c++",
    "linux",
    "asm",
    "asm-generic",
    "sys",
    "bits",
    "gnu",
    "arpa",
    "netinet",
    "net",
    "rpc",
    "scsi",
    "x86_64-linux-gnu",
    "aarch64-linux-gnu",
    "gtest",
    "gmock",
    "nlohmann",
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
        try:
            out = subprocess.check_output(["ldd", str(bin_path.resolve())], text=True, stderr=subprocess.DEVNULL)
        except subprocess.CalledProcessError:
            continue
        for line in out.splitlines():
            for token in line.split():
                if token.startswith("/") and os.path.exists(token):
                    p = Path(token)
                    files.add(p)
                    files.add(p.resolve())
    return files


def copy_tree_filtered(src_dir: Path, dst_dir: Path) -> None:
    if not src_dir.exists():
        return
    for root_dir, _, files in os.walk(src_dir):
        rel_sub = Path(root_dir).relative_to(src_dir)
        target_dir = dst_dir / rel_sub
        target_dir.mkdir(parents=True, exist_ok=True)
        for fname in files:
            src_file = Path(root_dir) / fname
            dst_file = target_dir / fname
            if src_file.is_symlink():
                if not dst_file.exists() and not dst_file.is_symlink():
                    dst_file.symlink_to(os.readlink(src_file))
            elif src_file.is_file() and not dst_file.exists():
                shutil.copy2(src_file, dst_file)


def populate_cpp_toolchain(stage: Path) -> None:
    if not shutil.which("g++"):
        raise RuntimeError("g++ is required to build --profile cpp guest rootfs")

    # 1. Core C/C++/POSIX/Linux headers without unrelated desktop SDK headers.
    inc_src = Path("/usr/include")
    inc_dst = stage / "usr/include"
    inc_dst.mkdir(parents=True, exist_ok=True)
    for entry in inc_src.iterdir():
        if entry.is_file():
            copy_with_parent(entry, stage)
    for sub in CPP_INCLUDE_DIRS:
        copy_tree_filtered(inc_src / sub, inc_dst / sub)

    # 2. GCC internal compiler binaries, crt objects, and static/runtime archives.
    cc1plus_out = subprocess.check_output(["g++", "-print-file-name=cc1plus"], text=True).strip()
    if cc1plus_out and Path(cc1plus_out).exists():
        gcc_dir = Path(cc1plus_out).parent
        exec_bins: list[Path] = []
        for item in gcc_dir.iterdir():
            if item.name in ("lto1", "g++-mapper-server"):
                continue
            if item.is_dir():
                copy_tree_filtered(item, stage / map_stage_rel(item))
            elif item.is_file():
                copy_with_parent(item, stage)
                if os.access(item, os.X_OK):
                    exec_bins.append(item)
        for dep in sorted(resolve_binary_closure(exec_bins)):
            copy_with_parent(dep, stage)

    # 3. C runtime startup objects and shared/script libraries (libc.so, libm.so, libstdc++.so, gtest).
    crt1_out = subprocess.check_output(["g++", "-print-file-name=crt1.o"], text=True).strip()
    if crt1_out and Path(crt1_out).exists():
        lib_dir = Path(crt1_out).parent
        for prefix in (
            "crt",
            "Scrt",
            "rcrt",
            "Mcrt",
            "gcrt",
            "libc.so",
            "libc_nonshared.a",
            "libm.so",
            "libm-",
            "libmvec",
            "libpthread",
            "libdl",
            "librt",
            "libstdc++",
            "libgcc_s",
            "libgtest",
            "libgmock",
        ):
            for match in lib_dir.glob(f"{prefix}*"):
                if match.is_file():
                    copy_with_parent(match, stage)

    # 4. CMake modules and GTest/nlohmann CMake configs if installed.
    for cmake_share in Path("/usr/share").glob("cmake*"):
        if cmake_share.is_dir():
            copy_tree_filtered(cmake_share, stage / cmake_share.relative_to("/"))
    for pkg_cfg in ("/usr/lib/cmake/GTest", "/usr/share/cmake/nlohmann_json"):
        p = Path(pkg_cfg)
        if p.exists():
            copy_tree_filtered(p, stage / p.relative_to("/"))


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
        strip_bin = shutil.which("strip")
        if strip_bin:
            subprocess.run([strip_bin, "--strip-all", str(init_dst)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)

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


def build_rootfs(out_path: Path, profile: str = "minimal", include_site_packages: bool = False) -> None:
    tools = list(DEFAULT_TOOLS)
    if profile == "cpp":
        tools.extend(CPP_TOOLS)

    resolved_bins: list[Path] = []
    for name in tools:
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

        # Precompile Python stdlib bytecode so guest Python invocations skip cold .py parsing.
        import compileall
        compileall.compile_dir(str(py_stdlib_dst), quiet=2, optimize=0, workers=0)

        if profile == "cpp":
            populate_cpp_toolchain(stage)

        (stage / "etc/passwd").write_text("root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/tmp:/bin/sh\n")
        (stage / "etc/group").write_text("root:x:0:\nnogroup:x:65534:\n")
        (stage / "etc/hosts").write_text("127.0.0.1 localhost\n::1 localhost\n")
        (stage / "etc/os-release").write_text(f'NAME="VeriVM Guest"\nID=verivm\nVERSION_ID="0.3.1"\nPROFILE={profile}\n')

        strip_bin = shutil.which("strip")
        if strip_bin:
            elf_paths = [
                p for p in (stage / "usr").rglob("*")
                if p.is_file() and not p.is_symlink() and (p.suffix == ".so" or ".so." in p.name or p.parent.name == "bin")
            ]
            if elf_paths:
                subprocess.run([strip_bin, "--strip-unneeded", *map(str, elf_paths)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)

        payload_mb = max(24, int((dir_size_bytes(stage) / (1024 * 1024)) * 1.22) + 8)
        subprocess.run(
            ["mkfs.ext4", "-O", "^has_journal", "-m", "0", "-d", str(stage), "-L", "verivm-rootfs", "-q", "-F", str(out_path), f"{payload_mb}M"],
            check=True,
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="Build VeriVM initrd.img and rootfs.ext4")
    parser.add_argument("--out", required=True, type=Path, help="Output directory")
    parser.add_argument("--guest-agent", required=True, type=Path, help="Static verivm-guest-agent path")
    parser.add_argument("--profile", choices=["minimal", "cpp"], default="minimal", help="Guest toolchain profile")
    parser.add_argument("--include-site-packages", action="store_true", help="Include host Python site-packages")
    args = parser.parse_args()

    args.out.mkdir(parents=True, exist_ok=True)
    initrd_path = args.out / "initrd.img"
    rootfs_path = args.out / "rootfs.ext4"

    build_initrd(args.guest_agent, initrd_path)
    build_rootfs(rootfs_path, profile=args.profile, include_site_packages=args.include_site_packages)

    print(f"built {initrd_path} ({initrd_path.stat().st_size / (1024 * 1024):.2f} MiB)")
    print(f"built {rootfs_path} ({rootfs_path.stat().st_size / (1024 * 1024):.2f} MiB, profile={args.profile})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
