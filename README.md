# verivm

Lightweight KVM microVM test runner in C++20 and Python for verifying code changes inside an isolated guest kernel.

Work in progress: building out the core runtime step by step on Linux (`/dev/kvm` + QEMU `microvm`).

## Build

```bash
cmake -B build -G Ninja
cmake --build build
./build/verivm doctor
```
