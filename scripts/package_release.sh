#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${1:-$(git -C "$ROOT_DIR" describe --tags --abbrev=0 2>/dev/null || echo "v0.1.0")}"
ARCH="$(uname -m)"
OUT_DIR="${2:-$ROOT_DIR/dist}"
PKG_NAME="verivm-${VERSION}-linux-${ARCH}"
BUILD_DIR="$OUT_DIR/build-release"
STAGE_DIR="$OUT_DIR/$PKG_NAME"

rm -rf "$BUILD_DIR" "$STAGE_DIR"
mkdir -p "$OUT_DIR"

cmake -S "$ROOT_DIR" -B "$BUILD_DIR" -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DVERIVM_STATIC=ON
cmake --build "$BUILD_DIR"
ctest --test-dir "$BUILD_DIR" --output-on-failure

cmake --install "$BUILD_DIR" --prefix "$STAGE_DIR"
strip "$STAGE_DIR/bin/verivm" "$STAGE_DIR/bin/verivm-guest-agent" "$STAGE_DIR/bin/verivm-nano" "$STAGE_DIR/bin/verivm-sliced" "$STAGE_DIR/bin/verivm-pool"

tar -C "$OUT_DIR" -czf "$OUT_DIR/${PKG_NAME}.tar.gz" "$PKG_NAME"
(cd "$OUT_DIR" && sha256sum "${PKG_NAME}.tar.gz" > SHA256SUMS.txt)

rm -rf "$BUILD_DIR"
echo "Packaged: $OUT_DIR/${PKG_NAME}.tar.gz"
cat "$OUT_DIR/SHA256SUMS.txt"
