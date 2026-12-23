#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

VERSION="${XMUSIC_SOURCES_VERSION:-0.1.0}"
OUT_PATH="${1:-crates/xmusic-core/assets/builtin_sources.wasm}"

echo "==> Building xmusic-sources.wasm (version=$VERSION)..."
RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=${HOME}=/build --remap-path-prefix=${ROOT_DIR}=/src" \
XMUSIC_SOURCES_VERSION="$VERSION" cargo build \
  -p xmusic-sources \
  --target wasm32-unknown-unknown \
  --profile wasm-release \
  --no-default-features \
  --features wasm-plugin

RAW_WASM="target/wasm32-unknown-unknown/wasm-release/xmusic_sources.wasm"
mkdir -p "$(dirname "$OUT_PATH")"

if command -v wasm-opt >/dev/null 2>&1; then
  echo "==> Optimizing with wasm-opt -Oz..."
  wasm-opt -Oz \
    --enable-bulk-memory \
    --enable-nontrapping-float-to-int \
    --enable-sign-ext \
    --enable-mutable-globals \
    --enable-multivalue \
    --strip-debug --strip-producers \
    "$RAW_WASM" -o "$OUT_PATH"
else
  echo "==> wasm-opt not found; copying raw wasm..."
  cp "$RAW_WASM" "$OUT_PATH"
fi

RAW_SIZE=$(wc -c < "$OUT_PATH")
GZ_SIZE=$(gzip -9 -c "$OUT_PATH" | wc -c)
echo "==> Built $OUT_PATH: ${RAW_SIZE} bytes raw, ${GZ_SIZE} bytes gzip"
