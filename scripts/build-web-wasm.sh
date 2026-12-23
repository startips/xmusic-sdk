#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

VERSION="${XMUSIC_SDK_VERSION:-0.1.0}"
OUT_DIR="${OUT_DIR:-$ROOT_DIR/dist/web}"

export PATH="$HOME/.cargo/bin:$PATH"

echo "==> Building xmusic-wasm-web (version=$VERSION)..."
cargo build -p xmusic-wasm-web --target wasm32-unknown-unknown --profile wasm-release

mkdir -p "$OUT_DIR"
if command -v wasm-bindgen >/dev/null 2>&1; then
  wasm-bindgen \
    --target web \
    --out-dir "$OUT_DIR" \
    target/wasm32-unknown-unknown/wasm-release/xmusic_wasm_web.wasm
  if command -v wasm-opt >/dev/null 2>&1; then
    wasm-opt -Oz \
      --enable-bulk-memory \
      --enable-nontrapping-float-to-int \
      --enable-sign-ext \
      --enable-mutable-globals \
      --enable-multivalue \
      "$OUT_DIR/xmusic_wasm_web_bg.wasm" -o "$OUT_DIR/xmusic_wasm_web_bg.wasm"
  fi
else
  echo "==> wasm-bindgen CLI not installed; copying raw wasm32 artifact..."
  cp target/wasm32-unknown-unknown/wasm-release/xmusic_wasm_web.wasm "$OUT_DIR/"
fi

cat > "$OUT_DIR/package.json" <<EOF
{
  "name": "@startips/xmusic-sdk-web",
  "version": "${VERSION}",
  "description": "Cross-platform Xmusic Music Source SDK compiled to WebAssembly for browsers",
  "license": "Apache-2.0",
  "type": "module",
  "main": "xmusic_wasm_web.js",
  "types": "xmusic_wasm_web.d.ts",
  "files": [
    "xmusic_wasm_web.js",
    "xmusic_wasm_web.d.ts",
    "xmusic_wasm_web_bg.wasm",
    "xmusic_wasm_web_bg.wasm.d.ts"
  ]
}
EOF

ls -lh "$OUT_DIR"
