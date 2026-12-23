#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

VERSION="${XMUSIC_SDK_VERSION:-0.1.0}"
OUT_DIR="${OUT_DIR:-$ROOT_DIR/dist/apple}"
JVM_OUT_DIR="${JVM_OUT_DIR:-$ROOT_DIR/dist/jvm-natives}"

export PATH="$HOME/.cargo/bin:$PATH"

if [[ ! -f "crates/xmusic-core/assets/builtin_sources.wasm" ]]; then
  XMUSIC_SOURCES_VERSION="$VERSION" ./scripts/build-wasm-plugin.sh
fi

echo "==> Installing Apple Rust targets..."
rustup target add \
  aarch64-apple-darwin \
  x86_64-apple-darwin \
  aarch64-apple-ios \
  aarch64-apple-ios-sim

echo "==> Building debug host dylib for UniFFI Swift bindgen..."
cargo build -p xmusic-uniffi

echo "==> Generating Swift UniFFI bindings..."
rm -rf /tmp/xmusic-swift-gen
mkdir -p /tmp/xmusic-swift-gen
cargo run -p xmusic-uniffi --features bindgen-cli --bin uniffi-bindgen -- \
  generate \
  --library target/debug/libxmusic_sdk_ffi.dylib \
  --config crates/xmusic-uniffi/uniffi.toml \
  --language swift \
  --out-dir /tmp/xmusic-swift-gen

mkdir -p bindings/apple/Sources/XmusicSdk
cp /tmp/xmusic-swift-gen/XmusicSdk.swift bindings/apple/Sources/XmusicSdk/XmusicSdk.swift

HEADERS_DIR="/tmp/xmusic-xcframework-headers"
rm -rf "$HEADERS_DIR"
mkdir -p "$HEADERS_DIR"
cp /tmp/xmusic-swift-gen/XmusicSdkFFI.h "$HEADERS_DIR/XmusicSdkFFI.h"
cp /tmp/xmusic-swift-gen/XmusicSdkFFI.modulemap "$HEADERS_DIR/module.modulemap"

echo "==> Building static libraries for macOS (arm64 + x86_64) and iOS (device + simulator)..."
MACOSX_DEPLOYMENT_TARGET=14.0 cargo build -p xmusic-uniffi --release --target aarch64-apple-darwin
MACOSX_DEPLOYMENT_TARGET=14.0 cargo build -p xmusic-uniffi --release --target x86_64-apple-darwin
IPHONEOS_DEPLOYMENT_TARGET=17.0 cargo build -p xmusic-uniffi --release --target aarch64-apple-ios
IPHONEOS_DEPLOYMENT_TARGET=17.0 cargo build -p xmusic-uniffi --release --target aarch64-apple-ios-sim

mkdir -p "$OUT_DIR/macos-universal" "$JVM_OUT_DIR/darwin-aarch64" "$JVM_OUT_DIR/darwin-x86-64"
lipo -create \
  target/aarch64-apple-darwin/release/libxmusic_sdk_ffi.a \
  target/x86_64-apple-darwin/release/libxmusic_sdk_ffi.a \
  -output "$OUT_DIR/macos-universal/libxmusic_sdk_ffi.a"

cp target/aarch64-apple-darwin/release/libxmusic_sdk_ffi.dylib "$JVM_OUT_DIR/darwin-aarch64/libxmusic_sdk_ffi.dylib"
cp target/x86_64-apple-darwin/release/libxmusic_sdk_ffi.dylib "$JVM_OUT_DIR/darwin-x86-64/libxmusic_sdk_ffi.dylib"

echo "==> Creating XmusicSdkFFI.xcframework..."
rm -rf "$OUT_DIR/XmusicSdkFFI.xcframework" "$OUT_DIR/XmusicSdkFFI.xcframework.zip"
xcodebuild -create-xcframework \
  -library "$OUT_DIR/macos-universal/libxmusic_sdk_ffi.a" -headers "$HEADERS_DIR" \
  -library target/aarch64-apple-ios/release/libxmusic_sdk_ffi.a -headers "$HEADERS_DIR" \
  -library target/aarch64-apple-ios-sim/release/libxmusic_sdk_ffi.a -headers "$HEADERS_DIR" \
  -output "$OUT_DIR/XmusicSdkFFI.xcframework"

(
  cd "$OUT_DIR"
  ditto -c -k --sequesterRsrc --keepParent XmusicSdkFFI.xcframework XmusicSdkFFI.xcframework.zip
)

CHECKSUM="$(swift package compute-checksum "$OUT_DIR/XmusicSdkFFI.xcframework.zip")"
echo "$CHECKSUM" > "$OUT_DIR/XmusicSdkFFI.xcframework.zip.sha256"
echo "==> Built $OUT_DIR/XmusicSdkFFI.xcframework.zip (checksum=$CHECKSUM)"
