#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

VERSION="${XMUSIC_SDK_VERSION:-0.1.0}"
MAVEN_DIR="${XMUSIC_MAVEN_DIR:-$ROOT_DIR/dist/maven-repo}"
EXTRA_JVM_NATIVES_DIR="${EXTRA_JVM_NATIVES_DIR:-}"
SKIP_ANDROID_NDK="${SKIP_ANDROID_NDK:-0}"

export PATH="$HOME/.cargo/bin:$PATH"
if [[ -z "${ANDROID_NDK_HOME:-}" ]]; then
  if [[ -d "/opt/android-sdk/ndk" ]]; then
    ANDROID_NDK_HOME="$(ls -1d /opt/android-sdk/ndk/* 2>/dev/null | sort -V | tail -n 1 || true)"
    export ANDROID_NDK_HOME
  elif [[ -n "${ANDROID_HOME:-}" && -d "$ANDROID_HOME/ndk" ]]; then
    ANDROID_NDK_HOME="$(ls -1d "$ANDROID_HOME/ndk"/* 2>/dev/null | sort -V | tail -n 1 || true)"
    export ANDROID_NDK_HOME
  fi
fi

if [[ ! -f "crates/xmusic-core/assets/builtin_sources.wasm" ]]; then
  XMUSIC_SOURCES_VERSION="$VERSION" ./scripts/build-wasm-plugin.sh
fi

echo "==> Building host xmusic-uniffi (debug for bindgen + release for JVM)..."
cargo build -p xmusic-uniffi
cargo build -p xmusic-uniffi --release

HOST_OS="$(uname -s)"
HOST_ARCH="$(uname -m)"
case "$HOST_OS:$HOST_ARCH" in
  Linux:x86_64)  HOST_LIB="libxmusic_sdk_ffi.so"; JNA_DIR="linux-x86-64" ;;
  Linux:aarch64) HOST_LIB="libxmusic_sdk_ffi.so"; JNA_DIR="linux-aarch64" ;;
  Darwin:arm64)  HOST_LIB="libxmusic_sdk_ffi.dylib"; JNA_DIR="darwin-aarch64" ;;
  Darwin:x86_64) HOST_LIB="libxmusic_sdk_ffi.dylib"; JNA_DIR="darwin-x86-64" ;;
  *) echo "Unsupported host: $HOST_OS:$HOST_ARCH" >&2; exit 1 ;;
esac

echo "==> Generating Kotlin UniFFI bindings..."
rm -rf bindings/android/xmusic-sdk/src/main/java/com/startips/xmusic/sdk
rm -rf bindings/android/xmusic-sdk-jvm/src/main/kotlin/com/startips/xmusic/sdk
mkdir -p bindings/android/xmusic-sdk/src/main/java
mkdir -p bindings/android/xmusic-sdk-jvm/src/main/kotlin
cargo run -p xmusic-uniffi --features bindgen-cli --bin uniffi-bindgen -- \
  generate \
  --library "target/debug/$HOST_LIB" \
  --config crates/xmusic-uniffi/uniffi.toml \
  --language kotlin \
  --out-dir bindings/android/xmusic-sdk/src/main/java
cp -R bindings/android/xmusic-sdk/src/main/java/* bindings/android/xmusic-sdk-jvm/src/main/kotlin/

echo "==> Preparing JVM desktop native resources..."
rm -rf bindings/android/xmusic-sdk-jvm/src/main/resources
mkdir -p "bindings/android/xmusic-sdk-jvm/src/main/resources/$JNA_DIR"
cp "target/release/$HOST_LIB" "bindings/android/xmusic-sdk-jvm/src/main/resources/$JNA_DIR/$HOST_LIB"
if [[ -n "$EXTRA_JVM_NATIVES_DIR" && -d "$EXTRA_JVM_NATIVES_DIR" ]]; then
  cp -R "$EXTRA_JVM_NATIVES_DIR"/* bindings/android/xmusic-sdk-jvm/src/main/resources/ || true
fi

if [[ "$SKIP_ANDROID_NDK" != "1" ]]; then
  echo "==> Building Android JNI libraries (16KB page-aligned) using ANDROID_NDK_HOME=${ANDROID_NDK_HOME:-unset}..."
  rm -rf bindings/android/xmusic-sdk/src/main/jniLibs
  mkdir -p bindings/android/xmusic-sdk/src/main/jniLibs
  RUSTFLAGS="${RUSTFLAGS:-} -C link-arg=-Wl,-z,max-page-size=16384" \
    cargo ndk \
      --platform 26 \
      -t arm64-v8a \
      -t armeabi-v7a \
      -t x86_64 \
      -o bindings/android/xmusic-sdk/src/main/jniLibs \
      build -p xmusic-uniffi --release

  echo "==> Verifying 16KB ELF LOAD segment alignment on arm64-v8a & x86_64..."
  for abi in arm64-v8a x86_64; do
    SO="bindings/android/xmusic-sdk/src/main/jniLibs/$abi/libxmusic_sdk_ffi.so"
    ls -lh "$SO"
    if command -v readelf >/dev/null 2>&1; then
      readelf -l "$SO" | grep -E "LOAD" | head -n 4
    fi
  done
fi

echo "==> Publishing Android AAR + JVM JAR to local Maven repo: $MAVEN_DIR (version=$VERSION)"
mkdir -p "$MAVEN_DIR"
(
  cd bindings/android
  if [[ -n "${ANDROID_HOME:-}" ]]; then
    printf "sdk.dir=%s\n" "$ANDROID_HOME" > local.properties
  elif [[ -d "/opt/android-sdk" ]]; then
    printf "sdk.dir=/opt/android-sdk\n" > local.properties
  fi
  ./gradlew \
    :xmusic-sdk:publishAllPublicationsToLocalDistRepository \
    :xmusic-sdk-jvm:publishAllPublicationsToLocalDistRepository \
    -PXMUSIC_SDK_VERSION="$VERSION" \
    -PXMUSIC_MAVEN_DIR="$MAVEN_DIR" \
    --no-daemon
)

echo "==> Maven artifacts published:"
find "$MAVEN_DIR" -maxdepth 6 -type f | sort
