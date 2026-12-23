# Xmusic SDK (`xmusic-sdk`)

Cross-platform, ultra-lightweight, hot-updatable Music Source SDK written in **Rust** for all Xmusic clients (**Android, macOS, iOS, Windows, Linux, and Web**).

## Architecture Overview

`xmusic-sdk` splits the music source layer into two clean tiers inside a single Cargo Workspace:

1. **Stable Native Core (`xmusic-core` + `xmusic-uniffi`)** — ships with each client app:
   - **Host-Injected HTTP (`HostHttpClient`)**: reuses each platform's native HTTP stack (`OkHttp` on Android, `URLSession` on Apple, WinHTTP/reqwest on desktop, CORS proxy on Web) so the SDK carries **zero redundant TLS/HTTP bloat** and honors system proxies automatically.
   - **Zero-JIT WASM Interpreter (`wasmi`)**: executes the built-in 5 platform metadata SDKs (`wy`, `kw`, `tx`, `kg`, `mg`), lyric decoders (`YRC`/`QRC`/`KRC`/`MRC`/`Kuwo`), and `CrossSourceMatcher` inside a fuel-metered sandbox — **100% compatible with iOS, macOS Hardened Runtime, Android 10+ W^X, Windows, and Linux**.
   - **Ed25519 Signed Hot-Update Manager**: fetches signed `manifest.json` + `xmusic-sources.wasm` (~150–250 KB gzip), verifies Ed25519 signature, `abi_version`, SHA-256, and sandboxed self-test before atomically persisting and hot-swapping live — with instant rollback to the embedded builtin WASM fallback.
   - **Zero-JIT Custom Source Runtime (`xmusic-user-api`, QuickJS-NG)**: embeds the single-source-of-truth `user-api-preload.js`, exact LX-compatible AES/RSA/MD5 bridges, SSRF URL/IP protection, 10-minute URL cache, and quality fallback chain across all native platforms without requiring JIT entitlements.

2. **Hot-Updatable Sources Plugin (`xmusic-sources` -> `xmusic-sources.wasm`)** — releases independently on `sources-v*` tags:
   - Pure Rust implementation of all 5 built-in platforms (`wy`, `kw`, `tx`, `kg`, `mg`) covering all 13+ methods (`searchMusic`, `getHotSearch`, `getSearchTips`, `getLeaderboards`, `getLeaderboardDetail`, `getSongListTags`, `getSongLists`, `getSongListDetail`, `searchSongLists`, `getLyric`, `getComments`, `getHotComments`, `getPicUrl`, `getWyRelatedPlaylists`, `getTxTrackRelations`, `extractMiguPlaylistId`, `findMatchingTracks`).
   - Also powers **Web browsers** directly via `xmusic-wasm-web` (`wasm-bindgen`) on the browser's native WebAssembly engine.

## Workspace Layout

| Crate | Purpose |
| :--- | :--- |
| `crates/xmusic-protocol` | Shared models, error types, Host/WASM ABI envelopes, hot-update manifest schema |
| `crates/xmusic-crypto` | Golden-vector verified AES/RSA/MD5/SHA/Zlib, WY/TX/KW/KG/MG signing & QRC/KRC/MRC decoders |
| `crates/xmusic-sources` | All 5 platform SDKs + `CrossSourceMatcher`; builds both as `rlib` and hot-updatable `wasm32` `cdylib` |
| `crates/xmusic-user-api` | Zero-JIT QuickJS-NG (`rquickjs`) custom-script sandbox + SSRF validator + URL cache |
| `crates/xmusic-core` | `wasmi` runtime, Ed25519 hot-update manager, concurrent aggregated search, unified `XmusicSdk` facade |
| `crates/xmusic-uniffi` | UniFFI bindings exporting Kotlin (Android/JVM), Swift (macOS/iOS), C#, and C/C++ |
| `crates/xmusic-wasm-web` | Browser `wasm-bindgen` wrapper with async JS `fetch`/proxy `HostHttpClient` |
| `crates/xmusic-cli` | CLI for Ed25519 keygen, `.wasm` signing/verification, and live 5-source smoke tests |

## Client Integration (Direct Repository Mapping)

### Apple (macOS & iOS — SwiftPM / XcodeGen)
Map directly to this repository URL and tag in `Package.swift` or `project.yml`:
```swift
dependencies: [
    .package(url: "https://github.com/startips/xmusic-sdk.git", from: "0.1.0"),
]
```

### Android (Gradle — Direct Repo Maven Branch)
Add the public Maven repository backed by this repo's `maven` branch in `settings.gradle.kts`:
```kotlin
maven { url = uri("https://raw.githubusercontent.com/startips/xmusic-sdk/maven") }
```
Then depend on the multi-ABI (16KB page-aligned) AAR + JVM unit-test native artifact in `app/build.gradle.kts`:
```kotlin
implementation("com.startips.xmusic:xmusic-sdk:0.1.0")
testImplementation("com.startips.xmusic:xmusic-sdk-jvm:0.1.0")
```

### Windows / Linux (Rust / Tauri / C# / C++)
- **Rust / Tauri**: depend directly via Git URL + Tag in `Cargo.toml`:
  ```toml
  xmusic-core = { git = "https://github.com/startips/xmusic-sdk.git", tag = "core-v0.1.0" }
  ```
- **C# / C++**: consume `xmusic_sdk_ffi.dll` / `libxmusic_sdk_ffi.so` from GitHub Releases (`core-v*`).

### Web (TypeScript / Browser / Worker)
Consume the `xmusic-wasm-web` package from `core-v*` releases and supply a CORS-proxy-backed `httpCallback` (for example, an authenticated proxy endpoint on Xmusic `sync-server`).

## Dual-Track Release Model

- **Core Releases (`core-vX.Y.Z`)**: triggered by pushing tag `core-v*`. Cross-compiles Android AAR (`arm64-v8a`, `armeabi-v7a`, `x86_64`), JVM desktop native JAR (`linux-x86_64`, `linux-aarch64`, `darwin-aarch64`), Apple multi-platform `XCFramework` (`macos-arm64/x86_64` + `ios-arm64/sim`), Windows/Linux shared libraries, and Web WASM bundle; publishes to GitHub Release, updates `Package.swift` checksum, and pushes Maven artifacts to the `maven` branch.
- **Hot-Update Sources Releases (`sources-vYYYY.MM.DD` or `sources-vX.Y.Z`)**: triggered by pushing tag `sources-v*`. Compiles & optimizes `xmusic-sources.wasm`, signs `manifest.json` with GitHub Secret `XMUSIC_SOURCES_ED25519_PRIVATE_KEY`, verifies inside `wasmi`, publishes to GitHub Release, and updates the rolling `sources-channel` branch (`manifest.json`). All installed clients receive source fixes without an app update.

## Local Development

```bash
# 1. Build embedded wasm32 sources plugin
./scripts/build-wasm-plugin.sh

# 2. Run full test suite (crypto golden vectors, QuickJS-NG UserApi, wasmi 5-source & hot-update tests)
cargo test --workspace --exclude xmusic-wasm-web

# 3. Run live 5-source smoke test
cargo run -p xmusic-cli -- smoke --query "晴天"
```
