# Xmusic SDK (`xmusic-sdk`)

Cross-platform, ultra-lightweight, hot-updatable Music Source SDK written in **Rust** for all Xmusic clients (**Android, macOS, iOS, Windows, Linux, and Web**).

## Architecture Overview

`xmusic-sdk` splits the music source layer into two clean tiers inside a single Cargo Workspace (see [ARCHITECTURE.md](ARCHITECTURE.md) for the full ABI v2 & hot-update specification):

1. **Stable Native Core (`xmusic-core` + `xmusic-uniffi`)** — ships with each client app:
   - **Host-Injected HTTP (`HostHttpClient`)**: reuses each platform's native HTTP stack (`OkHttp` on Android, `URLSession` on Apple, WinHTTP/reqwest on desktop, CORS proxy on Web) so the SDK carries **zero redundant TLS/HTTP bloat** and honors system proxies automatically.
   - **Zero-JIT WASM Interpreter (`wasmi`)**: executes the built-in 5 platform metadata SDKs (`wy`, `kw`, `tx`, `kg`, `mg`), lyric decoders (`YRC`/`QRC`/`KRC`/`MRC`/`Kuwo`), and `CrossSourceMatcher` inside a fuel-metered sandbox over **ABI v2** binary-framed `host_call` IPC — **100% compatible with iOS, macOS Hardened Runtime, Android 10+ W^X, Windows, and Linux**.
   - **Ed25519 Signed Hot-Update Manager**: fetches signed `manifest.json` + `xmusic-sources.wasm` (~1.1 MB raw / ~450 KB gzip), verifies Ed25519 signature, `abi_version`, `min_core_version`, SHA-256, and sandboxed self-test before atomically persisting and hot-swapping live — with instant rollback to the embedded builtin WASM fallback.
   - **Zero-JIT Custom Source Runtime Pool (`xmusic-user-api`, QuickJS-NG)**: hosts up to 6 isolated QuickJS-NG runtimes concurrently on a single worker thread with LRU eviction, single-source-of-truth `user-api-preload.js`, exact LX-compatible AES/RSA/MD5 bridges, SSRF URL/IP protection, per-script 10-minute URL cache, and quality fallback chain across all native platforms without requiring JIT entitlements.

2. **Hot-Updatable Sources Plugin (`xmusic-sources` -> `xmusic-sources.wasm`)** — releases independently on `sources-v*` tags:
   - Pure Rust implementation of all 5 built-in platforms (`wy`, `kw`, `tx`, `kg`, `mg`) covering all 13+ methods (`searchMusic`, `getHotSearch`, `getSearchTips`, `getLeaderboards`, `getLeaderboardDetail`, `getSongListTags`, `getSongLists`, `getSongListDetail`, `searchSongLists`, `getLyric`, `getComments`, `getHotComments`, `getPicUrl`, `getWyRelatedPlaylists`, `getTxTrackRelations`, `extractMiguPlaylistId`, `findMatchingTracks`).
   - Also powers **Web browsers** directly via `xmusic-wasm-web` (`wasm-bindgen`) on the browser's native WebAssembly engine.

## Workspace Layout

| Crate | Purpose |
| :--- | :--- |
| `crates/xmusic-protocol` | Shared models, error types, Host/WASM ABI v2 binary envelopes, hot-update manifest schema |
| `crates/xmusic-crypto` | Golden-vector verified AES/RSA/MD5/SHA/Zlib, WY/TX/KW/KG/MG signing & QRC/KRC/MRC decoders |
| `crates/xmusic-sources` | All 5 platform SDKs + `CrossSourceMatcher`; builds both as `rlib` and hot-updatable `wasm32` `cdylib` |
| `crates/xmusic-user-api` | Zero-JIT QuickJS-NG (`rquickjs`) multi-script sandbox pool (up to 6 scripts, LRU) + SSRF validator + URL cache |
| `crates/xmusic-core` | `wasmi` runtime, Ed25519 hot-update manager, concurrent aggregated search, unified `XmusicSdk` facade |
| `crates/xmusic-uniffi` | UniFFI bindings generating Kotlin (Android/JVM) & Swift (macOS/iOS) wrappers and C-ABI shared libraries |
| `crates/xmusic-wasm-web` | Browser `wasm-bindgen` wrapper (`@startips/xmusic-sdk-web`) with async JS `fetch`/proxy `HostHttpClient` |
| `crates/xmusic-cli` | CLI for Ed25519 keygen, `.wasm` signing/verification, and live 5-source smoke tests |

## Client Integration (Direct Repository Mapping)

### Apple (macOS 14+ & iOS 17+ — SwiftPM / XcodeGen)
Map directly to this repository URL and SemVer tag in `Package.swift` or `project.yml`:
```swift
dependencies: [
    .package(url: "https://github.com/startips/xmusic-sdk.git", from: "0.3.0"),
]
```

### Android (API 26+ / Gradle — Direct Repo Maven Branch)
Add the public Maven repository backed by this repo's `maven` branch in `settings.gradle.kts`:
```kotlin
maven { url = uri("https://raw.githubusercontent.com/startips/xmusic-sdk/maven") }
```
Then depend on the multi-ABI (16KB page-aligned) AAR + JVM unit-test native artifact in `app/build.gradle.kts`:
```kotlin
implementation("com.startips.xmusic:xmusic-sdk:0.3.0")
testImplementation("com.startips.xmusic:xmusic-sdk-jvm:0.3.0")
```

### Windows / Linux (Rust / Tauri / C# / C++)
- **Rust / Tauri**: depend directly via Git URL + Tag in `Cargo.toml`:
  ```toml
  xmusic-core = { git = "https://github.com/startips/xmusic-sdk.git", tag = "core-v0.3.0" }
  ```
- **C# / C++**: consume the platform shared libraries from GitHub Releases (`core-v*`):
  - `xmusic_sdk_ffi-windows-x86_64.dll`
  - `libxmusic_sdk_ffi-linux-x86_64.so`
  - `libxmusic_sdk_ffi-linux-aarch64.so`

### Web (TypeScript / Browser / Worker)
Consume `@startips/xmusic-sdk-web` (`xmusic-sdk-web-v0.3.0.tar.gz`) from `core-v*` GitHub Releases and supply a CORS-proxy-backed `httpCallback` (for example, an authenticated proxy endpoint on Xmusic `sync-server`).

## Quick Start

All platforms follow the same pattern: **inject your native HTTP client**, create the SDK instance, and run calls **off the UI/main thread** (native SDK methods are synchronous/blocking).

> **Notes**
> - When `request.enforce_ssrf` / `request.enforceSsrf` is `true` (custom `UserApi` scripts), your HTTP implementation should also reject private/loopback redirect targets and direct TCP peer IPs.
> - Leaving `hotUpdateManifestUrl` and `hotUpdatePublicKeyB64` unset (`null`/`nil`/`None`) uses this repo's `sources-channel` and embedded verifying key. Set both to host your own signed hot-update channel.

### Kotlin (Android / JVM)
```kotlin
import com.startips.xmusic.sdk.*

class OkHttpBridge(private val client: OkHttpClient) : NativeHttpClient {
    override fun execute(request: NativeHttpRequest): NativeHttpResponse {
        // Execute request via OkHttp and return NativeHttpResponse(statusCode, statusMessage, headers, body, finalUrl)
        TODO("Bridge to OkHttp")
    }
}

val sdk = NativeXmusicSdk(
    http = OkHttpBridge(okHttpClient),
    config = NativeSdkConfig(
        cacheDir = context.filesDir.resolve("xmusic-sdk").absolutePath,
        hotUpdatePublicKeyB64 = null,
        hotUpdateManifestUrl = null,
    ),
)

// Call on Dispatchers.IO / background thread
val result = sdk.searchMusic(source = "wy", keyword = "晴天", page = 1, limit = 20)
val update = sdk.checkAndApplyHotUpdate(manifestUrlOverride = null)
```

### Swift (macOS 14+ / iOS 17+)
```swift
import XmusicSdk

final class URLSessionBridge: NativeHttpClient {
    func execute(request: NativeHttpRequest) throws -> NativeHttpResponse {
        // Execute request synchronously via URLSession and return NativeHttpResponse
        fatalError("Bridge to URLSession")
    }
}

let sdk = try NativeXmusicSdk(
    http: URLSessionBridge(),
    config: NativeSdkConfig(
        cacheDir: cacheDirURL.path,
        hotUpdatePublicKeyB64: nil,
        hotUpdateManifestUrl: nil
    )
)

// Call on a background Task / queue
let result = try sdk.searchMusic(source: "wy", keyword: "晴天", page: 1, limit: 20)
let update = try sdk.checkAndApplyHotUpdate(manifestUrlOverride: nil)
```

### Rust
```rust
use std::sync::Arc;
use xmusic_core::{HostHttpClient, XmusicSdk, XmusicSdkConfig};
use xmusic_protocol::{SdkHttpRequest, SdkHttpResponse, SdkResult};

struct MyHttpClient;
impl HostHttpClient for MyHttpClient {
    fn execute(&self, request: SdkHttpRequest) -> SdkResult<SdkHttpResponse> {
        // Execute via reqwest::blocking, ureq, etc.
        todo!()
    }
}

let sdk = XmusicSdk::new(
    Arc::new(MyHttpClient),
    XmusicSdkConfig {
        cache_dir: Some("./cache".into()),
        ..Default::default()
    },
)?;
let result = sdk.search_music("wy", "晴天", 1, 20)?;
```

### Web (TypeScript)
```ts
import init, { XmusicWebClient } from "@startips/xmusic-sdk-web";

await init();

const client = new XmusicWebClient(async (req) => {
  const resp = await fetch("/api/cors-proxy", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(req),
  });
  return await resp.json();
});

const result = await client.searchMusic("wy", "晴天", 1, 20);
```

### Multi-Script Custom Sources (`UserApi`, v0.3.0+)
Up to 6 custom scripts can stay loaded concurrently in the QuickJS-NG pool (with LRU eviction protecting the active script) for instant switching or cross-script fallback:
- Load into pool: `userApiLoadScriptById(info, timeoutMs, setActive)` / `user_api_load_script_by_id(...)`
- Switch / inspect / unload: `userApiSetActiveScript(apiId)`, `userApiStatusById(apiId)`, `userApiLoadedIds()`, `userApiUnloadScriptById(apiId)`
- Resolve via a specific script: `userApiResolveMusicUrlById(apiId, track, preferredQuality, forceRefresh)` / `user_api_resolve_music_url_by_id(...)`
- Existing single-script methods (`userApiLoadScript`, `userApiResolveMusicUrl`, `userApiStatus`, `userApiUnloadScript`) remain fully backward-compatible and operate on the active script.

## Dual-Track Release Model

- **Core Releases (`core-vX.Y.Z`)**: triggered by pushing tag `core-v*`. Cross-compiles Android AAR (`arm64-v8a`, `armeabi-v7a`, `x86_64`), JVM desktop native JAR (`linux-x86-64`, `linux-aarch64`, `darwin-aarch64`, `darwin-x86-64`, `win32-x86-64`), Apple multi-platform `XCFramework` (`macos-arm64/x86_64` + `ios-arm64/sim`), Windows/Linux shared libraries, and Web WASM bundle; publishes to GitHub Release, updates `Package.swift` + SwiftPM SemVer tag (`X.Y.Z`), and pushes Maven artifacts to the `maven` branch.
- **Hot-Update Sources Releases (`sources-vYYYY.MM.DD` or `sources-vX.Y.Z`)**: triggered by pushing tag `sources-v*`. Compiles & optimizes `xmusic-sources.wasm`, signs `manifest.json` with GitHub Secret `XMUSIC_SOURCES_ED25519_PRIVATE_KEY`, verifies inside `wasmi`, publishes to GitHub Release, and updates the rolling `sources-channel` branch (`manifest.json`). Clients whose `PROTOCOL_ABI_VERSION` matches the manifest's `abi_version` (currently **ABI v2**, requiring `core >= 0.2.0`) receive source fixes automatically without an app update.

## Local Development

```bash
# 1. Build embedded wasm32 sources plugin
./scripts/build-wasm-plugin.sh

# 2. Run full test suite (crypto golden vectors, QuickJS-NG UserApi, wasmi 5-source & hot-update tests)
cargo test --workspace --exclude xmusic-wasm-web

# 3. Run live 5-source smoke test
cargo run -p xmusic-cli -- smoke --query "晴天"
```
