# Xmusic SDK Architecture & Hot-Update Specification

## 1. Host <-> WASM Plugin ABI (`PROTOCOL_ABI_VERSION = 2`)

The built-in 5 music platform implementations (`crates/xmusic-sources`) compile to a standalone `wasm32-unknown-unknown` binary (`xmusic-sources.wasm`).

### Guest Exports
- `memory`: linear memory
- `xmusic_alloc(len: i32) -> i32`: allocates `len` bytes in guest linear memory
- `xmusic_dealloc(ptr: i32, len: i32)`: frees a buffer previously allocated by `xmusic_alloc` or returned by `xmusic_invoke`
- `xmusic_invoke(req_ptr: i32, req_len: i32) -> i64`: executes a serialized `WasmGuestRequest` and returns packed `((resp_ptr as u64) << 32) | (resp_len as u64)` pointing to a serialized `WasmGuestResponse`

### Host Imports (`module = "xmusic_host"`)
- `host_call(req_ptr: i32, req_len: i32) -> i64`: executes a binary-framed `WasmHostCall` (`Http`, `NowMs`, `RandomBytes`, `KvGet`/`KvSet`/`KvRemovePrefix`, `CryptoAes*`, `CryptoRsaNoPaddingHex`, `CryptoMd5Hex`, `CryptoSha1Hex`, `CryptoZlibInflate`), allocates the binary-framed `WasmHostReturn` inside guest memory via `xmusic_alloc`, and returns packed `(ptr << 32) | len`. HTTP bodies and binary crypto payloads transfer as raw bytes (`tag 0x01..0x08`) instead of JSON byte arrays, avoiding ~4.4x expansion and interpreter overhead.

### Concurrency Model
- `wasmi::Module` is compiled once and shared immutably via `Arc<CompiledWasmBundle>`.
- Every invocation spins up a fresh lightweight `wasmi::Store` with a `2_000_000_000` instruction fuel budget, guaranteeing full isolation and safe parallel execution across all 5 sources during `search_aggregated` and `find_other_sources`.

## 2. Hot-Update Security Model (`manifest.json`)

```json
{
  "schema_version": 1,
  "abi_version": 2,
  "sources_version": "0.2.0",
  "min_core_version": "0.2.0",
  "wasm_url": "https://github.com/startips/xmusic-sdk/releases/download/sources-v0.2.0/xmusic-sources.wasm",
  "wasm_sha256": "<lowercase 64-char hex>",
  "wasm_size": 1149680,
  "published_at_ms": 1798127423597,
  "release_notes": "Music sources WASM hot-update v0.2.0",
  "signature_ed25519_b64": "<base64 64-byte Ed25519 signature>"
}
```

### Canonical Signed Message
```text
xmusic-sources-v1\n{abi_version}\n{sources_version}\n{min_core_version}\n{wasm_sha256}\n{wasm_size}\n{published_at_ms}
```

### Activation Pipeline
1. Validate `schema_version == 1`, `abi_version == PROTOCOL_ABI_VERSION`, and `0 < wasm_size <= 16 MiB`.
2. Verify `signature_ed25519_b64` against the embedded Ed25519 verifying key.
3. Skip download if `wasm_sha256` already matches the active bundle (`HotUpdateStatus::UpToDate`).
4. Download `wasm_url`, verify exact `wasm_size` and `wasm_sha256`.
5. Compile in `wasmi`, invoke `GetMetadata` (re-checking `abi_version`) and `SelfTest` (verifying WY/TX/QRC/MG crypto + protocol health inside the sandbox).
6. Atomically write `xmusic_sources.wasm` and `xmusic_sources.manifest.json` (`*.tmp` -> `rename`) into `cache_dir`.
7. Live-swap `active_bundle` under `RwLock` and flush stale KV pagination cursors.
8. Any failure at steps 1–6 leaves the active bundle completely untouched. Calling `rollback_to_builtin()` clears cached files and restores the compiled-in `builtin_sources.wasm`.

### App Store Compliance Switch
Builds targeting strict app stores (e.g., Apple App Store Guideline 2.5.2) can disable remote bundle loading at compile time with `--no-default-features --features user-api`. `check_and_apply_hot_update` then returns `HotUpdateStatus::Disabled` and only executes the bundled `builtin_sources.wasm`.

## 3. Custom Source Sandbox (`xmusic-user-api`)

- Powered by **QuickJS-NG (`rquickjs`)** in pure interpreter mode (0 JIT, per-script 64 MiB memory cap and 2 MiB stack cap).
- Hosts a **multi-script runtime pool** (`MAX_LOADED_SCRIPTS = 6`) on a dedicated single worker thread (`xmusic-quickjs`) so no `JSContext` crosses threads, with per-script isolated `Runtime`/`Context`, per-script URL cache (240 entries max, 10-minute TTL), and LRU eviction that protects the active script.
- Enforces SSRF validation before dispatching requests to `HostHttpClient` (blocking `localhost`, `.local`, `.internal`, RFC1918, loopback, CGNAT `100.64.0.0/10`, link-local, IPv6 ULA `fc00::/7`, and IPv4-mapped loopback) and sets `enforce_ssrf = true` so platform HTTP stacks also check 3xx redirects and direct TCP peer IPs.
- Completely decoupled from SQLite/cloud sync: clients persist scripts in their own `XmusicStorageEngine` (compatible with `sync-server` `@user_api__`) and load active or standby `UserApiScriptInfo` instances into `XmusicSdk`.
