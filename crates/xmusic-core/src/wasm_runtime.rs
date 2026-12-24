use rand_core::{OsRng, RngCore};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};
use wasmi::{Caller, Config, Engine, Extern, Linker, Module, Store};
use xmusic_crypto::{
    aes_cbc_encrypt, aes_ecb_decrypt, aes_ecb_encrypt, md5_hex, rsa_encrypt_no_padding_bytes,
    sha1_hex, to_hex, zlib_inflate,
};
use xmusic_protocol::{
    SdkError, SdkHttpRequest, SdkHttpResponse, SdkResult, WasmGuestRequest, WasmGuestResponse,
    WasmHostCall, WasmHostReturn, WasmPluginMetadata,
};

/// Generous instruction fuel per WASM invocation to support 300-1000 track playlists/charts
/// while still trapping runaway infinite loops safely in < 2s in release builds.
const WASM_FUEL_PER_CALL: u64 = 2_000_000_000;
const KV_MAX_ENTRIES: usize = 512;

/// Platform-native HTTP executor supplied by Android (OkHttp), Apple (URLSession), Win/Linux, or Web.
pub trait HostHttpClient: Send + Sync + 'static {
    fn execute(&self, request: SdkHttpRequest) -> SdkResult<SdkHttpResponse>;
}

pub struct SharedKvCache {
    map: RwLock<HashMap<String, String>>,
}

impl SharedKvCache {
    pub fn new() -> Self {
        Self {
            map: RwLock::new(HashMap::new()),
        }
    }

    pub fn get(&self, key: &str) -> Option<String> {
        self.map.read().ok()?.get(key).cloned()
    }

    pub fn set(&self, key: String, value: String) {
        if let Ok(mut guard) = self.map.write() {
            if guard.len() >= KV_MAX_ENTRIES {
                guard.clear();
            }
            guard.insert(key, value);
        }
    }

    pub fn remove_prefix(&self, prefix: &str) {
        if let Ok(mut guard) = self.map.write() {
            guard.retain(|k, _| !k.starts_with(prefix));
        }
    }

    pub fn clear(&self) {
        if let Ok(mut guard) = self.map.write() {
            guard.clear();
        }
    }
}

impl Default for SharedKvCache {
    fn default() -> Self {
        Self::new()
    }
}

struct WasmHostState {
    http: Arc<dyn HostHttpClient>,
    kv: Arc<SharedKvCache>,
}

/// Compiled `wasmi` module ready for cheap, concurrent per-call instantiation.
pub struct CompiledWasmBundle {
    engine: Engine,
    module: Module,
    pub sha256: String,
    pub metadata: WasmPluginMetadata,
    pub is_builtin: bool,
    pub loaded_at_ms: i64,
}

impl CompiledWasmBundle {
    pub fn compile_and_verify(
        wasm_bytes: &[u8],
        is_builtin: bool,
        http: Arc<dyn HostHttpClient>,
        kv: Arc<SharedKvCache>,
    ) -> SdkResult<Self> {
        let mut config = Config::default();
        config.consume_fuel(true);
        let engine = Engine::new(&config);
        let module = Module::new(&engine, wasm_bytes)
            .map_err(|e| SdkError::wasm(format!("Failed to compile WASM module: {e}")))?;
        let sha256 = xmusic_crypto::sha256_hex(wasm_bytes);
        let loaded_at_ms = now_unix_ms();

        let bundle = Self {
            engine,
            module,
            sha256,
            metadata: WasmPluginMetadata {
                sources_version: String::new(),
                abi_version: 0,
                supported_sources: Vec::new(),
            },
            is_builtin,
            loaded_at_ms,
        };

        // 1. Query metadata inside the compiled module
        let meta_val = bundle.invoke(WasmGuestRequest::GetMetadata, Arc::clone(&http), Arc::clone(&kv))?;
        let metadata: WasmPluginMetadata = serde_json::from_value(meta_val)
            .map_err(|e| SdkError::wasm(format!("Invalid WASM plugin metadata: {e}")))?;
        if metadata.abi_version != xmusic_protocol::PROTOCOL_ABI_VERSION {
            return Err(SdkError::HotUpdateAbiIncompatible {
                expected: xmusic_protocol::PROTOCOL_ABI_VERSION,
                actual: metadata.abi_version,
            });
        }

        // 2. Run built-in cryptographic + protocol self-test inside sandbox
        let _ = bundle.invoke(WasmGuestRequest::SelfTest, http, kv)?;

        Ok(Self { metadata, ..bundle })
    }

    pub fn invoke(
        &self,
        req: WasmGuestRequest,
        http: Arc<dyn HostHttpClient>,
        kv: Arc<SharedKvCache>,
    ) -> SdkResult<serde_json::Value> {
        let req_bytes = serde_json::to_vec(&req)
            .map_err(|e| SdkError::wasm(format!("Failed to serialize guest request: {e}")))?;

        let mut store = Store::new(&self.engine, WasmHostState { http, kv });
        store
            .set_fuel(WASM_FUEL_PER_CALL)
            .map_err(|e| SdkError::wasm(format!("Failed to set WASM fuel: {e}")))?;

        let mut linker = Linker::<WasmHostState>::new(&self.engine);
        linker
            .func_wrap(
                "xmusic_host",
                "host_call",
                |mut caller: Caller<'_, WasmHostState>, req_ptr: i32, req_len: i32| -> i64 {
                    handle_host_call(&mut caller, req_ptr, req_len)
                },
            )
            .map_err(|e| SdkError::wasm(format!("Failed to link host_call: {e}")))?;

        let pre = linker
            .instantiate(&mut store, &self.module)
            .map_err(|e| SdkError::wasm(format!("WASM instantiate failed: {e}")))?;
        let instance = pre
            .start(&mut store)
            .map_err(|e| SdkError::wasm(format!("WASM start failed: {e}")))?;

        let memory = instance
            .get_memory(&store, "memory")
            .ok_or_else(|| SdkError::wasm("WASM module missing exported memory"))?;
        let alloc = instance
            .get_typed_func::<i32, i32>(&store, "xmusic_alloc")
            .map_err(|e| SdkError::wasm(format!("Missing xmusic_alloc: {e}")))?;
        let dealloc = instance
            .get_typed_func::<(i32, i32), ()>(&store, "xmusic_dealloc")
            .map_err(|e| SdkError::wasm(format!("Missing xmusic_dealloc: {e}")))?;
        let invoke_fn = instance
            .get_typed_func::<(i32, i32), i64>(&store, "xmusic_invoke")
            .map_err(|e| SdkError::wasm(format!("Missing xmusic_invoke: {e}")))?;

        let guest_req_ptr = alloc
            .call(&mut store, req_bytes.len() as i32)
            .map_err(|e| SdkError::wasm(format!("xmusic_alloc failed: {e}")))?;
        memory
            .write(&mut store, guest_req_ptr as usize, &req_bytes)
            .map_err(|e| SdkError::wasm(format!("WASM memory write failed: {e}")))?;

        let packed_resp = invoke_fn
            .call(&mut store, (guest_req_ptr, req_bytes.len() as i32))
            .map_err(|e| SdkError::wasm(format!("xmusic_invoke trapped: {e}")))?;
        let _ = dealloc.call(&mut store, (guest_req_ptr, req_bytes.len() as i32));

        let raw = packed_resp as u64;
        let resp_ptr = (raw >> 32) as u32 as usize;
        let resp_len = (raw & 0xFFFF_FFFF) as usize;
        let mut resp_bytes = vec![0u8; resp_len];
        if resp_len > 0 {
            memory
                .read(&store, resp_ptr, &mut resp_bytes)
                .map_err(|e| SdkError::wasm(format!("WASM memory read failed: {e}")))?;
            let _ = dealloc.call(&mut store, (resp_ptr as i32, resp_len as i32));
        }

        let guest_resp: WasmGuestResponse = serde_json::from_slice(&resp_bytes)
            .map_err(|e| SdkError::wasm(format!("Invalid guest response JSON: {e}")))?;
        match guest_resp {
            WasmGuestResponse::Ok(val) => Ok(val),
            WasmGuestResponse::Err(err) => Err(err),
        }
    }
}

fn handle_host_call(caller: &mut Caller<'_, WasmHostState>, req_ptr: i32, req_len: i32) -> i64 {
    let Some(Extern::Memory(memory)) = caller.get_export("memory") else {
        return 0;
    };
    let mut req_buf = vec![0u8; req_len.max(0) as usize];
    if req_len > 0 && memory.read(&*caller, req_ptr as usize, &mut req_buf).is_err() {
        return 0;
    }

    let result: WasmHostReturn = match WasmHostCall::decode_wire(&req_buf) {
        Ok(call) => execute_host_call(caller.data(), call),
        Err(e) => WasmHostReturn::Err(e),
    };

    let resp_bytes = result.encode_wire().unwrap_or_else(|e| {
        WasmHostReturn::Err(SdkError::wasm(format!("Encode host return failed: {e}")))
            .encode_wire()
            .unwrap_or_default()
    });
    let Some(Extern::Func(alloc_func)) = caller.get_export("xmusic_alloc") else {
        return 0;
    };
    let Ok(alloc_typed) = alloc_func.typed::<i32, i32>(&*caller) else {
        return 0;
    };
    let Ok(guest_ptr) = alloc_typed.call(&mut *caller, resp_bytes.len() as i32) else {
        return 0;
    };
    if !resp_bytes.is_empty()
        && memory
            .write(&mut *caller, guest_ptr as usize, &resp_bytes)
            .is_err()
    {
        return 0;
    }
    (((guest_ptr as u32 as u64) << 32) | (resp_bytes.len() as u32 as u64)) as i64
}

fn execute_host_call(state: &WasmHostState, call: WasmHostCall) -> WasmHostReturn {
    match call {
        WasmHostCall::Http(req) => match state.http.execute(req) {
            Ok(resp) => WasmHostReturn::Http(resp),
            Err(e) => WasmHostReturn::Err(e),
        },
        WasmHostCall::NowMs => WasmHostReturn::NowMs(now_unix_ms()),
        WasmHostCall::RandomBytes { len } => {
            let mut buf = vec![0u8; len.min(4096)];
            OsRng.fill_bytes(&mut buf);
            WasmHostReturn::Bytes(buf)
        }
        WasmHostCall::KvGet { key } => WasmHostReturn::OptText(state.kv.get(&key)),
        WasmHostCall::KvSet { key, value } => {
            state.kv.set(key, value);
            WasmHostReturn::Unit
        }
        WasmHostCall::KvRemovePrefix { prefix } => {
            state.kv.remove_prefix(&prefix);
            WasmHostReturn::Unit
        }
        WasmHostCall::CryptoAesEcbEncrypt { plain, key } => match aes_ecb_encrypt(&plain, &key) {
            Ok(b) => WasmHostReturn::Bytes(b),
            Err(e) => WasmHostReturn::Err(e),
        },
        WasmHostCall::CryptoAesEcbDecrypt { cipher, key } => match aes_ecb_decrypt(&cipher, &key) {
            Ok(b) => WasmHostReturn::Bytes(b),
            Err(e) => WasmHostReturn::Err(e),
        },
        WasmHostCall::CryptoAesCbcEncrypt { plain, key, iv } => {
            match aes_cbc_encrypt(&plain, &key, &iv) {
                Ok(b) => WasmHostReturn::Bytes(b),
                Err(e) => WasmHostReturn::Err(e),
            }
        }
        WasmHostCall::CryptoRsaNoPaddingHex {
            input,
            pubkey_spki_b64,
        } => match rsa_encrypt_no_padding_bytes(&input, &pubkey_spki_b64) {
            Ok(bytes) => WasmHostReturn::Text(to_hex(&bytes, false)),
            Err(e) => WasmHostReturn::Err(e),
        },
        WasmHostCall::CryptoMd5Hex { data } => WasmHostReturn::Text(md5_hex(&data)),
        WasmHostCall::CryptoSha1Hex { data } => WasmHostReturn::Text(sha1_hex(&data)),
        WasmHostCall::CryptoZlibInflate { data } => match zlib_inflate(&data) {
            Ok(b) => WasmHostReturn::Bytes(b),
            Err(e) => WasmHostReturn::Err(e),
        },
    }
}

pub fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
