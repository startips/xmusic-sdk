#![cfg(all(target_arch = "wasm32", feature = "wasm-plugin"))]

use crate::dispatch_request;
use crate::host::SourceHost;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
use xmusic_protocol::{
    SdkError, SdkHttpRequest, SdkHttpResponse, SdkResult, WasmGuestRequest, WasmGuestResponse,
    WasmHostCall, WasmHostReturn,
};

#[link(wasm_import_module = "xmusic_host")]
extern "C" {
    fn host_call(req_ptr: i32, req_len: i32) -> i64;
}

#[no_mangle]
pub extern "C" fn xmusic_alloc(len: i32) -> i32 {
    if len <= 0 {
        return 0;
    }
    let mut buf = Vec::<u8>::with_capacity(len as usize);
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr as i32
}

#[no_mangle]
pub extern "C" fn xmusic_dealloc(ptr: i32, len: i32) {
    if ptr == 0 || len <= 0 {
        return;
    }
    unsafe {
        let _ = Vec::from_raw_parts(ptr as *mut u8, len as usize, len as usize);
    }
}

fn pack_bytes(mut bytes: Vec<u8>) -> i64 {
    // Shrink capacity == len so host dealloc frees exact allocation
    bytes.shrink_to_fit();
    let ptr = bytes.as_mut_ptr() as u32;
    let len = bytes.len() as u32;
    std::mem::forget(bytes);
    (((ptr as u64) << 32) | (len as u64)) as i64
}

fn unpack_and_take_bytes(packed: i64) -> Vec<u8> {
    let raw = packed as u64;
    let ptr = (raw >> 32) as u32 as *mut u8;
    let len = (raw & 0xFFFF_FFFF) as usize;
    if ptr.is_null() || len == 0 {
        return Vec::new();
    }
    unsafe { Vec::from_raw_parts(ptr, len, len) }
}

struct WasmGuestHost;

impl WasmGuestHost {
    fn call_host(&self, call: &WasmHostCall) -> SdkResult<WasmHostReturn> {
        let payload = serde_json::to_vec(call)
            .map_err(|e| SdkError::wasm(format!("Serialize host call failed: {e}")))?;
        let packed = unsafe { host_call(payload.as_ptr() as i32, payload.len() as i32) };
        let resp_bytes = unpack_and_take_bytes(packed);
        let ret: WasmHostReturn = serde_json::from_slice(&resp_bytes)
            .map_err(|e| SdkError::wasm(format!("Deserialize host return failed: {e}")))?;
        match ret {
            WasmHostReturn::Err(e) => Err(e),
            other => Ok(other),
        }
    }
}

impl SourceHost for WasmGuestHost {
    fn http<'a>(
        &'a self,
        req: SdkHttpRequest,
    ) -> Pin<Box<dyn Future<Output = SdkResult<SdkHttpResponse>> + 'a>> {
        let res = self.call_host(&WasmHostCall::Http(req)).and_then(|r| match r {
            WasmHostReturn::Http(resp) => Ok(resp),
            _ => Err(SdkError::wasm("Unexpected host return for Http")),
        });
        Box::pin(std::future::ready(res))
    }

    fn now_ms(&self) -> i64 {
        match self.call_host(&WasmHostCall::NowMs) {
            Ok(WasmHostReturn::NowMs(ms)) => ms,
            _ => 0,
        }
    }

    fn random_bytes(&self, len: usize) -> Vec<u8> {
        match self.call_host(&WasmHostCall::RandomBytes { len }) {
            Ok(WasmHostReturn::Bytes(b)) => b,
            _ => vec![0u8; len],
        }
    }

    fn kv_get(&self, key: &str) -> Option<String> {
        match self.call_host(&WasmHostCall::KvGet {
            key: key.to_string(),
        }) {
            Ok(WasmHostReturn::OptText(v)) => v,
            _ => None,
        }
    }

    fn kv_set(&self, key: &str, value: &str) {
        let _ = self.call_host(&WasmHostCall::KvSet {
            key: key.to_string(),
            value: value.to_string(),
        });
    }

    fn kv_remove_prefix(&self, prefix: &str) {
        let _ = self.call_host(&WasmHostCall::KvRemovePrefix {
            prefix: prefix.to_string(),
        });
    }

    fn aes_ecb_encrypt(&self, plain: &[u8], key: &[u8]) -> SdkResult<Vec<u8>> {
        match self.call_host(&WasmHostCall::CryptoAesEcbEncrypt {
            plain: plain.to_vec(),
            key: key.to_vec(),
        })? {
            WasmHostReturn::Bytes(b) => Ok(b),
            _ => Err(SdkError::wasm("Unexpected host return for AesEcbEncrypt")),
        }
    }

    fn aes_ecb_decrypt(&self, cipher: &[u8], key: &[u8]) -> SdkResult<Vec<u8>> {
        match self.call_host(&WasmHostCall::CryptoAesEcbDecrypt {
            cipher: cipher.to_vec(),
            key: key.to_vec(),
        })? {
            WasmHostReturn::Bytes(b) => Ok(b),
            _ => Err(SdkError::wasm("Unexpected host return for AesEcbDecrypt")),
        }
    }

    fn aes_cbc_encrypt(&self, plain: &[u8], key: &[u8], iv: &[u8]) -> SdkResult<Vec<u8>> {
        match self.call_host(&WasmHostCall::CryptoAesCbcEncrypt {
            plain: plain.to_vec(),
            key: key.to_vec(),
            iv: iv.to_vec(),
        })? {
            WasmHostReturn::Bytes(b) => Ok(b),
            _ => Err(SdkError::wasm("Unexpected host return for AesCbcEncrypt")),
        }
    }

    fn rsa_no_padding_hex(&self, input: &[u8], pubkey_spki_b64: &str) -> SdkResult<String> {
        match self.call_host(&WasmHostCall::CryptoRsaNoPaddingHex {
            input: input.to_vec(),
            pubkey_spki_b64: pubkey_spki_b64.to_string(),
        })? {
            WasmHostReturn::Text(s) => Ok(s),
            _ => Err(SdkError::wasm("Unexpected host return for RsaNoPaddingHex")),
        }
    }

    fn md5_hex(&self, data: &[u8]) -> SdkResult<String> {
        match self.call_host(&WasmHostCall::CryptoMd5Hex {
            data: data.to_vec(),
        })? {
            WasmHostReturn::Text(s) => Ok(s),
            _ => Err(SdkError::wasm("Unexpected host return for Md5Hex")),
        }
    }

    fn sha1_hex(&self, data: &[u8]) -> SdkResult<String> {
        match self.call_host(&WasmHostCall::CryptoSha1Hex {
            data: data.to_vec(),
        })? {
            WasmHostReturn::Text(s) => Ok(s),
            _ => Err(SdkError::wasm("Unexpected host return for Sha1Hex")),
        }
    }

    fn zlib_inflate(&self, data: &[u8]) -> SdkResult<Vec<u8>> {
        match self.call_host(&WasmHostCall::CryptoZlibInflate {
            data: data.to_vec(),
        })? {
            WasmHostReturn::Bytes(b) => Ok(b),
            _ => Err(SdkError::wasm("Unexpected host return for ZlibInflate")),
        }
    }
}

fn noop_waker() -> Waker {
    fn clone(_: *const ()) -> RawWaker {
        RawWaker::new(std::ptr::null(), &VTABLE)
    }
    fn noop(_: *const ()) {}
    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
    unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) }
}

fn block_on_ready<F: Future>(fut: F) -> F::Output {
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    let mut pinned = Box::pin(fut);
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("WASM guest futures must complete synchronously via host_call"),
    }
}

#[no_mangle]
pub extern "C" fn xmusic_invoke(req_ptr: i32, req_len: i32) -> i64 {
    let slice = unsafe { std::slice::from_raw_parts(req_ptr as *const u8, req_len as usize) };
    let resp = match serde_json::from_slice::<WasmGuestRequest>(slice) {
        Ok(req) => {
            let host = WasmGuestHost;
            match block_on_ready(dispatch_request(&host, req)) {
                Ok(val) => WasmGuestResponse::Ok(val),
                Err(err) => WasmGuestResponse::Err(err),
            }
        }
        Err(e) => WasmGuestResponse::Err(SdkError::wasm(format!("Invalid guest request JSON: {e}"))),
    };
    let bytes = serde_json::to_vec(&resp).unwrap_or_else(|_| b"{}".to_vec());
    pack_bytes(bytes)
}
