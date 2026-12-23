//! WebAssembly (browser / Web Worker) binding for `xmusic-sources`.
//!
//! Unlike native clients (which embed `wasmi`), browsers natively execute WebAssembly,
//! so this crate wraps `xmusic-sources` directly with async JS `fetch` / CORS proxy callbacks.

use js_sys::{Function, Math, Promise};
use std::cell::RefCell;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use xmusic_crypto::{
    aes_cbc_encrypt, aes_ecb_decrypt, aes_ecb_encrypt, md5_hex, rsa_encrypt_no_padding_bytes,
    sha1_hex, to_hex, zlib_inflate,
};
use xmusic_protocol::{
    MusicTrack, SdkError, SdkHttpRequest, SdkHttpResponse, SdkResult, SearchMusicResult,
    WasmGuestRequest,
};
use xmusic_sources::dispatch_request;
use xmusic_sources::host::SourceHost;

struct WebSourceHost {
    http_callback: Function,
    kv: Rc<RefCell<HashMap<String, String>>>,
}

impl SourceHost for WebSourceHost {
    fn http<'a>(
        &'a self,
        req: SdkHttpRequest,
    ) -> Pin<Box<dyn Future<Output = SdkResult<SdkHttpResponse>> + 'a>> {
        Box::pin(async move {
            let js_req = serde_wasm_bindgen::to_value(&req)
                .map_err(|e| SdkError::internal(format!("JS serialize req failed: {e}")))?;
            let promise_val = self
                .http_callback
                .call1(&JsValue::NULL, &js_req)
                .map_err(|e| SdkError::network(format!("JS http callback threw: {e:?}")))?;
            let promise = Promise::from(promise_val);
            let resp_val = JsFuture::from(promise)
                .await
                .map_err(|e| SdkError::network(format!("JS http promise rejected: {e:?}")))?;
            serde_wasm_bindgen::from_value::<SdkHttpResponse>(resp_val)
                .map_err(|e| SdkError::parse(format!("Invalid JS SdkHttpResponse: {e}")))
        })
    }

    fn now_ms(&self) -> i64 {
        js_sys::Date::now() as i64
    }

    fn random_bytes(&self, len: usize) -> Vec<u8> {
        (0..len).map(|_| (Math::random() * 256.0) as u8).collect()
    }

    fn kv_get(&self, key: &str) -> Option<String> {
        self.kv.borrow().get(key).cloned()
    }

    fn kv_set(&self, key: &str, value: &str) {
        let mut map = self.kv.borrow_mut();
        if map.len() >= 512 {
            map.clear();
        }
        map.insert(key.to_string(), value.to_string());
    }

    fn kv_remove_prefix(&self, prefix: &str) {
        self.kv.borrow_mut().retain(|k, _| !k.starts_with(prefix));
    }

    fn aes_ecb_encrypt(&self, plain: &[u8], key: &[u8]) -> SdkResult<Vec<u8>> {
        aes_ecb_encrypt(plain, key)
    }

    fn aes_ecb_decrypt(&self, cipher: &[u8], key: &[u8]) -> SdkResult<Vec<u8>> {
        aes_ecb_decrypt(cipher, key)
    }

    fn aes_cbc_encrypt(&self, plain: &[u8], key: &[u8], iv: &[u8]) -> SdkResult<Vec<u8>> {
        aes_cbc_encrypt(plain, key, iv)
    }

    fn rsa_no_padding_hex(&self, input: &[u8], pubkey_spki_b64: &str) -> SdkResult<String> {
        let bytes = rsa_encrypt_no_padding_bytes(input, pubkey_spki_b64)?;
        Ok(to_hex(&bytes, false))
    }

    fn md5_hex(&self, data: &[u8]) -> SdkResult<String> {
        Ok(md5_hex(data))
    }

    fn sha1_hex(&self, data: &[u8]) -> SdkResult<String> {
        Ok(sha1_hex(data))
    }

    fn zlib_inflate(&self, data: &[u8]) -> SdkResult<Vec<u8>> {
        zlib_inflate(data)
    }
}

fn to_js_err(e: SdkError) -> JsValue {
    JsValue::from_str(&e.to_string())
}

#[wasm_bindgen]
pub struct XmusicWebClient {
    host: WebSourceHost,
}

#[wasm_bindgen]
impl XmusicWebClient {
    /// Creates a Web client backed by a JS async HTTP executor `(req) => Promise<SdkHttpResponse>`.
    /// Note: For browsers, point the HTTP callback at a CORS proxy (e.g., Xmusic sync-server proxy).
    #[wasm_bindgen(constructor)]
    pub fn new(http_callback: Function) -> Self {
        Self {
            host: WebSourceHost {
                http_callback,
                kv: Rc::new(RefCell::new(HashMap::new())),
            },
        }
    }

    async fn call(&self, req: WasmGuestRequest) -> Result<JsValue, JsValue> {
        let val = dispatch_request(&self.host, req).await.map_err(to_js_err)?;
        serde_wasm_bindgen::to_value(&val).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    #[wasm_bindgen(js_name = searchMusic)]
    pub async fn search_music(
        &self,
        source: String,
        keyword: String,
        page: i32,
        limit: i32,
    ) -> Result<JsValue, JsValue> {
        self.call(WasmGuestRequest::SearchMusic {
            source,
            keyword,
            page,
            limit,
        })
        .await
    }

    #[wasm_bindgen(js_name = getHotSearch)]
    pub async fn get_hot_search(&self, source: String) -> Result<JsValue, JsValue> {
        self.call(WasmGuestRequest::GetHotSearch { source }).await
    }

    #[wasm_bindgen(js_name = getSearchTips)]
    pub async fn get_search_tips(&self, keyword: String) -> Result<JsValue, JsValue> {
        self.call(WasmGuestRequest::GetSearchTips {
            source: "kg".to_string(),
            keyword,
        })
        .await
    }

    #[wasm_bindgen(js_name = getLeaderboards)]
    pub async fn get_leaderboards(&self, source: String) -> Result<JsValue, JsValue> {
        self.call(WasmGuestRequest::GetLeaderboards { source })
            .await
    }

    #[wasm_bindgen(js_name = getLeaderboardDetail)]
    pub async fn get_leaderboard_detail(
        &self,
        source: String,
        bang_id: String,
        page: i32,
    ) -> Result<JsValue, JsValue> {
        self.call(WasmGuestRequest::GetLeaderboardDetail {
            source,
            bang_id,
            page,
        })
        .await
    }

    #[wasm_bindgen(js_name = getSongListTags)]
    pub async fn get_song_list_tags(&self, source: String) -> Result<JsValue, JsValue> {
        self.call(WasmGuestRequest::GetSongListTags { source })
            .await
    }

    #[wasm_bindgen(js_name = getSongLists)]
    pub async fn get_song_lists(
        &self,
        source: String,
        sort_id: String,
        tag_id: String,
        page: i32,
    ) -> Result<JsValue, JsValue> {
        self.call(WasmGuestRequest::GetSongLists {
            source,
            sort_id,
            tag_id,
            page,
        })
        .await
    }

    #[wasm_bindgen(js_name = getSongListDetail)]
    pub async fn get_song_list_detail(
        &self,
        source: String,
        id: String,
        page: i32,
    ) -> Result<JsValue, JsValue> {
        self.call(WasmGuestRequest::GetSongListDetail { source, id, page })
            .await
    }

    #[wasm_bindgen(js_name = searchSongLists)]
    pub async fn search_song_lists(
        &self,
        source: String,
        keyword: String,
        page: i32,
        limit: i32,
    ) -> Result<JsValue, JsValue> {
        self.call(WasmGuestRequest::SearchSongLists {
            source,
            keyword,
            page,
            limit,
        })
        .await
    }

    #[wasm_bindgen(js_name = getLyric)]
    pub async fn get_lyric(&self, source: String, track_js: JsValue) -> Result<JsValue, JsValue> {
        let track: MusicTrack =
            serde_wasm_bindgen::from_value(track_js).map_err(|e| JsValue::from_str(&e.to_string()))?;
        self.call(WasmGuestRequest::GetLyric { source, track }).await
    }

    #[wasm_bindgen(js_name = getComments)]
    pub async fn get_comments(
        &self,
        source: String,
        track_js: JsValue,
        page: i32,
        limit: i32,
    ) -> Result<JsValue, JsValue> {
        let track: MusicTrack =
            serde_wasm_bindgen::from_value(track_js).map_err(|e| JsValue::from_str(&e.to_string()))?;
        self.call(WasmGuestRequest::GetComments {
            source,
            track,
            page,
            limit,
        })
        .await
    }

    #[wasm_bindgen(js_name = getHotComments)]
    pub async fn get_hot_comments(
        &self,
        source: String,
        track_js: JsValue,
        page: i32,
        limit: i32,
    ) -> Result<JsValue, JsValue> {
        let track: MusicTrack =
            serde_wasm_bindgen::from_value(track_js).map_err(|e| JsValue::from_str(&e.to_string()))?;
        self.call(WasmGuestRequest::GetHotComments {
            source,
            track,
            page,
            limit,
        })
        .await
    }

    #[wasm_bindgen(js_name = getPicUrl)]
    pub async fn get_pic_url(&self, source: String, track_js: JsValue) -> Result<JsValue, JsValue> {
        let track: MusicTrack =
            serde_wasm_bindgen::from_value(track_js).map_err(|e| JsValue::from_str(&e.to_string()))?;
        self.call(WasmGuestRequest::GetPicUrl { source, track }).await
    }

    #[wasm_bindgen(js_name = findMatchingTracks)]
    pub fn find_matching_tracks(
        &self,
        target_js: JsValue,
        results_js: JsValue,
    ) -> Result<JsValue, JsValue> {
        let target: MusicTrack = serde_wasm_bindgen::from_value(target_js)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        let results: Vec<SearchMusicResult> = serde_wasm_bindgen::from_value(results_js)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        let matched = xmusic_sources::matcher::find_matching_tracks(&target, &results);
        serde_wasm_bindgen::to_value(&matched).map_err(|e| JsValue::from_str(&e.to_string()))
    }
}
