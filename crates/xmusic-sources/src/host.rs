use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use xmusic_protocol::{HttpHeader, HttpMethod, SdkError, SdkHttpRequest, SdkHttpResponse, SdkResult};

/// Abstract host capabilities required by all 5 music platform implementations.
///
/// - In `wasm-plugin` mode (`wasm32-unknown-unknown` inside `wasmi`), calls forward synchronously
///   to `xmusic_host::host_call` and resolve immediately (`std::future::ready`).
/// - In `xmusic-wasm-web` mode (Web browsers), `http` uses async JS `fetch` via `wasm-bindgen-futures`.
/// - In native Rust unit tests, `http` uses mock/real HTTP clients and `xmusic-crypto`.
pub trait SourceHost {
    fn http<'a>(
        &'a self,
        req: SdkHttpRequest,
    ) -> Pin<Box<dyn Future<Output = SdkResult<SdkHttpResponse>> + 'a>>;

    fn now_ms(&self) -> i64;
    fn random_bytes(&self, len: usize) -> Vec<u8>;

    fn kv_get(&self, key: &str) -> Option<String>;
    fn kv_set(&self, key: &str, value: &str);
    fn kv_remove_prefix(&self, prefix: &str);

    fn aes_ecb_encrypt(&self, plain: &[u8], key: &[u8]) -> SdkResult<Vec<u8>>;
    fn aes_ecb_decrypt(&self, cipher: &[u8], key: &[u8]) -> SdkResult<Vec<u8>>;
    fn aes_cbc_encrypt(&self, plain: &[u8], key: &[u8], iv: &[u8]) -> SdkResult<Vec<u8>>;
    fn rsa_no_padding_hex(&self, input: &[u8], pubkey_spki_b64: &str) -> SdkResult<String>;
    fn md5_hex(&self, data: &[u8]) -> SdkResult<String>;
    fn sha1_hex(&self, data: &[u8]) -> SdkResult<String>;
    fn zlib_inflate(&self, data: &[u8]) -> SdkResult<Vec<u8>>;
}

pub async fn http_get_text<H: SourceHost + ?Sized>(
    host: &H,
    url: &str,
    headers: &[(&str, &str)],
) -> SdkResult<SdkHttpResponse> {
    host.http(SdkHttpRequest {
        method: HttpMethod::Get,
        url: url.to_string(),
        headers: headers
            .iter()
            .map(|(k, v)| HttpHeader::new(*k, *v))
            .collect(),
        body: None,
        timeout_ms: 15_000,
        enforce_ssrf: false,
    })
    .await
}

pub async fn http_get_bytes<H: SourceHost + ?Sized>(
    host: &H,
    url: &str,
    headers: &[(&str, &str)],
) -> SdkResult<SdkHttpResponse> {
    http_get_text(host, url, headers).await
}

pub async fn http_post_json<H: SourceHost + ?Sized>(
    host: &H,
    url: &str,
    json_body: &str,
    headers: &[(&str, &str)],
) -> SdkResult<SdkHttpResponse> {
    let mut hdrs: Vec<HttpHeader> = headers
        .iter()
        .map(|(k, v)| HttpHeader::new(*k, *v))
        .collect();
    if !hdrs
        .iter()
        .any(|h| h.name.eq_ignore_ascii_case("content-type"))
    {
        hdrs.push(HttpHeader::new(
            "Content-Type",
            "application/json; charset=utf-8",
        ));
    }
    host.http(SdkHttpRequest {
        method: HttpMethod::Post,
        url: url.to_string(),
        headers: hdrs,
        body: Some(json_body.as_bytes().to_vec()),
        timeout_ms: 15_000,
        enforce_ssrf: false,
    })
    .await
}

pub async fn http_post_form<H: SourceHost + ?Sized>(
    host: &H,
    url: &str,
    form: &BTreeMap<String, String>,
    headers: &[(&str, &str)],
) -> SdkResult<SdkHttpResponse> {
    let encoded: String = form
        .iter()
        .map(|(k, v)| format!("{}={}", crate::helpers::url_encode(k), crate::helpers::url_encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let mut hdrs: Vec<HttpHeader> = headers
        .iter()
        .map(|(k, v)| HttpHeader::new(*k, *v))
        .collect();
    if !hdrs
        .iter()
        .any(|h| h.name.eq_ignore_ascii_case("content-type"))
    {
        hdrs.push(HttpHeader::new(
            "Content-Type",
            "application/x-www-form-urlencoded; charset=utf-8",
        ));
    }
    host.http(SdkHttpRequest {
        method: HttpMethod::Post,
        url: url.to_string(),
        headers: hdrs,
        body: Some(encoded.into_bytes()),
        timeout_ms: 15_000,
        enforce_ssrf: false,
    })
    .await
}

pub fn parse_json_body(resp: &SdkHttpResponse) -> SdkResult<serde_json::Value> {
    let text = resp.body_text();
    serde_json::from_str(&text)
        .map_err(|e| SdkError::parse(format!("Invalid JSON response: {e}")))
}
