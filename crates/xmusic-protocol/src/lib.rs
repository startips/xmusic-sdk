use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use thiserror::Error;

/// Binary/JSON contract version between `xmusic-core` host and hot-updatable `xmusic-sources.wasm`.
///
/// - ABI v1: JSON-serialized `WasmHostCall` / `WasmHostReturn`
/// - ABI v2: Binary-framed `host_call` wire format (zero JSON-array expansion for HTTP/crypto `Vec<u8>`)
pub const PROTOCOL_ABI_VERSION: u32 = 2;

/// Default rolling manifest channel hosted on the `xmusic-sdk` repository.
pub const DEFAULT_HOT_UPDATE_MANIFEST_URL: &str =
    "https://raw.githubusercontent.com/startips/xmusic-sdk/sources-channel/manifest.json";

/// Ordered built-in music sources.
pub const ORDERED_SOURCES: [&str; 5] = ["wy", "kw", "tx", "kg", "mg"];

#[derive(Debug, Error, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SdkError {
    #[error("Invalid input: {message}")]
    InvalidInput { message: String },
    #[error("Unsupported music source: {source_id}")]
    UnsupportedSource { source_id: String },
    #[error("Network error: {message}")]
    Network { message: String },
    #[error("HTTP {status_code}: {message}")]
    HttpStatus { status_code: u16, message: String },
    #[error("Parse error: {message}")]
    Parse { message: String },
    #[error("Crypto error: {message}")]
    Crypto { message: String },
    #[error("WASM runtime error: {message}")]
    WasmRuntime { message: String },
    #[error("Hot-update signature verification failed: {message}")]
    HotUpdateSignatureInvalid { message: String },
    #[error("Hot-update ABI incompatible (expected {expected}, got {actual})")]
    HotUpdateAbiIncompatible { expected: u32, actual: u32 },
    #[error("Hot-update failed: {message}")]
    HotUpdateFailed { message: String },
    #[error("Custom source not ready: {message}")]
    UserApiNotReady { message: String },
    #[error("Custom source failed: {message}")]
    UserApiFailed { message: String },
    #[error("Blocked SSRF / local network request: {message}")]
    SsrfBlocked { message: String },
    #[error("Request timed out: {message}")]
    Timeout { message: String },
    #[error("Request cancelled")]
    Cancelled,
    #[error("Internal error: {message}")]
    Internal { message: String },
}

impl SdkError {
    pub fn invalid_input(msg: impl Into<String>) -> Self {
        Self::InvalidInput {
            message: msg.into(),
        }
    }
    pub fn network(msg: impl Into<String>) -> Self {
        Self::Network {
            message: msg.into(),
        }
    }
    pub fn parse(msg: impl Into<String>) -> Self {
        Self::Parse {
            message: msg.into(),
        }
    }
    pub fn crypto(msg: impl Into<String>) -> Self {
        Self::Crypto {
            message: msg.into(),
        }
    }
    pub fn wasm(msg: impl Into<String>) -> Self {
        Self::WasmRuntime {
            message: msg.into(),
        }
    }
    pub fn internal(msg: impl Into<String>) -> Self {
        Self::Internal {
            message: msg.into(),
        }
    }
}

pub type SdkResult<T> = Result<T, SdkError>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QualityInfo {
    #[serde(rename = "type")]
    pub quality_type: String,
    #[serde(default)]
    pub size: Option<String>,
    #[serde(default)]
    pub hash: Option<String>,
}

impl QualityInfo {
    pub fn new(quality_type: impl Into<String>, size: Option<String>, hash: Option<String>) -> Self {
        Self {
            quality_type: quality_type.into(),
            size,
            hash,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MusicTrack {
    pub id: String,
    pub source: String,
    pub song_id: String,
    pub name: String,
    pub singer: String,
    pub album_name: String,
    #[serde(default)]
    pub album_id: Option<String>,
    #[serde(default)]
    pub interval: String,
    #[serde(default)]
    pub duration_sec: f64,
    #[serde(default)]
    pub img: Option<String>,
    #[serde(default)]
    pub qualities: Vec<QualityInfo>,
    #[serde(default)]
    pub hash: Option<String>,
    #[serde(default)]
    pub str_media_mid: Option<String>,
    #[serde(default)]
    pub album_mid: Option<String>,
    #[serde(default)]
    pub tx_song_id: Option<String>,
    #[serde(default)]
    pub copyright_id: Option<String>,
    #[serde(default)]
    pub lrc_url: Option<String>,
    #[serde(default)]
    pub mrc_url: Option<String>,
    #[serde(default)]
    pub trc_url: Option<String>,
}

impl MusicTrack {
    /// Produces the exact `toOldMusicInfo` schema expected by LX / Xmusic UserApi custom scripts.
    pub fn to_legacy_user_api_json(&self) -> serde_json::Value {
        let mut types_arr = Vec::with_capacity(self.qualities.len());
        let mut types_map = serde_json::Map::new();
        for q in &self.qualities {
            let mut arr_obj = serde_json::Map::new();
            arr_obj.insert("type".to_string(), serde_json::Value::String(q.quality_type.clone()));
            arr_obj.insert(
                "size".to_string(),
                q.size
                    .as_ref()
                    .map(|s| serde_json::Value::String(s.clone()))
                    .unwrap_or(serde_json::Value::Null),
            );
            if let Some(h) = q.hash.as_ref().filter(|s| !s.trim().is_empty()) {
                arr_obj.insert("hash".to_string(), serde_json::Value::String(h.clone()));
            }
            types_arr.push(serde_json::Value::Object(arr_obj));

            let mut map_obj = serde_json::Map::new();
            map_obj.insert(
                "size".to_string(),
                q.size
                    .as_ref()
                    .map(|s| serde_json::Value::String(s.clone()))
                    .unwrap_or(serde_json::Value::Null),
            );
            if let Some(h) = q.hash.as_ref().filter(|s| !s.trim().is_empty()) {
                map_obj.insert("hash".to_string(), serde_json::Value::String(h.clone()));
            }
            types_map.insert(q.quality_type.clone(), serde_json::Value::Object(map_obj));
        }

        let songmid_val = if self.source == "wy" || self.source == "kw" {
            if let Ok(num) = self.song_id.parse::<i64>() {
                serde_json::Value::Number(num.into())
            } else {
                serde_json::Value::String(self.song_id.clone())
            }
        } else {
            serde_json::Value::String(self.song_id.clone())
        };

        let mut root = serde_json::Map::new();
        root.insert("name".to_string(), serde_json::Value::String(self.name.clone()));
        root.insert("singer".to_string(), serde_json::Value::String(self.singer.clone()));
        root.insert("source".to_string(), serde_json::Value::String(self.source.clone()));
        root.insert("songmid".to_string(), songmid_val);
        root.insert("interval".to_string(), serde_json::Value::String(self.interval.clone()));
        root.insert("albumName".to_string(), serde_json::Value::String(self.album_name.clone()));
        root.insert(
            "albumId".to_string(),
            serde_json::Value::String(self.album_id.clone().unwrap_or_default()),
        );
        root.insert(
            "img".to_string(),
            serde_json::Value::String(self.img.clone().unwrap_or_default()),
        );
        root.insert("types".to_string(), serde_json::Value::Array(types_arr));
        root.insert("_types".to_string(), serde_json::Value::Object(types_map));
        root.insert("typeUrl".to_string(), serde_json::Value::Object(serde_json::Map::new()));

        match self.source.as_str() {
            "kg" => {
                root.insert(
                    "hash".to_string(),
                    serde_json::Value::String(self.hash.clone().unwrap_or_default()),
                );
            }
            "tx" => {
                root.insert(
                    "strMediaMid".to_string(),
                    serde_json::Value::String(self.str_media_mid.clone().unwrap_or_default()),
                );
                root.insert(
                    "albumMid".to_string(),
                    serde_json::Value::String(self.album_mid.clone().unwrap_or_default()),
                );
                let tx_id_val = match &self.tx_song_id {
                    Some(s) => match s.parse::<i64>() {
                        Ok(n) => serde_json::Value::Number(n.into()),
                        Err(_) => serde_json::Value::String(s.clone()),
                    },
                    None => serde_json::Value::String(String::new()),
                };
                root.insert("songId".to_string(), tx_id_val);
            }
            "mg" => {
                root.insert(
                    "copyrightId".to_string(),
                    serde_json::Value::String(self.copyright_id.clone().unwrap_or_default()),
                );
                root.insert(
                    "lrcUrl".to_string(),
                    serde_json::Value::String(self.lrc_url.clone().unwrap_or_default()),
                );
                root.insert(
                    "mrcUrl".to_string(),
                    serde_json::Value::String(self.mrc_url.clone().unwrap_or_default()),
                );
                root.insert(
                    "trcUrl".to_string(),
                    serde_json::Value::String(self.trc_url.clone().unwrap_or_default()),
                );
            }
            _ => {}
        }

        serde_json::Value::Object(root)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SearchMusicResult {
    pub source: String,
    pub list: Vec<MusicTrack>,
    pub total: i32,
    pub page: i32,
    pub limit: i32,
    pub all_page: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaderboardItem {
    pub id: String,
    pub name: String,
    pub bang_id: String,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LeaderboardDetailResult {
    pub source: String,
    pub list: Vec<MusicTrack>,
    pub total: i32,
    pub page: i32,
    pub limit: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SongListTag {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub parent_id: String,
    #[serde(default)]
    pub parent_name: String,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SongListTagGroup {
    pub name: String,
    pub list: Vec<SongListTag>,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SongListTagsResult {
    pub tags: Vec<SongListTagGroup>,
    pub hot_tags: Vec<SongListTag>,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SongListItem {
    pub id: String,
    pub name: String,
    pub author: String,
    #[serde(default)]
    pub img: Option<String>,
    #[serde(default)]
    pub play_count: Option<String>,
    #[serde(default)]
    pub time: String,
    #[serde(default)]
    pub total: i32,
    #[serde(default)]
    pub desc: Option<String>,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SongListPageResult {
    pub list: Vec<SongListItem>,
    pub total: i32,
    pub page: i32,
    pub limit: i32,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SongListDetailInfo {
    pub name: String,
    #[serde(default)]
    pub img: Option<String>,
    #[serde(default)]
    pub desc: Option<String>,
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub play_count: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SongListDetailResult {
    pub list: Vec<MusicTrack>,
    pub page: i32,
    pub limit: i32,
    pub total: i32,
    pub source: String,
    pub info: SongListDetailInfo,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LyricInfo {
    pub lyric: String,
    #[serde(default)]
    pub tlyric: String,
    #[serde(default)]
    pub rlyric: String,
    #[serde(default)]
    pub lxlyric: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommentItem {
    pub id: String,
    pub text: String,
    pub time_ms: i64,
    pub time_str: String,
    #[serde(default)]
    pub location: Option<String>,
    pub user_name: String,
    #[serde(default)]
    pub avatar: Option<String>,
    #[serde(default)]
    pub liked_count: Option<i32>,
    #[serde(default)]
    pub reply: Vec<CommentItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommentPageResult {
    pub source: String,
    pub comments: Vec<CommentItem>,
    pub total: i32,
    pub page: i32,
    pub limit: i32,
    pub max_page: i32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TxTrackRelationResult {
    pub similar_songs: Vec<MusicTrack>,
    pub related_playlists: Vec<SongListItem>,
}

// ============================================================================
// HTTP Host Contract
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Delete,
    Patch,
    Head,
}

impl HttpMethod {
    pub fn as_str(&self) -> &'static str {
        match self {
            HttpMethod::Get => "GET",
            HttpMethod::Post => "POST",
            HttpMethod::Put => "PUT",
            HttpMethod::Delete => "DELETE",
            HttpMethod::Patch => "PATCH",
            HttpMethod::Head => "HEAD",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s.trim().to_ascii_uppercase().as_str() {
            "POST" => HttpMethod::Post,
            "PUT" => HttpMethod::Put,
            "DELETE" => HttpMethod::Delete,
            "PATCH" => HttpMethod::Patch,
            "HEAD" => HttpMethod::Head,
            _ => HttpMethod::Get,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpHeader {
    pub name: String,
    pub value: String,
}

impl HttpHeader {
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdkHttpRequest {
    pub method: HttpMethod,
    pub url: String,
    #[serde(default)]
    pub headers: Vec<HttpHeader>,
    #[serde(default)]
    pub body: Option<Vec<u8>>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
    /// When `true`, client HTTP implementations should additionally verify redirect targets & direct TCP peer IPs.
    #[serde(default)]
    pub enforce_ssrf: bool,
}

fn default_timeout_ms() -> u32 {
    15_000
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdkHttpResponse {
    pub status_code: u16,
    #[serde(default)]
    pub status_message: String,
    #[serde(default)]
    pub headers: Vec<HttpHeader>,
    #[serde(default)]
    pub body: Vec<u8>,
    #[serde(default)]
    pub final_url: String,
}

impl SdkHttpResponse {
    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

// ============================================================================
// Hot Update Manifest & Bundle Metadata
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotUpdateManifest {
    pub schema_version: u32,
    pub abi_version: u32,
    pub sources_version: String,
    pub min_core_version: String,
    pub wasm_url: String,
    pub wasm_sha256: String,
    pub wasm_size: u64,
    pub published_at_ms: i64,
    #[serde(default)]
    pub release_notes: String,
    pub signature_ed25519_b64: String,
}

impl HotUpdateManifest {
    /// Deterministic canonical bytes signed by the Ed25519 release key.
    pub fn canonical_signing_message(&self) -> Vec<u8> {
        format!(
            "xmusic-sources-v1\n{}\n{}\n{}\n{}\n{}\n{}",
            self.abi_version,
            self.sources_version.trim(),
            self.min_core_version.trim(),
            self.wasm_sha256.trim().to_ascii_lowercase(),
            self.wasm_size,
            self.published_at_ms,
        )
        .into_bytes()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourcesBundleInfo {
    pub version: String,
    pub sha256: String,
    pub abi_version: u32,
    pub is_builtin: bool,
    pub loaded_at_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HotUpdateStatus {
    UpToDate,
    Updated,
    RolledBack,
    Disabled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotUpdateOutcome {
    pub status: HotUpdateStatus,
    pub active_bundle: SourcesBundleInfo,
    pub message: String,
}

// ============================================================================
// UserApi Custom Source Runtime Models
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedUserApiMeta {
    pub name: String,
    pub description: String,
    pub version: String,
    pub author: String,
    pub homepage: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserApiScriptInfo {
    pub id: String,
    pub name: String,
    pub description: String,
    pub version: String,
    pub author: String,
    pub homepage: String,
    pub script: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserApiSourceCap {
    pub actions: Vec<String>,
    pub qualities: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UserApiStatus {
    Idle,
    Initializing {
        api_id: String,
        name: String,
    },
    Ready {
        api_id: String,
        name: String,
        sources: HashMap<String, UserApiSourceCap>,
    },
    Failed {
        api_id: String,
        name: String,
        error: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedMusicUrl {
    pub url: String,
    pub actual_quality: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserApiLogEntry {
    pub level: String,
    pub message: String,
    pub timestamp_ms: i64,
}

// ============================================================================
// Host <-> WASM Guest Protocol Envelopes
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmPluginMetadata {
    pub sources_version: String,
    pub abi_version: u32,
    pub supported_sources: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum WasmGuestRequest {
    GetMetadata,
    SelfTest,
    SearchMusic {
        source: String,
        keyword: String,
        page: i32,
        limit: i32,
    },
    GetHotSearch {
        source: String,
    },
    GetSearchTips {
        source: String,
        keyword: String,
    },
    GetLeaderboards {
        source: String,
    },
    GetLeaderboardDetail {
        source: String,
        bang_id: String,
        page: i32,
    },
    GetSongListTags {
        source: String,
    },
    GetSongLists {
        source: String,
        sort_id: String,
        tag_id: String,
        page: i32,
    },
    GetSongListDetail {
        source: String,
        id: String,
        page: i32,
    },
    SearchSongLists {
        source: String,
        keyword: String,
        page: i32,
        limit: i32,
    },
    GetLyric {
        source: String,
        track: MusicTrack,
    },
    GetComments {
        source: String,
        track: MusicTrack,
        page: i32,
        limit: i32,
    },
    GetHotComments {
        source: String,
        track: MusicTrack,
        page: i32,
        limit: i32,
    },
    GetPicUrl {
        source: String,
        track: MusicTrack,
    },
    GetWyRelatedPlaylists {
        track: MusicTrack,
        limit: i32,
    },
    GetTxTrackRelations {
        track: MusicTrack,
        song_num: i32,
        playlist_num: i32,
    },
    ExtractMiguPlaylistId {
        raw: String,
    },
    FindMatchingTracks {
        target: MusicTrack,
        source_results: Vec<SearchMusicResult>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum WasmGuestResponse {
    Ok(serde_json::Value),
    Err(SdkError),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WasmHostCall {
    Http(SdkHttpRequest),
    NowMs,
    RandomBytes { len: usize },
    KvGet { key: String },
    KvSet { key: String, value: String },
    KvRemovePrefix { prefix: String },
    CryptoAesEcbEncrypt { plain: Vec<u8>, key: Vec<u8> },
    CryptoAesEcbDecrypt { cipher: Vec<u8>, key: Vec<u8> },
    CryptoAesCbcEncrypt { plain: Vec<u8>, key: Vec<u8>, iv: Vec<u8> },
    CryptoRsaNoPaddingHex { input: Vec<u8>, pubkey_spki_b64: String },
    CryptoMd5Hex { data: Vec<u8> },
    CryptoSha1Hex { data: Vec<u8> },
    CryptoZlibInflate { data: Vec<u8> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WasmHostReturn {
    Http(SdkHttpResponse),
    NowMs(i64),
    Bytes(Vec<u8>),
    Text(String),
    OptText(Option<String>),
    Unit,
    Err(SdkError),
}

// ============================================================================
// ABI v2 Binary Wire Codec for Host <-> WASM `host_call`
// ============================================================================
//
// Avoids `serde_json` encoding `Vec<u8>` as `[60,33,100,...]` (~4.4x bloat and
// billions of `wasmi` interpreter instructions on large HTTP bodies / lyrics).
//
// Frame layout:
//   tag = 0x00: [0x00][json bytes]
//   tag = 0x01: [0x01][meta_len: u32 LE][meta json][raw body bytes] (HTTP req/resp)
//   tag = 0x02..0x08: compact raw binary frames for `Bytes` and Crypto ops

const WIRE_TAG_JSON: u8 = 0x00;
const WIRE_TAG_HTTP: u8 = 0x01;
const WIRE_TAG_BYTES: u8 = 0x02;
const WIRE_TAG_MD5: u8 = 0x03;
const WIRE_TAG_SHA1: u8 = 0x04;
const WIRE_TAG_AES_ECB_ENC: u8 = 0x05;
const WIRE_TAG_AES_ECB_DEC: u8 = 0x06;
const WIRE_TAG_AES_CBC_ENC: u8 = 0x07;
const WIRE_TAG_RSA_NO_PAD: u8 = 0x08;

#[derive(Serialize, Deserialize)]
struct WireHttpRequestMeta {
    method: HttpMethod,
    url: String,
    #[serde(default)]
    headers: Vec<HttpHeader>,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u32,
    #[serde(default)]
    enforce_ssrf: bool,
    #[serde(default)]
    has_body: bool,
}

#[derive(Serialize, Deserialize)]
struct WireHttpResponseMeta {
    status_code: u16,
    #[serde(default)]
    status_message: String,
    #[serde(default)]
    headers: Vec<HttpHeader>,
    #[serde(default)]
    final_url: String,
}

fn wire_read_u32(buf: &[u8], offset: usize) -> SdkResult<usize> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| SdkError::wasm("Wire frame offset overflow"))?;
    if buf.len() < end {
        return Err(SdkError::wasm("Truncated wire frame header"));
    }
    let arr: [u8; 4] = [buf[offset], buf[offset + 1], buf[offset + 2], buf[offset + 3]];
    Ok(u32::from_le_bytes(arr) as usize)
}

fn wire_read_slice<'a>(buf: &'a [u8], offset: usize, len: usize) -> SdkResult<&'a [u8]> {
    let end = offset
        .checked_add(len)
        .ok_or_else(|| SdkError::wasm("Wire frame length overflow"))?;
    if buf.len() < end {
        return Err(SdkError::wasm("Truncated wire frame payload"));
    }
    Ok(&buf[offset..end])
}

impl WasmHostCall {
    pub fn encode_wire(&self) -> Result<Vec<u8>, serde_json::Error> {
        match self {
            WasmHostCall::Http(req) => {
                let meta = WireHttpRequestMeta {
                    method: req.method,
                    url: req.url.clone(),
                    headers: req.headers.clone(),
                    timeout_ms: req.timeout_ms,
                    enforce_ssrf: req.enforce_ssrf,
                    has_body: req.body.is_some(),
                };
                let meta_bytes = serde_json::to_vec(&meta)?;
                let body_bytes = req.body.as_deref().unwrap_or(&[]);
                let mut out = Vec::with_capacity(5 + meta_bytes.len() + body_bytes.len());
                out.push(WIRE_TAG_HTTP);
                out.extend_from_slice(&(meta_bytes.len() as u32).to_le_bytes());
                out.extend_from_slice(&meta_bytes);
                out.extend_from_slice(body_bytes);
                Ok(out)
            }
            WasmHostCall::CryptoZlibInflate { data } => {
                let mut out = Vec::with_capacity(1 + data.len());
                out.push(WIRE_TAG_BYTES);
                out.extend_from_slice(data);
                Ok(out)
            }
            WasmHostCall::CryptoMd5Hex { data } => {
                let mut out = Vec::with_capacity(1 + data.len());
                out.push(WIRE_TAG_MD5);
                out.extend_from_slice(data);
                Ok(out)
            }
            WasmHostCall::CryptoSha1Hex { data } => {
                let mut out = Vec::with_capacity(1 + data.len());
                out.push(WIRE_TAG_SHA1);
                out.extend_from_slice(data);
                Ok(out)
            }
            WasmHostCall::CryptoAesEcbEncrypt { plain, key } => {
                let mut out = Vec::with_capacity(5 + key.len() + plain.len());
                out.push(WIRE_TAG_AES_ECB_ENC);
                out.extend_from_slice(&(key.len() as u32).to_le_bytes());
                out.extend_from_slice(key);
                out.extend_from_slice(plain);
                Ok(out)
            }
            WasmHostCall::CryptoAesEcbDecrypt { cipher, key } => {
                let mut out = Vec::with_capacity(5 + key.len() + cipher.len());
                out.push(WIRE_TAG_AES_ECB_DEC);
                out.extend_from_slice(&(key.len() as u32).to_le_bytes());
                out.extend_from_slice(key);
                out.extend_from_slice(cipher);
                Ok(out)
            }
            WasmHostCall::CryptoAesCbcEncrypt { plain, key, iv } => {
                let mut out = Vec::with_capacity(9 + key.len() + iv.len() + plain.len());
                out.push(WIRE_TAG_AES_CBC_ENC);
                out.extend_from_slice(&(key.len() as u32).to_le_bytes());
                out.extend_from_slice(&(iv.len() as u32).to_le_bytes());
                out.extend_from_slice(key);
                out.extend_from_slice(iv);
                out.extend_from_slice(plain);
                Ok(out)
            }
            WasmHostCall::CryptoRsaNoPaddingHex {
                input,
                pubkey_spki_b64,
            } => {
                let pk = pubkey_spki_b64.as_bytes();
                let mut out = Vec::with_capacity(5 + pk.len() + input.len());
                out.push(WIRE_TAG_RSA_NO_PAD);
                out.extend_from_slice(&(pk.len() as u32).to_le_bytes());
                out.extend_from_slice(pk);
                out.extend_from_slice(input);
                Ok(out)
            }
            other => {
                let json = serde_json::to_vec(other)?;
                let mut out = Vec::with_capacity(1 + json.len());
                out.push(WIRE_TAG_JSON);
                out.extend_from_slice(&json);
                Ok(out)
            }
        }
    }

    pub fn decode_wire(buf: &[u8]) -> SdkResult<Self> {
        let Some(&tag) = buf.first() else {
            return Err(SdkError::wasm("Empty host_call wire frame"));
        };
        match tag {
            WIRE_TAG_JSON => serde_json::from_slice(&buf[1..])
                .map_err(|e| SdkError::wasm(format!("Malformed host_call JSON: {e}"))),
            WIRE_TAG_HTTP => {
                let meta_len = wire_read_u32(buf, 1)?;
                let meta_bytes = wire_read_slice(buf, 5, meta_len)?;
                let meta: WireHttpRequestMeta = serde_json::from_slice(meta_bytes)
                    .map_err(|e| SdkError::wasm(format!("Malformed HTTP request meta: {e}")))?;
                let body = if meta.has_body {
                    Some(buf[5 + meta_len..].to_vec())
                } else {
                    None
                };
                Ok(WasmHostCall::Http(SdkHttpRequest {
                    method: meta.method,
                    url: meta.url,
                    headers: meta.headers,
                    body,
                    timeout_ms: meta.timeout_ms,
                    enforce_ssrf: meta.enforce_ssrf,
                }))
            }
            WIRE_TAG_BYTES => Ok(WasmHostCall::CryptoZlibInflate {
                data: buf[1..].to_vec(),
            }),
            WIRE_TAG_MD5 => Ok(WasmHostCall::CryptoMd5Hex {
                data: buf[1..].to_vec(),
            }),
            WIRE_TAG_SHA1 => Ok(WasmHostCall::CryptoSha1Hex {
                data: buf[1..].to_vec(),
            }),
            WIRE_TAG_AES_ECB_ENC => {
                let key_len = wire_read_u32(buf, 1)?;
                let key = wire_read_slice(buf, 5, key_len)?.to_vec();
                let plain = buf[5 + key_len..].to_vec();
                Ok(WasmHostCall::CryptoAesEcbEncrypt { plain, key })
            }
            WIRE_TAG_AES_ECB_DEC => {
                let key_len = wire_read_u32(buf, 1)?;
                let key = wire_read_slice(buf, 5, key_len)?.to_vec();
                let cipher = buf[5 + key_len..].to_vec();
                Ok(WasmHostCall::CryptoAesEcbDecrypt { cipher, key })
            }
            WIRE_TAG_AES_CBC_ENC => {
                let key_len = wire_read_u32(buf, 1)?;
                let iv_len = wire_read_u32(buf, 5)?;
                let key = wire_read_slice(buf, 9, key_len)?.to_vec();
                let iv_off = 9 + key_len;
                let iv = wire_read_slice(buf, iv_off, iv_len)?.to_vec();
                let plain = buf[iv_off + iv_len..].to_vec();
                Ok(WasmHostCall::CryptoAesCbcEncrypt { plain, key, iv })
            }
            WIRE_TAG_RSA_NO_PAD => {
                let pk_len = wire_read_u32(buf, 1)?;
                let pk_bytes = wire_read_slice(buf, 5, pk_len)?;
                let pubkey_spki_b64 = String::from_utf8(pk_bytes.to_vec())
                    .map_err(|e| SdkError::wasm(format!("Invalid RSA pubkey UTF-8: {e}")))?;
                let input = buf[5 + pk_len..].to_vec();
                Ok(WasmHostCall::CryptoRsaNoPaddingHex {
                    input,
                    pubkey_spki_b64,
                })
            }
            other => Err(SdkError::wasm(format!(
                "Unknown host_call wire tag: 0x{other:02x}"
            ))),
        }
    }
}

impl WasmHostReturn {
    pub fn encode_wire(&self) -> Result<Vec<u8>, serde_json::Error> {
        match self {
            WasmHostReturn::Http(resp) => {
                let meta = WireHttpResponseMeta {
                    status_code: resp.status_code,
                    status_message: resp.status_message.clone(),
                    headers: resp.headers.clone(),
                    final_url: resp.final_url.clone(),
                };
                let meta_bytes = serde_json::to_vec(&meta)?;
                let mut out = Vec::with_capacity(5 + meta_bytes.len() + resp.body.len());
                out.push(WIRE_TAG_HTTP);
                out.extend_from_slice(&(meta_bytes.len() as u32).to_le_bytes());
                out.extend_from_slice(&meta_bytes);
                out.extend_from_slice(&resp.body);
                Ok(out)
            }
            WasmHostReturn::Bytes(bytes) => {
                let mut out = Vec::with_capacity(1 + bytes.len());
                out.push(WIRE_TAG_BYTES);
                out.extend_from_slice(bytes);
                Ok(out)
            }
            other => {
                let json = serde_json::to_vec(other)?;
                let mut out = Vec::with_capacity(1 + json.len());
                out.push(WIRE_TAG_JSON);
                out.extend_from_slice(&json);
                Ok(out)
            }
        }
    }

    pub fn decode_wire(buf: &[u8]) -> SdkResult<Self> {
        let Some(&tag) = buf.first() else {
            return Err(SdkError::wasm("Empty host_return wire frame"));
        };
        match tag {
            WIRE_TAG_JSON => serde_json::from_slice(&buf[1..])
                .map_err(|e| SdkError::wasm(format!("Malformed host_return JSON: {e}"))),
            WIRE_TAG_HTTP => {
                let meta_len = wire_read_u32(buf, 1)?;
                let meta_bytes = wire_read_slice(buf, 5, meta_len)?;
                let meta: WireHttpResponseMeta = serde_json::from_slice(meta_bytes)
                    .map_err(|e| SdkError::wasm(format!("Malformed HTTP response meta: {e}")))?;
                let body = buf[5 + meta_len..].to_vec();
                Ok(WasmHostReturn::Http(SdkHttpResponse {
                    status_code: meta.status_code,
                    status_message: meta.status_message,
                    headers: meta.headers,
                    body,
                    final_url: meta.final_url,
                }))
            }
            WIRE_TAG_BYTES => Ok(WasmHostReturn::Bytes(buf[1..].to_vec())),
            other => Err(SdkError::wasm(format!(
                "Unknown host_return wire tag: 0x{other:02x}"
            ))),
        }
    }
}

// ============================================================================
// Pure Formatting Utilities (zero chrono/OS dependency, safe inside WASM)
// ============================================================================

pub fn format_play_time(seconds: f64) -> String {
    if !seconds.is_finite() || seconds <= 0.0 {
        return "00:00".to_string();
    }
    let total_sec = seconds as i64;
    let mins = total_sec / 60;
    let secs = total_sec % 60;
    format!("{:02}:{:02}", mins, secs)
}

pub fn parse_interval_to_seconds(interval: &str) -> f64 {
    let trimmed = interval.trim();
    if trimmed.is_empty() {
        return 0.0;
    }
    let parts: Vec<&str> = trimmed.split(':').collect();
    match parts.len() {
        2 => {
            parts[0].parse::<f64>().unwrap_or(0.0) * 60.0 + parts[1].parse::<f64>().unwrap_or(0.0)
        }
        3 => {
            parts[0].parse::<f64>().unwrap_or(0.0) * 3600.0
                + parts[1].parse::<f64>().unwrap_or(0.0) * 60.0
                + parts[2].parse::<f64>().unwrap_or(0.0)
        }
        _ => trimmed.parse::<f64>().unwrap_or(0.0),
    }
}

pub fn format_file_size(bytes: Option<i64>) -> Option<String> {
    let b = bytes?;
    if b <= 0 {
        return None;
    }
    let d = b as f64;
    if b >= 1024 * 1024 * 1024 {
        Some(format!("{:.2}GB", d / (1024.0 * 1024.0 * 1024.0)))
    } else if b >= 1024 * 1024 {
        Some(format!("{:.1}MB", d / (1024.0 * 1024.0)))
    } else if b >= 1024 {
        Some(format!("{:.0}KB", d / 1024.0))
    } else {
        Some(format!("{}B", b))
    }
}

pub fn format_play_count(count: i64) -> String {
    if count >= 100_000_000 {
        format!("{:.1}亿", count as f64 / 100_000_000.0)
    } else if count >= 10_000 {
        format!("{:.1}万", count as f64 / 10_000.0)
    } else {
        count.to_string()
    }
}

/// Howard Hinnant's civil-from-days algorithm: converts Unix timestamp (ms) into UTC+8 `yyyy-MM-dd`.
pub fn format_unix_ms_ymd(ms: i64) -> String {
    if ms <= 0 {
        return String::new();
    }
    let (y, m, d, _, _) = unix_ms_to_ymdh_m(ms, 8 * 3600);
    format!("{:04}-{:02}-{:02}", y, m, d)
}

/// Converts Unix timestamp (ms) into UTC+8 `yyyy-MM-dd HH:mm`.
pub fn format_unix_ms_ymdh_m(ms: i64) -> String {
    if ms <= 0 {
        return String::new();
    }
    let (y, m, d, hh, mm) = unix_ms_to_ymdh_m(ms, 8 * 3600);
    format!("{:04}-{:02}-{:02} {:02}:{:02}", y, m, d, hh, mm)
}

fn unix_ms_to_ymdh_m(ms: i64, tz_offset_secs: i64) -> (i64, u32, u32, u32, u32) {
    let total_secs = ms.div_euclid(1000) + tz_offset_secs;
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400) as u32;
    let hh = secs_of_day / 3600;
    let mm = (secs_of_day % 3600) / 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32, hh, mm)
}

/// Parses `"yyyy-MM-dd HH:mm:ss"` (assumed UTC+8, e.g. Kugou comment timestamps) to Unix ms.
pub fn parse_datetime_ymdhms_to_ms(raw: &str) -> i64 {
    let s = raw.trim();
    if s.len() < 19 {
        return 0;
    }
    let bytes = s.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' || bytes[13] != b':' || bytes[16] != b':' {
        return 0;
    }
    let y: i64 = match s[0..4].parse() {
        Ok(v) => v,
        Err(_) => return 0,
    };
    let m: i64 = match s[5..7].parse() {
        Ok(v) => v,
        Err(_) => return 0,
    };
    let d: i64 = match s[8..10].parse() {
        Ok(v) => v,
        Err(_) => return 0,
    };
    let hh: i64 = match s[11..13].parse() {
        Ok(v) => v,
        Err(_) => return 0,
    };
    let mm: i64 = match s[14..16].parse() {
        Ok(v) => v,
        Err(_) => return 0,
    };
    let ss: i64 = match s[17..19].parse() {
        Ok(v) => v,
        Err(_) => return 0,
    };
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 59 {
        return 0;
    }
    // Inverse of civil-from-days
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = (y_adj - era * 400) as u64;
    let mp = (if m > 2 { m - 3 } else { m + 9 }) as u64;
    let doy = (153 * mp + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe as i64 - 719_468;
    let secs = days * 86_400 + hh * 3600 + mm * 60 + ss - 8 * 3600;
    secs * 1000
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_codec_roundtrips_all_host_calls_and_returns() {
        let calls = vec![
            WasmHostCall::Http(SdkHttpRequest {
                method: HttpMethod::Get,
                url: "https://example.com/a".to_string(),
                headers: vec![HttpHeader::new("User-Agent", "Xmusic")],
                body: None,
                timeout_ms: 15_000,
                enforce_ssrf: false,
            }),
            WasmHostCall::Http(SdkHttpRequest {
                method: HttpMethod::Post,
                url: "https://example.com/b".to_string(),
                headers: vec![HttpHeader::new("Content-Type", "application/octet-stream")],
                body: Some(vec![0, 1, 2, 254, 255]),
                timeout_ms: 8_000,
                enforce_ssrf: true,
            }),
            WasmHostCall::Http(SdkHttpRequest {
                method: HttpMethod::Post,
                url: "https://example.com/empty".to_string(),
                headers: vec![],
                body: Some(vec![]),
                timeout_ms: 5_000,
                enforce_ssrf: false,
            }),
            WasmHostCall::NowMs,
            WasmHostCall::RandomBytes { len: 32 },
            WasmHostCall::KvGet {
                key: "k1".to_string(),
            },
            WasmHostCall::KvSet {
                key: "k1".to_string(),
                value: "v1".to_string(),
            },
            WasmHostCall::KvRemovePrefix {
                prefix: "p_".to_string(),
            },
            WasmHostCall::CryptoAesEcbEncrypt {
                plain: b"hello".to_vec(),
                key: b"0123456789abcdef".to_vec(),
            },
            WasmHostCall::CryptoAesEcbDecrypt {
                cipher: vec![0xAA; 32],
                key: b"0123456789abcdef".to_vec(),
            },
            WasmHostCall::CryptoAesCbcEncrypt {
                plain: b"secret".to_vec(),
                key: b"0123456789abcdef".to_vec(),
                iv: b"fedcba9876543210".to_vec(),
            },
            WasmHostCall::CryptoRsaNoPaddingHex {
                input: vec![1, 2, 3, 4],
                pubkey_spki_b64: "MIIBIjANBgkq".to_string(),
            },
            WasmHostCall::CryptoMd5Hex {
                data: b"md5-input".to_vec(),
            },
            WasmHostCall::CryptoSha1Hex {
                data: b"sha1-input".to_vec(),
            },
            WasmHostCall::CryptoZlibInflate {
                data: vec![0x78, 0x9C, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01],
            },
        ];

        for call in calls {
            let encoded = call.encode_wire().expect("encode call");
            let decoded = WasmHostCall::decode_wire(&encoded).expect("decode call");
            assert_eq!(decoded, call);
        }

        let big_body: Vec<u8> = (0..2_000_000u32).map(|i| (i & 0xFF) as u8).collect();
        let big_http = WasmHostReturn::Http(SdkHttpResponse {
            status_code: 200,
            status_message: "OK".to_string(),
            headers: vec![HttpHeader::new("Content-Type", "text/html")],
            body: big_body.clone(),
            final_url: "https://example.com/big".to_string(),
        });
        let big_encoded = big_http.encode_wire().expect("encode big http");
        // Verify near-1:1 framing overhead (not 4.4x JSON integer array bloat)
        assert!(big_encoded.len() < big_body.len() + 512);
        assert_eq!(WasmHostReturn::decode_wire(&big_encoded).unwrap(), big_http);

        let returns = vec![
            WasmHostReturn::NowMs(1_766_000_000_000),
            WasmHostReturn::Bytes(vec![0, 127, 128, 255]),
            WasmHostReturn::Text("abc".to_string()),
            WasmHostReturn::OptText(Some("val".to_string())),
            WasmHostReturn::OptText(None),
            WasmHostReturn::Unit,
            WasmHostReturn::Err(SdkError::network("boom")),
        ];
        for ret in returns {
            let encoded = ret.encode_wire().expect("encode ret");
            let decoded = WasmHostReturn::decode_wire(&encoded).expect("decode ret");
            assert_eq!(decoded, ret);
        }

        assert!(WasmHostCall::decode_wire(&[]).is_err());
        assert!(WasmHostCall::decode_wire(&[0xFF]).is_err());
        assert!(WasmHostCall::decode_wire(&[WIRE_TAG_HTTP, 10, 0, 0, 0, b'{']).is_err());
        assert!(WasmHostReturn::decode_wire(&[]).is_err());
        assert!(WasmHostReturn::decode_wire(&[0xFF]).is_err());
        assert!(WasmHostReturn::decode_wire(&[WIRE_TAG_HTTP, 10, 0, 0, 0, b'{']).is_err());
    }
}
