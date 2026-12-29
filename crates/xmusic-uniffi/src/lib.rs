uniffi::setup_scaffolding!();

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use xmusic_core::{HostHttpClient, XmusicSdk, XmusicSdkConfig};
use xmusic_protocol as proto;

#[derive(uniffi::Error, thiserror::Error, Debug, Clone)]
pub enum NativeSdkError {
    #[error("Invalid input: {reason}")]
    InvalidInput { reason: String },
    #[error("Unsupported music source: {source_id}")]
    UnsupportedSource { source_id: String },
    #[error("Network error: {reason}")]
    Network { reason: String },
    #[error("HTTP {status_code}: {reason}")]
    HttpStatus { status_code: u16, reason: String },
    #[error("Parse error: {reason}")]
    Parse { reason: String },
    #[error("Crypto error: {reason}")]
    Crypto { reason: String },
    #[error("WASM runtime error: {reason}")]
    WasmRuntime { reason: String },
    #[error("Hot-update signature invalid: {reason}")]
    HotUpdateSignatureInvalid { reason: String },
    #[error("Hot-update ABI incompatible (expected {expected}, got {actual})")]
    HotUpdateAbiIncompatible { expected: u32, actual: u32 },
    #[error("Hot-update failed: {reason}")]
    HotUpdateFailed { reason: String },
    #[error("Custom source not ready: {reason}")]
    UserApiNotReady { reason: String },
    #[error("Custom source failed: {reason}")]
    UserApiFailed { reason: String },
    #[error("SSRF blocked: {reason}")]
    SsrfBlocked { reason: String },
    #[error("Timeout: {reason}")]
    Timeout { reason: String },
    #[error("Cancelled")]
    Cancelled,
    #[error("Internal error: {reason}")]
    Internal { reason: String },
}

impl From<proto::SdkError> for NativeSdkError {
    fn from(e: proto::SdkError) -> Self {
        match e {
            proto::SdkError::InvalidInput { message } => Self::InvalidInput { reason: message },
            proto::SdkError::UnsupportedSource { source_id } => Self::UnsupportedSource { source_id },
            proto::SdkError::Network { message } => Self::Network { reason: message },
            proto::SdkError::HttpStatus { status_code, message } => {
                Self::HttpStatus { status_code, reason: message }
            }
            proto::SdkError::Parse { message } => Self::Parse { reason: message },
            proto::SdkError::Crypto { message } => Self::Crypto { reason: message },
            proto::SdkError::WasmRuntime { message } => Self::WasmRuntime { reason: message },
            proto::SdkError::HotUpdateSignatureInvalid { message } => {
                Self::HotUpdateSignatureInvalid { reason: message }
            }
            proto::SdkError::HotUpdateAbiIncompatible { expected, actual } => {
                Self::HotUpdateAbiIncompatible { expected, actual }
            }
            proto::SdkError::HotUpdateFailed { message } => {
                Self::HotUpdateFailed { reason: message }
            }
            proto::SdkError::UserApiNotReady { message } => {
                Self::UserApiNotReady { reason: message }
            }
            proto::SdkError::UserApiFailed { message } => Self::UserApiFailed { reason: message },
            proto::SdkError::SsrfBlocked { message } => Self::SsrfBlocked { reason: message },
            proto::SdkError::Timeout { message } => Self::Timeout { reason: message },
            proto::SdkError::Cancelled => Self::Cancelled,
            proto::SdkError::Internal { message } => Self::Internal { reason: message },
        }
    }
}

impl From<NativeSdkError> for proto::SdkError {
    fn from(e: NativeSdkError) -> Self {
        match e {
            NativeSdkError::InvalidInput { reason } => Self::InvalidInput { message: reason },
            NativeSdkError::UnsupportedSource { source_id } => Self::UnsupportedSource { source_id },
            NativeSdkError::Network { reason } => Self::Network { message: reason },
            NativeSdkError::HttpStatus { status_code, reason } => {
                Self::HttpStatus { status_code, message: reason }
            }
            NativeSdkError::Parse { reason } => Self::Parse { message: reason },
            NativeSdkError::Crypto { reason } => Self::Crypto { message: reason },
            NativeSdkError::WasmRuntime { reason } => Self::WasmRuntime { message: reason },
            NativeSdkError::HotUpdateSignatureInvalid { reason } => {
                Self::HotUpdateSignatureInvalid { message: reason }
            }
            NativeSdkError::HotUpdateAbiIncompatible { expected, actual } => {
                Self::HotUpdateAbiIncompatible { expected, actual }
            }
            NativeSdkError::HotUpdateFailed { reason } => {
                Self::HotUpdateFailed { message: reason }
            }
            NativeSdkError::UserApiNotReady { reason } => {
                Self::UserApiNotReady { message: reason }
            }
            NativeSdkError::UserApiFailed { reason } => Self::UserApiFailed { message: reason },
            NativeSdkError::SsrfBlocked { reason } => Self::SsrfBlocked { message: reason },
            NativeSdkError::Timeout { reason } => Self::Timeout { message: reason },
            NativeSdkError::Cancelled => Self::Cancelled,
            NativeSdkError::Internal { reason } => Self::Internal { message: reason },
        }
    }
}

impl From<uniffi::UnexpectedUniFFICallbackError> for NativeSdkError {
    fn from(err: uniffi::UnexpectedUniFFICallbackError) -> Self {
        NativeSdkError::Network {
            reason: err.reason,
        }
    }
}

#[derive(uniffi::Enum, Debug, Clone, Copy)]
pub enum NativeHttpMethod {
    Get,
    Post,
    Put,
    Delete,
    Patch,
    Head,
}

#[derive(uniffi::Record, Debug, Clone)]
pub struct NativeHttpHeader {
    pub name: String,
    pub value: String,
}

#[derive(uniffi::Record, Debug, Clone)]
pub struct NativeHttpRequest {
    pub method: NativeHttpMethod,
    pub url: String,
    pub headers: Vec<NativeHttpHeader>,
    pub body: Option<Vec<u8>>,
    pub timeout_ms: u32,
    pub enforce_ssrf: bool,
}

#[derive(uniffi::Record, Debug, Clone)]
pub struct NativeHttpResponse {
    pub status_code: u16,
    pub status_message: String,
    pub headers: Vec<NativeHttpHeader>,
    pub body: Vec<u8>,
    pub final_url: String,
}

#[uniffi::export(callback_interface)]
pub trait NativeHttpClient: Send + Sync {
    fn execute(&self, request: NativeHttpRequest) -> Result<NativeHttpResponse, NativeSdkError>;
}

struct CallbackHttpAdapter(Box<dyn NativeHttpClient>);

impl HostHttpClient for CallbackHttpAdapter {
    fn execute(&self, request: proto::SdkHttpRequest) -> proto::SdkResult<proto::SdkHttpResponse> {
        let method = match request.method {
            proto::HttpMethod::Get => NativeHttpMethod::Get,
            proto::HttpMethod::Post => NativeHttpMethod::Post,
            proto::HttpMethod::Put => NativeHttpMethod::Put,
            proto::HttpMethod::Delete => NativeHttpMethod::Delete,
            proto::HttpMethod::Patch => NativeHttpMethod::Patch,
            proto::HttpMethod::Head => NativeHttpMethod::Head,
        };
        let req = NativeHttpRequest {
            method,
            url: request.url,
            headers: request
                .headers
                .into_iter()
                .map(|h| NativeHttpHeader {
                    name: h.name,
                    value: h.value,
                })
                .collect(),
            body: request.body,
            timeout_ms: request.timeout_ms,
            enforce_ssrf: request.enforce_ssrf,
        };
        let resp = self.0.execute(req).map_err(proto::SdkError::from)?;
        Ok(proto::SdkHttpResponse {
            status_code: resp.status_code,
            status_message: resp.status_message,
            headers: resp
                .headers
                .into_iter()
                .map(|h| proto::HttpHeader {
                    name: h.name,
                    value: h.value,
                })
                .collect(),
            body: resp.body,
            final_url: resp.final_url,
        })
    }
}

#[derive(uniffi::Record, Debug, Clone)]
pub struct NativeSdkConfig {
    pub cache_dir: Option<String>,
    pub hot_update_public_key_b64: Option<String>,
    pub hot_update_manifest_url: Option<String>,
}

#[derive(uniffi::Record, Debug, Clone)]
pub struct NativeQualityInfo {
    pub quality_type: String,
    pub size: Option<String>,
    pub hash: Option<String>,
}

#[derive(uniffi::Record, Debug, Clone)]
pub struct NativeMusicTrack {
    pub id: String,
    pub source: String,
    pub song_id: String,
    pub name: String,
    pub singer: String,
    pub album_name: String,
    pub album_id: Option<String>,
    pub interval: String,
    pub duration_sec: f64,
    pub img: Option<String>,
    pub qualities: Vec<NativeQualityInfo>,
    pub hash: Option<String>,
    pub str_media_mid: Option<String>,
    pub album_mid: Option<String>,
    pub tx_song_id: Option<String>,
    pub copyright_id: Option<String>,
    pub lrc_url: Option<String>,
    pub mrc_url: Option<String>,
    pub trc_url: Option<String>,
}

#[derive(uniffi::Record, Debug, Clone)]
pub struct NativeSearchMusicResult {
    pub source: String,
    pub list: Vec<NativeMusicTrack>,
    pub total: i32,
    pub page: i32,
    pub limit: i32,
    pub all_page: i32,
}

#[derive(uniffi::Record, Debug, Clone)]
pub struct NativeLeaderboardItem {
    pub id: String,
    pub name: String,
    pub bang_id: String,
    pub source: String,
}

#[derive(uniffi::Record, Debug, Clone)]
pub struct NativeLeaderboardDetailResult {
    pub source: String,
    pub list: Vec<NativeMusicTrack>,
    pub total: i32,
    pub page: i32,
    pub limit: i32,
}

#[derive(uniffi::Record, Debug, Clone)]
pub struct NativeSongListTag {
    pub id: String,
    pub name: String,
    pub parent_id: String,
    pub parent_name: String,
    pub source: String,
}

#[derive(uniffi::Record, Debug, Clone)]
pub struct NativeSongListTagGroup {
    pub name: String,
    pub list: Vec<NativeSongListTag>,
    pub source: String,
}

#[derive(uniffi::Record, Debug, Clone)]
pub struct NativeSongListTagsResult {
    pub tags: Vec<NativeSongListTagGroup>,
    pub hot_tags: Vec<NativeSongListTag>,
    pub source: String,
}

#[derive(uniffi::Record, Debug, Clone)]
pub struct NativeSongListItem {
    pub id: String,
    pub name: String,
    pub author: String,
    pub img: Option<String>,
    pub play_count: Option<String>,
    pub time: String,
    pub total: i32,
    pub desc: Option<String>,
    pub source: String,
}

#[derive(uniffi::Record, Debug, Clone)]
pub struct NativeSongListPageResult {
    pub list: Vec<NativeSongListItem>,
    pub total: i32,
    pub page: i32,
    pub limit: i32,
    pub source: String,
}

#[derive(uniffi::Record, Debug, Clone)]
pub struct NativeSongListDetailInfo {
    pub name: String,
    pub img: Option<String>,
    pub desc: Option<String>,
    pub author: String,
    pub play_count: Option<String>,
}

#[derive(uniffi::Record, Debug, Clone)]
pub struct NativeSongListDetailResult {
    pub list: Vec<NativeMusicTrack>,
    pub page: i32,
    pub limit: i32,
    pub total: i32,
    pub source: String,
    pub info: NativeSongListDetailInfo,
}

#[derive(uniffi::Record, Debug, Clone)]
pub struct NativeLyricInfo {
    pub lyric: String,
    pub tlyric: String,
    pub rlyric: String,
    pub lxlyric: String,
}

#[derive(uniffi::Record, Debug, Clone)]
pub struct NativeCommentItem {
    pub id: String,
    pub text: String,
    pub time_ms: i64,
    pub time_str: String,
    pub location: Option<String>,
    pub user_name: String,
    pub avatar: Option<String>,
    pub liked_count: Option<i32>,
    pub reply: Vec<NativeCommentItem>,
}

#[derive(uniffi::Record, Debug, Clone)]
pub struct NativeCommentPageResult {
    pub source: String,
    pub comments: Vec<NativeCommentItem>,
    pub total: i32,
    pub page: i32,
    pub limit: i32,
    pub max_page: i32,
}

#[derive(uniffi::Record, Debug, Clone)]
pub struct NativeTxTrackRelationResult {
    pub similar_songs: Vec<NativeMusicTrack>,
    pub related_playlists: Vec<NativeSongListItem>,
}

#[derive(uniffi::Record, Debug, Clone)]
pub struct NativeSourcesBundleInfo {
    pub version: String,
    pub sha256: String,
    pub abi_version: u32,
    pub is_builtin: bool,
    pub loaded_at_ms: i64,
}

#[derive(uniffi::Enum, Debug, Clone, Copy)]
pub enum NativeHotUpdateStatus {
    UpToDate,
    Updated,
    RolledBack,
    Disabled,
}

#[derive(uniffi::Record, Debug, Clone)]
pub struct NativeHotUpdateOutcome {
    pub status: NativeHotUpdateStatus,
    pub active_bundle: NativeSourcesBundleInfo,
    pub message: String,
}

#[derive(uniffi::Record, Debug, Clone)]
pub struct NativeParsedUserApiMeta {
    pub name: String,
    pub description: String,
    pub version: String,
    pub author: String,
    pub homepage: String,
}

#[derive(uniffi::Record, Debug, Clone)]
pub struct NativeUserApiScriptInfo {
    pub id: String,
    pub name: String,
    pub description: String,
    pub version: String,
    pub author: String,
    pub homepage: String,
    pub script: String,
}

#[derive(uniffi::Record, Debug, Clone)]
pub struct NativeUserApiSourceCap {
    pub actions: Vec<String>,
    pub qualities: Vec<String>,
}

#[derive(uniffi::Enum, Debug, Clone)]
pub enum NativeUserApiStatus {
    Idle,
    Initializing {
        api_id: String,
        name: String,
    },
    Ready {
        api_id: String,
        name: String,
        sources: HashMap<String, NativeUserApiSourceCap>,
    },
    Failed {
        api_id: String,
        name: String,
        error: String,
    },
}

#[derive(uniffi::Record, Debug, Clone)]
pub struct NativeResolvedMusicUrl {
    pub url: String,
    pub actual_quality: String,
}

#[derive(uniffi::Record, Debug, Clone)]
pub struct NativeUserApiLogEntry {
    pub level: String,
    pub message: String,
    pub timestamp_ms: i64,
}

// ============================================================================
// Conversions
// ============================================================================

impl From<proto::QualityInfo> for NativeQualityInfo {
    fn from(q: proto::QualityInfo) -> Self {
        Self {
            quality_type: q.quality_type,
            size: q.size,
            hash: q.hash,
        }
    }
}
impl From<NativeQualityInfo> for proto::QualityInfo {
    fn from(q: NativeQualityInfo) -> Self {
        Self {
            quality_type: q.quality_type,
            size: q.size,
            hash: q.hash,
        }
    }
}

impl From<proto::MusicTrack> for NativeMusicTrack {
    fn from(t: proto::MusicTrack) -> Self {
        Self {
            id: t.id,
            source: t.source,
            song_id: t.song_id,
            name: t.name,
            singer: t.singer,
            album_name: t.album_name,
            album_id: t.album_id,
            interval: t.interval,
            duration_sec: t.duration_sec,
            img: t.img,
            qualities: t.qualities.into_iter().map(Into::into).collect(),
            hash: t.hash,
            str_media_mid: t.str_media_mid,
            album_mid: t.album_mid,
            tx_song_id: t.tx_song_id,
            copyright_id: t.copyright_id,
            lrc_url: t.lrc_url,
            mrc_url: t.mrc_url,
            trc_url: t.trc_url,
        }
    }
}
impl From<NativeMusicTrack> for proto::MusicTrack {
    fn from(t: NativeMusicTrack) -> Self {
        Self {
            id: t.id,
            source: t.source,
            song_id: t.song_id,
            name: t.name,
            singer: t.singer,
            album_name: t.album_name,
            album_id: t.album_id,
            interval: t.interval,
            duration_sec: t.duration_sec,
            img: t.img,
            qualities: t.qualities.into_iter().map(Into::into).collect(),
            hash: t.hash,
            str_media_mid: t.str_media_mid,
            album_mid: t.album_mid,
            tx_song_id: t.tx_song_id,
            copyright_id: t.copyright_id,
            lrc_url: t.lrc_url,
            mrc_url: t.mrc_url,
            trc_url: t.trc_url,
        }
    }
}

impl From<proto::SearchMusicResult> for NativeSearchMusicResult {
    fn from(r: proto::SearchMusicResult) -> Self {
        Self {
            source: r.source,
            list: r.list.into_iter().map(Into::into).collect(),
            total: r.total,
            page: r.page,
            limit: r.limit,
            all_page: r.all_page,
        }
    }
}
impl From<NativeSearchMusicResult> for proto::SearchMusicResult {
    fn from(r: NativeSearchMusicResult) -> Self {
        Self {
            source: r.source,
            list: r.list.into_iter().map(Into::into).collect(),
            total: r.total,
            page: r.page,
            limit: r.limit,
            all_page: r.all_page,
        }
    }
}

impl From<proto::LeaderboardItem> for NativeLeaderboardItem {
    fn from(x: proto::LeaderboardItem) -> Self {
        Self {
            id: x.id,
            name: x.name,
            bang_id: x.bang_id,
            source: x.source,
        }
    }
}
impl From<proto::LeaderboardDetailResult> for NativeLeaderboardDetailResult {
    fn from(x: proto::LeaderboardDetailResult) -> Self {
        Self {
            source: x.source,
            list: x.list.into_iter().map(Into::into).collect(),
            total: x.total,
            page: x.page,
            limit: x.limit,
        }
    }
}
impl From<proto::SongListTag> for NativeSongListTag {
    fn from(x: proto::SongListTag) -> Self {
        Self {
            id: x.id,
            name: x.name,
            parent_id: x.parent_id,
            parent_name: x.parent_name,
            source: x.source,
        }
    }
}
impl From<proto::SongListTagGroup> for NativeSongListTagGroup {
    fn from(x: proto::SongListTagGroup) -> Self {
        Self {
            name: x.name,
            list: x.list.into_iter().map(Into::into).collect(),
            source: x.source,
        }
    }
}
impl From<proto::SongListTagsResult> for NativeSongListTagsResult {
    fn from(x: proto::SongListTagsResult) -> Self {
        Self {
            tags: x.tags.into_iter().map(Into::into).collect(),
            hot_tags: x.hot_tags.into_iter().map(Into::into).collect(),
            source: x.source,
        }
    }
}
impl From<proto::SongListItem> for NativeSongListItem {
    fn from(x: proto::SongListItem) -> Self {
        Self {
            id: x.id,
            name: x.name,
            author: x.author,
            img: x.img,
            play_count: x.play_count,
            time: x.time,
            total: x.total,
            desc: x.desc,
            source: x.source,
        }
    }
}
impl From<proto::SongListPageResult> for NativeSongListPageResult {
    fn from(x: proto::SongListPageResult) -> Self {
        Self {
            list: x.list.into_iter().map(Into::into).collect(),
            total: x.total,
            page: x.page,
            limit: x.limit,
            source: x.source,
        }
    }
}
impl From<proto::SongListDetailInfo> for NativeSongListDetailInfo {
    fn from(x: proto::SongListDetailInfo) -> Self {
        Self {
            name: x.name,
            img: x.img,
            desc: x.desc,
            author: x.author,
            play_count: x.play_count,
        }
    }
}
impl From<proto::SongListDetailResult> for NativeSongListDetailResult {
    fn from(x: proto::SongListDetailResult) -> Self {
        Self {
            list: x.list.into_iter().map(Into::into).collect(),
            page: x.page,
            limit: x.limit,
            total: x.total,
            source: x.source,
            info: x.info.into(),
        }
    }
}
impl From<proto::LyricInfo> for NativeLyricInfo {
    fn from(x: proto::LyricInfo) -> Self {
        Self {
            lyric: x.lyric,
            tlyric: x.tlyric,
            rlyric: x.rlyric,
            lxlyric: x.lxlyric,
        }
    }
}
impl From<proto::CommentItem> for NativeCommentItem {
    fn from(x: proto::CommentItem) -> Self {
        Self {
            id: x.id,
            text: x.text,
            time_ms: x.time_ms,
            time_str: x.time_str,
            location: x.location,
            user_name: x.user_name,
            avatar: x.avatar,
            liked_count: x.liked_count,
            reply: x.reply.into_iter().map(Into::into).collect(),
        }
    }
}
impl From<proto::CommentPageResult> for NativeCommentPageResult {
    fn from(x: proto::CommentPageResult) -> Self {
        Self {
            source: x.source,
            comments: x.comments.into_iter().map(Into::into).collect(),
            total: x.total,
            page: x.page,
            limit: x.limit,
            max_page: x.max_page,
        }
    }
}
impl From<proto::TxTrackRelationResult> for NativeTxTrackRelationResult {
    fn from(x: proto::TxTrackRelationResult) -> Self {
        Self {
            similar_songs: x.similar_songs.into_iter().map(Into::into).collect(),
            related_playlists: x.related_playlists.into_iter().map(Into::into).collect(),
        }
    }
}
impl From<proto::SourcesBundleInfo> for NativeSourcesBundleInfo {
    fn from(x: proto::SourcesBundleInfo) -> Self {
        Self {
            version: x.version,
            sha256: x.sha256,
            abi_version: x.abi_version,
            is_builtin: x.is_builtin,
            loaded_at_ms: x.loaded_at_ms,
        }
    }
}
impl From<proto::HotUpdateOutcome> for NativeHotUpdateOutcome {
    fn from(x: proto::HotUpdateOutcome) -> Self {
        Self {
            status: match x.status {
                proto::HotUpdateStatus::UpToDate => NativeHotUpdateStatus::UpToDate,
                proto::HotUpdateStatus::Updated => NativeHotUpdateStatus::Updated,
                proto::HotUpdateStatus::RolledBack => NativeHotUpdateStatus::RolledBack,
                proto::HotUpdateStatus::Disabled => NativeHotUpdateStatus::Disabled,
            },
            active_bundle: x.active_bundle.into(),
            message: x.message,
        }
    }
}
impl From<proto::ParsedUserApiMeta> for NativeParsedUserApiMeta {
    fn from(x: proto::ParsedUserApiMeta) -> Self {
        Self {
            name: x.name,
            description: x.description,
            version: x.version,
            author: x.author,
            homepage: x.homepage,
        }
    }
}
impl From<proto::UserApiStatus> for NativeUserApiStatus {
    fn from(x: proto::UserApiStatus) -> Self {
        match x {
            proto::UserApiStatus::Idle => Self::Idle,
            proto::UserApiStatus::Initializing { api_id, name } => {
                Self::Initializing { api_id, name }
            }
            proto::UserApiStatus::Ready {
                api_id,
                name,
                sources,
            } => Self::Ready {
                api_id,
                name,
                sources: sources
                    .into_iter()
                    .map(|(k, v)| {
                        (
                            k,
                            NativeUserApiSourceCap {
                                actions: v.actions,
                                qualities: v.qualities,
                            },
                        )
                    })
                    .collect(),
            },
            proto::UserApiStatus::Failed {
                api_id,
                name,
                error,
            } => Self::Failed {
                api_id,
                name,
                error,
            },
        }
    }
}

// ============================================================================
// Exported UniFFI Object & Top-Level Functions
// ============================================================================

#[derive(uniffi::Object)]
pub struct NativeXmusicSdk {
    inner: XmusicSdk,
}

#[uniffi::export]
impl NativeXmusicSdk {
    #[uniffi::constructor]
    pub fn new(
        http: Box<dyn NativeHttpClient>,
        config: NativeSdkConfig,
    ) -> Result<Arc<Self>, NativeSdkError> {
        let sdk = XmusicSdk::new(
            Arc::new(CallbackHttpAdapter(http)),
            XmusicSdkConfig {
                cache_dir: config.cache_dir.map(PathBuf::from),
                hot_update_public_key_b64: config.hot_update_public_key_b64,
                hot_update_manifest_url: config.hot_update_manifest_url,
            },
        )?;
        Ok(Arc::new(Self { inner: sdk }))
    }

    pub fn ordered_sources(&self) -> Vec<String> {
        self.inner.ordered_sources()
    }

    pub fn search_music(
        &self,
        source: String,
        keyword: String,
        page: i32,
        limit: i32,
    ) -> Result<NativeSearchMusicResult, NativeSdkError> {
        Ok(self.inner.search_music(&source, &keyword, page, limit)?.into())
    }

    pub fn search_aggregated(
        &self,
        keyword: String,
        page: i32,
        limit: i32,
    ) -> Result<NativeSearchMusicResult, NativeSdkError> {
        Ok(self.inner.search_aggregated(&keyword, page, limit)?.into())
    }

    pub fn get_hot_search(&self, source: String) -> Result<Vec<String>, NativeSdkError> {
        Ok(self.inner.get_hot_search(&source)?)
    }

    pub fn get_search_tips(&self, keyword: String) -> Result<Vec<String>, NativeSdkError> {
        Ok(self.inner.get_search_tips(&keyword)?)
    }

    pub fn get_search_tips_for_source(
        &self,
        source: String,
        keyword: String,
    ) -> Result<Vec<String>, NativeSdkError> {
        Ok(self.inner.get_search_tips_for_source(&source, &keyword)?)
    }

    pub fn get_leaderboards(
        &self,
        source: String,
    ) -> Result<Vec<NativeLeaderboardItem>, NativeSdkError> {
        Ok(self
            .inner
            .get_leaderboards(&source)?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    pub fn get_leaderboard_detail(
        &self,
        source: String,
        bang_id: String,
        page: i32,
    ) -> Result<NativeLeaderboardDetailResult, NativeSdkError> {
        Ok(self
            .inner
            .get_leaderboard_detail(&source, &bang_id, page)?
            .into())
    }

    pub fn get_song_list_tags(
        &self,
        source: String,
    ) -> Result<NativeSongListTagsResult, NativeSdkError> {
        Ok(self.inner.get_song_list_tags(&source)?.into())
    }

    pub fn get_song_lists(
        &self,
        source: String,
        sort_id: String,
        tag_id: String,
        page: i32,
    ) -> Result<NativeSongListPageResult, NativeSdkError> {
        Ok(self
            .inner
            .get_song_lists(&source, &sort_id, &tag_id, page)?
            .into())
    }

    pub fn get_song_list_detail(
        &self,
        source: String,
        id: String,
        page: i32,
    ) -> Result<NativeSongListDetailResult, NativeSdkError> {
        Ok(self.inner.get_song_list_detail(&source, &id, page)?.into())
    }

    pub fn search_song_lists(
        &self,
        source: String,
        keyword: String,
        page: i32,
        limit: i32,
    ) -> Result<NativeSongListPageResult, NativeSdkError> {
        Ok(self
            .inner
            .search_song_lists(&source, &keyword, page, limit)?
            .into())
    }

    pub fn get_lyric(
        &self,
        source: String,
        track: NativeMusicTrack,
    ) -> Result<NativeLyricInfo, NativeSdkError> {
        Ok(self.inner.get_lyric(&source, &track.into())?.into())
    }

    pub fn get_comments(
        &self,
        source: String,
        track: NativeMusicTrack,
        page: i32,
        limit: i32,
    ) -> Result<NativeCommentPageResult, NativeSdkError> {
        Ok(self
            .inner
            .get_comments(&source, &track.into(), page, limit)?
            .into())
    }

    pub fn get_hot_comments(
        &self,
        source: String,
        track: NativeMusicTrack,
        page: i32,
        limit: i32,
    ) -> Result<NativeCommentPageResult, NativeSdkError> {
        Ok(self
            .inner
            .get_hot_comments(&source, &track.into(), page, limit)?
            .into())
    }

    pub fn get_pic_url(
        &self,
        source: String,
        track: NativeMusicTrack,
    ) -> Result<Option<String>, NativeSdkError> {
        Ok(self.inner.get_pic_url(&source, &track.into())?)
    }

    pub fn get_wy_related_playlists(
        &self,
        track: NativeMusicTrack,
        limit: i32,
    ) -> Result<Vec<NativeSongListItem>, NativeSdkError> {
        Ok(self
            .inner
            .get_wy_related_playlists(&track.into(), limit)?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    pub fn get_tx_track_relations(
        &self,
        track: NativeMusicTrack,
        song_num: i32,
        playlist_num: i32,
    ) -> Result<NativeTxTrackRelationResult, NativeSdkError> {
        Ok(self
            .inner
            .get_tx_track_relations(&track.into(), song_num, playlist_num)?
            .into())
    }

    pub fn extract_migu_playlist_id(
        &self,
        raw: String,
    ) -> Result<Option<String>, NativeSdkError> {
        Ok(self.inner.extract_migu_playlist_id(&raw)?)
    }

    pub fn find_other_sources(
        &self,
        track: NativeMusicTrack,
        allowed_sources: Option<Vec<String>>,
        limit: i32,
    ) -> Result<Vec<NativeMusicTrack>, NativeSdkError> {
        Ok(self
            .inner
            .find_other_sources(&track.into(), allowed_sources, limit)?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    pub fn find_matching_tracks(
        &self,
        target: NativeMusicTrack,
        source_results: Vec<NativeSearchMusicResult>,
    ) -> Result<Vec<NativeMusicTrack>, NativeSdkError> {
        let converted: Vec<proto::SearchMusicResult> =
            source_results.into_iter().map(Into::into).collect();
        Ok(self
            .inner
            .find_matching_tracks(&target.into(), &converted)?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    // Hot Update APIs
    pub fn current_sources_info(&self) -> NativeSourcesBundleInfo {
        self.inner.current_sources_info().into()
    }

    pub fn check_and_apply_hot_update(
        &self,
        manifest_url_override: Option<String>,
    ) -> Result<NativeHotUpdateOutcome, NativeSdkError> {
        Ok(self
            .inner
            .check_and_apply_hot_update(manifest_url_override)?
            .into())
    }

    pub fn apply_hot_update_bytes(
        &self,
        manifest_json: String,
        wasm_bytes: Vec<u8>,
    ) -> Result<NativeHotUpdateOutcome, NativeSdkError> {
        Ok(self
            .inner
            .apply_hot_update_bytes(&manifest_json, &wasm_bytes)?
            .into())
    }

    pub fn rollback_to_builtin(&self) -> Result<NativeSourcesBundleInfo, NativeSdkError> {
        Ok(self.inner.rollback_to_builtin()?.into())
    }

    // UserApi Custom Source APIs (QuickJS-NG Zero-JIT)
    pub fn user_api_load_script(
        &self,
        info: NativeUserApiScriptInfo,
        timeout_ms: u64,
    ) -> NativeUserApiStatus {
        self.inner
            .user_api_load_script(
                proto::UserApiScriptInfo {
                    id: info.id,
                    name: info.name,
                    description: info.description,
                    version: info.version,
                    author: info.author,
                    homepage: info.homepage,
                    script: info.script,
                },
                timeout_ms,
            )
            .into()
    }

    pub fn user_api_load_script_by_id(
        &self,
        info: NativeUserApiScriptInfo,
        timeout_ms: u64,
        set_active: bool,
    ) -> NativeUserApiStatus {
        self.inner
            .user_api_load_script_by_id(
                proto::UserApiScriptInfo {
                    id: info.id,
                    name: info.name,
                    description: info.description,
                    version: info.version,
                    author: info.author,
                    homepage: info.homepage,
                    script: info.script,
                },
                timeout_ms,
                set_active,
            )
            .into()
    }

    pub fn user_api_set_active_script(&self, api_id: String) -> bool {
        self.inner.user_api_set_active_script(&api_id)
    }

    pub fn user_api_unload_script(&self) {
        self.inner.user_api_unload_script();
    }

    pub fn user_api_unload_script_by_id(&self, api_id: String) {
        self.inner.user_api_unload_script_by_id(&api_id);
    }

    pub fn user_api_status(&self) -> NativeUserApiStatus {
        self.inner.user_api_status().into()
    }

    pub fn user_api_status_by_id(&self, api_id: String) -> NativeUserApiStatus {
        self.inner.user_api_status_by_id(&api_id).into()
    }

    pub fn user_api_loaded_ids(&self) -> Vec<String> {
        self.inner.user_api_loaded_ids()
    }

    pub fn user_api_resolve_music_url(
        &self,
        track: NativeMusicTrack,
        preferred_quality: String,
        force_refresh: bool,
    ) -> Result<NativeResolvedMusicUrl, NativeSdkError> {
        let r =
            self.inner
                .user_api_resolve_music_url(&track.into(), &preferred_quality, force_refresh)?;
        Ok(NativeResolvedMusicUrl {
            url: r.url,
            actual_quality: r.actual_quality,
        })
    }

    pub fn user_api_resolve_music_url_by_id(
        &self,
        api_id: String,
        track: NativeMusicTrack,
        preferred_quality: String,
        force_refresh: bool,
    ) -> Result<NativeResolvedMusicUrl, NativeSdkError> {
        let r = self.inner.user_api_resolve_music_url_by_id(
            &api_id,
            &track.into(),
            &preferred_quality,
            force_refresh,
        )?;
        Ok(NativeResolvedMusicUrl {
            url: r.url,
            actual_quality: r.actual_quality,
        })
    }

    pub fn user_api_drain_logs(&self) -> Vec<NativeUserApiLogEntry> {
        self.inner
            .user_api_drain_logs()
            .into_iter()
            .map(|e| NativeUserApiLogEntry {
                level: e.level,
                message: e.message,
                timestamp_ms: e.timestamp_ms,
            })
            .collect()
    }

    pub fn user_api_set_allow_loopback_for_test(&self, allow: bool) {
        self.inner.user_api_set_allow_loopback_for_test(allow);
    }
}

#[uniffi::export]
pub fn parse_user_api_script_header(script: String) -> Option<NativeParsedUserApiMeta> {
    XmusicSdk::parse_script_header(&script).map(Into::into)
}

#[uniffi::export]
pub fn sdk_core_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

#[uniffi::export]
pub fn protocol_abi_version() -> u32 {
    proto::PROTOCOL_ABI_VERSION
}

#[uniffi::export]
pub fn default_hot_update_manifest_url() -> String {
    proto::DEFAULT_HOT_UPDATE_MANIFEST_URL.to_string()
}

#[uniffi::export]
pub fn track_to_legacy_user_api_json(track: NativeMusicTrack) -> String {
    let t: proto::MusicTrack = track.into();
    t.to_legacy_user_api_json().to_string()
}
