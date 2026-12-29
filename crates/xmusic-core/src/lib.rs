pub mod hot_update;
pub mod wasm_runtime;

use hot_update::{
    bundle_info, fetch_manifest_and_wasm, verify_manifest_signature, verify_wasm_payload,
    HotUpdateStorage, DEFAULT_HOT_UPDATE_PUBKEY_B64,
};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::thread;
use wasm_runtime::{CompiledWasmBundle, SharedKvCache};
use xmusic_protocol::{
    CommentPageResult, HotUpdateManifest, HotUpdateOutcome, HotUpdateStatus,
    LeaderboardDetailResult, LeaderboardItem, LyricInfo, MusicTrack, ParsedUserApiMeta,
    ResolvedMusicUrl, SdkError, SdkHttpRequest, SdkHttpResponse, SdkResult, SearchMusicResult,
    SongListDetailResult, SongListItem, SongListPageResult, SongListTagsResult, SourcesBundleInfo,
    TxTrackRelationResult, UserApiLogEntry, UserApiScriptInfo, UserApiStatus, WasmGuestRequest,
    DEFAULT_HOT_UPDATE_MANIFEST_URL, ORDERED_SOURCES,
};

pub use wasm_runtime::HostHttpClient;

/// Embedded default `xmusic-sources.wasm` built via `scripts/build-wasm-plugin.sh`.
pub const BUILTIN_SOURCES_WASM: &[u8] = include_bytes!("../assets/builtin_sources.wasm");

#[derive(Debug, Clone)]
pub struct XmusicSdkConfig {
    /// Directory where verified hot-updated `.wasm` bundles are persisted atomically.
    pub cache_dir: Option<PathBuf>,
    /// Override verifying Ed25519 public key (Base64 32 bytes). Defaults to production release key.
    pub hot_update_public_key_b64: Option<String>,
    /// Default manifest URL used when calling `check_and_apply_hot_update(None)`.
    pub hot_update_manifest_url: Option<String>,
}

impl Default for XmusicSdkConfig {
    fn default() -> Self {
        Self {
            cache_dir: None,
            hot_update_public_key_b64: None,
            hot_update_manifest_url: None,
        }
    }
}

#[cfg(feature = "user-api")]
struct HostToUserApiHttpAdapter(Arc<dyn HostHttpClient>);

#[cfg(feature = "user-api")]
impl xmusic_user_api::UserApiHttpExecutor for HostToUserApiHttpAdapter {
    fn execute(&self, req: SdkHttpRequest) -> SdkResult<SdkHttpResponse> {
        self.0.execute(req)
    }
}

/// Unified cross-platform Xmusic Music Source SDK facade.
///
/// Owns:
/// 1. `wasmi` pure-interpreter runtime running `xmusic-sources.wasm` (zero JIT, hot-updatable)
/// 2. Ed25519-verified atomic hot-update & rollback manager
/// 3. Concurrent aggregated search & cross-source matching
/// 4. Zero-JIT QuickJS-NG UserApi custom script runtime (`feature = "user-api"`)
pub struct XmusicSdk {
    http: Arc<dyn HostHttpClient>,
    kv: Arc<SharedKvCache>,
    storage: HotUpdateStorage,
    verifying_key_b64: String,
    default_manifest_url: String,
    active_bundle: RwLock<Arc<CompiledWasmBundle>>,
    #[cfg(feature = "user-api")]
    user_api: xmusic_user_api::UserApiRuntime,
}

impl XmusicSdk {
    pub fn new(http: Arc<dyn HostHttpClient>, config: XmusicSdkConfig) -> SdkResult<Self> {
        let kv = Arc::new(SharedKvCache::new());
        let verifying_key_b64 = config
            .hot_update_public_key_b64
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_HOT_UPDATE_PUBKEY_B64.to_string());
        let default_manifest_url = config
            .hot_update_manifest_url
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_HOT_UPDATE_MANIFEST_URL.to_string());
        let storage = HotUpdateStorage::new(config.cache_dir);

        let initial_bundle = if cfg!(feature = "hot-update") {
            match storage.try_load_cached(&verifying_key_b64, Arc::clone(&http), Arc::clone(&kv)) {
                Some(cached) => cached,
                None => CompiledWasmBundle::compile_and_verify(
                    BUILTIN_SOURCES_WASM,
                    true,
                    Arc::clone(&http),
                    Arc::clone(&kv),
                )?,
            }
        } else {
            CompiledWasmBundle::compile_and_verify(
                BUILTIN_SOURCES_WASM,
                true,
                Arc::clone(&http),
                Arc::clone(&kv),
            )?
        };

        #[cfg(feature = "user-api")]
        let user_api =
            xmusic_user_api::UserApiRuntime::new(Arc::new(HostToUserApiHttpAdapter(Arc::clone(
                &http,
            ))));

        Ok(Self {
            http,
            kv,
            storage,
            verifying_key_b64,
            default_manifest_url,
            active_bundle: RwLock::new(Arc::new(initial_bundle)),
            #[cfg(feature = "user-api")]
            user_api,
        })
    }

    pub fn ordered_sources(&self) -> Vec<String> {
        ORDERED_SOURCES.iter().map(|s| (*s).to_string()).collect()
    }

    fn current_bundle(&self) -> Arc<CompiledWasmBundle> {
        Arc::clone(&self.active_bundle.read().unwrap())
    }

    fn invoke_typed<T: serde::de::DeserializeOwned>(&self, req: WasmGuestRequest) -> SdkResult<T> {
        let bundle = self.current_bundle();
        let val = bundle.invoke(req, Arc::clone(&self.http), Arc::clone(&self.kv))?;
        serde_json::from_value(val)
            .map_err(|e| SdkError::parse(format!("Failed to decode WASM response: {e}")))
    }

    // ========================================================================
    // Built-in 5 Platform Source Methods (all 13+ methods)
    // ========================================================================

    pub fn search_music(
        &self,
        source: &str,
        keyword: &str,
        page: i32,
        limit: i32,
    ) -> SdkResult<SearchMusicResult> {
        self.invoke_typed(WasmGuestRequest::SearchMusic {
            source: source.to_string(),
            keyword: keyword.to_string(),
            page,
            limit,
        })
    }

    pub fn get_hot_search(&self, source: &str) -> SdkResult<Vec<String>> {
        self.invoke_typed(WasmGuestRequest::GetHotSearch {
            source: source.to_string(),
        })
    }

    pub fn get_search_tips(&self, keyword: &str) -> SdkResult<Vec<String>> {
        self.get_search_tips_for_source("kg", keyword)
    }

    pub fn get_search_tips_for_source(&self, source: &str, keyword: &str) -> SdkResult<Vec<String>> {
        self.invoke_typed(WasmGuestRequest::GetSearchTips {
            source: source.to_string(),
            keyword: keyword.to_string(),
        })
    }

    pub fn get_leaderboards(&self, source: &str) -> SdkResult<Vec<LeaderboardItem>> {
        self.invoke_typed(WasmGuestRequest::GetLeaderboards {
            source: source.to_string(),
        })
    }

    pub fn get_leaderboard_detail(
        &self,
        source: &str,
        bang_id: &str,
        page: i32,
    ) -> SdkResult<LeaderboardDetailResult> {
        self.invoke_typed(WasmGuestRequest::GetLeaderboardDetail {
            source: source.to_string(),
            bang_id: bang_id.to_string(),
            page,
        })
    }

    pub fn get_song_list_tags(&self, source: &str) -> SdkResult<SongListTagsResult> {
        self.invoke_typed(WasmGuestRequest::GetSongListTags {
            source: source.to_string(),
        })
    }

    pub fn get_song_lists(
        &self,
        source: &str,
        sort_id: &str,
        tag_id: &str,
        page: i32,
    ) -> SdkResult<SongListPageResult> {
        self.invoke_typed(WasmGuestRequest::GetSongLists {
            source: source.to_string(),
            sort_id: sort_id.to_string(),
            tag_id: tag_id.to_string(),
            page,
        })
    }

    pub fn get_song_list_detail(
        &self,
        source: &str,
        id: &str,
        page: i32,
    ) -> SdkResult<SongListDetailResult> {
        self.invoke_typed(WasmGuestRequest::GetSongListDetail {
            source: source.to_string(),
            id: id.to_string(),
            page,
        })
    }

    pub fn search_song_lists(
        &self,
        source: &str,
        keyword: &str,
        page: i32,
        limit: i32,
    ) -> SdkResult<SongListPageResult> {
        self.invoke_typed(WasmGuestRequest::SearchSongLists {
            source: source.to_string(),
            keyword: keyword.to_string(),
            page,
            limit,
        })
    }

    pub fn get_lyric(&self, source: &str, track: &MusicTrack) -> SdkResult<LyricInfo> {
        self.invoke_typed(WasmGuestRequest::GetLyric {
            source: source.to_string(),
            track: track.clone(),
        })
    }

    pub fn get_comments(
        &self,
        source: &str,
        track: &MusicTrack,
        page: i32,
        limit: i32,
    ) -> SdkResult<CommentPageResult> {
        self.invoke_typed(WasmGuestRequest::GetComments {
            source: source.to_string(),
            track: track.clone(),
            page,
            limit,
        })
    }

    pub fn get_hot_comments(
        &self,
        source: &str,
        track: &MusicTrack,
        page: i32,
        limit: i32,
    ) -> SdkResult<CommentPageResult> {
        self.invoke_typed(WasmGuestRequest::GetHotComments {
            source: source.to_string(),
            track: track.clone(),
            page,
            limit,
        })
    }

    pub fn get_pic_url(&self, source: &str, track: &MusicTrack) -> SdkResult<Option<String>> {
        self.invoke_typed(WasmGuestRequest::GetPicUrl {
            source: source.to_string(),
            track: track.clone(),
        })
    }

    pub fn get_wy_related_playlists(
        &self,
        track: &MusicTrack,
        limit: i32,
    ) -> SdkResult<Vec<SongListItem>> {
        self.invoke_typed(WasmGuestRequest::GetWyRelatedPlaylists {
            track: track.clone(),
            limit,
        })
    }

    pub fn get_tx_track_relations(
        &self,
        track: &MusicTrack,
        song_num: i32,
        playlist_num: i32,
    ) -> SdkResult<TxTrackRelationResult> {
        self.invoke_typed(WasmGuestRequest::GetTxTrackRelations {
            track: track.clone(),
            song_num,
            playlist_num,
        })
    }

    pub fn extract_migu_playlist_id(&self, raw: &str) -> SdkResult<Option<String>> {
        self.invoke_typed(WasmGuestRequest::ExtractMiguPlaylistId {
            raw: raw.to_string(),
        })
    }

    pub fn find_matching_tracks(
        &self,
        target: &MusicTrack,
        source_results: &[SearchMusicResult],
    ) -> SdkResult<Vec<MusicTrack>> {
        self.invoke_typed(WasmGuestRequest::FindMatchingTracks {
            target: target.clone(),
            source_results: source_results.to_vec(),
        })
    }

    /// Concurrently searches all 5 sources on parallel worker threads and interleaves round-robin.
    pub fn search_aggregated(
        &self,
        keyword: &str,
        page: i32,
        limit: i32,
    ) -> SdkResult<SearchMusicResult> {
        let bundle = self.current_bundle();
        let outcomes: Vec<(&str, SdkResult<SearchMusicResult>)> = thread::scope(|s| {
            let handles: Vec<_> = ORDERED_SOURCES
                .iter()
                .map(|&src| {
                    let b = Arc::clone(&bundle);
                    let http = Arc::clone(&self.http);
                    let kv = Arc::clone(&self.kv);
                    let kw = keyword.to_string();
                    s.spawn(move || {
                        let req = WasmGuestRequest::SearchMusic {
                            source: src.to_string(),
                            keyword: kw,
                            page,
                            limit,
                        };
                        let res = b.invoke(req, http, kv).and_then(|v| {
                            serde_json::from_value::<SearchMusicResult>(v)
                                .map_err(|e| SdkError::parse(e.to_string()))
                        });
                        (src, res)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| {
                    h.join()
                        .unwrap_or_else(|_| ("", Err(SdkError::internal("worker panicked"))))
                })
                .collect()
        });

        let mut by_source: HashMap<&str, SearchMusicResult> = HashMap::new();
        let mut first_err: Option<SdkError> = None;
        for (src, outcome) in outcomes {
            match outcome {
                Ok(res) => {
                    by_source.insert(src, res);
                }
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
        let ordered_results: Vec<SearchMusicResult> = ORDERED_SOURCES
            .iter()
            .filter_map(|src| by_source.remove(src))
            .collect();
        if ordered_results.is_empty() {
            if let Some(err) = first_err {
                return Err(err);
            }
        }

        let max_len = ordered_results
            .iter()
            .map(|r| r.list.len())
            .max()
            .unwrap_or(0);
        let mut interleaved = Vec::new();
        for i in 0..max_len {
            for res in &ordered_results {
                if let Some(track) = res.list.get(i) {
                    interleaved.push(track.clone());
                }
            }
        }
        Ok(SearchMusicResult {
            source: "all".to_string(),
            list: interleaved,
            total: ordered_results.iter().map(|r| r.total).sum(),
            page,
            limit,
            all_page: ordered_results
                .iter()
                .map(|r| r.all_page)
                .max()
                .unwrap_or(1),
        })
    }

    /// Concurrently searches candidate platforms and ranks matching equivalent tracks.
    pub fn find_other_sources(
        &self,
        track: &MusicTrack,
        allowed_sources: Option<Vec<String>>,
        limit: i32,
    ) -> SdkResult<Vec<MusicTrack>> {
        let query = format!("{} {}", track.name.trim(), track.singer.trim())
            .trim()
            .to_string();
        if query.is_empty() {
            return Ok(Vec::new());
        }
        let allowed_set: Option<HashSet<String>> =
            allowed_sources.map(|v| v.into_iter().collect());
        let candidates: Vec<&str> = ORDERED_SOURCES
            .iter()
            .copied()
            .filter(|&src| {
                src != track.source
                    && allowed_set
                        .as_ref()
                        .map(|s| s.contains(src))
                        .unwrap_or(true)
            })
            .collect();
        if candidates.is_empty() {
            return Ok(Vec::new());
        }

        let bundle = self.current_bundle();
        let results: Vec<SearchMusicResult> = thread::scope(|s| {
            let handles: Vec<_> = candidates
                .into_iter()
                .map(|src| {
                    let b = Arc::clone(&bundle);
                    let http = Arc::clone(&self.http);
                    let kv = Arc::clone(&self.kv);
                    let q = query.clone();
                    s.spawn(move || {
                        let req = WasmGuestRequest::SearchMusic {
                            source: src.to_string(),
                            keyword: q,
                            page: 1,
                            limit,
                        };
                        b.invoke(req, http, kv)
                            .ok()
                            .and_then(|v| serde_json::from_value::<SearchMusicResult>(v).ok())
                    })
                })
                .collect();
            handles
                .into_iter()
                .filter_map(|h| h.join().ok().flatten())
                .collect()
        });

        self.find_matching_tracks(track, &results)
    }

    // ========================================================================
    // Hot Update Management (Ed25519 Signed WASM Live Swap + Rollback)
    // ========================================================================

    pub fn current_sources_info(&self) -> SourcesBundleInfo {
        bundle_info(&self.current_bundle())
    }

    pub fn check_and_apply_hot_update(
        &self,
        manifest_url_override: Option<String>,
    ) -> SdkResult<HotUpdateOutcome> {
        let current = self.current_bundle();
        if !cfg!(feature = "hot-update") {
            return Ok(hot_update::make_disabled_outcome(&current));
        }
        let url = manifest_url_override
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| self.default_manifest_url.clone());

        let Some((manifest, manifest_json, wasm_bytes)) =
            fetch_manifest_and_wasm(&self.http, &url, &self.verifying_key_b64, &current.sha256)?
        else {
            return Ok(HotUpdateOutcome {
                status: HotUpdateStatus::UpToDate,
                active_bundle: bundle_info(&current),
                message: format!("Already on latest sources v{}", current.metadata.sources_version),
            });
        };

        self.install_verified_bundle(&manifest, &manifest_json, &wasm_bytes)
    }

    /// Applies a pre-fetched manifest + WASM bundle directly (great for custom mirrors & tests).
    pub fn apply_hot_update_bytes(
        &self,
        manifest_json: &str,
        wasm_bytes: &[u8],
    ) -> SdkResult<HotUpdateOutcome> {
        let current = self.current_bundle();
        if !cfg!(feature = "hot-update") {
            return Ok(hot_update::make_disabled_outcome(&current));
        }
        let manifest: HotUpdateManifest =
            serde_json::from_str(manifest_json).map_err(|e| SdkError::Parse {
                message: format!("Invalid hot-update manifest JSON: {e}"),
            })?;
        verify_manifest_signature(&manifest, &self.verifying_key_b64)?;
        verify_wasm_payload(&manifest, wasm_bytes)?;
        if current.sha256.eq_ignore_ascii_case(manifest.wasm_sha256.trim()) {
            return Ok(HotUpdateOutcome {
                status: HotUpdateStatus::UpToDate,
                active_bundle: bundle_info(&current),
                message: format!("Already on sources v{}", current.metadata.sources_version),
            });
        }
        self.install_verified_bundle(&manifest, manifest_json, wasm_bytes)
    }

    fn install_verified_bundle(
        &self,
        manifest: &HotUpdateManifest,
        manifest_json: &str,
        wasm_bytes: &[u8],
    ) -> SdkResult<HotUpdateOutcome> {
        // Compile and run sandboxed SelfTest BEFORE touching disk or swapping active module!
        let new_bundle = CompiledWasmBundle::compile_and_verify(
            wasm_bytes,
            false,
            Arc::clone(&self.http),
            Arc::clone(&self.kv),
        )?;
        self.storage.save_atomic(manifest_json, wasm_bytes)?;
        let info = bundle_info(&new_bundle);
        *self.active_bundle.write().unwrap() = Arc::new(new_bundle);
        self.kv.clear();
        Ok(HotUpdateOutcome {
            status: HotUpdateStatus::Updated,
            active_bundle: info,
            message: format!("Updated sources to v{}", manifest.sources_version),
        })
    }

    pub fn rollback_to_builtin(&self) -> SdkResult<SourcesBundleInfo> {
        let _ = self.storage.clear();
        let builtin = CompiledWasmBundle::compile_and_verify(
            BUILTIN_SOURCES_WASM,
            true,
            Arc::clone(&self.http),
            Arc::clone(&self.kv),
        )?;
        let info = bundle_info(&builtin);
        *self.active_bundle.write().unwrap() = Arc::new(builtin);
        self.kv.clear();
        Ok(info)
    }

    // ========================================================================
    // UserApi Custom Source Runtime (QuickJS-NG, Zero JIT)
    // ========================================================================

    pub fn parse_script_header(script: &str) -> Option<ParsedUserApiMeta> {
        #[cfg(feature = "user-api")]
        {
            xmusic_user_api::parse_script_header(script)
        }
        #[cfg(not(feature = "user-api"))]
        {
            let _ = script;
            None
        }
    }

    pub fn user_api_load_script(&self, info: UserApiScriptInfo, timeout_ms: u64) -> UserApiStatus {
        #[cfg(feature = "user-api")]
        {
            self.user_api.load_script(info, timeout_ms)
        }
        #[cfg(not(feature = "user-api"))]
        {
            UserApiStatus::Failed {
                api_id: info.id,
                name: info.name,
                error: "user-api feature disabled".to_string(),
            }
        }
    }

    pub fn user_api_load_script_by_id(
        &self,
        info: UserApiScriptInfo,
        timeout_ms: u64,
        set_active: bool,
    ) -> UserApiStatus {
        #[cfg(feature = "user-api")]
        {
            self.user_api.load_script_by_id(info, timeout_ms, set_active)
        }
        #[cfg(not(feature = "user-api"))]
        {
            let _ = set_active;
            UserApiStatus::Failed {
                api_id: info.id,
                name: info.name,
                error: "user-api feature disabled".to_string(),
            }
        }
    }

    pub fn user_api_set_active_script(&self, api_id: &str) -> bool {
        #[cfg(feature = "user-api")]
        {
            self.user_api.set_active_script(api_id)
        }
        #[cfg(not(feature = "user-api"))]
        {
            let _ = api_id;
            false
        }
    }

    pub fn user_api_unload_script(&self) {
        #[cfg(feature = "user-api")]
        self.user_api.unload_script();
    }

    pub fn user_api_unload_script_by_id(&self, api_id: &str) {
        #[cfg(feature = "user-api")]
        self.user_api.unload_script_by_id(api_id);
        #[cfg(not(feature = "user-api"))]
        let _ = api_id;
    }

    pub fn user_api_status(&self) -> UserApiStatus {
        #[cfg(feature = "user-api")]
        {
            self.user_api.status()
        }
        #[cfg(not(feature = "user-api"))]
        {
            UserApiStatus::Idle
        }
    }

    pub fn user_api_status_by_id(&self, api_id: &str) -> UserApiStatus {
        #[cfg(feature = "user-api")]
        {
            self.user_api.status_by_id(api_id)
        }
        #[cfg(not(feature = "user-api"))]
        {
            let _ = api_id;
            UserApiStatus::Idle
        }
    }

    pub fn user_api_loaded_ids(&self) -> Vec<String> {
        #[cfg(feature = "user-api")]
        {
            self.user_api.loaded_api_ids()
        }
        #[cfg(not(feature = "user-api"))]
        {
            Vec::new()
        }
    }

    pub fn user_api_resolve_music_url(
        &self,
        track: &MusicTrack,
        preferred_quality: &str,
        force_refresh: bool,
    ) -> SdkResult<ResolvedMusicUrl> {
        #[cfg(feature = "user-api")]
        {
            self.user_api
                .resolve_music_url(track, preferred_quality, force_refresh)
        }
        #[cfg(not(feature = "user-api"))]
        {
            let _ = (track, preferred_quality, force_refresh);
            Err(SdkError::UserApiNotReady {
                message: "user-api feature disabled".to_string(),
            })
        }
    }

    pub fn user_api_resolve_music_url_by_id(
        &self,
        api_id: &str,
        track: &MusicTrack,
        preferred_quality: &str,
        force_refresh: bool,
    ) -> SdkResult<ResolvedMusicUrl> {
        #[cfg(feature = "user-api")]
        {
            self.user_api.resolve_music_url_by_id(
                api_id,
                track,
                preferred_quality,
                force_refresh,
            )
        }
        #[cfg(not(feature = "user-api"))]
        {
            let _ = (api_id, track, preferred_quality, force_refresh);
            Err(SdkError::UserApiNotReady {
                message: "user-api feature disabled".to_string(),
            })
        }
    }

    pub fn user_api_drain_logs(&self) -> Vec<UserApiLogEntry> {
        #[cfg(feature = "user-api")]
        {
            self.user_api.drain_logs()
        }
        #[cfg(not(feature = "user-api"))]
        {
            Vec::new()
        }
    }

    pub fn user_api_set_allow_loopback_for_test(&self, allow: bool) {
        #[cfg(feature = "user-api")]
        self.user_api.set_allow_loopback_for_test(allow);
        #[cfg(not(feature = "user-api"))]
        let _ = allow;
    }
}
