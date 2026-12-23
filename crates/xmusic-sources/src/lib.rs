pub mod helpers;
pub mod host;
pub mod kg;
pub mod kw;
pub mod matcher;
pub mod mg;
pub mod tx;
pub mod wy;

#[cfg(all(target_arch = "wasm32", feature = "wasm-plugin"))]
pub mod wasm_guest;

use host::SourceHost;
use serde_json::{json, Value};
use xmusic_protocol::{
    SdkError, SdkResult, WasmGuestRequest, WasmPluginMetadata, ORDERED_SOURCES,
    PROTOCOL_ABI_VERSION,
};

/// Embedded sources version string. Overridable at compile time via `XMUSIC_SOURCES_VERSION`.
pub fn sources_version() -> &'static str {
    option_env!("XMUSIC_SOURCES_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"))
}

pub fn plugin_metadata() -> WasmPluginMetadata {
    WasmPluginMetadata {
        sources_version: sources_version().to_string(),
        abi_version: PROTOCOL_ABI_VERSION,
        supported_sources: ORDERED_SOURCES.iter().map(|s| (*s).to_string()).collect(),
    }
}

/// Self-test executed inside WASM right after hot-update load to confirm runtime + crypto health.
pub fn run_self_test<H: SourceHost + ?Sized>(host: &H) -> SdkResult<Value> {
    let weapi = wy::weapi(host, r#"{"id":"19723756"}"#, "1234567890abcdef")?;
    if weapi.get("params").map(String::as_str)
        != Some("jg+ko/41edZqbEUKez0V0Z3SELKjDZUt1o6lY+7K8A1eLx5BdZkO5f5X/un/pjIU")
    {
        return Err(SdkError::internal("self_test: wy weapi mismatch"));
    }
    let tx_sig = tx::zzc_sign(host, "hello world")?;
    if tx_sig != "zzcfb3415bc4nfoxmd9uik71mkomtubjfjp141a1cbbcc" {
        return Err(SdkError::internal("self_test: tx zzcSign mismatch"));
    }
    let qrc_xml = tx::qrc_decrypt(
        host,
        "ee7befb746f93831d42dcdf2e21f0d5d977de00c85449a7c535da3bcf1beb3ca91fe72157998641abcf00bce10c8bd4f6b2f30d384979180743ad35551865cc72c37efedd68e117ec4cd2eb72f0a8008a7061dca38ac630c",
    )?;
    if !qrc_xml.contains("Hello(0,500) world(500,500)") {
        return Err(SdkError::internal("self_test: tx QRC decrypt mismatch"));
    }
    let (mg_sig, _) = mg::create_search_signature(host, "1700000000000", "Mojito")?;
    if mg_sig != "2901288c979b517aa962b60358480026" {
        return Err(SdkError::internal("self_test: mg sign mismatch"));
    }
    if mg::decrypt_mrc(
        "54df50a665a11162e9bdf146c8fc00f05f4fa45d3844ecca6a897d8d906dd96700a74406bc23ea9dd3b9583a12c501c1",
    ) != "[0,1000](0,500)Hello MRC"
    {
        return Err(SdkError::internal("self_test: mg XXTEA mismatch"));
    }
    Ok(json!({
        "ok": true,
        "sources_version": sources_version(),
        "abi_version": PROTOCOL_ABI_VERSION,
    }))
}

pub async fn dispatch_request<H: SourceHost + ?Sized>(
    host: &H,
    req: WasmGuestRequest,
) -> SdkResult<Value> {
    let to_val = |r: Result<Value, serde_json::Error>| {
        r.map_err(|e| SdkError::internal(format!("Serialize response failed: {e}")))
    };

    match req {
        WasmGuestRequest::GetMetadata => to_val(serde_json::to_value(plugin_metadata())),
        WasmGuestRequest::SelfTest => run_self_test(host),
        WasmGuestRequest::SearchMusic {
            source,
            keyword,
            page,
            limit,
        } => {
            let res = match source.as_str() {
                "wy" => wy::search_music(host, &keyword, page, limit).await?,
                "kw" => kw::search_music(host, &keyword, page, limit).await?,
                "tx" => tx::search_music(host, &keyword, page, limit).await?,
                "kg" => kg::search_music(host, &keyword, page, limit).await?,
                "mg" => mg::search_music(host, &keyword, page, limit).await?,
                _ => return Err(SdkError::UnsupportedSource { source_id: source }),
            };
            to_val(serde_json::to_value(res))
        }
        WasmGuestRequest::GetHotSearch { source } => {
            let res = match source.as_str() {
                "wy" => wy::get_hot_search(host).await?,
                "kw" => kw::get_hot_search(host).await?,
                "tx" => tx::get_hot_search(host).await?,
                "kg" => kg::get_hot_search(host).await?,
                "mg" => mg::get_hot_search(host).await?,
                _ => return Err(SdkError::UnsupportedSource { source_id: source }),
            };
            to_val(serde_json::to_value(res))
        }
        WasmGuestRequest::GetSearchTips { source, keyword } => {
            let res = match source.as_str() {
                "kg" | "" | "all" => kg::get_search_tips(host, &keyword).await?,
                "wy" | "kw" | "tx" | "mg" => Vec::new(),
                _ => return Err(SdkError::UnsupportedSource { source_id: source }),
            };
            to_val(serde_json::to_value(res))
        }
        WasmGuestRequest::GetLeaderboards { source } => {
            let res = match source.as_str() {
                "wy" => wy::leaderboards(),
                "kw" => kw::leaderboards(),
                "tx" => tx::leaderboards(),
                "kg" => kg::leaderboards(),
                "mg" => mg::leaderboards(),
                _ => return Err(SdkError::UnsupportedSource { source_id: source }),
            };
            to_val(serde_json::to_value(res))
        }
        WasmGuestRequest::GetLeaderboardDetail {
            source,
            bang_id,
            page,
        } => {
            let res = match source.as_str() {
                "wy" => wy::get_leaderboard_detail(host, &bang_id, page).await?,
                "kw" => kw::get_leaderboard_detail(host, &bang_id, page).await?,
                "tx" => tx::get_leaderboard_detail(host, &bang_id, page).await?,
                "kg" => kg::get_leaderboard_detail(host, &bang_id, page).await?,
                "mg" => mg::get_leaderboard_detail(host, &bang_id, page).await?,
                _ => return Err(SdkError::UnsupportedSource { source_id: source }),
            };
            to_val(serde_json::to_value(res))
        }
        WasmGuestRequest::GetSongListTags { source } => {
            let res = match source.as_str() {
                "wy" => wy::get_song_list_tags(host).await?,
                "kw" => kw::get_song_list_tags(host).await?,
                "tx" => tx::get_song_list_tags(host).await?,
                "kg" => kg::get_song_list_tags(host).await?,
                "mg" => mg::get_song_list_tags(host).await?,
                _ => return Err(SdkError::UnsupportedSource { source_id: source }),
            };
            to_val(serde_json::to_value(res))
        }
        WasmGuestRequest::GetSongLists {
            source,
            sort_id,
            tag_id,
            page,
        } => {
            let res = match source.as_str() {
                "wy" => wy::get_song_lists(host, &sort_id, &tag_id, page).await?,
                "kw" => kw::get_song_lists(host, &sort_id, &tag_id, page).await?,
                "tx" => tx::get_song_lists(host, &sort_id, &tag_id, page).await?,
                "kg" => kg::get_song_lists(host, &sort_id, &tag_id, page).await?,
                "mg" => mg::get_song_lists(host, &sort_id, &tag_id, page).await?,
                _ => return Err(SdkError::UnsupportedSource { source_id: source }),
            };
            to_val(serde_json::to_value(res))
        }
        WasmGuestRequest::GetSongListDetail { source, id, page } => {
            let res = match source.as_str() {
                "wy" => wy::get_song_list_detail(host, &id, page).await?,
                "kw" => kw::get_song_list_detail(host, &id, page).await?,
                "tx" => tx::get_song_list_detail(host, &id, page).await?,
                "kg" => kg::get_song_list_detail(host, &id, page).await?,
                "mg" => mg::get_song_list_detail(host, &id, page).await?,
                _ => return Err(SdkError::UnsupportedSource { source_id: source }),
            };
            to_val(serde_json::to_value(res))
        }
        WasmGuestRequest::SearchSongLists {
            source,
            keyword,
            page,
            limit,
        } => {
            let res = match source.as_str() {
                "wy" => wy::search_song_lists(host, &keyword, page, limit).await?,
                "kw" => kw::search_song_lists(host, &keyword, page, limit).await?,
                "tx" => tx::search_song_lists(host, &keyword, page, limit).await?,
                "kg" => kg::search_song_lists(host, &keyword, page, limit).await?,
                "mg" => mg::search_song_lists(host, &keyword, page, limit).await?,
                _ => return Err(SdkError::UnsupportedSource { source_id: source }),
            };
            to_val(serde_json::to_value(res))
        }
        WasmGuestRequest::GetLyric { source, track } => {
            let res = match source.as_str() {
                "wy" => wy::get_lyric(host, &track).await?,
                "kw" => kw::get_lyric(host, &track).await?,
                "tx" => tx::get_lyric(host, &track).await?,
                "kg" => kg::get_lyric(host, &track).await?,
                "mg" => mg::get_lyric(host, &track).await?,
                _ => return Err(SdkError::UnsupportedSource { source_id: source }),
            };
            to_val(serde_json::to_value(res))
        }
        WasmGuestRequest::GetComments {
            source,
            track,
            page,
            limit,
        } => {
            let res = match source.as_str() {
                "wy" => wy::get_comments(host, &track, page, limit).await?,
                "kw" => kw::get_comments(host, &track, page, limit).await?,
                "tx" => tx::get_comments(host, &track, page, limit).await?,
                "kg" => kg::get_comments(host, &track, page, limit).await?,
                "mg" => mg::get_comments(host, &track, page, limit).await?,
                _ => return Err(SdkError::UnsupportedSource { source_id: source }),
            };
            to_val(serde_json::to_value(res))
        }
        WasmGuestRequest::GetHotComments {
            source,
            track,
            page,
            limit,
        } => {
            let res = match source.as_str() {
                "wy" => wy::get_hot_comments(host, &track, page, limit).await?,
                "kw" => kw::get_hot_comments(host, &track, page, limit).await?,
                "tx" => tx::get_hot_comments(host, &track, page, limit).await?,
                "kg" => kg::get_hot_comments(host, &track, page, limit).await?,
                "mg" => mg::get_hot_comments(host, &track, page, limit).await?,
                _ => return Err(SdkError::UnsupportedSource { source_id: source }),
            };
            to_val(serde_json::to_value(res))
        }
        WasmGuestRequest::GetPicUrl { source, track } => {
            let res = match source.as_str() {
                "wy" => wy::get_pic_url(host, &track).await?,
                "kw" => kw::get_pic_url(host, &track).await?,
                "tx" => tx::get_pic_url(host, &track).await?,
                "kg" => kg::get_pic_url(host, &track).await?,
                "mg" => mg::get_pic_url(host, &track).await?,
                _ => return Err(SdkError::UnsupportedSource { source_id: source }),
            };
            to_val(serde_json::to_value(res))
        }
        WasmGuestRequest::GetWyRelatedPlaylists { track, limit } => {
            let res = wy::get_related_playlists(host, &track, limit).await?;
            to_val(serde_json::to_value(res))
        }
        WasmGuestRequest::GetTxTrackRelations {
            track,
            song_num,
            playlist_num,
        } => {
            let res = tx::get_track_relations(host, &track, song_num, playlist_num).await?;
            to_val(serde_json::to_value(res))
        }
        WasmGuestRequest::ExtractMiguPlaylistId { raw } => {
            to_val(serde_json::to_value(mg::extract_migu_playlist_id(&raw)))
        }
        WasmGuestRequest::FindMatchingTracks {
            target,
            source_results,
        } => {
            let res = matcher::find_matching_tracks(&target, &source_results);
            to_val(serde_json::to_value(res))
        }
    }
}
