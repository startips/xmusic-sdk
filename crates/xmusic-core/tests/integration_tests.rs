use ed25519_dalek::{Signer, SigningKey};
use rand_core::OsRng;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use xmusic_core::{HostHttpClient, XmusicSdk, XmusicSdkConfig, BUILTIN_SOURCES_WASM};
use xmusic_crypto::{b64_encode, sha256_hex};
use xmusic_protocol::{
    HotUpdateManifest, HotUpdateStatus, HttpHeader, MusicTrack, QualityInfo, SdkError,
    SdkHttpRequest, SdkHttpResponse, SdkResult, SearchMusicResult, UserApiScriptInfo,
    UserApiStatus, PROTOCOL_ABI_VERSION,
};

struct RoutingMockHttp {
    routes: Mutex<HashMap<String, SdkHttpResponse>>,
}

impl RoutingMockHttp {
    fn new() -> Self {
        Self {
            routes: Mutex::new(HashMap::new()),
        }
    }
    fn add_contains(&self, needle: &str, body: impl Into<Vec<u8>>) {
        self.routes.lock().unwrap().insert(
            needle.to_string(),
            SdkHttpResponse {
                status_code: 200,
                status_message: "OK".to_string(),
                headers: vec![HttpHeader::new("Content-Type", "application/json")],
                body: body.into(),
                final_url: String::new(),
            },
        );
    }
}

impl HostHttpClient for RoutingMockHttp {
    fn execute(&self, request: SdkHttpRequest) -> SdkResult<SdkHttpResponse> {
        let guard = self.routes.lock().unwrap();
        for (needle, resp) in guard.iter() {
            if request.url.contains(needle) {
                let mut out = resp.clone();
                if out.final_url.is_empty() {
                    out.final_url = request.url;
                }
                return Ok(out);
            }
        }
        Err(SdkError::network(format!(
            "No mock route for {}",
            request.url
        )))
    }
}

#[test]
fn wasmi_loads_builtin_plugin_and_runs_all_5_sources() {
    let http = Arc::new(RoutingMockHttp::new());

    // WY cloudsearch mock
    http.add_contains(
        "cloudsearch/pc",
        r#"{"code":200,"result":{"songCount":1,"songs":[{"id":1868553,"name":"晴天","dt":269000,"ar":[{"id":6452,"name":"周杰伦"}],"al":{"id":18905,"name":"叶惠美","picUrl":"http://p1.music.126.net/c.jpg"},"hr":{"size":52428800},"sq":{"size":31457280},"h":{"size":10485760},"l":{"size":4194304},"privilege":{"id":1868553,"maxBrLevel":"hires","maxbr":999000}}]}}"#,
    );
    // KW search mock
    http.add_contains(
        "search.kuwo.cn/r.s",
        r#"{"TOTAL":"1","SHOW":"1","abslist":[{"MUSICRID":"MUSIC_228908","SONGNAME":"晴天","ARTIST":"周杰伦","ALBUM":"叶惠美","ALBUMID":"10","DURATION":"269","N_MINFO":"level:ff,bitrate:2000,format:flac,size:30.1Mb;level:h,bitrate:320,format:mp3,size:9.8Mb;level:p,bitrate:128,format:mp3,size:3.9Mb","web_albumpic_short":"120/test.jpg"}]}"#,
    );
    // TX search mock
    http.add_contains(
        "u.y.qq.com/cgi-bin/musics.fcg",
        r#"{"code":0,"music.search.SearchCgiService":{"code":0,"data":{"meta":{"sum":1},"body":{"song":{"list":[{"id":97773,"mid":"0039MnYb0qxYhV","title":"晴天","interval":269,"singer":[{"name":"周杰伦","mid":"0025NhlN2yWrP4"}],"album":{"name":"叶惠美","mid":"000MkMni19ClKG"},"file":{"media_mid":"0039MnYb0qxYhV","size_128mp3":4312345,"size_320mp3":10780000,"size_flac":32000000}}]}}}}}"#,
    );
    // KG search mock + search tips mock + playlist detail mocks
    http.add_contains(
        "songsearch.kugou.com/song_search_v2",
        r#"{"error_code":0,"data":{"total":1,"lists":[{"Audioid":1001,"FileHash":"AABBCCDD","OriSongName":"晴天","Suffix":"","Singers":[{"name":"周杰伦"}],"AlbumName":"叶惠美","AlbumID":1,"Duration":269,"FileSize":4200000,"SQFileSize":31000000,"SQFileHash":"SQHASH11","Image":"http://imge.kugou.com/{size}/cover.jpg"}]}}"#,
    );
    http.add_contains(
        "searchtip.kugou.com/getSearchTip",
        r#"{"status":1,"error_code":0,"data":[{"RecordDatas":[{"HintInfo":"晴天"},{"HintInfo":"晴天 周杰伦"},{"HintInfo":"晴天"}]}]}"#,
    );
    http.add_contains(
        "mobilecdnbj.kugou.com/api/v3/special/song",
        r#"{"errcode":0,"status":1,"data":{"total":473,"info":[{"hash":"942D247FD23431C128FD04D5B63D784F","audio_id":1109365935,"album_audio_id":994713512,"album_id":"217524132","filename":"祁隆 - 悟人生","remark":"悟人生","duration":266,"filesize":4266719,"320hash":"9B97930D6BB1AF76152ABE8AAB01A80A","320filesize":10666510,"sqhash":"6E771620242EF4196908E828DB7C55D6","sqfilesize":27395599,"trans_param":{"union_cover":"http://imge.kugou.com/stdmusic/{size}/cover.jpg"}}]}}"#,
    );
    http.add_contains(
        "mobilecdnbj.kugou.com/api/v3/special/info",
        r#"{"errcode":0,"status":1,"data":{"specialid":636158,"specialname":"抖音热歌","nickname":"泪已成海","playcount":1250000,"intro":"精选热歌","imgurl":"http://c1.kgimg.com/custom/{size}/list.jpg"}}"#,
    );
    // MG search mock
    http.add_contains(
        "jadeite.migu.cn/music_search/v3/search/searchAll",
        r#"{"code":"000000","songResultData":{"totalCount":"1","resultList":[[{"songId":"600547","copyrightId":"6005470001","name":"晴天","singerList":[{"name":"周杰伦"}],"album":"叶惠美","duration":269,"img3":"/cover/qt.jpg","audioFormats":[{"formatType":"PQ","asize":4100000},{"formatType":"SQ","asize":30000000}]}]]}}"#,
    );

    let sdk = XmusicSdk::new(http, XmusicSdkConfig::default()).expect("SDK init");
    let info = sdk.current_sources_info();
    assert!(info.is_builtin);
    assert_eq!(info.abi_version, PROTOCOL_ABI_VERSION);
    assert!(!info.sha256.is_empty());

    // Leaderboards static check across all 5 sources
    for src in sdk.ordered_sources() {
        let boards = sdk.get_leaderboards(&src).expect("leaderboards");
        assert!(!boards.is_empty(), "empty boards for {src}");
    }

    // Aggregated search concurrently executes all 5 sources in parallel wasmi instances
    let agg = sdk.search_aggregated("晴天", 1, 20).expect("agg search");
    assert_eq!(agg.source, "all");
    assert_eq!(agg.list.len(), 5);
    assert_eq!(agg.list[0].id, "wy_1868553");
    assert_eq!(agg.list[0].img.as_deref(), Some("https://p1.music.126.net/c.jpg"));
    assert_eq!(agg.list[1].id, "kw_228908");
    assert_eq!(agg.list[2].id, "tx_0039MnYb0qxYhV");
    assert_eq!(agg.list[3].id, "1001_AABBCCDD");
    assert_eq!(agg.list[4].id, "mg_600547");

    // Search tips
    let tips = sdk.get_search_tips("晴天").expect("tips");
    assert_eq!(tips, vec!["晴天", "晴天 周杰伦"]);

    // Cross-source matching via WASM
    let wy_track = agg.list[0].clone();
    let others = sdk.find_other_sources(&wy_track, None, 20).expect("others");
    assert_eq!(others.len(), 4);
    assert!(others.iter().all(|t| t.source != "wy"));

    // Extract migu playlist id
    assert_eq!(
        sdk.extract_migu_playlist_id("https://m.music.migu.cn/v3/music/playlist/123456?from=share")
            .unwrap(),
        Some("123456".to_string())
    );

    // KG paginated playlist detail via mobile API (supports id_ prefix & full URL)
    let kg_detail = sdk
        .get_song_list_detail("kg", "id_636158", 1)
        .expect("kg playlist detail");
    assert_eq!(kg_detail.source, "kg");
    assert_eq!(kg_detail.page, 1);
    assert_eq!(kg_detail.limit, 100);
    assert_eq!(kg_detail.total, 473);
    assert_eq!(kg_detail.info.name, "抖音热歌");
    assert_eq!(kg_detail.info.author, "泪已成海");
    assert_eq!(kg_detail.info.play_count.as_deref(), Some("125.0万"));
    assert_eq!(
        kg_detail.info.img.as_deref(),
        Some("https://c1.kgimg.com/custom/400/list.jpg")
    );
    assert_eq!(kg_detail.list.len(), 1);
    assert_eq!(kg_detail.list[0].name, "悟人生");
    assert_eq!(kg_detail.list[0].singer, "祁隆");
    assert_eq!(kg_detail.list[0].id, "1109365935_942D247FD23431C128FD04D5B63D784F");
    assert_eq!(kg_detail.list[0].qualities.len(), 3);
    assert_eq!(
        kg_detail.list[0].img.as_deref(),
        Some("https://imge.kugou.com/stdmusic/400/cover.jpg")
    );
    let kg_url_detail = sdk
        .get_song_list_detail(
            "kg",
            "http://www2.kugou.kugou.com/yueku/v9/special/single/636158-5-9999.html",
            2,
        )
        .expect("kg playlist detail from url");
    assert_eq!(kg_url_detail.page, 2);
    assert_eq!(kg_url_detail.list.len(), 1);
}

#[test]
fn hot_update_ed25519_verify_swap_persist_tamper_reject_and_rollback() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let pub_b64 = b64_encode(signing_key.verifying_key().as_bytes());

    let temp_dir = std::env::temp_dir().join(format!(
        "xmusic_sdk_hot_update_test_{}",
        xmusic_core::wasm_runtime::now_unix_ms()
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);

    // Append a harmless custom WASM section so the hot-update payload has a distinct SHA-256
    let mut updated_wasm = BUILTIN_SOURCES_WASM.to_vec();
    // Valid WASM custom section: id=0, payload_len=10, name_len=4 ("xver"), data="0.1.9"
    updated_wasm.extend_from_slice(&[0x00, 0x0A, 0x04, b'x', b'v', b'e', b'r', b'0', b'.', b'1', b'.', b'9']);

    let mut manifest = HotUpdateManifest {
        schema_version: 1,
        abi_version: PROTOCOL_ABI_VERSION,
        sources_version: "0.1.9".to_string(),
        min_core_version: "0.1.0".to_string(),
        wasm_url: "https://cdn.example.com/xmusic-sources-0.1.9.wasm".to_string(),
        wasm_sha256: sha256_hex(&updated_wasm),
        wasm_size: updated_wasm.len() as u64,
        published_at_ms: 1_750_000_000_000,
        release_notes: "Fix wy parser".to_string(),
        signature_ed25519_b64: String::new(),
    };
    let sig = signing_key.sign(&manifest.canonical_signing_message());
    manifest.signature_ed25519_b64 = b64_encode(&sig.to_bytes());
    let manifest_json = serde_json::to_string(&manifest).unwrap();

    let http = Arc::new(RoutingMockHttp::new());
    http.add_contains("manifest.json", manifest_json.clone().into_bytes());
    http.add_contains("xmusic-sources-0.1.9.wasm", updated_wasm.clone());

    let cfg = XmusicSdkConfig {
        cache_dir: Some(temp_dir.clone()),
        hot_update_public_key_b64: Some(pub_b64.clone()),
        hot_update_manifest_url: Some("https://cdn.example.com/manifest.json".to_string()),
    };

    let sdk = XmusicSdk::new(Arc::clone(&http) as Arc<dyn HostHttpClient>, cfg.clone()).unwrap();
    assert!(sdk.current_sources_info().is_builtin);

    // 1. Reject tampered signature
    let mut bad_manifest = manifest.clone();
    bad_manifest.sources_version = "9.9.9".to_string();
    let bad_json = serde_json::to_string(&bad_manifest).unwrap();
    let err = sdk.apply_hot_update_bytes(&bad_json, &updated_wasm).unwrap_err();
    assert!(matches!(err, SdkError::HotUpdateSignatureInvalid { .. }));

    // 2. Reject tampered WASM bytes (SHA-256 mismatch)
    let mut bad_wasm = updated_wasm.clone();
    bad_wasm[0] ^= 0xFF;
    assert!(sdk.apply_hot_update_bytes(&manifest_json, &bad_wasm).is_err());

    // 2.5 Reject ABI-incompatible manifest (e.g. legacy ABI v1 on ABI v2 core)
    let mut old_abi_manifest = manifest.clone();
    old_abi_manifest.abi_version = PROTOCOL_ABI_VERSION - 1;
    let old_abi_sig = signing_key.sign(&old_abi_manifest.canonical_signing_message());
    old_abi_manifest.signature_ed25519_b64 = b64_encode(&old_abi_sig.to_bytes());
    let old_abi_json = serde_json::to_string(&old_abi_manifest).unwrap();
    let abi_err = sdk
        .apply_hot_update_bytes(&old_abi_json, &updated_wasm)
        .unwrap_err();
    assert!(matches!(abi_err, SdkError::HotUpdateAbiIncompatible { .. }));

    // 3. Apply valid signed hot update via remote manifest URL
    let outcome = sdk.check_and_apply_hot_update(None).unwrap();
    assert_eq!(outcome.status, HotUpdateStatus::Updated);
    assert!(!outcome.active_bundle.is_builtin);
    assert_eq!(outcome.active_bundle.sha256, manifest.wasm_sha256);

    // 4. Subsequent check reports UpToDate
    let outcome2 = sdk.check_and_apply_hot_update(None).unwrap();
    assert_eq!(outcome2.status, HotUpdateStatus::UpToDate);

    // 5. Cold restart loads persisted verified hot update from cache_dir automatically!
    let sdk_restarted = XmusicSdk::new(Arc::clone(&http) as Arc<dyn HostHttpClient>, cfg).unwrap();
    assert!(!sdk_restarted.current_sources_info().is_builtin);
    assert_eq!(sdk_restarted.current_sources_info().sha256, manifest.wasm_sha256);

    // 6. Rollback restores builtin bundle and clears cached files
    let rolled = sdk_restarted.rollback_to_builtin().unwrap();
    assert!(rolled.is_builtin);

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn sdk_facade_drives_user_api_end_to_end() {
    let http = Arc::new(RoutingMockHttp::new());
    let sdk = XmusicSdk::new(http, XmusicSdkConfig::default()).unwrap();
    let script = r#"/**
 * @name Facade Source
 * @version 2.0.0
 * @author Xmusic
 */
const { EVENT_NAMES, on, send } = globalThis.lx
on(EVENT_NAMES.request, ({ source, info }) => {
  return Promise.resolve('https://media.example.com/' + source + '/' + info.type + '/' + info.musicInfo.songmid + '.flac')
})
send(EVENT_NAMES.inited, {
  status: true,
  sources: {
    tx: { type: 'music', actions: ['musicUrl'], qualitys: ['128k', '320k', 'flac'] }
  }
})
"#;
    let meta = XmusicSdk::parse_script_header(script).unwrap();
    assert_eq!(meta.name, "Facade Source");
    let st = sdk.user_api_load_script(
        UserApiScriptInfo {
            id: "u1".to_string(),
            name: meta.name,
            description: meta.description,
            version: meta.version,
            author: meta.author,
            homepage: meta.homepage,
            script: script.to_string(),
        },
        5_000,
    );
    assert!(matches!(st, UserApiStatus::Ready { .. }));

    let track = MusicTrack {
        id: "tx_00123".to_string(),
        source: "tx".to_string(),
        song_id: "00123".to_string(),
        name: "稻香".to_string(),
        singer: "周杰伦".to_string(),
        album_name: "魔杰座".to_string(),
        album_id: None,
        interval: "03:43".to_string(),
        duration_sec: 223.0,
        img: None,
        qualities: vec![QualityInfo::new("320k", Some("9MB".to_string()), None)],
        hash: None,
        str_media_mid: Some("00MEDIA".to_string()),
        album_mid: None,
        tx_song_id: Some("999".to_string()),
        copyright_id: None,
        lrc_url: None,
        mrc_url: None,
        trc_url: None,
    };
    // Requested flac24bit falls back cleanly to 320k (matching track & source capability)
    let resolved = sdk
        .user_api_resolve_music_url(&track, "flac24bit", false)
        .unwrap();
    assert_eq!(resolved.actual_quality, "320k");
    assert_eq!(resolved.url, "https://media.example.com/tx/320k/00123.flac");

    // Verify CrossSourceMatcher edge case via SDK
    let matcher_res = sdk
        .find_matching_tracks(
            &track,
            &[SearchMusicResult {
                source: "wy".to_string(),
                list: vec![MusicTrack {
                    id: "wy_99".to_string(),
                    source: "wy".to_string(),
                    song_id: "99".to_string(),
                    name: "稻香".to_string(),
                    singer: "周杰伦".to_string(),
                    album_name: "魔杰座".to_string(),
                    album_id: None,
                    interval: "03:43".to_string(),
                    duration_sec: 223.0,
                    img: None,
                    qualities: vec![],
                    hash: None,
                    str_media_mid: None,
                    album_mid: None,
                    tx_song_id: None,
                    copyright_id: None,
                    lrc_url: None,
                    mrc_url: None,
                    trc_url: None,
                }],
                total: 1,
                page: 1,
                limit: 20,
                all_page: 1,
            }],
        )
        .unwrap();
    assert_eq!(matcher_res.len(), 1);
    assert_eq!(matcher_res[0].id, "wy_99");
}

#[test]
fn binary_host_call_framing_handles_multi_megabyte_http_responses_within_fuel() {
    let http = Arc::new(RoutingMockHttp::new());

    // Build a >2.2 MiB JSON payload with 600 tracks to prove binary host_call framing
    // handles multi-megabyte HTTP bodies inside wasmi without exhausting fuel.
    let mut items = String::with_capacity(2_400_000);
    items.push_str(r#"{"errcode":0,"status":1,"data":{"total":600,"info":["#);
    let padding = "x".repeat(3200);
    for i in 0..600 {
        if i > 0 {
            items.push(',');
        }
        items.push_str(&format!(
            r#"{{"hash":"{:032X}","audio_id":{},"album_id":"{}","filename":"歌手{} - 歌曲{}","remark":"专辑{}","duration":210,"filesize":4000000,"320hash":"{:032X}","320filesize":9000000,"brief":"{}"}}"#,
            i + 1,
            10000 + i,
            20000 + i,
            i,
            i,
            i,
            i + 100000,
            padding
        ));
    }
    items.push_str("]}}");
    assert!(items.len() > 2_000_000, "payload must exceed 2 MiB");

    http.add_contains("mobilecdnbj.kugou.com/api/v3/special/song", items.into_bytes());
    http.add_contains(
        "mobilecdnbj.kugou.com/api/v3/special/info",
        r#"{"errcode":0,"status":1,"data":{"specialid":999,"specialname":"超大歌单","nickname":"tester","playcount":50000,"intro":"2MB test","imgurl":"http://imge.kugou.com/soft/collection/{size}/a.jpg"}}"#,
    );

    let sdk = XmusicSdk::new(http, XmusicSdkConfig::default()).unwrap();
    let res = sdk
        .get_song_list_detail("kg", "id_999", 1)
        .expect("2 MiB HTTP response must succeed cleanly in wasmi");
    assert_eq!(res.list.len(), 600);
    assert_eq!(res.total, 600);
    assert_eq!(res.info.name, "超大歌单");
}
