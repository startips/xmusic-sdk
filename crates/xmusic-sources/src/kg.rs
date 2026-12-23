use crate::helpers::{
    b64_decode_mime, decode_html_entities, get_i32, get_i64, get_opt_str, get_str, url_encode,
};
use crate::host::{http_get_text, http_post_json, parse_json_body, SourceHost};
use regex::Regex;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::OnceLock;
use xmusic_protocol::{
    format_file_size, format_play_count, format_play_time, format_unix_ms_ymdh_m,
    parse_datetime_ymdhms_to_ms, parse_interval_to_seconds, CommentItem, CommentPageResult,
    LeaderboardDetailResult, LeaderboardItem, LyricInfo, MusicTrack, QualityInfo, SdkError,
    SdkResult, SearchMusicResult, SongListDetailInfo, SongListDetailResult, SongListItem,
    SongListPageResult, SongListTag, SongListTagGroup, SongListTagsResult,
};

const LYRIC_HEADERS: &[(&str, &str)] = &[
    ("KG-RC", "1"),
    ("KG-THash", "expand_search_manager.cpp:852736169:451"),
    ("User-Agent", "KuGou2012-9020-ExpandSearchManager"),
];

const KRC_ENC_KEY: [u8; 16] = [
    0x40, 0x47, 0x61, 0x77, 0x5E, 0x32, 0x74, 0x47, 0x51, 0x36, 0x31, 0x2D, 0xCE, 0xD2, 0x6E,
    0x69,
];

pub fn leaderboards() -> Vec<LeaderboardItem> {
    const BOARDS: &[(&str, &str)] = &[
        ("8888", "TOP500"), ("6666", "飙升榜"), ("59703", "蜂鸟流行音乐榜"), ("52144", "抖音热歌榜"),
        ("52767", "快手热歌榜"), ("24971", "DJ热歌榜"), ("23784", "网络红歌榜"), ("44412", "说唱先锋榜"),
        ("31308", "内地榜"), ("33160", "电音榜"), ("31313", "香港地区榜"), ("51341", "民谣榜"),
        ("54848", "台湾地区榜"), ("31310", "欧美榜"), ("33162", "ACG新歌榜"), ("31311", "韩国榜"),
        ("31312", "日本榜"), ("49225", "80后热歌榜"), ("49223", "90后热歌榜"), ("49224", "00后热歌榜"),
        ("33165", "粤语金曲榜"), ("33166", "欧美金曲榜"), ("33163", "影视金曲榜"), ("51340", "伤感榜"),
        ("35811", "会员专享榜"), ("37361", "雷达榜"), ("21101", "分享榜"), ("46910", "综艺新歌榜"),
        ("30972", "酷狗音乐人原创榜"), ("60170", "闽南语榜"), ("65234", "儿歌榜"), ("4681", "美国BillBoard榜"),
        ("25028", "Beatport电子舞曲榜"), ("4680", "英国单曲榜"), ("38623", "韩国Melon音乐榜"),
        ("42807", "joox本地热歌榜"), ("36107", "小语种热歌榜"), ("4673", "日本公信榜"),
        ("46868", "日本SPACE SHOWER榜"), ("42808", "KKBOX风云榜"), ("60171", "越南语榜"),
        ("60172", "泰语榜"), ("59895", "R&B榜"), ("59896", "摇滚榜"), ("59897", "爵士榜"),
        ("59898", "乡村音乐榜"), ("59900", "纯音乐榜"), ("59899", "古典榜"), ("22603", "5sing音乐榜"),
        ("21335", "繁星音乐榜"), ("33161", "古风新歌榜"),
    ];
    BOARDS
        .iter()
        .map(|&(id, name)| LeaderboardItem {
            id: format!("kg__{id}"),
            name: name.to_string(),
            bang_id: id.to_string(),
            source: "kg".to_string(),
        })
        .collect()
}

fn join_key(arr: Option<&Value>, key: &str) -> String {
    let Some(list) = arr.and_then(|v| v.as_array()) else {
        return String::new();
    };
    list.iter()
        .filter_map(|v| {
            let s = get_str(v, key);
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                Some(decode_html_entities(t))
            }
        })
        .collect::<Vec<_>>()
        .join("、")
}

pub fn normalize_kg_cover(raw: Option<&str>, size: i32) -> Option<String> {
    let trimmed = raw?.trim();
    if !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
        return None;
    }
    Some(
        trimmed
            .replace("{size}", &size.to_string())
            .replace("http://imge.kugou.com/", "https://imge.kugou.com/")
            .replace("http://singerimg.kugou.com/", "https://singerimg.kugou.com/"),
    )
}

fn extract_kg_cover(obj: &Value, size: i32) -> Option<String> {
    let candidates = [
        get_str(obj, "Image"),
        get_str(obj, "album_sizable_cover"),
        obj.get("album_info")
            .map(|v| get_str(v, "sizable_cover"))
            .unwrap_or_default(),
        obj.get("trans_param")
            .map(|v| get_str(v, "union_cover"))
            .unwrap_or_default(),
        get_str(obj, "img"),
        get_str(obj, "imgurl"),
    ];
    for c in &candidates {
        if let Some(u) = normalize_kg_cover(Some(c), size) {
            return Some(u);
        }
    }
    None
}

pub fn parse_search_tips_response(raw_body: &str, limit: usize) -> Vec<String> {
    if raw_body.trim().is_empty() {
        return Vec::new();
    }
    let Ok(body) = serde_json::from_str::<Value>(raw_body) else {
        return Vec::new();
    };
    if get_i32(&body, "error_code", 0) != 0 && get_i32(&body, "status", 0) != 1 {
        return Vec::new();
    }
    let Some(data_arr) = body.get("data").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let cap = limit.max(1);
    let mut out = Vec::with_capacity(cap);
    let mut seen = HashSet::new();
    for group in data_arr {
        let Some(records) = group.get("RecordDatas").and_then(|v| v.as_array()) else {
            continue;
        };
        for rec in records {
            let clean = decode_html_entities(&get_str(rec, "HintInfo"))
                .trim()
                .to_string();
            if !clean.is_empty() && seen.insert(clean.to_lowercase()) {
                out.push(clean);
                if out.len() >= cap {
                    return out;
                }
            }
        }
    }
    out
}

pub fn parse_search_track(raw: &Value) -> Option<MusicTrack> {
    let hash = get_str(raw, "FileHash").trim().to_string();
    let audio_id = get_str(raw, "Audioid").trim().to_string();
    if hash.is_empty() || audio_id.is_empty() {
        return None;
    }
    let mut quals = Vec::new();
    let f128 = get_i64(raw, "FileSize", 0);
    if f128 > 0 {
        quals.push(QualityInfo::new(
            "128k",
            format_file_size(Some(f128)),
            Some(hash.clone()),
        ));
    }
    let f320 = get_i64(raw, "HQFileSize", 0);
    let h320 = get_str(raw, "HQFileHash");
    if f320 > 0 && !h320.trim().is_empty() {
        quals.push(QualityInfo::new("320k", format_file_size(Some(f320)), Some(h320)));
    }
    let f_sq = get_i64(raw, "SQFileSize", 0);
    let h_sq = get_str(raw, "SQFileHash");
    if f_sq > 0 && !h_sq.trim().is_empty() {
        quals.push(QualityInfo::new("flac", format_file_size(Some(f_sq)), Some(h_sq)));
    }
    let f_res = get_i64(raw, "ResFileSize", 0);
    let h_res = get_str(raw, "ResFileHash");
    if f_res > 0 && !h_res.trim().is_empty() {
        quals.push(QualityInfo::new(
            "flac24bit",
            format_file_size(Some(f_res)),
            Some(h_res),
        ));
    }

    let ori_name = get_str(raw, "OriSongName");
    let suffix = get_str(raw, "Suffix");
    let full_name = if !suffix.trim().is_empty() {
        format!("{ori_name} {suffix}")
    } else {
        ori_name
    };
    let dur_sec = get_i32(raw, "Duration", 0);
    Some(MusicTrack {
        id: format!("{audio_id}_{hash}"),
        source: "kg".to_string(),
        song_id: audio_id,
        name: decode_html_entities(&full_name),
        singer: join_key(raw.get("Singers"), "name"),
        album_name: decode_html_entities(&get_str(raw, "AlbumName")),
        album_id: get_opt_str(raw, "AlbumID").filter(|s| s != "0"),
        interval: if dur_sec > 0 {
            format_play_time(dur_sec as f64)
        } else {
            String::new()
        },
        duration_sec: dur_sec as f64,
        img: extract_kg_cover(raw, 400),
        qualities: quals,
        hash: Some(hash),
        str_media_mid: None,
        album_mid: None,
        tx_song_id: None,
        copyright_id: None,
        lrc_url: None,
        mrc_url: None,
        trc_url: None,
    })
}

pub fn parse_mobile_search_track(raw: &Value) -> Option<MusicTrack> {
    let hash = get_str(raw, "hash").trim().to_string();
    let audio_id = get_opt_str(raw, "album_audio_id")
        .filter(|s| s != "0")
        .or_else(|| get_opt_str(raw, "audio_id"))
        .unwrap_or_default();
    if hash.is_empty() || audio_id.is_empty() {
        return None;
    }
    let mut quals = Vec::new();
    let f128 = get_i64(raw, "filesize", 0);
    if f128 > 0 {
        quals.push(QualityInfo::new(
            "128k",
            format_file_size(Some(f128)),
            Some(hash.clone()),
        ));
    }
    let f320 = get_i64(raw, "320filesize", 0);
    let h320 = get_str(raw, "320hash");
    if f320 > 0 && !h320.trim().is_empty() {
        quals.push(QualityInfo::new("320k", format_file_size(Some(f320)), Some(h320)));
    }
    let f_sq = get_i64(raw, "sqfilesize", 0);
    let h_sq = get_str(raw, "sqhash");
    if f_sq > 0 && !h_sq.trim().is_empty() {
        quals.push(QualityInfo::new("flac", format_file_size(Some(f_sq)), Some(h_sq)));
    }
    let f_hi = get_i64(raw, "filesize_high", 0);
    let h_hi = get_str(raw, "hash_high");
    if f_hi > 0 && !h_hi.trim().is_empty() {
        quals.push(QualityInfo::new(
            "flac24bit",
            format_file_size(Some(f_hi)),
            Some(h_hi),
        ));
    }
    let dur_sec = get_i32(raw, "duration", 0);
    let raw_name = get_opt_str(raw, "songname_original").unwrap_or_else(|| get_str(raw, "songname"));
    Some(MusicTrack {
        id: format!("{audio_id}_{hash}"),
        source: "kg".to_string(),
        song_id: audio_id,
        name: decode_html_entities(&raw_name),
        singer: decode_html_entities(&get_str(raw, "singername")),
        album_name: decode_html_entities(&get_str(raw, "album_name")),
        album_id: get_opt_str(raw, "album_id").filter(|s| s != "0"),
        interval: if dur_sec > 0 {
            format_play_time(dur_sec as f64)
        } else {
            String::new()
        },
        duration_sec: dur_sec as f64,
        img: extract_kg_cover(raw, 400),
        qualities: quals,
        hash: Some(hash),
        str_media_mid: None,
        album_mid: None,
        tx_song_id: None,
        copyright_id: None,
        lrc_url: None,
        mrc_url: None,
        trc_url: None,
    })
}

async fn search_music_mobile_fallback<H: SourceHost + ?Sized>(
    host: &H,
    keyword: &str,
    page: i32,
    limit: i32,
) -> Option<SearchMusicResult> {
    let url = format!(
        "http://mobilecdn.kugou.com/api/v3/search/song?format=json&keyword={}&page={page}&pagesize={limit}&showtype=1",
        url_encode(keyword)
    );
    let resp = http_get_text(host, &url, &[]).await.ok()?;
    let body = parse_json_body(&resp).ok()?;
    if get_i32(&body, "errcode", -1) != 0 {
        return None;
    }
    let data = body.get("data").unwrap_or(&Value::Null);
    let info = data
        .get("info")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let mut seen = HashSet::new();
    let mut tracks = Vec::with_capacity(info.len());
    for item in info {
        if let Some(t) = parse_mobile_search_track(item) {
            if seen.insert(t.id.clone()) {
                tracks.push(t);
            }
        }
        if let Some(grp) = item.get("group").and_then(|v| v.as_array()) {
            for child in grp {
                if let Some(ct) = parse_mobile_search_track(child) {
                    if seen.insert(ct.id.clone()) {
                        tracks.push(ct);
                    }
                }
            }
        }
    }
    let total = get_i32(data, "total", tracks.len() as i32);
    let all_page = ((total as f64) / (limit.max(1) as f64)).ceil().max(1.0) as i32;
    Some(SearchMusicResult {
        source: "kg".to_string(),
        list: tracks,
        total,
        page,
        limit,
        all_page,
    })
}

pub async fn search_music<H: SourceHost + ?Sized>(
    host: &H,
    keyword: &str,
    page: i32,
    limit: i32,
) -> SdkResult<SearchMusicResult> {
    let mut last_err: Option<SdkError> = None;
    for _ in 0..3 {
        let url = format!(
            "https://songsearch.kugou.com/song_search_v2?keyword={}&page={page}&pagesize={limit}&userid=0&clientver=11451&platform=AndroidFilter&filter=2&iscorrection=1&privilege_filter=0&area_code=1",
            url_encode(keyword)
        );
        match http_get_text(host, &url, &[]).await {
            Ok(resp) => match parse_json_body(&resp) {
                Ok(body) => {
                    if get_i32(&body, "error_code", -1) != 0 {
                        continue;
                    }
                    let data = body.get("data").unwrap_or(&Value::Null);
                    let raw_lists = data
                        .get("lists")
                        .and_then(|v| v.as_array())
                        .map(Vec::as_slice)
                        .unwrap_or(&[]);
                    let mut seen = HashSet::new();
                    let mut tracks = Vec::with_capacity(raw_lists.len());
                    for item in raw_lists {
                        if let Some(t) = parse_search_track(item) {
                            if seen.insert(t.id.clone()) {
                                tracks.push(t);
                            }
                        }
                        if let Some(grp) = item.get("Grp").and_then(|v| v.as_array()) {
                            for child in grp {
                                if let Some(ct) = parse_search_track(child) {
                                    if seen.insert(ct.id.clone()) {
                                        tracks.push(ct);
                                    }
                                }
                            }
                        }
                    }
                    if tracks.is_empty() && page == 1 {
                        if let Some(fb) =
                            search_music_mobile_fallback(host, keyword, page, limit).await
                        {
                            if !fb.list.is_empty() {
                                return Ok(fb);
                            }
                        }
                    }
                    let total = get_i32(data, "total", tracks.len() as i32);
                    let all_page = ((total as f64) / (limit.max(1) as f64)).ceil().max(1.0) as i32;
                    return Ok(SearchMusicResult {
                        source: "kg".to_string(),
                        list: tracks,
                        total,
                        page,
                        limit,
                        all_page,
                    });
                }
                Err(e) => last_err = Some(e),
            },
            Err(e) => last_err = Some(e),
        }
    }
    if let Some(fb) = search_music_mobile_fallback(host, keyword, page, limit).await {
        return Ok(fb);
    }
    Err(last_err.unwrap_or_else(|| SdkError::network("Kugou search failed")))
}

pub async fn get_hot_search<H: SourceHost + ?Sized>(host: &H) -> SdkResult<Vec<String>> {
    let resp = http_get_text(
        host,
        "http://gateway.kugou.com/api/v3/search/hot_tab?signature=ee44edb9d7155821412d220bcaf509dd&appid=1005&clientver=10026&plat=0",
        &[
            ("dfid", "1ssiv93oVqMp27cirf2CvoF1"),
            ("mid", "156798703528610303473757548878786007104"),
            ("clienttime", "1584257267"),
            ("x-router", "msearch.kugou.com"),
            ("user-agent", "Android9-AndroidPhone-10020-130-0-searchrecommendprotocol-wifi"),
            ("kg-rc", "1"),
        ],
    )
    .await?;
    let body = parse_json_body(&resp)?;
    if resp.status_code != 200 || get_i32(&body, "errcode", -1) != 0 {
        return Err(SdkError::HttpStatus {
            status_code: resp.status_code,
            message: "kg getHotSearch failed".to_string(),
        });
    }
    let list = body
        .get("data")
        .and_then(|d| d.get("list"))
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let mut out = Vec::new();
    for item in list {
        if let Some(kws) = item.get("keywords").and_then(|v| v.as_array()) {
            for kw in kws {
                let w = get_str(kw, "keyword");
                if !w.trim().is_empty() {
                    out.push(decode_html_entities(w.trim()));
                }
            }
        }
    }
    Ok(out)
}

pub async fn get_search_tips<H: SourceHost + ?Sized>(
    host: &H,
    keyword: &str,
) -> SdkResult<Vec<String>> {
    let clean = keyword.trim();
    if clean.is_empty() {
        return Ok(Vec::new());
    }
    let url = format!(
        "https://searchtip.kugou.com/getSearchTip?MusicTipCount=10&keyword={}",
        url_encode(clean)
    );
    let resp = http_get_text(host, &url, &[("Referer", "https://www.kugou.com/")]).await?;
    if resp.status_code != 200 {
        return Ok(Vec::new());
    }
    Ok(parse_search_tips_response(&resp.body_text(), 10))
}

pub async fn get_leaderboard_detail<H: SourceHost + ?Sized>(
    host: &H,
    bang_id: &str,
    page: i32,
) -> SdkResult<LeaderboardDetailResult> {
    let clean_id = bang_id.strip_prefix("kg__").unwrap_or(bang_id);
    let limit = 100;
    let url = format!(
        "http://mobilecdnbj.kugou.com/api/v3/rank/song?version=9108&ranktype=1&plat=0&pagesize={limit}&area_code=1&page={page}&rankid={clean_id}&with_res_tag=0&show_portrait_mv=1"
    );
    let body = parse_json_body(&http_get_text(host, &url, &[]).await?)?;
    if get_i32(&body, "errcode", -1) != 0 {
        return Err(SdkError::parse("Kugou chart failed"));
    }
    let data = body.get("data").unwrap_or(&Value::Null);
    let info = data
        .get("info")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let mut tracks = Vec::with_capacity(info.len());
    for item in info {
        let hash = get_str(item, "hash").trim().to_string();
        let audio_id = get_str(item, "audio_id").trim().to_string();
        if hash.is_empty() || audio_id.is_empty() {
            continue;
        }
        let mut quals = Vec::new();
        let f128 = get_i64(item, "filesize", 0);
        if f128 > 0 {
            quals.push(QualityInfo::new(
                "128k",
                format_file_size(Some(f128)),
                Some(hash.clone()),
            ));
        }
        let f320 = get_i64(item, "320filesize", 0);
        let h320 = get_str(item, "320hash");
        if f320 > 0 && !h320.trim().is_empty() {
            quals.push(QualityInfo::new("320k", format_file_size(Some(f320)), Some(h320)));
        }
        let f_sq = get_i64(item, "sqfilesize", 0);
        let h_sq = get_str(item, "sqhash");
        if f_sq > 0 && !h_sq.trim().is_empty() {
            quals.push(QualityInfo::new("flac", format_file_size(Some(f_sq)), Some(h_sq)));
        }
        let f_hi = get_i64(item, "filesize_high", 0);
        let h_hi = get_str(item, "hash_high");
        if f_hi > 0 && !h_hi.trim().is_empty() {
            quals.push(QualityInfo::new(
                "flac24bit",
                format_file_size(Some(f_hi)),
                Some(h_hi),
            ));
        }
        let dur_sec = get_i32(item, "duration", 0);
        tracks.push(MusicTrack {
            id: format!("{audio_id}_{hash}"),
            source: "kg".to_string(),
            song_id: audio_id,
            name: decode_html_entities(&get_str(item, "songname")),
            singer: join_key(item.get("authors"), "author_name"),
            album_name: decode_html_entities(&get_str(item, "remark")),
            album_id: get_opt_str(item, "album_id").filter(|s| s != "0"),
            interval: if dur_sec > 0 {
                format_play_time(dur_sec as f64)
            } else {
                String::new()
            },
            duration_sec: dur_sec as f64,
            img: extract_kg_cover(item, 400),
            qualities: quals,
            hash: Some(hash),
            str_media_mid: None,
            album_mid: None,
            tx_song_id: None,
            copyright_id: None,
            lrc_url: None,
            mrc_url: None,
            trc_url: None,
        });
    }
    let total = get_i32(data, "total", tracks.len() as i32);
    Ok(LeaderboardDetailResult {
        source: "kg".to_string(),
        list: tracks,
        total,
        page,
        limit,
    })
}

pub async fn get_song_list_tags<H: SourceHost + ?Sized>(
    host: &H,
) -> SdkResult<SongListTagsResult> {
    let body = parse_json_body(
        &http_get_text(
            host,
            "http://www2.kugou.kugou.com/yueku/v9/special/getSpecial?is_smarty=1&",
            &[],
        )
        .await?,
    )?;
    if get_i32(&body, "status", 0) != 1 {
        return Err(SdkError::parse("Failed to load kg tags"));
    }
    let data = body.get("data").unwrap_or(&Value::Null);
    let mut hot_tags = Vec::new();
    if let Some(hot_obj) = data.get("hotTag").filter(|h| get_i32(h, "status", 0) == 1) {
        if let Some(hd) = hot_obj.get("data").and_then(|v| v.as_object()) {
            for tag in hd.values() {
                let sid = get_str(tag, "special_id");
                let sname = get_str(tag, "special_name");
                if !sid.trim().is_empty() && !sname.trim().is_empty() {
                    hot_tags.push(SongListTag {
                        id: sid,
                        name: sname,
                        parent_id: String::new(),
                        parent_name: String::new(),
                        source: "kg".to_string(),
                    });
                }
            }
        }
    }
    let mut groups = Vec::new();
    if let Some(tags_obj) = data.get("tagids").and_then(|v| v.as_object()) {
        for (group_name, group_val) in tags_obj {
            let Some(arr) = group_val.get("data").and_then(|v| v.as_array()) else {
                continue;
            };
            let sub = arr
                .iter()
                .map(|t| SongListTag {
                    id: get_str(t, "id"),
                    name: get_str(t, "name"),
                    parent_id: get_str(t, "parent_id"),
                    parent_name: get_str(t, "pname"),
                    source: "kg".to_string(),
                })
                .collect();
            groups.push(SongListTagGroup {
                name: group_name.clone(),
                list: sub,
                source: "kg".to_string(),
            });
        }
    }
    Ok(SongListTagsResult {
        tags: groups,
        hot_tags,
        source: "kg".to_string(),
    })
}

pub async fn get_song_lists<H: SourceHost + ?Sized>(
    host: &H,
    sort_id: &str,
    tag_id: &str,
    page: i32,
) -> SdkResult<SongListPageResult> {
    let sort_code = match sort_id {
        "recommend" => "5",
        "hot" => "6",
        "new" => "7",
        "hot_collect" => "3",
        "rise" => "8",
        other if !other.is_empty() && other.chars().all(|c| c.is_ascii_digit()) => other,
        _ => "6",
    };
    let url = format!(
        "http://www2.kugou.kugou.com/yueku/v9/special/getSpecial?is_ajax=1&cdn=cdn&t={sort_code}&c={tag_id}&p={page}"
    );
    let body = parse_json_body(&http_get_text(host, &url, &[]).await?)?;
    if get_i32(&body, "status", 0) != 1 {
        return Err(SdkError::parse("Failed to load kg songlists"));
    }
    let arr = body
        .get("special_db")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let items: Vec<SongListItem> = arr
        .iter()
        .map(|it| {
            let pc_str = get_opt_str(it, "total_play_count")
                .filter(|s| s != "0")
                .unwrap_or_else(|| format_play_count(get_i64(it, "play_count", 0)));
            let raw_img = get_opt_str(it, "img").or_else(|| get_opt_str(it, "imgurl"));
            SongListItem {
                id: format!("id_{}", get_str(it, "specialid")),
                name: decode_html_entities(&get_str(it, "specialname")),
                author: get_str(it, "nickname"),
                img: normalize_kg_cover(raw_img.as_deref(), 400),
                play_count: Some(pc_str),
                time: get_opt_str(it, "publish_time").unwrap_or_else(|| get_str(it, "publishtime")),
                total: get_i32(it, "songcount", 0),
                desc: get_opt_str(it, "intro"),
                source: "kg".to_string(),
            }
        })
        .collect();
    Ok(SongListPageResult {
        list: items,
        total: 9999,
        page,
        limit: 30,
        source: "kg".to_string(),
    })
}

async fn fetch_music_infos_by_hashes<H: SourceHost + ?Sized>(
    host: &H,
    hashes: &[String],
) -> SdkResult<Vec<MusicTrack>> {
    let mut dedup_seen = HashSet::new();
    let dedup: Vec<&String> = hashes
        .iter()
        .filter(|h| !h.trim().is_empty() && dedup_seen.insert((*h).clone()))
        .collect();
    let url = "http://gateway.kugou.com/v2/album_audio/audio";
    let headers = [
        ("KG-THash", "13a3164"),
        ("KG-RC", "1"),
        ("KG-Fake", "0"),
        ("KG-RF", "00869891"),
        ("User-Agent", "Android712-AndroidPhone-11451-376-0-FeeCacheUpdate-wifi"),
        ("x-router", "kmr.service.kugou.com"),
    ];

    let mut seen_ids = HashSet::new();
    let mut tracks = Vec::new();
    for chunk in dedup.chunks(100) {
        let data_arr: Vec<Value> = chunk.iter().map(|h| json!({ "hash": h })).collect();
        let payload = json!({
            "area_code": "1",
            "show_privilege": 1,
            "show_album_info": "1",
            "is_publish": "",
            "appid": 1005,
            "clientver": 11451,
            "mid": "1",
            "dfid": "-",
            "clienttime": host.now_ms(),
            "key": "OIlwieks28dk2k092lksi2UIkp",
            "fields": "album_info,author_name,audio_info,ori_audio_name,base,songname,trans_param",
            "data": data_arr,
        })
        .to_string();
        let body = parse_json_body(&http_post_json(host, url, &payload, &headers).await?)?;
        let batch = body
            .get("data")
            .and_then(|v| v.as_array())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        for entry in batch {
            let item = entry
                .as_array()
                .and_then(|a| a.first())
                .unwrap_or(entry);
            let Some(audio_info) = item.get("audio_info") else {
                continue;
            };
            let audio_id = get_str(audio_info, "audio_id").trim().to_string();
            let hash = get_str(audio_info, "hash").trim().to_string();
            if audio_id.is_empty() || hash.is_empty() || !seen_ids.insert(audio_id.clone()) {
                continue;
            }
            let mut quals = Vec::new();
            let s128 = get_i64(audio_info, "filesize", 0);
            if s128 > 0 {
                quals.push(QualityInfo::new(
                    "128k",
                    format_file_size(Some(s128)),
                    Some(hash.clone()),
                ));
            }
            let s320 = get_i64(audio_info, "filesize_320", 0);
            let h320 = get_str(audio_info, "hash_320");
            if s320 > 0 && !h320.trim().is_empty() {
                quals.push(QualityInfo::new("320k", format_file_size(Some(s320)), Some(h320)));
            }
            let s_flac = get_i64(audio_info, "filesize_flac", 0);
            let h_flac = get_str(audio_info, "hash_flac");
            if s_flac > 0 && !h_flac.trim().is_empty() {
                quals.push(QualityInfo::new(
                    "flac",
                    format_file_size(Some(s_flac)),
                    Some(h_flac),
                ));
            }
            let s_high = get_i64(audio_info, "filesize_high", 0);
            let h_high = get_str(audio_info, "hash_high");
            if s_high > 0 && !h_high.trim().is_empty() {
                quals.push(QualityInfo::new(
                    "flac24bit",
                    format_file_size(Some(s_high)),
                    Some(h_high),
                ));
            }
            let dur_ms = get_i64(audio_info, "timelength", 0);
            let album_info = item.get("album_info");
            tracks.push(MusicTrack {
                id: format!("{audio_id}_{hash}"),
                source: "kg".to_string(),
                song_id: audio_id,
                name: decode_html_entities(&get_str(item, "songname")),
                singer: decode_html_entities(&get_str(item, "author_name")),
                album_name: decode_html_entities(
                    &album_info.map(|a| get_str(a, "album_name")).unwrap_or_default(),
                ),
                album_id: album_info
                    .and_then(|a| get_opt_str(a, "album_id"))
                    .filter(|s| s != "0"),
                interval: if dur_ms > 0 {
                    format_play_time(dur_ms as f64 / 1000.0)
                } else {
                    String::new()
                },
                duration_sec: dur_ms as f64 / 1000.0,
                img: extract_kg_cover(item, 400),
                qualities: quals,
                hash: Some(hash),
                str_media_mid: None,
                album_mid: None,
                tx_song_id: None,
                copyright_id: None,
                lrc_url: None,
                mrc_url: None,
                trc_url: None,
            });
        }
    }
    Ok(tracks)
}

pub async fn get_song_list_detail<H: SourceHost + ?Sized>(
    host: &H,
    id: &str,
    _page: i32,
) -> SdkResult<SongListDetailResult> {
    static LIST_DATA_RXP: OnceLock<Regex> = OnceLock::new();
    static LIST_INFO_RXP: OnceLock<Regex> = OnceLock::new();
    static LIST_LINK_RXP: OnceLock<Regex> = OnceLock::new();
    let data_re = LIST_DATA_RXP.get_or_init(|| Regex::new(r"global\.data\s*=\s*(\[.+\]);").unwrap());
    let info_re = LIST_INFO_RXP.get_or_init(|| {
        Regex::new(r#"(?s)global\s*=\s*\{.+?name:\s*"(.+?)".+?pic:\s*"(.+?)".+?\};"#).unwrap()
    });
    let link_re =
        LIST_LINK_RXP.get_or_init(|| Regex::new(r"^.+?/(\d+)\.html(?:\?.*|&.*$|#.*$|$)").unwrap());

    let mut special_id = id.trim().to_string();
    if special_id.contains("special/single/") {
        special_id = link_re.replace(&special_id, "$1").into_owned();
    } else if let Some(rest) = special_id.strip_prefix("id_") {
        special_id = rest.to_string();
    }
    let html = http_get_text(
        host,
        &format!("http://www2.kugou.kugou.com/yueku/v9/special/single/{special_id}-5-9999.html"),
        &[],
    )
    .await?
    .body_text();

    let data_match = data_re
        .captures(&html)
        .ok_or_else(|| SdkError::parse("Failed to parse kg playlist HTML"))?;
    let raw_arr: Value = serde_json::from_str(&data_match[1])
        .map_err(|e| SdkError::parse(format!("Failed to parse kg playlist JSON: {e}")))?;
    let hashes: Vec<String> = raw_arr
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[])
        .iter()
        .map(|v| get_str(v, "hash"))
        .collect();
    let tracks = fetch_music_infos_by_hashes(host, &hashes).await?;

    let (name, pic) = match info_re.captures(&html) {
        Some(m) => (
            decode_html_entities(&m[1]),
            if m[2].trim().is_empty() {
                None
            } else {
                Some(m[2].to_string())
            },
        ),
        None => (String::new(), None),
    };
    let desc_prefix = r#"<div class="pc_specail_text pc_singer_tab_content" id="specailIntroduceWrap">"#;
    let desc = html.find(desc_prefix).and_then(|idx| {
        let after = &html[idx + desc_prefix.len()..];
        let end = after.find("</div>")?;
        Some(decode_html_entities(&after[..end]).trim().to_string())
    });

    let total = tracks.len() as i32;
    Ok(SongListDetailResult {
        list: tracks,
        page: 1,
        limit: 10000,
        total,
        source: "kg".to_string(),
        info: SongListDetailInfo {
            name,
            img: pic,
            desc,
            author: String::new(),
            play_count: None,
        },
    })
}

pub async fn search_song_lists<H: SourceHost + ?Sized>(
    host: &H,
    keyword: &str,
    page: i32,
    limit: i32,
) -> SdkResult<SongListPageResult> {
    let url = format!(
        "http://msearchretry.kugou.com/api/v3/search/special?keyword={}&page={page}&pagesize={limit}&showtype=10&filter=0&version=7910&sver=2",
        url_encode(keyword)
    );
    let body = parse_json_body(&http_get_text(host, &url, &[]).await?)?;
    if get_i32(&body, "errcode", -1) != 0 {
        return Err(SdkError::parse("Failed to search kg songlists"));
    }
    let data = body.get("data").unwrap_or(&Value::Null);
    let arr = data
        .get("info")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let items: Vec<SongListItem> = arr
        .iter()
        .map(|it| SongListItem {
            id: format!("id_{}", get_str(it, "specialid")),
            name: decode_html_entities(&get_str(it, "specialname")),
            author: get_str(it, "nickname"),
            img: get_opt_str(it, "imgurl").map(|s| s.replace("{size}", "240")),
            play_count: Some(format_play_count(get_i64(it, "playcount", 0))),
            time: get_str(it, "publishtime"),
            total: get_i32(it, "songcount", 0),
            desc: get_opt_str(it, "intro"),
            source: "kg".to_string(),
        })
        .collect();
    let total = get_i32(data, "total", items.len() as i32);
    Ok(SongListPageResult {
        list: items,
        total,
        page,
        limit,
        source: "kg".to_string(),
    })
}

fn parse_krc_lyric(raw_krc: &str) -> LyricInfo {
    static HEAD_EXP: OnceLock<Regex> = OnceLock::new();
    static LANG_EXP: OnceLock<Regex> = OnceLock::new();
    static LINE_MS_EXP: OnceLock<Regex> = OnceLock::new();
    static WORD_TIME3: OnceLock<Regex> = OnceLock::new();
    static WORD_TIME2: OnceLock<Regex> = OnceLock::new();

    let head = HEAD_EXP.get_or_init(|| Regex::new(r"^.*\[id:\$\w+]\n").unwrap());
    let lang = LANG_EXP.get_or_init(|| Regex::new(r"\[language:([\w=\\/+]+)]\n?").unwrap());
    let line_ms = LINE_MS_EXP.get_or_init(|| Regex::new(r"\[((\d+),\d+)]").unwrap());
    let wt3 = WORD_TIME3.get_or_init(|| Regex::new(r"<(\d+,\d+),\d+>").unwrap());
    let wt2 = WORD_TIME2.get_or_init(|| Regex::new(r"<\d+,\d+>").unwrap());

    let mut s = raw_krc.replace('\r', "");
    s = head.replace(&s, "").into_owned();
    let mut r_lines: Option<Vec<String>> = None;
    let mut t_lines: Option<Vec<String>> = None;

    if let Some(lm) = lang.captures(&s) {
        let lang_b64 = lm[1].to_string();
        s = lang.replace(&s, "").into_owned();
        if let Ok(decoded_bytes) = b64_decode_mime(&lang_b64) {
            if let Ok(val) = serde_json::from_slice::<Value>(&decoded_bytes) {
                if let Some(content) = val.get("content").and_then(|v| v.as_array()) {
                    for item in content {
                        let Some(lc) = item.get("lyricContent").and_then(|v| v.as_array()) else {
                            continue;
                        };
                        let extracted: Vec<String> = lc
                            .iter()
                            .map(|e| {
                                e.as_array()
                                    .map(|segs| {
                                        segs.iter().filter_map(|x| x.as_str()).collect::<String>()
                                    })
                                    .unwrap_or_default()
                            })
                            .collect();
                        match get_i32(item, "type", -1) {
                            0 => r_lines = Some(extracted),
                            1 => t_lines = Some(extracted),
                            _ => {}
                        }
                    }
                }
            }
        }
    }

    let mut line_idx = 0usize;
    let formatted_lines: Vec<String> = s
        .split('\n')
        .map(|line| {
            if let Some(m) = line_ms.captures(line) {
                let ms_total = m[2].parse::<u64>().unwrap_or(0);
                let ms = ms_total % 1000;
                let sec_total = ms_total / 1000;
                let time_tag = format!("{:02}:{:02}.{ms:03}", sec_total / 60, sec_total % 60);
                if let Some(rl) = r_lines.as_mut() {
                    if line_idx < rl.len() {
                        rl[line_idx] = format!("[{time_tag}]{}", rl[line_idx]);
                    }
                }
                if let Some(tl) = t_lines.as_mut() {
                    if line_idx < tl.len() {
                        tl[line_idx] = format!("[{time_tag}]{}", tl[line_idx]);
                    }
                }
                line_idx += 1;
                line.replacen(&m[1], &time_tag, 1)
            } else {
                line.to_string()
            }
        })
        .collect();

    let lxlyric = decode_html_entities(&wt3.replace_all(&formatted_lines.join("\n"), "<$1>"));
    let lyric = wt2.replace_all(&lxlyric, "").into_owned();
    let rlyric = decode_html_entities(&r_lines.map(|v| v.join("\n")).unwrap_or_default());
    let tlyric = decode_html_entities(&t_lines.map(|v| v.join("\n")).unwrap_or_default());
    LyricInfo {
        lyric,
        tlyric,
        rlyric,
        lxlyric,
    }
}

pub async fn get_lyric<H: SourceHost + ?Sized>(
    host: &H,
    track: &MusicTrack,
) -> SdkResult<LyricInfo> {
    let hash = track
        .hash
        .as_deref()
        .or_else(|| {
            track
                .qualities
                .iter()
                .find_map(|q| q.hash.as_deref().filter(|s| !s.trim().is_empty()))
        })
        .ok_or_else(|| SdkError::invalid_input("Missing kg hash"))?;
    let time_ms = if track.duration_sec > 0.0 {
        (track.duration_sec * 1000.0) as i64
    } else {
        (parse_interval_to_seconds(&track.interval) * 1000.0) as i64
    }
    .max(0);
    let search_url = format!(
        "http://lyrics.kugou.com/search?ver=1&man=yes&client=pc&keyword={}&hash={hash}&timelength={time_ms}&lrctxt=1",
        url_encode(&track.name)
    );
    let search_resp = parse_json_body(&http_get_text(host, &search_url, LYRIC_HEADERS).await?)?;
    let cand = search_resp
        .get("candidates")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .ok_or_else(|| SdkError::parse("kg lyric candidates empty"))?;
    let lid = get_str(cand, "id");
    let access_key = get_str(cand, "accesskey");
    let fmt = if get_i32(cand, "krctype", 0) == 1 && get_i32(cand, "contenttype", 0) != 1 {
        "krc"
    } else {
        "lrc"
    };
    let dl_url = format!(
        "http://lyrics.kugou.com/download?ver=1&client=pc&id={lid}&accesskey={access_key}&fmt={fmt}&charset=utf8"
    );
    let dl_resp = parse_json_body(&http_get_text(host, &dl_url, LYRIC_HEADERS).await?)?;
    let content = get_str(&dl_resp, "content");
    if content.trim().is_empty() {
        return Err(SdkError::parse("kg lyric content empty"));
    }
    match get_str(&dl_resp, "fmt").as_str() {
        "krc" => {
            let raw = b64_decode_mime(content.trim())?;
            if raw.len() <= 4 {
                return Err(SdkError::parse("kg krc payload too short"));
            }
            let xored: Vec<u8> = raw[4..]
                .iter()
                .enumerate()
                .map(|(i, &b)| b ^ KRC_ENC_KEY[i % 16])
                .collect();
            let inflated = host.zlib_inflate(&xored)?;
            let raw_krc = String::from_utf8_lossy(&inflated);
            Ok(parse_krc_lyric(&raw_krc))
        }
        "lrc" => {
            let plain_bytes = b64_decode_mime(content.trim())?;
            Ok(LyricInfo {
                lyric: String::from_utf8_lossy(&plain_bytes).into_owned(),
                ..Default::default()
            })
        }
        other => Err(SdkError::parse(format!("Unsupported kg lyric fmt: {other}"))),
    }
}

fn signature_params<H: SourceHost + ?Sized>(
    host: &H,
    params: &str,
    platform: &str,
    body: &str,
) -> SdkResult<String> {
    let key_param = if platform == "web" {
        "NVPh5oo715z5DIWAeQlhMDsWXXQV4hwt"
    } else {
        "OIlwieks28dk2k092lksi2UIkp"
    };
    let mut list: Vec<&str> = params.split('&').collect();
    list.sort_unstable();
    let raw = format!("{key_param}{}{body}{key_param}", list.join(""));
    host.md5_hex(raw.as_bytes())
}

async fn fetch_comments<H: SourceHost + ?Sized>(
    host: &H,
    track: &MusicTrack,
    endpoint: &str,
    page: i32,
    limit: i32,
) -> SdkResult<CommentPageResult> {
    let hash = track
        .hash
        .as_deref()
        .or_else(|| track.qualities.first().and_then(|q| q.hash.as_deref()))
        .unwrap_or("");
    let ts = host.now_ms();
    let params = format!(
        "dfid=0&mid=16249512204336365674023395779019&clienttime={ts}&uuid=0&extdata={hash}&appid=1005&code=fc4be23b4e972707f36b8a828a93ba8a&schash={hash}&clientver=11409&p={page}&clienttoken=&pagesize={limit}&ver=10&kugouid=0"
    );
    let sig = signature_params(host, &params, "android", "")?;
    let url = format!("http://m.comment.service.kugou.com/r/v1/rank/{endpoint}?{params}&signature={sig}");
    let resp = http_get_text(
        host,
        &url,
        &[(
            "User-Agent",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/107.0.0.0 Safari/537.36 Edg/107.0.1418.24",
        )],
    )
    .await?;
    let body = parse_json_body(&resp)?;
    if resp.status_code != 200 || get_i32(&body, "err_code", -1) != 0 {
        return Err(SdkError::HttpStatus {
            status_code: resp.status_code,
            message: "kg getComments failed".to_string(),
        });
    }
    let total = get_i32(&body, "count", 0);
    let arr = body
        .get("list")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let comments = arr
        .iter()
        .map(|it| {
            let mut content = get_str(it, "content");
            if let Some(at_list) = it.get("atlist").and_then(|v| v.as_array()) {
                for at_obj in at_list {
                    content = content.replace(
                        &format!("[at={}]", get_str(at_obj, "id")),
                        &format!("@{} ", get_str(at_obj, "name")),
                    );
                }
            }
            let add_time = get_str(it, "addtime");
            let t_ms = parse_datetime_ymdhms_to_ms(&add_time);
            let node = CommentItem {
                id: get_str(it, "id"),
                text: decode_html_entities(&content),
                time_ms: t_ms,
                time_str: if t_ms > 0 {
                    format_unix_ms_ymdh_m(t_ms)
                } else {
                    add_time
                },
                location: get_opt_str(it, "location"),
                user_name: get_str(it, "user_name"),
                avatar: get_opt_str(it, "user_pic"),
                liked_count: it.get("like").map(|l| get_i32(l, "likenum", 0)),
                reply: Vec::new(),
            };
            let p_content = get_str(it, "pcontent");
            if !p_content.trim().is_empty() {
                CommentItem {
                    id: node.id.clone(),
                    text: decode_html_entities(&p_content),
                    time_ms: 0,
                    time_str: String::new(),
                    location: None,
                    user_name: get_str(it, "puser"),
                    avatar: None,
                    liked_count: None,
                    reply: vec![node],
                }
            } else {
                node
            }
        })
        .collect();
    let max_page = ((total as f64) / (limit.max(1) as f64)).ceil().max(1.0) as i32;
    Ok(CommentPageResult {
        source: "kg".to_string(),
        comments,
        total,
        page,
        limit,
        max_page,
    })
}

pub async fn get_comments<H: SourceHost + ?Sized>(
    host: &H,
    track: &MusicTrack,
    page: i32,
    limit: i32,
) -> SdkResult<CommentPageResult> {
    fetch_comments(host, track, "newest", page, limit).await
}

pub async fn get_hot_comments<H: SourceHost + ?Sized>(
    host: &H,
    track: &MusicTrack,
    page: i32,
    limit: i32,
) -> SdkResult<CommentPageResult> {
    fetch_comments(host, track, "topliked", page, limit).await
}

pub async fn get_pic_url<H: SourceHost + ?Sized>(
    host: &H,
    track: &MusicTrack,
) -> SdkResult<Option<String>> {
    if let Some(img) = track.img.as_ref().filter(|s| !s.trim().is_empty()) {
        return Ok(Some(img.clone()));
    }
    let audio_id = if track.song_id.len() == 32 && track.id.contains('_') {
        track.id.split('_').next().unwrap_or(&track.song_id)
    } else {
        &track.song_id
    };
    let hash = track
        .hash
        .as_deref()
        .or_else(|| track.qualities.first().and_then(|q| q.hash.as_deref()))
        .unwrap_or("");
    let payload = json!({
        "appid": 1001,
        "area_code": "1",
        "behavior": "play",
        "clientver": "9020",
        "need_hash_offset": 1,
        "relate": 1,
        "resource": [{
            "album_audio_id": audio_id,
            "album_id": track.album_id.as_deref().unwrap_or(""),
            "hash": hash,
            "id": 0,
            "name": format!("{} - {}.mp3", track.singer, track.name),
            "type": "audio",
        }],
        "token": "",
        "userid": 2626431536i64,
        "vip": 1,
    })
    .to_string();
    let body = parse_json_body(
        &http_post_json(
            host,
            "http://media.store.kugou.com/v1/get_res_privilege",
            &payload,
            LYRIC_HEADERS,
        )
        .await?,
    )?;
    if get_i32(&body, "error_code", -1) != 0 {
        return Ok(None);
    }
    let Some(info) = body
        .get("data")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|e| e.get("info"))
    else {
        return Ok(None);
    };
    let image = get_str(info, "image");
    let target_size = info
        .get("imgsize")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|v| v.as_str().and_then(|s| s.parse::<i32>().ok()).or_else(|| v.as_i64().map(|n| n as i32)))
        .unwrap_or(400);
    Ok(normalize_kg_cover(Some(&image), target_size))
}
