use crate::helpers::{decode_html_entities, get_i32, get_i64, get_opt_str, get_str, url_encode};
use crate::host::{http_get_text, http_post_form, parse_json_body, SourceHost};
use regex::Regex;
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::sync::OnceLock;
use xmusic_protocol::{
    format_file_size, format_play_count, format_play_time, parse_interval_to_seconds, CommentItem,
    CommentPageResult, LeaderboardDetailResult, LeaderboardItem, LyricInfo, MusicTrack,
    QualityInfo, SdkError, SdkResult, SearchMusicResult, SongListDetailInfo, SongListDetailResult,
    SongListItem, SongListPageResult, SongListTag, SongListTagGroup, SongListTagsResult,
};

const ANDROID_SEARCH_UA: &str = "Mozilla/5.0 (Linux; U; Android 11.0.0; zh-cn; MI 11 Build/OPR1.170623.032) AppleWebKit/534.30 (KHTML, like Gecko) Version/4.0 Mobile Safari/534.30";
const IOS_HEADERS_UA: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 13_2_3 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/13.0.3 Mobile/15E148 Safari/604.1";
const PLAYLIST_HEADERS: &[(&str, &str)] = &[
    ("User-Agent", IOS_HEADERS_UA),
    ("Referer", "https://m.music.migu.cn/"),
];
const LYRIC_HEADERS: &[(&str, &str)] = &[
    ("Referer", "https://app.c.nf.migu.cn/"),
    ("User-Agent", "Mozilla/5.0 (Linux; Android 5.1.1; Nexus 6 Build/LYZ28E) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/59.0.3071.115 Mobile Safari/537.36"),
    ("channel", "0146921"),
];
const DEVICE_ID: &str = "963B7AA0D21511ED807EE5846EC87D20";
const SIGNATURE_MD5: &str = "6cdc72a439cef99a3418d2a78aa28c73";

pub fn create_search_signature<H: SourceHost + ?Sized>(
    host: &H,
    timestamp: &str,
    query_text: &str,
) -> SdkResult<(String, String)> {
    let raw = format!(
        "{query_text}{SIGNATURE_MD5}yyapp2d16148780a1dcc7408e06336b98cfd50{DEVICE_ID}{timestamp}"
    );
    let sign = host.md5_hex(raw.as_bytes())?;
    Ok((sign, DEVICE_ID.to_string()))
}

pub fn decrypt_mrc(hex_data: &str) -> String {
    const DELTA: i64 = 2_654_435_769;
    const KEY_ARR: [i64; 9] = [
        27_303_562_373_562_475,
        18_014_862_372_307_051,
        22_799_692_160_172_081,
        34_058_940_340_699_235,
        30_962_724_186_095_721,
        27_303_523_720_101_991,
        27_303_523_720_101_998,
        31_244_139_033_526_382,
        28_992_395_054_481_524,
    ];
    if hex_data.len() < 32 {
        return hex_data.to_string();
    }
    let len = hex_data.len() / 16;
    if len < 1 {
        return hex_data.to_string();
    }
    let mut data = Vec::with_capacity(len);
    for i in 0..len {
        let Ok(u) = u64::from_str_radix(&hex_data[i * 16..i * 16 + 16], 16) else {
            return hex_data.to_string();
        };
        data.push(u as i64);
    }
    let mut j2 = data[0];
    let mut j3 = (6i64 + (52i64 / len as i64)).wrapping_mul(DELTA);
    while j3 != 0 {
        let j4 = j3;
        let j5 = (3i64 & (j4 >> 2)) as usize;
        let mut j6 = len - 1;
        while j6 > 0 {
            let j7 = data[j6 - 1];
            let part_a = (j2 ^ j4).wrapping_add(j7 ^ KEY_ARR[(3 & j6) ^ j5]);
            let part_b = ((j7 >> 5) ^ (j2 << 2)).wrapping_add((j2 >> 3) ^ (j7 << 4));
            j2 = data[j6].wrapping_sub(part_a ^ part_b);
            data[j6] = j2;
            j6 -= 1;
        }
        let j8 = data[len - 1];
        let part_a0 = (KEY_ARR[j5] ^ j8).wrapping_add(j2 ^ j4);
        let part_b0 = ((j8 >> 5) ^ (j2 << 2)).wrapping_add((j2 >> 3) ^ (j8 << 4));
        j2 = data[0].wrapping_sub(part_a0 ^ part_b0);
        data[0] = j2;
        j3 = j4.wrapping_sub(DELTA);
    }
    let mut u16_units = Vec::with_capacity(len * 4);
    for val in data {
        let mut v = val as u64;
        for _ in 0..4 {
            u16_units.push((v & 0xFFFF) as u16);
            v >>= 16;
        }
    }
    String::from_utf16_lossy(&u16_units)
}

pub fn parse_mrc_lyric(raw: &str) -> (String, String) {
    static LINE_TIME_RXP: OnceLock<Regex> = OnceLock::new();
    static WORD_TIME_RXP: OnceLock<Regex> = OnceLock::new();
    static WORD_TIME_ALL_RXP: OnceLock<Regex> = OnceLock::new();
    let line_time = LINE_TIME_RXP.get_or_init(|| Regex::new(r"^\s*\[(\d+),\d+]").unwrap());
    let word_time = WORD_TIME_RXP.get_or_init(|| Regex::new(r"\(\d+,\d+\)").unwrap());
    let word_time_all = WORD_TIME_ALL_RXP.get_or_init(|| Regex::new(r"\((\d+),(\d+)\)").unwrap());

    let clean = raw.replace('\r', "");
    let mut lrc_lines = Vec::new();
    let mut lxlrc_lines = Vec::new();
    for line in clean.split('\n') {
        if line.len() < 6 {
            continue;
        }
        let Some(m) = line_time.captures(line) else {
            continue;
        };
        let Ok(start_time) = m[1].parse::<i64>() else {
            continue;
        };
        let ms = start_time % 1000;
        let sec_total = start_time / 1000;
        let time_tag = format!("[{:02}:{:02}.{ms:03}]", sec_total / 60, sec_total % 60);
        let words = &line[m.get(0).unwrap().end()..];
        lrc_lines.push(format!("{time_tag}{}", word_time.replace_all(words, "")));
        let matches: Vec<(i64, i64)> = word_time_all
            .captures_iter(words)
            .map(|c| {
                (
                    c[1].parse().unwrap_or(start_time),
                    c[2].parse().unwrap_or(0),
                )
            })
            .collect();
        if matches.is_empty() {
            continue;
        }
        let parts: Vec<&str> = word_time.split(words).collect();
        let mut sb = String::from(&time_tag);
        for (i, &(wt1, wt2)) in matches.iter().enumerate() {
            let offset = wt1 - start_time;
            use std::fmt::Write;
            let _ = write!(sb, "<{offset},{wt2}>");
            if let Some(p) = parts.get(i) {
                sb.push_str(p);
            }
        }
        lxlrc_lines.push(sb);
    }
    (lrc_lines.join("\n"), lxlrc_lines.join("\n"))
}

pub fn extract_migu_playlist_id(raw: &str) -> Option<String> {
    static SHARE_ID: OnceLock<Regex> = OnceLock::new();
    static LINK_ID: OnceLock<Regex> = OnceLock::new();
    let share_re = SHARE_ID.get_or_init(|| Regex::new(r"(?:playlistId|id)=(\d+)").unwrap());
    let link_re =
        LINK_ID.get_or_init(|| Regex::new(r"^.+?/playlist/(\d+)(?:\?.*|&.*$|#.*$|$)").unwrap());
    let trimmed = raw.trim();
    share_re
        .captures(trimmed)
        .or_else(|| link_re.captures(trimmed))
        .map(|c| c[1].to_string())
}

pub fn leaderboards() -> Vec<LeaderboardItem> {
    const BOARDS: &[(&str, &str)] = &[
        ("27553319", "新歌榜"),
        ("27186466", "热歌榜"),
        ("83049116", "飙升榜"),
        ("27553408", "原创榜"),
        ("83048887", "全网热歌榜"),
        ("83049014", "抖音热歌榜"),
        ("83048867", "免费热歌榜"),
        ("83049056", "收藏人气榜"),
        ("75959118", "音乐风向榜"),
        ("76557036", "彩铃分贝榜"),
        ("76557745", "会员臻爱榜"),
        ("23189800", "港台榜"),
        ("23189399", "内地榜"),
        ("83176390", "国风金曲榜"),
        ("96486489", "国风说唱榜"),
        ("96486733", "热歌DJ榜"),
        ("96486641", "音综现场榜"),
        ("83048616", "K歌榜"),
        ("83048742", "抒情榜"),
        ("83048834", "伤感榜"),
    ];
    BOARDS
        .iter()
        .map(|&(id, name)| LeaderboardItem {
            id: format!("mg__{id}"),
            name: name.to_string(),
            bang_id: id.to_string(),
            source: "mg".to_string(),
        })
        .collect()
}

fn join_names(arr: Option<&Value>) -> String {
    let Some(list) = arr.and_then(|v| v.as_array()) else {
        return String::new();
    };
    list.iter()
        .filter_map(|v| {
            let s = get_str(v, "name");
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

fn map_formats(arr: Option<&Value>, is_search_format: bool) -> Vec<QualityInfo> {
    let Some(list) = arr.and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let mut quals = Vec::with_capacity(list.len());
    for f in list {
        let fmt_type = get_str(f, "formatType");
        let keys: [&str; 4] = if is_search_format {
            ["asize", "isize", "size", "androidSize"]
        } else {
            ["size", "androidSize", "asize", "isize"]
        };
        let bytes = keys
            .iter()
            .find_map(|&k| {
                let v = get_i64(f, k, 0);
                if v > 0 { Some(v) } else { None }
            });
        let size_str = format_file_size(bytes);
        match fmt_type.as_str() {
            "PQ" => quals.push(QualityInfo::new("128k", size_str, None)),
            "HQ" => quals.push(QualityInfo::new("320k", size_str, None)),
            "SQ" => quals.push(QualityInfo::new("flac", size_str, None)),
            "ZQ" | "ZQ24" => quals.push(QualityInfo::new("flac24bit", size_str, None)),
            _ => {}
        }
    }
    quals
}

pub fn normalize_migu_img(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with("https://") {
        Some(trimmed.to_string())
    } else if trimmed.starts_with("http://d.musicapp.migu.cn") {
        Some(trimmed.replacen("http://", "https://", 1))
    } else if trimmed.starts_with("http://") {
        Some(trimmed.to_string())
    } else if trimmed.starts_with('/') {
        Some(format!("https://d.musicapp.migu.cn{trimmed}"))
    } else {
        None
    }
}

pub fn parse_search_track(data: &Value) -> Option<MusicTrack> {
    let song_id = get_str(data, "songId").trim().to_string();
    let copyright_id = get_str(data, "copyrightId").trim().to_string();
    if song_id.is_empty() || copyright_id.is_empty() {
        return None;
    }
    let img_raw = get_opt_str(data, "img3")
        .or_else(|| get_opt_str(data, "img2"))
        .or_else(|| get_opt_str(data, "img1"));
    let dur_sec = get_i32(data, "duration", 0);
    Some(MusicTrack {
        id: format!("mg_{song_id}"),
        source: "mg".to_string(),
        song_id,
        name: decode_html_entities(&get_str(data, "name")),
        singer: join_names(data.get("singerList")),
        album_name: decode_html_entities(&get_str(data, "album")),
        album_id: get_opt_str(data, "albumId"),
        interval: if dur_sec > 0 {
            format_play_time(dur_sec as f64)
        } else {
            String::new()
        },
        duration_sec: dur_sec as f64,
        img: normalize_migu_img(img_raw.as_deref()),
        qualities: map_formats(data.get("audioFormats"), true),
        hash: None,
        str_media_mid: None,
        album_mid: None,
        tx_song_id: None,
        copyright_id: Some(copyright_id),
        lrc_url: get_opt_str(data, "lrcUrl"),
        mrc_url: get_opt_str(data, "mrcurl"),
        trc_url: get_opt_str(data, "trcUrl"),
    })
}

fn parse_resource_info_list(arr: &[Value]) -> Vec<MusicTrack> {
    static LENGTH_TAIL_RXP: OnceLock<Regex> = OnceLock::new();
    let len_re = LENGTH_TAIL_RXP.get_or_init(|| Regex::new(r"(\d\d:\d\d)$").unwrap());
    let mut seen = HashSet::new();
    let mut tracks = Vec::with_capacity(arr.len());
    for item in arr {
        let song_id = get_str(item, "songId").trim().to_string();
        if song_id.is_empty() || !seen.insert(song_id.clone()) {
            continue;
        }
        let length_str = get_str(item, "length");
        let interval = len_re
            .captures(&length_str)
            .map(|c| c[1].to_string())
            .unwrap_or_default();
        let img_raw = item
            .get("albumImgs")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|i| get_opt_str(i, "img"));
        tracks.push(MusicTrack {
            id: format!("mg_{song_id}"),
            source: "mg".to_string(),
            song_id,
            name: decode_html_entities(&get_str(item, "songName")),
            singer: join_names(item.get("artists")),
            album_name: decode_html_entities(&get_str(item, "album")),
            album_id: get_opt_str(item, "albumId"),
            duration_sec: parse_interval_to_seconds(&interval),
            interval,
            img: normalize_migu_img(img_raw.as_deref()),
            qualities: map_formats(item.get("newRateFormats"), false),
            hash: None,
            str_media_mid: None,
            album_mid: None,
            tx_song_id: None,
            copyright_id: get_opt_str(item, "copyrightId"),
            lrc_url: get_opt_str(item, "lrcUrl"),
            mrc_url: get_opt_str(item, "mrcUrl"),
            trc_url: get_opt_str(item, "trcUrl"),
        });
    }
    tracks
}

fn parse_v5_song_list_tracks(arr: &[Value]) -> Vec<MusicTrack> {
    let mut seen = HashSet::new();
    let mut tracks = Vec::with_capacity(arr.len());
    for item in arr {
        let song_id = get_str(item, "songId").trim().to_string();
        if song_id.is_empty() || !seen.insert(song_id.clone()) {
            continue;
        }
        let dur_sec = get_i32(item, "duration", 0);
        let img_raw = get_opt_str(item, "img3")
            .or_else(|| get_opt_str(item, "img2"))
            .or_else(|| get_opt_str(item, "img1"));
        tracks.push(MusicTrack {
            id: format!("mg_{song_id}"),
            source: "mg".to_string(),
            song_id,
            name: decode_html_entities(&get_str(item, "songName")),
            singer: join_names(item.get("singerList")),
            album_name: decode_html_entities(&get_str(item, "album")),
            album_id: get_opt_str(item, "albumId"),
            interval: if dur_sec > 0 {
                format_play_time(dur_sec as f64)
            } else {
                String::new()
            },
            duration_sec: dur_sec as f64,
            img: normalize_migu_img(img_raw.as_deref()),
            qualities: map_formats(item.get("audioFormats"), true),
            hash: None,
            str_media_mid: None,
            album_mid: None,
            tx_song_id: None,
            copyright_id: get_opt_str(item, "copyrightId"),
            lrc_url: get_opt_str(item, "lrcUrl"),
            mrc_url: get_opt_str(item, "mrcUrl"),
            trc_url: get_opt_str(item, "trcUrl"),
        });
    }
    tracks
}

pub async fn search_music<H: SourceHost + ?Sized>(
    host: &H,
    keyword: &str,
    page: i32,
    limit: i32,
) -> SdkResult<SearchMusicResult> {
    let ts = host.now_ms().to_string();
    let (sign, device_id) = create_search_signature(host, &ts, keyword)?;
    let url = format!(
        "https://jadeite.migu.cn/music_search/v3/search/searchAll?isCorrect=0&isCopyright=1&searchSwitch=%7B%22song%22%3A1%2C%22album%22%3A0%2C%22singer%22%3A0%2C%22tagSong%22%3A1%2C%22mvSong%22%3A0%2C%22bestShow%22%3A1%2C%22songlist%22%3A0%2C%22lyricSong%22%3A0%7D&pageSize={limit}&text={}&pageNo={page}&sort=0&sid=USS",
        url_encode(keyword)
    );
    let headers = [
        ("uiVersion", "A_music_3.6.1"),
        ("deviceId", device_id.as_str()),
        ("timestamp", ts.as_str()),
        ("sign", sign.as_str()),
        ("channel", "0146921"),
        ("User-Agent", ANDROID_SEARCH_UA),
    ];
    let body = parse_json_body(&http_get_text(host, &url, &headers).await?)?;
    if get_str(&body, "code") != "000000" {
        return Err(SdkError::parse(
            get_opt_str(&body, "info").unwrap_or_else(|| "mg search failed".to_string()),
        ));
    }
    let song_result = body.get("songResultData").unwrap_or(&Value::Null);
    let result_list = song_result
        .get("resultList")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let mut seen = HashSet::new();
    let mut tracks = Vec::new();
    for group in result_list {
        if let Some(arr) = group.as_array() {
            for data in arr {
                let cid = get_str(data, "copyrightId");
                if cid.is_empty() || !seen.insert(cid) {
                    continue;
                }
                if let Some(t) = parse_search_track(data) {
                    tracks.push(t);
                }
            }
        }
    }
    let total = get_i32(song_result, "totalCount", tracks.len() as i32);
    let all_page = ((total as f64) / (limit.max(1) as f64)).ceil().max(1.0) as i32;
    Ok(SearchMusicResult {
        source: "mg".to_string(),
        list: tracks,
        total,
        page,
        limit,
        all_page,
    })
}

pub async fn get_hot_search<H: SourceHost + ?Sized>(host: &H) -> SdkResult<Vec<String>> {
    let resp = http_get_text(
        host,
        "http://jadeite.migu.cn:7090/music_search/v3/search/hotword",
        &[],
    )
    .await?;
    let body = parse_json_body(&resp)?;
    if resp.status_code != 200 || get_str(&body, "code") != "000000" {
        return Err(SdkError::HttpStatus {
            status_code: resp.status_code,
            message: "mg getHotSearch failed".to_string(),
        });
    }
    let arr = body
        .get("data")
        .and_then(|d| d.get("hotwords"))
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|g| g.get("hotwordList"))
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    Ok(arr
        .iter()
        .filter_map(|it| {
            if get_str(it, "resourceType") == "song" {
                get_opt_str(it, "word")
            } else {
                None
            }
        })
        .collect())
}

pub async fn get_leaderboard_detail<H: SourceHost + ?Sized>(
    host: &H,
    bang_id: &str,
    page: i32,
) -> SdkResult<LeaderboardDetailResult> {
    let clean_id = bang_id.strip_prefix("mg__").unwrap_or(bang_id);
    let url = format!(
        "https://app.c.nf.migu.cn/MIGUM2.0/v1.0/content/querycontentbyId.do?columnId={clean_id}&needAll=0"
    );
    let body = parse_json_body(&http_get_text(host, &url, &[]).await?)?;
    if get_str(&body, "code") != "000000" {
        let info = get_str(&body, "info");
        let msg = if info.is_empty() {
            "Migu chart failed".to_string()
        } else {
            format!("Migu chart failed: {info}")
        };
        return Err(SdkError::parse(msg));
    }
    let contents = body
        .get("columnInfo")
        .and_then(|c| c.get("contents"))
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let raw_objs: Vec<Value> = contents
        .iter()
        .filter_map(|c| c.get("objectInfo").cloned())
        .collect();
    let tracks = parse_resource_info_list(&raw_objs);
    let total = tracks.len() as i32;
    Ok(LeaderboardDetailResult {
        source: "mg".to_string(),
        list: tracks,
        total,
        page,
        limit: 200,
    })
}

pub async fn get_song_list_tags<H: SourceHost + ?Sized>(
    host: &H,
) -> SdkResult<SongListTagsResult> {
    let body = parse_json_body(
        &http_get_text(
            host,
            "https://app.c.nf.migu.cn/pc/v1.0/template/musiclistplaza-taglist/release",
            PLAYLIST_HEADERS,
        )
        .await?,
    )?;
    if get_str(&body, "code") != "000000" {
        return Err(SdkError::parse("Failed to load mg tags"));
    }
    let data = body
        .get("data")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let mut hot_tags = Vec::new();
    if let Some(first_content) = data
        .first()
        .and_then(|f| f.get("content"))
        .and_then(|v| v.as_array())
    {
        for item in first_content {
            if let Some(texts) = item.get("texts").and_then(|v| v.as_array()) {
                let name = texts.first().and_then(|v| v.as_str()).unwrap_or("");
                let tid = texts.get(1).and_then(|v| v.as_str()).unwrap_or("");
                if !name.trim().is_empty() && !tid.trim().is_empty() {
                    hot_tags.push(SongListTag {
                        id: tid.to_string(),
                        name: name.to_string(),
                        parent_id: String::new(),
                        parent_name: String::new(),
                        source: "mg".to_string(),
                    });
                }
            }
        }
    }
    let mut groups = Vec::new();
    for item in data.iter().skip(1) {
        let header_title = item
            .get("header")
            .map(|h| get_str(h, "title"))
            .unwrap_or_default();
        let list = item
            .get("content")
            .and_then(|v| v.as_array())
            .map(Vec::as_slice)
            .unwrap_or(&[])
            .iter()
            .filter_map(|c| {
                let texts = c.get("texts")?.as_array()?;
                let name = texts.first()?.as_str()?;
                let tid = texts.get(1)?.as_str()?;
                if !name.trim().is_empty() && !tid.trim().is_empty() {
                    Some(SongListTag {
                        id: tid.to_string(),
                        name: name.to_string(),
                        parent_id: String::new(),
                        parent_name: String::new(),
                        source: "mg".to_string(),
                    })
                } else {
                    None
                }
            })
            .collect();
        groups.push(SongListTagGroup {
            name: header_title,
            list,
            source: "mg".to_string(),
        });
    }
    Ok(SongListTagsResult {
        tags: groups,
        hot_tags,
        source: "mg".to_string(),
    })
}

fn collect_mg_by_tag(contents: &[Value], items: &mut Vec<SongListItem>, seen: &mut HashSet<String>) {
    for item in contents {
        if let Some(nested) = item.get("contents").and_then(|v| v.as_array()) {
            collect_mg_by_tag(nested, items, seen);
        } else if get_str(item, "resType") == "2021" {
            let rid = get_str(item, "resId");
            if !rid.trim().is_empty() && seen.insert(rid.clone()) {
                items.push(SongListItem {
                    id: rid,
                    name: get_str(item, "txt"),
                    author: String::new(),
                    img: get_opt_str(item, "img"),
                    play_count: None,
                    time: String::new(),
                    total: 0,
                    desc: get_opt_str(item, "txt2"),
                    source: "mg".to_string(),
                });
            }
        }
    }
}

pub async fn get_song_lists<H: SourceHost + ?Sized>(
    host: &H,
    _sort_id: &str,
    tag_id: &str,
    page: i32,
) -> SdkResult<SongListPageResult> {
    let url = if tag_id.trim().is_empty() {
        format!(
            "https://app.c.nf.migu.cn/pc/bmw/page-data/playlist-square-recommend/v1.0?templateVersion=2&pageNo={page}"
        )
    } else {
        format!(
            "https://app.c.nf.migu.cn/pc/v1.0/template/musiclistplaza-listbytag/release?pageNumber={page}&templateVersion=2&tagId={tag_id}"
        )
    };
    let body = parse_json_body(&http_get_text(host, &url, PLAYLIST_HEADERS).await?)?;
    if get_str(&body, "code") != "000000" {
        return Err(SdkError::parse("Failed to load mg songlists"));
    }
    let data = body.get("data").unwrap_or(&Value::Null);
    let mut items = Vec::new();
    let mut seen = HashSet::new();
    if let Some(contents) = data.get("contents").and_then(|v| v.as_array()) {
        collect_mg_by_tag(contents, &mut items, &mut seen);
    } else if let Some(list_arr) = data
        .get("contentItemList")
        .and_then(|v| v.as_array())
        .and_then(|a| a.get(1))
        .and_then(|e| e.get("itemList"))
        .and_then(|v| v.as_array())
    {
        for it in list_arr {
            let cid = it
                .get("logEvent")
                .map(|le| get_str(le, "contentId"))
                .unwrap_or_default();
            if cid.trim().is_empty() {
                continue;
            }
            items.push(SongListItem {
                id: cid,
                name: get_str(it, "title"),
                author: String::new(),
                img: get_opt_str(it, "imageUrl"),
                play_count: it
                    .get("barList")
                    .and_then(|v| v.as_array())
                    .and_then(|a| a.first())
                    .and_then(|b| get_opt_str(b, "title")),
                time: String::new(),
                total: 0,
                desc: None,
                source: "mg".to_string(),
            });
        }
    }
    Ok(SongListPageResult {
        list: items,
        total: 99999,
        page,
        limit: 10,
        source: "mg".to_string(),
    })
}

pub async fn get_song_list_detail<H: SourceHost + ?Sized>(
    host: &H,
    id: &str,
    page: i32,
) -> SdkResult<SongListDetailResult> {
    let mut clean_id = id.trim().to_string();
    if clean_id.contains("http://") || clean_id.contains("https://") || clean_id.contains("/playlist")
    {
        if let Some(extracted) = extract_migu_playlist_id(&clean_id) {
            clean_id = extracted;
        } else if clean_id.starts_with("http://") || clean_id.starts_with("https://") {
            let hdrs = [("User-Agent", IOS_HEADERS_UA), ("Referer", clean_id.as_str())];
            if let Ok(resp) = http_get_text(host, &clean_id, &hdrs).await {
                if let Some(extracted) = extract_migu_playlist_id(&resp.final_url) {
                    clean_id = extracted;
                }
            }
        }
    }

    let limit = 1000;
    let songs_url = format!(
        "https://app.c.nf.migu.cn/MIGUM3.0/resource/playlist/song/v2.0?pageNo={page}&pageSize={limit}&playlistId={clean_id}"
    );
    let songs_body = parse_json_body(&http_get_text(host, &songs_url, PLAYLIST_HEADERS).await?)?;
    if get_str(&songs_body, "code") != "000000" {
        return Err(SdkError::parse("Failed to load mg playlist tracks"));
    }
    let data = songs_body
        .get("data")
        .ok_or_else(|| SdkError::parse("mg playlist data missing"))?;
    let song_list = data
        .get("songList")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let tracks = parse_v5_song_list_tracks(song_list);
    let total = get_i32(data, "totalCount", tracks.len() as i32);

    let info_url = format!(
        "https://c.musicapp.migu.cn/MIGUM3.0/resource/playlist/v2.0?playlistId={clean_id}"
    );
    let info = match http_get_text(host, &info_url, PLAYLIST_HEADERS)
        .await
        .and_then(|r| parse_json_body(&r))
    {
        Ok(ib) => match ib.get("data") {
            Some(d) => SongListDetailInfo {
                name: get_str(d, "title"),
                img: d.get("imgItem").and_then(|ii| get_opt_str(ii, "img")),
                desc: get_opt_str(d, "summary"),
                author: get_str(d, "ownerName"),
                play_count: Some(format_play_count(
                    d.get("opNumItem")
                        .map(|o| get_i64(o, "playNum", 0))
                        .unwrap_or(0),
                )),
            },
            None => SongListDetailInfo {
                name: String::new(),
                img: None,
                desc: None,
                author: String::new(),
                play_count: None,
            },
        },
        Err(_) => SongListDetailInfo {
            name: String::new(),
            img: None,
            desc: None,
            author: String::new(),
            play_count: None,
        },
    };

    Ok(SongListDetailResult {
        list: tracks,
        page,
        limit,
        total,
        source: "mg".to_string(),
        info,
    })
}

pub async fn search_song_lists<H: SourceHost + ?Sized>(
    host: &H,
    keyword: &str,
    page: i32,
    limit: i32,
) -> SdkResult<SongListPageResult> {
    let ts = host.now_ms().to_string();
    let (sign, device_id) = create_search_signature(host, &ts, keyword)?;
    let url = format!(
        "https://jadeite.migu.cn/music_search/v3/search/searchAll?isCorrect=1&isCopyright=1&searchSwitch=%7B%22song%22%3A0%2C%22album%22%3A0%2C%22singer%22%3A0%2C%22tagSong%22%3A0%2C%22mvSong%22%3A0%2C%22bestShow%22%3A0%2C%22songlist%22%3A1%2C%22lyricSong%22%3A0%7D&pageSize={limit}&text={}&pageNo={page}&sort=0&sid=USS",
        url_encode(keyword)
    );
    let headers = [
        ("uiVersion", "A_music_3.6.1"),
        ("deviceId", device_id.as_str()),
        ("timestamp", ts.as_str()),
        ("sign", sign.as_str()),
        ("channel", "0146921"),
        ("User-Agent", ANDROID_SEARCH_UA),
    ];
    let body = parse_json_body(&http_get_text(host, &url, &headers).await?)?;
    if get_str(&body, "code") != "000000" {
        return Err(SdkError::parse("Failed to search mg songlists"));
    }
    let data = body
        .get("songListResultData")
        .ok_or_else(|| SdkError::parse("mg songListResultData missing"))?;
    let arr = data
        .get("result")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let items: Vec<SongListItem> = arr
        .iter()
        .filter_map(|it| {
            let sid = get_str(it, "id").trim().to_string();
            if sid.is_empty() {
                return None;
            }
            let pc = get_i64(it, "playNum", 0);
            Some(SongListItem {
                id: sid,
                name: decode_html_entities(&get_str(it, "name")),
                author: get_str(it, "userName"),
                img: get_opt_str(it, "musicListPicUrl"),
                play_count: Some(format_play_count(pc)),
                time: String::new(),
                total: get_i32(it, "musicNum", 0),
                desc: None,
                source: "mg".to_string(),
            })
        })
        .collect();
    let total = get_i32(data, "totalCount", items.len() as i32);
    Ok(SongListPageResult {
        list: items,
        total,
        page,
        limit,
        source: "mg".to_string(),
    })
}

async fn fetch_music_info<H: SourceHost + ?Sized>(
    host: &H,
    copyright_or_song_id: &str,
) -> Option<MusicTrack> {
    let mut form = BTreeMap::new();
    form.insert("resourceId".to_string(), copyright_or_song_id.to_string());
    let resp = http_post_form(
        host,
        "https://c.musicapp.migu.cn/MIGUM2.0/v1.0/content/resourceinfo.do?resourceType=2",
        &form,
        &[],
    )
    .await
    .ok()?;
    let body = parse_json_body(&resp).ok()?;
    if get_str(&body, "code") != "000000" && get_str(&body, "returnCode") != "000000" {
        return None;
    }
    let res = body
        .get("data")
        .and_then(|d| d.get("resource"))
        .or_else(|| body.get("resource"))
        .and_then(|v| v.as_array())?;
    parse_resource_info_list(res).into_iter().next()
}

pub async fn get_lyric<H: SourceHost + ?Sized>(
    host: &H,
    track: &MusicTrack,
) -> SdkResult<LyricInfo> {
    let target = if track.mrc_url.is_none() && track.lrc_url.is_none() {
        let id = track.copyright_id.as_deref().unwrap_or(&track.song_id);
        fetch_music_info(host, id).await.unwrap_or_else(|| track.clone())
    } else {
        track.clone()
    };

    let mut main_info: Option<LyricInfo> = None;
    if let Some(mrc_url) = target.mrc_url.as_deref().filter(|s| !s.trim().is_empty()) {
        if let Ok(resp) = http_get_text(host, mrc_url, LYRIC_HEADERS).await {
            let body = resp.body_text();
            if resp.status_code == 200 && !body.trim().is_empty() {
                let (lrc, lx) = parse_mrc_lyric(&decrypt_mrc(&body));
                if !lrc.trim().is_empty() {
                    main_info = Some(LyricInfo {
                        lyric: lrc,
                        tlyric: String::new(),
                        rlyric: String::new(),
                        lxlyric: lx,
                    });
                }
            }
        }
    }
    if main_info.is_none() {
        if let Some(lrc_url) = target.lrc_url.as_deref().filter(|s| !s.trim().is_empty()) {
            let resp = http_get_text(host, lrc_url, LYRIC_HEADERS).await?;
            let body = resp.body_text();
            if resp.status_code == 200 && !body.trim().is_empty() {
                main_info = Some(LyricInfo {
                    lyric: body,
                    ..Default::default()
                });
            }
        }
    }
    let mut info = main_info.ok_or_else(|| SdkError::parse("mg lyric unavailable"))?;
    if let Some(trc_url) = target.trc_url.as_deref().filter(|s| !s.trim().is_empty()) {
        if let Ok(resp) = http_get_text(host, trc_url, LYRIC_HEADERS).await {
            if resp.status_code == 200 {
                info.tlyric = resp.body_text();
            }
        }
    }
    if info.lyric.trim().is_empty() {
        return Err(SdkError::parse("mg lyric empty"));
    }
    Ok(info)
}

fn map_mg_comments(arr: Option<&Value>) -> Vec<CommentItem> {
    let Some(list) = arr.and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    list.iter()
        .map(|it| {
            let user = it.get("user").unwrap_or(&Value::Null);
            let avatar_of = |u: &Value| {
                get_opt_str(u, "middleIcon")
                    .or_else(|| get_opt_str(u, "bigIcon"))
                    .or_else(|| get_opt_str(u, "smallIcon"))
            };
            let replies = it
                .get("replyComments")
                .and_then(|v| v.as_array())
                .map(|r_arr| {
                    r_arr
                        .iter()
                        .map(|c| {
                            let cu = c.get("user").unwrap_or(&Value::Null);
                            CommentItem {
                                id: get_str(c, "replyId"),
                                text: get_str(c, "replyInfo"),
                                time_ms: 0,
                                time_str: get_str(c, "replyTime"),
                                location: None,
                                user_name: get_str(cu, "nickName"),
                                avatar: avatar_of(cu),
                                liked_count: None,
                                reply: Vec::new(),
                            }
                        })
                        .collect()
                })
                .unwrap_or_default();
            CommentItem {
                id: get_str(it, "commentId"),
                text: get_str(it, "commentInfo"),
                time_ms: 0,
                time_str: get_str(it, "commentTime"),
                location: None,
                user_name: get_str(user, "nickName"),
                avatar: avatar_of(user),
                liked_count: it.get("opNumItem").map(|o| get_i32(o, "thumbNum", 0)),
                reply: replies,
            }
        })
        .collect()
}

pub async fn get_comments<H: SourceHost + ?Sized>(
    host: &H,
    track: &MusicTrack,
    page: i32,
    limit: i32,
) -> SdkResult<CommentPageResult> {
    let rid = &track.song_id;
    let prefix = format!("mg_last_comment:{rid}_");
    if page == 1 {
        host.kv_remove_prefix(&prefix);
    }
    let last_id = if page > 1 {
        host.kv_get(&format!("{prefix}{page}")).unwrap_or_default()
    } else {
        String::new()
    };
    let url = format!(
        "https://app.c.nf.migu.cn/MIGUM3.0/user/comment/stack/v1.0?pageSize={limit}&queryType=1&resourceId={rid}&resourceType=2&commentId={last_id}"
    );
    let body = parse_json_body(
        &http_get_text(host, &url, &[("User-Agent", IOS_HEADERS_UA)]).await?,
    )?;
    if get_str(&body, "code") != "000000" {
        return Err(SdkError::parse("mg getComments failed"));
    }
    let data = body.get("data").unwrap_or(&Value::Null);
    let total = get_i32(data, "commentNums", 0);
    let list = map_mg_comments(data.get("comments"));
    if let Some(last) = list.last() {
        host.kv_set(&format!("{prefix}{}", page + 1), &last.id);
    }
    let max_page = ((total as f64) / (limit.max(1) as f64)).ceil().max(1.0) as i32;
    Ok(CommentPageResult {
        source: "mg".to_string(),
        comments: list,
        total,
        page,
        limit,
        max_page,
    })
}

pub async fn get_hot_comments<H: SourceHost + ?Sized>(
    host: &H,
    track: &MusicTrack,
    page: i32,
    limit: i32,
) -> SdkResult<CommentPageResult> {
    let rid = &track.song_id;
    let start = (page.max(1) - 1) * limit;
    let url = format!(
        "https://app.c.nf.migu.cn/MIGUM3.0/user/comment/stack/v1.0?pageSize={limit}&queryType=2&resourceId={rid}&resourceType=2&hotCommentStart={start}"
    );
    let body = parse_json_body(
        &http_get_text(host, &url, &[("User-Agent", IOS_HEADERS_UA)]).await?,
    )?;
    if get_str(&body, "code") != "000000" {
        return Err(SdkError::parse("mg getHotComments failed"));
    }
    let data = body.get("data").unwrap_or(&Value::Null);
    let total = get_i32(data, "cfgHotCount", 0);
    let list = map_mg_comments(data.get("hotComments"));
    let max_page = ((total as f64) / (limit.max(1) as f64)).ceil().max(1.0) as i32;
    Ok(CommentPageResult {
        source: "mg".to_string(),
        comments: list,
        total,
        page,
        limit,
        max_page,
    })
}

pub async fn get_pic_url<H: SourceHost + ?Sized>(
    host: &H,
    track: &MusicTrack,
) -> SdkResult<Option<String>> {
    if let Some(img) = track.img.as_ref().filter(|s| !s.trim().is_empty()) {
        return Ok(Some(img.clone()));
    }
    let id = track.copyright_id.as_deref().unwrap_or(&track.song_id);
    Ok(fetch_music_info(host, id).await.and_then(|t| t.img))
}
