use crate::helpers::{
    b64_decode_mime, b64_encode, decode_html_entities, get_i32, get_i64, get_opt_str, get_str,
    url_decode_component, url_encode,
};
use crate::host::{http_get_bytes, http_get_text, parse_json_body, SourceHost};
use regex::Regex;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::OnceLock;
use xmusic_protocol::{
    format_play_count, format_play_time, format_unix_ms_ymdh_m, CommentItem, CommentPageResult,
    LeaderboardDetailResult, LeaderboardItem, LyricInfo, MusicTrack, QualityInfo, SdkError,
    SdkResult, SearchMusicResult, SongListDetailInfo, SongListDetailResult, SongListItem,
    SongListPageResult, SongListTag, SongListTagGroup, SongListTagsResult,
};

const DALVIK_HEADERS: &[(&str, &str)] = &[("User-Agent", "Dalvik/2.1.0 (Linux; U; Android 9;)")];
const KW_WBD_KEY_B64: &str = "cFcnPcf6Kb85RC1y3V6M5A==";
const KW_WBD_APP_ID: &str = "y67sprxhhpws";
const YEELION_KEY: &[u8] = b"yeelion";

pub fn leaderboards() -> Vec<LeaderboardItem> {
    const BOARDS: &[(&str, &str)] = &[
        ("93", "飙升榜"), ("17", "新歌榜"), ("16", "热歌榜"), ("158", "抖音热歌榜"),
        ("292", "铃声榜"), ("284", "热评榜"), ("290", "ACG新歌榜"), ("286", "台湾KKBOX榜"),
        ("279", "冬日暖心榜"), ("281", "巴士随身听榜"), ("255", "KTV点唱榜"),
        ("280", "家务进行曲榜"), ("282", "熬夜修仙榜"), ("283", "枕边轻音乐榜"),
        ("278", "古风音乐榜"), ("264", "Vlog音乐榜"), ("242", "电音榜"), ("187", "流行趋势榜"),
        ("204", "现场音乐榜"), ("186", "ACG神曲榜"), ("185", "最强翻唱榜"), ("26", "经典怀旧榜"),
        ("104", "华语榜"), ("182", "粤语榜"), ("22", "欧美榜"), ("184", "韩语榜"),
        ("183", "日语榜"), ("145", "会员畅听榜"), ("153", "网红新歌榜"), ("64", "影视金曲榜"),
        ("176", "DJ嗨歌榜"), ("106", "真声音"), ("12", "Billboard榜"), ("49", "iTunes音乐榜"),
        ("180", "beatport电音榜"), ("13", "英国UK榜"), ("164", "百大DJ榜"),
        ("246", "YouTube音乐排行榜"), ("265", "韩国Genie榜"), ("14", "韩国M-net榜"),
        ("8", "香港电台榜"), ("15", "日本公信榜"), ("151", "腾讯音乐人原创榜"),
    ];
    BOARDS
        .iter()
        .map(|&(id, name)| LeaderboardItem {
            id: format!("kw__{id}"),
            name: name.to_string(),
            bang_id: id.to_string(),
            source: "kw".to_string(),
        })
        .collect()
}

pub fn obj_str_to_json(raw: &str) -> SdkResult<Value> {
    let chars: Vec<char> = raw.chars().collect();
    let mut sb = String::with_capacity(raw.len() + 16);
    let mut in_double = false;
    let mut in_single = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if in_double {
            sb.push(c);
            if c == '\\' && i + 1 < chars.len() {
                i += 1;
                sb.push(chars[i]);
            } else if c == '"' {
                in_double = false;
            }
        } else if in_single {
            match c {
                '\\' => {
                    if i + 1 < chars.len() {
                        let next = chars[i + 1];
                        if next == '\'' {
                            sb.push('\'');
                        } else {
                            sb.push('\\');
                            sb.push(next);
                        }
                        i += 1;
                    } else {
                        sb.push('\\');
                    }
                }
                '"' => sb.push_str("\\\""),
                '\'' => {
                    let mut k = i + 1;
                    while k < chars.len() && chars[k].is_whitespace() {
                        k += 1;
                    }
                    let next_non_ws = chars.get(k).copied().unwrap_or('\0');
                    if matches!(next_non_ws, ',' | ':' | '}' | ']' | '\0') {
                        sb.push('"');
                        in_single = false;
                    } else {
                        sb.push('\'');
                    }
                }
                _ => sb.push(c),
            }
        } else {
            match c {
                '"' => {
                    in_double = true;
                    sb.push('"');
                }
                '\'' => {
                    in_single = true;
                    sb.push('"');
                }
                _ => sb.push(c),
            }
        }
        i += 1;
    }
    serde_json::from_str(&sb).map_err(|e| SdkError::parse(format!("kw pseudo JSON failed: {e}")))
}

fn wbd_build_param<H: SourceHost + ?Sized>(
    host: &H,
    json_data: &str,
    time: i64,
) -> SdkResult<String> {
    let key = b64_decode_mime(KW_WBD_KEY_B64)?;
    let encrypted = host.aes_ecb_encrypt(json_data.as_bytes(), &key)?;
    let encoded = b64_encode(&encrypted);
    let sign = host
        .md5_hex(format!("{KW_WBD_APP_ID}{encoded}{time}").as_bytes())?
        .to_ascii_uppercase();
    Ok(format!(
        "data={}&time={time}&appId={KW_WBD_APP_ID}&sign={sign}",
        url_encode(&encoded)
    ))
}

fn wbd_decode_data<H: SourceHost + ?Sized>(host: &H, base64_result: &str) -> SdkResult<Value> {
    let unescaped = url_decode_component(base64_result);
    let cipher_bytes = b64_decode_mime(unescaped.trim())?;
    let key = b64_decode_mime(KW_WBD_KEY_B64)?;
    let plain = host.aes_ecb_decrypt(&cipher_bytes, &key)?;
    let text = String::from_utf8_lossy(&plain);
    serde_json::from_str(&text)
        .map_err(|e| SdkError::parse(format!("kw wbd decode JSON failed: {e}")))
}

fn format_singer(raw: &str) -> String {
    decode_html_entities(raw).replace('&', "、")
}

fn parse_minfo_qualities(n_minfo: &str) -> Vec<QualityInfo> {
    if n_minfo.trim().is_empty() {
        return Vec::new();
    }
    static MINFO_RXP: OnceLock<Regex> = OnceLock::new();
    let re = MINFO_RXP
        .get_or_init(|| Regex::new(r"level:(\w+),bitrate:(\d+),format:(\w+),size:([\w.]+)").unwrap());
    let mut seen = HashSet::new();
    let mut ranked: Vec<(u8, QualityInfo)> = Vec::new();
    for seg in n_minfo.split(';') {
        let Some(m) = re.captures(seg) else {
            continue;
        };
        let bitrate = &m[2];
        if !seen.insert(bitrate.to_string()) {
            continue;
        }
        let size = Some(m[4].to_ascii_uppercase());
        match bitrate {
            "4000" => ranked.push((4, QualityInfo::new("flac24bit", size, None))),
            "2000" => ranked.push((3, QualityInfo::new("flac", size, None))),
            "320" => ranked.push((2, QualityInfo::new("320k", size, None))),
            "128" => ranked.push((1, QualityInfo::new("128k", size, None))),
            _ => {}
        }
    }
    ranked.sort_by_key(|(rank, _)| *rank);
    ranked.into_iter().map(|(_, q)| q).collect()
}

fn normalize_kuwo_full_pic_url(raw: &str) -> Option<String> {
    static HTTP_IMG: OnceLock<Regex> = OnceLock::new();
    let trimmed = raw.trim();
    if !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
        return None;
    }
    let s = trimmed
        .replace("/star/albumcover/120/", "/star/albumcover/500/")
        .replace("/star/starheads/120/", "/star/starheads/300/");
    let re = HTTP_IMG.get_or_init(|| Regex::new(r"^http://(img\d+\.kuwo\.cn/)").unwrap());
    Some(re.replace(&s, "https://$1").into_owned())
}

pub fn resolve_kuwo_search_pic(info: &Value) -> Option<String> {
    for key in ["pic", "albumpic", "musicPic"] {
        if let Some(u) = normalize_kuwo_full_pic_url(&get_str(info, key)) {
            return Some(u);
        }
    }
    let album_short = get_str(info, "web_albumpic_short");
    let album_short = album_short.trim();
    if !album_short.is_empty() {
        if let Some(u) = normalize_kuwo_full_pic_url(album_short) {
            return Some(u);
        }
        let norm = if let Some(rest) = album_short.strip_prefix("120/") {
            format!("500/{rest}")
        } else {
            album_short.trim_start_matches('/').to_string()
        };
        return Some(format!("https://img4.kuwo.cn/star/albumcover/{norm}"));
    }
    if let Some(u) = normalize_kuwo_full_pic_url(&get_str(info, "hts_MVPIC")) {
        return Some(u);
    }
    if let Some(u) = normalize_kuwo_full_pic_url(&get_str(info, "artistPic")) {
        return Some(u);
    }
    let artist_short = get_str(info, "web_artistpic_short");
    let artist_short = artist_short.trim();
    if !artist_short.is_empty() {
        if let Some(u) = normalize_kuwo_full_pic_url(artist_short) {
            return Some(u);
        }
        let norm = if let Some(rest) = artist_short.strip_prefix("120/") {
            format!("300/{rest}")
        } else {
            artist_short.trim_start_matches('/').to_string()
        };
        return Some(format!("https://img1.kuwo.cn/star/starheads/{norm}"));
    }
    None
}

pub fn parse_search_response(body: &Value, page: i32, limit: i32) -> SearchMusicResult {
    let arr = body
        .get("abslist")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let mut tracks = Vec::with_capacity(arr.len());
    for info in arr {
        let n_minfo = get_str(info, "N_MINFO");
        if n_minfo.trim().is_empty() {
            continue;
        }
        let raw_rid = get_str(info, "MUSICRID");
        let song_id = raw_rid
            .strip_prefix("MUSIC_")
            .unwrap_or(&raw_rid)
            .trim()
            .to_string();
        if song_id.is_empty() {
            continue;
        }
        let dur_sec = get_i32(info, "DURATION", 0);
        let album_id = decode_html_entities(&get_str(info, "ALBUMID"));
        tracks.push(MusicTrack {
            id: format!("kw_{song_id}"),
            source: "kw".to_string(),
            song_id,
            name: decode_html_entities(&get_str(info, "SONGNAME")),
            singer: format_singer(&get_str(info, "ARTIST")),
            album_name: decode_html_entities(&get_str(info, "ALBUM")),
            album_id: if album_id.trim().is_empty() {
                None
            } else {
                Some(album_id)
            },
            interval: if dur_sec > 0 {
                format_play_time(dur_sec as f64)
            } else {
                String::new()
            },
            duration_sec: dur_sec as f64,
            img: resolve_kuwo_search_pic(info),
            qualities: parse_minfo_qualities(&n_minfo),
            hash: None,
            str_media_mid: None,
            album_mid: None,
            tx_song_id: None,
            copyright_id: None,
            lrc_url: None,
            mrc_url: None,
            trc_url: None,
        });
    }
    let total = get_i32(body, "TOTAL", tracks.len() as i32);
    let all_page = ((total as f64) / (limit.max(1) as f64)).ceil().max(1.0) as i32;
    SearchMusicResult {
        source: "kw".to_string(),
        list: tracks,
        total,
        page,
        limit,
        all_page,
    }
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
            "http://search.kuwo.cn/r.s?client=kt&all={}&pn={}&rn={limit}&uid=794762570&ver=kwplayer_ar_9.2.2.1&vipver=1&show_copyright_off=1&newver=1&ft=music&cluster=0&strategy=2012&encoding=utf8&rformat=json&vermerge=1&mobi=1&issubtitle=1",
            url_encode(keyword),
            page.max(1) - 1
        );
        match http_get_text(host, &url, &[]).await {
            Ok(resp) => match parse_json_body(&resp) {
                Ok(obj) => {
                    if get_str(&obj, "TOTAL") != "0" && get_str(&obj, "SHOW") == "0" {
                        continue;
                    }
                    return Ok(parse_search_response(&obj, page, limit));
                }
                Err(e) => last_err = Some(e),
            },
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| SdkError::network("Kuwo search failed")))
}

pub async fn get_hot_search<H: SourceHost + ?Sized>(host: &H) -> SdkResult<Vec<String>> {
    let url = "http://hotword.kuwo.cn/hotword.s?prod=kwplayer_ar_9.3.0.1&corp=kuwo&newver=2&vipver=9.3.0.1&source=kwplayer_ar_9.3.0.1_40.apk&p2p=1&notrace=0&uid=0&plat=kwplayer_ar&rformat=json&encoding=utf8&tabid=1";
    let resp = http_get_text(host, url, DALVIK_HEADERS).await?;
    let obj = parse_json_body(&resp)?;
    if resp.status_code != 200 || get_str(&obj, "status") != "ok" {
        return Err(SdkError::HttpStatus {
            status_code: resp.status_code,
            message: "kw getHotSearch failed".to_string(),
        });
    }
    let arr = obj
        .get("tagvalue")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    Ok(arr.iter().filter_map(|i| get_opt_str(i, "key")).collect())
}

pub async fn get_leaderboard_detail<H: SourceHost + ?Sized>(
    host: &H,
    bang_id: &str,
    page: i32,
) -> SdkResult<LeaderboardDetailResult> {
    let clean_id = bang_id.strip_prefix("kw__").unwrap_or(bang_id);
    let limit = 100;
    let mut last_err: Option<SdkError> = None;

    for _ in 0..3 {
        let req_body = json!({
            "uid": "", "devId": "", "sFrom": "kuwo_sdk", "user_type": "AP",
            "carSource": "kwplayercar_ar_6.0.1.0_apk_keluze.apk",
            "id": clean_id, "pn": page.max(1) - 1, "rn": limit,
        })
        .to_string();
        match async {
            let param = wbd_build_param(host, &req_body, host.now_ms())?;
            let url = format!("https://wbd.kuwo.cn/api/bd/bang/bang_info?{param}");
            let resp = http_get_text(host, &url, &[]).await?;
            let raw = wbd_decode_data(host, &resp.body_text())?;
            let data = raw.get("data");
            let list_arr = data.and_then(|d| d.get("musiclist")).and_then(|v| v.as_array());
            if resp.status_code != 200 || get_i32(&raw, "code", -1) != 200 {
                return Ok(None);
            }
            let Some(list_arr) = list_arr else {
                return Ok(None);
            };
            let tracks: Vec<MusicTrack> = list_arr
                .iter()
                .filter_map(|item| {
                    let sid = get_str(item, "id").trim().to_string();
                    if sid.is_empty() {
                        return None;
                    }
                    let dur_sec = get_i32(item, "duration", 0);
                    Some(MusicTrack {
                        id: format!("kw_{sid}"),
                        source: "kw".to_string(),
                        song_id: sid,
                        name: decode_html_entities(&get_str(item, "name")),
                        singer: format_singer(&get_str(item, "artist")),
                        album_name: decode_html_entities(&get_str(item, "album")),
                        album_id: get_opt_str(item, "albumId"),
                        interval: format_play_time(dur_sec as f64),
                        duration_sec: dur_sec as f64,
                        img: resolve_kuwo_search_pic(item),
                        qualities: parse_minfo_qualities(&get_str(item, "n_minfo")),
                        hash: None,
                        str_media_mid: None,
                        album_mid: None,
                        tx_song_id: None,
                        copyright_id: None,
                        lrc_url: None,
                        mrc_url: None,
                        trc_url: None,
                    })
                })
                .collect();
            let total = get_i32(data.unwrap(), "total", tracks.len() as i32);
            Ok(Some(LeaderboardDetailResult {
                source: "kw".to_string(),
                list: tracks,
                total,
                page,
                limit,
            }))
        }
        .await
        {
            Ok(Some(res)) => return Ok(res),
            Ok(None) => {}
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| SdkError::network("Kuwo leaderboard failed")))
}

pub async fn get_song_list_tags<H: SourceHost + ?Sized>(
    host: &H,
) -> SdkResult<SongListTagsResult> {
    let tags_resp = http_get_text(
        host,
        "http://wapi.kuwo.cn/api/pc/classify/playlist/getTagList?cmd=rcm_keyword_playlist&user=0&prod=kwplayer_pc_9.0.5.0&vipver=9.0.5.0&source=kwplayer_pc_9.0.5.0&loginUid=0&loginSid=0&appUid=76039576",
        &[],
    )
    .await?;
    let tags_body = parse_json_body(&tags_resp)?;
    if get_i32(&tags_body, "code", -1) != 200 {
        return Err(SdkError::parse("Failed to load kw tags"));
    }
    let groups = tags_body
        .get("data")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[])
        .iter()
        .map(|group| {
            let g_id = get_str(group, "id");
            let g_name = get_str(group, "name");
            let sub = group
                .get("data")
                .and_then(|v| v.as_array())
                .map(Vec::as_slice)
                .unwrap_or(&[])
                .iter()
                .map(|t| SongListTag {
                    id: format!("{}-{}", get_str(t, "id"), get_str(t, "digest")),
                    name: get_str(t, "name"),
                    parent_id: g_id.clone(),
                    parent_name: g_name.clone(),
                    source: "kw".to_string(),
                })
                .collect();
            SongListTagGroup {
                name: g_name,
                list: sub,
                source: "kw".to_string(),
            }
        })
        .collect();

    let hot_resp = http_get_text(
        host,
        "http://wapi.kuwo.cn/api/pc/classify/playlist/getRcmTagList?loginUid=0&loginSid=0&appUid=76039576",
        &[],
    )
    .await?;
    let hot_body = parse_json_body(&hot_resp)?;
    if get_i32(&hot_body, "code", -1) != 200 {
        return Err(SdkError::parse("Failed to load kw hot tags"));
    }
    let hot_tags = hot_body
        .get("data")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|g| g.get("data"))
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[])
        .iter()
        .map(|t| SongListTag {
            id: format!("{}-{}", get_str(t, "id"), get_str(t, "digest")),
            name: get_str(t, "name"),
            parent_id: String::new(),
            parent_name: String::new(),
            source: "kw".to_string(),
        })
        .collect();

    Ok(SongListTagsResult {
        tags: groups,
        hot_tags,
        source: "kw".to_string(),
    })
}

pub async fn get_song_lists<H: SourceHost + ?Sized>(
    host: &H,
    sort_id: &str,
    tag_id: &str,
    page: i32,
) -> SdkResult<SongListPageResult> {
    let limit = 36;
    let mut parts = tag_id.split('-');
    let tid = parts.next().filter(|s| !s.trim().is_empty());
    let digest_type = parts.next();
    let order = if sort_id == "new" { "new" } else { "hot" };
    let url = match (tid, digest_type) {
        (None, _) => format!(
            "http://wapi.kuwo.cn/api/pc/classify/playlist/getRcmPlayList?loginUid=0&loginSid=0&appUid=76039576&pn={page}&rn={limit}&order={order}"
        ),
        (Some(t), Some("43")) => format!(
            "http://mobileinterfaces.kuwo.cn/er.s?type=get_pc_qz_data&f=web&id={t}&prod=pc"
        ),
        (Some(t), _) => format!(
            "http://wapi.kuwo.cn/api/pc/classify/playlist/getTagPlayList?loginUid=0&loginSid=0&appUid=76039576&pn={page}&id={t}&rn={limit}"
        ),
    };
    let resp = http_get_text(host, &url, &[]).await?;
    if tid.is_some() && digest_type == Some("43") {
        let arr = parse_json_body(&resp)?;
        let mut items = Vec::new();
        for group in arr.as_array().map(Vec::as_slice).unwrap_or(&[]) {
            for it in group
                .get("list")
                .and_then(|v| v.as_array())
                .map(Vec::as_slice)
                .unwrap_or(&[])
            {
                let tp = get_str(it, "type");
                if !matches!(tp.as_str(), "songlist" | "list" | "album") {
                    continue;
                }
                items.push(SongListItem {
                    id: format!("digest-{}__{}", get_str(it, "digest"), get_str(it, "id")),
                    name: get_str(it, "name"),
                    author: get_str(it, "uname"),
                    img: get_opt_str(it, "img"),
                    play_count: Some(format_play_count(get_i64(it, "listencnt", 0))),
                    time: String::new(),
                    total: get_i32(it, "total", 0),
                    desc: get_opt_str(it, "desc"),
                    source: "kw".to_string(),
                });
            }
        }
        return Ok(SongListPageResult {
            list: items,
            total: 1000,
            page,
            limit: 1000,
            source: "kw".to_string(),
        });
    }

    let body = parse_json_body(&resp)?;
    if get_i32(&body, "code", -1) != 200 {
        return Err(SdkError::parse("Failed to load kw songlists"));
    }
    let data = body.get("data").unwrap_or(&Value::Null);
    let arr = data
        .get("data")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let items: Vec<SongListItem> = arr
        .iter()
        .map(|it| SongListItem {
            id: format!("digest-{}__{}", get_str(it, "digest"), get_str(it, "id")),
            name: get_str(it, "name"),
            author: get_str(it, "uname"),
            img: get_opt_str(it, "img"),
            play_count: Some(format_play_count(get_i64(it, "listencnt", 0))),
            time: String::new(),
            total: get_i32(it, "total", 0),
            desc: get_opt_str(it, "desc"),
            source: "kw".to_string(),
        })
        .collect();
    Ok(SongListPageResult {
        total: get_i32(data, "total", items.len() as i32),
        page: get_i32(data, "pn", page),
        limit: get_i32(data, "rn", limit),
        list: items,
        source: "kw".to_string(),
    })
}

async fn get_album_list_detail<H: SourceHost + ?Sized>(
    host: &H,
    album_id: &str,
    page: i32,
) -> SdkResult<SongListDetailResult> {
    let limit = 1000;
    let url = format!(
        "http://search.kuwo.cn/r.s?pn={}&rn={limit}&stype=albuminfo&albumid={album_id}&show_copyright_off=0&encoding=utf&vipver=MUSIC_9.1.0",
        page.max(1) - 1
    );
    let resp = http_get_text(host, &url, &[]).await?;
    let body = obj_str_to_json(&resp.body_text())?;
    let album_name = decode_html_entities(&get_str(&body, "name"));
    let arr = body
        .get("musiclist")
        .and_then(|v| v.as_array())
        .ok_or_else(|| SdkError::parse("Failed to load kw album"))?;
    let tracks: Vec<MusicTrack> = arr
        .iter()
        .filter_map(|item| {
            let sid = get_str(item, "id").trim().to_string();
            if sid.is_empty() {
                return None;
            }
            let formats_str = get_str(item, "formats");
            let formats: Vec<&str> = formats_str.split('|').collect();
            let mut quals = Vec::new();
            if formats.contains(&"MP3128") {
                quals.push(QualityInfo::new("128k", None, None));
            }
            if formats.contains(&"MP3H") {
                quals.push(QualityInfo::new("320k", None, None));
            }
            if formats.contains(&"ALFLAC") {
                quals.push(QualityInfo::new("flac", None, None));
            }
            if formats.contains(&"HIRFLAC") {
                quals.push(QualityInfo::new("flac24bit", None, None));
            }
            Some(MusicTrack {
                id: format!("kw_{sid}"),
                source: "kw".to_string(),
                song_id: sid,
                name: decode_html_entities(&get_str(item, "name")),
                singer: format_singer(&get_str(item, "artist")),
                album_name: album_name.clone(),
                album_id: Some(album_id.to_string()),
                interval: String::new(),
                duration_sec: 0.0,
                img: get_opt_str(item, "pic").filter(|s| s.starts_with("http")),
                qualities: quals,
                hash: None,
                str_media_mid: None,
                album_mid: None,
                tx_song_id: None,
                copyright_id: None,
                lrc_url: None,
                mrc_url: None,
                trc_url: None,
            })
        })
        .collect();
    let total = get_i32(&body, "songnum", tracks.len() as i32);
    Ok(SongListDetailResult {
        list: tracks,
        page,
        limit,
        total,
        source: "kw".to_string(),
        info: SongListDetailInfo {
            name: album_name,
            img: get_opt_str(&body, "img").filter(|s| s.starts_with("http")),
            desc: {
                let d = decode_html_entities(&get_str(&body, "info"));
                if d.trim().is_empty() { None } else { Some(d) }
            },
            author: get_str(&body, "artist"),
            play_count: None,
        },
    })
}

pub async fn get_song_list_detail<H: SourceHost + ?Sized>(
    host: &H,
    id: &str,
    page: i32,
) -> SdkResult<SongListDetailResult> {
    static LINK_RXP: OnceLock<Regex> = OnceLock::new();
    let link_re = LINK_RXP
        .get_or_init(|| Regex::new(r"^.+?/playlist(?:_detail)?/(\d+)(?:\?.*|&.*$|#.*$|$)").unwrap());

    let mut clean_id = id.trim().to_string();
    let mut digest = "8".to_string();
    if clean_id.contains(['?', '&', ':', '/']) {
        clean_id = link_re.replace(&clean_id, "$1").into_owned();
    } else if let Some(rest) = clean_id.strip_prefix("digest-") {
        if let Some((d, cid)) = rest.split_once("__") {
            digest = d.to_string();
            clean_id = cid.to_string();
        }
    }
    if digest == "13" {
        return get_album_list_detail(host, &clean_id, page).await;
    }
    if digest == "5" {
        let info_url = format!(
            "http://qukudata.kuwo.cn/q.k?op=query&cont=ninfo&node={clean_id}&pn=0&rn=1&fmt=json&src=mbox&level=2"
        );
        if let Ok(resp) = http_get_text(host, &info_url, &[]).await {
            if let Ok(obj) = parse_json_body(&resp) {
                if let Some(sid) = obj
                    .get("child")
                    .and_then(|v| v.as_array())
                    .and_then(|a| a.first())
                    .and_then(|c| get_opt_str(c, "sourceid"))
                {
                    clean_id = sid;
                }
            }
        }
    }
    let limit = 1000;
    let url = format!(
        "http://nplserver.kuwo.cn/pl.svc?op=getlistinfo&pid={clean_id}&pn={}&rn={limit}&encode=utf8&keyset=pl2012&identity=kuwo&pcmp4=1&vipver=MUSIC_9.0.5.0_W1&newver=1",
        page.max(1) - 1
    );
    let body = parse_json_body(&http_get_text(host, &url, &[]).await?)?;
    if get_str(&body, "result") != "ok" {
        return Err(SdkError::parse("Failed to load kw playlist detail"));
    }
    let arr = body
        .get("musiclist")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let tracks: Vec<MusicTrack> = arr
        .iter()
        .filter_map(|item| {
            let sid = get_str(item, "id").trim().to_string();
            if sid.is_empty() {
                return None;
            }
            let dur_sec = get_i32(item, "duration", 0);
            Some(MusicTrack {
                id: format!("kw_{sid}"),
                source: "kw".to_string(),
                song_id: sid,
                name: decode_html_entities(&get_str(item, "name")),
                singer: format_singer(&get_str(item, "artist")),
                album_name: decode_html_entities(&get_str(item, "album")),
                album_id: get_opt_str(item, "albumid"),
                interval: format_play_time(dur_sec as f64),
                duration_sec: dur_sec as f64,
                img: resolve_kuwo_search_pic(item),
                qualities: parse_minfo_qualities(&get_str(item, "N_MINFO")),
                hash: None,
                str_media_mid: None,
                album_mid: None,
                tx_song_id: None,
                copyright_id: None,
                lrc_url: None,
                mrc_url: None,
                trc_url: None,
            })
        })
        .collect();
    let total = get_i32(&body, "total", tracks.len() as i32);
    Ok(SongListDetailResult {
        list: tracks,
        page,
        limit: get_i32(&body, "rn", limit),
        total,
        source: "kw".to_string(),
        info: SongListDetailInfo {
            name: decode_html_entities(&get_str(&body, "title")),
            img: get_opt_str(&body, "pic").filter(|s| s.starts_with("http")),
            desc: {
                let d = decode_html_entities(&get_str(&body, "info"));
                if d.trim().is_empty() { None } else { Some(d) }
            },
            author: get_str(&body, "uname"),
            play_count: Some(format_play_count(get_i64(&body, "playnum", 0))),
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
        "http://search.kuwo.cn/r.s?all={}&pn={}&rn={limit}&rformat=json&encoding=utf8&ver=mbox&vipver=MUSIC_8.7.7.0_BCS37&plat=pc&devid=28156413&ft=playlist&pay=0&needliveshow=0",
        url_encode(keyword),
        page.max(1) - 1
    );
    let resp = http_get_text(host, &url, &[]).await?;
    let body = obj_str_to_json(&resp.body_text())?;
    let arr = body
        .get("abslist")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let items: Vec<SongListItem> = arr
        .iter()
        .map(|it| SongListItem {
            id: get_str(it, "playlistid"),
            name: decode_html_entities(&get_str(it, "name")),
            author: decode_html_entities(&get_str(it, "nickname")),
            img: get_opt_str(it, "pic"),
            play_count: Some(format_play_count(get_i64(it, "playcnt", 0))),
            time: String::new(),
            total: get_i32(it, "songnum", 0),
            desc: {
                let d = decode_html_entities(&get_str(it, "intro"));
                if d.trim().is_empty() { None } else { Some(d) }
            },
            source: "kw".to_string(),
        })
        .collect();
    let total = get_i32(&body, "TOTAL", items.len() as i32);
    Ok(SongListPageResult {
        list: items,
        total,
        page,
        limit,
        source: "kw".to_string(),
    })
}

fn kw_lrc_tools_parse(lrc: &str) -> SdkResult<String> {
    static WORD_LINE_RXP: OnceLock<Regex> = OnceLock::new();
    static TAG_LINE_RXP: OnceLock<Regex> = OnceLock::new();
    static WORD_TIME_ALL_RXP: OnceLock<Regex> = OnceLock::new();
    let word_line = WORD_LINE_RXP
        .get_or_init(|| Regex::new(r"^(\[\d{1,2}:.*\d{1,4}])\s*(\S+(?:\s+\S+)*)?\s*$").unwrap());
    let tag_line = TAG_LINE_RXP
        .get_or_init(|| Regex::new(r"\[(ver|ti|ar|al|offset|by|kuwo):\s*(\S+(?:\s+\S+)*)\s*]").unwrap());
    let word_time_all =
        WORD_TIME_ALL_RXP.get_or_init(|| Regex::new(r"<(-?\d+),(-?\d+)(?:,-?\d+)?>").unwrap());

    let (mut offset, mut offset2) = (1i32, 1i32);
    let mut is_ok = true;
    let mut lines = Vec::new();
    let mut tags = Vec::new();

    struct WordInfo {
        start: i32,
        end: i32,
        time_str: String,
        new_time_str: Option<String>,
    }

    for raw_line in lrc.replace("\r\n", "\n").replace('\r', "\n").split('\n') {
        if !is_ok {
            return Err(SdkError::parse("Invalid kuwo lyric offset"));
        }
        if raw_line.len() < 6 {
            continue;
        }
        if let Some(wm) = word_line.captures(raw_line) {
            let time = wm.get(1).map(|m| m.as_str()).unwrap_or("");
            let mut words = wm.get(2).map(|m| m.as_str()).unwrap_or("").to_string();
            let matches: Vec<(String, i32, i32)> = word_time_all
                .captures_iter(&words)
                .filter_map(|c| {
                    Some((
                        c.get(0)?.as_str().to_string(),
                        c[1].parse().ok()?,
                        c[2].parse().ok()?,
                    ))
                })
                .collect();
            if matches.is_empty() {
                continue;
            }
            let mut prev: Option<WordInfo> = None;
            for (raw_m, a, b) in matches {
                let start = ((a + b) / (offset * 2)).abs();
                let end = ((a - b) / (offset2 * 2)).abs() + start;
                if let Some(p) = prev.as_mut() {
                    if start < p.end {
                        p.end = start;
                        if p.start > p.end {
                            p.start = p.end;
                        }
                        p.new_time_str = Some(format!("<{},{}>", p.start, p.end - p.start));
                    }
                }
                let info = WordInfo {
                    start,
                    end,
                    time_str: format!("<{},{}>", start, end - start),
                    new_time_str: None,
                };
                words = words.replacen(&raw_m, &info.time_str, 1);
                if let Some(p) = prev.as_ref() {
                    if let Some(updated) = p.new_time_str.as_ref() {
                        words = words.replacen(&p.time_str, updated, 1);
                    }
                }
                prev = Some(info);
            }
            lines.push(format!("{time}{words}"));
            continue;
        }
        if let Some(tm) = tag_line.captures(raw_line) {
            if &tm[1] == "kuwo" {
                let mut content = tm[2].to_string();
                if let Some(idx) = content.find("][") {
                    content.truncate(idx);
                }
                match i32::from_str_radix(&content, 8) {
                    Ok(v) => {
                        offset = v / 10;
                        offset2 = v % 10;
                        if offset == 0 || offset2 == 0 {
                            is_ok = false;
                        }
                    }
                    Err(_) => is_ok = false,
                }
            } else {
                tags.push(raw_line.to_string());
            }
        }
    }
    if lines.is_empty() {
        return Ok(String::new());
    }
    let body = lines.join("\n");
    if tags.is_empty() {
        Ok(body)
    } else {
        Ok(format!("{}\n{body}", tags.join("\n")))
    }
}

pub fn parse_lrc_text(raw_lrc: &str) -> SdkResult<LyricInfo> {
    static TIME_LINE_RXP: OnceLock<Regex> = OnceLock::new();
    static TWO_DIGIT_MS: OnceLock<Regex> = OnceLock::new();
    static EXIST_TIME_RXP: OnceLock<Regex> = OnceLock::new();
    static LYRICX_TAG_RXP: OnceLock<Regex> = OnceLock::new();
    static TAG_LINE_RXP: OnceLock<Regex> = OnceLock::new();
    static WORD_TIME_ALL_RXP: OnceLock<Regex> = OnceLock::new();

    let time_line = TIME_LINE_RXP.get_or_init(|| Regex::new(r"^\[([\d:.]*)]").unwrap());
    let two_ms = TWO_DIGIT_MS.get_or_init(|| Regex::new(r"\.\d\d$").unwrap());
    let exist_time = EXIST_TIME_RXP.get_or_init(|| Regex::new(r"\[\d{1,2}:.*\d{1,4}]").unwrap());
    let lyricx_tag = LYRICX_TAG_RXP.get_or_init(|| Regex::new(r"^<-?\d+,-?\d+>").unwrap());
    let tag_line = TAG_LINE_RXP
        .get_or_init(|| Regex::new(r"\[(ver|ti|ar|al|offset|by|kuwo):\s*(\S+(?:\s+\S+)*)\s*]").unwrap());
    let word_time_all =
        WORD_TIME_ALL_RXP.get_or_init(|| Regex::new(r"<(-?\d+),(-?\d+)(?:,-?\d+)?>").unwrap());

    struct Entry {
        time: String,
        text: String,
    }
    let mut tags = Vec::new();
    let mut arr = Vec::new();
    for raw in raw_lrc.replace("\r\n", "\n").replace('\r', "\n").split('\n') {
        let line = raw.trim();
        if let Some(m) = time_line.captures(line) {
            let text = line[m.get(0).unwrap().end()..].trim().to_string();
            let mut time = m[1].to_string();
            if two_ms.is_match(&time) {
                time.push('0');
            }
            arr.push(Entry { time, text });
        } else if tag_line.is_match(line) {
            tags.push(line.to_string());
        }
    }

    let mut lrc_set = HashSet::new();
    let mut lrc: Vec<Entry> = Vec::new();
    let mut lrc_t: Vec<Entry> = Vec::new();
    let mut is_lyricx = false;
    for item in arr {
        if !is_lyricx && lyricx_tag.is_match(&item.text) {
            is_lyricx = true;
        }
        if lrc_set.contains(&item.time) {
            if lrc.len() < 2 {
                continue;
            }
            let mut prev = lrc.pop().unwrap();
            prev.time = lrc.last().unwrap().time.clone();
            lrc_t.push(prev);
            lrc.push(item);
        } else {
            lrc_set.insert(item.time.clone());
            lrc.push(item);
        }
    }
    if !is_lyricx && (lrc_t.len() as f64) > (lrc.len() as f64) * 0.3 && lrc.len().saturating_sub(lrc_t.len()) > 6 {
        return Err(SdkError::parse("Invalid kuwo lyric pairs"));
    }

    let transform = |entries: &[Entry]| -> String {
        let tag_prefix = if tags.is_empty() {
            String::new()
        } else {
            format!("{}\n", tags.join("\n"))
        };
        let body = if entries.is_empty() {
            "暂无歌词".to_string()
        } else {
            entries
                .iter()
                .map(|e| format!("[{}]{}", e.time, e.text))
                .collect::<Vec<_>>()
                .join("\n")
        };
        decode_html_entities(&format!("{tag_prefix}{body}"))
    };

    let raw_main = transform(&lrc);
    let raw_trans = if lrc_t.is_empty() {
        String::new()
    } else {
        word_time_all.replace_all(&transform(&lrc_t), "").into_owned()
    };
    let lx = kw_lrc_tools_parse(&raw_main).unwrap_or_default();
    let plain = word_time_all.replace_all(&raw_main, "").into_owned();
    if !exist_time.is_match(&plain) {
        return Err(SdkError::parse("kw lyric has no timestamps"));
    }
    Ok(LyricInfo {
        lyric: plain,
        tlyric: raw_trans,
        rlyric: String::new(),
        lxlyric: lx,
    })
}

pub async fn get_lyric<H: SourceHost + ?Sized>(
    host: &H,
    track: &MusicTrack,
) -> SdkResult<LyricInfo> {
    let url = format!(
        "http://mlyric.kuwo.cn/mobi.s?f=web&type=lyric&lrcx=1&rid={}&encode=utf8",
        track.song_id
    );
    let resp = http_get_bytes(host, &url, &[]).await?;
    if resp.status_code != 200 {
        return Err(SdkError::HttpStatus {
            status_code: resp.status_code,
            message: "kw getLyric failed".to_string(),
        });
    }
    let raw_data = &resp.body;
    if raw_data.len() < 10 || !raw_data[..10].eq_ignore_ascii_case(b"tp=content") {
        return Err(SdkError::parse("kw lyric invalid header"));
    }
    let sep_idx = raw_data
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| SdkError::parse("kw lyric missing separator"))?;
    let inflated = host.zlib_inflate(&raw_data[sep_idx + 4..])?;
    let text = String::from_utf8_lossy(&inflated);
    let buf_str = b64_decode_mime(text.trim())?;
    let decoded: Vec<u8> = buf_str
        .iter()
        .enumerate()
        .map(|(i, &b)| b ^ YEELION_KEY[i % YEELION_KEY.len()])
        .collect();
    let lrc_text = String::from_utf8_lossy(&decoded);
    if lrc_text.trim().is_empty() {
        return Err(SdkError::parse("kw lyric empty"));
    }
    parse_lrc_text(&lrc_text)
}

fn map_kw_comments(arr: Option<&Value>) -> Vec<CommentItem> {
    let Some(list) = arr.and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    list.iter()
        .map(|it| {
            let t_sec = get_i64(it, "time", 0);
            let t_ms = t_sec * 1000;
            CommentItem {
                id: get_str(it, "id"),
                text: get_str(it, "msg"),
                time_ms: t_ms,
                time_str: if t_ms > 0 {
                    format_unix_ms_ymdh_m(t_ms)
                } else {
                    String::new()
                },
                location: None,
                user_name: get_str(it, "u_name"),
                avatar: get_opt_str(it, "u_pic"),
                liked_count: Some(get_i32(it, "like_num", 0)),
                reply: map_kw_comments(it.get("child_comments")),
            }
        })
        .collect()
}

async fn fetch_comments<H: SourceHost + ?Sized>(
    host: &H,
    song_id: &str,
    ctype: &str,
    page: i32,
    limit: i32,
) -> SdkResult<CommentPageResult> {
    let start = limit * (page.max(1) - 1);
    let url = format!(
        "http://ncomment.kuwo.cn/com.s?f=web&type={ctype}&aapiver=1&prod=kwplayer_ar_10.5.2.0&digest=15&sid={song_id}&start={start}&msgflag=1&count={limit}&newver=3&uid=0"
    );
    let resp = http_get_text(host, &url, DALVIK_HEADERS).await?;
    let body = parse_json_body(&resp)?;
    if resp.status_code != 200 || get_str(&body, "code") != "200" {
        return Err(SdkError::HttpStatus {
            status_code: resp.status_code,
            message: "kw getComments failed".to_string(),
        });
    }
    let arr_key = if ctype == "get_rec_comment" {
        "hot_comments"
    } else {
        "comments"
    };
    let count_key = if ctype == "get_rec_comment" {
        "hot_comments_counts"
    } else {
        "comments_counts"
    };
    let total = get_i32(&body, count_key, 0);
    let max_page = ((total as f64) / (limit.max(1) as f64)).ceil().max(1.0) as i32;
    Ok(CommentPageResult {
        source: "kw".to_string(),
        comments: map_kw_comments(body.get(arr_key)),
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
    fetch_comments(host, &track.song_id, "get_comment", page, limit).await
}

pub async fn get_hot_comments<H: SourceHost + ?Sized>(
    host: &H,
    track: &MusicTrack,
    page: i32,
    limit: i32,
) -> SdkResult<CommentPageResult> {
    fetch_comments(host, &track.song_id, "get_rec_comment", page, limit).await
}

pub async fn get_pic_url<H: SourceHost + ?Sized>(
    host: &H,
    track: &MusicTrack,
) -> SdkResult<Option<String>> {
    if let Some(img) = track.img.as_ref().filter(|s| !s.trim().is_empty()) {
        return Ok(Some(img.clone()));
    }
    let url = format!(
        "http://artistpicserver.kuwo.cn/pic.web?corp=kuwo&type=rid_pic&pictype=500&size=500&rid={}",
        track.song_id
    );
    let resp = http_get_text(host, &url, &[]).await?;
    let trimmed = resp.body_text().trim().to_string();
    Ok(if trimmed.starts_with("http") {
        Some(trimmed)
    } else {
        None
    })
}
