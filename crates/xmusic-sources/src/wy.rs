use crate::helpers::{b64_encode, get_f64, get_i32, get_i64, get_opt_str, get_str, to_hex};
use crate::host::{http_get_text, http_post_form, parse_json_body, SourceHost};
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;
use xmusic_protocol::{
    format_file_size, format_play_count, format_play_time, format_unix_ms_ymd,
    format_unix_ms_ymdh_m, CommentItem, CommentPageResult, LeaderboardDetailResult,
    LeaderboardItem, LyricInfo, MusicTrack, QualityInfo, SdkError, SdkResult, SearchMusicResult,
    SongListDetailInfo, SongListDetailResult, SongListItem, SongListPageResult, SongListTag,
    SongListTagGroup, SongListTagsResult,
};

const EAPI_BATCH_URL: &str = "https://interface.music.163.com/eapi/batch";
const EAPI_CLOUDSEARCH_URL: &str = "https://interface.music.163.com/eapi/cloudsearch/pc";
const EAPI_LYRIC_URL: &str = "https://interface3.music.163.com/eapi/song/lyric/v1";
const WEAPI_BASE: &str = "https://music.163.com/weapi";

const EAPI_HEADERS: &[(&str, &str)] = &[
    (
        "User-Agent",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/60.0.3112.90 Safari/537.36",
    ),
    ("Origin", "https://music.163.com"),
];

const WEAPI_HEADERS: &[(&str, &str)] = &[
    (
        "User-Agent",
        "Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/69.0.3497.100 Safari/537.36",
    ),
    ("Referer", "https://music.163.com"),
    ("Origin", "https://music.163.com"),
];

const WY_IV: &[u8] = b"0102030405060708";
const WY_PRESET_KEY: &[u8] = b"0CoJUm6Qyw8W8jud";
const WY_EAPI_KEY: &[u8] = b"e82ckenh8dichen8";
const WY_BASE62: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const WY_PUBKEY_B64: &str = "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDgtQn2JZ34ZC28NWYpAUd98iZ37BUrX/aKzmFbt7clFSs6sXqHauqKWqdtLkF2KexO40H1YTX8z2lSgBBOAxLsvaklV8k4cBFK9snQXE9/DDaFt6Rr7iVZMldczhC0JNgTz+SHXT6CBHuX3e9SdB1Ua44oncaTWz7OBGLbCiK45wIDAQAB";

const EMOJI_MAP: &[(&str, &str)] = &[
    ("大哭", "😭"), ("可爱", "😊"), ("憨笑", "😄"), ("色", "😍"), ("亲亲", "😘"),
    ("惊恐", "😱"), ("流泪", "😭"), ("亲", "😘"), ("呆", "😳"), ("哀伤", "😔"),
    ("呲牙", "😁"), ("吐舌", "😝"), ("撇嘴", "😒"), ("怒", "😡"), ("奸笑", "😏"),
    ("汗", "😓"), ("痛苦", "😖"), ("惶恐", "😨"), ("生病", "😷"), ("口罩", "😷"),
    ("大笑", "😂"), ("黑线", "😒"), ("晕", "😵"), ("怒骂", "😤"), ("生气", "😠"),
    ("鬼脸", "😜"), ("尴尬", "😅"), ("小丑", "🤡"), ("拜", "🙏"), ("爱你", "🤟"),
    ("心", "❤️"), ("心碎", "💔"), ("强", "👍"), ("弱", "👎"), ("多多", "🙌"),
    ("星星", "⭐"), ("月亮", "🌙"), ("太阳", "☀️"), ("花", "🌹"), ("蛋糕", "🎂"),
    ("西瓜", "🍉"), ("咖啡", "☕"), ("男孩", "👦"), ("女孩", "👧"), ("18", "🔞"),
    ("圈", "⭕"), ("叉", "❌"),
];

pub fn weapi<H: SourceHost + ?Sized>(
    host: &H,
    json_text: &str,
    secret_key: &str,
) -> SdkResult<BTreeMap<String, String>> {
    let first = host.aes_cbc_encrypt(json_text.as_bytes(), WY_PRESET_KEY, WY_IV)?;
    let first_b64 = b64_encode(&first);
    let second = host.aes_cbc_encrypt(first_b64.as_bytes(), secret_key.as_bytes(), WY_IV)?;
    let params = b64_encode(&second);
    let rev_key: Vec<u8> = secret_key.as_bytes().iter().rev().copied().collect();
    let enc_sec_key = host.rsa_no_padding_hex(&rev_key, WY_PUBKEY_B64)?;
    let mut map = BTreeMap::new();
    map.insert("params".to_string(), params);
    map.insert("encSecKey".to_string(), enc_sec_key);
    Ok(map)
}

fn random_secret_key<H: SourceHost + ?Sized>(host: &H) -> String {
    host.random_bytes(16)
        .into_iter()
        .map(|b| WY_BASE62[(b as usize) % WY_BASE62.len()] as char)
        .collect()
}

pub fn eapi<H: SourceHost + ?Sized>(
    host: &H,
    url: &str,
    json_text: &str,
) -> SdkResult<BTreeMap<String, String>> {
    let message = format!("nobody{url}use{json_text}md5forencrypt");
    let digest = host.md5_hex(message.as_bytes())?;
    let data = format!("{url}-36cd479b6b5-{json_text}-36cd479b6b5-{digest}");
    let encrypted = host.aes_ecb_encrypt(data.as_bytes(), WY_EAPI_KEY)?;
    let mut map = BTreeMap::new();
    map.insert("params".to_string(), to_hex(&encrypted, true));
    Ok(map)
}

pub fn leaderboards() -> Vec<LeaderboardItem> {
    const BOARDS: &[(&str, &str)] = &[
        ("19723756", "飙升榜"), ("3779629", "新歌榜"), ("2884035", "原创榜"),
        ("3778678", "热歌榜"), ("991319590", "说唱榜"), ("71384707", "古典榜"),
        ("1978921795", "电音榜"), ("5453912201", "黑胶VIP爱听榜"), ("71385702", "ACG榜"),
        ("745956260", "韩语榜"), ("10520166", "国电榜"), ("180106", "UK排行榜周榜"),
        ("60198", "美国Billboard榜"), ("3812895", "Beatport全球电子舞曲榜"),
        ("21845217", "KTV唛榜"), ("60131", "日本Oricon榜"), ("2809513713", "欧美热歌榜"),
        ("2809577409", "欧美新歌榜"), ("3001835560", "ACG动画榜"), ("3001795926", "ACG游戏榜"),
        ("3001890046", "ACG VOCALOID榜"), ("5059644681", "日语榜"), ("5059633707", "摇滚榜"),
        ("5059642708", "国风榜"), ("5059661515", "民谣榜"), ("6723173524", "网络热歌榜"),
        ("6886768100", "中文DJ榜"),
    ];
    BOARDS
        .iter()
        .map(|&(id, name)| LeaderboardItem {
            id: format!("wy__{id}"),
            name: name.to_string(),
            bang_id: id.to_string(),
            source: "wy".to_string(),
        })
        .collect()
}

fn format_artists(ar: Option<&Value>) -> String {
    let Some(arr) = ar.and_then(|v| v.as_array()) else {
        return String::new();
    };
    arr.iter()
        .filter_map(|v| {
            let n = get_str(v, "name");
            if n.is_empty() { None } else { Some(n) }
        })
        .collect::<Vec<_>>()
        .join("、")
}

fn parse_song_object(item: &Value, privilege: Option<&Value>) -> Option<MusicTrack> {
    let id_num = get_i64(item, "id", 0);
    if id_num <= 0 {
        return None;
    }
    let song_id = id_num.to_string();

    let mut qualities = Vec::new();
    if let Some(priv_obj) = privilege {
        if get_str(priv_obj, "maxBrLevel") == "hires" {
            let hr_size = item.get("hr").map(|v| get_i64(v, "size", 0));
            qualities.push(QualityInfo::new("flac24bit", format_file_size(hr_size), None));
        }
        let max_br = get_i32(priv_obj, "maxbr", 0);
        if max_br >= 999_000 {
            let sq_size = item.get("sq").map(|v| get_i64(v, "size", 0));
            qualities.push(QualityInfo::new("flac", format_file_size(sq_size), None));
        }
        if max_br >= 320_000 {
            let h_size = item.get("h").map(|v| get_i64(v, "size", 0));
            qualities.push(QualityInfo::new("320k", format_file_size(h_size), None));
        }
        if max_br >= 128_000 {
            let l_size = item.get("l").map(|v| get_i64(v, "size", 0));
            qualities.push(QualityInfo::new("128k", format_file_size(l_size), None));
        }
    }
    qualities.reverse();

    let pc = item.get("pc").filter(|v| v.is_object());
    let al = item.get("al").filter(|v| v.is_object());
    let duration_sec = get_f64(item, "dt", 0.0) / 1000.0;

    let (name, singer, album_name) = if let Some(pc_obj) = pc {
        let sn = get_opt_str(pc_obj, "sn").unwrap_or_else(|| get_str(item, "name"));
        (sn, get_str(pc_obj, "ar"), get_str(pc_obj, "alb"))
    } else {
        (
            get_str(item, "name"),
            format_artists(item.get("ar")),
            al.map(|a| get_str(a, "name")).unwrap_or_default(),
        )
    };

    let album_id = al
        .and_then(|a| get_opt_str(a, "id"))
        .filter(|s| s != "0");
    let pic_url = al
        .and_then(|a| get_opt_str(a, "picUrl"))
        .map(|u| u.replace("http://", "https://"));

    Some(MusicTrack {
        id: format!("wy_{song_id}"),
        source: "wy".to_string(),
        song_id,
        name,
        singer,
        album_name,
        album_id,
        interval: format_play_time(duration_sec),
        duration_sec,
        img: pic_url,
        qualities,
        hash: None,
        str_media_mid: None,
        album_mid: None,
        tx_song_id: None,
        copyright_id: None,
        lrc_url: None,
        mrc_url: None,
        trc_url: None,
    })
}

pub fn parse_search_response(body: &Value, page: i32, limit: i32) -> SearchMusicResult {
    let data = body.get("data").unwrap_or(&Value::Null);
    let resources = data
        .get("resources")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let mut list = Vec::with_capacity(resources.len());
    for item in resources {
        if let Some(song_obj) = item.get("baseInfo").and_then(|b| b.get("simpleSongData")) {
            let privilege = song_obj.get("privilege").filter(|v| v.is_object());
            if let Some(track) = parse_song_object(song_obj, privilege) {
                list.push(track);
            }
        }
    }
    let total = get_i32(data, "totalCount", list.len() as i32);
    let all_page = ((total as f64) / (limit.max(1) as f64)).ceil().max(1.0) as i32;
    SearchMusicResult {
        source: "wy".to_string(),
        list,
        total,
        page,
        limit,
        all_page,
    }
}

pub fn parse_cloud_search_response(body: &Value, page: i32, limit: i32) -> SearchMusicResult {
    let result = body.get("result").unwrap_or(&Value::Null);
    let songs = result
        .get("songs")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let mut list = Vec::with_capacity(songs.len());
    for song_obj in songs {
        let privilege = song_obj.get("privilege").filter(|v| v.is_object());
        if let Some(track) = parse_song_object(song_obj, privilege) {
            list.push(track);
        }
    }
    let total = get_i32(result, "songCount", list.len() as i32);
    let all_page = ((total as f64) / (limit.max(1) as f64)).ceil().max(1.0) as i32;
    SearchMusicResult {
        source: "wy".to_string(),
        list,
        total,
        page,
        limit,
        all_page,
    }
}

fn parse_track_list_with_privileges(songs: &[Value], privileges: &[Value]) -> Vec<MusicTrack> {
    let mut priv_by_id: HashMap<i64, &Value> = HashMap::with_capacity(privileges.len());
    for p in privileges {
        let pid = get_i64(p, "id", -1);
        if pid >= 0 {
            priv_by_id.insert(pid, p);
        }
    }
    let mut out = Vec::with_capacity(songs.len());
    for (i, song) in songs.iter().enumerate() {
        let sid = get_i64(song, "id", -1);
        let privilege = privileges
            .get(i)
            .filter(|p| get_i64(p, "id", -1) == sid)
            .or_else(|| priv_by_id.get(&sid).copied());
        if let Some(track) = parse_song_object(song, privilege) {
            out.push(track);
        }
    }
    out
}

pub async fn search_music<H: SourceHost + ?Sized>(
    host: &H,
    keyword: &str,
    page: i32,
    limit: i32,
) -> SdkResult<SearchMusicResult> {
    let safe_page = page.max(1);
    let safe_limit = limit.clamp(1, 50);
    let cloud_payload = json!({
        "s": keyword,
        "type": 1,
        "limit": safe_limit,
        "offset": safe_limit * (safe_page - 1),
        "total": true,
    })
    .to_string();

    let mut last_err: Option<SdkError> = None;
    for _ in 0..2 {
        match async {
            let form = eapi(host, "/api/cloudsearch/pc", &cloud_payload)?;
            let resp = http_post_form(host, EAPI_CLOUDSEARCH_URL, &form, EAPI_HEADERS).await?;
            if resp.status_code == 200 {
                let body = parse_json_body(&resp)?;
                if get_i32(&body, "code", -1) == 200 {
                    return Ok(Some(parse_cloud_search_response(&body, safe_page, safe_limit)));
                }
            }
            Ok(None)
        }
        .await
        {
            Ok(Some(res)) => return Ok(res),
            Ok(None) => {}
            Err(e) => last_err = Some(e),
        }
    }

    let legacy_payload = json!({
        "keyword": keyword,
        "needCorrect": "1",
        "channel": "typing",
        "offset": safe_limit * (safe_page - 1),
        "scene": "normal",
        "total": safe_page == 1,
        "limit": safe_limit,
    })
    .to_string();
    match async {
        let form = eapi(host, "/api/search/song/list/page", &legacy_payload)?;
        let resp = http_post_form(host, EAPI_BATCH_URL, &form, EAPI_HEADERS).await?;
        if resp.status_code == 200 {
            let body = parse_json_body(&resp)?;
            if get_i32(&body, "code", -1) == 200 {
                return Ok(Some(parse_search_response(&body, safe_page, safe_limit)));
            }
        }
        Ok(None)
    }
    .await
    {
        Ok(Some(res)) => return Ok(res),
        Ok(None) => {}
        Err(e) => last_err = Some(e),
    }

    Err(last_err.unwrap_or_else(|| SdkError::network("wy searchMusic failed")))
}

pub async fn get_hot_search<H: SourceHost + ?Sized>(host: &H) -> SdkResult<Vec<String>> {
    let payload = json!({ "id": "HOT_SEARCH_SONG#@#" }).to_string();
    let form = eapi(host, "/api/search/chart/detail", &payload)?;
    let resp = http_post_form(host, EAPI_BATCH_URL, &form, EAPI_HEADERS).await?;
    let body = parse_json_body(&resp)?;
    if resp.status_code != 200 || get_i32(&body, "code", -1) != 200 {
        return Err(SdkError::HttpStatus {
            status_code: resp.status_code,
            message: "wy getHotSearch failed".to_string(),
        });
    }
    let items = body
        .get("data")
        .and_then(|d| d.get("itemList"))
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    Ok(items
        .iter()
        .filter_map(|item| get_opt_str(item, "searchWord"))
        .collect())
}

pub async fn get_music_details<H: SourceHost + ?Sized>(
    host: &H,
    ids: &[i64],
) -> SdkResult<Vec<MusicTrack>> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut all_tracks = Vec::with_capacity(ids.len());
    for chunk in ids.chunks(500) {
        let c_arr = format!(
            "[{}]",
            chunk
                .iter()
                .map(|id| format!(r#"{{"id":{id}}}"#))
                .collect::<Vec<_>>()
                .join(",")
        );
        let ids_arr = format!(
            "[{}]",
            chunk
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",")
        );
        let payload = json!({ "c": c_arr, "ids": ids_arr }).to_string();
        let form = weapi(host, &payload, &random_secret_key(host))?;
        let resp = http_post_form(
            host,
            &format!("{WEAPI_BASE}/v3/song/detail"),
            &form,
            WEAPI_HEADERS,
        )
        .await?;
        let body = parse_json_body(&resp)?;
        if resp.status_code != 200 || get_i32(&body, "code", -1) != 200 {
            return Err(SdkError::HttpStatus {
                status_code: resp.status_code,
                message: "wy getMusicDetails failed".to_string(),
            });
        }
        let songs = body
            .get("songs")
            .and_then(|v| v.as_array())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let privileges = body
            .get("privileges")
            .and_then(|v| v.as_array())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        all_tracks.extend(parse_track_list_with_privileges(songs, privileges));
    }
    Ok(all_tracks)
}

pub async fn get_leaderboard_detail<H: SourceHost + ?Sized>(
    host: &H,
    bang_id: &str,
    page: i32,
) -> SdkResult<LeaderboardDetailResult> {
    let clean_id = bang_id.strip_prefix("wy__").unwrap_or(bang_id);
    let detail_payload = json!({ "id": clean_id, "n": 100000, "p": 1 }).to_string();
    let mut last_err: Option<SdkError> = None;

    for _ in 0..3 {
        match async {
            let form = weapi(host, &detail_payload, &random_secret_key(host))?;
            let resp = http_post_form(
                host,
                &format!("{WEAPI_BASE}/v3/playlist/detail"),
                &form,
                WEAPI_HEADERS,
            )
            .await?;
            if resp.status_code != 200 {
                return Ok(None);
            }
            let body = parse_json_body(&resp)?;
            if get_i32(&body, "code", -1) != 200 {
                return Ok(None);
            }
            let Some(playlist) = body.get("playlist") else {
                return Ok(None);
            };
            let track_ids = playlist
                .get("trackIds")
                .and_then(|v| v.as_array())
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let ids: Vec<i64> = track_ids
                .iter()
                .map(|t| get_i64(t, "id", 0))
                .filter(|&id| id > 0)
                .collect();
            let list = get_music_details(host, &ids).await?;
            let total = list.len() as i32;
            Ok(Some(LeaderboardDetailResult {
                source: "wy".to_string(),
                list,
                total,
                page,
                limit: 100000,
            }))
        }
        .await
        {
            Ok(Some(res)) => return Ok(res),
            Ok(None) => {}
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| SdkError::network("wy getLeaderboardDetail failed")))
}

pub async fn get_song_list_tags<H: SourceHost + ?Sized>(
    host: &H,
) -> SdkResult<SongListTagsResult> {
    let cat_form = weapi(host, "{}", &random_secret_key(host))?;
    let cat_resp = http_post_form(
        host,
        &format!("{WEAPI_BASE}/playlist/catalogue"),
        &cat_form,
        WEAPI_HEADERS,
    )
    .await?;
    let cat_body = parse_json_body(&cat_resp)?;
    if cat_resp.status_code != 200 || get_i32(&cat_body, "code", -1) != 200 {
        return Err(SdkError::HttpStatus {
            status_code: cat_resp.status_code,
            message: "wy getTag failed".to_string(),
        });
    }
    let categories = cat_body
        .get("categories")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    let sub = cat_body
        .get("sub")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let mut sub_map: HashMap<String, Vec<SongListTag>> = HashMap::new();
    for item in sub {
        let cat_key = get_str(item, "category");
        let cat_name = categories
            .get(&cat_key)
            .and_then(|v| v.as_str())
            .unwrap_or(&cat_key)
            .to_string();
        let name = get_str(item, "name");
        if name.is_empty() {
            continue;
        }
        sub_map.entry(cat_key).or_default().push(SongListTag {
            id: name.clone(),
            name,
            parent_id: cat_name.clone(),
            parent_name: cat_name,
            source: "wy".to_string(),
        });
    }

    let mut cat_keys: Vec<String> = categories.keys().cloned().collect();
    cat_keys.sort_by_key(|k| k.parse::<i32>().unwrap_or(i32::MAX));
    let mut groups = Vec::with_capacity(cat_keys.len());
    for key in cat_keys {
        let cat_name = categories
            .get(&key)
            .and_then(|v| v.as_str())
            .unwrap_or(&key)
            .to_string();
        let items = sub_map.remove(&key).unwrap_or_default();
        groups.push(SongListTagGroup {
            name: cat_name,
            list: items,
            source: "wy".to_string(),
        });
    }

    let hot_form = weapi(host, "{}", &random_secret_key(host))?;
    let hot_resp = http_post_form(
        host,
        &format!("{WEAPI_BASE}/playlist/hottags"),
        &hot_form,
        WEAPI_HEADERS,
    )
    .await?;
    let hot_body = parse_json_body(&hot_resp)?;
    if hot_resp.status_code != 200 || get_i32(&hot_body, "code", -1) != 200 {
        return Err(SdkError::HttpStatus {
            status_code: hot_resp.status_code,
            message: "wy getHotTag failed".to_string(),
        });
    }
    let hot_tags = hot_body
        .get("tags")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[])
        .iter()
        .filter_map(|t| {
            let name = t
                .get("playlistTag")
                .and_then(|pt| get_opt_str(pt, "name"))?;
            Some(SongListTag {
                id: name.clone(),
                name,
                parent_id: String::new(),
                parent_name: String::new(),
                source: "wy".to_string(),
            })
        })
        .collect();

    Ok(SongListTagsResult {
        tags: groups,
        hot_tags,
        source: "wy".to_string(),
    })
}

fn parse_playlist_array(arr: &[Value]) -> Vec<SongListItem> {
    arr.iter()
        .map(|item| {
            let create_time = get_i64(item, "createTime", 0);
            let time_str = if create_time > 0 {
                format_unix_ms_ymd(create_time)
            } else {
                String::new()
            };
            SongListItem {
                id: get_str(item, "id"),
                name: get_str(item, "name"),
                author: item
                    .get("creator")
                    .map(|c| get_str(c, "nickname"))
                    .unwrap_or_default(),
                img: get_opt_str(item, "coverImgUrl"),
                play_count: Some(format_play_count(get_i64(item, "playCount", 0))),
                time: time_str,
                total: get_i32(item, "trackCount", 0),
                desc: get_opt_str(item, "description"),
                source: "wy".to_string(),
            }
        })
        .collect()
}

pub async fn get_song_lists<H: SourceHost + ?Sized>(
    host: &H,
    sort_id: &str,
    tag_id: &str,
    page: i32,
) -> SdkResult<SongListPageResult> {
    let limit = 30;
    let payload = json!({
        "cat": if tag_id.trim().is_empty() { "全部" } else { tag_id },
        "order": if sort_id.trim().is_empty() { "hot" } else { sort_id },
        "limit": limit,
        "offset": limit * (page.max(1) - 1),
        "total": true,
    })
    .to_string();
    let form = weapi(host, &payload, &random_secret_key(host))?;
    let resp = http_post_form(
        host,
        &format!("{WEAPI_BASE}/playlist/list"),
        &form,
        WEAPI_HEADERS,
    )
    .await?;
    let body = parse_json_body(&resp)?;
    if resp.status_code != 200 || get_i32(&body, "code", -1) != 200 {
        return Err(SdkError::HttpStatus {
            status_code: resp.status_code,
            message: "wy getSongLists failed".to_string(),
        });
    }
    let playlists = body
        .get("playlists")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let list = parse_playlist_array(playlists);
    let total = get_i32(&body, "total", list.len() as i32);
    Ok(SongListPageResult {
        list,
        total,
        page,
        limit,
        source: "wy".to_string(),
    })
}

pub async fn search_song_lists<H: SourceHost + ?Sized>(
    host: &H,
    keyword: &str,
    page: i32,
    limit: i32,
) -> SdkResult<SongListPageResult> {
    let payload = json!({
        "s": keyword,
        "type": 1000,
        "limit": limit,
        "total": page == 1,
        "offset": limit * (page.max(1) - 1),
    })
    .to_string();
    let form = eapi(host, "/api/cloudsearch/pc", &payload)?;
    let resp = http_post_form(host, EAPI_BATCH_URL, &form, EAPI_HEADERS).await?;
    let body = parse_json_body(&resp)?;
    if resp.status_code != 200 || get_i32(&body, "code", -1) != 200 {
        return Err(SdkError::HttpStatus {
            status_code: resp.status_code,
            message: "wy searchSongLists failed".to_string(),
        });
    }
    let result = body.get("result").unwrap_or(&Value::Null);
    let playlists = result
        .get("playlists")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let list = parse_playlist_array(playlists);
    let total = get_i32(result, "playlistCount", list.len() as i32);
    Ok(SongListPageResult {
        list,
        total,
        page,
        limit,
        source: "wy".to_string(),
    })
}

pub async fn get_related_playlists<H: SourceHost + ?Sized>(
    host: &H,
    track: &MusicTrack,
    limit: i32,
) -> SdkResult<Vec<SongListItem>> {
    let clean_id = track.song_id.trim();
    if clean_id.is_empty() || clean_id.parse::<i64>().is_err() {
        return Ok(Vec::new());
    }
    let safe_limit = limit.clamp(1, 10);
    let url = format!(
        "https://music.163.com/api/discovery/simiPlaylist?songid={clean_id}&limit={safe_limit}"
    );
    let resp = http_get_text(host, &url, WEAPI_HEADERS).await?;
    let body = parse_json_body(&resp)?;
    if resp.status_code != 200 || get_i32(&body, "code", -1) != 200 {
        return Ok(Vec::new());
    }
    let playlists = body
        .get("playlists")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    Ok(parse_playlist_array(playlists)
        .into_iter()
        .filter(|p| !p.id.trim().is_empty() && !p.name.trim().is_empty())
        .collect())
}

async fn extract_playlist_id<H: SourceHost + ?Sized>(host: &H, raw_id: &str) -> String {
    static RX1: OnceLock<Regex> = OnceLock::new();
    static RX2: OnceLock<Regex> = OnceLock::new();
    let rx1 = RX1.get_or_init(|| Regex::new(r"(?:\?|&)id=(\d+)").unwrap());
    let rx2 = RX2.get_or_init(|| Regex::new(r"/playlist/(\d+)/\d+/").unwrap());

    let trimmed = raw_id.split("###").next().unwrap_or(raw_id).trim();
    if let Some(c) = rx1.captures(trimmed) {
        return c[1].to_string();
    }
    if let Some(c) = rx2.captures(trimmed) {
        return c[1].to_string();
    }
    if trimmed.contains("http://") || trimmed.contains("https://") {
        if let Ok(resp) = http_get_text(host, trimmed, &[]).await {
            if let Some(c) = rx1.captures(&resp.final_url) {
                return c[1].to_string();
            }
            if let Some(c) = rx2.captures(&resp.final_url) {
                return c[1].to_string();
            }
        }
    }
    trimmed.to_string()
}

pub async fn get_song_list_detail<H: SourceHost + ?Sized>(
    host: &H,
    id: &str,
    page: i32,
) -> SdkResult<SongListDetailResult> {
    let clean_id = extract_playlist_id(host, id).await;
    let payload = json!({ "id": clean_id, "n": 100000, "s": 8 }).to_string();
    let form = weapi(host, &payload, &random_secret_key(host))?;
    let resp = http_post_form(
        host,
        &format!("{WEAPI_BASE}/v3/playlist/detail"),
        &form,
        WEAPI_HEADERS,
    )
    .await?;
    let body = parse_json_body(&resp)?;
    if resp.status_code != 200 || get_i32(&body, "code", -1) != 200 {
        return Err(SdkError::HttpStatus {
            status_code: resp.status_code,
            message: "wy getSongListDetail failed".to_string(),
        });
    }
    let playlist = body
        .get("playlist")
        .ok_or_else(|| SdkError::parse("wy playlist missing"))?;
    let track_ids = playlist
        .get("trackIds")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let tracks = playlist
        .get("tracks")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let privileges = body
        .get("privileges")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    let limit = 1000usize;
    let safe_page = page.max(1) as usize;
    let range_start = (safe_page - 1) * limit;
    let list = if tracks.len() == track_ids.len()
        && track_ids.len() == privileges.len()
        && safe_page == 1
        && track_ids.len() <= limit
    {
        parse_track_list_with_privileges(tracks, privileges)
    } else {
        let end = (limit * safe_page).min(track_ids.len());
        let page_ids: Vec<i64> = if range_start < end {
            track_ids[range_start..end]
                .iter()
                .map(|t| get_i64(t, "id", 0))
                .filter(|&tid| tid > 0)
                .collect()
        } else {
            Vec::new()
        };
        get_music_details(host, &page_ids).await?
    };

    Ok(SongListDetailResult {
        list,
        page,
        limit: limit as i32,
        total: track_ids.len() as i32,
        source: "wy".to_string(),
        info: SongListDetailInfo {
            name: get_str(playlist, "name"),
            img: get_opt_str(playlist, "coverImgUrl"),
            desc: get_opt_str(playlist, "description"),
            author: playlist
                .get("creator")
                .map(|c| get_str(c, "nickname"))
                .unwrap_or_default(),
            play_count: Some(format_play_count(get_i64(playlist, "playCount", 0))),
        },
    })
}

pub fn parse_lyric_response(body: &Value) -> LyricInfo {
    let raw_lrc = body.get("lrc").and_then(|v| get_opt_str(v, "lyric"));
    let raw_tlrc = body.get("tlyric").and_then(|v| get_opt_str(v, "lyric"));
    let raw_romalrc = body.get("romalrc").and_then(|v| get_opt_str(v, "lyric"));
    let raw_yrc = body.get("yrc").and_then(|v| get_opt_str(v, "lyric"));
    let raw_ytlrc = body.get("ytlrc").and_then(|v| get_opt_str(v, "lyric"));
    let raw_yromalrc = body.get("yromalrc").and_then(|v| get_opt_str(v, "lyric"));

    let (fixed_lrc, fixed_tlrc, fixed_roma) =
        fix_time_label(raw_lrc.as_deref(), raw_tlrc.as_deref(), raw_romalrc.as_deref());
    wy_lyric_parse(
        raw_yrc.as_deref(),
        raw_ytlrc.as_deref(),
        raw_yromalrc.as_deref(),
        fixed_lrc.as_deref(),
        fixed_tlrc.as_deref(),
        fixed_roma.as_deref(),
    )
}

fn fix_time_label(
    lrc: Option<&str>,
    tlrc: Option<&str>,
    romalrc: Option<&str>,
) -> (Option<String>, Option<String>, Option<String>) {
    let Some(lrc_str) = lrc.filter(|s| !s.is_empty()) else {
        return (
            lrc.map(ToString::to_string),
            tlrc.map(ToString::to_string),
            romalrc.map(ToString::to_string),
        );
    };
    static COLON_TIME_RXP: OnceLock<Regex> = OnceLock::new();
    static ROMA_COLON_RXP: OnceLock<Regex> = OnceLock::new();
    static ROMA_ZERO_RXP: OnceLock<Regex> = OnceLock::new();

    let colon = COLON_TIME_RXP.get_or_init(|| Regex::new(r"\[(\d{2}:\d{2}):(\d{2})]").unwrap());
    let new_lrc = colon.replace_all(lrc_str, "[$1.$2]").into_owned();
    let new_tlrc = tlrc.map(|t| colon.replace_all(t, "[$1.$2]").into_owned());
    let changed = new_lrc != lrc_str || new_tlrc.as_deref() != tlrc;
    let new_roma = if changed {
        let rc = ROMA_COLON_RXP.get_or_init(|| Regex::new(r"\[(\d{2}:\d{2}):(\d{2,3})]").unwrap());
        let rz = ROMA_ZERO_RXP.get_or_init(|| Regex::new(r"\[(\d{2}:\d{2}\.\d{2})0]").unwrap());
        romalrc.map(|r| {
            let s1 = rc.replace_all(r, "[$1.$2]");
            rz.replace_all(&s1, "[$1]").into_owned()
        })
    } else {
        romalrc.map(ToString::to_string)
    };
    (Some(new_lrc), new_tlrc, new_roma)
}

fn wy_lyric_parse(
    ylrc: Option<&str>,
    ytlrc: Option<&str>,
    yrlrc: Option<&str>,
    lrc: Option<&str>,
    tlrc: Option<&str>,
    rlrc: Option<&str>,
) -> LyricInfo {
    static TIME_PREFIX_RXP: OnceLock<Regex> = OnceLock::new();
    let time_prefix = TIME_PREFIX_RXP.get_or_init(|| Regex::new(r"^\[([\d:.]+)]").unwrap());

    if let Some(yrc_str) = ylrc.filter(|s| !s.trim().is_empty()) {
        if let Some(lines) = parse_header_info(yrc_str) {
            if !lines.is_empty() {
                let (parsed_lyric, parsed_lx) = parse_yrc_lines(&lines);
                let raw_trans = ytlrc
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| tlrc.filter(|s| !s.trim().is_empty()));
                let raw_roma = yrlrc
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| rlrc.filter(|s| !s.trim().is_empty()));
                let parsed_t = raw_trans
                    .and_then(parse_header_info)
                    .map(|v| fix_time_tag(&parsed_lyric, &v.join("\n")))
                    .unwrap_or_default();
                let parsed_r = raw_roma
                    .and_then(parse_header_info)
                    .map(|v| fix_time_tag(&parsed_lyric, &v.join("\n")))
                    .unwrap_or_default();
                let headers: Vec<&str> = lines
                    .iter()
                    .map(String::as_str)
                    .filter(|l| time_prefix.is_match(l))
                    .collect();
                let full_lyric = if !headers.is_empty() && !parsed_lyric.is_empty() {
                    format!("{}\n{}", headers.join("\n"), parsed_lyric)
                } else {
                    parsed_lyric
                };
                return LyricInfo {
                    lyric: full_lyric,
                    tlyric: parsed_t,
                    rlyric: parsed_r,
                    lxlyric: parsed_lx,
                };
            }
        }
    }

    LyricInfo {
        lyric: lrc
            .and_then(parse_header_info)
            .map(|v| v.join("\n"))
            .unwrap_or_default(),
        tlyric: tlrc
            .and_then(parse_header_info)
            .map(|v| v.join("\n"))
            .unwrap_or_default(),
        rlyric: rlrc
            .and_then(parse_header_info)
            .map(|v| v.join("\n"))
            .unwrap_or_default(),
        lxlyric: String::new(),
    }
}

fn parse_yrc_lines(lines: &[String]) -> (String, String) {
    static LINE_TIME_RXP: OnceLock<Regex> = OnceLock::new();
    static WORD_TIME_RXP: OnceLock<Regex> = OnceLock::new();
    let line_time = LINE_TIME_RXP.get_or_init(|| Regex::new(r"^\[(\d+),\d+]").unwrap());
    let word_time = WORD_TIME_RXP.get_or_init(|| Regex::new(r"\((\d+),(\d+),\d+\)").unwrap());

    let mut lrc_lines = Vec::new();
    let mut lxlrc_lines = Vec::new();
    for raw_line in lines {
        let line = raw_line.trim();
        let Some(lm) = line_time.captures(line) else {
            if line.starts_with("[offset") {
                lrc_lines.push(line.to_string());
                lxlrc_lines.push(line.to_string());
            }
            continue;
        };
        let Ok(start_ms) = lm[1].parse::<i64>() else {
            continue;
        };
        let start_tag = ms_format(start_ms, true);
        let prefix_len = lm.get(0).unwrap().end();
        let words = &line[prefix_len..];
        lrc_lines.push(format!("{start_tag}{}", word_time.replace_all(words, "")));

        let matches: Vec<(usize, usize, i64, String)> = word_time
            .captures_iter(words)
            .map(|c| {
                let whole = c.get(0).unwrap();
                let ws = c[1].parse::<i64>().unwrap_or(start_ms);
                let wd = c[2].to_string();
                (whole.start(), whole.end(), ws, wd)
            })
            .collect();
        if matches.is_empty() {
            continue;
        }
        let mut sb = String::from(&start_tag);
        for (idx, &(_, end, w_start, ref w_dur)) in matches.iter().enumerate() {
            let text_end = if idx + 1 < matches.len() {
                matches[idx + 1].0
            } else {
                words.len()
            };
            let word_text = &words[end..text_end];
            let offset = (w_start - start_ms).max(0);
            use std::fmt::Write;
            let _ = write!(sb, "<{offset},{w_dur}>{word_text}");
        }
        lxlrc_lines.push(sb);
    }
    (lrc_lines.join("\n"), lxlrc_lines.join("\n"))
}

fn parse_header_info(raw: &str) -> Option<Vec<String>> {
    static TIME_MS2_RXP: OnceLock<Regex> = OnceLock::new();
    static TIME_MS3_RXP: OnceLock<Regex> = OnceLock::new();
    let s = raw.trim().replace('\r', "");
    if s.is_empty() {
        return None;
    }
    let ms2 = TIME_MS2_RXP.get_or_init(|| Regex::new(r"\[\d+:\d+\.\d{2}]").unwrap());
    let ms3 = TIME_MS3_RXP.get_or_init(|| Regex::new(r"\[\d+:\d+\.\d{3}]").unwrap());
    let is_pad3 = ms3.is_match(&s) || !ms2.is_match(&s);

    Some(
        s.split('\n')
            .map(|line| {
                if !line.starts_with("{\"") {
                    return line.to_string();
                }
                let Ok(info) = serde_json::from_str::<Value>(line) else {
                    return String::new();
                };
                let t = get_i64(&info, "t", -1);
                if t < 0 {
                    return String::new();
                }
                let time_tag = ms_format(t, is_pad3);
                let Some(c_arr) = info.get("c").and_then(|v| v.as_array()) else {
                    return String::new();
                };
                let text: String = c_arr.iter().map(|c| get_str(c, "tx")).collect();
                if time_tag.is_empty() {
                    String::new()
                } else {
                    format!("{time_tag}{text}")
                }
            })
            .collect(),
    )
}

fn ms_format(time_ms: i64, pad3: bool) -> String {
    if time_ms < 0 {
        return String::new();
    }
    let ms3 = format!("{:03}", time_ms % 1000);
    let ms_str = if pad3 { &ms3[..] } else { &ms3[..2] };
    let total_sec = time_ms / 1000;
    let mins = total_sec / 60;
    let secs = total_sec % 60;
    format!("[{mins:02}:{secs:02}.{ms_str}]")
}

fn get_intv(interval: &str) -> i64 {
    if interval.is_empty() {
        return 0;
    }
    let norm = if interval.contains('.') {
        interval.to_string()
    } else {
        format!("{interval}.0")
    };
    let mut parts: Vec<String> = norm.split([':', '.']).map(ToString::to_string).collect();
    while parts.len() < 3 {
        parts.insert(0, "0".to_string());
    }
    let m = parts[0].parse::<i64>().unwrap_or(0);
    let s = parts[1].parse::<i64>().unwrap_or(0);
    let mut ms_s = parts[2].chars().take(3).collect::<String>();
    while ms_s.len() < 3 {
        ms_s.push('0');
    }
    let ms = ms_s.parse::<i64>().unwrap_or(0);
    m * 60_000 + s * 1_000 + ms
}

fn fix_time_tag(lrc: &str, target_lrc: &str) -> String {
    static TIME_PREFIX_RXP: OnceLock<Regex> = OnceLock::new();
    let time_prefix = TIME_PREFIX_RXP.get_or_init(|| Regex::new(r"^\[([\d:.]+)]").unwrap());

    let mut lrc_lines: Vec<String> = lrc.split('\n').map(ToString::to_string).collect();
    let mut temp: Vec<String> = Vec::new();
    let mut new_lrc: Vec<String> = Vec::new();

    for line in target_lrc.split('\n') {
        let Some(m) = time_prefix.captures(line) else {
            continue;
        };
        let whole = m.get(0).unwrap();
        let words = &line[whole.end()..];
        if words.trim().is_empty() {
            continue;
        }
        let t1 = get_intv(&m[1]);
        while !lrc_lines.is_empty() {
            let lrc_line = lrc_lines.remove(0);
            let Some(lm) = time_prefix.captures(&lrc_line) else {
                continue;
            };
            let t2 = get_intv(&lm[1]);
            if (t1 - t2).abs() < 100 {
                let lrc_tag = lm.get(0).unwrap().as_str();
                let fixed = line.replacen(whole.as_str(), lrc_tag, 1).trim().to_string();
                if !fixed.is_empty() {
                    new_lrc.push(fixed);
                }
                break;
            }
            temp.push(lrc_line);
        }
        if !temp.is_empty() {
            for item in temp.drain(..).rev() {
                lrc_lines.insert(0, item);
            }
        }
    }
    new_lrc.join("\n")
}

pub async fn get_lyric<H: SourceHost + ?Sized>(
    host: &H,
    track: &MusicTrack,
) -> SdkResult<LyricInfo> {
    let id_val = match track.song_id.parse::<i64>() {
        Ok(n) => json!(n),
        Err(_) => json!(track.song_id),
    };
    let payload = json!({
        "id": id_val,
        "cp": false,
        "tv": 0, "lv": 0, "rv": 0, "kv": 0,
        "yv": 0, "ytv": 0, "yrv": 0,
    })
    .to_string();
    let form = eapi(host, "/api/song/lyric/v1", &payload)?;
    let resp = http_post_form(host, EAPI_LYRIC_URL, &form, EAPI_HEADERS).await?;
    let body = parse_json_body(&resp)?;
    if resp.status_code != 200 || get_i32(&body, "code", -1) != 200 {
        return Err(SdkError::HttpStatus {
            status_code: resp.status_code,
            message: "wy getLyric failed".to_string(),
        });
    }
    let info = parse_lyric_response(&body);
    if info.lyric.trim().is_empty() {
        return Err(SdkError::parse("wy lyric is empty"));
    }
    Ok(info)
}

#[derive(serde::Serialize, serde::Deserialize, Default)]
struct WyCursorState {
    cursor: i64,
    prev_cursor: i64,
    order_type: i32,
    offset: i32,
    page: i32,
}

fn apply_wy_emojis(raw: &str) -> String {
    let mut res = raw.to_string();
    for &(k, v) in EMOJI_MAP {
        let pat = format!("[{k}]");
        if res.contains(&pat) {
            res = res.replace(&pat, v);
        }
    }
    res
}

fn parse_wy_comments(arr: Option<&Value>) -> Vec<CommentItem> {
    let Some(items) = arr.and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    items
        .iter()
        .map(|item| {
            let user = item.get("user").unwrap_or(&Value::Null);
            let time_ms = get_i64(item, "time", 0);
            let data = CommentItem {
                id: get_str(item, "commentId"),
                text: apply_wy_emojis(&get_str(item, "content")),
                time_ms,
                time_str: if time_ms > 0 {
                    format_unix_ms_ymdh_m(time_ms)
                } else {
                    String::new()
                },
                location: item
                    .get("ipLocation")
                    .and_then(|ip| get_opt_str(ip, "location")),
                user_name: get_str(user, "nickname"),
                avatar: get_opt_str(user, "avatarUrl"),
                liked_count: item.get("likedCount").map(|_| get_i32(item, "likedCount", 0)),
                reply: Vec::new(),
            };
            if let Some(reply) = item
                .get("beReplied")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
            {
                let r_user = reply.get("user").unwrap_or(&Value::Null);
                CommentItem {
                    id: data.id.clone(),
                    text: apply_wy_emojis(&get_str(reply, "content")),
                    time_ms,
                    time_str: String::new(),
                    location: reply
                        .get("ipLocation")
                        .and_then(|ip| get_opt_str(ip, "location")),
                    user_name: get_str(r_user, "nickname"),
                    avatar: get_opt_str(r_user, "avatarUrl"),
                    liked_count: None,
                    reply: vec![data],
                }
            } else {
                data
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
    let song_id = &track.song_id;
    let rid = format!("R_SO_4_{song_id}");
    let kv_key = format!("wy_cursor:{song_id}");
    let mut state: WyCursorState = host
        .kv_get(&kv_key)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();

    let (cursor, order_type, offset) = if page == 1 || state.page == 0 {
        state.page = 1;
        let now = host.now_ms();
        state.cursor = now;
        state.prev_cursor = now;
        (now, 1, 0)
    } else if page > state.page {
        (state.cursor, 1, (page - state.page - 1) * limit)
    } else if page < state.page {
        (state.cursor, 0, (state.page - page - 1) * limit)
    } else {
        state.cursor = state.prev_cursor;
        (state.prev_cursor, state.order_type, state.offset)
    };

    let payload = json!({
        "cursor": cursor,
        "offset": offset,
        "orderType": order_type,
        "pageNo": page,
        "pageSize": limit,
        "rid": rid,
        "threadId": rid,
    })
    .to_string();
    let form = weapi(host, &payload, &random_secret_key(host))?;
    let resp = http_post_form(
        host,
        &format!("{WEAPI_BASE}/comment/resource/comments/get"),
        &form,
        WEAPI_HEADERS,
    )
    .await?;
    let body = parse_json_body(&resp)?;
    if resp.status_code != 200 || get_i32(&body, "code", -1) != 200 {
        return Err(SdkError::HttpStatus {
            status_code: resp.status_code,
            message: "wy getComments failed".to_string(),
        });
    }
    let data = body.get("data").unwrap_or(&Value::Null);
    let next_cursor = get_i64(data, "cursor", cursor);
    if page != state.page {
        state.prev_cursor = cursor;
    }
    state.cursor = next_cursor;
    state.order_type = order_type;
    state.offset = offset;
    state.page = page;
    if let Ok(serialized) = serde_json::to_string(&state) {
        host.kv_set(&kv_key, &serialized);
    }

    let total = get_i32(data, "totalCount", 0);
    let max_page = ((total as f64) / (limit.max(1) as f64)).ceil().max(1.0) as i32;
    Ok(CommentPageResult {
        source: "wy".to_string(),
        comments: parse_wy_comments(data.get("comments")),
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
    let rid = format!("R_SO_4_{}", track.song_id);
    let payload = json!({
        "rid": rid,
        "limit": limit,
        "offset": limit * (page.max(1) - 1),
        "beforeTime": host.now_ms().to_string(),
    })
    .to_string();
    let form = weapi(host, &payload, &random_secret_key(host))?;
    let resp = http_post_form(
        host,
        &format!("{WEAPI_BASE}/v1/resource/hotcomments/{rid}"),
        &form,
        WEAPI_HEADERS,
    )
    .await?;
    let body = parse_json_body(&resp)?;
    if resp.status_code != 200 || get_i32(&body, "code", -1) != 200 {
        return Err(SdkError::HttpStatus {
            status_code: resp.status_code,
            message: "wy getHotComments failed".to_string(),
        });
    }
    let total = get_i32(&body, "total", 0);
    let max_page = ((total as f64) / (limit.max(1) as f64)).ceil().max(1.0) as i32;
    Ok(CommentPageResult {
        source: "wy".to_string(),
        comments: parse_wy_comments(body.get("hotComments")),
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
    let Ok(id) = track.song_id.parse::<i64>() else {
        return Ok(None);
    };
    let details = get_music_details(host, &[id]).await?;
    Ok(details.into_iter().next().and_then(|t| t.img))
}
