use crate::helpers::{
    b64_encode, decode_html_entities, from_hex, get_i32, get_i64, get_opt_str, get_str, to_hex,
    url_encode,
};
use crate::host::{http_get_text, http_post_json, parse_json_body, SourceHost};
use regex::Regex;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::OnceLock;
use xmusic_protocol::{
    format_file_size, format_play_count, format_play_time, format_unix_ms_ymd,
    format_unix_ms_ymdh_m, CommentItem, CommentPageResult, LeaderboardDetailResult,
    LeaderboardItem, LyricInfo, MusicTrack, QualityInfo, SdkError, SdkResult, SearchMusicResult,
    SongListDetailInfo, SongListDetailResult, SongListItem, SongListPageResult, SongListTag,
    SongListTagGroup, SongListTagsResult, TxTrackRelationResult,
};

const QQ_SIGN_UA: &str = "QQMusic 14090508(android 12)";
const WIN_UA: &str = "Mozilla/5.0 (compatible; MSIE 9.0; Windows NT 6.1; WOW64; Trident/5.0)";
pub const MAX_COMMENT_PAGE_SIZE: i32 = 25;

pub fn clamp_comment_page_size(limit: i32) -> i32 {
    limit.clamp(1, MAX_COMMENT_PAGE_SIZE)
}

pub fn zzc_sign<H: SourceHost + ?Sized>(host: &H, text: &str) -> SdkResult<String> {
    const PART_1_INDEXES: [usize; 8] = [23, 14, 6, 36, 16, 40, 7, 19];
    const PART_2_INDEXES: [usize; 8] = [16, 1, 32, 12, 19, 27, 8, 5];
    const SCRAMBLE_VALUES: [u8; 20] = [
        89, 39, 179, 150, 218, 82, 58, 252, 177, 52, 186, 123, 120, 64, 242, 133, 143, 161, 121,
        179,
    ];
    let hash = host.sha1_hex(text.as_bytes())?;
    let h_bytes = hash.as_bytes();
    let mut part1 = String::with_capacity(8);
    for idx in PART_1_INDEXES {
        if idx < h_bytes.len() {
            part1.push(h_bytes[idx] as char);
        }
    }
    let mut part2 = String::with_capacity(8);
    for idx in PART_2_INDEXES {
        if idx < h_bytes.len() {
            part2.push(h_bytes[idx] as char);
        }
    }
    let mut part3 = [0u8; 20];
    for i in 0..20 {
        let byte_val = u8::from_str_radix(&hash[i * 2..i * 2 + 2], 16).unwrap_or(0);
        part3[i] = SCRAMBLE_VALUES[i] ^ byte_val;
    }
    let b64_part: String = b64_encode(&part3)
        .chars()
        .filter(|&c| c != '\\' && c != '/' && c != '+' && c != '=')
        .collect();
    Ok(format!("zzc{part1}{b64_part}{part2}").to_ascii_lowercase())
}

// ============================================================================
// QQ Music Non-Standard QRC DES3 Decryption (host handles zlib_inflate)
// ============================================================================

const QRC_SBOX: [[u32; 64]; 8] = [
    [
        14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6,
        12, 11, 9, 5, 3, 8, 4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4,
        9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
    ],
    [
        15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 15, 12, 0, 1,
        10, 6, 9, 11, 5, 0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3,
        15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9,
    ],
    [
        10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5,
        14, 12, 11, 15, 1, 13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6,
        9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12,
    ],
    [
        7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2,
        12, 1, 10, 14, 9, 10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10,
        10, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14,
    ],
    [
        2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0,
        15, 10, 3, 9, 8, 6, 4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1,
        14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3,
    ],
    [
        12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13,
        14, 0, 11, 3, 8, 9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5,
        15, 10, 11, 14, 1, 7, 6, 0, 8, 13,
    ],
    [
        4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5,
        12, 2, 15, 8, 6, 1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4,
        10, 7, 9, 5, 0, 15, 14, 2, 3, 12,
    ],
    [
        13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6,
        11, 0, 14, 9, 2, 7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10,
        8, 13, 15, 12, 9, 0, 3, 5, 6, 11,
    ],
];
const KEY_RND_SHIFT: [u32; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];
const KEY_PERM_C: [usize; 28] = [
    56, 48, 40, 32, 24, 16, 8, 0, 57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59,
    51, 43, 35,
];
const KEY_PERM_D: [usize; 28] = [
    62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 60, 52, 44, 36, 28, 20, 12, 4,
    27, 19, 11, 3,
];
const KEY_COMPRESSION: [u32; 48] = [
    13, 16, 10, 23, 0, 4, 2, 27, 14, 5, 20, 9, 22, 18, 11, 3, 25, 7, 15, 6, 26, 19, 12, 1, 40, 51,
    30, 36, 46, 54, 29, 39, 50, 44, 32, 47, 43, 48, 38, 55, 33, 52, 45, 41, 49, 35, 28, 31,
];
const QRC_KEY: [u8; 24] = [
    0x21, 0x40, 0x23, 0x29, 0x28, 0x2a, 0x24, 0x25, 0x31, 0x32, 0x33, 0x5a, 0x58, 0x43, 0x21,
    0x40, 0x21, 0x40, 0x23, 0x29, 0x28, 0x4e, 0x48, 0x4c,
];

#[inline]
fn bitnum(a: &[u8], off: usize, b: usize, c: u32) -> u32 {
    let idx = off + (b / 32) * 4 + 3 - ((b % 32) / 8);
    (((a[idx] as u32) >> (7 - (b % 8))) & 1) << c
}
#[inline]
fn bitnum_r(a: u32, b: u32, c: u32) -> u32 {
    ((a >> (31 - b)) & 1) << c
}
#[inline]
fn bitnum_l(a: u32, b: u32, c: u32) -> u32 {
    (a.wrapping_shl(b) & 0x8000_0000) >> c
}
#[inline]
fn sbox_bit(a: u32) -> usize {
    ((a & 32) | ((a & 31) >> 1) | ((a & 1) << 4)) as usize
}

fn des_key_schedule(key: &[u8], off: usize, decrypt: bool) -> [[u32; 6]; 16] {
    let mut sched = [[0u32; 6]; 16];
    let (mut c, mut d) = (0u32, 0u32);
    for i in 0..28 {
        c |= bitnum(key, off, KEY_PERM_C[i], 31 - i as u32);
        d |= bitnum(key, off, KEY_PERM_D[i], 31 - i as u32);
    }
    for i in 0..16 {
        let s = KEY_RND_SHIFT[i];
        c = ((c << s) | (c >> (28 - s))) & 0xFFFF_FFF0;
        d = ((d << s) | (d >> (28 - s))) & 0xFFFF_FFF0;
        let idx = if decrypt { 15 - i } else { i };
        for j in 0..24 {
            sched[idx][j / 8] |= bitnum_r(c, KEY_COMPRESSION[j], 7 - (j % 8) as u32);
        }
        for j in 24..48 {
            sched[idx][j / 8] |= bitnum_r(d, KEY_COMPRESSION[j] - 27, 7 - (j % 8) as u32);
        }
    }
    sched
}

fn des_f(state: u32, key: &[u32; 6]) -> u32 {
    let t1 = bitnum_l(state, 31, 0) | ((state & 0xF000_0000) >> 1) | bitnum_l(state, 4, 5)
        | bitnum_l(state, 3, 6) | ((state & 0x0F00_0000) >> 3) | bitnum_l(state, 8, 11)
        | bitnum_l(state, 7, 12) | ((state & 0x00F0_0000) >> 5) | bitnum_l(state, 12, 17)
        | bitnum_l(state, 11, 18) | ((state & 0x000F_0000) >> 7) | bitnum_l(state, 16, 23);
    let t2 = bitnum_l(state, 15, 0) | ((state & 0x0000_F000) << 15) | bitnum_l(state, 20, 5)
        | bitnum_l(state, 19, 6) | ((state & 0x0000_0F00) << 13) | bitnum_l(state, 24, 11)
        | bitnum_l(state, 23, 12) | ((state & 0x0000_00F0) << 11) | bitnum_l(state, 28, 17)
        | bitnum_l(state, 27, 18) | ((state & 0x0000_000F) << 9) | bitnum_l(state, 0, 23);
    let l0 = ((t1 >> 24) & 0xFF) ^ key[0];
    let l1 = ((t1 >> 16) & 0xFF) ^ key[1];
    let l2 = ((t1 >> 8) & 0xFF) ^ key[2];
    let l3 = ((t2 >> 24) & 0xFF) ^ key[3];
    let l4 = ((t2 >> 16) & 0xFF) ^ key[4];
    let l5 = ((t2 >> 8) & 0xFF) ^ key[5];
    let s = (QRC_SBOX[0][sbox_bit(l0 >> 2)] << 28)
        | (QRC_SBOX[1][sbox_bit(((l0 & 3) << 4) | (l1 >> 4))] << 24)
        | (QRC_SBOX[2][sbox_bit(((l1 & 0xF) << 2) | (l2 >> 6))] << 20)
        | (QRC_SBOX[3][sbox_bit(l2 & 0x3F)] << 16)
        | (QRC_SBOX[4][sbox_bit(l3 >> 2)] << 12)
        | (QRC_SBOX[5][sbox_bit(((l3 & 3) << 4) | (l4 >> 4))] << 8)
        | (QRC_SBOX[6][sbox_bit(((l4 & 0xF) << 2) | (l5 >> 6))] << 4)
        | QRC_SBOX[7][sbox_bit(l5 & 0x3F)];
    bitnum_l(s, 15, 0) | bitnum_l(s, 6, 1) | bitnum_l(s, 19, 2) | bitnum_l(s, 20, 3)
        | bitnum_l(s, 28, 4) | bitnum_l(s, 11, 5) | bitnum_l(s, 27, 6) | bitnum_l(s, 16, 7)
        | bitnum_l(s, 0, 8) | bitnum_l(s, 14, 9) | bitnum_l(s, 22, 10) | bitnum_l(s, 25, 11)
        | bitnum_l(s, 4, 12) | bitnum_l(s, 17, 13) | bitnum_l(s, 30, 14) | bitnum_l(s, 9, 15)
        | bitnum_l(s, 1, 16) | bitnum_l(s, 7, 17) | bitnum_l(s, 23, 18) | bitnum_l(s, 13, 19)
        | bitnum_l(s, 31, 20) | bitnum_l(s, 26, 21) | bitnum_l(s, 2, 22) | bitnum_l(s, 8, 23)
        | bitnum_l(s, 18, 24) | bitnum_l(s, 12, 25) | bitnum_l(s, 29, 26) | bitnum_l(s, 5, 27)
        | bitnum_l(s, 21, 28) | bitnum_l(s, 10, 29) | bitnum_l(s, 3, 30) | bitnum_l(s, 24, 31)
}

fn des_crypt(inp: &[u8], off: usize, out: &mut [u8], sched: &[[u32; 6]; 16]) {
    let mut s0 = bitnum(inp, off, 57, 31) | bitnum(inp, off, 49, 30) | bitnum(inp, off, 41, 29)
        | bitnum(inp, off, 33, 28) | bitnum(inp, off, 25, 27) | bitnum(inp, off, 17, 26)
        | bitnum(inp, off, 9, 25) | bitnum(inp, off, 1, 24) | bitnum(inp, off, 59, 23)
        | bitnum(inp, off, 51, 22) | bitnum(inp, off, 43, 21) | bitnum(inp, off, 35, 20)
        | bitnum(inp, off, 27, 19) | bitnum(inp, off, 19, 18) | bitnum(inp, off, 11, 17)
        | bitnum(inp, off, 3, 16) | bitnum(inp, off, 61, 15) | bitnum(inp, off, 53, 14)
        | bitnum(inp, off, 45, 13) | bitnum(inp, off, 37, 12) | bitnum(inp, off, 29, 11)
        | bitnum(inp, off, 21, 10) | bitnum(inp, off, 13, 9) | bitnum(inp, off, 5, 8)
        | bitnum(inp, off, 63, 7) | bitnum(inp, off, 55, 6) | bitnum(inp, off, 47, 5)
        | bitnum(inp, off, 39, 4) | bitnum(inp, off, 31, 3) | bitnum(inp, off, 23, 2)
        | bitnum(inp, off, 15, 1) | bitnum(inp, off, 7, 0);
    let mut s1 = bitnum(inp, off, 56, 31) | bitnum(inp, off, 48, 30) | bitnum(inp, off, 40, 29)
        | bitnum(inp, off, 32, 28) | bitnum(inp, off, 24, 27) | bitnum(inp, off, 16, 26)
        | bitnum(inp, off, 8, 25) | bitnum(inp, off, 0, 24) | bitnum(inp, off, 58, 23)
        | bitnum(inp, off, 50, 22) | bitnum(inp, off, 42, 21) | bitnum(inp, off, 34, 20)
        | bitnum(inp, off, 26, 19) | bitnum(inp, off, 18, 18) | bitnum(inp, off, 10, 17)
        | bitnum(inp, off, 2, 16) | bitnum(inp, off, 60, 15) | bitnum(inp, off, 52, 14)
        | bitnum(inp, off, 44, 13) | bitnum(inp, off, 36, 12) | bitnum(inp, off, 28, 11)
        | bitnum(inp, off, 20, 10) | bitnum(inp, off, 12, 9) | bitnum(inp, off, 4, 8)
        | bitnum(inp, off, 62, 7) | bitnum(inp, off, 54, 6) | bitnum(inp, off, 46, 5)
        | bitnum(inp, off, 38, 4) | bitnum(inp, off, 30, 3) | bitnum(inp, off, 22, 2)
        | bitnum(inp, off, 14, 1) | bitnum(inp, off, 6, 0);
    for r in sched.iter().take(15) {
        let prev = s1;
        s1 = des_f(s1, r) ^ s0;
        s0 = prev;
    }
    s0 ^= des_f(s1, &sched[15]);
    let pack = |bit: u32| -> u8 {
        (bitnum_r(s1, bit, 7) | bitnum_r(s0, bit, 6) | bitnum_r(s1, bit + 8, 5)
            | bitnum_r(s0, bit + 8, 4) | bitnum_r(s1, bit + 16, 3) | bitnum_r(s0, bit + 16, 2)
            | bitnum_r(s1, bit + 24, 1) | bitnum_r(s0, bit + 24, 0)) as u8
    };
    out[3] = pack(7);
    out[2] = pack(6);
    out[1] = pack(5);
    out[0] = pack(4);
    out[7] = pack(3);
    out[6] = pack(2);
    out[5] = pack(1);
    out[4] = pack(0);
}

pub fn qrc_decrypt<H: SourceHost + ?Sized>(host: &H, hex_str: &str) -> SdkResult<String> {
    let clean = hex_str.trim();
    if clean.len() < 2 {
        return Ok(String::new());
    }
    let Ok(mut encrypted) = from_hex(clean) else {
        return Ok(String::new());
    };
    let s0 = des_key_schedule(&QRC_KEY, 16, true);
    let s1 = des_key_schedule(&QRC_KEY, 8, false);
    let s2 = des_key_schedule(&QRC_KEY, 0, true);
    let mut blk = [0u8; 8];
    let mut i = 0;
    while i + 8 <= encrypted.len() {
        des_crypt(&encrypted, i, &mut blk, &s0);
        let t1 = blk;
        des_crypt(&t1, 0, &mut blk, &s1);
        let t2 = blk;
        des_crypt(&t2, 0, &mut blk, &s2);
        encrypted[i..i + 8].copy_from_slice(&blk);
        i += 8;
    }
    match host.zlib_inflate(&encrypted) {
        Ok(bytes) => Ok(String::from_utf8_lossy(&bytes).into_owned()),
        Err(_) => Ok(String::new()),
    }
}

pub fn leaderboards() -> Vec<LeaderboardItem> {
    const BOARDS: &[(&str, &str)] = &[
        ("4", "流行指数榜"), ("26", "热歌榜"), ("27", "新歌榜"), ("62", "飙升榜"),
        ("58", "说唱榜"), ("57", "喜力电音榜"), ("28", "网络歌曲榜"), ("5", "内地榜"),
        ("3", "欧美榜"), ("59", "香港地区榜"), ("16", "韩国榜"), ("60", "抖快榜"),
        ("29", "影视金曲榜"), ("17", "日本榜"), ("52", "腾讯音乐人原创榜"), ("36", "K歌金曲榜"),
        ("61", "台湾地区榜"), ("63", "DJ舞曲榜"), ("64", "综艺新歌榜"), ("65", "国风热歌榜"),
        ("67", "听歌识曲榜"), ("72", "动漫音乐榜"), ("73", "游戏音乐榜"), ("75", "有声榜"),
        ("131", "校园音乐人排行榜"),
    ];
    BOARDS
        .iter()
        .map(|&(id, name)| LeaderboardItem {
            id: format!("tx__{id}"),
            name: name.to_string(),
            bang_id: id.to_string(),
            source: "tx".to_string(),
        })
        .collect()
}

fn join_singers(arr: Option<&Value>) -> String {
    let Some(list) = arr.and_then(|v| v.as_array()) else {
        return String::new();
    };
    list.iter()
        .filter_map(|s| {
            let n = get_str(s, "name");
            let t = n.trim();
            if t.is_empty() {
                None
            } else {
                Some(decode_html_entities(t))
            }
        })
        .collect::<Vec<_>>()
        .join("、")
}

pub fn parse_track_item(item: &Value) -> Option<MusicTrack> {
    let file = item.get("file").filter(|v| v.is_object())?;
    let media_mid = get_str(file, "media_mid");
    let media_mid = media_mid.trim().to_string();
    if media_mid.is_empty() {
        return None;
    }
    let mid = get_str(item, "mid");
    let mid = mid.trim().to_string();
    if mid.is_empty() {
        return None;
    }

    let mut quals = Vec::new();
    let s128 = get_i64(file, "size_128mp3", 0);
    if s128 > 0 {
        quals.push(QualityInfo::new("128k", format_file_size(Some(s128)), None));
    }
    let s320 = get_i64(file, "size_320mp3", 0);
    if s320 > 0 {
        quals.push(QualityInfo::new("320k", format_file_size(Some(s320)), None));
    }
    let s_flac = get_i64(file, "size_flac", 0);
    if s_flac > 0 {
        quals.push(QualityInfo::new("flac", format_file_size(Some(s_flac)), None));
    }
    let s_hi = get_i64(file, "size_hires", 0);
    if s_hi > 0 {
        quals.push(QualityInfo::new("flac24bit", format_file_size(Some(s_hi)), None));
    }

    let album = item.get("album").filter(|v| v.is_object());
    let album_name = decode_html_entities(&album.map(|a| get_str(a, "name")).unwrap_or_default());
    let album_mid = album.map(|a| get_str(a, "mid")).unwrap_or_default();
    let singers_arr = item.get("singer");
    let first_singer_mid = singers_arr
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .map(|s| get_str(s, "mid"))
        .unwrap_or_default();
    let img_url = if album_mid.trim().is_empty() || album_mid == "空" {
        if !first_singer_mid.trim().is_empty() {
            Some(format!(
                "https://y.gtimg.cn/music/photo_new/T001R500x500M000{first_singer_mid}.jpg"
            ))
        } else {
            None
        }
    } else {
        Some(format!(
            "https://y.gtimg.cn/music/photo_new/T002R500x500M000{album_mid}.jpg"
        ))
    };
    let dur_sec = get_i32(item, "interval", 0);
    Some(MusicTrack {
        id: format!("tx_{mid}"),
        source: "tx".to_string(),
        song_id: mid,
        name: decode_html_entities(&get_str(item, "title")),
        singer: join_singers(singers_arr),
        album_name,
        album_id: if album_mid.trim().is_empty() {
            None
        } else {
            Some(album_mid.clone())
        },
        interval: if dur_sec > 0 {
            format_play_time(dur_sec as f64)
        } else {
            String::new()
        },
        duration_sec: dur_sec as f64,
        img: img_url,
        qualities: quals,
        hash: None,
        str_media_mid: Some(media_mid),
        album_mid: Some(album_mid),
        tx_song_id: get_opt_str(item, "id"),
        copyright_id: None,
        lrc_url: None,
        mrc_url: None,
        trc_url: None,
    })
}

pub fn parse_qrc_xml_lyric(
    raw_lrc: Option<&str>,
    raw_tlrc: Option<&str>,
    raw_rlrc: Option<&str>,
) -> LyricInfo {
    static LINE_TIME_RXP: OnceLock<Regex> = OnceLock::new();
    static LINE_TIME2_RXP: OnceLock<Regex> = OnceLock::new();
    static WORD_TIME_RXP: OnceLock<Regex> = OnceLock::new();
    static WORD_TIME_ALL_RXP: OnceLock<Regex> = OnceLock::new();
    static PREFIX_RXP: OnceLock<Regex> = OnceLock::new();
    static SUFFIX_RXP: OnceLock<Regex> = OnceLock::new();

    let line_time = LINE_TIME_RXP.get_or_init(|| Regex::new(r"^\[(\d+),\d+]").unwrap());
    let line_time2 = LINE_TIME2_RXP.get_or_init(|| Regex::new(r"^\[([\d:.]+)]").unwrap());
    let word_time = WORD_TIME_RXP.get_or_init(|| Regex::new(r"\(\d+,\d+\)").unwrap());
    let word_time_all = WORD_TIME_ALL_RXP.get_or_init(|| Regex::new(r"\((\d+),(\d+)\)").unwrap());
    let prefix_rxp =
        PREFIX_RXP.get_or_init(|| Regex::new(r#"(?s)^.*?LyricContent=""#).unwrap());
    let suffix_rxp = SUFFIX_RXP.get_or_init(|| Regex::new(r#"(?s)"\s*/>.*$"#).unwrap());

    let ms_format = |time_ms: i64| -> String {
        let ms = time_ms % 1000;
        let sec_total = time_ms / 1000;
        format!("[{:02}:{:02}.{:03}]", sec_total / 60, sec_total % 60, ms)
    };

    let remove_tag = |s: &str| -> String {
        let s1 = prefix_rxp.replace(s, "");
        suffix_rxp.replace(&s1, "").into_owned()
    };

    let parse_main = |text: &str| -> (String, String) {
        let clean = text.trim().replace('\r', "");
        if clean.is_empty() {
            return (String::new(), String::new());
        }
        let mut lrc_lines = Vec::new();
        let mut lxlrc_lines = Vec::new();
        for raw_line in clean.split('\n') {
            let line = raw_line.trim();
            let Some(m) = line_time.captures(line) else {
                if line.starts_with("[offset") {
                    lrc_lines.push(line.to_string());
                    lxlrc_lines.push(line.to_string());
                } else if line_time2.is_match(line) {
                    lrc_lines.push(line.to_string());
                }
                continue;
            };
            let Ok(start_ms) = m[1].parse::<i64>() else {
                continue;
            };
            let start_tag = ms_format(start_ms);
            let words = &line[m.get(0).unwrap().end()..];
            lrc_lines.push(format!("{start_tag}{}", word_time.replace_all(words, "")));
            let matches: Vec<(i64, i64)> = word_time_all
                .captures_iter(words)
                .map(|c| {
                    (
                        c[1].parse::<i64>().unwrap_or(start_ms),
                        c[2].parse::<i64>().unwrap_or(0),
                    )
                })
                .collect();
            if matches.is_empty() {
                continue;
            }
            let parts: Vec<&str> = word_time.split(words).collect();
            let mut sb = String::from(&start_tag);
            for (i, &(wt1, wt2)) in matches.iter().enumerate() {
                let offset_ms = (wt1 - start_ms).max(0);
                use std::fmt::Write;
                let _ = write!(sb, "<{offset_ms},{wt2}>");
                if let Some(p) = parts.get(i) {
                    sb.push_str(p);
                }
            }
            lxlrc_lines.push(sb);
        }
        (lrc_lines.join("\n"), lxlrc_lines.join("\n"))
    };

    let parse_roma = |text: &str| -> String {
        let clean = text.trim().replace('\r', "");
        if clean.is_empty() {
            return String::new();
        }
        let mut out = Vec::new();
        for raw_line in clean.split('\n') {
            let line = raw_line.trim();
            let Some(m) = line_time.captures(line) else {
                continue;
            };
            let Ok(start_ms) = m[1].parse::<i64>() else {
                continue;
            };
            let words = word_time.replace_all(&line[m.get(0).unwrap().end()..], "");
            out.push(format!("{}{words}", ms_format(start_ms)));
        }
        out.join("\n")
    };

    let get_intv = |label: &str| -> i64 {
        let norm = if label.contains('.') {
            label.to_string()
        } else {
            format!("{label}.0")
        };
        let mut parts: Vec<String> = norm.split([':', '.']).map(ToString::to_string).collect();
        while parts.len() < 3 {
            parts.insert(0, "0".to_string());
        }
        let min = parts[0].parse::<i64>().unwrap_or(0);
        let sec = parts[1].parse::<i64>().unwrap_or(0);
        let mut ms_s: String = parts[2].chars().take(3).collect();
        while ms_s.len() < 3 {
            ms_s.push('0');
        }
        let ms = ms_s.parse::<i64>().unwrap_or(0);
        min * 60_000 + sec * 1_000 + ms
    };

    let fix_time_tag = |target: &str, base_lrc: &str| -> String {
        if target.trim().is_empty() || base_lrc.trim().is_empty() {
            return target.to_string();
        }
        let base_entries: Vec<(i64, String)> = base_lrc
            .split('\n')
            .filter_map(|bl| {
                let bm = line_time2.captures(bl)?;
                Some((get_intv(&bm[1]), bm.get(0)?.as_str().to_string()))
            })
            .collect();
        if base_entries.is_empty() {
            return target.to_string();
        }
        let mut used = vec![false; base_entries.len()];
        let mut out = Vec::new();
        for line in target.split('\n') {
            let Some(m) = line_time2.captures(line) else {
                continue;
            };
            let words = &line[m.get(0).unwrap().end()..];
            if words.trim().is_empty() {
                continue;
            }
            let t1 = get_intv(&m[1]);
            let mut best_idx: Option<usize> = None;
            let mut best_diff = 100i64;
            for (i, &(bt, _)) in base_entries.iter().enumerate() {
                if used[i] {
                    continue;
                }
                let diff = (t1 - bt).abs();
                if diff < best_diff {
                    best_diff = diff;
                    best_idx = Some(i);
                    if diff == 0 {
                        break;
                    }
                }
            }
            if let Some(idx) = best_idx {
                used[idx] = true;
                out.push(format!("{}{words}", base_entries[idx].1));
            }
        }
        out.join("\n")
    };

    let (lyric, lxlyric) = match raw_lrc.filter(|s| !s.trim().is_empty()) {
        Some(s) => parse_main(&remove_tag(s)),
        None => (String::new(), String::new()),
    };
    let rlyric = match raw_rlrc.filter(|s| !s.trim().is_empty()) {
        Some(s) => fix_time_tag(&parse_roma(&remove_tag(s)), &lyric),
        None => String::new(),
    };
    let tlyric = match raw_tlrc.filter(|s| !s.trim().is_empty()) {
        Some(s) => fix_time_tag(&s.trim().replace('\r', ""), &lyric),
        None => String::new(),
    };
    LyricInfo {
        lyric,
        tlyric,
        rlyric,
        lxlyric,
    }
}

fn replace_tx_emojis(msg: &str) -> String {
    const EMOJIS: &[(&str, &str)] = &[
        ("e400846", "😘"), ("e400874", "😴"), ("e400825", "😃"), ("e400847", "😙"),
        ("e400835", "😍"), ("e400873", "😳"), ("e400836", "😎"), ("e400867", "😭"),
        ("e400832", "😊"), ("e400837", "😏"), ("e400875", "😫"), ("e400831", "😉"),
        ("e400855", "😡"), ("e400823", "😄"), ("e400862", "😨"), ("e400844", "😖"),
        ("e400841", "😓"), ("e400830", "😈"), ("e400828", "😆"), ("e400833", "😋"),
        ("e400822", "😀"), ("e400843", "😕"), ("e400829", "😇"), ("e400824", "😂"),
        ("e400834", "😌"), ("e400877", "😷"), ("e400132", "🍉"), ("e400181", "🍺"),
        ("e401067", "☕️"), ("e400186", "🥧"), ("e400343", "🐷"), ("e400116", "🌹"),
        ("e400126", "🍃"), ("e400613", "💋"), ("e401236", "❤️"), ("e400622", "💔"),
        ("e400637", "💣"), ("e400643", "💩"), ("e400773", "🔪"), ("e400102", "🌛"),
        ("e401328", "🌞"), ("e400420", "👏"), ("e400914", "🙌"), ("e400408", "👍"),
        ("e400414", "👎"), ("e401121", "✋"), ("e400396", "👋"), ("e400384", "👉"),
        ("e401115", "✊"), ("e400402", "👌"), ("e400905", "🙈"), ("e400906", "🙉"),
        ("e400907", "🙊"), ("e400562", "👻"), ("e400932", "🙏"), ("e400644", "💪"),
        ("e400611", "💉"), ("e400185", "🎁"), ("e400655", "💰"), ("e400325", "🐥"),
        ("e400612", "💊"), ("e400198", "🎉"), ("e401685", "⚡️"), ("e400631", "💝"),
        ("e400768", "🔥"), ("e400432", "👑"),
    ];
    static EM_RXP: OnceLock<Regex> = OnceLock::new();
    let re = EM_RXP.get_or_init(|| Regex::new(r"\[em](e\d+)\[/em]").unwrap());
    let replaced = msg.replace("\\n", "\n");
    re.replace_all(&replaced, |caps: &regex::Captures| {
        let code = &caps[1];
        EMOJIS
            .iter()
            .find(|&&(k, _)| k == code)
            .map(|&(_, v)| v)
            .unwrap_or("")
    })
    .into_owned()
}

fn build_search_id<H: SourceHost + ?Sized>(host: &H) -> String {
    let rand = host.random_bytes(20);
    let hex = to_hex(&rand[..16], true);
    let tail_num = u32::from_be_bytes([rand[16], rand[17], rand[18], rand[19]]) % 100_000;
    format!("{hex}{tail_num:05}")
}

async fn sign_request<H: SourceHost + ?Sized>(host: &H, payload_json: &str) -> SdkResult<Value> {
    let sign = zzc_sign(host, payload_json)?;
    let url = format!("https://u.y.qq.com/cgi-bin/musics.fcg?sign={sign}");
    let resp = http_post_json(host, &url, payload_json, &[("User-Agent", QQ_SIGN_UA)]).await?;
    parse_json_body(&resp)
}

pub async fn search_music<H: SourceHost + ?Sized>(
    host: &H,
    keyword: &str,
    page: i32,
    limit: i32,
) -> SdkResult<SearchMusicResult> {
    let mut last_err: Option<SdkError> = None;
    for _ in 0..4 {
        let payload = json!({
            "comm": {
                "_channelid": "0",
                "_os_version": "6.2.9200-2",
                "ct": "19",
                "cv": "2151",
                "guid": "1F70E520B2EAA7D25E11760783C53CA9",
                "patch": "118",
                "psrf_access_token_expiresAt": 0,
                "psrf_qqaccess_token": "",
                "psrf_qqopenid": "",
                "psrf_qqunionid": "",
                "tmeAppID": "qqmusic",
                "tmeLoginType": 0,
                "uin": "0",
                "wid": "7223299733393904640",
            },
            "music.search.SearchCgiService": {
                "module": "music.search.SearchCgiService",
                "method": "DoSearchForQQMusicDesktop",
                "param": {
                    "grp": 1,
                    "num_per_page": limit,
                    "page_num": page,
                    "query": keyword,
                    "remoteplace": "txt.newclient.top",
                    "search_type": 0,
                    "searchid": build_search_id(host),
                }
            }
        })
        .to_string();
        match sign_request(host, &payload).await {
            Ok(root) => {
                let req = root
                    .get("music.search.SearchCgiService")
                    .or_else(|| root.get("req"));
                if get_i32(&root, "code", -1) != 0
                    || req.map(|r| get_i32(r, "code", -1)).unwrap_or(-1) != 0
                {
                    continue;
                }
                let data = req.unwrap().get("data").unwrap_or(&Value::Null);
                let body = data.get("body").unwrap_or(&Value::Null);
                let meta = data.get("meta").unwrap_or(&Value::Null);
                let arr = body
                    .get("song")
                    .and_then(|s| s.get("list"))
                    .and_then(|v| v.as_array())
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let tracks: Vec<MusicTrack> = arr.iter().filter_map(parse_track_item).collect();
                let total = get_i32(meta, "sum", tracks.len() as i32);
                let all_page = ((total as f64) / (limit.max(1) as f64)).ceil().max(1.0) as i32;
                return Ok(SearchMusicResult {
                    source: "tx".to_string(),
                    list: tracks,
                    total,
                    page,
                    limit,
                    all_page,
                });
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| SdkError::network("QQ Music search failed")))
}

pub async fn get_hot_search<H: SourceHost + ?Sized>(host: &H) -> SdkResult<Vec<String>> {
    let payload = json!({
        "comm": {
            "ct": "19", "cv": "1803", "guid": "0", "patch": "118",
            "psrf_access_token_expiresAt": 0, "psrf_qqaccess_token": "",
            "psrf_qqopenid": "", "psrf_qqunionid": "", "tmeAppID": "qqmusic",
            "tmeLoginType": 0, "uin": "0", "wid": "0",
        },
        "hotkey": {
            "method": "GetHotkeyForQQMusicPC",
            "module": "tencent_musicsoso_hotkey.HotkeyService",
            "param": { "search_id": "", "uin": 0 },
        }
    })
    .to_string();
    let resp = http_post_json(
        host,
        "https://u.y.qq.com/cgi-bin/musicu.fcg",
        &payload,
        &[("Referer", "https://y.qq.com/portal/player.html")],
    )
    .await?;
    let body = parse_json_body(&resp)?;
    if resp.status_code != 200 || get_i32(&body, "code", -1) != 0 {
        return Err(SdkError::HttpStatus {
            status_code: resp.status_code,
            message: "tx getHotSearch failed".to_string(),
        });
    }
    let arr = body
        .get("hotkey")
        .and_then(|h| h.get("data"))
        .and_then(|d| d.get("vec_hotkey"))
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    Ok(arr.iter().filter_map(|i| get_opt_str(i, "query")).collect())
}

async fn resolve_leaderboard_period<H: SourceHost + ?Sized>(host: &H, bang_id: &str) -> String {
    let kv_key = format!("tx_period:{bang_id}");
    if let Some(cached) = host.kv_get(&kv_key) {
        return cached;
    }
    static PERIOD_LIST_RXP: OnceLock<Regex> = OnceLock::new();
    static PERIOD_ITEM_RXP: OnceLock<Regex> = OnceLock::new();
    let list_re = PERIOD_LIST_RXP.get_or_init(|| {
        Regex::new(r#"<i class="play_cover__btn c_tx_link js_icon_play" data-listkey=".+?" data-listname=".+?" data-tid=".+?" data-date=".+?" .+?</i>"#).unwrap()
    });
    let item_re = PERIOD_ITEM_RXP.get_or_init(|| {
        Regex::new(r#"data-listname="(.+?)" data-tid=".*?/(.+?)" data-date="(.+?)" .+?</i>"#)
            .unwrap()
    });

    if let Ok(resp) = http_get_text(host, "https://c.y.qq.com/node/pc/wk_v15/top.html", &[]).await {
        let html = resp.body_text();
        for m in list_re.find_iter(&html) {
            if let Some(pm) = item_re.captures(m.as_str()) {
                let tid = pm[2].trim();
                let period = pm[3].trim();
                if !tid.is_empty() && !period.is_empty() {
                    host.kv_set(&format!("tx_period:{tid}"), period);
                }
            }
        }
    }
    host.kv_get(&kv_key).unwrap_or_default()
}

pub async fn get_leaderboard_detail<H: SourceHost + ?Sized>(
    host: &H,
    bang_id: &str,
    _page: i32,
) -> SdkResult<LeaderboardDetailResult> {
    let clean_id = bang_id.strip_prefix("tx__").unwrap_or(bang_id);
    let top_id = clean_id.parse::<i32>().unwrap_or(26);
    let period = resolve_leaderboard_period(host, clean_id).await;
    let limit = 300;
    let mut param = json!({ "topid": top_id, "num": limit });
    if !period.trim().is_empty() {
        param["period"] = json!(period);
    }
    let payload = json!({
        "toplist": {
            "module": "musicToplist.ToplistInfoServer",
            "method": "GetDetail",
            "param": param,
        },
        "comm": { "uin": 0, "format": "json", "ct": 20, "cv": 1859 }
    })
    .to_string();
    let resp = http_post_json(
        host,
        "https://u.y.qq.com/cgi-bin/musicu.fcg",
        &payload,
        &[("User-Agent", WIN_UA)],
    )
    .await?;
    let body = parse_json_body(&resp)?;
    if get_i32(&body, "code", -1) != 0 {
        return Err(SdkError::HttpStatus {
            status_code: resp.status_code,
            message: "QQ Music chart failed".to_string(),
        });
    }
    let list = body
        .get("toplist")
        .and_then(|t| t.get("data"))
        .and_then(|d| d.get("songInfoList"))
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let tracks: Vec<MusicTrack> = list.iter().filter_map(parse_track_item).collect();
    let total = tracks.len() as i32;
    Ok(LeaderboardDetailResult {
        source: "tx".to_string(),
        list: tracks,
        total,
        page: 1,
        limit,
    })
}

pub async fn get_song_list_tags<H: SourceHost + ?Sized>(
    host: &H,
) -> SdkResult<SongListTagsResult> {
    static HOT_TAG_HTML_RXP: OnceLock<Regex> = OnceLock::new();
    static HOT_TAG_RXP: OnceLock<Regex> = OnceLock::new();
    let html_re = HOT_TAG_HTML_RXP
        .get_or_init(|| Regex::new(r#"class="c_bg_link js_tag_item" data-id="\w+">.+?</a>"#).unwrap());
    let tag_re = HOT_TAG_RXP.get_or_init(|| Regex::new(r#"data-id="(\w+)">(.+?)</a>"#).unwrap());

    let url = "https://u.y.qq.com/cgi-bin/musicu.fcg?loginUin=0&hostUin=0&format=json&inCharset=utf-8&outCharset=utf-8&notice=0&platform=wk_v15.json&needNewCode=0&data=%7B%22tags%22%3A%7B%22method%22%3A%22get_all_categories%22%2C%22param%22%3A%7B%22qq%22%3A%22%22%7D%2C%22module%22%3A%22playlist.PlaylistAllCategoriesServer%22%7D%7D";
    let resp = http_get_text(host, url, &[]).await?;
    let body = parse_json_body(&resp)?;
    if get_i32(&body, "code", -1) != 0 {
        return Err(SdkError::parse("Failed to load tx tags"));
    }
    let groups_arr = body
        .get("tags")
        .and_then(|t| t.get("data"))
        .and_then(|d| d.get("v_group"))
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let groups = groups_arr
        .iter()
        .map(|g| {
            let g_id = get_str(g, "group_id");
            let g_name = get_str(g, "group_name");
            let items = g
                .get("v_item")
                .and_then(|v| v.as_array())
                .map(Vec::as_slice)
                .unwrap_or(&[])
                .iter()
                .map(|it| SongListTag {
                    id: get_str(it, "id"),
                    name: get_str(it, "name"),
                    parent_id: g_id.clone(),
                    parent_name: g_name.clone(),
                    source: "tx".to_string(),
                })
                .collect();
            SongListTagGroup {
                name: g_name,
                list: items,
                source: "tx".to_string(),
            }
        })
        .collect();

    let hot_resp = http_get_text(
        host,
        "https://c.y.qq.com/node/pc/wk_v15/category_playlist.html",
        &[],
    )
    .await?;
    let hot_html = hot_resp.body_text();
    let mut hot_tags = Vec::new();
    for m in html_re.find_iter(&hot_html) {
        if let Some(hm) = tag_re.captures(m.as_str()) {
            hot_tags.push(SongListTag {
                id: hm[1].to_string(),
                name: hm[2].to_string(),
                parent_id: String::new(),
                parent_name: String::new(),
                source: "tx".to_string(),
            });
        }
    }
    Ok(SongListTagsResult {
        tags: groups,
        hot_tags,
        source: "tx".to_string(),
    })
}

pub async fn get_song_lists<H: SourceHost + ?Sized>(
    host: &H,
    sort_id: &str,
    tag_id: &str,
    page: i32,
) -> SdkResult<SongListPageResult> {
    let limit = 36;
    let clean_tag = tag_id.trim();
    if clean_tag.is_empty() && matches!(sort_id, "hot" | "recommend" | "-1") {
        let data_obj = json!({
            "comm": { "cv": 1602, "ct": 20 },
            "playlist": {
                "module": "music.playlist.PlaylistSquare",
                "method": "GetRecommendWhole",
                "param": {
                    "IsReqFeed": true,
                    "FeedReq": { "From": (page.max(1) - 1) * limit, "Size": limit }
                }
            }
        })
        .to_string();
        let url = format!(
            "https://u.y.qq.com/cgi-bin/musicu.fcg?loginUin=0&hostUin=0&format=json&inCharset=utf-8&outCharset=utf-8&notice=0&platform=wk_v15.json&needNewCode=0&data={}",
            url_encode(&data_obj)
        );
        let body = parse_json_body(&http_get_text(host, &url, &[]).await?)?;
        if get_i32(&body, "code", -1) != 0 {
            return Err(SdkError::parse("Failed to load tx recommend lists"));
        }
        let feed = body
            .get("playlist")
            .and_then(|p| p.get("data"))
            .and_then(|d| d.get("FeedRsp"))
            .unwrap_or(&Value::Null);
        let arr = feed
            .get("List")
            .and_then(|v| v.as_array())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let items: Vec<SongListItem> = arr
            .iter()
            .filter_map(|entry| {
                let basic = entry.get("Playlist")?.get("basic")?;
                let cover = basic.get("cover");
                let img = cover
                    .and_then(|c| get_opt_str(c, "medium_url").or_else(|| get_opt_str(c, "default_url")));
                let mod_ts = get_i64(basic, "modify_time", 0);
                Some(SongListItem {
                    id: get_str(basic, "tid"),
                    name: decode_html_entities(&get_str(basic, "title")),
                    author: decode_html_entities(
                        &basic.get("creator").map(|c| get_str(c, "nick")).unwrap_or_default(),
                    ),
                    img,
                    play_count: Some(format_play_count(get_i64(basic, "play_cnt", 0))),
                    time: if mod_ts > 0 {
                        format_unix_ms_ymd(mod_ts * 1000)
                    } else {
                        String::new()
                    },
                    total: get_i32(basic, "song_cnt", 0),
                    desc: Some(
                        decode_html_entities(&get_str(basic, "desc")).replace("<br>", "\n"),
                    ),
                    source: "tx".to_string(),
                })
            })
            .collect();
        let total = get_i32(feed, "FromLimit", items.len() as i32);
        return Ok(SongListPageResult {
            list: items,
            total,
            page,
            limit,
            source: "tx".to_string(),
        });
    }

    let category_num = clean_tag
        .parse::<i32>()
        .unwrap_or(if sort_id == "new" { 2 } else { 3 });
    let data_obj = json!({
        "comm": { "cv": 1602, "ct": 20 },
        "playlist": {
            "method": "get_category_content",
            "module": "playlist.PlayListCategoryServer",
            "param": {
                "titleid": category_num,
                "caller": "0",
                "category_id": category_num,
                "size": limit,
                "page": page.max(1) - 1,
                "use_page": 1,
            }
        }
    })
    .to_string();
    let url = format!(
        "https://u.y.qq.com/cgi-bin/musicu.fcg?loginUin=0&hostUin=0&format=json&inCharset=utf-8&outCharset=utf-8&notice=0&platform=wk_v15.json&needNewCode=0&data={}",
        url_encode(&data_obj)
    );
    let body = parse_json_body(&http_get_text(host, &url, &[]).await?)?;
    if get_i32(&body, "code", -1) != 0 {
        return Err(SdkError::parse("Failed to load tx category lists"));
    }
    let content = body
        .get("playlist")
        .and_then(|p| p.get("data"))
        .and_then(|d| d.get("content"))
        .unwrap_or(&Value::Null);
    let arr = content
        .get("v_item")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let items: Vec<SongListItem> = arr
        .iter()
        .filter_map(|entry| {
            let basic = entry.get("basic")?;
            let cover = basic.get("cover");
            let img = cover
                .and_then(|c| get_opt_str(c, "medium_url").or_else(|| get_opt_str(c, "default_url")));
            Some(SongListItem {
                id: get_str(basic, "tid"),
                name: decode_html_entities(&get_str(basic, "title")),
                author: decode_html_entities(
                    &basic.get("creator").map(|c| get_str(c, "nick")).unwrap_or_default(),
                ),
                img,
                play_count: Some(format_play_count(get_i64(basic, "play_cnt", 0))),
                time: String::new(),
                total: 0,
                desc: Some(decode_html_entities(&get_str(basic, "desc")).replace("<br>", "\n")),
                source: "tx".to_string(),
            })
        })
        .collect();
    let total = get_i32(content, "total_cnt", items.len() as i32);
    Ok(SongListPageResult {
        list: items,
        total,
        page,
        limit,
        source: "tx".to_string(),
    })
}

async fn resolve_list_id<H: SourceHost + ?Sized>(host: &H, raw: &str) -> String {
    static LINK1: OnceLock<Regex> = OnceLock::new();
    static LINK2: OnceLock<Regex> = OnceLock::new();
    let r1 = LINK1.get_or_init(|| Regex::new(r"/playlist/(\d+)").unwrap());
    let r2 = LINK2.get_or_init(|| Regex::new(r"id=(\d+)").unwrap());

    if !raw.contains(['?', '&', ':', '/']) {
        return raw.to_string();
    }
    let mut url = raw.to_string();
    if !r1.is_match(&url) {
        if let Ok(resp) = http_get_text(host, &url, &[]).await {
            if !resp.final_url.is_empty() {
                url = resp.final_url;
            }
        }
    }
    r1.captures(&url)
        .or_else(|| r2.captures(&url))
        .map(|c| c[1].to_string())
        .unwrap_or_else(|| raw.to_string())
}

pub async fn get_song_list_detail<H: SourceHost + ?Sized>(
    host: &H,
    id: &str,
    _page: i32,
) -> SdkResult<SongListDetailResult> {
    let clean_id = resolve_list_id(host, id.trim()).await;
    let referer = format!("https://y.qq.com/n/yqq/playsquare/{clean_id}.html");
    let headers = [("Origin", "https://y.qq.com"), ("Referer", referer.as_str())];
    let url = format!(
        "https://c.y.qq.com/qzone/fcg-bin/fcg_ucc_getcdinfo_byids_cp.fcg?type=1&json=1&utf8=1&onlysong=0&new_format=1&disstid={clean_id}&loginUin=0&hostUin=0&format=json&inCharset=utf8&outCharset=utf-8&notice=0&platform=yqq.json&needNewCode=0"
    );
    if let Ok(resp) = http_get_text(host, &url, &headers).await {
        if let Ok(body) = parse_json_body(&resp) {
            let cdlist = body
                .get("cdlist")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first());
            if get_i32(&body, "code", -1) == 0 && get_i32(&body, "subcode", -1) == 0 {
                if let Some(cd) = cdlist {
                    let arr = cd
                        .get("songlist")
                        .and_then(|v| v.as_array())
                        .map(Vec::as_slice)
                        .unwrap_or(&[]);
                    let tracks: Vec<MusicTrack> = arr.iter().filter_map(parse_track_item).collect();
                    let total = tracks.len() as i32;
                    return Ok(SongListDetailResult {
                        list: tracks,
                        page: 1,
                        limit: total + 1,
                        total,
                        source: "tx".to_string(),
                        info: SongListDetailInfo {
                            name: decode_html_entities(&get_str(cd, "dissname")),
                            img: get_opt_str(cd, "logo"),
                            desc: Some(
                                decode_html_entities(&get_str(cd, "desc")).replace("<br>", "\n"),
                            ),
                            author: get_str(cd, "nickname"),
                            play_count: Some(format_play_count(get_i64(cd, "visitnum", 0))),
                        },
                    });
                }
            }
        }
    }

    // Fallback to uniform_get_Dissinfo
    let payload = json!({
        "comm": {
            "cv": 4747474, "ct": 24, "format": "json",
            "inCharset": "utf-8", "outCharset": "utf-8",
            "platform": "yqq.json", "needNewCode": 1, "uin": 0,
        },
        "req_1": {
            "module": "music.srfDissInfo.aiDissInfo",
            "method": "uniform_get_Dissinfo",
            "param": {
                "disstid": clean_id.parse::<i64>().unwrap_or(0),
                "userinfo": 1, "tag": 1, "orderlist": 1,
                "song_begin": 0, "song_num": 10000, "onlysonglist": 0, "enc_host_uin": "",
            }
        }
    })
    .to_string();
    let f_body = parse_json_body(
        &http_post_json(host, "https://u.y.qq.com/cgi-bin/musicu.fcg", &payload, &headers).await?,
    )?;
    let req1 = f_body
        .get("req_1")
        .ok_or_else(|| SdkError::parse("Failed to load tx playlist"))?;
    if get_i32(&f_body, "code", -1) != 0 || get_i32(req1, "code", -1) != 0 {
        return Err(SdkError::parse("Failed to load tx playlist"));
    }
    let data = req1
        .get("data")
        .ok_or_else(|| SdkError::parse("Missing tx playlist data"))?;
    let dirinfo = data.get("dirinfo").unwrap_or(&Value::Null);
    let arr = data
        .get("songlist")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let tracks: Vec<MusicTrack> = arr.iter().filter_map(parse_track_item).collect();
    let total = get_i32(data, "total_song_num", tracks.len() as i32);
    Ok(SongListDetailResult {
        list: tracks,
        page: 1,
        limit: 10000,
        total,
        source: "tx".to_string(),
        info: SongListDetailInfo {
            name: decode_html_entities(&get_str(dirinfo, "title")),
            img: get_opt_str(dirinfo, "picurl"),
            desc: Some(decode_html_entities(&get_str(dirinfo, "desc")).replace("<br>", "\n")),
            author: get_str(dirinfo, "host_nick"),
            play_count: Some(format_play_count(get_i64(dirinfo, "listennum", 0))),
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
        "https://c.y.qq.com/soso/fcgi-bin/client_music_search_songlist?page_no={}&num_per_page={limit}&format=json&query={}&remoteplace=txt.yqq.playlist&inCharset=utf8&outCharset=utf-8",
        page.max(1) - 1,
        url_encode(keyword)
    );
    let resp = http_get_text(
        host,
        &url,
        &[
            ("User-Agent", WIN_UA),
            ("Referer", "https://y.qq.com/portal/search.html"),
        ],
    )
    .await?;
    let body = parse_json_body(&resp)?;
    if get_i32(&body, "code", -1) != 0 {
        return Err(SdkError::parse("Failed to search tx playlists"));
    }
    let data = body.get("data").unwrap_or(&Value::Null);
    let arr = data
        .get("list")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let items: Vec<SongListItem> = arr
        .iter()
        .map(|it| {
            let ts = get_i64(it, "createtime", 0);
            SongListItem {
                id: get_str(it, "dissid"),
                name: decode_html_entities(&get_str(it, "dissname")),
                author: decode_html_entities(
                    &it.get("creator").map(|c| get_str(c, "name")).unwrap_or_default(),
                ),
                img: get_opt_str(it, "imgurl"),
                play_count: Some(format_play_count(get_i64(it, "listennum", 0))),
                time: if ts > 0 {
                    format_unix_ms_ymd(ts * 1000)
                } else {
                    String::new()
                },
                total: get_i32(it, "song_count", 0),
                desc: Some(
                    decode_html_entities(&decode_html_entities(&get_str(it, "introduction")))
                        .replace("<br>", "\n"),
                ),
                source: "tx".to_string(),
            }
        })
        .collect();
    let total = get_i32(data, "sum", items.len() as i32);
    Ok(SongListPageResult {
        list: items,
        total,
        page,
        limit,
        source: "tx".to_string(),
    })
}

async fn resolve_numeric_song_id<H: SourceHost + ?Sized>(
    host: &H,
    track: &MusicTrack,
) -> SdkResult<String> {
    if let Some(id) = track
        .tx_song_id
        .as_ref()
        .filter(|s| s.parse::<i64>().unwrap_or(0) > 0)
    {
        return Ok(id.clone());
    }
    let kv_key = format!("tx_num_id:{}", track.song_id);
    if let Some(cached) = host.kv_get(&kv_key) {
        return Ok(cached);
    }
    let payload = json!({
        "comm": { "ct": "19", "cv": "1859", "uin": "0" },
        "req": {
            "module": "music.pf_song_detail_svr",
            "method": "get_song_detail_yqq",
            "param": { "song_type": 0, "song_mid": track.song_id },
        }
    })
    .to_string();
    let resp = http_post_json(
        host,
        "https://u.y.qq.com/cgi-bin/musicu.fcg",
        &payload,
        &[("User-Agent", WIN_UA)],
    )
    .await?;
    let body = parse_json_body(&resp)?;
    let id_str = body
        .get("req")
        .and_then(|r| r.get("data"))
        .and_then(|d| d.get("track_info"))
        .and_then(|ti| get_opt_str(ti, "id"))
        .filter(|s| s.parse::<i64>().unwrap_or(0) > 0)
        .ok_or_else(|| SdkError::parse("Failed to resolve tx numeric song id"))?;
    host.kv_set(&kv_key, &id_str);
    Ok(id_str)
}

pub async fn get_track_relations<H: SourceHost + ?Sized>(
    host: &H,
    track: &MusicTrack,
    song_num: i32,
    playlist_num: i32,
) -> SdkResult<TxTrackRelationResult> {
    let Ok(num_id) = resolve_numeric_song_id(host, track).await?.parse::<i64>() else {
        return Ok(TxTrackRelationResult {
            similar_songs: Vec::new(),
            related_playlists: Vec::new(),
        });
    };
    let payload = json!({
        "comm": { "ct": 24, "cv": 0, "uin": "0" },
        "simiSongs": {
            "module": "music.recommend.TrackRelationServer",
            "method": "GetSimilarSongs",
            "param": { "songid": num_id, "songtype": 0, "num": song_num.clamp(1, 30) }
        },
        "relPlaylists": {
            "module": "music.recommend.TrackRelationServer",
            "method": "GetRelatedPlaylist",
            "param": { "songid": num_id, "songtype": 0, "num": playlist_num.clamp(1, 10) }
        }
    })
    .to_string();
    let resp = http_post_json(
        host,
        "https://u.y.qq.com/cgi-bin/musicu.fcg",
        &payload,
        &[("Referer", "https://y.qq.com/"), ("User-Agent", WIN_UA)],
    )
    .await?;
    let body = parse_json_body(&resp)?;

    let mut similar_songs = Vec::new();
    if let Some(simi) = body.get("simiSongs").filter(|s| get_i32(s, "code", -1) == 0) {
        if let Some(vec) = simi.get("data").and_then(|d| d.get("vecSong")).and_then(|v| v.as_array()) {
            let mut seen = HashSet::new();
            for entry in vec {
                let track_obj = entry.get("track").unwrap_or(entry);
                if let Some(t) = parse_track_item(track_obj) {
                    if seen.insert(t.id.clone()) {
                        similar_songs.push(t);
                    }
                }
            }
        }
    }

    let mut related_playlists = Vec::new();
    if let Some(rel) = body.get("relPlaylists").filter(|r| get_i32(r, "code", -1) == 0) {
        if let Some(vec) = rel
            .get("data")
            .and_then(|d| d.get("vecPlaylist"))
            .and_then(|v| v.as_array())
        {
            let mut seen = HashSet::new();
            for item in vec {
                let tid = get_str(item, "tid").trim().to_string();
                if tid.is_empty() || tid == "0" || !seen.insert(tid.clone()) {
                    continue;
                }
                let title = decode_html_entities(get_str(item, "title").trim());
                if title.is_empty() {
                    continue;
                }
                let cover = get_opt_str(item, "cover").map(|c| c.replace("http://", "https://"));
                related_playlists.push(SongListItem {
                    id: tid,
                    name: title,
                    author: decode_html_entities(get_str(item, "creator").trim()),
                    img: cover,
                    play_count: get_opt_str(item, "playCnt"),
                    time: String::new(),
                    total: get_i32(item, "songNum", 0),
                    desc: None,
                    source: "tx".to_string(),
                });
            }
        }
    }

    Ok(TxTrackRelationResult {
        similar_songs,
        related_playlists,
    })
}

pub async fn get_lyric<H: SourceHost + ?Sized>(
    host: &H,
    track: &MusicTrack,
) -> SdkResult<LyricInfo> {
    let num_song_id = resolve_numeric_song_id(host, track)
        .await?
        .parse::<i64>()
        .map_err(|_| SdkError::invalid_input("Invalid tx songId"))?;
    let payload = json!({
        "comm": { "ct": "19", "cv": "1859", "uin": "0" },
        "req": {
            "method": "GetPlayLyricInfo",
            "module": "music.musichallSong.PlayLyricInfo",
            "param": {
                "format": "json", "crypt": 1, "ct": 19, "cv": 1873,
                "interval": 0, "lrc_t": 0, "qrc": 1, "qrc_t": 0,
                "roma": 1, "roma_t": 0, "songID": num_song_id,
                "trans": 1, "trans_t": 0, "type": -1,
            }
        }
    })
    .to_string();
    let resp = http_post_json(
        host,
        "https://u.y.qq.com/cgi-bin/musicu.fcg",
        &payload,
        &[
            ("Referer", "https://y.qq.com"),
            ("User-Agent", "Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/86.0.4240.198 Safari/537.36"),
        ],
    )
    .await?;
    let body = parse_json_body(&resp)?;
    let req = body
        .get("req")
        .ok_or_else(|| SdkError::parse("tx getLyric missing req"))?;
    if get_i32(&body, "code", -1) != 0 || get_i32(req, "code", -1) != 0 {
        return Err(SdkError::parse("tx getLyric failed"));
    }
    let data = req
        .get("data")
        .ok_or_else(|| SdkError::parse("tx getLyric missing data"))?;
    let dec_lrc = qrc_decrypt(host, &get_str(data, "lyric"))?;
    let dec_trans = qrc_decrypt(host, &get_str(data, "trans"))?;
    let dec_roma = qrc_decrypt(host, &get_str(data, "roma"))?;
    let info = parse_qrc_xml_lyric(Some(&dec_lrc), Some(&dec_trans), Some(&dec_roma));
    if info.lyric.trim().is_empty() {
        return Err(SdkError::parse("tx lyric is empty"));
    }
    Ok(info)
}

pub fn build_hot_comments_payload(song_id: &str, page: i32, limit: i32) -> String {
    let effective_limit = clamp_comment_page_size(limit);
    let safe_page = page.max(1);
    json!({
        "comm": {
            "cv": 4747474, "ct": 24, "format": "json",
            "inCharset": "utf-8", "outCharset": "utf-8",
            "notice": 0, "platform": "yqq.json", "needNewCode": 1, "uin": 0,
        },
        "req": {
            "module": "music.globalComment.CommentRead",
            "method": "GetHotCommentList",
            "param": {
                "BizType": 1, "BizId": song_id, "LastCommentSeqNo": "",
                "PageSize": effective_limit, "PageNum": safe_page - 1,
                "HotType": 1, "WithAirborne": 0, "PicEnable": 1,
            }
        }
    })
    .to_string()
}

pub async fn get_comments<H: SourceHost + ?Sized>(
    host: &H,
    track: &MusicTrack,
    page: i32,
    limit: i32,
) -> SdkResult<CommentPageResult> {
    let song_id = resolve_numeric_song_id(host, track).await?;
    let effective_limit = clamp_comment_page_size(limit);
    let safe_page = page.max(1);
    let url = format!(
        "https://c.y.qq.com/base/fcgi-bin/fcg_global_comment_h5.fcg?g_tk_new_20200303=5381&loginUin=0&hostUin=0&format=json&inCharset=utf8&outCharset=utf-8&notice=0&platform=yqq.json&needNewCode=0&cid=205360772&reqtype=2&biztype=1&topid={song_id}&cmd=8&needmusiccrit=0&pagenum={}&pagesize={effective_limit}&lasthotcommentid=&domain=qq.com&ct=24&cv=101010",
        safe_page - 1
    );
    let resp = http_get_text(
        host,
        &url,
        &[("User-Agent", WIN_UA), ("Referer", "https://y.qq.com/")],
    )
    .await?;
    let body = parse_json_body(&resp)?;
    if resp.status_code != 200 || get_i32(&body, "code", -1) != 0 {
        return Err(SdkError::HttpStatus {
            status_code: resp.status_code,
            message: "tx getComments failed".to_string(),
        });
    }
    let comment_obj = body.get("comment").unwrap_or(&Value::Null);
    let total = get_i32(comment_obj, "commenttotal", 0);
    let arr = comment_obj
        .get("commentlist")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let comments = arr
        .iter()
        .map(|it| {
            let sec = get_i64(it, "time", 0);
            let t_ms = if sec > 1_000_000_000 { sec * 1000 } else { 0 };
            let root_id = get_str(it, "rootcommentid");
            let replies = it
                .get("middlecommentcontent")
                .and_then(|v| v.as_array())
                .map(|m_arr| {
                    m_arr
                        .iter()
                        .map(|c| {
                            let nick = get_str(c, "replynick");
                            CommentItem {
                                id: format!("sub_{root_id}_{}", get_str(c, "subcommentid")),
                                text: replace_tx_emojis(&get_str(c, "subcommentcontent")),
                                time_ms: 0,
                                time_str: String::new(),
                                location: None,
                                user_name: nick.chars().skip(1).collect(),
                                avatar: get_opt_str(c, "avatarurl"),
                                liked_count: Some(get_i32(c, "praisenum", 0)),
                                reply: Vec::new(),
                            }
                        })
                        .collect()
                })
                .unwrap_or_default();
            let root_nick = get_str(it, "rootcommentnick");
            CommentItem {
                id: format!("{root_id}_{}", get_str(it, "commentid")),
                text: replace_tx_emojis(&get_str(it, "rootcommentcontent")),
                time_ms: t_ms,
                time_str: if t_ms > 0 {
                    format_unix_ms_ymdh_m(t_ms)
                } else {
                    String::new()
                },
                location: None,
                user_name: root_nick.chars().skip(1).collect(),
                avatar: get_opt_str(it, "avatarurl"),
                liked_count: Some(get_i32(it, "praisenum", 0)),
                reply: replies,
            }
        })
        .collect();
    let max_page = ((total as f64) / (effective_limit as f64)).ceil().max(1.0) as i32;
    Ok(CommentPageResult {
        source: "tx".to_string(),
        comments,
        total,
        page: safe_page,
        limit: effective_limit,
        max_page,
    })
}

fn parse_hot_comment_arr(ja: Option<&Value>) -> Vec<CommentItem> {
    let Some(arr) = ja.and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    arr.iter()
        .map(|it| {
            let sec = get_i64(it, "PubTime", 0);
            let t_ms = if sec > 1_000_000_000 { sec * 1000 } else { 0 };
            CommentItem {
                id: format!("{}_{}", get_str(it, "SeqNo"), get_str(it, "CmId")),
                text: replace_tx_emojis(&get_str(it, "Content")),
                time_ms: t_ms,
                time_str: if t_ms > 0 {
                    format_unix_ms_ymdh_m(t_ms)
                } else {
                    String::new()
                },
                location: get_opt_str(it, "Location"),
                user_name: get_str(it, "Nick"),
                avatar: get_opt_str(it, "Avatar"),
                liked_count: Some(get_i32(it, "PraiseNum", 0)),
                reply: parse_hot_comment_arr(it.get("SubComments")),
            }
        })
        .collect()
}

pub async fn get_hot_comments<H: SourceHost + ?Sized>(
    host: &H,
    track: &MusicTrack,
    page: i32,
    limit: i32,
) -> SdkResult<CommentPageResult> {
    let song_id = resolve_numeric_song_id(host, track).await?;
    let effective_limit = clamp_comment_page_size(limit);
    let safe_page = page.max(1);
    let payload = build_hot_comments_payload(&song_id, safe_page, effective_limit);
    let resp = http_post_json(
        host,
        "https://u.y.qq.com/cgi-bin/musicu.fcg",
        &payload,
        &[
            ("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Safari/537.36 Edg/113.0.0.0"),
            ("Referer", "https://y.qq.com/"),
            ("Origin", "https://y.qq.com"),
        ],
    )
    .await?;
    let body = parse_json_body(&resp)?;
    let req = body.get("req");
    if resp.status_code != 200
        || get_i32(&body, "code", -1) != 0
        || req.map(|r| get_i32(r, "code", -1)).unwrap_or(-1) != 0
    {
        return Err(SdkError::HttpStatus {
            status_code: resp.status_code,
            message: "tx getHotComments failed".to_string(),
        });
    }
    let cl = req
        .unwrap()
        .get("data")
        .and_then(|d| d.get("CommentList"))
        .unwrap_or(&Value::Null);
    let total = get_i32(cl, "Total", 0);
    let max_page = ((total as f64) / (effective_limit as f64)).ceil().max(1.0) as i32;
    Ok(CommentPageResult {
        source: "tx".to_string(),
        comments: parse_hot_comment_arr(cl.get("Comments")),
        total,
        page: safe_page,
        limit: effective_limit,
        max_page,
    })
}

pub async fn get_pic_url<H: SourceHost + ?Sized>(
    _host: &H,
    track: &MusicTrack,
) -> SdkResult<Option<String>> {
    if let Some(img) = track.img.as_ref().filter(|s| !s.trim().is_empty()) {
        return Ok(Some(img.clone()));
    }
    let aid = track.album_mid.as_deref().or(track.album_id.as_deref());
    match aid {
        Some(a) if !a.trim().is_empty() && a != "空" => Ok(Some(format!(
            "https://y.gtimg.cn/music/photo_new/T002R500x500M000{a}.jpg"
        ))),
        _ => Ok(None),
    }
}
