use crate::{b64_decode_mime, decode_html_entities, md5_hex, zlib_inflate};
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::OnceLock;
use xmusic_protocol::LyricInfo;

pub struct KgCrypto;

impl KgCrypto {
    pub const KRC_ENC_KEY: [u8; 16] = [
        0x40, 0x47, 0x61, 0x77, 0x5E, 0x32, 0x74, 0x47, 0x51, 0x36, 0x31, 0x2D, 0xCE, 0xD2, 0x6E,
        0x69,
    ];

    pub fn xor_krc_payload(base64_str: &str) -> Vec<u8> {
        if base64_str.trim().is_empty() {
            return Vec::new();
        }
        let Ok(raw) = b64_decode_mime(base64_str.trim()) else {
            return Vec::new();
        };
        if raw.len() <= 4 {
            return Vec::new();
        }
        raw[4..]
            .iter()
            .enumerate()
            .map(|(i, &b)| b ^ Self::KRC_ENC_KEY[i % 16])
            .collect()
    }

    pub fn decode_krc_lyric(base64_str: &str) -> String {
        let payload = Self::xor_krc_payload(base64_str);
        if payload.is_empty() {
            return String::new();
        }
        match zlib_inflate(&payload) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(_) => String::new(),
        }
    }

    pub fn parse_krc_lyric(raw_krc: &str) -> LyricInfo {
        static HEAD_EXP: OnceLock<Regex> = OnceLock::new();
        static LANG_EXP: OnceLock<Regex> = OnceLock::new();
        static LINE_MS_EXP: OnceLock<Regex> = OnceLock::new();
        static WORD_TIME3_RXP: OnceLock<Regex> = OnceLock::new();
        static WORD_TIME2_RXP: OnceLock<Regex> = OnceLock::new();

        let head_exp = HEAD_EXP.get_or_init(|| Regex::new(r"^.*\[id:\$\w+]\n").unwrap());
        let lang_exp = LANG_EXP.get_or_init(|| Regex::new(r"\[language:([\w=\\/+]+)]\n?").unwrap());
        let line_ms_exp = LINE_MS_EXP.get_or_init(|| Regex::new(r"\[((\d+),\d+)]").unwrap());
        let word_time3 = WORD_TIME3_RXP.get_or_init(|| Regex::new(r"<(\d+,\d+),\d+>").unwrap());
        let word_time2 = WORD_TIME2_RXP.get_or_init(|| Regex::new(r"<\d+,\d+>").unwrap());

        let mut s = raw_krc.replace('\r', "");
        s = head_exp.replace(&s, "").into_owned();

        let mut r_lines: Option<Vec<String>> = None;
        let mut t_lines: Option<Vec<String>> = None;

        if let Some(lang_match) = lang_exp.captures(&s) {
            let lang_b64 = lang_match[1].to_string();
            s = lang_exp.replace(&s, "").into_owned();
            if let Ok(decoded_bytes) = b64_decode_mime(&lang_b64) {
                let decoded_str = String::from_utf8_lossy(&decoded_bytes);
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&decoded_str) {
                    if let Some(content) = val.get("content").and_then(|v| v.as_array()) {
                        for item in content {
                            let Some(lc) = item.get("lyricContent").and_then(|v| v.as_array())
                            else {
                                continue;
                            };
                            let extracted: Vec<String> = lc
                                .iter()
                                .map(|entry| {
                                    entry
                                        .as_array()
                                        .map(|segs| {
                                            segs.iter()
                                                .filter_map(|x| x.as_str())
                                                .collect::<String>()
                                        })
                                        .unwrap_or_default()
                                })
                                .collect();
                            match item.get("type").and_then(|v| v.as_i64()) {
                                Some(0) => r_lines = Some(extracted),
                                Some(1) => t_lines = Some(extracted),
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
                if let Some(m) = line_ms_exp.captures(line) {
                    let ms_total = m[2].parse::<u64>().unwrap_or(0);
                    let ms = ms_total % 1000;
                    let sec_total = ms_total / 1000;
                    let min = sec_total / 60;
                    let sec = sec_total % 60;
                    let time_tag = format!("{min:02}:{sec:02}.{ms:03}");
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

        let lxlyric = decode_html_entities(
            &word_time3.replace_all(&formatted_lines.join("\n"), "<$1>"),
        );
        let lyric = word_time2.replace_all(&lxlyric, "").into_owned();
        let rlyric = decode_html_entities(&r_lines.map(|v| v.join("\n")).unwrap_or_default());
        let tlyric = decode_html_entities(&t_lines.map(|v| v.join("\n")).unwrap_or_default());
        LyricInfo {
            lyric,
            tlyric,
            rlyric,
            lxlyric,
        }
    }

    pub fn signature_params(params: &str, platform: &str, body: &str) -> String {
        let key_param = if platform == "web" {
            "NVPh5oo715z5DIWAeQlhMDsWXXQV4hwt"
        } else {
            "OIlwieks28dk2k092lksi2UIkp"
        };
        let mut list: Vec<&str> = params.split('&').collect();
        list.sort_unstable();
        let raw = format!("{key_param}{}{body}{key_param}", list.join(""));
        md5_hex(raw.as_bytes())
    }

    pub fn inf_sign_cdn(params: &BTreeMap<String, String>) -> String {
        let mut merged = BTreeMap::new();
        merged.insert("srcappid".to_string(), "2919".to_string());
        merged.insert("clientver".to_string(), "20000".to_string());
        for (k, v) in params {
            merged.insert(k.clone(), v.clone());
        }
        let sorted_join: String = merged.iter().map(|(k, v)| format!("{k}={v}")).collect();
        let key = "NVPh5oo715z5DIWAeQlhMDsWXXQV4hwt";
        md5_hex(format!("{key}{sorted_join}{key}").as_bytes())
    }
}
