use crate::{
    aes_ecb_decrypt, aes_ecb_encrypt, b64_decode_mime, b64_encode, md5_hex, url_decode_component,
    url_encode, zlib_inflate,
};
use regex::Regex;
use std::sync::OnceLock;
use xmusic_protocol::{SdkError, SdkResult};

pub struct KwCrypto;

impl KwCrypto {
    const YEELION_KEY: &'static [u8] = b"yeelion";

    pub fn obj_str_to_json(raw: &str) -> SdkResult<serde_json::Value> {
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

    pub fn decode_lyric_bytes(raw_data: &[u8], is_get_lyricx: bool) -> String {
        if raw_data.len() < 10 {
            return String::new();
        }
        if !raw_data[..10].eq_ignore_ascii_case(b"tp=content") {
            return String::new();
        }
        let Some(sep_idx) = raw_data.windows(4).position(|w| w == b"\r\n\r\n") else {
            return String::new();
        };
        let compressed = &raw_data[sep_idx + 4..];
        let Ok(lrc_data) = zlib_inflate(compressed) else {
            return String::new();
        };
        let text = String::from_utf8_lossy(&lrc_data).into_owned();
        if !is_get_lyricx {
            return text;
        }
        Self::decode_yeelion_base64(&text)
    }

    pub fn decode_yeelion_base64(text: &str) -> String {
        let Ok(buf_str) = b64_decode_mime(text.trim()) else {
            return String::new();
        };
        let mut output = vec![0u8; buf_str.len()];
        for (i, &b) in buf_str.iter().enumerate() {
            output[i] = b ^ Self::YEELION_KEY[i % Self::YEELION_KEY.len()];
        }
        String::from_utf8_lossy(&output).into_owned()
    }
}

pub struct KwWbdCrypto;

impl KwWbdCrypto {
    pub const AES_KEY_B64: &'static str = "cFcnPcf6Kb85RC1y3V6M5A==";
    pub const APP_ID: &'static str = "y67sprxhhpws";

    pub fn aes_key() -> Vec<u8> {
        b64_decode_mime(Self::AES_KEY_B64).expect("static key")
    }

    pub fn create_sign(data: &str, time: i64) -> String {
        md5_hex(format!("{}{data}{time}", Self::APP_ID).as_bytes()).to_ascii_uppercase()
    }

    pub fn build_param(json_data: &str, time: i64) -> SdkResult<String> {
        let encrypted = aes_ecb_encrypt(json_data.as_bytes(), &Self::aes_key())?;
        let encoded = b64_encode(&encrypted);
        let sign = Self::create_sign(&encoded, time);
        Ok(format!(
            "data={}&time={time}&appId={}&sign={sign}",
            url_encode(&encoded),
            Self::APP_ID
        ))
    }

    pub fn decode_data(base64_result: &str) -> SdkResult<serde_json::Value> {
        let unescaped = url_decode_component(base64_result);
        let cipher_bytes = b64_decode_mime(unescaped.trim())?;
        let plain = aes_ecb_decrypt(&cipher_bytes, &Self::aes_key())?;
        let text = String::from_utf8_lossy(&plain);
        serde_json::from_str(&text)
            .map_err(|e| SdkError::parse(format!("kw wbd decode JSON failed: {e}")))
    }
}

pub struct KwLrcTools;

impl KwLrcTools {
    pub fn tag_line_rxp() -> &'static Regex {
        static RE: OnceLock<Regex> = OnceLock::new();
        RE.get_or_init(|| Regex::new(r"\[(ver|ti|ar|al|offset|by|kuwo):\s*(\S+(?:\s+\S+)*)\s*]").unwrap())
    }

    pub fn word_time_all_rxp() -> &'static Regex {
        static RE: OnceLock<Regex> = OnceLock::new();
        RE.get_or_init(|| Regex::new(r"<(-?\d+),(-?\d+)(?:,-?\d+)?>").unwrap())
    }

    fn word_line_rxp() -> &'static Regex {
        static RE: OnceLock<Regex> = OnceLock::new();
        RE.get_or_init(|| Regex::new(r"^(\[\d{1,2}:.*\d{1,4}])\s*(\S+(?:\s+\S+)*)?\s*$").unwrap())
    }

    pub fn parse(lrc: &str) -> SdkResult<String> {
        let mut offset: i32 = 1;
        let mut offset2: i32 = 1;
        let mut is_ok = true;
        let mut lines = Vec::new();
        let mut tags = Vec::new();

        struct WordInfo {
            start_time: i32,
            end_time: i32,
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
            if let Some(wm) = Self::word_line_rxp().captures(raw_line) {
                let time = wm.get(1).map(|m| m.as_str()).unwrap_or("");
                let mut words = wm.get(2).map(|m| m.as_str()).unwrap_or("").to_string();
                let matches: Vec<(String, i32, i32)> = Self::word_time_all_rxp()
                    .captures_iter(&words)
                    .filter_map(|c| {
                        let a = c.get(1)?.as_str().parse::<i32>().ok()?;
                        let b = c.get(2)?.as_str().parse::<i32>().ok()?;
                        Some((c.get(0)?.as_str().to_string(), a, b))
                    })
                    .collect();
                if matches.is_empty() {
                    continue;
                }
                let mut prev_info: Option<WordInfo> = None;
                for (raw_m, a, b) in matches {
                    let start = ((a + b) / (offset * 2)).abs();
                    let end = ((a - b) / (offset2 * 2)).abs() + start;
                    if let Some(prev) = prev_info.as_mut() {
                        if start < prev.end_time {
                            prev.end_time = start;
                            if prev.start_time > prev.end_time {
                                prev.start_time = prev.end_time;
                            }
                            prev.new_time_str =
                                Some(format!("<{},{}>", prev.start_time, prev.end_time - prev.start_time));
                        }
                    }
                    let info = WordInfo {
                        start_time: start,
                        end_time: end,
                        time_str: format!("<{},{}>", start, end - start),
                        new_time_str: None,
                    };
                    words = words.replacen(&raw_m, &info.time_str, 1);
                    if let Some(prev) = prev_info.as_ref() {
                        if let Some(updated) = prev.new_time_str.as_ref() {
                            words = words.replacen(&prev.time_str, updated, 1);
                        }
                    }
                    prev_info = Some(info);
                }
                lines.push(format!("{time}{words}"));
                continue;
            }
            if let Some(tm) = Self::tag_line_rxp().captures(raw_line) {
                if &tm[1] == "kuwo" {
                    let mut content = tm[2].to_string();
                    if let Some(idx) = content.find("][") {
                        content.truncate(idx);
                    }
                    match i32::from_str_radix(&content, 8) {
                        Ok(octal_val) => {
                            offset = octal_val / 10;
                            offset2 = octal_val % 10;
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
}
