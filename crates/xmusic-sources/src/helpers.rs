use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use regex::Regex;
use serde_json::Value;
use std::sync::OnceLock;
use xmusic_protocol::{SdkError, SdkResult};

pub fn b64_encode(data: &[u8]) -> String {
    BASE64_STD.encode(data)
}

pub fn b64_decode_mime(input: &str) -> SdkResult<Vec<u8>> {
    let mut filtered = Vec::with_capacity(input.len());
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' => filtered.push(b),
            b'-' => filtered.push(b'+'),
            b'_' => filtered.push(b'/'),
            b'=' => filtered.push(b'='),
            _ => {}
        }
    }
    while filtered.len() % 4 != 0 {
        filtered.push(b'=');
    }
    BASE64_STD
        .decode(&filtered)
        .map_err(|e| SdkError::crypto(format!("Base64 decode failed: {e}")))
}

pub fn to_hex(bytes: &[u8], uppercase: bool) -> String {
    const LOWER: &[u8; 16] = b"0123456789abcdef";
    const UPPER: &[u8; 16] = b"0123456789ABCDEF";
    let table = if uppercase { UPPER } else { LOWER };
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(table[(b >> 4) as usize] as char);
        out.push(table[(b & 0x0F) as usize] as char);
    }
    out
}

pub fn from_hex(hex: &str) -> SdkResult<Vec<u8>> {
    let clean = hex.trim();
    let len = clean.len() & !1;
    let bytes = clean.as_bytes();
    let mut out = Vec::with_capacity(len / 2);
    let mut i = 0;
    while i < len {
        let hi = hex_nibble(bytes[i])
            .ok_or_else(|| SdkError::crypto(format!("Invalid hex char at {i}")))?;
        let lo = hex_nibble(bytes[i + 1])
            .ok_or_else(|| SdkError::crypto(format!("Invalid hex char at {}", i + 1)))?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn url_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len() * 3 / 2);
    for b in value.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'*' => {
                out.push(b as char);
            }
            _ => {
                use std::fmt::Write;
                let _ = write!(out, "%{:02X}", b);
            }
        }
    }
    out
}

pub fn url_decode_component(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn decode_html_entities(raw: &str) -> String {
    if raw.is_empty() || !raw.contains('&') {
        return raw.to_string();
    }
    static HEX_RE: OnceLock<Regex> = OnceLock::new();
    static DEC_RE: OnceLock<Regex> = OnceLock::new();
    let hex_re = HEX_RE.get_or_init(|| Regex::new(r"&#[xX]([0-9a-fA-F]+);").unwrap());
    let dec_re = DEC_RE.get_or_init(|| Regex::new(r"&#(\d+);").unwrap());

    let s = raw
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#039;", "'")
        .replace("&apos;", "'")
        .replace("&nbsp;", " ");

    let s = hex_re.replace_all(&s, |caps: &regex::Captures| {
        u32::from_str_radix(&caps[1], 16)
            .ok()
            .and_then(char::from_u32)
            .map(|c| c.to_string())
            .unwrap_or_else(|| caps[0].to_string())
    });

    dec_re
        .replace_all(&s, |caps: &regex::Captures| {
            caps[1]
                .parse::<u32>()
                .ok()
                .and_then(char::from_u32)
                .map(|c| c.to_string())
                .unwrap_or_else(|| caps[0].to_string())
        })
        .into_owned()
}

// JSON convenience extractors matching Android's lenient `JSONObject.opt*` semantics.
pub fn val_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => String::new(),
    }
}

pub fn val_opt_str(v: &Value) -> Option<String> {
    let s = val_str(v);
    if s.trim().is_empty() {
        None
    } else {
        Some(s)
    }
}

pub fn get_str(obj: &Value, key: &str) -> String {
    obj.get(key).map(val_str).unwrap_or_default()
}

pub fn get_opt_str(obj: &Value, key: &str) -> Option<String> {
    obj.get(key).and_then(val_opt_str)
}

pub fn get_i64(obj: &Value, key: &str, default: i64) -> i64 {
    match obj.get(key) {
        Some(Value::Number(n)) => n
            .as_i64()
            .or_else(|| n.as_f64().map(|f| f as i64))
            .unwrap_or(default),
        Some(Value::String(s)) => s.trim().parse::<i64>().unwrap_or(default),
        _ => default,
    }
}

pub fn get_i32(obj: &Value, key: &str, default: i32) -> i32 {
    get_i64(obj, key, default as i64) as i32
}

pub fn get_f64(obj: &Value, key: &str, default: f64) -> f64 {
    match obj.get(key) {
        Some(Value::Number(n)) => n.as_f64().unwrap_or(default),
        Some(Value::String(s)) => s.trim().parse::<f64>().unwrap_or(default),
        _ => default,
    }
}
