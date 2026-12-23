use crate::md5_hex;
use regex::Regex;
use std::sync::OnceLock;

pub struct MgCrypto;

impl MgCrypto {
    pub const DEVICE_ID: &'static str = "963B7AA0D21511ED807EE5846EC87D20";
    const SIGNATURE_MD5: &'static str = "6cdc72a439cef99a3418d2a78aa28c73";
    const DELTA: i64 = 2_654_435_769;
    const MIN_LENGTH: usize = 32;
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

    pub fn create_search_signature(timestamp: &str, query_text: &str) -> (String, String) {
        let sign = md5_hex(
            format!(
                "{query_text}{}yyapp2d16148780a1dcc7408e06336b98cfd50{}{timestamp}",
                Self::SIGNATURE_MD5,
                Self::DEVICE_ID
            )
            .as_bytes(),
        );
        (sign, Self::DEVICE_ID.to_string())
    }

    /// Exact 1:1 port of Migu 64-bit signed XXTEA decryption.
    pub fn decrypt_mrc(hex_data: &str) -> String {
        if hex_data.len() < Self::MIN_LENGTH {
            return hex_data.to_string();
        }
        let len = hex_data.len() / 16;
        if len < 1 {
            return hex_data.to_string();
        }
        let mut data = Vec::with_capacity(len);
        for i in 0..len {
            let chunk = &hex_data[i * 16..i * 16 + 16];
            let Ok(u) = u64::from_str_radix(chunk, 16) else {
                return hex_data.to_string();
            };
            data.push(u as i64);
        }

        let mut j2 = data[0];
        let mut j3 = (6i64 + (52i64 / len as i64)).wrapping_mul(Self::DELTA);
        while j3 != 0 {
            let j4 = j3;
            let j5 = (3i64 & (j4 >> 2)) as usize;
            let mut j6 = len - 1;
            while j6 > 0 {
                let j7 = data[j6 - 1];
                let part_a = (j2 ^ j4).wrapping_add(j7 ^ Self::KEY_ARR[(3 & j6) ^ j5]);
                let part_b = ((j7 >> 5) ^ (j2 << 2)).wrapping_add((j2 >> 3) ^ (j7 << 4));
                j2 = data[j6].wrapping_sub(part_a ^ part_b);
                data[j6] = j2;
                j6 -= 1;
            }
            let j8 = data[len - 1];
            let part_a0 = (Self::KEY_ARR[j5] ^ j8).wrapping_add(j2 ^ j4);
            let part_b0 = ((j8 >> 5) ^ (j2 << 2)).wrapping_add((j2 >> 3) ^ (j8 << 4));
            j2 = data[0].wrapping_sub(part_a0 ^ part_b0);
            data[0] = j2;
            j3 = j4.wrapping_sub(Self::DELTA);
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

        let line_time_rxp = LINE_TIME_RXP.get_or_init(|| Regex::new(r"^\s*\[(\d+),\d+]").unwrap());
        let word_time_rxp = WORD_TIME_RXP.get_or_init(|| Regex::new(r"\(\d+,\d+\)").unwrap());
        let word_time_all_rxp =
            WORD_TIME_ALL_RXP.get_or_init(|| Regex::new(r"\((\d+),(\d+)\)").unwrap());

        let clean = raw.replace('\r', "");
        let mut lrc_lines = Vec::new();
        let mut lxlrc_lines = Vec::new();

        for line in clean.split('\n') {
            if line.len() < 6 {
                continue;
            }
            let Some(m) = line_time_rxp.captures(line) else {
                continue;
            };
            let Ok(start_time) = m[1].parse::<i64>() else {
                continue;
            };
            let ms = start_time % 1000;
            let sec_total = start_time / 1000;
            let time_tag = format!("[{:02}:{:02}.{:03}]", sec_total / 60, sec_total % 60, ms);
            let full_match = m.get(0).unwrap();
            let words = &line[full_match.end()..];
            lrc_lines.push(format!("{time_tag}{}", word_time_rxp.replace_all(words, "")));

            let matches: Vec<(i64, i64)> = word_time_all_rxp
                .captures_iter(words)
                .map(|c| {
                    let wt1 = c[1].parse::<i64>().unwrap_or(start_time);
                    let wt2 = c[2].parse::<i64>().unwrap_or(0);
                    (wt1, wt2)
                })
                .collect();
            if matches.is_empty() {
                continue;
            }
            let parts: Vec<&str> = word_time_rxp.split(words).collect();
            let mut sb = String::from(&time_tag);
            for (i, (wt1, wt2)) in matches.iter().enumerate() {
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
}
