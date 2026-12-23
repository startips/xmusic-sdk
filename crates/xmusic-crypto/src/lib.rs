pub mod kg;
pub mod kw;
pub mod mg;
pub mod tx;
pub mod wy;

use aes::{Aes128, Aes192, Aes256};
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyInit, KeyIvInit};
use flate2::read::ZlibDecoder;
use md5::{Digest as _, Md5};
use num_bigint::BigUint;
use regex::Regex;
use sha1::Sha1;
use sha2::Sha256;
use std::io::Read;
use std::sync::OnceLock;
use xmusic_protocol::{SdkError, SdkResult};

pub const MAX_INFLATE_BYTES: usize = 16 * 1024 * 1024;

pub fn md5_hex(data: &[u8]) -> String {
    let digest = Md5::digest(data);
    to_hex(&digest, false)
}

pub fn sha1_hex(data: &[u8]) -> String {
    let digest = Sha1::digest(data);
    to_hex(&digest, false)
}

pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    to_hex(&digest, false)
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

/// Standard Base64 encoding without line breaks.
pub fn b64_encode(data: &[u8]) -> String {
    BASE64_STD.encode(data)
}

/// MIME-tolerant Base64 decoding (ignores whitespace/non-base64 chars and missing `=` padding,
/// matching Java's `Base64.getMimeDecoder()` and Android's `Base64.DEFAULT`).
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

pub fn str2b64(input: &str) -> String {
    b64_encode(input.as_bytes())
}

pub fn hex2b64(hex: &str) -> String {
    if hex.is_empty() {
        return String::new();
    }
    match from_hex(hex) {
        Ok(bytes) => b64_encode(&bytes),
        Err(_) => String::new(),
    }
}

pub fn b642buf_json(input: &str) -> String {
    let Ok(bytes) = b64_decode_mime(input) else {
        return String::new();
    };
    let mut out = String::with_capacity(bytes.len() * 4 + 2);
    out.push('[');
    for (idx, b) in bytes.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        use std::fmt::Write;
        let _ = write!(out, "{b}");
    }
    out.push(']');
    out
}

/// Matches Android `URLDecoder.decode(raw, UTF-8)` followed by lowercase MD5 hex.
pub fn user_api_str2md5(raw: &str) -> String {
    let decoded = url_decode_form(raw);
    md5_hex(decoded.as_bytes())
}

/// Percent-decodes URL strings where `+` is converted to space `' '` (matching Java `URLDecoder`).
pub fn url_decode_form(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Percent-decodes URL strings preserving literal `+` (matching JS `decodeURIComponent`).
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

/// Matches `URLEncoder.encode(value, "UTF-8").replace("+", "%20")`.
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

pub fn zlib_inflate(data: &[u8]) -> SdkResult<Vec<u8>> {
    zlib_inflate_capped(data, MAX_INFLATE_BYTES)
}

pub fn zlib_inflate_capped(data: &[u8], max_bytes: usize) -> SdkResult<Vec<u8>> {
    let mut decoder = ZlibDecoder::new(data);
    let mut out = Vec::with_capacity(data.len().saturating_mul(2).min(max_bytes));
    let mut buf = [0u8; 4096];
    loop {
        match decoder.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if out.len().saturating_add(n) > max_bytes {
                    return Err(SdkError::crypto(format!(
                        "Inflated payload exceeds limit ({max_bytes} bytes)"
                    )));
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(e) => {
                // Match Java Inflater tolerance if partial valid data was inflated before EOF.
                if !out.is_empty() && e.kind() == std::io::ErrorKind::UnexpectedEof {
                    break;
                }
                return Err(SdkError::crypto(format!("zlib inflate failed: {e}")));
            }
        }
    }
    Ok(out)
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

// ============================================================================
// AES-ECB / AES-CBC (PKCS7Padding, supporting 128/192/256-bit keys)
// ============================================================================

pub fn aes_ecb_encrypt(plain: &[u8], key: &[u8]) -> SdkResult<Vec<u8>> {
    match key.len() {
        16 => Ok(ecb::Encryptor::<Aes128>::new_from_slice(key)
            .map_err(|e| SdkError::crypto(e.to_string()))?
            .encrypt_padded_vec_mut::<Pkcs7>(plain)),
        24 => Ok(ecb::Encryptor::<Aes192>::new_from_slice(key)
            .map_err(|e| SdkError::crypto(e.to_string()))?
            .encrypt_padded_vec_mut::<Pkcs7>(plain)),
        32 => Ok(ecb::Encryptor::<Aes256>::new_from_slice(key)
            .map_err(|e| SdkError::crypto(e.to_string()))?
            .encrypt_padded_vec_mut::<Pkcs7>(plain)),
        n => Err(SdkError::crypto(format!("Invalid AES key length: {n}"))),
    }
}

pub fn aes_ecb_decrypt(cipher: &[u8], key: &[u8]) -> SdkResult<Vec<u8>> {
    match key.len() {
        16 => ecb::Decryptor::<Aes128>::new_from_slice(key)
            .map_err(|e| SdkError::crypto(e.to_string()))?
            .decrypt_padded_vec_mut::<Pkcs7>(cipher)
            .map_err(|e| SdkError::crypto(format!("AES-ECB decrypt failed: {e}"))),
        24 => ecb::Decryptor::<Aes192>::new_from_slice(key)
            .map_err(|e| SdkError::crypto(e.to_string()))?
            .decrypt_padded_vec_mut::<Pkcs7>(cipher)
            .map_err(|e| SdkError::crypto(format!("AES-ECB decrypt failed: {e}"))),
        32 => ecb::Decryptor::<Aes256>::new_from_slice(key)
            .map_err(|e| SdkError::crypto(e.to_string()))?
            .decrypt_padded_vec_mut::<Pkcs7>(cipher)
            .map_err(|e| SdkError::crypto(format!("AES-ECB decrypt failed: {e}"))),
        n => Err(SdkError::crypto(format!("Invalid AES key length: {n}"))),
    }
}

pub fn aes_cbc_encrypt(plain: &[u8], key: &[u8], iv: &[u8]) -> SdkResult<Vec<u8>> {
    let mut final_iv = [0u8; 16];
    let copy_len = iv.len().min(16);
    final_iv[..copy_len].copy_from_slice(&iv[..copy_len]);
    match key.len() {
        16 => Ok(cbc::Encryptor::<Aes128>::new_from_slices(key, &final_iv)
            .map_err(|e| SdkError::crypto(e.to_string()))?
            .encrypt_padded_vec_mut::<Pkcs7>(plain)),
        24 => Ok(cbc::Encryptor::<Aes192>::new_from_slices(key, &final_iv)
            .map_err(|e| SdkError::crypto(e.to_string()))?
            .encrypt_padded_vec_mut::<Pkcs7>(plain)),
        32 => Ok(cbc::Encryptor::<Aes256>::new_from_slices(key, &final_iv)
            .map_err(|e| SdkError::crypto(e.to_string()))?
            .encrypt_padded_vec_mut::<Pkcs7>(plain)),
        n => Err(SdkError::crypto(format!("Invalid AES key length: {n}"))),
    }
}

pub fn aes_cbc_decrypt(cipher: &[u8], key: &[u8], iv: &[u8]) -> SdkResult<Vec<u8>> {
    let mut final_iv = [0u8; 16];
    let copy_len = iv.len().min(16);
    final_iv[..copy_len].copy_from_slice(&iv[..copy_len]);
    match key.len() {
        16 => cbc::Decryptor::<Aes128>::new_from_slices(key, &final_iv)
            .map_err(|e| SdkError::crypto(e.to_string()))?
            .decrypt_padded_vec_mut::<Pkcs7>(cipher)
            .map_err(|e| SdkError::crypto(format!("AES-CBC decrypt failed: {e}"))),
        24 => cbc::Decryptor::<Aes192>::new_from_slices(key, &final_iv)
            .map_err(|e| SdkError::crypto(e.to_string()))?
            .decrypt_padded_vec_mut::<Pkcs7>(cipher)
            .map_err(|e| SdkError::crypto(format!("AES-CBC decrypt failed: {e}"))),
        32 => cbc::Decryptor::<Aes256>::new_from_slices(key, &final_iv)
            .map_err(|e| SdkError::crypto(e.to_string()))?
            .decrypt_padded_vec_mut::<Pkcs7>(cipher)
            .map_err(|e| SdkError::crypto(format!("AES-CBC decrypt failed: {e}"))),
        n => Err(SdkError::crypto(format!("Invalid AES key length: {n}"))),
    }
}

/// Exact 1:1 parity with Android `AES.kt` (`__lx_native_call__utils_aes_encrypt`).
/// Note: `user-api-preload.js` maps `aes-128-ecb` to `"AES"`, which in JCE executes `AES/ECB/PKCS5Padding`.
pub fn user_api_aes_encrypt(
    data_b64: &str,
    key_b64: &str,
    iv_b64: &str,
    mode: &str,
) -> SdkResult<String> {
    let data = b64_decode_mime(data_b64)?;
    let key = b64_decode_mime(key_b64)?;
    let mode_upper = mode.to_ascii_uppercase();
    let encrypted = if mode_upper.contains("/CBC/") {
        let iv = if iv_b64.is_empty() {
            vec![0u8; 16]
        } else {
            b64_decode_mime(iv_b64)?
        };
        aes_cbc_encrypt(&data, &key, &iv)?
    } else {
        aes_ecb_encrypt(&data, &key)?
    };
    Ok(b64_encode(&encrypted))
}

// ============================================================================
// RSA Public Key (SPKI DER / PKCS#1 DER) + Raw NoPadding & OAEP-SHA1
// ============================================================================

#[derive(Debug, Clone)]
pub struct RsaPublicKeyComponents {
    pub modulus: BigUint,
    pub exponent: BigUint,
    pub modulus_len: usize,
}

fn read_der_tlv<'a>(buf: &'a [u8], pos: &mut usize) -> SdkResult<(u8, &'a [u8])> {
    if *pos >= buf.len() {
        return Err(SdkError::crypto("Unexpected EOF in DER"));
    }
    let tag = buf[*pos];
    *pos += 1;
    if *pos >= buf.len() {
        return Err(SdkError::crypto("Unexpected EOF reading DER length"));
    }
    let first_len = buf[*pos];
    *pos += 1;
    let len = if (first_len & 0x80) == 0 {
        first_len as usize
    } else {
        let num_bytes = (first_len & 0x7F) as usize;
        if num_bytes == 0 || num_bytes > 4 || *pos + num_bytes > buf.len() {
            return Err(SdkError::crypto("Invalid DER length encoding"));
        }
        let mut l = 0usize;
        for _ in 0..num_bytes {
            l = (l << 8) | (buf[*pos] as usize);
            *pos += 1;
        }
        l
    };
    if *pos + len > buf.len() {
        return Err(SdkError::crypto("DER element exceeds buffer"));
    }
    let slice = &buf[*pos..*pos + len];
    *pos += len;
    Ok((tag, slice))
}

fn parse_pkcs1_rsa_pubkey(der: &[u8]) -> SdkResult<RsaPublicKeyComponents> {
    let mut pos = 0;
    let (tag, seq) = read_der_tlv(der, &mut pos)?;
    if tag != 0x30 {
        return Err(SdkError::crypto("Expected SEQUENCE for RSA public key"));
    }
    let mut spos = 0;
    let (m_tag, m_bytes) = read_der_tlv(seq, &mut spos)?;
    let (e_tag, e_bytes) = read_der_tlv(seq, &mut spos)?;
    if m_tag != 0x02 || e_tag != 0x02 {
        return Err(SdkError::crypto("Expected INTEGER modulus and exponent"));
    }
    let stripped_m = m_bytes
        .iter()
        .position(|&b| b != 0)
        .map(|idx| &m_bytes[idx..])
        .unwrap_or(m_bytes);
    let modulus = BigUint::from_bytes_be(stripped_m);
    let exponent = BigUint::from_bytes_be(e_bytes);
    let modulus_len = stripped_m.len();
    if modulus_len == 0 {
        return Err(SdkError::crypto("Empty RSA modulus"));
    }
    Ok(RsaPublicKeyComponents {
        modulus,
        exponent,
        modulus_len,
    })
}

/// Parses either X.509 SubjectPublicKeyInfo (PEM or raw Base64 DER) or PKCS#1 RSAPublicKey.
pub fn parse_rsa_public_key(public_key_pem_or_b64: &str) -> SdkResult<RsaPublicKeyComponents> {
    let cleaned: String = public_key_pem_or_b64
        .lines()
        .filter(|l| !l.trim().starts_with("-----"))
        .collect::<Vec<_>>()
        .join("");
    let der = b64_decode_mime(&cleaned)?;

    let mut pos = 0;
    let (tag, seq) = read_der_tlv(&der, &mut pos)?;
    if tag != 0x30 {
        return Err(SdkError::crypto("RSA key is not a DER SEQUENCE"));
    }
    let mut spos = 0;
    let (first_tag, _first_val) = read_der_tlv(seq, &mut spos)?;
    if first_tag == 0x02 {
        // Already PKCS#1 RSAPublicKey
        return parse_pkcs1_rsa_pubkey(&der);
    }
    if first_tag == 0x30 {
        // X.509 SubjectPublicKeyInfo: AlgorithmIdentifier followed by BIT STRING
        let (bs_tag, bs_val) = read_der_tlv(seq, &mut spos)?;
        if bs_tag != 0x03 || bs_val.is_empty() {
            return Err(SdkError::crypto("Expected BIT STRING in SPKI"));
        }
        // First byte of BIT STRING is unused bits count (must be 0)
        return parse_pkcs1_rsa_pubkey(&bs_val[1..]);
    }
    Err(SdkError::crypto("Unrecognized RSA public key DER structure"))
}

pub fn rsa_encrypt_no_padding_bytes(
    input: &[u8],
    pubkey_pem_or_b64: &str,
) -> SdkResult<Vec<u8>> {
    let key = parse_rsa_public_key(pubkey_pem_or_b64)?;
    if input.len() > key.modulus_len {
        return Err(SdkError::crypto(format!(
            "RSA input length {} exceeds modulus length {}",
            input.len(),
            key.modulus_len
        )));
    }
    let mut padded = vec![0u8; key.modulus_len];
    let offset = key.modulus_len - input.len();
    padded[offset..].copy_from_slice(input);

    let m = BigUint::from_bytes_be(&padded);
    let c = m.modpow(&key.exponent, &key.modulus);
    let raw = c.to_bytes_be();
    let mut out = vec![0u8; key.modulus_len];
    let copy_len = raw.len().min(key.modulus_len);
    out[key.modulus_len - copy_len..].copy_from_slice(&raw[raw.len() - copy_len..]);
    Ok(out)
}

fn mgf1_sha1(seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut counter: u32 = 0;
    while out.len() < out_len {
        let mut hasher = Sha1::new();
        hasher.update(seed);
        hasher.update(counter.to_be_bytes());
        let block = hasher.finalize();
        let take = (out_len - out.len()).min(block.len());
        out.extend_from_slice(&block[..take]);
        counter += 1;
    }
    out
}

pub fn rsa_encrypt_oaep_sha1_bytes(
    input: &[u8],
    pubkey_pem_or_b64: &str,
    seed: [u8; 20],
) -> SdkResult<Vec<u8>> {
    let key = parse_rsa_public_key(pubkey_pem_or_b64)?;
    let k = key.modulus_len;
    let h_len = 20usize;
    if k < 2 * h_len + 2 || input.len() > k - 2 * h_len - 2 {
        return Err(SdkError::crypto("Message too long for RSA-OAEP-SHA1"));
    }
    let l_hash = Sha1::digest(b"");
    let ps_len = k - input.len() - 2 * h_len - 2;
    let mut db = Vec::with_capacity(k - h_len - 1);
    db.extend_from_slice(&l_hash);
    db.resize(db.len() + ps_len, 0u8);
    db.push(0x01);
    db.extend_from_slice(input);

    let db_mask = mgf1_sha1(&seed, db.len());
    let masked_db: Vec<u8> = db.iter().zip(db_mask.iter()).map(|(a, b)| a ^ b).collect();
    let seed_mask = mgf1_sha1(&masked_db, h_len);
    let masked_seed: Vec<u8> = seed
        .iter()
        .zip(seed_mask.iter())
        .map(|(a, b)| a ^ b)
        .collect();

    let mut em = Vec::with_capacity(k);
    em.push(0x00);
    em.extend_from_slice(&masked_seed);
    em.extend_from_slice(&masked_db);

    let m = BigUint::from_bytes_be(&em);
    let c = m.modpow(&key.exponent, &key.modulus);
    let raw = c.to_bytes_be();
    let mut out = vec![0u8; k];
    let copy_len = raw.len().min(k);
    out[k - copy_len..].copy_from_slice(&raw[raw.len() - copy_len..]);
    Ok(out)
}

/// Exact parity with Android `RSA.encryptRSAToString` (`__lx_native_call__utils_rsa_encrypt`).
pub fn user_api_rsa_encrypt(
    data_b64: &str,
    public_key_b64: &str,
    padding: &str,
    random_seed: [u8; 20],
) -> SdkResult<String> {
    let data = b64_decode_mime(data_b64)?;
    let upper = padding.to_ascii_uppercase();
    let cipher = if upper.contains("OAEP") {
        rsa_encrypt_oaep_sha1_bytes(&data, public_key_b64, random_seed)?
    } else {
        rsa_encrypt_no_padding_bytes(&data, public_key_b64)?
    };
    Ok(b64_encode(&cipher))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{kg::KgCrypto, kw::{KwCrypto, KwLrcTools, KwWbdCrypto}, mg::MgCrypto, tx::{QrcDecoder, TxCrypto}, wy::WyCrypto};

    #[test]
    fn golden_vectors_match_android_and_macos() {
        let raw = include_str!("../../../fixtures/golden_vectors.json");
        let f: serde_json::Value = serde_json::from_str(raw).unwrap();

        // AES
        let plain_b64 = str2b64(f["aes"]["plainUTF8"].as_str().unwrap());
        let key_b64 = str2b64(f["aes"]["keyUTF8"].as_str().unwrap());
        let iv_b64 = str2b64(f["aes"]["ivUTF8"].as_str().unwrap());
        assert_eq!(
            user_api_aes_encrypt(&plain_b64, &key_b64, "", "AES").unwrap(),
            f["aes"]["ecbPkcs7Base64"].as_str().unwrap()
        );
        assert_eq!(
            user_api_aes_encrypt(&plain_b64, &key_b64, "", "AES/CBC/PKCS7Padding").unwrap(),
            f["aes"]["cbcEmptyIvBase64"].as_str().unwrap()
        );
        assert_eq!(
            user_api_aes_encrypt(&plain_b64, &key_b64, &iv_b64, "AES/CBC/PKCS7Padding").unwrap(),
            f["aes"]["cbcExplicitIvBase64"].as_str().unwrap()
        );

        // RSA NoPadding
        assert_eq!(
            user_api_rsa_encrypt(
                &str2b64(f["rsaNoPadding"]["plainReversedSecret"].as_str().unwrap()),
                f["rsaNoPadding"]["publicKeyBase64"].as_str().unwrap(),
                "RSA/ECB/NoPadding",
                [0u8; 20],
            )
            .unwrap(),
            f["rsaNoPadding"]["expectedCipherBase64"].as_str().unwrap()
        );

        // MD5
        assert_eq!(
            user_api_str2md5(f["md5"]["encodedHelloCN"].as_str().unwrap()),
            f["md5"]["expectedHelloCN"].as_str().unwrap()
        );
        assert_eq!(
            user_api_str2md5(f["md5"]["barePlusInput"].as_str().unwrap()),
            f["md5"]["expectedBarePlus"].as_str().unwrap()
        );

        // WY
        let weapi = WyCrypto::weapi(
            f["wyCrypto"]["weapiJson"].as_str().unwrap(),
            f["wyCrypto"]["weapiSecretKey"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(weapi["params"], f["wyCrypto"]["weapiParams"].as_str().unwrap());
        assert_eq!(weapi["encSecKey"], f["wyCrypto"]["weapiEncSecKey"].as_str().unwrap());

        let eapi = WyCrypto::eapi(
            f["wyCrypto"]["eapiUrl"].as_str().unwrap(),
            f["wyCrypto"]["eapiJson"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(eapi["params"], f["wyCrypto"]["eapiParams"].as_str().unwrap());
        let eapi_dec = WyCrypto::eapi_decrypt(&eapi["params"]).unwrap();
        assert!(eapi_dec.starts_with("/api/song/lyric/v1-36cd479b6b5-"));

        let linux = WyCrypto::linuxapi(f["wyCrypto"]["linuxapiJson"].as_str().unwrap()).unwrap();
        assert_eq!(linux["eparams"], f["wyCrypto"]["linuxapiEparams"].as_str().unwrap());

        // TX zzcSign & QRC
        for vec in f["txZzcSign"].as_array().unwrap() {
            assert_eq!(
                TxCrypto::zzc_sign(vec["input"].as_str().unwrap()),
                vec["expected"].as_str().unwrap()
            );
        }
        assert_eq!(
            QrcDecoder::decrypt(f["txQrc"]["encryptedHex"].as_str().unwrap()),
            f["txQrc"]["expectedXml"].as_str().unwrap()
        );

        // KW
        let kw_param = KwWbdCrypto::build_param(r#"{"uid":-1,"devId":"","sids":""}"#, 1_700_000_000_000).unwrap();
        assert_eq!(
            kw_param,
            "data=fUVtuayGJZCdEhq2nLk6FKKrVZDz3Bp%2B9%2FKJcjqV4B4%3D&time=1700000000000&appId=y67sprxhhpws&sign=F7AA15D01C2B02813A08C2C9F9B993A8"
        );
        let kw_decoded = KwWbdCrypto::decode_data("fUVtuayGJZCdEhq2nLk6FKKrVZDz3Bp%2B9%2FKJcjqV4B4%3D").unwrap();
        assert_eq!(kw_decoded["uid"].as_i64(), Some(-1));

        let kw_bytes = b64_decode_mime("dHA9Y29udGVudA0KDQp4nPPMCQsLy8lJDXTNCfN3DvR1LPcMDwrLcQp3s0wNC0sJi3BLyQEA42EMOg==").unwrap();
        assert_eq!(KwCrypto::decode_lyric_bytes(&kw_bytes, true), "[00:01.00]Hello <-100,200>\n");

        let pseudo = KwCrypto::obj_str_to_json("{'name': 'Don't Stop', 'sub': 'Rock \"N\" Roll', 'tags': [{'k': 'v'}]}").unwrap();
        assert_eq!(pseudo["name"].as_str(), Some("Don't Stop"));
        assert_eq!(pseudo["sub"].as_str(), Some(r#"Rock "N" Roll"#));
        assert!(KwLrcTools::parse("[kuwo:13]\n[00:01.00]<0,200>Hi").unwrap().contains("Hi"));

        // KG
        assert_eq!(
            KgCrypto::signature_params("appid=1005&clientver=12029&keyword=Mojito", "android", ""),
            "23d0730a846eda992d36597cbf657c76"
        );
        assert_eq!(
            KgCrypto::signature_params("appid=1058&mid=12345", "web", r#"{"a":1}"#),
            "8cd52e47774e180341d5ab7d7c5767d2"
        );
        let mut cdn_params = std::collections::BTreeMap::new();
        for (k, v) in [("appid", "1058"), ("type", "0"), ("module", "playlist"), ("page", "1"), ("pagesize", "20"), ("specialid", "12345")] {
            cdn_params.insert(k.to_string(), v.to_string());
        }
        assert_eq!(KgCrypto::inf_sign_cdn(&cdn_params), "3d01c6bf7a249d0c5f7b1900441d9ddb");
        let krc_raw = KgCrypto::decode_krc_lyric("a3JjMTjb6kGOA0B3Yb6EHB7jW1mQdtGEFv+9juY3gAyyV56V4tt1d+aOfaI=");
        assert_eq!(krc_raw, "[0,1000]<0,500,0>Hello<500,500,0> World");
        let krc_parsed = KgCrypto::parse_krc_lyric(&krc_raw);
        assert_eq!(krc_parsed.lyric, "[00:00.000]Hello World");
        assert_eq!(krc_parsed.lxlyric, "[00:00.000]<0,500>Hello<500,500> World");

        // MG
        let (mg_sig, mg_dev) = MgCrypto::create_search_signature("1700000000000", "Mojito");
        assert_eq!(mg_sig, "2901288c979b517aa962b60358480026");
        assert_eq!(mg_dev, "963B7AA0D21511ED807EE5846EC87D20");
        assert_eq!(
            MgCrypto::decrypt_mrc("54df50a665a11162e9bdf146c8fc00f05f4fa45d3844ecca6a897d8d906dd96700a74406bc23ea9dd3b9583a12c501c1"),
            "[0,1000](0,500)Hello MRC"
        );
        let (mg_lrc, mg_lx) = MgCrypto::parse_mrc_lyric("[0,1000]Hello(0,500) MRC(500,500)");
        assert_eq!(mg_lrc, "[00:00.000]Hello MRC");
        assert!(mg_lx.contains("<0,500>Hello<500,500> MRC"));
    }
}
