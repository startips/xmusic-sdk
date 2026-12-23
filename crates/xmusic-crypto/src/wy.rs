use crate::{
    aes_cbc_encrypt, aes_ecb_decrypt, aes_ecb_encrypt, b64_encode, from_hex, md5_hex,
    rsa_encrypt_no_padding_bytes, to_hex,
};
use std::collections::BTreeMap;
use xmusic_protocol::SdkResult;

pub struct WyCrypto;

impl WyCrypto {
    pub const IV: &'static [u8] = b"0102030405060708";
    pub const PRESET_KEY: &'static [u8] = b"0CoJUm6Qyw8W8jud";
    pub const LINUXAPI_KEY: &'static [u8] = b"rFgB&h#%2?^eDg:Q";
    pub const EAPI_KEY: &'static [u8] = b"e82ckenh8dichen8";
    pub const BASE62: &'static [u8] =
        b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    pub const PUBLIC_KEY_BASE64: &'static str = "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDgtQn2JZ34ZC28NWYpAUd98iZ37BUrX/aKzmFbt7clFSs6sXqHauqKWqdtLkF2KexO40H1YTX8z2lSgBBOAxLsvaklV8k4cBFK9snQXE9/DDaFt6Rr7iVZMldczhC0JNgTz+SHXT6CBHuX3e9SdB1Ua44oncaTWz7OBGLbCiK45wIDAQAB";

    pub fn secret_key_from_random(random_bytes: &[u8]) -> String {
        random_bytes
            .iter()
            .map(|&b| Self::BASE62[(b as usize) % Self::BASE62.len()] as char)
            .collect()
    }

    pub fn weapi(json_text: &str, secret_key: &str) -> SdkResult<BTreeMap<String, String>> {
        let first_pass = aes_cbc_encrypt(json_text.as_bytes(), Self::PRESET_KEY, Self::IV)?;
        let first_b64 = b64_encode(&first_pass);
        let second_pass = aes_cbc_encrypt(first_b64.as_bytes(), secret_key.as_bytes(), Self::IV)?;
        let params = b64_encode(&second_pass);

        let reversed_key: Vec<u8> = secret_key.as_bytes().iter().rev().copied().collect();
        let enc_bytes = rsa_encrypt_no_padding_bytes(&reversed_key, Self::PUBLIC_KEY_BASE64)?;
        let enc_sec_key = to_hex(&enc_bytes, false);

        let mut map = BTreeMap::new();
        map.insert("params".to_string(), params);
        map.insert("encSecKey".to_string(), enc_sec_key);
        Ok(map)
    }

    pub fn linuxapi(json_text: &str) -> SdkResult<BTreeMap<String, String>> {
        let encrypted = aes_ecb_encrypt(json_text.as_bytes(), Self::LINUXAPI_KEY)?;
        let mut map = BTreeMap::new();
        map.insert("eparams".to_string(), to_hex(&encrypted, true));
        Ok(map)
    }

    pub fn eapi(url: &str, json_text: &str) -> SdkResult<BTreeMap<String, String>> {
        let message = format!("nobody{url}use{json_text}md5forencrypt");
        let digest = md5_hex(message.as_bytes());
        let data = format!("{url}-36cd479b6b5-{json_text}-36cd479b6b5-{digest}");
        let encrypted = aes_ecb_encrypt(data.as_bytes(), Self::EAPI_KEY)?;
        let mut map = BTreeMap::new();
        map.insert("params".to_string(), to_hex(&encrypted, true));
        Ok(map)
    }

    pub fn eapi_decrypt(hex_cipher: &str) -> SdkResult<String> {
        let bytes = from_hex(hex_cipher)?;
        let plain = aes_ecb_decrypt(&bytes, Self::EAPI_KEY)?;
        Ok(String::from_utf8_lossy(&plain).into_owned())
    }
}
