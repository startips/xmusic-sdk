use crate::wasm_runtime::{CompiledWasmBundle, HostHttpClient, SharedKvCache};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use xmusic_crypto::{b64_decode_mime, sha256_hex};
use xmusic_protocol::{
    HotUpdateManifest, HotUpdateOutcome, HotUpdateStatus, HttpHeader, HttpMethod, SdkError,
    SdkHttpRequest, SdkResult, SourcesBundleInfo, PROTOCOL_ABI_VERSION,
};

/// Embedded production Ed25519 verifying public key (Base64 raw 32 bytes).
/// Corresponding private key lives strictly in GitHub Actions Secrets (`XMUSIC_SOURCES_ED25519_PRIVATE_KEY`).
pub const DEFAULT_HOT_UPDATE_PUBKEY_B64: &str = "hCyIWvpEsv3J5lXISteFuGbT3rGztqng8muUflfJdZY=";

const MAX_WASM_BYTES: u64 = 16 * 1024 * 1024;
const CACHED_WASM_FILENAME: &str = "xmusic_sources.wasm";
const CACHED_MANIFEST_FILENAME: &str = "xmusic_sources.manifest.json";

pub fn verify_manifest_signature(
    manifest: &HotUpdateManifest,
    verifying_key_b64: &str,
) -> SdkResult<()> {
    if manifest.schema_version != 1 {
        return Err(SdkError::HotUpdateFailed {
            message: format!("Unsupported manifest schema_version {}", manifest.schema_version),
        });
    }
    if manifest.abi_version != PROTOCOL_ABI_VERSION {
        return Err(SdkError::HotUpdateAbiIncompatible {
            expected: PROTOCOL_ABI_VERSION,
            actual: manifest.abi_version,
        });
    }
    if manifest.wasm_size == 0 || manifest.wasm_size > MAX_WASM_BYTES {
        return Err(SdkError::HotUpdateFailed {
            message: format!("Invalid WASM size: {}", manifest.wasm_size),
        });
    }

    let pub_bytes = b64_decode_mime(verifying_key_b64).map_err(|e| {
        SdkError::HotUpdateSignatureInvalid {
            message: format!("Invalid verifying public key: {e}"),
        }
    })?;
    let key_arr: [u8; 32] = pub_bytes.try_into().map_err(|_| {
        SdkError::HotUpdateSignatureInvalid {
            message: "Ed25519 public key must be 32 bytes".to_string(),
        }
    })?;
    let verifying_key =
        VerifyingKey::from_bytes(&key_arr).map_err(|e| SdkError::HotUpdateSignatureInvalid {
            message: format!("Malformed Ed25519 public key: {e}"),
        })?;

    let sig_bytes = b64_decode_mime(&manifest.signature_ed25519_b64).map_err(|e| {
        SdkError::HotUpdateSignatureInvalid {
            message: format!("Invalid base64 signature: {e}"),
        }
    })?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
        SdkError::HotUpdateSignatureInvalid {
            message: "Ed25519 signature must be 64 bytes".to_string(),
        }
    })?;
    let signature = Signature::from_bytes(&sig_arr);
    let msg = manifest.canonical_signing_message();
    verifying_key
        .verify(&msg, &signature)
        .map_err(|e| SdkError::HotUpdateSignatureInvalid {
            message: format!("Signature verification failed: {e}"),
        })?;
    Ok(())
}

pub fn verify_wasm_payload(manifest: &HotUpdateManifest, wasm_bytes: &[u8]) -> SdkResult<()> {
    if wasm_bytes.len() as u64 != manifest.wasm_size {
        return Err(SdkError::HotUpdateFailed {
            message: format!(
                "WASM size mismatch: expected {}, got {}",
                manifest.wasm_size,
                wasm_bytes.len()
            ),
        });
    }
    let actual_sha = sha256_hex(wasm_bytes);
    if !actual_sha.eq_ignore_ascii_case(manifest.wasm_sha256.trim()) {
        return Err(SdkError::HotUpdateFailed {
            message: format!(
                "WASM SHA-256 mismatch: expected {}, got {actual_sha}",
                manifest.wasm_sha256
            ),
        });
    }
    Ok(())
}

pub fn bundle_info(bundle: &CompiledWasmBundle) -> SourcesBundleInfo {
    SourcesBundleInfo {
        version: bundle.metadata.sources_version.clone(),
        sha256: bundle.sha256.clone(),
        abi_version: bundle.metadata.abi_version,
        is_builtin: bundle.is_builtin,
        loaded_at_ms: bundle.loaded_at_ms,
    }
}

pub struct HotUpdateStorage {
    cache_dir: Option<PathBuf>,
}

impl HotUpdateStorage {
    pub fn new(cache_dir: Option<PathBuf>) -> Self {
        Self { cache_dir }
    }

    fn wasm_path(&self) -> Option<PathBuf> {
        self.cache_dir.as_ref().map(|d| d.join(CACHED_WASM_FILENAME))
    }

    fn manifest_path(&self) -> Option<PathBuf> {
        self.cache_dir
            .as_ref()
            .map(|d| d.join(CACHED_MANIFEST_FILENAME))
    }

    pub fn try_load_cached(
        &self,
        verifying_key_b64: &str,
        http: Arc<dyn HostHttpClient>,
        kv: Arc<SharedKvCache>,
    ) -> Option<CompiledWasmBundle> {
        let wasm_path = self.wasm_path()?;
        let manifest_path = self.manifest_path()?;
        let manifest_str = fs::read_to_string(&manifest_path).ok()?;
        let manifest: HotUpdateManifest = serde_json::from_str(&manifest_str).ok()?;
        if verify_manifest_signature(&manifest, verifying_key_b64).is_err() {
            let _ = self.clear();
            return None;
        }
        let wasm_bytes = fs::read(&wasm_path).ok()?;
        if verify_wasm_payload(&manifest, &wasm_bytes).is_err() {
            let _ = self.clear();
            return None;
        }
        match CompiledWasmBundle::compile_and_verify(&wasm_bytes, false, http, kv) {
            Ok(bundle) => Some(bundle),
            Err(_) => {
                let _ = self.clear();
                None
            }
        }
    }

    pub fn save_atomic(&self, manifest_json: &str, wasm_bytes: &[u8]) -> SdkResult<()> {
        let Some(dir) = &self.cache_dir else {
            return Ok(());
        };
        fs::create_dir_all(dir)
            .map_err(|e| SdkError::HotUpdateFailed { message: format!("mkdir failed: {e}") })?;
        write_atomic(&dir.join(CACHED_WASM_FILENAME), wasm_bytes)?;
        write_atomic(
            &dir.join(CACHED_MANIFEST_FILENAME),
            manifest_json.as_bytes(),
        )?;
        Ok(())
    }

    pub fn clear(&self) -> SdkResult<()> {
        if let Some(p) = self.wasm_path() {
            let _ = fs::remove_file(p);
        }
        if let Some(p) = self.manifest_path() {
            let _ = fs::remove_file(p);
        }
        Ok(())
    }
}

fn write_atomic(target: &Path, bytes: &[u8]) -> SdkResult<()> {
    let tmp = target.with_extension("tmp");
    fs::write(&tmp, bytes).map_err(|e| SdkError::HotUpdateFailed {
        message: format!("Failed to write temp file: {e}"),
    })?;
    fs::rename(&tmp, target).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        SdkError::HotUpdateFailed {
            message: format!("Failed to commit hot-update file: {e}"),
        }
    })
}

pub fn fetch_manifest_and_wasm(
    http: &Arc<dyn HostHttpClient>,
    manifest_url: &str,
    verifying_key_b64: &str,
    current_sha256: &str,
) -> SdkResult<Option<(HotUpdateManifest, String, Vec<u8>)>> {
    let parsed = url::Url::parse(manifest_url.trim()).map_err(|_| SdkError::InvalidInput {
        message: format!("Invalid manifest URL: {manifest_url}"),
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(SdkError::InvalidInput {
            message: "Manifest URL must use http or https".to_string(),
        });
    }

    let resp = http.execute(SdkHttpRequest {
        method: HttpMethod::Get,
        url: manifest_url.trim().to_string(),
        headers: vec![HttpHeader::new("Accept", "application/json")],
        body: None,
        timeout_ms: 15_000,
        enforce_ssrf: false,
    })?;
    if !(200..300).contains(&resp.status_code) {
        return Err(SdkError::HttpStatus {
            status_code: resp.status_code,
            message: "Failed to fetch hot-update manifest".to_string(),
        });
    }
    let manifest_json = resp.body_text();
    let manifest: HotUpdateManifest =
        serde_json::from_str(&manifest_json).map_err(|e| SdkError::Parse {
            message: format!("Invalid hot-update manifest JSON: {e}"),
        })?;
    verify_manifest_signature(&manifest, verifying_key_b64)?;

    if current_sha256.eq_ignore_ascii_case(manifest.wasm_sha256.trim()) {
        return Ok(None);
    }

    let wasm_url = url::Url::parse(manifest.wasm_url.trim()).map_err(|_| {
        SdkError::HotUpdateFailed {
            message: format!("Invalid wasm_url in manifest: {}", manifest.wasm_url),
        }
    })?;
    if !matches!(wasm_url.scheme(), "http" | "https") {
        return Err(SdkError::HotUpdateFailed {
            message: "wasm_url must use http or https".to_string(),
        });
    }
    let wasm_resp = http.execute(SdkHttpRequest {
        method: HttpMethod::Get,
        url: manifest.wasm_url.trim().to_string(),
        headers: vec![],
        body: None,
        timeout_ms: 30_000,
        enforce_ssrf: false,
    })?;
    if !(200..300).contains(&wasm_resp.status_code) {
        return Err(SdkError::HttpStatus {
            status_code: wasm_resp.status_code,
            message: "Failed to download sources.wasm".to_string(),
        });
    }
    verify_wasm_payload(&manifest, &wasm_resp.body)?;
    Ok(Some((manifest, manifest_json, wasm_resp.body)))
}

pub fn make_disabled_outcome(active: &CompiledWasmBundle) -> HotUpdateOutcome {
    HotUpdateOutcome {
        status: HotUpdateStatus::Disabled,
        active_bundle: bundle_info(active),
        message: "Hot updates are disabled in this build".to_string(),
    }
}
