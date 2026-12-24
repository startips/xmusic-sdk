use ed25519_dalek::{Signer, SigningKey};
use rand_core::OsRng;
use std::env;
use std::fs;
use std::process::{Command, ExitCode};
use std::sync::Arc;
use xmusic_core::hot_update::{verify_manifest_signature, verify_wasm_payload};
use xmusic_core::wasm_runtime::{now_unix_ms, CompiledWasmBundle, HostHttpClient, SharedKvCache};
use xmusic_core::{XmusicSdk, XmusicSdkConfig};
use xmusic_crypto::{b64_decode_mime, b64_encode, sha256_hex};
use xmusic_protocol::{
    HotUpdateManifest, HttpHeader, SdkError, SdkHttpRequest, SdkHttpResponse, SdkResult,
    PROTOCOL_ABI_VERSION,
};

struct NoopHttp;
impl HostHttpClient for NoopHttp {
    fn execute(&self, req: SdkHttpRequest) -> SdkResult<SdkHttpResponse> {
        Err(SdkError::network(format!(
            "Network disabled in offline CLI command: {}",
            req.url
        )))
    }
}

/// Minimal `curl`-backed HTTP client for live developer smoke tests (zero TLS crate bloat in CLI).
struct CurlHttp;
impl HostHttpClient for CurlHttp {
    fn execute(&self, req: SdkHttpRequest) -> SdkResult<SdkHttpResponse> {
        let mut cmd = Command::new("curl");
        cmd.arg("-sS")
            .arg("-L")
            .arg("--max-time")
            .arg(((req.timeout_ms.max(1000) + 999) / 1000).to_string())
            .arg("-X")
            .arg(req.method.as_str())
            .arg("-w")
            .arg("\n__XMUSIC_HTTP_CODE__:%{http_code}\n__XMUSIC_FINAL_URL__:%{url_effective}");
        for h in &req.headers {
            cmd.arg("-H").arg(format!("{}: {}", h.name, h.value));
        }
        let body_tmp = if let Some(body) = &req.body {
            let path = env::temp_dir().join(format!("xmusic_cli_body_{}.bin", now_unix_ms()));
            fs::write(&path, body).map_err(|e| SdkError::network(e.to_string()))?;
            cmd.arg("--data-binary").arg(format!("@{}", path.display()));
            Some(path)
        } else {
            None
        };
        cmd.arg(&req.url);
        let output = cmd.output().map_err(|e| SdkError::network(e.to_string()))?;
        if let Some(p) = body_tmp {
            let _ = fs::remove_file(p);
        }
        if !output.status.success() {
            return Err(SdkError::network(
                String::from_utf8_lossy(&output.stderr).into_owned(),
            ));
        }
        let marker = b"\n__XMUSIC_HTTP_CODE__:";
        let pos = output
            .stdout
            .windows(marker.len())
            .rposition(|w| w == marker)
            .ok_or_else(|| SdkError::network("Missing curl trailer"))?;
        let body = output.stdout[..pos].to_vec();
        let trailer = String::from_utf8_lossy(&output.stdout[pos + marker.len()..]);
        let mut lines = trailer.lines();
        let status_code = lines
            .next()
            .and_then(|s| s.trim().parse::<u16>().ok())
            .unwrap_or(0);
        let final_url = lines
            .next()
            .and_then(|s| s.strip_prefix("__XMUSIC_FINAL_URL__:"))
            .unwrap_or(&req.url)
            .trim()
            .to_string();
        Ok(SdkHttpResponse {
            status_code,
            status_message: String::new(),
            headers: Vec::<HttpHeader>::new(),
            body,
            final_url,
        })
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage();
        return ExitCode::FAILURE;
    }
    let res = match args[1].as_str() {
        "keygen" => cmd_keygen(),
        "sign" => cmd_sign(&args[2..]),
        "verify" => cmd_verify(&args[2..]),
        "smoke" => cmd_smoke(&args[2..]),
        _ => {
            print_usage();
            Err("Unknown command".to_string())
        }
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn print_usage() {
    eprintln!(
        "xmusic-cli commands:
  keygen
  sign --wasm <file> --version <ver> --wasm-url <url> --out <manifest.json> [--min-core 0.1.0] [--notes <text>]
       (reads private key from env XMUSIC_SOURCES_ED25519_PRIVATE_KEY)
  verify --manifest <manifest.json> --wasm <file> --pubkey <b64>
  smoke [--query <keyword>]"
    );
}

fn parse_flag(args: &[String], name: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == name)
        .map(|w| w[1].clone())
}

fn cmd_keygen() -> Result<(), String> {
    let signing = SigningKey::generate(&mut OsRng);
    let verifying = signing.verifying_key();
    println!("PUBLIC_KEY_B64={}", b64_encode(verifying.as_bytes()));
    println!("PRIVATE_KEY_B64={}", b64_encode(&signing.to_bytes()));
    Ok(())
}

fn cmd_sign(args: &[String]) -> Result<(), String> {
    let wasm_path = parse_flag(args, "--wasm").ok_or("Missing --wasm")?;
    let version = parse_flag(args, "--version").ok_or("Missing --version")?;
    let wasm_url = parse_flag(args, "--wasm-url").ok_or("Missing --wasm-url")?;
    let out_path = parse_flag(args, "--out").ok_or("Missing --out")?;
    let min_core = parse_flag(args, "--min-core").unwrap_or_else(|| "0.1.0".to_string());
    let release_notes = parse_flag(args, "--notes").unwrap_or_default();

    let priv_b64 = env::var("XMUSIC_SOURCES_ED25519_PRIVATE_KEY")
        .map_err(|_| "Env XMUSIC_SOURCES_ED25519_PRIVATE_KEY is required")?;
    let priv_bytes = b64_decode_mime(&priv_b64).map_err(|e| e.to_string())?;
    let priv_arr: [u8; 32] = priv_bytes
        .try_into()
        .map_err(|_| "Private key must be 32 raw Ed25519 seed bytes (base64)")?;
    let signing_key = SigningKey::from_bytes(&priv_arr);

    let wasm_bytes = fs::read(&wasm_path).map_err(|e| format!("Read wasm failed: {e}"))?;
    let sha256 = sha256_hex(&wasm_bytes);
    let wasm_size = wasm_bytes.len() as u64;

    // Sandbox-verify the wasm before signing!
    let compiled = CompiledWasmBundle::compile_and_verify(
        &wasm_bytes,
        false,
        Arc::new(NoopHttp),
        Arc::new(SharedKvCache::new()),
    )
    .map_err(|e| format!("WASM self-test failed before signing: {e}"))?;

    let mut manifest = HotUpdateManifest {
        schema_version: 1,
        abi_version: PROTOCOL_ABI_VERSION,
        sources_version: version,
        min_core_version: min_core,
        wasm_url,
        wasm_sha256: sha256,
        wasm_size,
        published_at_ms: now_unix_ms(),
        release_notes,
        signature_ed25519_b64: String::new(),
    };
    let msg = manifest.canonical_signing_message();
    let sig = signing_key.sign(&msg);
    manifest.signature_ed25519_b64 = b64_encode(&sig.to_bytes());

    // Verify with derived public key as a final guard
    let pub_b64 = b64_encode(signing_key.verifying_key().as_bytes());
    verify_manifest_signature(&manifest, &pub_b64).map_err(|e| e.to_string())?;

    let json_text =
        serde_json::to_string_pretty(&manifest).map_err(|e| format!("Serialize failed: {e}"))?;
    fs::write(&out_path, json_text).map_err(|e| format!("Write manifest failed: {e}"))?;
    println!(
        "Signed {} (embedded={}, size={} bytes, sha256={}) -> {}",
        manifest.sources_version,
        compiled.metadata.sources_version,
        wasm_size,
        manifest.wasm_sha256,
        out_path
    );
    Ok(())
}

fn cmd_verify(args: &[String]) -> Result<(), String> {
    let manifest_path = parse_flag(args, "--manifest").ok_or("Missing --manifest")?;
    let wasm_path = parse_flag(args, "--wasm").ok_or("Missing --wasm")?;
    let pubkey_b64 = parse_flag(args, "--pubkey").ok_or("Missing --pubkey")?;

    let manifest_str =
        fs::read_to_string(&manifest_path).map_err(|e| format!("Read manifest failed: {e}"))?;
    let manifest: HotUpdateManifest =
        serde_json::from_str(&manifest_str).map_err(|e| format!("Parse manifest failed: {e}"))?;
    let wasm_bytes = fs::read(&wasm_path).map_err(|e| format!("Read wasm failed: {e}"))?;

    verify_manifest_signature(&manifest, &pubkey_b64).map_err(|e| e.to_string())?;
    verify_wasm_payload(&manifest, &wasm_bytes).map_err(|e| e.to_string())?;
    let bundle = CompiledWasmBundle::compile_and_verify(
        &wasm_bytes,
        false,
        Arc::new(NoopHttp),
        Arc::new(SharedKvCache::new()),
    )
    .map_err(|e| e.to_string())?;
    println!(
        "OK: verified manifest v{} (plugin v{}, abi={}, sha256={})",
        manifest.sources_version,
        bundle.metadata.sources_version,
        bundle.metadata.abi_version,
        bundle.sha256
    );
    Ok(())
}

fn cmd_smoke(args: &[String]) -> Result<(), String> {
    let query = parse_flag(args, "--query").unwrap_or_else(|| "晴天".to_string());
    let deep = args.iter().any(|a| a == "--deep");
    let sdk = XmusicSdk::new(Arc::new(CurlHttp), XmusicSdkConfig::default())
        .map_err(|e| e.to_string())?;
    let info = sdk.current_sources_info();
    println!(
        "Loaded WASM bundle v{} (builtin={}, abi={}, sha256={})",
        info.version, info.is_builtin, info.abi_version, info.sha256
    );
    let mut ok_count = 0usize;
    let mut sample_tracks = Vec::new();
    for src in sdk.ordered_sources() {
        match sdk.search_music(&src, &query, 1, 5) {
            Ok(res) => {
                ok_count += 1;
                let first = res
                    .list
                    .first()
                    .map(|t| format!("{} - {} ({})", t.name, t.singer, t.id))
                    .unwrap_or_else(|| "<empty>".to_string());
                println!(
                    "  [{src}] search OK: {} tracks (total={}) | top: {first}",
                    res.list.len(),
                    res.total
                );
                if let Some(t) = res.list.first().cloned() {
                    sample_tracks.push(t);
                }
            }
            Err(e) => {
                println!("  [{src}] search WARN: {e}");
            }
        }
        if deep {
            let boards = sdk.get_leaderboards(&src);
            println!(
                "    [{src}] leaderboards: {}",
                match &boards {
                    Ok(v) => format!("OK ({})", v.len()),
                    Err(e) => format!("ERR ({e})"),
                }
            );
            if let Ok(list) = &boards {
                if let Some(first_board) = list.first() {
                    let detail = sdk.get_leaderboard_detail(&src, &first_board.bang_id, 1);
                    println!(
                        "    [{src}] board_detail({}): {}",
                        first_board.name,
                        match detail {
                            Ok(p) => format!("OK ({} tracks)", p.list.len()),
                            Err(e) => format!("ERR ({e})"),
                        }
                    );
                }
            }
            println!(
                "    [{src}] hot_search: {}",
                match sdk.get_hot_search(&src) {
                    Ok(v) => format!("OK ({})", v.len()),
                    Err(e) => format!("ERR ({e})"),
                }
            );
            println!(
                "    [{src}] song_list_tags: {}",
                match sdk.get_song_list_tags(&src) {
                    Ok(t) => format!("OK (groups={}, hot={})", t.tags.len(), t.hot_tags.len()),
                    Err(e) => format!("ERR ({e})"),
                }
            );
            let lists = sdk.get_song_lists(&src, "hot", "", 1);
            println!(
                "    [{src}] song_lists: {}",
                match &lists {
                    Ok(p) => format!("OK ({})", p.list.len()),
                    Err(e) => format!("ERR ({e})"),
                }
            );
            if let Ok(page) = &lists {
                if let Some(first_list) = page.list.first() {
                    let detail = sdk.get_song_list_detail(&src, &first_list.id, 1);
                    println!(
                        "    [{src}] song_list_detail({}): {}",
                        first_list.name,
                        match detail {
                            Ok(d) => format!("OK ({} tracks, total={})", d.list.len(), d.total),
                            Err(e) => format!("ERR ({e})"),
                        }
                    );
                }
            }
            if let Some(track) = sample_tracks.iter().find(|t| t.source == src) {
                println!(
                    "    [{src}] lyric: {}",
                    match sdk.get_lyric(&src, track) {
                        Ok(l) => format!(
                            "OK (lrc={}B, tlrc={}B, rlyric={}B, lx={}B)",
                            l.lyric.len(),
                            l.tlyric.len(),
                            l.rlyric.len(),
                            l.lxlyric.len()
                        ),
                        Err(e) => format!("ERR ({e})"),
                    }
                );
                println!(
                    "    [{src}] comments: {}",
                    match sdk.get_comments(&src, track, 1, 5) {
                        Ok(c) => format!("OK ({} items, total={})", c.comments.len(), c.total),
                        Err(e) => format!("ERR ({e})"),
                    }
                );
                if src == "wy" {
                    println!(
                        "    [wy] related_playlists: {}",
                        match sdk.get_wy_related_playlists(track, 4) {
                            Ok(v) => format!("OK ({})", v.len()),
                            Err(e) => format!("ERR ({e})"),
                        }
                    );
                }
                if src == "tx" {
                    println!(
                        "    [tx] track_relations: {}",
                        match sdk.get_tx_track_relations(track, 8, 4) {
                            Ok(r) => format!(
                                "OK (tracks={}, playlists={})",
                                r.similar_songs.len(),
                                r.related_playlists.len()
                            ),
                            Err(e) => format!("ERR ({e})"),
                        }
                    );
                }
            }
        }
    }
    if deep {
        println!(
            "  [kg] search_tips: {}",
            match sdk.get_search_tips(&query) {
                Ok(v) => format!("OK ({}): {:?}", v.len(), v.iter().take(3).collect::<Vec<_>>()),
                Err(e) => format!("ERR ({e})"),
            }
        );
        if let Some(first) = sample_tracks.first() {
            match sdk.find_other_sources(first, None, 5) {
                Ok(matched) => println!(
                    "  [cross-source] find_other_sources({}:{}): {} matches",
                    first.source,
                    first.name,
                    matched.len()
                ),
                Err(e) => println!("  [cross-source] ERR: {e}"),
            }
        }
    }
    if ok_count == 0 {
        return Err("All 5 sources failed live smoke test".to_string());
    }
    Ok(())
}
