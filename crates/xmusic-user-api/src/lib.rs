pub mod ssrf;

use rand_core::{OsRng, RngCore};
use regex::Regex;
use rquickjs::{Context, Function, Object, Runtime, Value as JsValue};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use xmusic_crypto::{
    b642buf_json, b64_encode, hex2b64, str2b64, url_encode, user_api_aes_encrypt,
    user_api_rsa_encrypt, user_api_str2md5,
};
use xmusic_protocol::{
    HttpHeader, HttpMethod, MusicTrack, ParsedUserApiMeta, ResolvedMusicUrl, SdkError,
    SdkHttpRequest, SdkHttpResponse, SdkResult, UserApiLogEntry, UserApiScriptInfo,
    UserApiSourceCap, UserApiStatus,
};

pub const USER_API_PRELOAD_JS: &str = include_str!("../../../assets/user-api-preload.js");
pub const DEFAULT_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/69.0.3497.100 Safari/537.36";
pub const URL_CACHE_TTL_MS: i64 = 10 * 60 * 1000;
const URL_CACHE_MAX_ENTRIES: usize = 120;
const LOG_RING_MAX_ENTRIES: usize = 256;
const QUALITY_FALLBACK_ORDER: [&str; 4] = ["flac24bit", "flac", "320k", "128k"];

/// Host HTTP callback injected into the QuickJS-NG UserApi runtime.
pub trait UserApiHttpExecutor: Send + Sync + 'static {
    fn execute(&self, req: SdkHttpRequest) -> SdkResult<SdkHttpResponse>;
}

/// Parses `@name`, `@description`, `@version`, `@author`, `@homepage` from script header comment.
pub fn parse_script_header(script: &str) -> Option<ParsedUserApiMeta> {
    static HEADER_RXP: OnceLock<Regex> = OnceLock::new();
    static TAG_RXP: OnceLock<Regex> = OnceLock::new();
    let header_re = HEADER_RXP.get_or_init(|| Regex::new(r"(?s)^/\*.+?\*/").unwrap());
    let tag_re = TAG_RXP.get_or_init(|| Regex::new(r"^\s?\*\s?@(\w+)\s(.+)$").unwrap());

    let trimmed = script.trim_start();
    let header_match = header_re.find(trimmed)?;
    let limits = [
        ("name", 24usize),
        ("description", 36),
        ("author", 56),
        ("homepage", 1024),
        ("version", 36),
    ];
    let mut values: HashMap<&str, String> = HashMap::new();
    for line in header_match.as_str().split(['\n', '\r']) {
        let Some(m) = tag_re.captures(line) else {
            continue;
        };
        let key = &m[1];
        let Some(&(_, max_len)) = limits.iter().find(|&&(k, _)| k == key) else {
            continue;
        };
        let mut v = m[2].trim().to_string();
        if v.chars().count() > max_len {
            let truncated: String = v.chars().take(max_len).collect();
            v = format!("{truncated}...");
        }
        values.insert(
            limits.iter().find(|&&(k, _)| k == key).unwrap().0,
            v,
        );
    }
    Some(ParsedUserApiMeta {
        name: values.remove("name").unwrap_or_default(),
        description: values.remove("description").unwrap_or_default(),
        version: values.remove("version").unwrap_or_default(),
        author: values.remove("author").unwrap_or_default(),
        homepage: values.remove("homepage").unwrap_or_default(),
    })
}

pub fn select_quality(
    preferred: &str,
    track: &MusicTrack,
    supported_by_api: &[String],
) -> String {
    if supported_by_api.is_empty() {
        return preferred.to_string();
    }
    let has_api = |q: &str| supported_by_api.iter().any(|s| s == q);
    let track_quals: Vec<&str> = track
        .qualities
        .iter()
        .map(|q| q.quality_type.as_str())
        .collect();
    let has_track = |q: &str| track_quals.is_empty() || track_quals.contains(&q);

    if has_api(preferred) && has_track(preferred) {
        return preferred.to_string();
    }
    let pref_idx = QUALITY_FALLBACK_ORDER
        .iter()
        .position(|&q| q == preferred)
        .unwrap_or(2);
    for &cand in &QUALITY_FALLBACK_ORDER[pref_idx..] {
        if has_api(cand) && has_track(cand) {
            return cand.to_string();
        }
    }
    for &cand in QUALITY_FALLBACK_ORDER.iter().rev() {
        if has_api(cand) {
            return cand.to_string();
        }
    }
    supported_by_api[0].clone()
}

pub fn merge_headers_case_insensitive(user_headers: &[(String, String)]) -> Vec<HttpHeader> {
    let mut ordered: Vec<(String, String)> = Vec::new();
    let mut put_ci = |k: &str, v: &str| {
        let lower = k.to_ascii_lowercase();
        if let Some(pos) = ordered
            .iter()
            .position(|(ek, _)| ek.to_ascii_lowercase() == lower)
        {
            ordered[pos] = (k.to_string(), v.to_string());
        } else {
            ordered.push((k.to_string(), v.to_string()));
        }
    };
    put_ci("Accept", "application/json");
    put_ci("User-Agent", DEFAULT_USER_AGENT);
    for (k, v) in user_headers {
        put_ci(k, v);
    }
    ordered
        .into_iter()
        .map(|(name, value)| HttpHeader { name, value })
        .collect()
}

pub fn parse_json_or_raw_string(raw: &str) -> Value {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Value::String(raw.to_string());
    }
    let bytes = trimmed.as_bytes();
    let looks_json = (bytes.first() == Some(&b'{') && bytes.last() == Some(&b'}'))
        || (bytes.first() == Some(&b'[') && bytes.last() == Some(&b']'));
    if !looks_json {
        return Value::String(raw.to_string());
    }
    serde_json::from_str::<Value>(trimmed).unwrap_or_else(|_| Value::String(raw.to_string()))
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn random_hex_id() -> String {
    let mut buf = [0u8; 12];
    OsRng.fill_bytes(&mut buf);
    xmusic_crypto::to_hex(&buf, false)
}

enum WorkerCmd {
    LoadScript {
        info: UserApiScriptInfo,
        reply: mpsc::Sender<UserApiStatus>,
    },
    UnloadScript {
        reply: mpsc::Sender<()>,
    },
    InvokeRequest {
        request_key: String,
        payload_json: String,
        reply: mpsc::Sender<SdkResult<Value>>,
    },
    CancelRequest {
        request_key: String,
    },
    TimerFired {
        key: String,
        timeout_id: i64,
    },
    HttpCompleted {
        key: String,
        request_key: String,
        error: Option<String>,
        response: Option<Value>,
    },
    Shutdown,
}

struct CachedUrlEntry {
    resolved: ResolvedMusicUrl,
    cached_at_ms: i64,
}

/// Thread-safe, zero-JIT QuickJS-NG UserApi runtime.
pub struct UserApiRuntime {
    tx: mpsc::Sender<WorkerCmd>,
    status: Arc<Mutex<UserApiStatus>>,
    logs: Arc<Mutex<VecDeque<UserApiLogEntry>>>,
    url_cache: Arc<Mutex<HashMap<String, CachedUrlEntry>>>,
    allow_loopback: Arc<AtomicBool>,
    load_token_seq: AtomicI64,
    req_seq: AtomicU64,
}

impl UserApiRuntime {
    pub fn new(http: Arc<dyn UserApiHttpExecutor>) -> Self {
        let (tx, rx) = mpsc::channel::<WorkerCmd>();
        let status = Arc::new(Mutex::new(UserApiStatus::Idle));
        let logs = Arc::new(Mutex::new(VecDeque::with_capacity(LOG_RING_MAX_ENTRIES)));
        let url_cache = Arc::new(Mutex::new(HashMap::new()));
        let allow_loopback = Arc::new(AtomicBool::new(false));

        let worker_tx = tx.clone();
        let worker_status = Arc::clone(&status);
        let worker_logs = Arc::clone(&logs);
        let worker_loopback = Arc::clone(&allow_loopback);

        thread::Builder::new()
            .name("xmusic-quickjs".to_string())
            .spawn(move || {
                run_js_worker(
                    rx,
                    worker_tx,
                    http,
                    worker_status,
                    worker_logs,
                    worker_loopback,
                );
            })
            .expect("Failed to spawn xmusic-quickjs thread");

        Self {
            tx,
            status,
            logs,
            url_cache,
            allow_loopback,
            load_token_seq: AtomicI64::new(0),
            req_seq: AtomicU64::new(0),
        }
    }

    pub fn set_allow_loopback_for_test(&self, allow: bool) {
        self.allow_loopback.store(allow, Ordering::Relaxed);
    }

    pub fn status(&self) -> UserApiStatus {
        self.status.lock().unwrap().clone()
    }

    pub fn drain_logs(&self) -> Vec<UserApiLogEntry> {
        let mut guard = self.logs.lock().unwrap();
        guard.drain(..).collect()
    }

    pub fn load_script(&self, info: UserApiScriptInfo, timeout_ms: u64) -> UserApiStatus {
        let token = self.load_token_seq.fetch_add(1, Ordering::SeqCst) + 1;
        self.url_cache.lock().unwrap().clear();
        {
            *self.status.lock().unwrap() = UserApiStatus::Initializing {
                api_id: info.id.clone(),
                name: info.name.clone(),
            };
        }
        let (reply_tx, reply_rx) = mpsc::channel();
        let api_id = info.id.clone();
        let api_name = info.name.clone();
        if self
            .tx
            .send(WorkerCmd::LoadScript {
                info,
                reply: reply_tx,
            })
            .is_err()
        {
            return UserApiStatus::Failed {
                api_id,
                name: api_name,
                error: "QuickJS worker stopped".to_string(),
            };
        }
        match reply_rx.recv_timeout(Duration::from_millis(timeout_ms.max(1000))) {
            Ok(st) => st,
            Err(_) => {
                let failed = UserApiStatus::Failed {
                    api_id,
                    name: api_name,
                    error: "Custom source init timed out".to_string(),
                };
                if self.load_token_seq.load(Ordering::SeqCst) == token {
                    *self.status.lock().unwrap() = failed.clone();
                }
                failed
            }
        }
    }

    pub fn unload_script(&self) {
        self.url_cache.lock().unwrap().clear();
        let (reply_tx, reply_rx) = mpsc::channel();
        if self.tx.send(WorkerCmd::UnloadScript { reply: reply_tx }).is_ok() {
            let _ = reply_rx.recv_timeout(Duration::from_secs(2));
        }
    }

    pub fn resolve_music_url(
        &self,
        track: &MusicTrack,
        preferred_quality: &str,
        force_refresh: bool,
    ) -> SdkResult<ResolvedMusicUrl> {
        let st = self.status();
        let (api_id, sources) = match st {
            UserApiStatus::Ready {
                api_id, sources, ..
            } => (api_id, sources),
            UserApiStatus::Failed { error, .. } => {
                return Err(SdkError::UserApiNotReady { message: error });
            }
            UserApiStatus::Idle => {
                return Err(SdkError::UserApiNotReady {
                    message: "No custom source script is active".to_string(),
                });
            }
            UserApiStatus::Initializing { .. } => {
                return Err(SdkError::UserApiNotReady {
                    message: "Custom source is still initializing".to_string(),
                });
            }
        };

        let cap = sources.get(&track.source).ok_or_else(|| {
            SdkError::UserApiFailed {
                message: format!("Active custom source does not support {}", track.source),
            }
        })?;
        if !cap.actions.iter().any(|a| a == "musicUrl") {
            return Err(SdkError::UserApiFailed {
                message: format!(
                    "Active custom source does not support musicUrl for {}",
                    track.source
                ),
            });
        }

        let quality = select_quality(preferred_quality, track, &cap.qualities);
        let cache_key = format!("{api_id}|{}|{quality}", track.id);
        let now_ms = now_unix_ms();

        if force_refresh {
            self.url_cache.lock().unwrap().remove(&cache_key);
        } else {
            let mut cache = self.url_cache.lock().unwrap();
            if let Some(entry) = cache.get(&cache_key) {
                let age = now_ms - entry.cached_at_ms;
                if (0..URL_CACHE_TTL_MS).contains(&age) {
                    return Ok(entry.resolved.clone());
                }
                cache.remove(&cache_key);
            }
        }

        let seq = self.req_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let request_key = format!("req_{}_{seq}", random_hex_id());
        let payload = json!({
            "requestKey": request_key,
            "data": {
                "source": track.source,
                "action": "musicUrl",
                "info": {
                    "type": quality,
                    "musicInfo": track.to_legacy_user_api_json(),
                }
            }
        })
        .to_string();

        let (reply_tx, reply_rx) = mpsc::channel();
        self.tx
            .send(WorkerCmd::InvokeRequest {
                request_key: request_key.clone(),
                payload_json: payload,
                reply: reply_tx,
            })
            .map_err(|_| SdkError::UserApiFailed {
                message: "QuickJS worker stopped".to_string(),
            })?;

        let result_val = match reply_rx.recv_timeout(Duration::from_secs(22)) {
            Ok(Ok(val)) => val,
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                let _ = self.tx.send(WorkerCmd::CancelRequest { request_key });
                return Err(SdkError::Timeout {
                    message: "Custom source request timed out".to_string(),
                });
            }
        };

        let url = result_val
            .get("data")
            .and_then(|d| d.get("url"))
            .and_then(|u| u.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if !url.starts_with("http://") && !url.starts_with("https://") {
            return Err(SdkError::UserApiFailed {
                message: "Custom source returned an invalid stream URL".to_string(),
            });
        }

        let resolved = ResolvedMusicUrl {
            url,
            actual_quality: quality,
        };
        {
            let mut cache = self.url_cache.lock().unwrap();
            if cache.len() >= URL_CACHE_MAX_ENTRIES {
                if let Some(oldest_k) = cache
                    .iter()
                    .min_by_key(|(_, v)| v.cached_at_ms)
                    .map(|(k, _)| k.clone())
                {
                    cache.remove(&oldest_k);
                }
            }
            cache.insert(
                cache_key,
                CachedUrlEntry {
                    resolved: resolved.clone(),
                    cached_at_ms: now_unix_ms(),
                },
            );
        }
        Ok(resolved)
    }
}

impl Drop for UserApiRuntime {
    fn drop(&mut self) {
        let _ = self.tx.send(WorkerCmd::Shutdown);
    }
}

// ============================================================================
// Dedicated Single-Thread QuickJS-NG Worker
// ============================================================================

struct JsEvent {
    action: String,
    data: Option<String>,
}

struct ActiveEnv {
    _runtime: Runtime,
    context: Context,
    key: String,
    api_id: String,
    api_name: String,
    inited: bool,
    init_reply: Option<mpsc::Sender<UserApiStatus>>,
    pending_requests: HashMap<String, mpsc::Sender<SdkResult<Value>>>,
    cancelled_http_keys: Arc<Mutex<HashMap<String, Arc<AtomicBool>>>>,
    js_events: Arc<Mutex<VecDeque<JsEvent>>>,
}

fn push_log(logs: &Arc<Mutex<VecDeque<UserApiLogEntry>>>, level: &str, message: String) {
    let mut guard = logs.lock().unwrap();
    if guard.len() >= LOG_RING_MAX_ENTRIES {
        guard.pop_front();
    }
    guard.push_back(UserApiLogEntry {
        level: level.to_string(),
        message,
        timestamp_ms: now_unix_ms(),
    });
}

fn run_js_worker(
    rx: mpsc::Receiver<WorkerCmd>,
    tx: mpsc::Sender<WorkerCmd>,
    http: Arc<dyn UserApiHttpExecutor>,
    shared_status: Arc<Mutex<UserApiStatus>>,
    shared_logs: Arc<Mutex<VecDeque<UserApiLogEntry>>>,
    allow_loopback: Arc<AtomicBool>,
) {
    let mut env: Option<ActiveEnv> = None;

    while let Ok(cmd) = rx.recv() {
        match cmd {
            WorkerCmd::Shutdown => break,
            WorkerCmd::UnloadScript { reply } => {
                if let Some(mut old) = env.take() {
                    cancel_env(&mut old, "API source unloaded");
                }
                *shared_status.lock().unwrap() = UserApiStatus::Idle;
                let _ = reply.send(());
            }
            WorkerCmd::LoadScript { info, reply } => {
                if let Some(mut old) = env.take() {
                    cancel_env(&mut old, "API source changed");
                }
                match create_and_load_env(
                    info,
                    reply,
                    &tx,
                    &http,
                    &shared_logs,
                    &allow_loopback,
                ) {
                    Ok(mut new_env) => {
                        drain_js_events(
                            &mut new_env,
                            &tx,
                            &http,
                            &shared_status,
                            &shared_logs,
                            &allow_loopback,
                        );
                        env = Some(new_env);
                    }
                    Err((failed_status, maybe_reply)) => {
                        *shared_status.lock().unwrap() = failed_status.clone();
                        if let Some(r) = maybe_reply {
                            let _ = r.send(failed_status);
                        }
                    }
                }
            }
            WorkerCmd::InvokeRequest {
                request_key,
                payload_json,
                reply,
            } => {
                if let Some(active) = env.as_mut() {
                    active.pending_requests.insert(request_key, reply);
                    call_lx_native(active, "request", &payload_json, &shared_logs);
                    pump_jobs_and_events(
                        active,
                        &tx,
                        &http,
                        &shared_status,
                        &shared_logs,
                        &allow_loopback,
                    );
                } else {
                    let _ = reply.send(Err(SdkError::UserApiNotReady {
                        message: "No script loaded".to_string(),
                    }));
                }
            }
            WorkerCmd::CancelRequest { request_key } => {
                if let Some(active) = env.as_mut() {
                    active.pending_requests.remove(&request_key);
                    let quoted = serde_json::to_string(&request_key).unwrap_or(request_key);
                    call_lx_native(active, "cancelUserApiRequest", &quoted, &shared_logs);
                    pump_jobs_and_events(
                        active,
                        &tx,
                        &http,
                        &shared_status,
                        &shared_logs,
                        &allow_loopback,
                    );
                }
            }
            WorkerCmd::TimerFired { key, timeout_id } => {
                if let Some(active) = env.as_mut() {
                    if active.key == key {
                        call_lx_native_int(active, "__set_timeout__", timeout_id, &shared_logs);
                        pump_jobs_and_events(
                            active,
                            &tx,
                            &http,
                            &shared_status,
                            &shared_logs,
                            &allow_loopback,
                        );
                    }
                }
            }
            WorkerCmd::HttpCompleted {
                key,
                request_key,
                error,
                response,
            } => {
                if let Some(active) = env.as_mut() {
                    if active.key == key {
                        active
                            .cancelled_http_keys
                            .lock()
                            .unwrap()
                            .remove(&request_key);
                        let payload = json!({
                            "requestKey": request_key,
                            "error": error,
                            "response": response,
                        })
                        .to_string();
                        call_lx_native(active, "response", &payload, &shared_logs);
                        pump_jobs_and_events(
                            active,
                            &tx,
                            &http,
                            &shared_status,
                            &shared_logs,
                            &allow_loopback,
                        );
                    }
                }
            }
        }
    }
}

fn cancel_env(env: &mut ActiveEnv, reason: &str) {
    for (_, flag) in env.cancelled_http_keys.lock().unwrap().drain() {
        flag.store(true, Ordering::Relaxed);
    }
    for (_, ch) in env.pending_requests.drain() {
        let _ = ch.send(Err(SdkError::UserApiFailed {
            message: reason.to_string(),
        }));
    }
    if let Some(r) = env.init_reply.take() {
        let _ = r.send(UserApiStatus::Failed {
            api_id: env.api_id.clone(),
            name: env.api_name.clone(),
            error: reason.to_string(),
        });
    }
}

fn create_and_load_env(
    info: UserApiScriptInfo,
    reply: mpsc::Sender<UserApiStatus>,
    worker_tx: &mpsc::Sender<WorkerCmd>,
    _http: &Arc<dyn UserApiHttpExecutor>,
    shared_logs: &Arc<Mutex<VecDeque<UserApiLogEntry>>>,
    _allow_loopback: &Arc<AtomicBool>,
) -> Result<ActiveEnv, (UserApiStatus, Option<mpsc::Sender<UserApiStatus>>)> {
    let runtime = Runtime::new().map_err(|e| {
        (
            UserApiStatus::Failed {
                api_id: info.id.clone(),
                name: info.name.clone(),
                error: format!("QuickJS Runtime::new failed: {e}"),
            },
            Some(reply.clone()),
        )
    })?;
    // Cap JS memory to 64 MiB and stack to 2 MiB for sandbox safety
    runtime.set_memory_limit(64 * 1024 * 1024);
    runtime.set_max_stack_size(2 * 1024 * 1024);

    let context = Context::full(&runtime).map_err(|e| {
        (
            UserApiStatus::Failed {
                api_id: info.id.clone(),
                name: info.name.clone(),
                error: format!("QuickJS Context::full failed: {e}"),
            },
            Some(reply.clone()),
        )
    })?;

    let key = random_hex_id();
    let js_events = Arc::new(Mutex::new(VecDeque::<JsEvent>::new()));

    let bind_res: Result<(), String> = context.with(|ctx| {
        let globals = ctx.globals();

        // Console binding
        let console_obj = Object::new(ctx.clone()).map_err(|e| e.to_string())?;
        for level in ["log", "info", "warn", "error", "debug"] {
            let logs_c = Arc::clone(shared_logs);
            let lvl = level.to_string();
            let f = Function::new(ctx.clone(), move |args: rquickjs::function::Rest<JsValue>| {
                let parts: Vec<String> = args
                    .0
                    .iter()
                    .map(|v| format_js_val(v))
                    .collect();
                push_log(&logs_c, &lvl, parts.join(" "));
            })
            .map_err(|e| e.to_string())?;
            console_obj.set(level, f).map_err(|e| e.to_string())?;
        }
        globals.set("console", console_obj).map_err(|e| e.to_string())?;

        // __lx_native_call__(key, action, jsonData)
        {
            let expected_key = key.clone();
            let events_c = Arc::clone(&js_events);
            let f = Function::new(
                ctx.clone(),
                move |k: String, action: String, data: Option<String>| {
                    if k == expected_key {
                        events_c.lock().unwrap().push_back(JsEvent { action, data });
                    }
                },
            )
            .map_err(|e| e.to_string())?;
            globals
                .set("__lx_native_call__", f)
                .map_err(|e| e.to_string())?;
        }

        // __lx_native_call__set_timeout(id, delayMs)
        {
            let expected_key = key.clone();
            let tx_c = worker_tx.clone();
            let f = Function::new(ctx.clone(), move |id: i64, delay_ms: f64| {
                let ms = delay_ms.max(0.0).min(600_000.0) as u64;
                let k = expected_key.clone();
                let tx_t = tx_c.clone();
                thread::spawn(move || {
                    if ms > 0 {
                        thread::sleep(Duration::from_millis(ms));
                    }
                    let _ = tx_t.send(WorkerCmd::TimerFired {
                        key: k,
                        timeout_id: id,
                    });
                });
            })
            .map_err(|e| e.to_string())?;
            globals
                .set("__lx_native_call__set_timeout", f)
                .map_err(|e| e.to_string())?;
        }

        // Crypto & encoding helpers
        globals
            .set(
                "__lx_native_call__utils_str2b64",
                Function::new(ctx.clone(), |s: String| str2b64(&s)).map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
        globals
            .set(
                "__lx_native_call__utils_hex2b64",
                Function::new(ctx.clone(), |h: String| hex2b64(&h)).map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
        globals
            .set(
                "__lx_native_call__utils_b642buf",
                Function::new(ctx.clone(), |b: String| b642buf_json(&b))
                    .map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
        globals
            .set(
                "__lx_native_call__utils_str2md5",
                Function::new(ctx.clone(), |s: String| user_api_str2md5(&s))
                    .map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
        globals
            .set(
                "__lx_native_call__utils_aes_encrypt",
                Function::new(
                    ctx.clone(),
                    |data: String, k: String, iv: String, mode: String| {
                        user_api_aes_encrypt(&data, &k, &iv, &mode).unwrap_or_default()
                    },
                )
                .map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
        globals
            .set(
                "__lx_native_call__utils_rsa_encrypt",
                Function::new(
                    ctx.clone(),
                    |data: String, pubkey: String, padding: String| {
                        let mut seed = [0u8; 20];
                        OsRng.fill_bytes(&mut seed);
                        user_api_rsa_encrypt(&data, &pubkey, &padding, seed).unwrap_or_default()
                    },
                )
                .map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;

        // Evaluate preload
        ctx.eval::<(), _>(USER_API_PRELOAD_JS)
            .map_err(|e| format!("Preload error: {}", describe_js_err(&ctx, e)))?;

        // Invoke lx_setup(...)
        let setup_fn: Function = globals
            .get("lx_setup")
            .map_err(|e| format!("lx_setup missing: {e}"))?;
        let mut setup_args = rquickjs::function::Args::new(ctx.clone(), 8);
        setup_args
            .push_args([
                key.clone(),
                info.id.clone(),
                info.name.clone(),
                info.description.clone(),
                info.version.clone(),
                info.author.clone(),
                info.homepage.clone(),
                info.script.clone(),
            ])
            .map_err(|e| format!("lx_setup args failed: {}", describe_js_err(&ctx, e)))?;
        setup_fn
            .call_arg::<()>(setup_args)
            .map_err(|e| format!("lx_setup failed: {}", describe_js_err(&ctx, e)))?;

        // Evaluate user script
        if let Err(e) = ctx.eval::<(), _>(info.script.as_str()) {
            let err_msg = describe_js_err(&ctx, e);
            push_log(shared_logs, "error", format!("Script eval error: {err_msg}"));
            if let Ok(native_fn) = globals.get::<_, Function>("__lx_native__") {
                let _ = native_fn.call::<_, ()>((key.clone(), "__run_error__"));
            }
            return Err(err_msg);
        }
        Ok(())
    });

    // Pump microtasks (Promise callbacks from lx.send(EVENT_NAMES.inited, ...))
    while runtime.is_job_pending() {
        let _ = runtime.execute_pending_job();
    }

    if let Err(err_msg) = bind_res {
        // Check if script already called init before throwing
        let had_init = js_events
            .lock()
            .unwrap()
            .iter()
            .any(|ev| ev.action == "init");
        if !had_init {
            return Err((
                UserApiStatus::Failed {
                    api_id: info.id,
                    name: info.name,
                    error: err_msg,
                },
                Some(reply),
            ));
        }
    }

    Ok(ActiveEnv {
        _runtime: runtime,
        context,
        key,
        api_id: info.id,
        api_name: info.name,
        inited: false,
        init_reply: Some(reply),
        pending_requests: HashMap::new(),
        cancelled_http_keys: Arc::new(Mutex::new(HashMap::new())),
        js_events,
    })
}

fn describe_js_err(ctx: &rquickjs::Ctx<'_>, err: rquickjs::Error) -> String {
    if matches!(err, rquickjs::Error::Exception) {
        let exc = ctx.catch();
        if let Some(obj) = exc.as_object() {
            if let Ok(msg) = obj.get::<_, String>("message") {
                return msg;
            }
        }
        return format_js_val(&exc);
    }
    err.to_string()
}

fn format_js_val(v: &JsValue<'_>) -> String {
    if let Some(s) = v.as_string() {
        s.to_string().unwrap_or_default()
    } else if let Some(b) = v.as_bool() {
        b.to_string()
    } else if let Some(i) = v.as_int() {
        i.to_string()
    } else if let Some(f) = v.as_float() {
        f.to_string()
    } else if v.is_null() {
        "null".to_string()
    } else if v.is_undefined() {
        "undefined".to_string()
    } else {
        format!("{:?}", v.type_of())
    }
}

fn call_lx_native(
    env: &mut ActiveEnv,
    action: &str,
    data_json: &str,
    shared_logs: &Arc<Mutex<VecDeque<UserApiLogEntry>>>,
) {
    let key = env.key.clone();
    let act = action.to_string();
    let dat = data_json.to_string();
    env.context.with(|ctx| {
        if let Ok(f) = ctx.globals().get::<_, Function>("__lx_native__") {
            if let Err(e) = f.call::<_, ()>((key, act, dat)) {
                let msg = describe_js_err(&ctx, e);
                push_log(shared_logs, "error", format!("Call script error: {msg}"));
            }
        }
    });
}

fn call_lx_native_int(
    env: &mut ActiveEnv,
    action: &str,
    val: i64,
    shared_logs: &Arc<Mutex<VecDeque<UserApiLogEntry>>>,
) {
    let key = env.key.clone();
    let act = action.to_string();
    env.context.with(|ctx| {
        if let Ok(f) = ctx.globals().get::<_, Function>("__lx_native__") {
            if let Err(e) = f.call::<_, ()>((key, act, val)) {
                let msg = describe_js_err(&ctx, e);
                push_log(shared_logs, "error", format!("Timer callback error: {msg}"));
            }
        }
    });
}

fn pump_jobs_and_events(
    env: &mut ActiveEnv,
    worker_tx: &mpsc::Sender<WorkerCmd>,
    http: &Arc<dyn UserApiHttpExecutor>,
    shared_status: &Arc<Mutex<UserApiStatus>>,
    shared_logs: &Arc<Mutex<VecDeque<UserApiLogEntry>>>,
    allow_loopback: &Arc<AtomicBool>,
) {
    let start = Instant::now();
    while env._runtime.is_job_pending() && start.elapsed() < Duration::from_secs(2) {
        if env._runtime.execute_pending_job().is_err() {
            break;
        }
    }
    drain_js_events(env, worker_tx, http, shared_status, shared_logs, allow_loopback);
}

fn drain_js_events(
    env: &mut ActiveEnv,
    worker_tx: &mpsc::Sender<WorkerCmd>,
    http: &Arc<dyn UserApiHttpExecutor>,
    shared_status: &Arc<Mutex<UserApiStatus>>,
    shared_logs: &Arc<Mutex<VecDeque<UserApiLogEntry>>>,
    allow_loopback: &Arc<AtomicBool>,
) {
    loop {
        let maybe_ev = env.js_events.lock().unwrap().pop_front();
        let Some(ev) = maybe_ev else {
            break;
        };
        match ev.action.as_str() {
            "init" => {
                if env.inited {
                    continue;
                }
                env.inited = true;
                let st = parse_init_status(
                    &env.api_id,
                    &env.api_name,
                    ev.data.as_deref().unwrap_or(""),
                );
                *shared_status.lock().unwrap() = st.clone();
                if let Some(r) = env.init_reply.take() {
                    let _ = r.send(st);
                }
            }
            "response" => {
                if let Some(raw) = ev.data {
                    if let Ok(obj) = serde_json::from_str::<Value>(&raw) {
                        let req_key = obj
                            .get("requestKey")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        if let Some(reply) = env.pending_requests.remove(&req_key) {
                            if obj.get("status").and_then(|v| v.as_bool()).unwrap_or(false) {
                                let res = obj.get("result").cloned().unwrap_or_else(|| json!({}));
                                let _ = reply.send(Ok(res));
                            } else {
                                let msg = obj
                                    .get("errorMessage")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("Custom source request failed")
                                    .to_string();
                                let _ = reply.send(Err(SdkError::UserApiFailed { message: msg }));
                            }
                        }
                    }
                }
            }
            "request" => {
                if let Some(raw) = ev.data {
                    spawn_script_http_request(
                        env,
                        &raw,
                        worker_tx,
                        http,
                        allow_loopback,
                    );
                }
            }
            "cancelRequest" => {
                if let Some(raw) = ev.data {
                    let req_key = serde_json::from_str::<String>(&raw).unwrap_or(raw);
                    if let Some(flag) = env.cancelled_http_keys.lock().unwrap().remove(&req_key) {
                        flag.store(true, Ordering::Relaxed);
                    }
                }
            }
            "showUpdateAlert" => {
                push_log(shared_logs, "info", format!("Update alert: {:?}", ev.data));
            }
            _ => {}
        }
    }
}

fn parse_init_status(api_id: &str, api_name: &str, raw: &str) -> UserApiStatus {
    let Ok(obj) = serde_json::from_str::<Value>(raw) else {
        return UserApiStatus::Failed {
            api_id: api_id.to_string(),
            name: api_name.to_string(),
            error: "Malformed init payload".to_string(),
        };
    };
    if !obj.get("status").and_then(|v| v.as_bool()).unwrap_or(false) {
        let err = obj
            .get("errorMessage")
            .and_then(|v| v.as_str())
            .unwrap_or("Script init failed")
            .to_string();
        return UserApiStatus::Failed {
            api_id: api_id.to_string(),
            name: api_name.to_string(),
            error: err,
        };
    }
    let mut sources = HashMap::new();
    if let Some(map) = obj
        .get("info")
        .and_then(|i| i.get("sources"))
        .and_then(|s| s.as_object())
    {
        for (src, cap_val) in map {
            if cap_val.get("type").and_then(|v| v.as_str()) != Some("music") {
                continue;
            }
            let actions = cap_val
                .get("actions")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().filter(|s| !s.is_empty()).map(ToString::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let qualities = cap_val
                .get("qualitys")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().filter(|s| !s.is_empty()).map(ToString::to_string))
                        .collect()
                })
                .unwrap_or_default();
            sources.insert(src.clone(), UserApiSourceCap { actions, qualities });
        }
    }
    UserApiStatus::Ready {
        api_id: api_id.to_string(),
        name: api_name.to_string(),
        sources,
    }
}

fn spawn_script_http_request(
    env: &ActiveEnv,
    raw_json: &str,
    worker_tx: &mpsc::Sender<WorkerCmd>,
    http: &Arc<dyn UserApiHttpExecutor>,
    allow_loopback: &Arc<AtomicBool>,
) {
    let Ok(payload) = serde_json::from_str::<Value>(raw_json) else {
        return;
    };
    let request_key = payload
        .get("requestKey")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let url = payload
        .get("url")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if request_key.is_empty() {
        return;
    }
    let options = payload.get("options").cloned();
    let cancel_flag = Arc::new(AtomicBool::new(false));
    env.cancelled_http_keys
        .lock()
        .unwrap()
        .insert(request_key.clone(), Arc::clone(&cancel_flag));

    let active_key = env.key.clone();
    let tx_c = worker_tx.clone();
    let http_c = Arc::clone(http);
    let allow_lb = allow_loopback.load(Ordering::Relaxed);

    thread::spawn(move || {
        if cancel_flag.load(Ordering::Relaxed) {
            let _ = tx_c.send(WorkerCmd::HttpCompleted {
                key: active_key,
                request_key,
                error: Some("Canceled".to_string()),
                response: None,
            });
            return;
        }
        let outcome = execute_script_http(&url, options.as_ref(), &http_c, allow_lb);
        if cancel_flag.load(Ordering::Relaxed) {
            let _ = tx_c.send(WorkerCmd::HttpCompleted {
                key: active_key,
                request_key,
                error: Some("Canceled".to_string()),
                response: None,
            });
            return;
        }
        match outcome {
            Ok(resp_json) => {
                let _ = tx_c.send(WorkerCmd::HttpCompleted {
                    key: active_key,
                    request_key,
                    error: None,
                    response: Some(resp_json),
                });
            }
            Err(err) => {
                let _ = tx_c.send(WorkerCmd::HttpCompleted {
                    key: active_key,
                    request_key,
                    error: Some(err.to_string()),
                    response: None,
                });
            }
        }
    });
}

fn execute_script_http(
    url: &str,
    options: Option<&Value>,
    http: &Arc<dyn UserApiHttpExecutor>,
    allow_loopback: bool,
) -> SdkResult<Value> {
    ssrf::validate_script_url(url, allow_loopback)?;

    let method = options
        .and_then(|o| o.get("method"))
        .and_then(|v| v.as_str())
        .map(HttpMethod::from_str_lossy)
        .unwrap_or(HttpMethod::Get);
    let timeout_ms = options
        .and_then(|o| o.get("timeout"))
        .and_then(|v| v.as_u64())
        .unwrap_or(18_000)
        .clamp(1_000, 60_000) as u32;
    let is_binary = options
        .and_then(|o| o.get("binary"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let mut user_headers = Vec::new();
    if let Some(hmap) = options.and_then(|o| o.get("headers")).and_then(|v| v.as_object()) {
        for (k, v) in hmap {
            if !v.is_null() {
                let val_str = match v {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                user_headers.push((k.clone(), val_str));
            }
        }
    }
    let mut headers = merge_headers_case_insensitive(&user_headers);
    let has_ct = |hdrs: &[HttpHeader]| {
        hdrs.iter()
            .any(|h| h.name.eq_ignore_ascii_case("content-type"))
    };

    let body: Option<Vec<u8>> = if matches!(method, HttpMethod::Get | HttpMethod::Head) {
        None
    } else if let Some(form_obj) = options.and_then(|o| o.get("form")).and_then(|v| v.as_object()) {
        if !has_ct(&headers) {
            headers.push(HttpHeader::new(
                "Content-Type",
                "application/x-www-form-urlencoded",
            ));
        }
        let encoded: String = form_obj
            .iter()
            .map(|(k, v)| {
                let vs = match v {
                    Value::Null => String::new(),
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                format!("{}={}", url_encode(k), url_encode(&vs))
            })
            .collect::<Vec<_>>()
            .join("&");
        Some(encoded.into_bytes())
    } else if let Some(fd_obj) = options
        .and_then(|o| o.get("formData"))
        .and_then(|v| v.as_object())
    {
        let boundary = format!("----XmusicBoundary{}", random_hex_id());
        headers.retain(|h| !h.name.eq_ignore_ascii_case("content-type"));
        headers.push(HttpHeader::new(
            "Content-Type",
            format!("multipart/form-data; boundary={boundary}"),
        ));
        let mut buf = Vec::new();
        for (k, v) in fd_obj {
            let vs = match v {
                Value::Null => String::new(),
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            buf.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{vs}\r\n").as_bytes());
        }
        buf.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        Some(buf)
    } else if let Some(raw_body) = options.and_then(|o| o.get("body")).filter(|v| !v.is_null()) {
        if !has_ct(&headers) && (raw_body.is_object() || raw_body.is_array() || method == HttpMethod::Post) {
            headers.push(HttpHeader::new("Content-Type", "application/json"));
        }
        let text = match raw_body {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        Some(text.into_bytes())
    } else if matches!(method, HttpMethod::Post | HttpMethod::Put | HttpMethod::Patch) {
        Some(Vec::new())
    } else {
        None
    };

    let resp = http.execute(SdkHttpRequest {
        method,
        url: url.to_string(),
        headers,
        body,
        timeout_ms,
        enforce_ssrf: !allow_loopback,
    })?;

    if resp.body.len() > ssrf::MAX_DECOMPRESSED_RESPONSE_BYTES {
        return Err(SdkError::Network {
            message: format!(
                "Response body exceeds limit ({} bytes)",
                ssrf::MAX_DECOMPRESSED_RESPONSE_BYTES
            ),
        });
    }

    let mut resp_headers = serde_json::Map::new();
    for h in &resp.headers {
        let lower = h.name.to_ascii_lowercase();
        if let Some(Value::String(existing)) = resp_headers.get_mut(&lower) {
            existing.push_str(", ");
            existing.push_str(&h.value);
        } else {
            resp_headers.insert(lower, Value::String(h.value.clone()));
        }
    }

    let ok = (200..300).contains(&resp.status_code);
    let mut obj = json!({
        "headers": resp_headers,
        "statusCode": resp.status_code,
        "statusMessage": resp.status_message,
        "url": if resp.final_url.is_empty() { url } else { &resp.final_url },
        "ok": ok,
    });
    if is_binary {
        obj["isBinary"] = json!(true);
        obj["body"] = Value::String(b64_encode(&resp.body));
    } else {
        let text = String::from_utf8_lossy(&resp.body);
        obj["body"] = parse_json_or_raw_string(&text);
    }
    Ok(obj)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockHttp;
    impl UserApiHttpExecutor for MockHttp {
        fn execute(&self, req: SdkHttpRequest) -> SdkResult<SdkHttpResponse> {
            Ok(SdkHttpResponse {
                status_code: 200,
                status_message: "OK".to_string(),
                headers: vec![HttpHeader::new("Content-Type", "application/json")],
                body: format!(r#"{{"url":"https://stream.example.com/ok?from={}"}}"#, req.url)
                    .into_bytes(),
                final_url: req.url,
            })
        }
    }

    #[test]
    fn quickjs_runs_real_preload_crypto_timeout_and_http_bridge() {
        let raw_fixtures = include_str!("../../../fixtures/golden_vectors.json");
        let f: Value = serde_json::from_str(raw_fixtures).unwrap();
        let plain = f["aes"]["plainUTF8"].as_str().unwrap();
        let key = f["aes"]["keyUTF8"].as_str().unwrap();
        let rsa_pub = f["rsaNoPadding"]["publicKeyBase64"].as_str().unwrap();
        let rsa_plain = f["rsaNoPadding"]["plainReversedSecret"].as_str().unwrap();
        let expected_md5 = f["md5"]["expectedHelloCN"].as_str().unwrap();
        let expected_rsa_len = f["rsaNoPadding"]["expectedCipherBase64"]
            .as_str()
            .unwrap()
            .len();

        let script = format!(
            r#"/**
 * @name Test QuickJS Source
 * @description Verifies real user-api-preload.js in Rust QuickJS-NG
 * @version 1.0.0
 * @author XmusicTest
 * @homepage https://example.com
 */
const {{ EVENT_NAMES, on, send, request, utils }} = globalThis.lx
on(EVENT_NAMES.request, ({{ source, action, info }}) => {{
  if (action !== 'musicUrl') return Promise.reject(new Error('unsupported'))
  const aesBytes = utils.crypto.aesEncrypt('{plain}', 'aes-128-ecb', '{key}', '')
  const aesB64 = utils.buffer.bufToString(aesBytes, 'base64')
  const md5 = utils.crypto.md5('hello 中文+1')
  const rsaBytes = utils.crypto.rsaEncrypt('{rsa_plain}', '-----BEGIN PUBLIC KEY-----\n{rsa_pub}\n-----END PUBLIC KEY-----')
  const rsaB64 = utils.buffer.bufToString(rsaBytes, 'base64')
  return new Promise((resolve, reject) => {{
    setTimeout(() => {{
      request('https://api.example.com/resolve?mid=' + info.musicInfo.songmid, {{ method: 'GET' }}, (err, resp, body) => {{
        if (err) return reject(err)
        resolve('https://audio.example.com/' + source + '/' + info.musicInfo.songmid + '?aes=' + encodeURIComponent(aesB64) + '&md5=' + md5 + '&rsaLen=' + rsaB64.length + '&ok=' + (body && body.url ? '1' : '0'))
      }})
    }}, 15)
  }})
}})
send(EVENT_NAMES.inited, {{
  status: true,
  sources: {{
    wy: {{ type: 'music', actions: ['musicUrl'], qualitys: ['128k', '320k', 'flac'] }},
  }}
}})
"#
        );

        let meta = parse_script_header(&script).expect("header parsed");
        assert_eq!(meta.name, "Test QuickJS Source");
        assert_eq!(meta.version, "1.0.0");

        let runtime = UserApiRuntime::new(Arc::new(MockHttp));
        let status = runtime.load_script(
            UserApiScriptInfo {
                id: "api_1".to_string(),
                name: meta.name,
                description: meta.description,
                version: meta.version,
                author: meta.author,
                homepage: meta.homepage,
                script,
            },
            5_000,
        );
        match status {
            UserApiStatus::Ready { sources, .. } => {
                assert!(sources.contains_key("wy"));
            }
            other => panic!("Expected Ready, got {other:?}"),
        }

        let track = MusicTrack {
            id: "wy_1868553".to_string(),
            source: "wy".to_string(),
            song_id: "1868553".to_string(),
            name: "晴天".to_string(),
            singer: "周杰伦".to_string(),
            album_name: "叶惠美".to_string(),
            album_id: None,
            interval: "04:29".to_string(),
            duration_sec: 269.0,
            img: None,
            qualities: vec![],
            hash: None,
            str_media_mid: None,
            album_mid: None,
            tx_song_id: None,
            copyright_id: None,
            lrc_url: None,
            mrc_url: None,
            trc_url: None,
        };
        let resolved = runtime.resolve_music_url(&track, "320k", false).unwrap();
        assert_eq!(resolved.actual_quality, "320k");
        assert!(resolved.url.starts_with("https://audio.example.com/wy/1868553?"));
        assert!(resolved.url.contains(&format!("md5={expected_md5}")));
        assert!(resolved.url.contains(&format!("rsaLen={expected_rsa_len}")));
        assert!(resolved.url.contains("ok=1"));

        // Verify SSRF block works from inside JS
        let ssrf_script = r#"/**
 * @name SSRF Test
 */
const { EVENT_NAMES, on, send, request } = globalThis.lx
on(EVENT_NAMES.request, () => new Promise((resolve, reject) => {
  request('http://127.0.0.1:8080/secret', { method: 'GET' }, (err) => {
    if (err) return reject(err)
    resolve('http://127.0.0.1/should-not-succeed')
  })
}))
send(EVENT_NAMES.inited, { status: true, sources: { wy: { type: 'music', actions: ['musicUrl'], qualitys: ['128k'] } } })
"#;
        let st2 = runtime.load_script(
            UserApiScriptInfo {
                id: "api_ssrf".to_string(),
                name: "SSRF Test".to_string(),
                description: String::new(),
                version: "1".to_string(),
                author: String::new(),
                homepage: String::new(),
                script: ssrf_script.to_string(),
            },
            5_000,
        );
        assert!(matches!(st2, UserApiStatus::Ready { .. }));
        assert!(runtime.resolve_music_url(&track, "128k", true).is_err());
    }
}
