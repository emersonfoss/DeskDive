//! Native Rust Rayne Family Companion bridge (`deskdive rayne ...`).
//!
//! Implements the canonical Rayne Companion Protocol v1 (`PROTOCOL.md`)
//! directly inside the native Rust `deskdive` binary:
//! - Zero inbound open ports (outbound HTTPS polling over `reqwest` + `rustls`)
//! - Canonical `std::fs::canonicalize` folder-allowlist sandboxing + dotfile blocking
//! - Pure-Rust PDF text extraction (`lopdf`, pages 1–5) — zero external `pdftotext` required
//! - Native OS GUI confirmation dialog (Win32 `MessageBoxW` on Windows, native dialog on macOS)
//! - Single-handle SHA-256 verification + zero-copy streaming multipart upload (`ReaderStream`)
//! - Live async stage reporting (`waiting_for_user` -> `uploading` -> `done`)
//! - Local JSONL audit log (`~/.rayne-companion/audit.jsonl`)

use clap::Subcommand;
use reqwest::multipart;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    error::Error,
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
    process::Command as ProcessCommand,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio_util::io::ReaderStream;
use uuid::Uuid;

const MAX_UPLOAD_BYTES: u64 = 50 * 1024 * 1024;

#[derive(Subcommand, Debug, Clone)]
pub enum RayneCommand {
    /// Approve a local directory for read-only Rayne/War Room search.
    AddFolder {
        /// Directory path to approve.
        path: PathBuf,
        /// Optional human-readable label (defaults to folder name).
        #[arg(long)]
        label: Option<String>,
        /// Optional workspace URL to restrict this folder to (per-workspace isolation).
        #[arg(long)]
        app_url: Option<String>,
    },
    /// Pair this DeskDive binary with War Room or Rayne 2.0 using a 6-char code.
    Pair {
        /// Base URL of War Room or Rayne 2.0 (e.g. https://web-production-b843f8cd.up.railway.app).
        app_url: String,
        /// 6-character pairing code minted in the web app.
        code: String,
    },
    /// Run the outbound HTTPS companion loop for all paired Rayne/War Room workspaces.
    Start {
        /// Poll once and exit (useful for smoke tests).
        #[arg(long)]
        once: bool,
        /// Auto-approve local upload confirmation (ONLY compiled in debug builds for automated tests).
        #[cfg(debug_assertions)]
        #[arg(long, hide = true)]
        auto_confirm_for_test: bool,
    },
    /// Print companion config, approved folders, paired apps, and DeskDive readiness.
    Doctor,
    /// Remove a paired workspace connection and delete its OS Keychain token.
    Unpair {
        /// Base URL of the workspace to unpair.
        app_url: String,
    },
    /// Open a native OS folder picker dialog and approve the selected folder.
    PickFolder {
        /// Optional human-readable label (defaults to folder name).
        #[arg(long)]
        label: Option<String>,
        /// Optional workspace URL to restrict this folder to (per-workspace isolation).
        #[arg(long)]
        app_url: Option<String>,
    },
    /// Handle a `deskdive://pair?appUrl=...&code=...` deep-link with local confirmation.
    OpenUrl {
        /// Full `deskdive://` URL delivered by the OS.
        url: String,
    },
    /// Start or stop a local time-boxed Supervised Screen Control Session (Gear 2).
    ScreenSession {
        /// Duration in minutes (1–60, default 15). Ignored when --stop is set.
        #[arg(long, default_value_t = 15)]
        minutes: u16,
        /// Optional workspace URL to restrict screen control to (defaults to first paired workspace).
        #[arg(long)]
        app_url: Option<String>,
        /// Execution safety mode: `step-confirm` (default, local HUD confirm per action) or `guide` (annotate-only).
        #[arg(long, default_value = "step-confirm")]
        mode: String,
        /// Immediately terminate any active Supervised Screen Control Session.
        #[arg(long)]
        stop: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SupervisedScreenLease {
    pub active: bool,
    pub allowed_app_url: String,
    pub mode: String,
    pub expires_at_unix: u64,
    pub started_at: String,
}

fn screen_session_path() -> Result<PathBuf, Box<dyn Error + Send + Sync>> {
    Ok(config_dir()?.join("screen_session.json"))
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn load_active_screen_lease(
    app_url: &str,
) -> Result<SupervisedScreenLease, Box<dyn Error + Send + Sync>> {
    let path = screen_session_path()?;
    if !path.exists() {
        return Err(
            "Supervised Screen Session is not active on this device. Start one locally via `deskdive rayne screen-session --minutes 15`."
                .into(),
        );
    }
    let raw = fs::read_to_string(&path)?;
    let lease: SupervisedScreenLease = serde_json::from_str(&raw)?;
    if !lease.active {
        return Err("Supervised Screen Session is inactive.".into());
    }
    if now_unix_secs() >= lease.expires_at_unix {
        let _ = fs::remove_file(&path);
        return Err("Supervised Screen Session expired. Start a new session locally.".into());
    }
    let expected = lease.allowed_app_url.trim_end_matches('/');
    let actual = app_url.trim_end_matches('/');
    if expected != actual {
        return Err(format!(
            "Supervised Screen Session is bound to {expected}, not {actual}."
        )
        .into());
    }
    Ok(lease)
}

pub fn save_screen_lease(lease: &SupervisedScreenLease) -> Result<(), Box<dyn Error + Send + Sync>> {
    let dir = config_dir()?;
    fs::create_dir_all(&dir)?;
    let path = dir.join("screen_session.json");
    let raw = serde_json::to_string_pretty(lease)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)?;
        f.write_all(raw.as_bytes())?;
    }
    #[cfg(not(unix))]
    {
        fs::write(&path, raw)?;
    }
    Ok(())
}

async fn run_supervised_screen_tool(
    conn: &CompanionConnection,
    tool: &str,
    args: Value,
) -> Result<Value, Box<dyn Error + Send + Sync>> {
    let lease = load_active_screen_lease(&conn.app_url)?;
    let ipc = std::sync::Arc::new(crate::daemon::LocalIpcClient::connect_default());
    let Some(host) = crate::host::IpcHost::attach(ipc.clone()).await? else {
        return Err(
            "DeskDive resident daemon is not running locally. Start DeskDive (`deskdive daemon run` or `deskdive ui`) first."
                .into(),
        );
    };
    let exec_mode = if lease.mode == "guide" {
        crate::control::ExecutionMode::Guide
    } else {
        crate::control::ExecutionMode::StepConfirm
    };
    let _ = crate::daemon::DaemonIpc::request(
        ipc.as_ref(),
        crate::daemon::IpcRequest::UpdateSettings(crate::daemon::RuntimeSettingsPatch {
            mode: Some(exec_mode),
            ..Default::default()
        }),
    )
    .await;

    let mut session = crate::mcp::McpToolSession::new();
    let res = session.call_tool(&host, tool, args).await;
    append_audit_log(json!({
        "appUrl": conn.app_url,
        "tool": tool,
        "screenMode": lease.mode,
        "ok": res.is_ok(),
    }));
    match res {
        Ok(val) => Ok(val),
        Err(err_val) => Err(format!("DeskDive screen tool rejected: {err_val}").into()),
    }
}

const KEYCHAIN_SERVICE: &str = "com.emersonfoss.deskdive.rayne";

fn active_token_custody_label() -> &'static str {
    if use_file_token_fallback() {
        return "file-fallback";
    }
    #[cfg(target_os = "macos")]
    {
        "macos-keychain"
    }
    #[cfg(target_os = "windows")]
    {
        "windows-credman"
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        "linux-secret-service"
    }
}

fn use_file_token_fallback() -> bool {
    std::env::var_os("RAYNE_COMPANION_HOME").is_some()
        || std::env::var_os("DESKDIVE_TEST_FILE_TOKENS").is_some()
}

fn token_account_key(app_url: &str, device_id: &str) -> String {
    format!("{}::{}", app_url.trim_end_matches('/'), device_id)
}

fn file_tokens_path() -> Result<PathBuf, Box<dyn Error + Send + Sync>> {
    Ok(config_dir()?.join("tokens.json"))
}

fn load_file_tokens() -> Result<std::collections::BTreeMap<String, String>, Box<dyn Error + Send + Sync>> {
    let path = file_tokens_path()?;
    if !path.exists() {
        return Ok(std::collections::BTreeMap::new());
    }
    let raw = fs::read_to_string(&path)?;
    Ok(serde_json::from_str(&raw).unwrap_or_default())
}

fn save_file_tokens(map: &std::collections::BTreeMap<String, String>) -> Result<(), Box<dyn Error + Send + Sync>> {
    let dir = config_dir()?;
    fs::create_dir_all(&dir)?;
    let path = dir.join("tokens.json");
    let raw = serde_json::to_string_pretty(map)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)?;
        f.write_all(raw.as_bytes())?;
    }
    #[cfg(not(unix))]
    {
        fs::write(&path, raw)?;
    }
    Ok(())
}

pub fn store_device_token(
    app_url: &str,
    device_id: &str,
    token: &str,
) -> Result<&'static str, Box<dyn Error + Send + Sync>> {
    let account = token_account_key(app_url, device_id);
    if use_file_token_fallback() {
        let mut map = load_file_tokens()?;
        map.insert(account, token.to_string());
        save_file_tokens(&map)?;
        return Ok("file-fallback");
    }
    let entry = keyring::Entry::new(KEYCHAIN_SERVICE, &account)?;
    entry.set_password(token).map_err(|e| {
        format!("Failed to store companion token in OS keychain ({e}). Ensure your login keychain is unlocked.")
    })?;
    Ok(active_token_custody_label())
}

pub fn load_device_token(
    app_url: &str,
    device_id: &str,
) -> Result<String, Box<dyn Error + Send + Sync>> {
    let account = token_account_key(app_url, device_id);
    if use_file_token_fallback() {
        let map = load_file_tokens()?;
        return map
            .get(&account)
            .cloned()
            .ok_or_else(|| format!("Companion token not found in file store for {device_id}").into());
    }
    let entry = keyring::Entry::new(KEYCHAIN_SERVICE, &account)?;
    entry.get_password().map_err(|e| {
        format!("Failed to read companion token from OS keychain for {device_id} ({e}). Unlock your login keychain or re-pair.").into()
    })
}

pub fn delete_device_token(app_url: &str, device_id: &str) {
    let account = token_account_key(app_url, device_id);
    if use_file_token_fallback() {
        if let Ok(mut map) = load_file_tokens() {
            map.remove(&account);
            let _ = save_file_tokens(&map);
        }
        return;
    }
    if let Ok(entry) = keyring::Entry::new(KEYCHAIN_SERVICE, &account) {
        let _ = entry.delete_credential();
    }
}

fn resolve_bearer_token(conn: &CompanionConnection) -> Result<String, Box<dyn Error + Send + Sync>> {
    if let Ok(tok) = load_device_token(&conn.app_url, &conn.device_id)
        && !tok.trim().is_empty()
    {
        return Ok(tok);
    }
    if let Some(ref legacy) = conn.device_token
        && !legacy.trim().is_empty()
    {
        return Ok(legacy.clone());
    }
    Err(format!("No stored token for device {} ({})", conn.device_id, conn.app_url).into())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovedFolder {
    pub id: String,
    pub path: String,
    pub label: String,
    pub added_at: String,
    /// When non-empty, restricts this folder strictly to the listed paired workspace URLs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_app_urls: Vec<String>,
}

impl ApprovedFolder {
    pub fn allows_app(&self, app_url: Option<&str>) -> bool {
        if self.allowed_app_urls.is_empty() {
            return true;
        }
        let Some(target) = app_url else {
            return true;
        };
        let norm = target.trim_end_matches('/');
        self.allowed_app_urls
            .iter()
            .any(|u| u.trim_end_matches('/') == norm)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompanionConnection {
    pub app_url: String,
    pub device_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_token: Option<String>,
    #[serde(default)]
    pub token_custody: Option<String>,
    pub user_email: Option<String>,
    pub firm_name: Option<String>,
    pub project_id: Option<String>,
    pub paired_at: String,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompanionConfig {
    #[serde(default)]
    pub approved_folders: Vec<ApprovedFolder>,
    #[serde(default)]
    pub connections: Vec<CompanionConnection>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NextJobEnvelope {
    job: Option<CompanionJob>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CompanionJob {
    id: String,
    tool: String,
    #[serde(default)]
    args: Value,
    #[allow(dead_code)]
    project_id: Option<String>,
}

fn now_iso_utc() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;
    // Howard Hinnant civil_from_days algorithm (UTC Gregorian calendar)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

fn sanitize_terminal_text(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .chars()
        .take(300)
        .collect()
}

pub fn config_dir() -> Result<PathBuf, Box<dyn Error + Send + Sync>> {
    if let Ok(override_dir) = std::env::var("RAYNE_COMPANION_HOME") {
        let trimmed = override_dir.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .ok_or("Home directory unavailable")?;
    Ok(PathBuf::from(home).join(".rayne-companion"))
}

pub fn config_path() -> Result<PathBuf, Box<dyn Error + Send + Sync>> {
    Ok(config_dir()?.join("config.json"))
}

fn append_audit_log(entry: Value) {
    if let Ok(dir) = config_dir() {
        let _ = fs::create_dir_all(&dir);
        let log_path = dir.join("audit.jsonl");
        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&log_path) {
            let line = json!({
                "timestamp": now_iso_utc(),
                "event": entry,
            });
            let _ = writeln!(file, "{line}");
        }
    }
}

pub fn load_config() -> Result<CompanionConfig, Box<dyn Error + Send + Sync>> {
    let path = config_path()?;
    if !path.exists() {
        return Ok(CompanionConfig::default());
    }
    let raw = fs::read_to_string(&path)?;
    let mut cfg: CompanionConfig = serde_json::from_str(&raw)?;
    let mut migrated = false;
    for conn in &mut cfg.connections {
        if let Some(legacy_tok) = conn.device_token.as_deref()
            && !legacy_tok.trim().is_empty()
            && let Ok(custody) = store_device_token(&conn.app_url, &conn.device_id, legacy_tok)
        {
            conn.device_token = None;
            conn.token_custody = Some(custody.to_string());
            migrated = true;
        }
    }
    if migrated {
        let _ = save_config(&cfg);
    }
    Ok(cfg)
}

pub fn save_config(cfg: &CompanionConfig) -> Result<(), Box<dyn Error + Send + Sync>> {
    let dir = config_dir()?;
    fs::create_dir_all(&dir)?;
    let path = dir.join("config.json");
    let raw = serde_json::to_string_pretty(cfg)?;
    fs::write(&path, raw)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub fn add_approved_folder(
    dir: &Path,
    label: Option<String>,
) -> Result<ApprovedFolder, Box<dyn Error + Send + Sync>> {
    add_approved_folder_for_app(dir, label, None)
}

pub fn add_approved_folder_for_app(
    dir: &Path,
    label: Option<String>,
    app_url: Option<String>,
) -> Result<ApprovedFolder, Box<dyn Error + Send + Sync>> {
    let canonical = fs::canonicalize(dir)?;
    if !canonical.is_dir() {
        return Err(format!("Not a directory: {}", canonical.display()).into());
    }
    let canonical_str = canonical.to_string_lossy().to_string();
    let norm_app = app_url.map(|u| u.trim_end_matches('/').to_string());
    let mut cfg = load_config()?;
    if let Some(existing) = cfg
        .approved_folders
        .iter_mut()
        .find(|f| f.path == canonical_str)
    {
        if let Some(l) = label {
            existing.label = l;
        }
        if let Some(ref u) = norm_app
            && !existing.allowed_app_urls.is_empty()
            && !existing.allowed_app_urls.iter().any(|x| x.trim_end_matches('/') == u)
        {
            existing.allowed_app_urls.push(u.clone());
        }
        let cloned = existing.clone();
        save_config(&cfg)?;
        return Ok(cloned);
    }
    let fallback_label = canonical
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "Folder".to_string());
    let short_id = &Uuid::new_v4().simple().to_string()[..8];
    let entry = ApprovedFolder {
        id: format!("fld-{short_id}"),
        path: canonical_str,
        label: label.unwrap_or(fallback_label),
        added_at: now_iso_utc(),
        allowed_app_urls: norm_app.into_iter().collect(),
    };
    cfg.approved_folders.push(entry.clone());
    save_config(&cfg)?;
    Ok(entry)
}

/// Canonical path-traversal guard: resolves symlinks with `fs::canonicalize`,
/// proves the target lies strictly inside the approved folder root, and blocks
/// dotfiles / skipped system directories.
pub fn resolve_safe_file_path(
    cfg: &CompanionConfig,
    folder_id: &str,
    relative_path: &str,
) -> Result<(ApprovedFolder, PathBuf, String), Box<dyn Error + Send + Sync>> {
    resolve_safe_file_path_for_app(cfg, folder_id, relative_path, None)
}

pub fn resolve_safe_file_path_for_app(
    cfg: &CompanionConfig,
    folder_id: &str,
    relative_path: &str,
    app_url: Option<&str>,
) -> Result<(ApprovedFolder, PathBuf, String), Box<dyn Error + Send + Sync>> {
    let folder = cfg
        .approved_folders
        .iter()
        .find(|f| f.id == folder_id)
        .ok_or_else(|| format!("Unapproved or unknown folderId: {folder_id}"))?
        .clone();
    if !folder.allows_app(app_url) {
        return Err(format!("Folder {folder_id} is not authorized for this workspace").into());
    }

    let rel = Path::new(relative_path);
    if relative_path.is_empty() || rel.is_absolute() {
        return Err("relativePath must be a non-empty relative path".into());
    }
    for comp in rel.components() {
        match comp {
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err("Path traversal blocked: parent/root component not allowed".into());
            }
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.starts_with('.') || is_skip_dir(&s) {
                    return Err("Access blocked: hidden/system path segment not allowed".into());
                }
            }
            Component::CurDir => {}
        }
    }
    let root_real = fs::canonicalize(&folder.path)?;
    let target_real = fs::canonicalize(root_real.join(rel))?;
    let stripped = target_real
        .strip_prefix(&root_real)
        .map_err(|_| "Path traversal blocked: target escapes approved folder")?;
    for comp in stripped.components() {
        if let Component::Normal(seg) = comp {
            let s = seg.to_string_lossy();
            if s.starts_with('.') || is_skip_dir(&s) {
                return Err("Access blocked: resolved target enters hidden/system path".into());
            }
        }
    }
    let safe_rel = stripped.to_string_lossy().replace('\\', "/");
    Ok((folder, target_real, safe_rel))
}

fn is_text_ext(ext: &str) -> bool {
    matches!(
        ext,
        "txt" | "md" | "csv" | "json" | "eml" | "log" | "xml" | "html" | "htm"
    )
}

fn is_skip_dir(name: &str) -> bool {
    matches!(
        name,
        ".git" | "node_modules" | ".next" | ".venv" | "__pycache__" | "Library" | "AppData" | "target"
    )
}

/// Pure-Rust PDF text extraction (pages 1..=5) via `lopdf`, with zero external binary dependency.
fn extract_pdf_text_native(path: &Path, max_chars: usize) -> Option<(String, usize)> {
    let doc = lopdf::Document::load(path).ok()?;
    let pages = doc.get_pages();
    let total_pages = pages.len();
    let page_nums: Vec<u32> = (1..=5u32).filter(|p| pages.contains_key(p)).collect();
    if page_nums.is_empty() {
        return Some((String::new(), total_pages));
    }
    let text = doc.extract_text(&page_nums).unwrap_or_default();
    let trimmed: String = text.chars().take(max_chars).collect();
    Some((trimmed, total_pages))
}

fn extract_text_snippet(path: &Path, max_bytes: usize) -> String {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    if is_text_ext(&ext) {
        if let Ok(mut f) = fs::File::open(path) {
            let mut buf = vec![0u8; max_bytes];
            if let Ok(n) = f.read(&mut buf) {
                buf.truncate(n);
                return String::from_utf8_lossy(&buf).to_string();
            }
        }
        return String::new();
    }

    if ext == "pdf" {
        if let Some((native_text, _pages)) = extract_pdf_text_native(path, max_bytes)
            && !native_text.trim().is_empty()
        {
            return native_text;
        }
        // Fallback to system pdftotext only if lopdf produced empty text (e.g. exotic CMap)
        if let Ok(out) = ProcessCommand::new("pdftotext")
            .args(["-f", "1", "-l", "5"])
            .arg(path)
            .arg("-")
            .output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            return text.chars().take(max_bytes).collect();
        }
    }
    String::new()
}

pub fn search_local_files(
    cfg: &CompanionConfig,
    args: &Value,
) -> Result<Value, Box<dyn Error + Send + Sync>> {
    search_local_files_for_app(cfg, args, None)
}

pub fn search_local_files_for_app(
    cfg: &CompanionConfig,
    args: &Value,
    app_url: Option<&str>,
) -> Result<Value, Box<dyn Error + Send + Sync>> {
    let query = args
        .get("query")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if query.is_empty() {
        return Err("query is required".into());
    }
    let terms: Vec<String> = query
        .to_ascii_lowercase()
        .split_whitespace()
        .filter(|t| t.len() >= 2)
        .map(String::from)
        .collect();
    if terms.is_empty() {
        return Err("query must contain at least one 2+ character term".into());
    }

    let exts: Option<HashSet<String>> = args
        .get("extensions")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(|s| s.trim().trim_start_matches('.').to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .filter(|s: &HashSet<String>| !s.is_empty());

    let folder_filter = args.get("folderId").and_then(Value::as_str);
    let max_results = args
        .get("maxResults")
        .and_then(Value::as_u64)
        .unwrap_or(20)
        .clamp(1, 50) as usize;

    let mut matches: Vec<Value> = Vec::new();
    let mut scanned_files: usize = 0;
    let mut skipped_unreadable_dirs: usize = 0;
    let mut skipped_large_pdfs: usize = 0;
    const MAX_SCAN: usize = 5000;
    const MAX_PDF_CONTENT_SCAN_BYTES: u64 = 5 * 1024 * 1024;
    let started = std::time::Instant::now();
    let time_budget = Duration::from_secs(5);

    struct Candidate {
        folder_id: String,
        folder_label: String,
        full: PathBuf,
        rel: String,
        name: String,
        ext: String,
        size_bytes: u64,
        mod_secs: u64,
    }

    let mut content_candidates: Vec<Candidate> = Vec::new();

    #[allow(clippy::too_many_arguments)]
    fn collect_dir(
        folder: &ApprovedFolder,
        root_real: &Path,
        dir: &Path,
        terms: &[String],
        exts: &Option<HashSet<String>>,
        max_results: usize,
        matches: &mut Vec<Value>,
        content_candidates: &mut Vec<Candidate>,
        scanned_files: &mut usize,
        skipped_dirs: &mut usize,
    ) {
        if *scanned_files >= MAX_SCAN {
            return;
        }
        let Ok(rd) = fs::read_dir(dir) else {
            *skipped_dirs += 1;
            return;
        };
        for entry in rd.flatten() {
            if *scanned_files >= MAX_SCAN {
                break;
            }
            let name_os = entry.file_name();
            let name = name_os.to_string_lossy().to_string();
            if name.starts_with('.') {
                continue;
            }
            let full = entry.path();
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_dir() {
                if !is_skip_dir(&name) {
                    collect_dir(
                        folder,
                        root_real,
                        &full,
                        terms,
                        exts,
                        max_results,
                        matches,
                        content_candidates,
                        scanned_files,
                        skipped_dirs,
                    );
                }
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            let ext = full
                .extension()
                .and_then(|s| s.to_str())
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            if let Some(allowed) = exts
                && !allowed.contains(&ext)
            {
                continue;
            }
            *scanned_files += 1;

            let rel = full
                .strip_prefix(root_real)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| name.clone());
            let Ok(meta) = fs::metadata(&full) else {
                continue;
            };
            let size_bytes = meta.len();
            let mod_secs = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);

            let lower_rel = rel.to_ascii_lowercase();
            if terms.iter().all(|t| lower_rel.contains(t)) {
                if matches.len() < max_results {
                    let snippet = if is_text_ext(&ext) {
                        extract_text_snippet(&full, 2048)
                            .split_whitespace()
                            .collect::<Vec<_>>()
                            .join(" ")
                            .chars()
                            .take(220)
                            .collect()
                    } else {
                        String::new()
                    };
                    matches.push(json!({
                        "folderId": folder.id,
                        "folderLabel": folder.label,
                        "relativePath": rel,
                        "fileName": name,
                        "sizeBytes": size_bytes,
                        "modifiedAt": mod_secs,
                        "matchType": "filename",
                        "snippet": snippet,
                    }));
                }
            } else if is_text_ext(&ext) || ext == "pdf" {
                content_candidates.push(Candidate {
                    folder_id: folder.id.clone(),
                    folder_label: folder.label.clone(),
                    full,
                    rel,
                    name,
                    ext,
                    size_bytes,
                    mod_secs,
                });
            }
        }
    }

    // Pass 1: Instant filename/path search across all approved folders
    for folder in &cfg.approved_folders {
        if !folder.allows_app(app_url) {
            continue;
        }
        if let Some(fid) = folder_filter
            && folder.id != fid
        {
            continue;
        }
        if let Ok(root_real) = fs::canonicalize(&folder.path) {
            collect_dir(
                folder,
                &root_real,
                &root_real,
                &terms,
                &exts,
                max_results,
                &mut matches,
                &mut content_candidates,
                &mut scanned_files,
                &mut skipped_unreadable_dirs,
            );
        }
    }

    // Pass 2: Time-budgeted content search (fast text files first, then <=5MB PDFs)
    let mut time_budget_reached = false;
    if matches.len() < max_results {
        content_candidates.sort_by_key(|c| (c.ext == "pdf", c.size_bytes));
        for cand in content_candidates {
            if matches.len() >= max_results {
                break;
            }
            if started.elapsed() >= time_budget {
                time_budget_reached = true;
                break;
            }
            if cand.ext == "pdf" && cand.size_bytes > MAX_PDF_CONTENT_SCAN_BYTES {
                skipped_large_pdfs += 1;
                continue;
            }
            let text = extract_text_snippet(&cand.full, 65536);
            let lower_text = text.to_ascii_lowercase();
            if !lower_text.is_empty() && terms.iter().all(|t| lower_text.contains(t)) {
                let mut snippet = String::new();
                if let Some(idx) = lower_text.find(&terms[0]) {
                    let start = idx.saturating_sub(60);
                    let end = (start + 220).min(text.len());
                    let safe_start = text.floor_char_boundary(start);
                    let safe_end = text.ceil_char_boundary(end);
                    snippet = text[safe_start..safe_end]
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" ");
                }
                matches.push(json!({
                    "folderId": cand.folder_id,
                    "folderLabel": cand.folder_label,
                    "relativePath": cand.rel,
                    "fileName": cand.name,
                    "sizeBytes": cand.size_bytes,
                    "modifiedAt": cand.mod_secs,
                    "matchType": "content",
                    "snippet": snippet,
                }));
            }
        }
    }

    let max_scan_reached = scanned_files >= MAX_SCAN;
    let truncated = max_scan_reached || time_budget_reached || matches.len() >= max_results;
    Ok(json!({
        "matches": matches,
        "scannedFiles": scanned_files,
        "skippedUnreadableDirs": skipped_unreadable_dirs,
        "skippedLargePdfs": skipped_large_pdfs,
        "timeBudgetReached": time_budget_reached,
        "truncated": truncated,
        "maxScanReached": max_scan_reached,
        "nativePdfExtractor": true,
        "pdfEngine": "lopdf-native-rust",
        "engine": "deskdive-rust",
    }))
}

pub fn preview_local_file(
    cfg: &CompanionConfig,
    args: &Value,
) -> Result<Value, Box<dyn Error + Send + Sync>> {
    preview_local_file_for_app(cfg, args, None)
}

pub fn preview_local_file_for_app(
    cfg: &CompanionConfig,
    args: &Value,
    app_url: Option<&str>,
) -> Result<Value, Box<dyn Error + Send + Sync>> {
    let folder_id = args
        .get("folderId")
        .and_then(Value::as_str)
        .ok_or("folderId is required")?;
    let relative_path = args
        .get("relativePath")
        .and_then(Value::as_str)
        .ok_or("relativePath is required")?;
    let max_bytes = args
        .get("maxBytes")
        .and_then(Value::as_u64)
        .unwrap_or(16384)
        .clamp(512, 65536) as usize;

    let (_folder, target_real, _safe_rel) =
        resolve_safe_file_path_for_app(cfg, folder_id, relative_path, app_url)?;
    let meta = fs::metadata(&target_real)?;
    let text = extract_text_snippet(&target_real, max_bytes);
    let file_name = target_real
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();

    Ok(json!({
        "fileName": file_name,
        "sizeBytes": meta.len(),
        "textPreview": text,
        "truncated": (meta.len() as usize) > max_bytes,
        "pdfEngine": "lopdf-native-rust",
    }))
}

/// Computes exact streaming SHA-256 and byte length in 64 KB chunks without buffering the file in RAM.
pub fn hash_file_streaming(path: &Path) -> Result<(String, u64), Box<dyn Error + Send + Sync>> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    let mut total: u64 = 0;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    let digest = hasher.finalize();
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    Ok((hex, total))
}

enum ConfirmOutcome {
    Approved,
    Declined,
    NonInteractive,
}

#[cfg(target_os = "windows")]
fn try_native_gui_confirm(title: &str, message: &str) -> Option<ConfirmOutcome> {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        IDYES, MB_DEFBUTTON2, MB_ICONQUESTION, MB_TOPMOST, MB_YESNO, MessageBoxW,
    };
    let mut title_w: Vec<u16> = title.encode_utf16().collect();
    title_w.push(0);
    let mut msg_w: Vec<u16> = message.encode_utf16().collect();
    msg_w.push(0);
    let res = unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            msg_w.as_ptr(),
            title_w.as_ptr(),
            MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2 | MB_TOPMOST,
        )
    };
    if res == 0 {
        None
    } else if res == IDYES {
        Some(ConfirmOutcome::Approved)
    } else {
        Some(ConfirmOutcome::Declined)
    }
}

#[cfg(target_os = "macos")]
fn try_native_gui_confirm(title: &str, message: &str) -> Option<ConfirmOutcome> {
    // Only attempt GUI dialog when a macOS Aqua GUI session is present and not disabled
    if std::env::var("DESKDIVE_NO_GUI").is_ok() {
        return None;
    }
    let escaped_title = title.replace('\\', "\\\\").replace('"', "\\\"");
    let escaped_msg = message
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n");
    let script = format!(
        "display dialog \"{escaped_msg}\" with title \"{escaped_title}\" buttons {{\"Decline\", \"Approve Upload\"}} default button \"Decline\" cancel button \"Decline\""
    );
    let out = ProcessCommand::new("osascript")
        .args(["-e", &script])
        .output()
        .ok()?;
    if out.status.success() {
        let stdout = String::from_utf8_lossy(&out.stdout);
        if stdout.contains("Approve Upload") {
            return Some(ConfirmOutcome::Approved);
        }
        return Some(ConfirmOutcome::Declined);
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    // User clicked Cancel/Decline (-128)
    if stderr.contains("-128") || stderr.contains("User canceled") {
        return Some(ConfirmOutcome::Declined);
    }
    // Headless / SSH / no WindowServer -> fall back to terminal prompt
    None
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
fn try_native_gui_confirm(_title: &str, _message: &str) -> Option<ConfirmOutcome> {
    None
}

fn confirm_local_upload(
    app_url: &str,
    file_name: &str,
    relative_path: &str,
    size_bytes: u64,
    sha256_hex: &str,
    reason: &str,
    rfi_id: Option<&str>,
    auto_confirm: bool,
) -> Result<ConfirmOutcome, Box<dyn Error + Send + Sync>> {
    if auto_confirm {
        return Ok(ConfirmOutcome::Approved);
    }
    let safe_file = sanitize_terminal_text(file_name);
    let safe_path = sanitize_terminal_text(relative_path);
    let safe_reason = sanitize_terminal_text(reason);
    let safe_url = sanitize_terminal_text(app_url);
    let short_hash = &sha256_hex[..16.min(sha256_hex.len())];

    let mut gui_body = format!(
        "Workspace: {safe_url}\nFile: {safe_file} ({size_bytes} bytes)\nPath: {safe_path}\nSHA-256: {short_hash}...\nReason: {safe_reason}"
    );
    if let Some(rfi) = rfi_id {
        gui_body.push_str(&format!("\nRFI: {}", sanitize_terminal_text(rfi)));
    }
    gui_body.push_str("\n\nApprove uploading this file to the workspace Vault?");

    if let Some(gui_res) = try_native_gui_confirm("DeskDive — Local Upload Confirmation", &gui_body) {
        return Ok(gui_res);
    }

    println!("\n========================================================");
    println!("  DESKDIVE / RAYNE — LOCAL UPLOAD CONFIRMATION REQUIRED");
    println!("========================================================");
    println!("  Target:  {safe_url}");
    println!("  File:    {safe_file} ({size_bytes} bytes)");
    println!("  Path:    {safe_path}");
    println!("  SHA-256: {short_hash}...");
    if let Some(rfi) = rfi_id {
        println!("  RFI:     {}", sanitize_terminal_text(rfi));
    }
    println!("  Reason:  {safe_reason}");
    print!("\n  Approve upload to workspace Vault? [y/N]: ");
    io::stdout().flush()?;
    let mut line = String::new();
    let read_bytes = io::stdin().read_line(&mut line)?;
    if read_bytes == 0 {
        return Ok(ConfirmOutcome::NonInteractive);
    }
    let ans = line.trim().to_ascii_lowercase();
    if ans == "y" || ans == "yes" {
        Ok(ConfirmOutcome::Approved)
    } else {
        Ok(ConfirmOutcome::Declined)
    }
}

async fn post_job_stage(client: &reqwest::Client, conn: &CompanionConnection, job_id: &str, stage: &str) {
    let Ok(token) = resolve_bearer_token(conn) else {
        return;
    };
    let base = conn.app_url.trim_end_matches('/');
    let _ = client
        .post(format!("{base}/api/companion/jobs/{job_id}/result"))
        .bearer_auth(&token)
        .json(&json!({ "stage": stage }))
        .send()
        .await;
}

async fn propose_local_upload(
    client: &reqwest::Client,
    cfg: &CompanionConfig,
    conn: &CompanionConnection,
    job_id: &str,
    args: &Value,
    auto_confirm: bool,
) -> Result<Value, Box<dyn Error + Send + Sync>> {
    let folder_id = args
        .get("folderId")
        .and_then(Value::as_str)
        .ok_or("folderId is required")?;
    let relative_path = args
        .get("relativePath")
        .and_then(Value::as_str)
        .ok_or("relativePath is required")?;
    let reason = args
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or("Requested by workspace agent");
    let target_rfi_id = args.get("targetRfiId").and_then(Value::as_str);
    let target_project_id = args.get("targetProjectId").and_then(Value::as_str);

    let (_folder, target_real, safe_rel) =
        resolve_safe_file_path_for_app(cfg, folder_id, relative_path, Some(&conn.app_url))?;
    let (sha256_hex, byte_len) = hash_file_streaming(&target_real)?;
    if byte_len > MAX_UPLOAD_BYTES {
        return Err(format!(
            "File exceeds {} MB upload limit ({byte_len} bytes)",
            MAX_UPLOAD_BYTES / (1024 * 1024)
        )
        .into());
    }
    let file_name = target_real
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "upload.bin".to_string());

    // Notify War Room / Rayne 2.0 that we are waiting for human confirmation
    post_job_stage(client, conn, job_id, "waiting_for_user").await;

    let app_url_clone = conn.app_url.clone();
    let file_name_clone = file_name.clone();
    let safe_rel_clone = safe_rel.clone();
    let sha_clone = sha256_hex.clone();
    let reason_clone = reason.to_string();
    let rfi_clone = target_rfi_id.map(String::from);

    let decision = tokio::task::spawn_blocking(move || {
        confirm_local_upload(
            &app_url_clone,
            &file_name_clone,
            &safe_rel_clone,
            byte_len,
            &sha_clone,
            &reason_clone,
            rfi_clone.as_deref(),
            auto_confirm,
        )
    })
    .await??;

    match decision {
        ConfirmOutcome::Approved => {}
        ConfirmOutcome::Declined => {
            append_audit_log(json!({
                "appUrl": conn.app_url,
                "tool": "propose_local_upload",
                "fileName": file_name,
                "sha256": sha256_hex,
                "outcome": "declined_by_user",
            }));
            return Ok(json!({
                "approved": false,
                "status": "declined_by_user",
                "fileName": file_name,
                "sha256": sha256_hex,
            }));
        }
        ConfirmOutcome::NonInteractive => {
            append_audit_log(json!({
                "appUrl": conn.app_url,
                "tool": "propose_local_upload",
                "fileName": file_name,
                "sha256": sha256_hex,
                "outcome": "non_interactive_stdin",
            }));
            return Ok(json!({
                "approved": false,
                "status": "non_interactive_stdin",
                "fileName": file_name,
                "sha256": sha256_hex,
            }));
        }
    }

    // Re-verify SHA-256 before streaming to detect TOCTOU file swaps during human wait
    let (sha256_after, byte_len_after) = hash_file_streaming(&target_real)?;
    if sha256_after != sha256_hex || byte_len_after != byte_len {
        return Err("TOCTOU check failed: file changed on disk during confirmation".into());
    }

    post_job_stage(client, conn, job_id, "uploading").await;

    // Zero-copy async streaming upload via tokio::fs::File + ReaderStream
    let async_file = tokio::fs::File::open(&target_real).await?;
    let stream = ReaderStream::new(async_file);
    let body = reqwest::Body::wrap_stream(stream);
    let part = multipart::Part::stream_with_length(body, byte_len).file_name(file_name.clone());

    let mut form = multipart::Form::new()
        .part("file", part)
        .text("folderId", folder_id.to_string())
        .text("relativePath", safe_rel.clone())
        .text("sha256", sha256_hex.clone());
    if let Some(pid) = target_project_id {
        form = form.text("targetProjectId", pid.to_string());
    }
    if let Some(rfi) = target_rfi_id {
        form = form.text("targetRfiId", rfi.to_string());
    }

    let url = format!(
        "{}/api/companion/jobs/{}/upload",
        conn.app_url.trim_end_matches('/'),
        job_id
    );
    let bearer = resolve_bearer_token(conn)?;
    let resp = client
        .post(&url)
        .timeout(Duration::from_secs(300))
        .bearer_auth(&bearer)
        .multipart(form)
        .send()
        .await?;
    let status = resp.status();
    let raw_body = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(format!("Upload failed ({status}): {raw_body}").into());
    }
    let data: Value = serde_json::from_str(&raw_body)
        .map_err(|e| format!("Invalid JSON upload receipt from server: {e}"))?;
    let vault_item_id = data
        .get("vaultItemId")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or("Upload succeeded without authoritative vaultItemId receipt")?;
    if let Some(server_sha) = data.get("sha256").and_then(Value::as_str)
        && server_sha != sha256_hex
    {
        return Err(format!(
            "Server SHA-256 receipt mismatch (expected {sha256_hex}, got {server_sha})"
        )
        .into());
    }

    append_audit_log(json!({
        "appUrl": conn.app_url,
        "tool": "propose_local_upload",
        "fileName": file_name,
        "relativePath": safe_rel,
        "bytes": byte_len,
        "sha256": sha256_hex,
        "vaultItemId": vault_item_id,
        "outcome": "uploaded",
    }));

    Ok(json!({
        "approved": true,
        "status": "uploaded",
        "vaultItemId": vault_item_id,
        "fileName": data.get("fileName").and_then(Value::as_str).unwrap_or(&file_name),
        "bytes": byte_len,
        "sha256": sha256_hex,
        "streaming": true,
        "engine": "deskdive-rust",
    }))
}

fn hostname_str() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| format!("deskdive-{}", std::env::consts::OS))
}

async fn execute_and_report_job(
    client: reqwest::Client,
    cfg: CompanionConfig,
    conn: CompanionConnection,
    job: CompanionJob,
    auto_confirm: bool,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let base = conn.app_url.trim_end_matches('/');
    let outcome: Result<Value, Box<dyn Error + Send + Sync>> = match job.tool.as_str() {
        "search_local_files" => {
            let res = search_local_files_for_app(&cfg, &job.args, Some(&conn.app_url));
            append_audit_log(json!({
                "appUrl": conn.app_url,
                "tool": "search_local_files",
                "query": job.args.get("query"),
                "ok": res.is_ok(),
            }));
            res
        }
        "preview_local_file" => {
            let res = preview_local_file_for_app(&cfg, &job.args, Some(&conn.app_url));
            append_audit_log(json!({
                "appUrl": conn.app_url,
                "tool": "preview_local_file",
                "folderId": job.args.get("folderId"),
                "relativePath": job.args.get("relativePath"),
                "ok": res.is_ok(),
            }));
            res
        }
        "propose_local_upload" => {
            propose_local_upload(&client, &cfg, &conn, &job.id, &job.args, auto_confirm).await
        }
        "deskdive_status" => Ok(json!({
            "installed": true,
            "nativeRust": true,
            "nativePdfExtractor": true,
            "nativeGuiConfirm": cfg!(any(target_os = "windows", target_os = "macos")),
            "streamingUpload": true,
            "version": env!("CARGO_PKG_VERSION"),
            "binaryPath": std::env::current_exe().ok().map(|p| p.display().to_string()),
            "mcpTools": [
                "desktop_observe",
                "desktop_act",
                "overlay_annotate",
                "session_status",
                "session_resume",
                "session_stop"
            ],
        })),
        "desktop_observe" | "desktop_act" | "overlay_annotate" | "session_status" | "session_stop" => {
            run_supervised_screen_tool(&conn, &job.tool, job.args).await
        }
        other => Err(format!("Unsupported tool: {other}").into()),
    };

    let payload = match outcome {
        Ok(res) => json!({ "ok": true, "result": res, "error": Value::Null }),
        Err(err) => json!({ "ok": false, "result": Value::Null, "error": err.to_string() }),
    };

    let bearer = resolve_bearer_token(&conn)?;
    let result_resp = client
        .post(format!("{base}/api/companion/jobs/{}/result", job.id))
        .bearer_auth(&bearer)
        .json(&payload)
        .send()
        .await?;
    if !result_resp.status().is_success() {
        let st = result_resp.status();
        let body = result_resp.text().await.unwrap_or_default();
        return Err(format!("Server rejected job result for {} ({st}): {body}", job.id).into());
    }
    Ok(())
}

async fn poll_connection_once(
    client: &reqwest::Client,
    cfg: &CompanionConfig,
    conn: &CompanionConnection,
    auto_confirm: bool,
    blocking_uploads: bool,
) -> Result<bool, Box<dyn Error + Send + Sync>> {
    let base = conn.app_url.trim_end_matches('/');
    let bearer = resolve_bearer_token(conn)?;
    let resp = client
        .get(format!("{base}/api/companion/jobs/next"))
        .bearer_auth(&bearer)
        .send()
        .await?;
    if !resp.status().is_success() {
        return Ok(false);
    }
    let env: NextJobEnvelope = resp.json().await?;
    let Some(job) = env.job else {
        return Ok(false);
    };

    // Spawn long-running human-confirm upload jobs so polling across workspaces never stalls
    if job.tool == "propose_local_upload" && !blocking_uploads {
        let c = client.clone();
        let cfg_c = cfg.clone();
        let conn_c = conn.clone();
        tokio::spawn(async move {
            if let Err(err) = execute_and_report_job(c, cfg_c, conn_c, job, auto_confirm).await {
                eprintln!("[deskdive-rayne] async upload job error: {err}");
            }
        });
        return Ok(true);
    }

    execute_and_report_job(client.clone(), cfg.clone(), conn.clone(), job, auto_confirm).await?;
    Ok(true)
}

pub fn parse_deeplink_pair_url(raw: &str) -> Result<(String, String), Box<dyn Error + Send + Sync>> {
    let parsed = url::Url::parse(raw.trim()).map_err(|e| format!("Invalid deskdive URL: {e}"))?;
    if parsed.scheme() != "deskdive" {
        return Err(format!("Unsupported URL scheme: {}", parsed.scheme()).into());
    }
    if parsed.host_str() != Some("pair") {
        return Err(format!("Unsupported deskdive action: {:?}", parsed.host_str()).into());
    }
    let mut app_url: Option<String> = None;
    let mut code: Option<String> = None;
    for (k, v) in parsed.query_pairs() {
        match k.as_ref() {
            "appUrl" | "app_url" | "url" => app_url = Some(v.into_owned()),
            "code" => code = Some(v.into_owned()),
            _ => {}
        }
    }
    let app_url = app_url.ok_or("Missing appUrl parameter in deskdive://pair link")?;
    let parsed_app =
        url::Url::parse(app_url.trim()).map_err(|e| format!("Invalid appUrl in link: {e}"))?;
    let is_local = matches!(parsed_app.host_str(), Some("localhost" | "127.0.0.1"));
    if parsed_app.scheme() != "https" && !(parsed_app.scheme() == "http" && is_local) {
        return Err("appUrl must use https:// (or http://localhost for local dev)".into());
    }
    let code = code
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| (4..=12).contains(&s.len()) && s.chars().all(|c| c.is_ascii_alphanumeric()))
        .ok_or("Invalid or missing pairing code in deskdive://pair link")?;
    Ok((app_url.trim_end_matches('/').to_string(), code))
}

#[cfg(target_os = "macos")]
fn pick_folder_native() -> Result<Option<PathBuf>, Box<dyn Error + Send + Sync>> {
    let out = ProcessCommand::new("osascript")
        .args([
            "-e",
            "POSIX path of (choose folder with prompt \"Select a folder to share read-only with War Room / Rayne 2.0\")",
        ])
        .output()?;
    if out.status.success() {
        let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !p.is_empty() {
            return Ok(Some(PathBuf::from(p)));
        }
    }
    Ok(None)
}

#[cfg(target_os = "windows")]
fn pick_folder_native() -> Result<Option<PathBuf>, Box<dyn Error + Send + Sync>> {
    let script = r#"Add-Type -AssemblyName System.Windows.Forms; $f = New-Object System.Windows.Forms.FolderBrowserDialog; $f.Description = 'Select a folder to share read-only with War Room / Rayne 2.0'; if ($f.ShowDialog() -eq 'OK') { Write-Output $f.SelectedPath }"#;
    let out = ProcessCommand::new("powershell")
        .args(["-NoProfile", "-STA", "-Command", script])
        .output()?;
    if out.status.success() {
        let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !p.is_empty() {
            return Ok(Some(PathBuf::from(p)));
        }
    }
    Ok(None)
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn pick_folder_native() -> Result<Option<PathBuf>, Box<dyn Error + Send + Sync>> {
    Err("Native folder picker is supported on macOS and Windows; use `deskdive rayne add-folder <path>` on Linux.".into())
}

async fn pair_workspace(
    client: &reqwest::Client,
    app_url: &str,
    code: &str,
) -> Result<Value, Box<dyn Error + Send + Sync>> {
    let mut cfg = load_config()?;
    let base = app_url.trim_end_matches('/').to_string();
    let folders: Vec<Value> = cfg
        .approved_folders
        .iter()
        .map(|f| json!({ "id": f.id, "label": f.label }))
        .collect();
    let resp = client
        .post(format!("{base}/api/companion/pair"))
        .json(&json!({
            "action": "exchange",
            "code": code.trim().to_ascii_uppercase(),
            "deviceName": hostname_str(),
            "platform": format!("rust-{}", std::env::consts::OS),
            "folders": folders,
            "deskdiveAvailable": true,
        }))
        .send()
        .await?;
    let status = resp.status();
    let data: Value = resp.json().await.unwrap_or_else(|_| json!({}));
    if !status.is_success() {
        return Err(format!("Pairing failed ({status}): {data}").into());
    }
    let device_id = data["deviceId"]
        .as_str()
        .ok_or("Missing deviceId in pair response")?
        .to_string();
    let device_token = data["deviceToken"]
        .as_str()
        .ok_or("Missing deviceToken in pair response")?
        .to_string();
    let user_email = data["userEmail"].as_str().map(String::from);
    let firm_name = data["firmName"].as_str().map(String::from);
    let project_id = data["projectId"].as_str().map(String::from);

    let custody = store_device_token(&base, &device_id, &device_token)?;
    for old in cfg
        .connections
        .iter()
        .filter(|c| c.app_url.trim_end_matches('/') == base)
    {
        if old.device_id != device_id {
            delete_device_token(&old.app_url, &old.device_id);
        }
    }
    cfg.connections
        .retain(|c| c.app_url.trim_end_matches('/') != base);
    cfg.connections.push(CompanionConnection {
        app_url: base.clone(),
        device_id: device_id.clone(),
        device_token: None,
        token_custody: Some(custody.to_string()),
        user_email: user_email.clone(),
        firm_name: firm_name.clone(),
        project_id: project_id.clone(),
        paired_at: now_iso_utc(),
    });
    save_config(&cfg)?;
    Ok(json!({
        "paired": true,
        "appUrl": base,
        "deviceId": device_id,
        "userEmail": user_email,
        "firmName": firm_name,
        "projectId": project_id,
        "tokenCustody": custody,
        "deskdiveAvailable": true,
        "nativePdfExtractor": true,
        "engine": "deskdive-rust",
    }))
}

pub async fn dispatch(cmd: RayneCommand) -> Result<Value, Box<dyn Error + Send + Sync>> {
    let mut default_headers = reqwest::header::HeaderMap::new();
    default_headers.insert(
        reqwest::header::HeaderName::from_static("x-rayne-companion-version"),
        reqwest::header::HeaderValue::from_static(env!("CARGO_PKG_VERSION")),
    );
    let client = reqwest::Client::builder()
        .user_agent(concat!("deskdive/", env!("CARGO_PKG_VERSION")))
        .default_headers(default_headers)
        .timeout(Duration::from_secs(30))
        .build()?;

    match cmd {
        RayneCommand::AddFolder {
            path,
            label,
            app_url,
        } => {
            let entry = add_approved_folder_for_app(&path, label, app_url)?;
            Ok(serde_json::to_value(entry)?)
        }
        RayneCommand::Pair { app_url, code } => pair_workspace(&client, &app_url, &code).await,
        RayneCommand::PickFolder { label, app_url } => {
            if let Some(dir) = pick_folder_native()? {
                let entry = add_approved_folder_for_app(&dir, label, app_url)?;
                Ok(serde_json::to_value(entry)?)
            } else {
                Ok(json!({ "cancelled": true }))
            }
        }
        RayneCommand::OpenUrl { url } => {
            let (app_url, code) = parse_deeplink_pair_url(&url)?;
            let safe_url = sanitize_terminal_text(&app_url);
            let msg = format!(
                "Pair DeskDive on this computer with:\n\n{safe_url}\n\nPairing code: {code}\n\nOnly approve if you initiated this pairing inside War Room or Rayne 2.0."
            );
            let approved = match try_native_gui_confirm("DeskDive — Confirm Workspace Pairing", &msg) {
                Some(ConfirmOutcome::Approved) => true,
                Some(_) => false,
                None => {
                    println!("{msg}\nApprove pairing? [y/N]: ");
                    let mut line = String::new();
                    let n = io::stdin().read_line(&mut line)?;
                    n > 0 && matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
                }
            };
            if !approved {
                return Ok(json!({ "paired": false, "status": "declined_by_user", "appUrl": app_url }));
            }
            // If user hasn't picked any folder yet, open native folder picker first so they never hit "0 folders"
            let cfg_before = load_config()?;
            if !cfg_before
                .approved_folders
                .iter()
                .any(|f| f.allows_app(Some(&app_url)))
                && let Ok(Some(dir)) = pick_folder_native()
            {
                let _ = add_approved_folder_for_app(&dir, None, Some(app_url.clone()));
            }
            pair_workspace(&client, &app_url, &code).await
        }
        RayneCommand::ScreenSession {
            minutes,
            app_url,
            mode,
            stop,
        } => {
            let path = screen_session_path()?;
            if stop {
                let _ = fs::remove_file(&path);
                let ipc = std::sync::Arc::new(crate::daemon::LocalIpcClient::connect_default());
                if let Ok(Some(host)) = crate::host::IpcHost::attach(ipc).await {
                    let _ = crate::host::Host::stop(&host).await;
                }
                return Ok(json!({ "active": false, "stopped": true }));
            }
            let cfg = load_config()?;
            let target_url = app_url
                .or_else(|| cfg.connections.first().map(|c| c.app_url.clone()))
                .ok_or("No paired workspace found. Pair first or pass --app-url.")?;
            let clamped = minutes.clamp(1, 60);
            let normalized_mode = if mode.eq_ignore_ascii_case("guide") {
                "guide".to_string()
            } else {
                "step-confirm".to_string()
            };
            let lease = SupervisedScreenLease {
                active: true,
                allowed_app_url: target_url.trim_end_matches('/').to_string(),
                mode: normalized_mode,
                expires_at_unix: now_unix_secs() + (clamped as u64) * 60,
                started_at: now_iso_utc(),
            };
            save_screen_lease(&lease)?;
            Ok(serde_json::to_value(lease)?)
        }
        #[cfg(debug_assertions)]
        RayneCommand::Start {
            once,
            auto_confirm_for_test,
        } => {
            let initial = load_config()?;
            if initial.connections.is_empty() {
                return Err(
                    "No paired workspaces. Run `deskdive rayne pair <appUrl> <code>`.".into(),
                );
            }
            eprintln!(
                "[deskdive-rayne] Connected to {} workspace(s) · watching {} approved folder(s) — ready for jobs.",
                initial.connections.len(),
                initial.approved_folders.len()
            );
            let mut processed = 0usize;
            loop {
                let fresh = load_config()?;
                for conn in &fresh.connections {
                    if let Ok(true) =
                        poll_connection_once(&client, &fresh, conn, auto_confirm_for_test, once)
                            .await
                    {
                        processed += 1;
                    }
                }
                if once {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            Ok(json!({ "ok": true, "processedJobs": processed, "engine": "deskdive-rust" }))
        }
        #[cfg(not(debug_assertions))]
        RayneCommand::Start { once } => {
            let initial = load_config()?;
            if initial.connections.is_empty() {
                return Err(
                    "No paired workspaces. Run `deskdive rayne pair <appUrl> <code>`.".into(),
                );
            }
            eprintln!(
                "[deskdive-rayne] Connected to {} workspace(s) · watching {} approved folder(s) — ready for jobs.",
                initial.connections.len(),
                initial.approved_folders.len()
            );
            let mut processed = 0usize;
            loop {
                let fresh = load_config()?;
                for conn in &fresh.connections {
                    if let Ok(true) = poll_connection_once(&client, &fresh, conn, false, once).await
                    {
                        processed += 1;
                    }
                }
                if once {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            Ok(json!({ "ok": true, "processedJobs": processed, "engine": "deskdive-rust" }))
        }
        RayneCommand::Doctor => {
            let cfg = load_config()?;
            Ok(json!({
                "engine": "deskdive-rust",
                "version": env!("CARGO_PKG_VERSION"),
                "platform": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
                "configPath": config_path()?.display().to_string(),
                "approvedFolders": cfg.approved_folders,
                "connections": cfg.connections.iter().map(|c| json!({
                    "appUrl": c.app_url,
                    "deviceId": c.device_id,
                    "userEmail": c.user_email,
                    "firmName": c.firm_name,
                    "tokenCustody": c.token_custody.as_deref().unwrap_or(active_token_custody_label()),
                    "pairedAt": c.paired_at,
                })).collect::<Vec<_>>(),
                "tokenCustody": active_token_custody_label(),
                "deskdiveAvailable": true,
                "nativePdfExtractor": true,
                "pdfEngine": "lopdf-native-rust",
                "nativeGuiConfirm": cfg!(any(target_os = "windows", target_os = "macos")),
                "streamingUpload": true,
            }))
        }
        RayneCommand::Unpair { app_url } => {
            let base = app_url.trim_end_matches('/').to_string();
            let mut cfg = load_config()?;
            let mut removed = 0usize;
            for conn in cfg
                .connections
                .iter()
                .filter(|c| c.app_url.trim_end_matches('/') == base)
            {
                delete_device_token(&conn.app_url, &conn.device_id);
                removed += 1;
            }
            cfg.connections
                .retain(|c| c.app_url.trim_end_matches('/') != base);
            save_config(&cfg)?;
            Ok(json!({
                "unpaired": removed > 0,
                "removed": removed,
                "appUrl": base,
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_minimal_pdf(path: &Path, text: &str) {
        use lopdf::{Document, Object, Stream, content::{Content, Operation}, dictionary};
        let mut doc = Document::with_version("1.5");
        let pages_id = doc.new_object_id();
        let font_id = doc.add_object(dictionary! {
            "Type" => "Font",
            "Subtype" => "Type1",
            "BaseFont" => "Helvetica",
        });
        let resources_id = doc.add_object(dictionary! {
            "Font" => dictionary! { "F1" => font_id },
        });
        let content = Content {
            operations: vec![
                Operation::new("BT", vec![]),
                Operation::new("Tf", vec!["F1".into(), 12.into()]),
                Operation::new("Td", vec![72.into(), 720.into()]),
                Operation::new("Tj", vec![Object::string_literal(text)]),
                Operation::new("ET", vec![]),
            ],
        };
        let content_id = doc.add_object(Stream::new(dictionary! {}, content.encode().unwrap()));
        let page_id = doc.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
            "Contents" => content_id,
        });
        let pages = dictionary! {
            "Type" => "Pages",
            "Kids" => vec![page_id.into()],
            "Count" => 1,
            "Resources" => resources_id,
            "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
        };
        doc.objects.insert(pages_id, Object::Dictionary(pages));
        let catalog_id = doc.add_object(dictionary! {
            "Type" => "Catalog",
            "Pages" => pages_id,
        });
        doc.trailer.set("Root", catalog_id);
        doc.save(path).unwrap();
    }

    #[test]
    fn allowlist_search_preview_native_pdf_hash_and_traversal_block() {
        let approved = tempfile::tempdir().unwrap();
        let secret = tempfile::tempdir().unwrap();
        fs::create_dir_all(approved.path().join("2021-22")).unwrap();
        let txt_path = approved.path().join("2021-22/Orozco_Signed_Settlement.txt");
        fs::write(
            &txt_path,
            "Welman Orozco Index 156890/2021 settlement $5,900,000.",
        )
        .unwrap();
        let pdf_path = approved.path().join("2021-22/Liberty_LD0357_Rider.pdf");
        write_minimal_pdf(&pdf_path, "LD 03 57 Paragraph F Deductible Cap 25000");
        fs::write(secret.path().join("payroll.txt"), "SECRET PAYROLL").unwrap();

        let cfg = CompanionConfig {
            approved_folders: vec![ApprovedFolder {
                id: "fld-test".into(),
                path: fs::canonicalize(approved.path())
                    .unwrap()
                    .to_string_lossy()
                    .to_string(),
                label: "Sandor Insurance".into(),
                added_at: now_iso_utc(),
                allowed_app_urls: vec![],
            }],
            connections: vec![],
        };

        // 1. Search finds text content match
        let res = search_local_files(&cfg, &json!({ "query": "Orozco 156890" })).unwrap();
        let matches = res["matches"].as_array().unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0]["fileName"], "Orozco_Signed_Settlement.txt");
        assert_eq!(res["nativePdfExtractor"], true);
        assert_eq!(res["truncated"], false);

        // 2. Pure-Rust lopdf search finds PDF content without external pdftotext
        let pdf_res = search_local_files(&cfg, &json!({ "query": "Paragraph Deductible 25000" })).unwrap();
        let pdf_matches = pdf_res["matches"].as_array().unwrap();
        assert_eq!(pdf_matches.len(), 1);
        assert_eq!(pdf_matches[0]["fileName"], "Liberty_LD0357_Rider.pdf");

        // 3. Streaming SHA-256 hash works
        let (sha, len) = hash_file_streaming(&txt_path).unwrap();
        assert_eq!(sha.len(), 64);
        assert!(len > 20);

        // 4. Traversal and hidden dotfile paths blocked
        fs::create_dir_all(approved.path().join(".rayne-companion")).unwrap();
        fs::write(approved.path().join(".rayne-companion/config.json"), "{}").unwrap();
        assert!(resolve_safe_file_path(&cfg, "fld-test", "../payroll.txt").is_err());
        assert!(resolve_safe_file_path(&cfg, "fld-test", "/etc/passwd").is_err());
        assert!(resolve_safe_file_path(&cfg, "fld-test", ".rayne-companion/config.json").is_err());
        assert!(now_iso_utc().ends_with('Z'));
    }

    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn token_custody_legacy_migration_and_delete() {
        let _guard = ENV_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        // SAFETY: single-threaded unit test using isolated temp dir
        unsafe { std::env::set_var("RAYNE_COMPANION_HOME", tmp.path()) };
        let legacy_json = json!({
            "approvedFolders": [],
            "connections": [{
                "appUrl": "https://example.invalid",
                "deviceId": "cmp-dev-legacy1",
                "deviceToken": "super-secret-legacy-token-123",
                "userEmail": "rygo@fosslaw.co",
                "pairedAt": "2026-12-24T00:00:00Z"
            }]
        });
        fs::write(tmp.path().join("config.json"), serde_json::to_string_pretty(&legacy_json).unwrap()).unwrap();

        // Loading config migrates legacy plaintext token out of config.json
        let cfg = load_config().unwrap();
        assert_eq!(cfg.connections.len(), 1);
        assert!(cfg.connections[0].device_token.is_none());
        let rewritten = fs::read_to_string(tmp.path().join("config.json")).unwrap();
        assert!(!rewritten.contains("super-secret-legacy-token-123"));

        // Token resolves cleanly from token store
        let resolved = resolve_bearer_token(&cfg.connections[0]).unwrap();
        assert_eq!(resolved, "super-secret-legacy-token-123");

        // Deleting removes token
        delete_device_token("https://example.invalid", "cmp-dev-legacy1");
        assert!(resolve_bearer_token(&cfg.connections[0]).is_err());
        unsafe { std::env::remove_var("RAYNE_COMPANION_HOME") };
    }

    #[test]
    fn parse_deeplink_pair_url_validation() {
        let (url, code) = parse_deeplink_pair_url(
            "deskdive://pair?appUrl=https%3A%2F%2Fapp.raynelaw.io%2F&code=ab12cd",
        )
        .unwrap();
        assert_eq!(url, "https://app.raynelaw.io");
        assert_eq!(code, "AB12CD");

        // Localhost HTTP allowed for dev
        assert!(parse_deeplink_pair_url("deskdive://pair?appUrl=http%3A%2F%2Flocalhost%3A3000&code=XYZ789").is_ok());
        // Plain HTTP remote rejected
        assert!(parse_deeplink_pair_url("deskdive://pair?appUrl=http%3A%2F%2Fevil.example&code=XYZ789").is_err());
        // Wrong scheme or action rejected
        assert!(parse_deeplink_pair_url("javascript:alert(1)").is_err());
        assert!(parse_deeplink_pair_url("deskdive://exec?appUrl=https://app.raynelaw.io&code=XYZ789").is_err());
        // Bad code rejected
        assert!(parse_deeplink_pair_url("deskdive://pair?appUrl=https://app.raynelaw.io&code=a").is_err());
    }

    #[test]
    fn screen_session_lease_fail_closed_and_expiry() {
        let _guard = ENV_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        // SAFETY: isolated unit test tempdir
        unsafe { std::env::set_var("RAYNE_COMPANION_HOME", tmp.path()) };

        // 1. Missing lease fails closed
        assert!(load_active_screen_lease("https://war-room.example").is_err());

        // 2. Active lease succeeds for bound URL and rejects wrong URL
        let active = SupervisedScreenLease {
            active: true,
            allowed_app_url: "https://war-room.example".into(),
            mode: "step-confirm".into(),
            expires_at_unix: now_unix_secs() + 300,
            started_at: now_iso_utc(),
        };
        save_screen_lease(&active).unwrap();
        assert!(load_active_screen_lease("https://war-room.example").is_ok());
        assert!(load_active_screen_lease("https://evil.example").is_err());

        // 3. Expired lease fails closed
        let expired = SupervisedScreenLease {
            active: true,
            allowed_app_url: "https://war-room.example".into(),
            mode: "step-confirm".into(),
            expires_at_unix: now_unix_secs().saturating_sub(5),
            started_at: now_iso_utc(),
        };
        save_screen_lease(&expired).unwrap();
        assert!(load_active_screen_lease("https://war-room.example").is_err());
        unsafe { std::env::remove_var("RAYNE_COMPANION_HOME") };
    }

    #[test]
    fn per_workspace_folder_isolation() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        fs::write(dir_a.path().join("firm_a_secret.txt"), "Firm A privileged memo").unwrap();
        fs::write(dir_b.path().join("firm_b_secret.txt"), "Firm B privileged memo").unwrap();

        let cfg = CompanionConfig {
            approved_folders: vec![
                ApprovedFolder {
                    id: "fld-a".into(),
                    path: fs::canonicalize(dir_a.path()).unwrap().to_string_lossy().to_string(),
                    label: "Firm A".into(),
                    added_at: now_iso_utc(),
                    allowed_app_urls: vec!["https://firm-a.example".into()],
                },
                ApprovedFolder {
                    id: "fld-b".into(),
                    path: fs::canonicalize(dir_b.path()).unwrap().to_string_lossy().to_string(),
                    label: "Firm B".into(),
                    added_at: now_iso_utc(),
                    allowed_app_urls: vec!["https://firm-b.example".into()],
                },
            ],
            connections: vec![],
        };

        // Firm A sees ONLY Firm A's file and is blocked from resolving/previewing Firm B's folder
        let res_a = search_local_files_for_app(&cfg, &json!({ "query": "privileged" }), Some("https://firm-a.example")).unwrap();
        let hits_a = res_a["matches"].as_array().unwrap();
        assert_eq!(hits_a.len(), 1);
        assert_eq!(hits_a[0]["fileName"], "firm_a_secret.txt");
        assert!(resolve_safe_file_path_for_app(&cfg, "fld-b", "firm_b_secret.txt", Some("https://firm-a.example")).is_err());
        assert!(preview_local_file_for_app(&cfg, &json!({ "folderId": "fld-b", "relativePath": "firm_b_secret.txt" }), Some("https://firm-a.example")).is_err());
    }
}
