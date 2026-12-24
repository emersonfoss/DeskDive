//! Native Rust Rayne Family Companion bridge (`deskdive rayne ...`).
//!
//! Implements the canonical Rayne Companion Protocol v1 (`PROTOCOL.md`)
//! directly inside the native Rust `deskdive` binary:
//! - Zero inbound open ports (outbound HTTPS polling over `reqwest` + `rustls`)
//! - Canonical `std::fs::canonicalize` folder-allowlist sandboxing
//! - Native recursive filename + text/PDF search and capped preview
//! - Mandatory local Human Confirm gate before multipart upload to War Room / Rayne 2.0
//! - Reports `deskdiveAvailable: true` with this binary's native version & path.

use clap::Subcommand;
use reqwest::multipart;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    error::Error,
    fs,
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
    process::Command as ProcessCommand,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

#[derive(Subcommand, Debug, Clone)]
pub enum RayneCommand {
    /// Approve a local directory for read-only Rayne/War Room search.
    AddFolder {
        /// Directory path to approve.
        path: PathBuf,
        /// Optional human-readable label (defaults to folder name).
        #[arg(long)]
        label: Option<String>,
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
        /// Auto-approve local upload confirmation (ONLY for automated tests).
        #[arg(long, hide = true)]
        auto_confirm_for_test: bool,
    },
    /// Print companion config, approved folders, paired apps, and DeskDive readiness.
    Doctor,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovedFolder {
    pub id: String,
    pub path: String,
    pub label: String,
    pub added_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompanionConnection {
    pub app_url: String,
    pub device_id: String,
    pub device_token: String,
    pub user_email: Option<String>,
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

#[derive(Debug, Deserialize)]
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

fn pdftotext_available() -> bool {
    ProcessCommand::new("pdftotext")
        .arg("-v")
        .output()
        .is_ok()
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

pub fn load_config() -> Result<CompanionConfig, Box<dyn Error + Send + Sync>> {
    let path = config_path()?;
    if !path.exists() {
        return Ok(CompanionConfig::default());
    }
    let raw = fs::read_to_string(&path)?;
    Ok(serde_json::from_str(&raw)?)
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
    let canonical = fs::canonicalize(dir)?;
    if !canonical.is_dir() {
        return Err(format!("Not a directory: {}", canonical.display()).into());
    }
    let canonical_str = canonical.to_string_lossy().to_string();
    let mut cfg = load_config()?;
    if let Some(existing) = cfg
        .approved_folders
        .iter_mut()
        .find(|f| f.path == canonical_str)
    {
        if let Some(l) = label {
            existing.label = l;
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
    };
    cfg.approved_folders.push(entry.clone());
    save_config(&cfg)?;
    Ok(entry)
}

/// Canonical path-traversal guard: resolves symlinks with `fs::canonicalize`
/// and proves the target lies strictly inside the approved folder root.
pub fn resolve_safe_file_path(
    cfg: &CompanionConfig,
    folder_id: &str,
    relative_path: &str,
) -> Result<(ApprovedFolder, PathBuf, String), Box<dyn Error + Send + Sync>> {
    let folder = cfg
        .approved_folders
        .iter()
        .find(|f| f.id == folder_id)
        .ok_or_else(|| format!("Unapproved or unknown folderId: {folder_id}"))?
        .clone();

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

pub fn search_local_files(cfg: &CompanionConfig, args: &Value) -> Result<Value, Box<dyn Error + Send + Sync>> {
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
    const MAX_SCAN: usize = 5000;

    fn walk_dir(
        folder: &ApprovedFolder,
        root_real: &Path,
        dir: &Path,
        terms: &[String],
        exts: &Option<HashSet<String>>,
        max_results: usize,
        matches: &mut Vec<Value>,
        scanned_files: &mut usize,
    ) {
        if matches.len() >= max_results || *scanned_files >= MAX_SCAN {
            return;
        }
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        for entry in rd.flatten() {
            if matches.len() >= max_results || *scanned_files >= MAX_SCAN {
                break;
            }
            let name_os = entry.file_name();
            let name = name_os.to_string_lossy();
            if name.starts_with('.') {
                continue;
            }
            let full = entry.path();
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_dir() {
                if !is_skip_dir(&name) {
                    walk_dir(
                        folder,
                        root_real,
                        &full,
                        terms,
                        exts,
                        max_results,
                        matches,
                        scanned_files,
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
                .unwrap_or_else(|_| name.to_string());
            let lower_rel = rel.to_ascii_lowercase();
            let name_hit = terms.iter().all(|t| lower_rel.contains(t));

            let mut match_type: Option<&str> = None;
            let mut snippet = String::new();

            if name_hit {
                match_type = Some("filename");
                let text = extract_text_snippet(&full, 4096);
                snippet = text
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
                    .chars()
                    .take(220)
                    .collect();
            } else if is_text_ext(&ext) || ext == "pdf" {
                let text = extract_text_snippet(&full, 65536);
                let lower_text = text.to_ascii_lowercase();
                if !lower_text.is_empty() && terms.iter().all(|t| lower_text.contains(t)) {
                    match_type = Some("content");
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
                }
            }

            if let Some(mt) = match_type
                && let Ok(meta) = fs::metadata(&full)
            {
                let mod_secs = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                matches.push(json!({
                    "folderId": folder.id,
                    "folderLabel": folder.label,
                    "relativePath": rel,
                    "fileName": name,
                    "sizeBytes": meta.len(),
                    "modifiedAt": mod_secs.to_string(),
                    "matchType": mt,
                    "snippet": snippet,
                }));
            }
        }
    }

    for folder in &cfg.approved_folders {
        if let Some(fid) = folder_filter
            && folder.id != fid
        {
            continue;
        }
        if let Ok(root_real) = fs::canonicalize(&folder.path) {
            walk_dir(
                folder,
                &root_real,
                &root_real,
                &terms,
                &exts,
                max_results,
                &mut matches,
                &mut scanned_files,
            );
        }
    }

    let max_scan_reached = scanned_files >= MAX_SCAN;
    let truncated = max_scan_reached || matches.len() >= max_results;
    Ok(json!({
        "matches": matches,
        "scannedFiles": scanned_files,
        "truncated": truncated,
        "maxScanReached": max_scan_reached,
        "pdftotextAvailable": pdftotext_available(),
        "engine": "deskdive-rust",
    }))
}

pub fn preview_local_file(cfg: &CompanionConfig, args: &Value) -> Result<Value, Box<dyn Error + Send + Sync>> {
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

    let (_folder, target_real, _safe_rel) = resolve_safe_file_path(cfg, folder_id, relative_path)?;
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
    }))
}

enum ConfirmOutcome {
    Approved,
    Declined,
    NonInteractive,
}

fn confirm_local_upload(
    app_url: &str,
    file_name: &str,
    relative_path: &str,
    size_bytes: u64,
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
    println!("\n========================================================");
    println!("  DESKDIVE / RAYNE — LOCAL UPLOAD CONFIRMATION REQUIRED");
    println!("========================================================");
    println!("  Target: {safe_url}");
    println!("  File:   {safe_file} ({size_bytes} bytes)");
    println!("  Path:   {safe_path}");
    if let Some(rfi) = rfi_id {
        println!("  RFI:    {}", sanitize_terminal_text(rfi));
    }
    println!("  Reason: {safe_reason}");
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

    let (_folder, target_real, safe_rel) = resolve_safe_file_path(cfg, folder_id, relative_path)?;
    let meta = fs::metadata(&target_real)?;
    let file_name = target_real
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "upload.bin".to_string());

    match confirm_local_upload(
        &conn.app_url,
        &file_name,
        &safe_rel,
        meta.len(),
        reason,
        target_rfi_id,
        auto_confirm,
    )? {
        ConfirmOutcome::Approved => {}
        ConfirmOutcome::Declined => {
            return Ok(json!({
                "approved": false,
                "status": "declined_by_user",
                "fileName": file_name,
            }));
        }
        ConfirmOutcome::NonInteractive => {
            return Ok(json!({
                "approved": false,
                "status": "non_interactive_stdin",
                "fileName": file_name,
            }));
        }
    }

    let bytes = fs::read(&target_real)?;
    let byte_len = bytes.len() as u64;
    let part = multipart::Part::bytes(bytes).file_name(file_name.clone());
    let mut form = multipart::Form::new()
        .part("file", part)
        .text("folderId", folder_id.to_string())
        .text("relativePath", safe_rel);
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
    let resp = client
        .post(&url)
        .timeout(Duration::from_secs(180))
        .bearer_auth(&conn.device_token)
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
    Ok(json!({
        "approved": true,
        "status": "uploaded",
        "vaultItemId": vault_item_id,
        "fileName": data.get("fileName").and_then(Value::as_str).unwrap_or(&file_name),
        "bytes": byte_len,
        "engine": "deskdive-rust",
    }))
}

fn hostname_str() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| format!("deskdive-{}", std::env::consts::OS))
}

async fn poll_connection_once(
    client: &reqwest::Client,
    cfg: &CompanionConfig,
    conn: &CompanionConnection,
    auto_confirm: bool,
) -> Result<bool, Box<dyn Error + Send + Sync>> {
    let base = conn.app_url.trim_end_matches('/');
    let resp = client
        .get(format!("{base}/api/companion/jobs/next"))
        .bearer_auth(&conn.device_token)
        .send()
        .await?;
    if !resp.status().is_success() {
        return Ok(false);
    }
    let env: NextJobEnvelope = resp.json().await?;
    let Some(job) = env.job else {
        return Ok(false);
    };

    let outcome: Result<Value, Box<dyn Error + Send + Sync>> = match job.tool.as_str() {
        "search_local_files" => search_local_files(cfg, &job.args),
        "preview_local_file" => preview_local_file(cfg, &job.args),
        "propose_local_upload" => {
            propose_local_upload(client, cfg, conn, &job.id, &job.args, auto_confirm).await
        }
        "deskdive_status" => Ok(json!({
            "installed": true,
            "nativeRust": true,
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
        other => Err(format!("Unsupported tool: {other}").into()),
    };

    let payload = match outcome {
        Ok(res) => json!({ "ok": true, "result": res, "error": Value::Null }),
        Err(err) => json!({ "ok": false, "result": Value::Null, "error": err.to_string() }),
    };

    let result_resp = client
        .post(format!("{base}/api/companion/jobs/{}/result", job.id))
        .bearer_auth(&conn.device_token)
        .json(&payload)
        .send()
        .await?;
    if !result_resp.status().is_success() {
        let st = result_resp.status();
        let body = result_resp.text().await.unwrap_or_default();
        return Err(format!("Server rejected job result for {} ({st}): {body}", job.id).into());
    }

    Ok(true)
}

pub async fn dispatch(cmd: RayneCommand) -> Result<Value, Box<dyn Error + Send + Sync>> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()?;

    match cmd {
        RayneCommand::AddFolder { path, label } => {
            let entry = add_approved_folder(&path, label)?;
            Ok(serde_json::to_value(entry)?)
        }
        RayneCommand::Pair { app_url, code } => {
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
            let project_id = data["projectId"].as_str().map(String::from);

            cfg.connections.retain(|c| c.app_url != base);
            cfg.connections.push(CompanionConnection {
                app_url: base.clone(),
                device_id: device_id.clone(),
                device_token,
                user_email: user_email.clone(),
                project_id: project_id.clone(),
                paired_at: now_iso_utc(),
            });
            save_config(&cfg)?;
            Ok(json!({
                "paired": true,
                "appUrl": base,
                "deviceId": device_id,
                "userEmail": user_email,
                "projectId": project_id,
                "deskdiveAvailable": true,
                "engine": "deskdive-rust",
            }))
        }
        RayneCommand::Start {
            once,
            auto_confirm_for_test,
        } => {
            let initial = load_config()?;
            if initial.connections.is_empty() {
                return Err("No paired workspaces. Run `deskdive rayne pair <appUrl> <code>`.".into());
            }
            let mut processed = 0usize;
            loop {
                let fresh = load_config()?;
                for conn in &fresh.connections {
                    if let Ok(true) =
                        poll_connection_once(&client, &fresh, conn, auto_confirm_for_test).await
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
                    "pairedAt": c.paired_at,
                })).collect::<Vec<_>>(),
                "deskdiveAvailable": true,
                "pdftotextAvailable": pdftotext_available(),
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_search_preview_and_traversal_block() {
        let approved = tempfile::tempdir().unwrap();
        let secret = tempfile::tempdir().unwrap();
        fs::create_dir_all(approved.path().join("2021-22")).unwrap();
        fs::write(
            approved.path().join("2021-22/Orozco_Signed_Settlement.txt"),
            "Welman Orozco Index 156890/2021 settlement $5,900,000.",
        )
        .unwrap();
        fs::write(secret.path().join("payroll.txt"), "SECRET PAYROLL").unwrap();

        let cfg = CompanionConfig {
            approved_folders: vec![ApprovedFolder {
                id: "fld-test".into(),
                path: fs::canonicalize(approved.path())
                    .unwrap()
                    .to_string_lossy()
                    .to_string(),
                label: "Sandor Insurance".into(),
                added_at: "0".into(),
            }],
            connections: vec![],
        };

        // 1. Search finds content match
        let res = search_local_files(&cfg, &json!({ "query": "Orozco 156890" })).unwrap();
        let matches = res["matches"].as_array().unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0]["fileName"], "Orozco_Signed_Settlement.txt");

        // 2. Preview reads safely
        let prev = preview_local_file(
            &cfg,
            &json!({
                "folderId": "fld-test",
                "relativePath": matches[0]["relativePath"].as_str().unwrap(),
            }),
        )
        .unwrap();
        assert!(prev["textPreview"].as_str().unwrap().contains("$5,900,000"));

        // 3. Traversal and hidden dotfile paths blocked
        fs::create_dir_all(approved.path().join(".rayne-companion")).unwrap();
        fs::write(approved.path().join(".rayne-companion/config.json"), "{}").unwrap();
        assert!(resolve_safe_file_path(&cfg, "fld-test", "../payroll.txt").is_err());
        assert!(resolve_safe_file_path(&cfg, "fld-test", "/etc/passwd").is_err());
        assert!(resolve_safe_file_path(&cfg, "fld-test", ".rayne-companion/config.json").is_err());
        assert!(res["truncated"].is_boolean());
        assert!(res["pdftotextAvailable"].is_boolean());
        assert!(now_iso_utc().ends_with('Z'));
    }
}
