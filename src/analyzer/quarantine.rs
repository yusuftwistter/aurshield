use crate::analyzer::threat_intel::sha256_file;
use crate::model::{Finding, Verdict};
use crate::settings::data_dir;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum QuarantineError {
    #[error("Dosya bulunamadı: {0}")]
    NotFound(String),
    #[error("Karantina kaydı bulunamadı: {0}")]
    EntryNotFound(String),
    #[error("Güvenlik nedeniyle sistem dizinleri karantinaya alınamaz: {0}")]
    ProtectedPath(String),
    #[error("G/Ç hatası: {0}")]
    Io(#[from] io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id: String,
    pub original_path: String,
    pub vault_path: String,
    pub sha256: String,
    pub reason: String,
    pub quarantined_at: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanHistoryEntry {
    pub id: String,
    pub timestamp: String,
    pub mode: String,
    pub target: String,
    #[serde(default)]
    pub manual_path: Option<String>,
    pub items_scanned: usize,
    #[serde(default)]
    pub files_scanned: usize,
    #[serde(default)]
    pub apps_checked: usize,
    pub threats_found: usize,
    #[serde(default)]
    pub warnings_found: usize,
    pub score: u32,
    pub verdict: Verdict,
    pub duration_ms: u64,
    #[serde(default)]
    pub cancelled: bool,
    #[serde(default)]
    pub scanned_locations: Vec<String>,
    #[serde(default)]
    pub findings: Vec<Finding>,
}

fn quarantine_dir() -> PathBuf {
    data_dir().join("quarantine")
}

fn manifest_path() -> PathBuf {
    quarantine_dir().join("manifest.json")
}

fn history_path() -> PathBuf {
    data_dir().join("history.json")
}

pub fn list_quarantine() -> Vec<QuarantineEntry> {
    let path = manifest_path();
    fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<QuarantineEntry>>(&s).ok())
        .unwrap_or_default()
}

/// Returns true if a path resides in a critical OS-managed directory that must never be moved to quarantine.
pub fn is_protected_system_path(abs_path: &str) -> bool {
    const PROTECTED_PREFIXES: &[&str] = &[
        "/bin/",
        "/sbin/",
        "/lib/",
        "/lib64/",
        "/usr/bin/",
        "/usr/lib/",
        "/usr/lib32/",
        "/usr/share/",
        "/boot/",
        "/etc/",
        "/proc/",
        "/sys/",
        "/dev/",
        "/var/lib/pacman/",
    ];
    PROTECTED_PREFIXES
        .iter()
        .any(|prefix| abs_path.starts_with(prefix))
}

fn atomic_write_json(path: &Path, content: &str) -> Result<(), io::Error> {
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, content)?;
    fs::rename(&tmp, path)
}

fn save_manifest(entries: &[QuarantineEntry]) -> Result<(), io::Error> {
    fs::create_dir_all(quarantine_dir())?;
    let json = serde_json::to_string_pretty(entries)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    atomic_write_json(&manifest_path(), &json)
}

/// Safely moves a suspicious file into the AurShield quarantine vault and strips execute bits.
/// AurShield NEVER calls this automatically — it requires explicit user confirmation.
pub fn quarantine_file(path: &Path, reason: &str) -> Result<QuarantineEntry, QuarantineError> {
    if !path.is_file() {
        return Err(QuarantineError::NotFound(path.display().to_string()));
    }

    let abs = fs::canonicalize(path)?;
    let abs_str = abs.to_string_lossy().to_string();

    // Never quarantine critical system root files by mistake
    if is_protected_system_path(&abs_str) {
        return Err(QuarantineError::ProtectedPath(abs_str));
    }

    let sha256 = sha256_file(&abs)?;
    let size_bytes = fs::metadata(&abs)?.len();
    let ts = Utc::now();
    let id = format!("Q-{}-{}", ts.timestamp_millis(), &sha256[..8.min(sha256.len())]);

    let vault_dir = quarantine_dir().join("vault");
    fs::create_dir_all(&vault_dir)?;
    let vault_path = vault_dir.join(format!("{id}.quarantined"));

    // Move across filesystems safely (rename -> fallback to copy + remove)
    if fs::rename(&abs, &vault_path).is_err() {
        fs::copy(&abs, &vault_path)?;
        fs::remove_file(&abs)?;
    }

    // Strip execute permissions so quarantined file cannot be executed accidentally
    let _ = fs::set_permissions(&vault_path, fs::Permissions::from_mode(0o600));

    let entry = QuarantineEntry {
        id,
        original_path: abs_str,
        vault_path: vault_path.display().to_string(),
        sha256,
        reason: reason.to_string(),
        quarantined_at: ts.format("%Y-%m-%d %H:%M:%S UTC").to_string(),
        size_bytes,
    };

    let mut manifest = list_quarantine();
    manifest.insert(0, entry.clone());
    save_manifest(&manifest)?;

    Ok(entry)
}

pub fn restore_quarantine(id: &str) -> Result<QuarantineEntry, QuarantineError> {
    let mut manifest = list_quarantine();
    let Some(pos) = manifest.iter().position(|e| e.id == id) else {
        return Err(QuarantineError::EntryNotFound(id.to_string()));
    };

    let entry = manifest.remove(pos);
    let src = PathBuf::from(&entry.vault_path);
    let dst = PathBuf::from(&entry.original_path);

    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }

    if fs::rename(&src, &dst).is_err() {
        fs::copy(&src, &dst)?;
        let _ = fs::remove_file(&src);
    }

    save_manifest(&manifest)?;
    Ok(entry)
}

pub fn delete_quarantine(id: &str) -> Result<(), QuarantineError> {
    let mut manifest = list_quarantine();
    let Some(pos) = manifest.iter().position(|e| e.id == id) else {
        return Err(QuarantineError::EntryNotFound(id.to_string()));
    };

    let entry = manifest.remove(pos);
    let src = PathBuf::from(&entry.vault_path);
    if src.exists() {
        fs::remove_file(&src)?;
    }

    save_manifest(&manifest)?;
    Ok(())
}

/// Permanently deletes a user-confirmed threat file directly after canonicalizing symlinks
/// and verifying it is NOT inside a protected OS system directory.
pub fn delete_threat_file(path: &Path) -> Result<String, QuarantineError> {
    if !path.is_file() {
        return Err(QuarantineError::NotFound(path.display().to_string()));
    }

    let abs = fs::canonicalize(path)?;
    let abs_str = abs.to_string_lossy().to_string();

    if is_protected_system_path(&abs_str) {
        return Err(QuarantineError::ProtectedPath(abs_str));
    }

    fs::remove_file(&abs)?;
    Ok(abs_str)
}

fn save_history_at(path: &Path, entries: &[ScanHistoryEntry]) -> Result<(), io::Error> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(entries)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    atomic_write_json(path, &json)
}

pub fn load_history_at(path: &Path) -> Vec<ScanHistoryEntry> {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<ScanHistoryEntry>>(&s).ok())
        .unwrap_or_default()
}

pub fn append_history_at(path: &Path, entry: ScanHistoryEntry) {
    let mut list = load_history_at(path);
    list.insert(0, entry);
    list.truncate(50);
    let _ = save_history_at(path, &list);
}

pub fn delete_history_entry_at(path: &Path, id: &str) -> Result<bool, io::Error> {
    let mut list = load_history_at(path);
    let before = list.len();
    list.retain(|e| e.id != id);
    if list.len() == before {
        return Ok(false);
    }
    save_history_at(path, &list)?;
    Ok(true)
}

pub fn clear_history_at(path: &Path) -> Result<usize, io::Error> {
    let count = load_history_at(path).len();
    save_history_at(path, &[])?;
    Ok(count)
}

pub fn load_history() -> Vec<ScanHistoryEntry> {
    load_history_at(&history_path())
}

pub fn append_history(entry: ScanHistoryEntry) {
    append_history_at(&history_path(), entry);
}

/// Removes a single scan history record by ID. Returns `true` if a record was removed.
pub fn delete_history_entry(id: &str) -> Result<bool, io::Error> {
    delete_history_entry_at(&history_path(), id)
}

/// Clears all saved scan history records. Returns how many records were removed.
pub fn clear_history() -> Result<usize, io::Error> {
    clear_history_at(&history_path())
}
