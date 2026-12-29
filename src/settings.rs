use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::io;
use std::path::PathBuf;

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustedFileEntry {
    pub path: String,
    pub sha256: String,
    #[serde(default)]
    pub added_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub auto_scan_on_install: bool,
    pub auto_scan_background: bool,
    pub auto_scan_interval_hours: u32,
    #[serde(default)]
    pub realtime_watch_enabled: bool,
    #[serde(default = "default_true")]
    pub start_in_tray_on_boot: bool,
    #[serde(default = "default_true")]
    pub minimize_to_tray_on_close: bool,
    #[serde(default = "default_true")]
    pub auto_check_app_updates: bool,
    pub auto_update_signatures: bool,
    pub official_pkg_fp_shield: bool,
    pub notifications_enabled: bool,
    pub typosquatting_protection: bool,
    pub yara_enabled: bool,
    pub clamav_enabled: bool,
    pub proc_scan_enabled: bool,
    pub sandbox_builds: bool,
    pub threat_intel_enabled: bool,
    pub block_threshold: String, // "medium" | "high" | "critical"
    pub language: String,        // "tr" | "en"
    pub trusted_packages: Vec<String>,
    #[serde(default)]
    pub trusted_files: Vec<TrustedFileEntry>,
    pub excluded_paths: Vec<String>,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            auto_scan_on_install: true,
            auto_scan_background: false,
            auto_scan_interval_hours: 24,
            realtime_watch_enabled: false,
            start_in_tray_on_boot: true,
            minimize_to_tray_on_close: true,
            auto_check_app_updates: true,
            auto_update_signatures: true,
            official_pkg_fp_shield: true,
            notifications_enabled: true,
            typosquatting_protection: true,
            yara_enabled: true,
            clamav_enabled: true,
            proc_scan_enabled: true,
            sandbox_builds: false,
            threat_intel_enabled: true,
            block_threshold: "high".to_string(),
            language: "tr".to_string(),
            trusted_packages: Vec::new(),
            trusted_files: Vec::new(),
            excluded_paths: vec![
                "/proc".to_string(),
                "/sys".to_string(),
                "/dev".to_string(),
                "/run".to_string(),
            ],
        }
    }
}

impl AppSettings {
    pub fn is_package_trusted(&self, pkg: &str) -> bool {
        let lower = pkg.trim().to_ascii_lowercase();
        self.trusted_packages
            .iter()
            .any(|p| p.trim().eq_ignore_ascii_case(&lower))
    }

    /// Returns `true` only when `path` is pinned in `trusted_files` AND its current SHA-256
    /// matches byte-for-byte. Any modification to the file automatically invalidates trust.
    pub fn is_file_trusted(&self, path: &std::path::Path, sha256_hex: &str) -> bool {
        if self.trusted_files.is_empty() {
            return false;
        }
        let lower_hash = sha256_hex.trim().to_ascii_lowercase();
        let display = path.to_string_lossy();
        let canonical = fs::canonicalize(path).ok();
        self.trusted_files.iter().any(|entry| {
            if !entry.sha256.eq_ignore_ascii_case(&lower_hash) {
                return false;
            }
            if entry.path == display.as_ref() {
                return true;
            }
            if let Some(ref canon) = canonical {
                if entry.path == canon.to_string_lossy().as_ref() {
                    return true;
                }
                if let Ok(entry_canon) = fs::canonicalize(&entry.path) {
                    return &entry_canon == canon;
                }
            }
            false
        })
    }

    pub fn trust_file_with_hash(
        &mut self,
        path: &std::path::Path,
        sha256_hex: &str,
        added_at: String,
    ) -> TrustedFileEntry {
        let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let path_str = canonical.display().to_string();
        let lower_hash = sha256_hex.trim().to_ascii_lowercase();
        self.trusted_files.retain(|e| e.path != path_str);
        let entry = TrustedFileEntry {
            path: path_str,
            sha256: lower_hash,
            added_at,
        };
        self.trusted_files.push(entry.clone());
        entry
    }
}

/// Looks up a user's home directory from `/etc/passwd` by username or numeric UID.
fn lookup_passwd_home(target_user: Option<&str>, target_uid: Option<&str>) -> Option<PathBuf> {
    let raw = fs::read_to_string("/etc/passwd").ok()?;
    for line in raw.lines() {
        let cols: Vec<&str> = line.split(':').collect();
        if cols.len() < 6 {
            continue;
        }
        let matched = target_user.is_some_and(|u| cols[0] == u)
            || target_uid.is_some_and(|id| cols[2] == id);
        if matched && !cols[5].trim().is_empty() {
            return Some(PathBuf::from(cols[5].trim()));
        }
    }
    None
}

/// Resolves the invoking desktop user's home directory even when invoked via `sudo` / `pkexec`
/// (e.g. inside pacman PreTransaction hooks where `HOME=/root`).
pub fn effective_invoking_user_home() -> Option<PathBuf> {
    if let Ok(sudo_user) = env::var("SUDO_USER") {
        let u = sudo_user.trim();
        if !u.is_empty() && u != "root" {
            if let Some(home) = lookup_passwd_home(Some(u), None) {
                return Some(home);
            }
            let fallback = PathBuf::from("/home").join(u);
            if fallback.is_dir() {
                return Some(fallback);
            }
        }
    }
    if let Ok(pkexec_uid) = env::var("PKEXEC_UID") {
        let id = pkexec_uid.trim();
        if !id.is_empty() && id != "0" {
            if let Some(home) = lookup_passwd_home(None, Some(id)) {
                return Some(home);
            }
        }
    }
    env::var("HOME")
        .ok()
        .filter(|h| !h.trim().is_empty())
        .map(PathBuf::from)
}

pub fn config_dir() -> PathBuf {
    if let Ok(xdg) = env::var("XDG_CONFIG_HOME") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join("aurshield");
        }
    }
    env::var("HOME")
        .map(|h| PathBuf::from(h).join(".config/aurshield"))
        .unwrap_or_else(|_| PathBuf::from(".aurshield"))
}

pub fn data_dir() -> PathBuf {
    if let Ok(xdg) = env::var("XDG_DATA_HOME") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join("aurshield");
        }
    }
    env::var("HOME")
        .map(|h| PathBuf::from(h).join(".local/share/aurshield"))
        .unwrap_or_else(|_| PathBuf::from(".aurshield-data"))
}

pub fn config_file_path() -> PathBuf {
    config_dir().join("config.json")
}

impl AppSettings {
    pub fn load() -> Self {
        let path = config_file_path();
        if let Ok(raw) = fs::read_to_string(&path) {
            if let Ok(parsed) = serde_json::from_str::<AppSettings>(&raw) {
                return parsed;
            }
        }
        Self::default()
    }

    /// Loads user settings when running as `root` inside a pacman ALPM hook by checking
    /// the invoking `SUDO_USER` / `PKEXEC_UID` config directory first.
    pub fn load_for_hook() -> Self {
        if let Some(user_home) = effective_invoking_user_home() {
            let user_cfg = user_home.join(".config/aurshield/config.json");
            if let Ok(raw) = fs::read_to_string(&user_cfg) {
                if let Ok(parsed) = serde_json::from_str::<AppSettings>(&raw) {
                    return parsed;
                }
            }
        }
        Self::load()
    }

    pub fn save(&self) -> Result<(), io::Error> {
        let dir = config_dir();
        fs::create_dir_all(&dir)?;
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let target = config_file_path();
        let tmp = target.with_extension("json.tmp");
        fs::write(&tmp, json)?;
        fs::rename(&tmp, target)
    }
}

/// Computes the SHA-256 digest of a local file, refuses known exact malware hashes (`SIG001`),
/// and persists a SHA-256-pinned trust entry in `AppSettings`. Modifying even 1 byte later
/// automatically invalidates the pinned digest and resumes full scanning.
pub fn trust_local_file(path: &std::path::Path) -> Result<TrustedFileEntry, String> {
    if !path.is_file() {
        return Err(format!("Dosya bulunamadı: {}", path.display()));
    }
    let sha256 = crate::analyzer::threat_intel::sha256_file(path)
        .map_err(|e| format!("Dosya SHA-256 özeti okunamadı: {e}"))?;
    if crate::analyzer::sig_db::check_file_hash_local(&path.display().to_string(), &sha256).is_some()
    {
        return Err(
            "Bu dosya yerel imza veritabanında kesin zararlı yazılım (SIG001) olarak kayıtlı olduğu için güven listesine eklenemez."
                .to_string(),
        );
    }
    let mut settings = AppSettings::load();
    let entry = settings.trust_file_with_hash(
        path,
        &sha256,
        chrono::Utc::now().format("%Y-%m-%d %H:%M UTC").to_string(),
    );
    settings
        .save()
        .map_err(|e| format!("Güvenilen dosya ayarı kaydedilemedi: {e}"))?;
    Ok(entry)
}
