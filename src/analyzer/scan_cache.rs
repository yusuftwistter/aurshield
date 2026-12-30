use crate::analyzer::yara_rules::BUILTIN_RULES_VERSION;
use crate::model::Finding;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Bumped whenever scanning heuristics or built-in YARA rules change so stale cache entries
/// are automatically invalidated after an AurShield upgrade.
pub const SCAN_ENGINE_CACHE_VERSION: u32 = BUILTIN_RULES_VERSION * 10 + 2;
const MAX_CACHE_ENTRIES: usize = 4_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedScanEntry {
    pub findings: Vec<Finding>,
    pub ts: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanCache {
    pub engine_version: u32,
    #[serde(default)]
    pub app_version: String,
    #[serde(default)]
    pub sig_db_fingerprint: String,
    pub yara_enabled: bool,
    pub entries: HashMap<String, CachedScanEntry>,
    #[serde(skip)]
    dirty: bool,
}

/// Computes a deterministic fingerprint of the active signature DB + YARA rulepack generation
/// so any `sig-update` or custom YARA rule addition automatically invalidates cached scan results.
pub fn current_sig_db_fingerprint() -> String {
    let st = crate::analyzer::sig_db::get_local_sig_db_status();
    let yara_count = crate::analyzer::yara_rules::load_all_rules().len();
    format!(
        "h{}:i{}:d{}:t{}:y{}:r{}",
        st.hash_count,
        st.bad_ip_count,
        st.bad_domain_count,
        st.last_updated_epoch.unwrap_or(0),
        yara_count,
        BUILTIN_RULES_VERSION
    )
}

fn path_trust_zone(display_path: &str) -> &'static str {
    let trimmed = display_path.trim();
    if trimmed.starts_with("/usr/bin/")
        || trimmed.starts_with("/usr/lib/")
        || trimmed.starts_with("/usr/lib32/")
        || trimmed.starts_with("/usr/libexec/")
        || trimmed.starts_with("/opt/")
    {
        "sys"
    } else {
        "usr"
    }
}

fn composite_cache_key(scan_mode: &str, display_path: &str, sha256: &str) -> String {
    format!("{scan_mode}:{}:{sha256}", path_trust_zone(display_path))
}

impl ScanCache {
    pub fn empty(yara_enabled: bool) -> Self {
        Self::empty_with_fingerprint(yara_enabled, current_sig_db_fingerprint())
    }

    pub fn empty_with_fingerprint(yara_enabled: bool, sig_db_fingerprint: String) -> Self {
        Self {
            engine_version: SCAN_ENGINE_CACHE_VERSION,
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            sig_db_fingerprint,
            yara_enabled,
            entries: HashMap::new(),
            dirty: false,
        }
    }

    pub fn cache_path() -> PathBuf {
        let base = env::var("XDG_DATA_HOME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| env::var("HOME").ok().map(|h| PathBuf::from(h).join(".local/share")))
            .unwrap_or_else(|| PathBuf::from("/tmp"));
        base.join("aurshield").join("scan_cache.json")
    }

    pub fn load(yara_enabled: bool) -> Self {
        let fp = current_sig_db_fingerprint();
        Self::load_from_path(&Self::cache_path(), yara_enabled, fp)
    }

    pub fn load_from_path(path: &Path, yara_enabled: bool, sig_db_fingerprint: String) -> Self {
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                return Self::empty_with_fingerprint(yara_enabled, sig_db_fingerprint);
            }
        }
        if let Ok(raw) = fs::read_to_string(path) {
            if let Ok(parsed) = serde_json::from_str::<ScanCache>(&raw) {
                if parsed.engine_version == SCAN_ENGINE_CACHE_VERSION
                    && parsed.app_version == env!("CARGO_PKG_VERSION")
                    && parsed.sig_db_fingerprint == sig_db_fingerprint
                    && parsed.yara_enabled == yara_enabled
                {
                    return parsed;
                }
            }
        }
        Self::empty_with_fingerprint(yara_enabled, sig_db_fingerprint)
    }

    /// Looks up cached findings by `(scan_mode, trust_zone, sha256)` and rebinds their outer path
    /// to `display_path` while preserving any embedded ` :: /inner/path` suffix.
    pub fn get_rebound(
        &self,
        scan_mode: &str,
        sha256: &str,
        display_path: &str,
    ) -> Option<Vec<Finding>> {
        let key = composite_cache_key(scan_mode, display_path, sha256);
        let entry = self.entries.get(&key)?;
        let rebound = entry
            .findings
            .iter()
            .cloned()
            .map(|mut f| {
                f.file = Some(match f.file.as_deref() {
                    Some(stored) if stored.starts_with(" :: ") => {
                        format!("{display_path}{stored}")
                    }
                    Some(stored) if !stored.is_empty() && stored.starts_with('/') => {
                        format!("{display_path} :: {stored}")
                    }
                    _ => display_path.to_string(),
                });
                f
            })
            .collect();
        Some(rebound)
    }

    /// Stores scan findings keyed by `(scan_mode, trust_zone, sha256)`, stripping the outer path
    /// prefix so identical files/archives in the same zone reuse the cached result cleanly.
    pub fn insert(
        &mut self,
        scan_mode: &str,
        sha256: &str,
        display_path: &str,
        findings: &[Finding],
    ) {
        let key = composite_cache_key(scan_mode, display_path, sha256);
        let normalized: Vec<Finding> = findings
            .iter()
            .cloned()
            .map(|mut f| {
                if let Some(ref fp) = f.file {
                    if fp == display_path {
                        f.file = None;
                    } else if let Some(inner) = fp.strip_prefix(display_path) {
                        if inner.starts_with(" :: ") {
                            f.file = Some(inner.to_string());
                        }
                    }
                }
                f
            })
            .collect();

        if self.entries.len() >= MAX_CACHE_ENTRIES && !self.entries.contains_key(&key) {
            // Evict oldest ~10% entries to bound disk & memory usage
            let mut by_age: Vec<(String, i64)> = self
                .entries
                .iter()
                .map(|(k, v)| (k.clone(), v.ts))
                .collect();
            by_age.sort_by_key(|(_, ts)| *ts);
            for (old_key, _) in by_age.into_iter().take(MAX_CACHE_ENTRIES / 10) {
                self.entries.remove(&old_key);
            }
        }

        self.entries.insert(
            key,
            CachedScanEntry {
                findings: normalized,
                ts: Utc::now().timestamp(),
            },
        );
        self.dirty = true;
    }

    pub fn save_if_dirty(&mut self) {
        if !self.dirty {
            return;
        }
        let path = Self::cache_path();
        if self.save_to_path(&path).is_ok() {
            self.dirty = false;
        }
    }

    /// Atomically writes the cache JSON with strict owner-only Unix permissions (`0700` dir, `0600` file).
    pub fn save_to_path(&mut self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        }
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "refusing to write scan cache through symlink",
                ));
            }
        }
        let json = serde_json::to_string(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        let tmp_name = format!(
            ".{}.tmp.{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("scan_cache.json"),
            std::process::id()
        );
        let tmp_path = path.with_file_name(tmp_name);
        {
            #[cfg(unix)]
            let mut f = {
                use std::os::unix::fs::OpenOptionsExt;
                fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(&tmp_path)?
            };
            #[cfg(not(unix))]
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp_path)?;
            f.write_all(json.as_bytes())?;
            f.sync_all()?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp_path, path)?;
        self.dirty = false;
        Ok(())
    }
}
