use crate::model::{Category, Finding, Severity};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClamAvStatus {
    pub installed: bool,
    pub daemon_available: bool,
    pub database_ready: bool,
    pub version: Option<String>,
    pub message: String,
}

pub fn get_clamav_status() -> ClamAvStatus {
    let has_clamdscan = command_exists("clamdscan");
    let has_clamscan = command_exists("clamscan");
    let installed = has_clamdscan || has_clamscan;

    let daemon_available = has_clamdscan
        && Command::new("clamdscan")
            .arg("--ping")
            .arg("1")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);

    let db_dir = Path::new("/var/lib/clamav");
    let database_ready = db_dir.is_dir()
        && fs::read_dir(db_dir)
            .ok()
            .map(|rd| {
                rd.flatten().any(|e| {
                    let name = e.file_name().to_string_lossy().to_ascii_lowercase();
                    name.ends_with(".cvd") || name.ends_with(".cld")
                })
            })
            .unwrap_or(false);

    let version = if has_clamscan {
        Command::new("clamscan")
            .arg("--version")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
    } else {
        None
    };

    let message = if !installed {
        "ClamAV kurulu değil (8M+ imza için: sudo pacman -S clamav && sudo freshclam)".to_string()
    } else if !database_ready {
        "ClamAV kurulu ama virüs veritabanı indirilmemiş (freshclam çalıştırın)".to_string()
    } else if daemon_available {
        "ClamAV Daemon aktif — 8M+ virüs imzası anlık taramaya hazır".to_string()
    } else {
        "ClamAV CLI aktif — 8M+ virüs imzası taramaya hazır".to_string()
    };

    ClamAvStatus {
        installed,
        daemon_available,
        database_ready,
        version,
        message,
    }
}

/// Scans a file or directory using ClamAV (`clamdscan` preferred for speed, fallback to `clamscan`).
/// Returns Critical findings for every signature match found.
pub fn scan_path_with_clamav(target: &Path) -> Vec<Finding> {
    scan_path_with_clamav_opts(target, true)
}

/// Scans a path with ClamAV. When `allow_cold_clamscan` is `false` (used during bulk archive/directory
/// sweeps), only the fast resident `clamdscan` daemon (~5 ms/file) is invoked; spawning cold `clamscan`
/// per file would reload 8M+ signatures from disk (~20 s/file) and freeze multi-file scans.
pub fn scan_path_with_clamav_opts(target: &Path, allow_cold_clamscan: bool) -> Vec<Finding> {
    if !target.exists() {
        return Vec::new();
    }
    let db_dir = Path::new("/var/lib/clamav");
    let database_ready = db_dir.is_dir()
        && fs::read_dir(db_dir)
            .ok()
            .map(|rd| {
                rd.flatten().any(|e| {
                    let name = e.file_name().to_string_lossy().to_ascii_lowercase();
                    name.ends_with(".cvd") || name.ends_with(".cld")
                })
            })
            .unwrap_or(false);
    if !database_ready {
        return Vec::new();
    }

    let target_str = target.to_string_lossy().to_string();
    let clamd_socket_exists = Path::new("/run/clamav/clamd.ctl").exists()
        || Path::new("/var/run/clamav/clamd.ctl").exists()
        || Path::new("/tmp/clamd.socket").exists();
    let daemon_available = clamd_socket_exists
        && command_exists("clamdscan")
        && Command::new("clamdscan")
            .args(["--ping", "1"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);

    let output = if daemon_available {
        Command::new("clamdscan")
            .args(["--no-summary", "--fdpass", "--infected", &target_str])
            .output()
    } else if allow_cold_clamscan && command_exists("clamscan") {
        Command::new("clamscan")
            .args([
                "--no-summary",
                "--infected",
                "--max-filesize=50M",
                "--max-scansize=100M",
                &target_str,
            ])
            .output()
    } else {
        return Vec::new();
    };

    let Ok(out) = output else {
        return Vec::new();
    };

    // ClamAV exits with code 1 when virus(es) are found, 0 when clean, 2 on error.
    let stdout = String::from_utf8_lossy(&out.stdout);
    parse_clamav_output(&stdout)
}

pub fn parse_clamav_output(stdout: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(without_found) = trimmed.strip_suffix(" FOUND") {
            if let Some((file_part, sig_part)) = without_found.rsplit_once(':') {
                let file_path = file_part.trim().to_string();
                let signature = sig_part.trim().to_string();
                findings.push(Finding {
                    rule_id: "CLAM001".to_string(),
                    severity: Severity::Critical,
                    category: Category::ArchiveArtifact,
                    title_tr: format!("ClamAV zararlı yazılım imzası yakalandı: {signature}"),
                    title_en: format!("ClamAV malware signature detected: {signature}"),
                    explanation_tr: format!(
                        "ClamAV virüs veritabanı bu dosyada bilinen '{signature}' zararlı yazılımını tespit etti!"
                    ),
                    explanation_en: format!(
                        "ClamAV virus database matched known malware signature '{signature}'!"
                    ),
                    file: Some(file_path),
                    line: None,
                    snippet: Some(signature),
                    points: 95,
                });
            }
        }
    }
    findings
}

/// Updates ClamAV signature database via `freshclam` (or `pkexec freshclam` when non-root).
pub fn update_clamav_database(use_pkexec: bool) -> Result<String, String> {
    if !command_exists("freshclam") {
        return Err(
            "freshclam bulunamadı. Kurmak için: sudo pacman -S clamav".to_string(),
        );
    }

    let output = if use_pkexec && command_exists("pkexec") {
        Command::new("pkexec").arg("freshclam").output()
    } else {
        Command::new("freshclam").output()
    }
    .map_err(|e| format!("freshclam çalıştırılamadı: {e}"))?;

    if output.status.success() {
        Ok("ClamAV virüs imza veritabanı başarıyla güncellendi.".to_string())
    } else {
        let err_txt = String::from_utf8_lossy(&output.stderr);
        Err(format!(
            "freshclam başarısız oldu: {}",
            err_txt.lines().next().unwrap_or("yetki gerekli")
        ))
    }
}

fn command_exists(name: &str) -> bool {
    Command::new("which")
        .arg(name)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}
