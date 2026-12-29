//! Temporary protection pause ("Korumayı Duraklat").
//!
//! When the user pauses protection, the pause state is stored in
//! `~/.local/share/aurshield/pause.json`. While a pause is active:
//! - the pacman PreTransaction install shield lets packages through (`hook check`),
//! - the realtime inotify watcher stops scanning new files,
//! - the scheduled background auto-scan skips its run (`av quick --if-not-paused`).
//!
//! Pause modes:
//! - `timed`: active until `until_epoch` (unix seconds), then automatically expires;
//! - `until_reboot`: active while the recorded `/proc/sys/kernel/random/boot_id` matches;
//! - `until_resume`: active until the user explicitly resumes protection.

use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::settings::data_dir;

/// Upper bound for timed pauses: 30 days.
pub const MAX_TIMED_PAUSE_MINUTES: u32 = 60 * 24 * 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PauseMode {
    Timed,
    UntilReboot,
    UntilResume,
}

impl PauseMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            PauseMode::Timed => "timed",
            PauseMode::UntilReboot => "until_reboot",
            PauseMode::UntilResume => "until_resume",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PauseState {
    pub mode: PauseMode,
    #[serde(default)]
    pub until_epoch: Option<i64>,
    #[serde(default)]
    pub boot_id: Option<String>,
    #[serde(default)]
    pub started_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PauseStatus {
    pub active: bool,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub until_epoch: Option<i64>,
    #[serde(default)]
    pub remaining_seconds: Option<i64>,
    pub message_tr: String,
    pub message_en: String,
}

fn inactive_status(tr: &str, en: &str) -> PauseStatus {
    PauseStatus {
        active: false,
        mode: None,
        until_epoch: None,
        remaining_seconds: None,
        message_tr: tr.to_string(),
        message_en: en.to_string(),
    }
}

pub fn pause_file_path() -> PathBuf {
    data_dir().join("pause.json")
}

/// Reads the current Linux boot identifier used to scope "until reboot" pauses.
pub fn current_boot_id() -> Option<String> {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn load_pause_state_from(path: &Path) -> Option<PauseState> {
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str::<PauseState>(&raw).ok()
}

pub fn save_pause_state_to(path: &Path, state: &PauseState) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Duraklatma dizini oluşturulamadı: {e}"))?;
    }
    let json = serde_json::to_string_pretty(state)
        .map_err(|e| format!("Duraklatma durumu serileştirilemedi: {e}"))?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, json).map_err(|e| format!("Duraklatma durumu yazılamadı: {e}"))?;
    fs::rename(&tmp, path).map_err(|e| format!("Duraklatma durumu kaydedilemedi: {e}"))?;
    Ok(())
}

/// Pure evaluation of a stored pause state against the current clock and boot id.
pub fn evaluate_pause(
    state: Option<&PauseState>,
    now_epoch: i64,
    boot_id: Option<&str>,
) -> PauseStatus {
    let Some(state) = state else {
        return inactive_status("Koruma aktif.", "Protection is active.");
    };
    match state.mode {
        PauseMode::Timed => {
            let until = state.until_epoch.unwrap_or(0);
            let remaining = until - now_epoch;
            if remaining <= 0 {
                return inactive_status(
                    "Duraklatma süresi doldu; koruma yeniden aktif.",
                    "Pause expired; protection is active again.",
                );
            }
            PauseStatus {
                active: true,
                mode: Some("timed".to_string()),
                until_epoch: Some(until),
                remaining_seconds: Some(remaining),
                message_tr: "Koruma geçici olarak duraklatıldı.".to_string(),
                message_en: "Protection is temporarily paused.".to_string(),
            }
        }
        PauseMode::UntilReboot => {
            let same_boot = match (state.boot_id.as_deref(), boot_id) {
                (Some(stored), Some(current)) => stored == current,
                _ => false,
            };
            if !same_boot {
                return inactive_status(
                    "Bilgisayar yeniden başlatıldı; koruma yeniden aktif.",
                    "Computer restarted; protection is active again.",
                );
            }
            PauseStatus {
                active: true,
                mode: Some("until_reboot".to_string()),
                until_epoch: None,
                remaining_seconds: None,
                message_tr: "Koruma bilgisayar yeniden başlatılana kadar duraklatıldı.".to_string(),
                message_en: "Protection is paused until the computer restarts.".to_string(),
            }
        }
        PauseMode::UntilResume => PauseStatus {
            active: true,
            mode: Some("until_resume".to_string()),
            until_epoch: None,
            remaining_seconds: None,
            message_tr: "Koruma siz sürdürene kadar duraklatıldı.".to_string(),
            message_en: "Protection is paused until you resume it.".to_string(),
        },
    }
}

/// Creates a pause state file at `path` (used by tests and the public wrapper).
pub fn pause_protection_at(
    path: &Path,
    mode: PauseMode,
    minutes: Option<u32>,
    now_epoch: i64,
    boot_id: Option<&str>,
) -> Result<PauseStatus, String> {
    let state = match mode {
        PauseMode::Timed => {
            let minutes = minutes.unwrap_or(0);
            if minutes == 0 || minutes > MAX_TIMED_PAUSE_MINUTES {
                return Err(format!(
                    "Süre 1 ile {MAX_TIMED_PAUSE_MINUTES} dakika arasında olmalıdır."
                ));
            }
            PauseState {
                mode,
                until_epoch: Some(now_epoch + (minutes as i64) * 60),
                boot_id: None,
                started_at: Utc::now().format("%Y-%m-%d %H:%M UTC").to_string(),
            }
        }
        PauseMode::UntilReboot => {
            let id = boot_id
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| "Sistem önyükleme kimliği (boot_id) okunamadı.".to_string())?;
            PauseState {
                mode,
                until_epoch: None,
                boot_id: Some(id.to_string()),
                started_at: Utc::now().format("%Y-%m-%d %H:%M UTC").to_string(),
            }
        }
        PauseMode::UntilResume => PauseState {
            mode,
            until_epoch: None,
            boot_id: None,
            started_at: Utc::now().format("%Y-%m-%d %H:%M UTC").to_string(),
        },
    };
    save_pause_state_to(path, &state)?;
    Ok(evaluate_pause(Some(&state), now_epoch, boot_id))
}

pub fn resume_protection_at(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("Duraklatma durumu kaldırılamadı: {e}")),
    }
}

/// Starts a pause using the real data directory, clock and boot id.
pub fn pause_protection(mode: PauseMode, minutes: Option<u32>) -> Result<PauseStatus, String> {
    let boot_id = current_boot_id();
    pause_protection_at(
        &pause_file_path(),
        mode,
        minutes,
        unix_now(),
        boot_id.as_deref(),
    )
}

/// Removes any active pause and immediately restores protection.
pub fn resume_protection() -> Result<PauseStatus, String> {
    resume_protection_at(&pause_file_path())?;
    Ok(get_pause_status())
}

/// Current pause status computed from the stored state.
pub fn get_pause_status() -> PauseStatus {
    let state = load_pause_state_from(&pause_file_path());
    let boot_id = current_boot_id();
    evaluate_pause(state.as_ref(), unix_now(), boot_id.as_deref())
}

/// True while the user has paused protection (used by watch and auto-scan).
pub fn is_pause_active() -> bool {
    get_pause_status().active
}

/// Checks pause state for pacman ALPM hooks running as `root` (via `sudo`/`pkexec`),
/// checking both the invoking desktop user's `pause.json` and the current `HOME` path.
pub fn is_pause_active_for_hook() -> bool {
    let now = unix_now();
    let boot_id = current_boot_id();
    if let Some(user_home) = crate::settings::effective_invoking_user_home() {
        let user_pause = user_home.join(".local/share/aurshield/pause.json");
        if let Some(state) = load_pause_state_from(&user_pause) {
            if evaluate_pause(Some(&state), now, boot_id.as_deref()).active {
                return true;
            }
        }
    }
    let state = load_pause_state_from(&pause_file_path());
    evaluate_pause(state.as_ref(), now, boot_id.as_deref()).active
}

#[cfg(test)]
mod tests {
    use super::*;

    fn timed_state(until_epoch: i64) -> PauseState {
        PauseState {
            mode: PauseMode::Timed,
            until_epoch: Some(until_epoch),
            boot_id: None,
            started_at: "2026-12-27 16:00 UTC".to_string(),
        }
    }

    #[test]
    fn timed_pause_is_active_until_expiry() {
        let state = timed_state(1_000);
        let active = evaluate_pause(Some(&state), 700, None);
        assert!(active.active);
        assert_eq!(active.mode.as_deref(), Some("timed"));
        assert_eq!(active.remaining_seconds, Some(300));

        let expired = evaluate_pause(Some(&state), 1_000, None);
        assert!(!expired.active);
        assert!(expired.remaining_seconds.is_none());
    }

    #[test]
    fn until_reboot_pause_expires_when_boot_id_changes() {
        let state = PauseState {
            mode: PauseMode::UntilReboot,
            until_epoch: None,
            boot_id: Some("boot-abc".to_string()),
            started_at: "2026-12-27 16:00 UTC".to_string(),
        };
        let same = evaluate_pause(Some(&state), 500, Some("boot-abc"));
        assert!(same.active);
        assert_eq!(same.mode.as_deref(), Some("until_reboot"));

        let rebooted = evaluate_pause(Some(&state), 500, Some("boot-xyz"));
        assert!(!rebooted.active);

        let unknown_boot = evaluate_pause(Some(&state), 500, None);
        assert!(!unknown_boot.active);
    }

    #[test]
    fn until_resume_pause_stays_active() {
        let state = PauseState {
            mode: PauseMode::UntilResume,
            until_epoch: None,
            boot_id: None,
            started_at: "2026-12-27 16:00 UTC".to_string(),
        };
        let status = evaluate_pause(Some(&state), 9_999_999, Some("boot-abc"));
        assert!(status.active);
        assert_eq!(status.mode.as_deref(), Some("until_resume"));
    }

    #[test]
    fn pause_file_roundtrip_and_resume() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("pause.json");

        let status = pause_protection_at(&path, PauseMode::Timed, Some(15), 1_000, None).unwrap();
        assert!(status.active);
        assert_eq!(status.remaining_seconds, Some(900));

        let loaded = load_pause_state_from(&path).expect("pause state must persist");
        assert_eq!(loaded.mode, PauseMode::Timed);
        assert_eq!(loaded.until_epoch, Some(1_900));

        resume_protection_at(&path).unwrap();
        assert!(load_pause_state_from(&path).is_none());
        // Resuming twice is harmless
        resume_protection_at(&path).unwrap();
    }

    #[test]
    fn timed_pause_requires_valid_minutes() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("pause.json");
        assert!(pause_protection_at(&path, PauseMode::Timed, None, 1_000, None).is_err());
        assert!(pause_protection_at(&path, PauseMode::Timed, Some(0), 1_000, None).is_err());
        assert!(pause_protection_at(
            &path,
            PauseMode::Timed,
            Some(MAX_TIMED_PAUSE_MINUTES + 1),
            1_000,
            None
        )
        .is_err());
        assert!(!path.exists(), "invalid requests must not create a pause file");
    }

    #[test]
    fn until_reboot_requires_boot_id() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("pause.json");
        assert!(pause_protection_at(&path, PauseMode::UntilReboot, None, 1_000, None).is_err());
        let status =
            pause_protection_at(&path, PauseMode::UntilReboot, None, 1_000, Some("boot-1"))
                .unwrap();
        assert!(status.active);
    }
}
