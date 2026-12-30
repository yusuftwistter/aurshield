#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(target_os = "linux")]
mod tray_linux;

use aurshield::analyzer::{diff, pkgbuild, reputation, scan_local_path};
use aurshield::aur::client::AurClient;
use aurshield::integration::wrapper::detect_aur_helper;
use aurshield::model::{ScanReport, ScanTargetKind};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

#[derive(Debug, Serialize)]
struct GuiScanResponse {
    report: ScanReport,
    files: BTreeMap<String, String>,
    installed_version: Option<String>,
}

fn query_installed_pacman_version(pkg: &str) -> Option<String> {
    let trimmed = pkg.trim();
    if trimmed.is_empty()
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+' | '@'))
    {
        return None;
    }
    let out = Command::new("pacman").args(["-Q", trimmed]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    stdout
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

#[derive(Debug, Serialize)]
struct DiffLineDto {
    kind: String, // "ctx" | "add" | "del"
    text: String,
}

#[derive(Debug, Serialize)]
struct GuiDiffResponse {
    report: ScanReport,
    old_commit: String,
    new_commit: String,
    diff_lines: Vec<DiffLineDto>,
}

#[derive(Debug, Serialize)]
struct PendingUpdateDto {
    name: String,
    from_version: String,
    to_version: String,
    report: Option<ScanReport>,
    error: Option<String>,
}

#[derive(Debug, Serialize)]
struct SystemStatusDto {
    distro: String,
    home_dir: String,
    downloads_dir: String,
    apps_dir: Option<String>,
    detected_helper: Option<String>,
    detected_stores: Vec<String>,
    third_party_repos: Vec<aurshield::integration::stores::ThirdPartyRepo>,
    sig_db_status: aurshield::analyzer::sig_db::LocalSigDbStatus,
    clamav_status: aurshield::analyzer::clamav::ClamAvStatus,
    bwrap_available: bool,
    sandbox_backend: String,
    yara_rule_count: usize,
    hook_installed: bool,
    hook_path: String,
    watch_status: aurshield::integration::watch::WatchServiceStatus,
}

struct ActiveScanState {
    cancel_flag: std::sync::Mutex<Option<std::sync::Arc<std::sync::atomic::AtomicBool>>>,
}

#[tauri::command]
async fn scan_aur_package_cmd(package: String) -> Result<GuiScanResponse, String> {
    let pkg = package.trim().to_string();
    if pkg.is_empty() {
        return Err("Lütfen bir paket adı veya yerel dosya yolu girin.".to_string());
    }

    tauri::async_runtime::spawn_blocking(move || {
        let local_path = Path::new(&pkg);
        if local_path.exists() {
            let report = scan_local_path(local_path).map_err(|e| e.to_string())?;
            let mut files = BTreeMap::new();
            if local_path.is_file() {
                if let Ok(content) = fs::read_to_string(local_path) {
                    let fname = local_path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("PKGBUILD")
                        .to_string();
                    files.insert(fname, content);
                }
            }
            return Ok(GuiScanResponse {
                report,
                files,
                installed_version: None,
            });
        }

        let client = AurClient::new().map_err(|e| e.to_string())?;
        let fetched = client.fetch_package_files(&pkg).map_err(|e| e.to_string())?;
        let scanned_files: Vec<String> = fetched.files.keys().cloned().collect();
        let (_parsed, mut findings) = pkgbuild::analyze_package_files(&fetched.files);
        findings.extend(reputation::analyze_reputation_with_pkgbuild(
            &fetched.info,
            fetched.files.get("PKGBUILD").map(String::as_str),
        ));
        let installed_version = query_installed_pacman_version(&fetched.info.name)
            .or_else(|| query_installed_pacman_version(&pkg));

        let report = ScanReport::from_findings(
            fetched.info.name.clone(),
            ScanTargetKind::AurPackage,
            Some(fetched.info),
            scanned_files,
            findings,
        );

        Ok(GuiScanResponse {
            report,
            files: fetched.files,
            installed_version,
        })
    })
    .await
    .map_err(|e| format!("Tarama görevi başarısız: {e}"))?
}

#[tauri::command]
async fn scan_custom_text_cmd(filename: String, content: String) -> Result<ScanReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let mut files = BTreeMap::new();
        let fname = if filename.trim().is_empty() {
            "PKGBUILD".to_string()
        } else {
            filename.trim().to_string()
        };
        files.insert(fname.clone(), content);

        let (_parsed, findings) = pkgbuild::analyze_package_files(&files);
        Ok(ScanReport::from_findings(
            fname.clone(),
            ScanTargetKind::LocalPkgbuild,
            None,
            vec![fname],
            findings,
        ))
    })
    .await
    .map_err(|e| format!("Analiz görevi başarısız: {e}"))?
}

#[tauri::command]
async fn scan_aur_diff_cmd(package: String) -> Result<GuiDiffResponse, String> {
    let pkg = package.trim().to_string();
    tauri::async_runtime::spawn_blocking(move || {
        let client = AurClient::new().map_err(|e| e.to_string())?;
        let history = client.fetch_recent_diff(&pkg).map_err(|e| e.to_string())?;
        let scanned_files: Vec<String> = history.new_files.keys().cloned().collect();
        let findings = diff::analyze_update_diff(&history.old_files, &history.new_files);

        let old_short = history.old_commit.chars().take(7).collect::<String>();
        let new_short = history.new_commit.chars().take(7).collect::<String>();

        let report = ScanReport::from_findings(
            format!("{} ({old_short}..{new_short})", history.info.name),
            ScanTargetKind::UpdateDiff,
            Some(history.info),
            scanned_files,
            findings,
        );

        let diff_lines = build_simple_diff(
            history.old_files.get("PKGBUILD").map(String::as_str).unwrap_or(""),
            history.new_files.get("PKGBUILD").map(String::as_str).unwrap_or(""),
        );

        Ok(GuiDiffResponse {
            report,
            old_commit: old_short,
            new_commit: new_short,
            diff_lines,
        })
    })
    .await
    .map_err(|e| format!("Diff görevi başarısız: {e}"))?
}

#[tauri::command]
async fn list_pending_updates_cmd(helper: Option<String>) -> Result<Vec<PendingUpdateDto>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let helper_bin = detect_aur_helper(helper.as_deref()).map_err(|e| e.to_string())?;
        let output = Command::new(&helper_bin)
            .args(["-Qua"])
            .output()
            .map_err(|e| format!("{helper_bin} -Qua çalıştırılamadı: {e}"))?;

        let stdout = String::from_utf8_lossy(&output.stdout);
        let client = AurClient::new().map_err(|e| e.to_string())?;
        let mut results = Vec::new();

        for line in stdout.lines() {
            // Typical format: "yay-bin 13.1.0-1 -> 13.1.1-1"
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 4 {
                continue;
            }
            let name = parts[0].to_string();
            let from_version = parts[1].to_string();
            let to_version = parts[3].to_string();

            match aurshield::analyzer::scan_aur_package(&client, &name) {
                Ok(report) => results.push(PendingUpdateDto {
                    name,
                    from_version,
                    to_version,
                    report: Some(report),
                    error: None,
                }),
                Err(e) => results.push(PendingUpdateDto {
                    name,
                    from_version,
                    to_version,
                    report: None,
                    error: Some(e.to_string()),
                }),
            }
        }

        Ok(results)
    })
    .await
    .map_err(|e| format!("Güncelleme listesi alınamadı: {e}"))?
}

fn resolve_downloads_dir(home_dir: &str) -> String {
    if let Ok(out) = Command::new("xdg-user-dir").arg("DOWNLOAD").output() {
        if out.status.success() {
            let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !p.is_empty() && Path::new(&p).is_dir() {
                return p;
            }
        }
    }
    for candidate in ["İndirilenler", "Downloads"] {
        let p = Path::new(home_dir).join(candidate);
        if p.is_dir() {
            return p.display().to_string();
        }
    }
    Path::new(home_dir).join("Downloads").display().to_string()
}

fn resolve_apps_dir(home_dir: &str) -> Option<String> {
    for candidate in ["Applications", "AppImages"] {
        let p = Path::new(home_dir).join(candidate);
        if p.is_dir() {
            return Some(p.display().to_string());
        }
    }
    None
}

/// Returns the compiled application version so the GUI footer never shows a stale hardcoded release.
#[tauri::command]
fn get_app_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// Returns the current "pause protection" status (timed, until reboot or until resume).
#[tauri::command]
fn get_pause_status_cmd() -> aurshield::integration::pause::PauseStatus {
    aurshield::integration::pause::get_pause_status()
}

#[tauri::command]
fn pause_protection_cmd(
    app: tauri::AppHandle,
    mode: String,
    minutes: Option<u32>,
) -> Result<aurshield::integration::pause::PauseStatus, String> {
    use aurshield::integration::pause::PauseMode;
    let mode = match mode.as_str() {
        "timed" => PauseMode::Timed,
        "until_reboot" => PauseMode::UntilReboot,
        "until_resume" => PauseMode::UntilResume,
        other => return Err(format!("Geçersiz duraklatma modu: {other}")),
    };
    let st = aurshield::integration::pause::pause_protection(mode, minutes)?;
    #[cfg(target_os = "linux")]
    {
        use tauri::Manager;
        if let Some(tray_state) = app.try_state::<tray_linux::LinuxTrayState>() {
            tray_linux::sync_linux_tray_paused(&tray_state, st.active);
        }
    }
    let _ = app;
    Ok(st)
}

#[tauri::command]
fn resume_protection_cmd(
    app: tauri::AppHandle,
) -> Result<aurshield::integration::pause::PauseStatus, String> {
    let st = aurshield::integration::pause::resume_protection()?;
    #[cfg(target_os = "linux")]
    {
        use tauri::Manager;
        if let Some(tray_state) = app.try_state::<tray_linux::LinuxTrayState>() {
            tray_linux::sync_linux_tray_paused(&tray_state, st.active);
        }
    }
    let _ = app;
    Ok(st)
}

#[tauri::command]
fn get_watch_status_cmd() -> aurshield::integration::watch::WatchServiceStatus {
    aurshield::integration::watch::get_watch_service_status()
}

#[tauri::command]
fn toggle_watch_service_cmd(
    enabled: bool,
) -> Result<aurshield::integration::watch::WatchServiceStatus, String> {
    aurshield::integration::watch::configure_watch_service(enabled)
        .map_err(|e| format!("Gerçek zamanlı koruma servisi güncellenemedi: {e}"))
}

#[tauri::command]
fn get_system_status_cmd() -> SystemStatusDto {
    let distro = read_distro_name();
    let home_dir = std::env::var("HOME").unwrap_or_else(|_| "/home".to_string());
    let downloads_dir = resolve_downloads_dir(&home_dir);
    let apps_dir = resolve_apps_dir(&home_dir);
    let detected_helper = detect_aur_helper(None).ok();
    let detected_stores = aurshield::integration::stores::detect_installed_stores();
    let third_party_repos = aurshield::integration::stores::load_third_party_repos();
    let sig_db_status = aurshield::analyzer::sig_db::get_local_sig_db_status();
    let clamav_status = aurshield::analyzer::clamav::get_clamav_status();
    let bwrap_available = aurshield::integration::sandbox::is_bubblewrap_available();
    let sandbox_backend = aurshield::integration::sandbox::sandbox_backend_name().to_string();
    let yara_rule_count = aurshield::analyzer::yara_rules::load_all_rules().len();
    let hook_path = "/etc/pacman.d/hooks/00-aurshield.hook".to_string();
    let hook_installed = Path::new(&hook_path).exists();
    let watch_status = aurshield::integration::watch::get_watch_service_status();

    SystemStatusDto {
        distro,
        home_dir,
        downloads_dir,
        apps_dir,
        detected_helper,
        detected_stores,
        third_party_repos,
        sig_db_status,
        clamav_status,
        bwrap_available,
        sandbox_backend,
        yara_rule_count,
        hook_installed,
        hook_path,
        watch_status,
    }
}

#[tauri::command]
async fn pick_path_cmd(
    pick_dir: bool,
    initial_dir: Option<String>,
) -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let start = initial_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && Path::new(s).exists())
            .map(String::from)
            .unwrap_or_else(|| std::env::var("HOME").unwrap_or_else(|_| "/".to_string()));
        let start_with_slash = if start.ends_with('/') {
            start.clone()
        } else {
            format!("{start}/")
        };

        let title = if pick_dir {
            "AurShield — Klasör Seç"
        } else {
            "AurShield — Dosya Seç"
        };

        let desktop = std::env::var("XDG_CURRENT_DESKTOP")
            .unwrap_or_default()
            .to_ascii_uppercase();
        let prefer_kde = desktop.contains("KDE") || desktop.contains("PLASMA");

        let tools: &[&str] = if prefer_kde {
            &["kdialog", "zenity", "yad", "qarma"]
        } else {
            &["zenity", "kdialog", "yad", "qarma"]
        };

        for &tool in tools {
            let mut cmd = Command::new(tool);
            match tool {
                "kdialog" => {
                    if pick_dir {
                        cmd.args(["--getexistingdirectory", &start, "--title", title]);
                    } else {
                        cmd.args(["--getopenfilename", &start, "--title", title]);
                    }
                }
                "zenity" | "qarma" => {
                    cmd.arg("--file-selection");
                    if pick_dir {
                        cmd.arg("--directory");
                    }
                    cmd.args([
                        &format!("--title={title}"),
                        &format!("--filename={start_with_slash}"),
                    ]);
                }
                "yad" => {
                    cmd.arg("--file");
                    if pick_dir {
                        cmd.arg("--directory");
                    }
                    cmd.args([
                        &format!("--title={title}"),
                        &format!("--filename={start_with_slash}"),
                    ]);
                }
                _ => continue,
            }

            match cmd.output() {
                Ok(out) => {
                    if out.status.success() {
                        let chosen = String::from_utf8_lossy(&out.stdout).trim().to_string();
                        if chosen.is_empty() {
                            return Ok(None);
                        }
                        return Ok(Some(chosen));
                    }
                    // Exit code 1 / 5 / 252 means the user cancelled the dialog
                    return Ok(None);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(format!("Dosya seçici açılamadı ({tool}): {e}")),
            }
        }

        Err("Sistem dosya seçicisi (kdialog veya zenity) bulunamadı; yolu kutuya doğrudan yazabilirsiniz.".to_string())
    })
    .await
    .map_err(|e| format!("Dosya seçici hatası: {e}"))?
}

#[tauri::command]
fn generate_hook_cmd(fail_on: String) -> String {
    aurshield::integration::hook::build_hook_content(&fail_on)
}

#[tauri::command]
async fn check_file_hash_cmd(
    file_path: String,
) -> Result<aurshield::analyzer::threat_intel::ThreatIntelSummary, String> {
    let trimmed = file_path.trim().to_string();
    if trimmed.is_empty() {
        return Err("Dosya yolu boş olamaz.".to_string());
    }
    tauri::async_runtime::spawn_blocking(move || {
        let path = Path::new(&trimmed);
        let hash = aurshield::analyzer::threat_intel::sha256_file(path)
            .map_err(|e| format!("Dosya okunamadı: {e}"))?;
        Ok(aurshield::analyzer::threat_intel::lookup_hash_reputation(
            &trimmed, &hash,
        ))
    })
    .await
    .map_err(|e| format!("Hash kontrol görevi başarısız: {e}"))?
}

#[tauri::command]
fn launch_safe_install_cmd(package: String, helper: Option<String>) -> Result<String, String> {
    let pkg = package.trim();
    if pkg.is_empty()
        || !pkg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+' | '@'))
    {
        return Err("Geçersiz paket adı karakteri tespit edildi.".to_string());
    }

    let helper_bin = detect_aur_helper(helper.as_deref()).unwrap_or_else(|_| "paru".to_string());
    let cmd_str = format!(
        "aurshield install --helper {helper_bin} {pkg} || {helper_bin} -S {pkg}; echo ''; read -p 'Kapatmak için Enter...' _"
    );

    // Try common Arch / CachyOS desktop terminal emulators in priority order
    let terminals: &[(&str, &[&str])] = &[
        ("konsole", &["-e", "bash", "-lc"]),
        ("alacritty", &["-e", "bash", "-lc"]),
        ("kitty", &["bash", "-lc"]),
        ("ghostty", &["-e", "bash", "-lc"]),
        ("wezterm", &["start", "--", "bash", "-lc"]),
        ("foot", &["bash", "-lc"]),
        ("gnome-terminal", &["--", "bash", "-lc"]),
        ("xfce4-terminal", &["-x", "bash", "-lc"]),
        ("xterm", &["-e", "bash", "-lc"]),
    ];

    for (term, prefix) in terminals {
        let exists = Command::new("which")
            .arg(term)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if exists {
            Command::new(term)
                .args(*prefix)
                .arg(&cmd_str)
                .spawn()
                .map_err(|e| format!("{term} başlatılamadı: {e}"))?;
            return Ok(format!("{term} içinde '{pkg}' kurulumu başlatıldı."));
        }
    }

    Err(format!(
        "Masaüstü terminal emülatörü bulunamadı. Terminalde şu komutu çalıştırın: aurshield install {pkg}"
    ))
}

#[tauri::command]
async fn run_antivirus_scan_cmd(
    app: tauri::AppHandle,
    scan_state: tauri::State<'_, ActiveScanState>,
    mode: String,
    manual_path: Option<String>,
) -> Result<aurshield::analyzer::system_scan::SystemScanReport, String> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use tauri::Emitter;

    let cancel_flag = Arc::new(AtomicBool::new(false));
    {
        let mut guard = scan_state
            .cancel_flag
            .lock()
            .map_err(|_| "Tarama durumu kilitlenemedi.".to_string())?;
        if let Some(prev) = guard.replace(Arc::clone(&cancel_flag)) {
            prev.store(true, Ordering::Relaxed);
        }
    }

    let flag_for_worker = Arc::clone(&cancel_flag);
    let app_for_worker = app.clone();
    let res = tauri::async_runtime::spawn_blocking(move || {
        let settings = aurshield::settings::AppSettings::load();
        let scan_mode = match mode.as_str() {
            "quick" => aurshield::analyzer::system_scan::AvScanMode::Quick,
            "apps" => aurshield::analyzer::system_scan::AvScanMode::InstalledApps,
            "cache" => aurshield::analyzer::system_scan::AvScanMode::AurCache,
            "processes" => aurshield::analyzer::system_scan::AvScanMode::Processes,
            "full" => aurshield::analyzer::system_scan::AvScanMode::Full,
            "manual" => {
                let p = manual_path.unwrap_or_default().trim().to_string();
                if p.is_empty() {
                    return Err("Lütfen taranacak bir klasör veya dosya yolu girin.".to_string());
                }
                if !Path::new(&p).exists() {
                    return Err(format!("Belirtilen yol bulunamadı: {p}"));
                }
                aurshield::analyzer::system_scan::AvScanMode::ManualPath(p)
            }
            _ => aurshield::analyzer::system_scan::AvScanMode::Quick,
        };
        Ok(
            aurshield::analyzer::system_scan::run_system_scan_with_progress(
                scan_mode,
                &settings,
                flag_for_worker,
                move |progress| {
                    let _ = app_for_worker.emit("av-scan-progress", progress);
                },
            ),
        )
    })
    .await
    .map_err(|e| format!("Antivirüs tarama hatası: {e}"))?;

    if let Ok(mut guard) = scan_state.cancel_flag.lock() {
        *guard = None;
    }
    res
}

#[tauri::command]
fn cancel_antivirus_scan_cmd(scan_state: tauri::State<'_, ActiveScanState>) -> bool {
    use std::sync::atomic::Ordering;
    if let Ok(guard) = scan_state.cancel_flag.lock() {
        if let Some(ref flag) = *guard {
            flag.store(true, Ordering::Relaxed);
            return true;
        }
    }
    false
}

#[tauri::command]
fn get_settings_cmd() -> aurshield::settings::AppSettings {
    aurshield::settings::AppSettings::load()
}

#[tauri::command]
fn save_settings_cmd(
    settings: aurshield::settings::AppSettings,
) -> Result<aurshield::integration::autostart::AutoScanStatus, String> {
    settings
        .save()
        .map_err(|e| format!("Ayarlar kaydedilemedi: {e}"))?;
    let _ = aurshield::integration::autostart::configure_tray_autostart(
        settings.start_in_tray_on_boot,
    );
    let _ = aurshield::integration::watch::configure_watch_service(settings.realtime_watch_enabled);
    aurshield::integration::autostart::configure_auto_scan(
        settings.auto_scan_background,
        settings.auto_scan_interval_hours,
    )
    .map_err(|e| format!("Otomatik tarama zamanlayıcısı güncellenemedi: {e}"))
}

#[tauri::command]
fn trust_file_cmd(file_path: String) -> Result<aurshield::settings::TrustedFileEntry, String> {
    let trimmed = file_path.trim();
    if trimmed.is_empty() {
        return Err("Dosya yolu boş olamaz.".to_string());
    }
    aurshield::settings::trust_local_file(Path::new(trimmed))
}

#[tauri::command]
fn get_autoscan_status_cmd() -> aurshield::integration::autostart::AutoScanStatus {
    let s = aurshield::settings::AppSettings::load();
    aurshield::integration::autostart::get_auto_scan_status(s.auto_scan_interval_hours)
}

#[tauri::command]
fn list_quarantine_cmd() -> Vec<aurshield::analyzer::quarantine::QuarantineEntry> {
    aurshield::analyzer::quarantine::list_quarantine()
}

#[tauri::command]
fn quarantine_file_cmd(
    file_path: String,
    reason: String,
) -> Result<aurshield::analyzer::quarantine::QuarantineEntry, String> {
    aurshield::analyzer::quarantine::quarantine_file(Path::new(&file_path), &reason)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn restore_quarantine_cmd(
    id: String,
) -> Result<aurshield::analyzer::quarantine::QuarantineEntry, String> {
    aurshield::analyzer::quarantine::restore_quarantine(&id).map_err(|e| e.to_string())
}

#[tauri::command]
fn delete_quarantine_cmd(id: String) -> Result<(), String> {
    aurshield::analyzer::quarantine::delete_quarantine(&id).map_err(|e| e.to_string())
}

#[tauri::command]
fn delete_threat_file_cmd(file_path: String) -> Result<String, String> {
    aurshield::analyzer::quarantine::delete_threat_file(Path::new(&file_path))
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn get_scan_history_cmd() -> Vec<aurshield::analyzer::quarantine::ScanHistoryEntry> {
    aurshield::analyzer::quarantine::load_history()
}

#[tauri::command]
fn delete_scan_history_entry_cmd(id: String) -> Result<bool, String> {
    aurshield::analyzer::quarantine::delete_history_entry(&id)
        .map_err(|e| format!("Geçmiş kaydı silinemedi: {e}"))
}

#[tauri::command]
fn clear_scan_history_cmd() -> Result<usize, String> {
    aurshield::analyzer::quarantine::clear_history()
        .map_err(|e| format!("Tarama geçmişi temizlenemedi: {e}"))
}

#[tauri::command]
async fn install_hook_pkexec_cmd(fail_on: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        aurshield::integration::hook::install_hook_with_pkexec(&fail_on)
    })
    .await
    .map_err(|e| format!("Hook kurulum hatası: {e}"))?
}

#[tauri::command]
async fn uninstall_hook_pkexec_cmd() -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(aurshield::integration::hook::uninstall_hook_with_pkexec)
        .await
        .map_err(|e| format!("Hook kaldırma hatası: {e}"))?
}

#[tauri::command]
fn test_notification_cmd() -> bool {
    aurshield::integration::notify::send_desktop_notification(
        "AurShield — Bildirim Testi",
        "Masaüstü güvenlik bildirimleri sorunsuz çalışıyor.",
        false,
    )
}

#[tauri::command]
async fn update_virus_db_cmd() -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let yara_count = aurshield::analyzer::yara_rules::load_all_rules().len();
        let local_st = aurshield::analyzer::sig_db::update_local_signature_db()?;
        let mut msg = format!(
            "Yerleşik İmza DB güncellendi: {} SHA-256, {} C2 IP, {} zararlı alan adı + {} YARA kuralı",
            local_st.hash_count, local_st.bad_ip_count, local_st.bad_domain_count, yara_count
        );
        if aurshield::analyzer::clamav::get_clamav_status().installed {
            if let Ok(clam_msg) = aurshield::analyzer::clamav::update_clamav_database(true) {
                msg.push_str(&format!(" · {clam_msg}"));
            }
        }
        Ok(msg)
    })
    .await
    .map_err(|e| format!("Veritabanı güncelleme hatası: {e}"))?
}

#[tauri::command]
async fn check_app_update_cmd(
    force: bool,
) -> Result<aurshield::integration::app_update::AppUpdateInfo, String> {
    tauri::async_runtime::spawn_blocking(move || {
        aurshield::integration::app_update::check_for_app_update(force)
    })
    .await
    .map_err(|e| format!("Sürüm kontrol görevi başarısız: {e}"))?
}

#[tauri::command]
async fn apply_app_update_cmd(
    app: tauri::AppHandle,
    info: aurshield::integration::app_update::AppUpdateInfo,
) -> Result<String, String> {
    use tauri::Emitter;
    let app_for_worker = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        aurshield::integration::app_update::apply_app_update_with_progress(
            &info,
            false,
            move |progress| {
                let _ = app_for_worker.emit("app-update-progress", progress);
            },
        )
    })
    .await
    .map_err(|e| format!("Güncelleme görevi başarısız: {e}"))?
}

#[tauri::command]
fn restart_app_cmd(app: tauri::AppHandle) -> Result<(), String> {
    #[cfg(unix)]
    {
        let sock = single_instance_socket_path();
        let _ = fs::remove_file(&sock);
    }

    let launch_bin = if let Ok(appimage) = std::env::var("APPIMAGE") {
        let p = std::path::PathBuf::from(appimage);
        if p.is_file() {
            p
        } else {
            std::env::current_exe().map_err(|e| format!("Yürütülebilir dosya bulunamadı: {e}"))?
        }
    } else if Path::new("/usr/bin/aurshield-gui").is_file() {
        std::path::PathBuf::from("/usr/bin/aurshield-gui")
    } else if Path::new("/usr/local/bin/aurshield-gui").is_file() {
        std::path::PathBuf::from("/usr/local/bin/aurshield-gui")
    } else {
        std::env::current_exe().map_err(|e| format!("Yürütülebilir dosya bulunamadı: {e}"))?
    };

    Command::new(&launch_bin)
        .spawn()
        .map_err(|e| format!("Yeni AurShield sürümü başlatılamadı: {e}"))?;
    app.exit(0);
    Ok(())
}

fn read_distro_name() -> String {
    if let Ok(content) = fs::read_to_string("/etc/os-release") {
        for line in content.lines() {
            if let Some(val) = line.strip_prefix("PRETTY_NAME=") {
                return val.trim_matches('"').to_string();
            }
        }
    }
    "Arch Linux".to_string()
}

fn build_simple_diff(old_text: &str, new_text: &str) -> Vec<DiffLineDto> {
    let old_lines: Vec<&str> = old_text.lines().collect();
    let new_lines: Vec<&str> = new_text.lines().collect();
    let mut out = Vec::new();

    for line in &old_lines {
        if !new_lines.contains(line) {
            out.push(DiffLineDto {
                kind: "del".to_string(),
                text: format!("-{line}"),
            });
        }
    }
    for line in &new_lines {
        if !old_lines.contains(line) {
            out.push(DiffLineDto {
                kind: "add".to_string(),
                text: format!("+{line}"),
            });
        }
    }
    if out.is_empty() {
        out.push(DiffLineDto {
            kind: "ctx".to_string(),
            text: " PKGBUILD dosyasında satır farkı bulunamadı.".to_string(),
        });
    }
    out
}

#[cfg(unix)]
fn single_instance_socket_path() -> std::path::PathBuf {
    if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR") {
        if !runtime_dir.trim().is_empty() {
            return std::path::PathBuf::from(runtime_dir).join("aurshield-gui.sock");
        }
    }
    let user = std::env::var("USER").unwrap_or_else(|_| "user".to_string());
    std::path::PathBuf::from(format!("/tmp/aurshield-gui-{user}.sock"))
}

pub(crate) fn show_main_window(app: &tauri::AppHandle) {
    use tauri::Manager;
    let handle = app.clone();
    let _ = app.run_on_main_thread(move || {
        if let Some(win) = handle.get_webview_window("main") {
            let _ = win.unminimize();
            let _ = win.show();
            let _ = win.set_focus();
        }
    });
}

fn main() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use tauri::{Emitter, Manager, WindowEvent};

    // CRITICAL for Wayland (KDE Plasma / GNOME / Hyprland / Sway):
    // GTK3's gdkwayland sets xdg_toplevel.app_id from g_get_prgname(), and gtk::init() only sets
    // g_prgname if it is NULL. Setting it BEFORE gtk::init() ensures KWin/Mutter matches
    // `/usr/share/applications/org.aurshield.desktop.desktop` and displays our real window logo!
    #[cfg(target_os = "linux")]
    {
        extern "C" {
            fn g_set_prgname(prgname: *const std::os::raw::c_char);
            fn g_set_application_name(application_name: *const std::os::raw::c_char);
        }
        unsafe {
            g_set_prgname(c"org.aurshield.desktop".as_ptr());
            g_set_application_name(c"AurShield".as_ptr());
        }
    }

    let start_minimized = std::env::args().any(|a| a == "--minimized" || a == "--background");

    // Single-instance check: if AurShield is already running in the tray, wake it instead of spawning a duplicate
    #[cfg(unix)]
    let socket_path = single_instance_socket_path();
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::net::UnixStream;
        if let Ok(mut stream) = UnixStream::connect(&socket_path) {
            if !start_minimized {
                let _ = stream.write_all(b"SHOW\n");
            }
            return;
        }
        let _ = fs::remove_file(&socket_path);
    }

    let tray_hint_sent = Arc::new(AtomicBool::new(false));
    let tray_hint_for_close = Arc::clone(&tray_hint_sent);
    #[cfg(unix)]
    let socket_for_setup = socket_path.clone();
    #[cfg(unix)]
    let socket_for_quit = socket_path.clone();

    tauri::Builder::default()
        .manage(ActiveScanState {
            cancel_flag: std::sync::Mutex::new(None),
        })
        .setup(move |app| {
            #[cfg(target_os = "linux")]
            {
                extern "C" {
                    fn gtk_window_set_default_icon_name(name: *const std::os::raw::c_char);
                }
                unsafe {
                    gtk_window_set_default_icon_name(c"aurshield".as_ptr());
                }
            }

            // Single-instance listener so launching AurShield from the desktop menu pops open the tray window
            #[cfg(unix)]
            {
                use std::io::Read;
                use std::os::unix::net::UnixListener;
                if let Ok(listener) = UnixListener::bind(&socket_for_setup) {
                    let handle = app.handle().clone();
                    std::thread::spawn(move || {
                        for stream in listener.incoming().flatten() {
                            let mut s = stream;
                            let mut buf = [0u8; 32];
                            let n = s.read(&mut buf).unwrap_or(0);
                            if std::str::from_utf8(&buf[..n])
                                .unwrap_or("")
                                .contains("SHOW")
                            {
                                show_main_window(&handle);
                            }
                        }
                    });
                }
            }

            if let Some(win) = app.get_webview_window("main") {
                if let Some(icon) = app.default_window_icon() {
                    let _ = win.set_icon(icon.clone());
                }
                if !start_minimized {
                    let _ = win.show();
                    let _ = win.set_focus();
                }
            }

            // On Linux, Tauri's tray-icon crate uses libappindicator, which ignores
            // show_menu_on_left_click(false) and always opens the menu on left-click.
            // Use native StatusNotifierItem (ksni) over D-Bus so left-click triggers Activate
            // (opening the main window) and right-click opens the context menu cleanly.
            #[cfg(target_os = "linux")]
            let linux_tray_started = {
                let handle = tray_linux::spawn_linux_tray(app.handle(), socket_for_quit.clone());
                let started = handle.is_some();
                app.manage(tray_linux::LinuxTrayState { handle });
                started
            };
            #[cfg(not(target_os = "linux"))]
            let linux_tray_started = false;

            if !linux_tray_started {
                use tauri::menu::{Menu, MenuItem};
                use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};

                let show_item =
                    MenuItem::with_id(app, "show", "AurShield'i Aç", true, None::<&str>)?;
                let quick_item = MenuItem::with_id(
                    app,
                    "quick_scan",
                    "Hızlı Virüs Taraması Başlat",
                    true,
                    None::<&str>,
                )?;
                let update_item = MenuItem::with_id(
                    app,
                    "check_update",
                    "Güncellemeleri Kontrol Et",
                    true,
                    None::<&str>,
                )?;
                let quit_item = MenuItem::with_id(app, "quit", "Çıkış", true, None::<&str>)?;
                let menu =
                    Menu::with_items(app, &[&show_item, &quick_item, &update_item, &quit_item])?;

                let mut tray = TrayIconBuilder::new()
                    .menu(&menu)
                    .show_menu_on_left_click(false)
                    .tooltip("AurShield — Arch Linux Antivirüs & Güvenlik Kalkanı")
                    .on_tray_icon_event(|tray, event| {
                        if let TrayIconEvent::Click {
                            button: MouseButton::Left,
                            button_state: MouseButtonState::Up,
                            ..
                        } = event
                        {
                            show_main_window(tray.app_handle());
                        }
                    })
                    .on_menu_event(move |app, event| match event.id.as_ref() {
                        "show" => show_main_window(app),
                        "quick_scan" => {
                            show_main_window(app);
                            let _ = app.emit("tray-start-quick-scan", ());
                        }
                        "check_update" => {
                            show_main_window(app);
                            let handle = app.clone();
                            std::thread::spawn(move || {
                                if let Ok(info) =
                                    aurshield::integration::app_update::check_for_app_update(true)
                                {
                                    let _ = handle.emit("app-update-checked", info);
                                }
                            });
                        }
                        "quit" => {
                            #[cfg(unix)]
                            let _ = fs::remove_file(&socket_for_quit);
                            app.exit(0);
                        }
                        _ => {}
                    });

                if let Some(icon) = app.default_window_icon() {
                    tray = tray.icon(icon.clone());
                }
                let _ = tray.build(app);
            }

            // Auto-register XDG autostart on first run when enabled in settings
            let boot_settings = aurshield::settings::AppSettings::load();
            if boot_settings.start_in_tray_on_boot
                && !aurshield::integration::autostart::is_tray_autostart_enabled()
            {
                let _ = aurshield::integration::autostart::configure_tray_autostart(true);
            }

            // Silent, atomic, max-once-per-24h background signature refresh + live UI refresh event
            let db_handle = app.handle().clone();
            std::thread::spawn(move || {
                let settings = aurshield::settings::AppSettings::load();
                if settings.auto_update_signatures {
                    let _ = aurshield::analyzer::sig_db::maybe_auto_update_if_stale(24);
                }
                let _ = db_handle.emit("sig-db-updated", ());

                // Automatic app update check (cached 6h, checks GitHub Releases + AUR RPC)
                if settings.auto_check_app_updates {
                    if let Ok(info) = aurshield::integration::app_update::check_for_app_update(false)
                    {
                        if info.update_available {
                            let _ = db_handle.emit("app-update-checked", info.clone());
                            if settings.notifications_enabled {
                                aurshield::integration::notify::send_desktop_notification(
                                    &format!("AurShield v{} Hazır!", info.latest_version),
                                    "Yeni AurShield sürümü yayınlandı. Tek tıkla güncellemek için AurShield'i açın.",
                                    false,
                                );
                            }
                        }
                    }
                }
            });

            Ok(())
        })
        .on_window_event(move |window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let settings = aurshield::settings::AppSettings::load();
                if settings.minimize_to_tray_on_close {
                    api.prevent_close();
                    let _ = window.hide();
                    if settings.notifications_enabled
                        && !tray_hint_for_close.swap(true, Ordering::Relaxed)
                    {
                        aurshield::integration::notify::send_desktop_notification(
                            "AurShield Arka Planda Çalışıyor",
                            "Uygulama sistem tepsisine küçültüldü. Açmak için simgeye sol tıklayın, tamamen kapatmak için sağ tıklayıp Çıkış seçin.",
                            false,
                        );
                    }
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_app_version,
            get_pause_status_cmd,
            pause_protection_cmd,
            resume_protection_cmd,
            get_watch_status_cmd,
            toggle_watch_service_cmd,
            scan_aur_package_cmd,
            scan_custom_text_cmd,
            scan_aur_diff_cmd,
            list_pending_updates_cmd,
            get_system_status_cmd,
            pick_path_cmd,
            generate_hook_cmd,
            check_file_hash_cmd,
            launch_safe_install_cmd,
            run_antivirus_scan_cmd,
            cancel_antivirus_scan_cmd,
            get_settings_cmd,
            save_settings_cmd,
            trust_file_cmd,
            get_autoscan_status_cmd,
            list_quarantine_cmd,
            quarantine_file_cmd,
            restore_quarantine_cmd,
            delete_quarantine_cmd,
            delete_threat_file_cmd,
            get_scan_history_cmd,
            delete_scan_history_entry_cmd,
            clear_scan_history_cmd,
            install_hook_pkexec_cmd,
            uninstall_hook_pkexec_cmd,
            test_notification_cmd,
            update_virus_db_cmd,
            check_app_update_cmd,
            apply_app_update_cmd,
            restart_app_cmd
        ])
        .run(tauri::generate_context!())
        .expect("AurShield masaüstü uygulaması başlatılamadı");

    #[cfg(unix)]
    let _ = fs::remove_file(&socket_path);
}
