use crate::analyzer::archive::{analyze_package_archive_for_sweep, is_supported_archive_name};
use crate::analyzer::quarantine::{append_history, ScanHistoryEntry};
use crate::analyzer::reputation::analyze_reputation_with_pkgbuild;
use crate::analyzer::rules::{scan_script_content, truncate_snippet};
use crate::analyzer::scan_cache::ScanCache;
use crate::analyzer::yara_rules::scan_bytes_with_yara;
use crate::aur::client::AurClient;
use crate::model::{Category, Finding, Severity, Verdict};
use crate::settings::AppSettings;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::env;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_TEXT_FILE_BYTES: u64 = 8 * 1024 * 1024; // 8 MiB for text/script files
const MAX_ELF_FILE_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB for ELF binaries & AppImages
const MAX_HASH_FILE_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB streaming SHA-256 limit
const MAX_FILES_QUICK: usize = 4_000;
const MAX_FILES_APPS: usize = 25_000;
const MAX_FILES_DEEP: usize = 50_000;
const MAX_WALK_DEPTH: usize = 8;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AvScanMode {
    Quick,
    InstalledApps,
    AurCache,
    Processes,
    ManualPath(String),
    Full,
}

impl AvScanMode {
    pub fn label(&self) -> String {
        match self {
            AvScanMode::Quick => "quick".to_string(),
            AvScanMode::InstalledApps => "installed_apps".to_string(),
            AvScanMode::AurCache => "aur_cache".to_string(),
            AvScanMode::Processes => "processes".to_string(),
            AvScanMode::ManualPath(_) => "manual_path".to_string(),
            AvScanMode::Full => "full".to_string(),
        }
    }

    pub fn default_file_limit(&self) -> usize {
        match self {
            AvScanMode::Quick => MAX_FILES_QUICK,
            AvScanMode::InstalledApps | AvScanMode::AurCache => MAX_FILES_APPS,
            AvScanMode::Processes => 0,
            AvScanMode::ManualPath(_) | AvScanMode::Full => MAX_FILES_DEEP,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanProgress {
    pub phase: String,
    pub current_item: String,
    pub files_scanned: usize,
    pub apps_checked: usize,
    pub threats_found: usize,
    #[serde(default)]
    pub warnings_found: usize,
    pub elapsed_ms: u64,
    pub progress_pct: u8,
    pub cancelled: bool,
    #[serde(default)]
    pub file_limit_reached: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemScanReport {
    pub mode: String,
    pub target_summary: String,
    pub started_at: String,
    pub duration_ms: u64,
    pub files_scanned: usize,
    pub apps_checked: usize,
    pub threats_found: usize,
    #[serde(default)]
    pub warnings_found: usize,
    pub score: u32,
    pub verdict: Verdict,
    #[serde(default)]
    pub cancelled: bool,
    #[serde(default)]
    pub file_limit_reached: bool,
    #[serde(default)]
    pub file_limit: usize,
    #[serde(default)]
    pub skipped_large_files: usize,
    pub scanned_locations: Vec<String>,
    pub findings: Vec<Finding>,
}

/// Lightweight single-file scan used by the realtime inotify watcher: reuses the exact same
/// scanning pipeline as `av path`/quick scans, plus fast resident `clamdscan` when clamd is running.
pub fn scan_file_for_watch(path: &Path, settings: &AppSettings) -> Vec<Finding> {
    let cancel = Arc::new(AtomicBool::new(false));
    let mut state = ScanState::new(
        settings.clone(),
        "single_file".to_string(),
        usize::MAX,
        cancel,
        |_| {},
    );
    scan_single_file(&mut state, path);
    if settings.clamav_enabled && path.is_file() && !state.is_excluded(path) {
        state
            .findings
            .extend(crate::analyzer::clamav::scan_path_with_clamav_opts(
                path, false,
            ));
    }
    state.findings
}

struct ScanState<'a> {
    settings: AppSettings,
    scan_mode_key: String,
    files_scanned: usize,
    apps_checked: usize,
    max_files: usize,
    file_limit_reached: bool,
    skipped_large_files: usize,
    findings: Vec<Finding>,
    locations: Vec<String>,
    foreign_pkgs_cache: Option<std::collections::HashSet<String>>,
    scan_cache: ScanCache,
    cancel_flag: Arc<AtomicBool>,
    start: Instant,
    last_emit: Instant,
    phase: String,
    phase_prefix: String,
    progress_min: u8,
    progress_max: u8,
    progress_pct: u8,
    on_progress: Box<dyn FnMut(ScanProgress) + 'a>,
}

impl<'a> ScanState<'a> {
    fn new<F>(
        settings: AppSettings,
        scan_mode_key: String,
        max_files: usize,
        cancel_flag: Arc<AtomicBool>,
        on_progress: F,
    ) -> Self
    where
        F: FnMut(ScanProgress) + 'a,
    {
        let now = Instant::now();
        let scan_cache = ScanCache::load(settings.yara_enabled);
        Self {
            settings,
            scan_mode_key,
            files_scanned: 0,
            apps_checked: 0,
            max_files,
            file_limit_reached: false,
            skipped_large_files: 0,
            findings: Vec::new(),
            locations: Vec::new(),
            foreign_pkgs_cache: None,
            scan_cache,
            cancel_flag,
            start: now,
            last_emit: now
                .checked_sub(Duration::from_millis(200))
                .unwrap_or(now),
            phase: String::new(),
            phase_prefix: String::new(),
            progress_min: 0,
            progress_max: 99,
            progress_pct: 0,
            on_progress: Box::new(on_progress),
        }
    }

    fn is_cancelled(&self) -> bool {
        self.cancel_flag.load(Ordering::Relaxed)
    }

    fn hit_file_limit(&mut self) -> bool {
        if self.max_files > 0 && self.files_scanned >= self.max_files {
            self.file_limit_reached = true;
            return true;
        }
        false
    }

    /// Configures a monotonic percentage sub-range `[min_pct, max_pct]` and optional stage prefix
    /// so nested phases (e.g. Full scan calling Quick + InstalledApps) never jump backwards.
    fn set_stage(&mut self, min_pct: u8, max_pct: u8, prefix: &str) {
        self.progress_min = min_pct.min(98);
        self.progress_max = max_pct.max(self.progress_min).min(99);
        self.phase_prefix = prefix.to_string();
        self.progress_pct = self.progress_pct.max(self.progress_min);
    }

    fn set_phase(&mut self, phase: &str, local_pct: u8, current_item: &str) {
        let span = self.progress_max.saturating_sub(self.progress_min) as u16;
        let mapped = self.progress_min.saturating_add(
            ((span * local_pct.min(100) as u16) / 100) as u8,
        );
        self.progress_pct = self.progress_pct.max(mapped).min(99);
        self.phase = if self.phase_prefix.is_empty() {
            phase.to_string()
        } else {
            let clean = phase
                .split_once(' ')
                .and_then(|(first, rest)| {
                    if first.contains('/') && first.chars().all(|c| c.is_ascii_digit() || c == '/') {
                        Some(rest)
                    } else {
                        None
                    }
                })
                .unwrap_or(phase);
            format!("{} · {}", self.phase_prefix, clean)
        };
        self.emit_progress(current_item, true);
    }

    fn emit_progress(&mut self, current_item: &str, force: bool) {
        if !force && self.last_emit.elapsed() < Duration::from_millis(80) {
            return;
        }
        self.last_emit = Instant::now();
        let threats_found = self
            .findings
            .iter()
            .filter(|f| f.is_actionable_threat())
            .count();
        let warnings_found = self
            .findings
            .iter()
            .filter(|f| f.is_advisory_warning())
            .count();
        let progress = ScanProgress {
            phase: self.phase.clone(),
            current_item: current_item.to_string(),
            files_scanned: self.files_scanned,
            apps_checked: self.apps_checked,
            threats_found,
            warnings_found,
            elapsed_ms: self.start.elapsed().as_millis() as u64,
            progress_pct: self.progress_pct,
            cancelled: self.is_cancelled(),
            file_limit_reached: self.file_limit_reached,
        };
        (self.on_progress)(progress);
    }

    fn is_excluded(&self, path: &Path) -> bool {
        let s = path.to_string_lossy();
        for ex in &self.settings.excluded_paths {
            let ex = ex.trim().trim_end_matches('/');
            if ex.is_empty() {
                continue;
            }
            let under_ex = s == ex || s.starts_with(&format!("{ex}/"));
            if !under_ex {
                continue;
            }
            // `/dev` is excluded as a pseudo-filesystem, but `/dev/shm` is a real tmpfs staging
            // area malware abuses — keep it scannable unless the user excluded it explicitly.
            if ex == "/dev" && (s == "/dev/shm" || s.starts_with("/dev/shm/")) {
                continue;
            }
            return true;
        }
        is_aurshield_self_path(path)
    }

    /// Returns true if `path` belongs to an official cryptographically signed Arch/distro repo package
    /// (owned by pacman and NOT a foreign/AUR package). Only called lazily when a heuristic hit occurs.
    fn is_official_signed_pacman_file(&mut self, path: &Path) -> bool {
        let Ok(out) = Command::new("pacman").args(["-Qoq"]).arg(path).output() else {
            return false;
        };
        if !out.status.success() {
            return false;
        }
        let pkg = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if pkg.is_empty() {
            return false;
        }
        if self.foreign_pkgs_cache.is_none() {
            let mut set = std::collections::HashSet::new();
            if let Ok(qm) = Command::new("pacman").arg("-Qmq").output() {
                if qm.status.success() {
                    for line in String::from_utf8_lossy(&qm.stdout).lines() {
                        let name = line.trim();
                        if !name.is_empty() {
                            set.insert(name.to_string());
                        }
                    }
                }
            }
            self.foreign_pkgs_cache = Some(set);
        }
        !self
            .foreign_pkgs_cache
            .as_ref()
            .map(|s| s.contains(&pkg))
            .unwrap_or(false)
    }
}

/// Returns `true` ONLY for AurShield's real installation artifacts (binaries, AppImage bundles,
/// rulepack, signature DB, quarantine vault and runtime directories). A random user directory or
/// file that merely happens to be named `aurshield` is NOT exempted, so malware cannot dodge a
/// scan by choosing that name.
pub fn is_aurshield_self_path(path: &Path) -> bool {
    let s = path.to_string_lossy();
    let text = s.as_ref();
    if text.contains("/.local/share/aurshield")
        || text.contains("/.config/aurshield")
        || text.contains("/usr/share/aurshield")
        || text.contains("/var/lib/aurshield")
        || text.starts_with("/usr/share/doc/aurshield")
        || text.contains("/tmp/.mount_AurShi")
        || text.contains("/tmp/aurshield-update-")
    {
        return true;
    }
    if matches!(
        text,
        "/usr/bin/aurshield"
            | "/usr/bin/aurshield-gui"
            | "/usr/local/bin/aurshield"
            | "/usr/local/bin/aurshield-gui"
            | "/etc/pacman.d/hooks/00-aurshield.hook"
            | "/usr/share/applications/org.aurshield.desktop.desktop"
    ) {
        return true;
    }
    if let Some(fname) = path.file_name().and_then(|n| n.to_str()) {
        let lower = fname.to_ascii_lowercase();
        if lower.starts_with("aurshield-") && lower.ends_with(".appimage") {
            return true;
        }
        // Safely exempt the exact running executable and its sibling CLI/GUI binary (e.g. ~/.local/bin)
        if matches!(fname, "aurshield" | "aurshield-gui") {
            static OWN_BINS: std::sync::OnceLock<Vec<PathBuf>> = std::sync::OnceLock::new();
            let bins = OWN_BINS.get_or_init(|| {
                let mut v = Vec::new();
                if let Ok(exe) = std::env::current_exe().and_then(fs::canonicalize) {
                    if let Some(dir) = exe.parent() {
                        for name in ["aurshield", "aurshield-gui"] {
                            let cand = dir.join(name);
                            if let Ok(canon) = fs::canonicalize(&cand) {
                                v.push(canon);
                            }
                        }
                    }
                    if !v.contains(&exe) {
                        v.push(exe);
                    }
                }
                v
            });
            if !bins.is_empty() {
                if let Ok(canon) = fs::canonicalize(path) {
                    if bins.contains(&canon) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Suppresses noisy heuristic/entropy/YARA alerts on official cryptographically signed Arch/distro
/// packages (e.g. Steam/Proton, compilers, core system libs) while ALWAYS keeping exact malware
/// signature hits (`SIG001` / `CLAM001`).
pub fn apply_official_package_fp_shield(
    findings: Vec<Finding>,
    is_official_pkg: bool,
) -> Vec<Finding> {
    if !is_official_pkg || findings.is_empty() {
        return findings;
    }
    let has_exact_signature_hit = findings
        .iter()
        .any(|f| matches!(f.rule_id.as_str(), "SIG001" | "CLAM001"));
    if has_exact_signature_hit {
        return findings;
    }

    findings
        .into_iter()
        .filter(|f| {
            let id = f.rule_id.as_str();
            let is_heuristic = id.starts_with("ELF")
                || id.starts_with("YARA")
                || matches!(id, "AV004" | "AV005");
            !is_heuristic
        })
        .collect()
}

/// Runs a full antivirus scan in the requested mode and logs the result to scan history.
pub fn run_system_scan(mode: AvScanMode, settings: &AppSettings) -> SystemScanReport {
    run_system_scan_with_progress(mode, settings, Arc::new(AtomicBool::new(false)), |_| {})
}

/// Runs an antivirus scan with real-time progress events and cooperative cancellation support.
pub fn run_system_scan_with_progress<F>(
    mode: AvScanMode,
    settings: &AppSettings,
    cancel_flag: Arc<AtomicBool>,
    on_progress: F,
) -> SystemScanReport
where
    F: FnMut(ScanProgress),
{
    let limit = mode.default_file_limit();
    run_system_scan_with_progress_and_limit(mode, settings, limit, cancel_flag, on_progress)
}

/// Runs an antivirus scan with an explicit file walk limit (used by both default modes and tests).
pub fn run_system_scan_with_progress_and_limit<F>(
    mode: AvScanMode,
    settings: &AppSettings,
    max_files: usize,
    cancel_flag: Arc<AtomicBool>,
    on_progress: F,
) -> SystemScanReport
where
    F: FnMut(ScanProgress),
{
    let start = Instant::now();
    let started_at = Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string();
    let mut state = ScanState::new(
        settings.clone(),
        mode.label(),
        max_files,
        cancel_flag,
        on_progress,
    );

    let target_summary = match &mode {
        AvScanMode::Quick => {
            state.set_stage(0, 82, "");
            scan_quick_locations(&mut state);
            if !state.is_cancelled() && settings.proc_scan_enabled {
                state.set_stage(82, 99, "");
                state.set_phase("4/4 Canlı Bellek & Süreçler (/proc)", 40, "/proc");
                run_live_process_audit(&mut state);
            }
            "Hızlı Sistem & Bellek Taraması (Başlangıç, Cron, /tmp, İndirilenler, /proc)".to_string()
        }
        AvScanMode::InstalledApps => {
            state.set_stage(0, 99, "");
            scan_installed_apps(&mut state);
            "Kurulu Uygulamalar (AUR + 3. Parti Depolar + Aktif İkililer + AppImage)".to_string()
        }
        AvScanMode::AurCache => {
            state.set_stage(0, 99, "");
            scan_aur_cache_dirs(&mut state);
            "AUR / Mağaza Önbellek Taraması (~/.cache/paru, yay, pamac)".to_string()
        }
        AvScanMode::Processes => {
            state.set_stage(0, 99, "");
            state.set_phase("1/1 Canlı Bellek & Çalışan Süreçler (/proc)", 50, "/proc");
            run_live_process_audit(&mut state);
            "Canlı Bellek & Çalışan Süreç Taraması (/proc)".to_string()
        }
        AvScanMode::ManualPath(raw) => {
            let p = PathBuf::from(raw.trim());
            state.locations.push(p.display().to_string());
            state.set_stage(0, 84, "");
            state.set_phase("1/2 Seçilen Yol Taranıyor", 20, &p.display().to_string());
            if p.is_file() {
                scan_single_file(&mut state, &p);
            } else if p.is_dir() {
                walk_and_scan(&mut state, &p, 0);
            }
            if !state.is_cancelled() && settings.clamav_enabled && p.exists() {
                state.set_stage(84, 99, "");
                state.set_phase("2/2 Ek İmza Denetimi (ClamAV)", 40, &p.display().to_string());
                state
                    .findings
                    .extend(crate::analyzer::clamav::scan_path_with_clamav(&p));
            }
            p.display().to_string()
        }
        AvScanMode::Full => {
            state.set_stage(0, 30, "1/4 Hızlı Noktalar");
            scan_quick_locations(&mut state);
            if !state.is_cancelled() && !state.hit_file_limit() {
                state.set_stage(30, 62, "2/4 Kurulu Uygulamalar");
                scan_installed_apps(&mut state);
            }
            if !state.is_cancelled() && settings.proc_scan_enabled {
                state.set_stage(62, 72, "");
                state.set_phase("3/4 Canlı Bellek & Süreçler (/proc)", 40, "/proc");
                run_live_process_audit(&mut state);
            }
            // 4/4: system-wide locations beyond the quick set. Small, high-value directories
            // (/etc, /usr/local) come before the huge /usr tree so the file cap cannot starve them.
            let existing_full_dirs: Vec<PathBuf> = full_scan_targets()
                .into_iter()
                .filter(|d| d.is_dir() && !state.is_excluded(d))
                .collect();
            let total_dirs = existing_full_dirs.len().max(1);
            state.set_stage(72, 99, "4/4 Sistem Geneli");
            for (idx, dir) in existing_full_dirs.iter().enumerate() {
                if state.is_cancelled() || state.hit_file_limit() {
                    break;
                }
                state.locations.push(dir.display().to_string());
                let local_pct = ((idx * 100) / total_dirs) as u8;
                state.set_phase(
                    &format!("4/4 Sistem Geneli: {}", dir.display()),
                    local_pct,
                    &dir.display().to_string(),
                );
                walk_and_scan(&mut state, dir, 0);
            }
            "Tam Sistem Taraması (Başlangıç, Kurulu Uygulamalar, Mağazalar, /proc, $HOME, /usr, /etc, /var, /opt)"
                .to_string()
        }
    };

    state.scan_cache.save_if_dirty();
    deduplicate_system_findings(&mut state.findings);

    let cancelled = state.is_cancelled();
    state.progress_pct = 100;
    state.emit_progress(
        if cancelled {
            "Tarama kullanıcı tarafından durduruldu"
        } else {
            "Tarama tamamlandı"
        },
        true,
    );

    // Sort actionable threats first, then severity and points descending
    state.findings.sort_by(|a, b| {
        b.is_actionable_threat()
            .cmp(&a.is_actionable_threat())
            .then_with(|| b.severity.cmp(&a.severity))
            .then_with(|| b.points.cmp(&a.points))
    });

    let threats_found = state
        .findings
        .iter()
        .filter(|f| f.is_actionable_threat())
        .count();
    let warnings_found = state
        .findings
        .iter()
        .filter(|f| f.is_advisory_warning())
        .count();

    let (score, verdict) = if threats_found == 0 {
        if warnings_found == 0 {
            (0, Verdict::Safe)
        } else {
            // Pure advisory/reputation notices must never scream Critical 100/100 malware!
            let advisory_score: u32 = state
                .findings
                .iter()
                .map(|f| f.points.min(10))
                .sum::<u32>()
                .min(35);
            (advisory_score, Verdict::Low)
        }
    } else {
        let threat_points: u32 = state
            .findings
            .iter()
            .filter(|f| f.is_actionable_threat())
            .map(|f| f.points)
            .sum();
        let score = threat_points.min(100);
        let max_sev = state
            .findings
            .iter()
            .filter(|f| f.is_actionable_threat())
            .map(|f| f.severity)
            .max();
        (score, Verdict::from_score_and_max(score, max_sev))
    };
    let duration_ms = start.elapsed().as_millis() as u64;
    let manual_path = match &mode {
        AvScanMode::ManualPath(p) => Some(p.trim().to_string()),
        _ => None,
    };

    append_history(ScanHistoryEntry {
        id: format!("H-{}", Utc::now().timestamp_millis()),
        timestamp: started_at.clone(),
        mode: mode.label(),
        target: if cancelled {
            format!("{target_summary} (Durduruldu)")
        } else {
            target_summary.clone()
        },
        manual_path,
        items_scanned: state.files_scanned + state.apps_checked,
        files_scanned: state.files_scanned,
        apps_checked: state.apps_checked,
        threats_found,
        warnings_found,
        score,
        verdict,
        duration_ms,
        cancelled,
        scanned_locations: state.locations.clone(),
        findings: state.findings.iter().take(200).cloned().collect(),
    });

    if threats_found > 0 && settings.notifications_enabled {
        crate::integration::notify::send_desktop_notification(
            "AurShield — Tehdit Tespit Edildi!",
            &format!(
                "{target_summary}: {threats_found} gerçek tehdit bulundu. Detaylar ve karantina için AurShield'i açın."
            ),
            true,
        );
    }

    SystemScanReport {
        mode: mode.label(),
        target_summary,
        started_at,
        duration_ms,
        files_scanned: state.files_scanned,
        apps_checked: state.apps_checked,
        threats_found,
        warnings_found,
        score,
        verdict,
        cancelled,
        file_limit_reached: state.file_limit_reached,
        file_limit: state.max_files,
        skipped_large_files: state.skipped_large_files,
        scanned_locations: state.locations,
        findings: state.findings,
    }
}

fn run_live_process_audit(state: &mut ScanState) {
    if state.is_cancelled() {
        return;
    }
    state.locations.push("/proc (Canlı Bellek & Süreçler)".to_string());
    let audit = crate::analyzer::proc_scan::scan_running_processes();
    state.apps_checked += audit.processes_checked;
    state.findings.extend(audit.findings);
    state.emit_progress("/proc bellek denetimi tamamlandı", true);
}

fn resolve_xdg_dir_opt(kind: &str, home: &Path) -> Option<PathBuf> {
    let out = Command::new("xdg-user-dir").arg(kind).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if raw.is_empty() {
        return None;
    }
    let p = PathBuf::from(raw);
    if p == home || !p.is_dir() {
        return None;
    }
    Some(p)
}

fn scan_quick_locations(state: &mut ScanState) {
    if state.is_cancelled() {
        return;
    }
    // 1. High-value system rootkit & persistence locations (ALWAYS scanned before Downloads)
    state.set_phase("1/4 Rootkit, Cron & Sistem Kalıcılık Denetimi", 12, "/etc/ld.so.preload");
    let ld_preload = Path::new("/etc/ld.so.preload");
    if ld_preload.is_file() {
        state.locations.push("/etc/ld.so.preload".to_string());
        state.files_scanned += 1;
        if let Ok(content) = fs::read_to_string(ld_preload) {
            let active_lines: Vec<&str> = content
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .collect();
            if !active_lines.is_empty() {
                state.findings.push(Finding {
                    rule_id: "AV001".to_string(),
                    severity: Severity::Critical,
                    category: Category::PrivilegeEscalation,
                    title_tr: "/etc/ld.so.preload dosyasında aktif kütüphane enjeksiyonu tespit edildi".to_string(),
                    title_en: "Active shared library injection found in /etc/ld.so.preload".to_string(),
                    explanation_tr: "Sistemdeki tüm programlara önceden yüklenen bir kütüphane tanımlanmış. Bilerek eklemediyseniz bu ciddi bir Linux rootkit belirtisidir.".to_string(),
                    explanation_en: "A shared library is preloaded into every process via /etc/ld.so.preload. Unless intentionally configured, this is a strong rootkit indicator.".to_string(),
                    file: Some("/etc/ld.so.preload".to_string()),
                    line: Some(1),
                    snippet: Some(truncate_snippet(&active_lines.join(", "))),
                    points: 75,
                });
            }
        }
    }

    // 2. System cron, profile.d, rc.local, and systemd units
    for p in [
        "/etc/crontab",
        "/etc/cron.d",
        "/etc/cron.daily",
        "/etc/cron.hourly",
        "/etc/cron.weekly",
        "/etc/cron.monthly",
        "/var/spool/cron",
        "/etc/profile.d",
        "/etc/rc.local",
        "/etc/systemd/system",
    ] {
        if state.is_cancelled() {
            return;
        }
        let path = Path::new(p);
        if path.exists() {
            state.locations.push(p.to_string());
            if path.is_file() {
                scan_single_file(state, path);
            } else {
                walk_and_scan_with_limit(state, path, 0, 2);
            }
        }
    }

    // 3. Temp malware drop zones (/tmp, /var/tmp, /dev/shm) BEFORE Downloads so crowded Downloads
    // cannot exhaust MAX_FILES_QUICK and starve active temp staging directories.
    if state.is_cancelled() {
        return;
    }
    state.set_phase("2/4 Geçici Dizinler (/tmp, /var/tmp, /dev/shm)", 36, "/tmp");
    for tmp_dir in ["/tmp", "/var/tmp", "/dev/shm"] {
        if state.is_cancelled() {
            return;
        }
        let p = Path::new(tmp_dir);
        if p.is_dir() {
            state.locations.push(tmp_dir.to_string());
            walk_and_scan_with_limit(state, p, 0, 2);
        }
    }

    // 4. User startup, persistence, local binaries, Desktop & Downloads
    if state.is_cancelled() {
        return;
    }
    state.set_phase("3/4 Başlangıç Betikleri, Masaüstü & İndirilenler", 62, "$HOME");
    if let Ok(home) = env::var("HOME") {
        let h = PathBuf::from(home);
        for rc in [
            ".bashrc",
            ".zshrc",
            ".profile",
            ".bash_profile",
            ".zprofile",
            ".zshenv",
            ".xinitrc",
            ".xprofile",
            ".config/fish/config.fish",
        ] {
            if state.is_cancelled() {
                return;
            }
            let p = h.join(rc);
            if p.is_file() {
                state.locations.push(p.display().to_string());
                scan_single_file(state, &p);
            }
        }

        let mut user_dirs: Vec<PathBuf> = Vec::new();
        for sub in [
            ".config/autostart",
            ".config/systemd/user",
            ".local/bin",
            ".local/share/applications",
        ] {
            let d = h.join(sub);
            if d.is_dir() {
                user_dirs.push(d);
            }
        }
        for xdg_kind in ["DOWNLOAD", "DESKTOP"] {
            if let Some(d) = resolve_xdg_dir_opt(xdg_kind, &h) {
                if !user_dirs.iter().any(|existing| existing == &d) {
                    user_dirs.push(d);
                }
            }
        }
        for sub in ["Downloads", "İndirilenler", "Desktop", "Masaüstü"] {
            let d = h.join(sub);
            if d.is_dir() && !user_dirs.iter().any(|existing| existing == &d) {
                user_dirs.push(d);
            }
        }

        for dir in user_dirs {
            if state.is_cancelled() || state.hit_file_limit() {
                return;
            }
            state.locations.push(dir.display().to_string());
            walk_and_scan(state, &dir, 0);
        }
    }
}

/// Collapses identical findings across multiple archives (e.g. the same `libflutter_linux_gtk.so`
/// inside 18 cached archives) into a single finding with `(+17 arşivde daha eşleşti)`.
fn deduplicate_system_findings(findings: &mut Vec<Finding>) {
    let mut order: Vec<String> = Vec::new();
    let mut grouped: HashMap<String, (Finding, usize)> = HashMap::new();

    for f in findings.drain(..) {
        let file_str = f.file.as_deref().unwrap_or("");
        let key = if let Some((_archive, inner)) = file_str.split_once(" :: ") {
            format!(
                "arch|{}|{}|{}|{}",
                f.rule_id,
                inner,
                f.line.unwrap_or(0),
                f.snippet.as_deref().unwrap_or("")
            )
        } else {
            format!(
                "file|{}|{}|{}",
                f.rule_id,
                file_str,
                f.line.unwrap_or(0)
            )
        };
        if let Some((existing, count)) = grouped.get_mut(&key) {
            *count += 1;
            if f.severity > existing.severity || f.points > existing.points {
                *existing = f;
            }
        } else {
            order.push(key.clone());
            grouped.insert(key, (f, 1));
        }
    }

    for k in order {
        if let Some((mut f, count)) = grouped.remove(&k) {
            if count > 1 {
                let extra = count - 1;
                let is_archive = f.file.as_deref().is_some_and(|s| s.contains(" :: "));
                if is_archive {
                    f.title_tr = format!("{} (+{extra} arşivde daha eşleşti)", f.title_tr);
                    f.title_en = format!("{} (+{extra} more archives)", f.title_en);
                } else {
                    f.title_tr = format!("{} ({count} eşleşme)", f.title_tr);
                    f.title_en = format!("{} ({count} matches)", f.title_en);
                }
            }
            findings.push(f);
        }
    }
}

fn find_local_pkgbuild_for_aur_pkg(pkg_name: &str, cache_dirs: &[PathBuf]) -> Option<String> {
    for base in cache_dirs {
        let cand = base.join(pkg_name).join("PKGBUILD");
        if cand.is_file() {
            if let Ok(content) = fs::read_to_string(&cand) {
                return Some(content);
            }
        }
    }
    None
}

fn scan_aur_cache_dirs(state: &mut ScanState) {
    let cache_dirs: Vec<PathBuf> = crate::integration::stores::all_store_cache_dirs()
        .into_iter()
        .filter(|d| d != Path::new("/var/cache/pacman/pkg") && d.is_dir())
        .collect();
    let total = cache_dirs.len().max(1);
    for (idx, dir) in cache_dirs.into_iter().enumerate() {
        if state.is_cancelled() || state.hit_file_limit() {
            return;
        }
        let pct = 5 + ((idx * 90) / total) as u8;
        let dir_str = dir.display().to_string();
        state.set_phase("1/1 AUR / Mağaza Önbellek Taraması", pct, &dir_str);
        state.locations.push(dir_str);
        walk_and_scan_with_limit(state, &dir, 0, 3);
    }
}

/// Returns `true` when an installed AUR package file (`pacman -Ql`) is a security-relevant
/// executable, library, script, systemd unit, desktop entry, or privileged config path
/// (skipping docs, manpages, icons, locales, headers, fonts, minified web assets, and vendored
/// IDE/SDK/JDK/Python-stdlib internal trees).
pub fn is_high_value_installed_pkg_file(path: &Path) -> bool {
    let s = path.to_string_lossy();
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("/usr/share/doc/")
        || lower.starts_with("/usr/share/man/")
        || lower.starts_with("/usr/share/icons/")
        || lower.starts_with("/usr/share/locale/")
        || lower.starts_with("/usr/share/licenses/")
        || lower.starts_with("/usr/share/info/")
        || lower.starts_with("/usr/include/")
    {
        return false;
    }
    if matches!(
        path.extension().and_then(|e| e.to_str()).map(|e| e.to_ascii_lowercase()).as_deref(),
        Some(
            "png" | "jpg" | "jpeg" | "gif" | "webp" | "svg" | "ico" | "icns" | "woff" | "woff2"
                | "ttf" | "otf" | "mp3" | "mp4" | "ogg" | "wav" | "webm" | "md" | "rst" | "map"
                | "css" | "scss" | "html" | "htm" | "mo" | "po" | "qm" | "pak" | "h" | "hpp"
                | "jar" | "class" | "jmod" | "pyc" | "pyo" | "typed"
        )
    ) || lower.ends_with(".d.ts")
        || lower.ends_with(".min.js")
        || lower.ends_with(".min.mjs")
        || lower.ends_with(".bundle.js")
        || lower.ends_with(".chunk.js")
    {
        return false;
    }

    // Always inspect high-priority system/security paths
    if s.starts_with("/usr/bin/")
        || s.starts_with("/usr/local/bin/")
        || s.starts_with("/usr/libexec/")
        || s.starts_with("/etc/systemd/")
        || s.starts_with("/usr/lib/systemd/")
        || s.starts_with("/etc/cron")
        || s.starts_with("/etc/sudoers")
        || s.starts_with("/etc/profile")
        || s.starts_with("/etc/xdg/autostart/")
        || s == "/etc/ld.so.preload"
        || s.starts_with("/usr/share/applications/")
    {
        return true;
    }

    // Skip massive internal vendored IDE/SDK/JDK/Python-stdlib trees inside `/opt/` and `/usr/lib/`
    // (real content tampering inside them is still caught by `pacman -Qkk` SHA256/MD5/Size check!).
    if [
        "/node_modules/",
        "/resources/app/extensions/",
        "/resources/app/out/",
        "/resources/app/node_modules/",
        "/dist/assets/",
        "/jbr/",
        "/jre/",
        "/jdk/",
        "/plugins/",
        "/site-packages/",
        "/dist-packages/",
        "/lib/python3.",
        "/locale/",
        "/locales/",
        "/translations/",
        "/test/",
        "/tests/",
        "/ci/",
        "/examples/",
        "/docs/",
    ]
    .iter()
    .any(|seg| lower.contains(seg))
    {
        return false;
    }

    // Under /opt/ or /usr/lib/: inspect top-level native binaries, shared objects, shell/service/desktop
    // scripts, and AppImages (skip raw bundled JS/TS assets inside Electron apps).
    if s.starts_with("/opt/") || s.starts_with("/usr/lib/") || s.starts_with("/usr/lib32/") {
        let fname = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if fname.contains(".so")
            || fname.ends_with(".sh")
            || fname.ends_with(".desktop")
            || fname.ends_with(".service")
            || fname.ends_with(".timer")
            || fname.ends_with(".appimage")
        {
            return true;
        }
        #[cfg(unix)]
        if let Ok(meta) = fs::symlink_metadata(path) {
            use std::os::unix::fs::PermissionsExt;
            if meta.is_file() && (meta.permissions().mode() & 0o111 != 0) {
                return true;
            }
        }
    }

    false
}

/// Parses `pacman -Qkk` output lines indicating REAL content/size/type integrity mismatches
/// (SHA256/MD5/Size/Type — strictly ignoring benign mtime/permissions/UID/GID repackaging warnings)
/// and returns `(package_name, file_path)` pairs.
pub fn parse_pacman_qkk_modified_files(output: &str) -> Vec<(String, String)> {
    let mut modified = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        let rest = trimmed
            .strip_prefix("warning:")
            .or_else(|| trimmed.strip_prefix("uyarı:"))
            .unwrap_or(trimmed)
            .trim();
        let Some((pkg, after_pkg)) = rest.split_once(':') else {
            continue;
        };
        let pkg = pkg.trim();
        let after_pkg = after_pkg.trim();
        if pkg.is_empty() || !after_pkg.starts_with('/') {
            continue;
        }
        let lower = after_pkg.to_ascii_lowercase();
        // Only flag genuine content/size/type tampering — NEVER Modification time / Permissions / UID / GID!
        let is_content_mismatch = lower.contains("sha256")
            || lower.contains("md5")
            || lower.contains("size mismatch")
            || lower.contains("boyut uyuşmuyor")
            || lower.contains("type mismatch")
            || lower.contains("tür uyuşmuyor");
        if !is_content_mismatch {
            continue;
        }
        let path_part = after_pkg
            .split(" (")
            .next()
            .unwrap_or(after_pkg)
            .trim();
        if path_part.starts_with('/') && !path_part.is_empty() {
            modified.push((pkg.to_string(), path_part.to_string()));
        }
    }
    modified
}

fn scan_installed_apps(state: &mut ScanState) {
    if state.is_cancelled() {
        return;
    }
    let aur_cache_dirs: Vec<PathBuf> = crate::integration::stores::all_store_cache_dirs()
        .into_iter()
        .filter(|d| d != Path::new("/var/cache/pacman/pkg") && d.is_dir())
        .collect();

    // 1. Installed foreign/AUR packages on Arch/distro via `pacman -Qm` (name + active version)
    state.set_phase("1/4 Kurulu AUR Paketleri (pacman -Qm)", 10, "pacman -Qm");
    let mut installed_aur_versions: HashMap<String, String> = HashMap::new();
    let mut foreign_pkgs: Vec<String> = Vec::new();
    if let Ok(output) = Command::new("pacman").arg("-Qm").output() {
        if output.status.success() {
            state
                .locations
                .push("pacman -Qm (Kurulu AUR Paketleri)".to_string());
            for line in String::from_utf8_lossy(&output.stdout).lines() {
                let mut parts = line.split_whitespace();
                if let Some(name) = parts.next() {
                    let ver = parts.next().unwrap_or("").to_string();
                    installed_aur_versions.insert(name.to_string(), ver);
                    foreign_pkgs.push(name.to_string());
                }
            }

            state.apps_checked += foreign_pkgs.len();
            state.emit_progress(
                &format!("{} AUR paketi denetleniyor...", foreign_pkgs.len()),
                true,
            );

            if let Ok(client) = AurClient::new() {
                for chunk in foreign_pkgs.chunks(50) {
                    if state.is_cancelled() {
                        return;
                    }
                    state.emit_progress(
                        &format!(
                            "AUR itibar sorgusu: {}",
                            chunk.first().map(String::as_str).unwrap_or("...")
                        ),
                        false,
                    );
                    if let Ok(infos) = client.fetch_multi_info(chunk) {
                        for info in infos {
                            if state.is_cancelled() {
                                return;
                            }
                            if state.settings.is_package_trusted(&info.name)
                                || crate::integration::hook::is_aurshield_self_package(&info.name)
                            {
                                continue;
                            }
                            let local_pb =
                                find_local_pkgbuild_for_aur_pkg(&info.name, &aur_cache_dirs);
                            let rep_findings =
                                analyze_reputation_with_pkgbuild(&info, local_pb.as_deref());
                            for mut f in rep_findings {
                                if f.severity >= Severity::Medium || f.rule_id == "AS304" {
                                    f.file = Some(format!("AUR: {}", info.name));
                                    if !state.settings.typosquatting_protection
                                        && f.category == Category::Typosquatting
                                    {
                                        continue;
                                    }
                                    state.findings.push(f);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if state.is_cancelled() {
        return;
    }

    // 2. Audit REAL installed files on disk belonging to foreign/AUR packages (`pacman -Ql` + mtree `pacman -Qkk`),
    //    accelerated by ScanCache so subsequent scans stay fast while modified binaries are caught immediately.
    let audit_pkgs: Vec<String> = foreign_pkgs
        .iter()
        .filter(|pkg| {
            !state.settings.is_package_trusted(pkg)
                && !crate::integration::hook::is_aurshield_self_package(pkg)
        })
        .cloned()
        .collect();
    if !audit_pkgs.is_empty() {
        state.set_phase(
            "2/4 Kurulu AUR Dosyaları & Bütünlük (pacman -Ql / -Qkk)",
            28,
            "pacman -Ql",
        );
        state
            .locations
            .push("pacman -Ql / -Qkk (Kurulu AUR Dosyaları)".to_string());

        let mut scanned_pkg_paths: std::collections::HashSet<PathBuf> =
            std::collections::HashSet::new();

        // 2a. Check mtree integrity (`pacman -Qkk`) for modified files first
        for chunk in audit_pkgs.chunks(30) {
            if state.is_cancelled() || state.hit_file_limit() {
                break;
            }
            let mut cmd = Command::new("pacman");
            cmd.arg("-Qkk");
            for pkg in chunk {
                cmd.arg(pkg);
            }
            if let Ok(out) = cmd.output() {
                let combined = format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                for (pkg, mod_path) in parse_pacman_qkk_modified_files(&combined) {
                    if state.is_cancelled() || state.hit_file_limit() {
                        break;
                    }
                    let p = PathBuf::from(&mod_path);
                    if !p.is_file() || state.is_excluded(&p) {
                        continue;
                    }
                    if scanned_pkg_paths.insert(p.clone()) {
                        scan_single_file(state, &p);
                    }
                    // Alert if an installed executable/service/library under system dirs diverged from mtree
                    if mod_path.starts_with("/usr/bin/")
                        || mod_path.starts_with("/usr/lib/")
                        || mod_path.starts_with("/opt/")
                        || mod_path.starts_with("/etc/systemd/")
                    {
                        state.findings.push(Finding {
                            rule_id: "AV009".to_string(),
                            severity: Severity::Medium,
                            category: Category::Integrity,
                            title_tr: format!(
                                "Kurulu AUR paket dosyası kurulum sonrası değiştirilmiş ({pkg}): {mod_path}"
                            ),
                            title_en: format!(
                                "Installed AUR package file modified after installation ({pkg}): {mod_path}"
                            ),
                            explanation_tr: format!(
                                "`pacman -Qkk` doğrulaması '{pkg}' paketine ait bu dosyanın kurulumdaki mtree bütünlük özetinden farklılaştığını gösterdi."
                            ),
                            explanation_en: format!(
                                "`pacman -Qkk` detected that this file owned by '{pkg}' differs from its installed package mtree checksum/size."
                            ),
                            file: Some(mod_path),
                            line: None,
                            snippet: Some(format!("pacman -Qkk mismatch ({pkg})")),
                            points: 20,
                        });
                    }
                }
            }
        }

        // 2b. Scan high-value installed AUR package files (`pacman -Ql`)
        let total_chunks = audit_pkgs.chunks(40).len().max(1);
        for (cidx, chunk) in audit_pkgs.chunks(40).enumerate() {
            if state.is_cancelled() || state.hit_file_limit() {
                break;
            }
            let pct = 32 + ((cidx * 24) / total_chunks) as u8;
            state.set_phase(
                "2/4 Kurulu AUR Dosyaları Taranıyor (pacman -Ql)",
                pct,
                chunk.first().map(String::as_str).unwrap_or("pacman -Ql"),
            );
            let mut cmd = Command::new("pacman");
            cmd.arg("-Ql");
            for pkg in chunk {
                cmd.arg(pkg);
            }
            if let Ok(out) = cmd.output() {
                if out.status.success() {
                    for line in String::from_utf8_lossy(&out.stdout).lines() {
                        if state.is_cancelled() || state.hit_file_limit() {
                            break;
                        }
                        let Some((_pkg, raw_path)) = line.split_once(' ') else {
                            continue;
                        };
                        let raw_path = raw_path.trim();
                        if raw_path.is_empty() || raw_path.ends_with('/') {
                            continue;
                        }
                        let p = PathBuf::from(raw_path);
                        if state.is_excluded(&p)
                            || !is_high_value_installed_pkg_file(&p)
                            || !scanned_pkg_paths.insert(p.clone())
                        {
                            continue;
                        }
                        if let Ok(meta) = fs::symlink_metadata(&p) {
                            if meta.is_file() && !meta.file_type().is_symlink() {
                                scan_single_file(state, &p);
                            }
                        }
                    }
                }
            }
        }
    }

    if state.is_cancelled() {
        return;
    }
    // 3. Audit 3rd-party pacman repositories in /etc/pacman.conf (e.g., Chaotic-AUR, archlinuxcn)
    state.set_phase(
        "3/4 3. Parti Depolar & /etc/pacman.conf",
        60,
        "/etc/pacman.conf",
    );
    let third_party = crate::integration::stores::load_third_party_repos();
    for repo in &third_party {
        if state.is_cancelled() {
            return;
        }
        state
            .locations
            .push(format!("/etc/pacman.conf [{}]", repo.name));
        state.emit_progress(&format!("Depo denetimi: [{}]", repo.name), false);
        if repo.signature_disabled {
            state.findings.push(Finding {
                rule_id: "AV006".to_string(),
                severity: Severity::Medium,
                category: Category::Integrity,
                title_tr: format!(
                    "3. parti depoda imza doğrulaması kapalı: [{}]",
                    repo.name
                ),
                title_en: format!(
                    "Package signature verification disabled on 3rd-party repo: [{}]",
                    repo.name
                ),
                explanation_tr: format!(
                    "/etc/pacman.conf içindeki [{}] deposunda SigLevel '{}' olarak ayarlanmış. İmzasız paketler kötü amaçlı değişikliklere açıktır.",
                    repo.name,
                    repo.sig_level.as_deref().unwrap_or("Never")
                ),
                explanation_en: format!(
                    "3rd-party repo [{}] in /etc/pacman.conf disables signature checks ({}). Unsigned packages can be tampered with.",
                    repo.name,
                    repo.sig_level.as_deref().unwrap_or("Never")
                ),
                file: Some(format!("Depo: [{}] (/etc/pacman.conf)", repo.name)),
                line: None,
                snippet: Some(format!(
                    "[{}] SigLevel = {}",
                    repo.name,
                    repo.sig_level.as_deref().unwrap_or("Never")
                )),
                points: 18,
            });
        }

        // Count installed packages coming from this 3rd-party repo (e.g. Chaotic-AUR)
        if let Ok(out) = Command::new("pacman").args(["-Sl", &repo.name]).output() {
            if out.status.success() {
                let installed_count = String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .filter(|l| l.contains("[installed"))
                    .count();
                state.apps_checked += installed_count;
            }
        }
    }

    if state.is_cancelled() {
        return;
    }
    // 4. Active user local binaries, desktop shortcuts, AppImages, and ONLY the active installed
    //    AUR versions' PKGBUILD/.install (excluding obsolete historical archives in ~/.cache/paru|yay;
    //    use `aurshield av cache` to audit full historical AUR build caches explicitly).
    let mut dirs_to_scan = vec![PathBuf::from("/usr/local/bin")];
    if let Ok(home) = env::var("HOME") {
        let h = PathBuf::from(home);
        dirs_to_scan.push(h.join(".local/bin"));
        dirs_to_scan.push(h.join(".local/share/applications"));
        dirs_to_scan.push(h.join("Applications"));
        dirs_to_scan.push(h.join("AppImages"));
        dirs_to_scan.push(h.join("Downloads"));
        dirs_to_scan.push(h.join("İndirilenler"));
    }

    let existing_dirs: Vec<PathBuf> = {
        let mut seen = std::collections::HashSet::new();
        dirs_to_scan
            .into_iter()
            .filter(|d| d.is_dir() && seen.insert(d.clone()))
            .collect()
    };
    let total_dirs = existing_dirs.len().max(1);
    for (idx, dir) in existing_dirs.into_iter().enumerate() {
        if state.is_cancelled() {
            return;
        }
        let pct = 66 + ((idx * 22) / total_dirs) as u8;
        let dir_str = dir.display().to_string();
        state.set_phase("4/4 Kullanıcı İkilileri, Kısayollar & AppImage", pct, &dir_str);
        state.locations.push(dir_str);
        walk_and_scan_with_limit(state, &dir, 0, 3);
    }

    // Scan ONLY active installed AUR packages' PKGBUILD / *.install (and matching active version archive)
    if !installed_aur_versions.is_empty() && !aur_cache_dirs.is_empty() {
        state.set_phase(
            "4/4 Aktif Kurulu AUR PKGBUILD Denetimi",
            90,
            "~/.cache/paru|yay (yalnızca aktif sürüm)",
        );
        for cache_base in &aur_cache_dirs {
            for (pkg, active_ver) in &installed_aur_versions {
                if state.is_cancelled() || state.hit_file_limit() {
                    return;
                }
                if state.settings.is_package_trusted(pkg)
                    || crate::integration::hook::is_aurshield_self_package(pkg)
                {
                    continue;
                }
                let pkg_dir = cache_base.join(pkg);
                if !pkg_dir.is_dir() {
                    continue;
                }
                if let Ok(entries) = fs::read_dir(&pkg_dir) {
                    for entry in entries.flatten() {
                        let p = entry.path();
                        if !p.is_file() {
                            continue;
                        }
                        let fname = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                        let is_recipe = fname == "PKGBUILD" || fname.ends_with(".install");
                        let is_active_pkg_archive = !active_ver.is_empty()
                            && is_supported_archive_name(fname)
                            && fname.contains(active_ver.as_str());
                        if is_recipe || is_active_pkg_archive {
                            scan_single_file(state, &p);
                        }
                    }
                }
            }
        }
    }
}

/// Returns `true` when `path` is inside an Arch AUR helper or app-store build cache
/// (`paru`, `yay`, Pamac, Pikaur, Octopi, Bauh, Trizen, Aura).
pub fn is_aur_store_cache_dir(path: &Path) -> bool {
    let s = path.to_string_lossy();
    s.contains("/.cache/paru/clone")
        || s.contains("/.cache/yay")
        || s.contains("/pamac-build")
        || s.contains("/.cache/pamac")
        || s.contains("/.cache/pikaur")
        || s.contains("/var/cache/pikaur")
        || s.contains("/.cache/octopi")
        || s.contains("/tmp/octopi-")
        || s.contains("/tmp/yaourt-tmp-")
        || s.contains("/.cache/bauh")
        || s.contains("/tmp/bauh-")
        || s.contains("/tmp/trizen-")
        || s.contains("/.cache/aura")
        || s.contains("/var/cache/aura")
}

/// System-wide directory list for `av full` beyond the quick locations: the user's home comes
/// first, then small high-value system directories before the huge `/usr` tree.
fn full_scan_targets() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Ok(home) = env::var("HOME") {
        if !home.trim().is_empty() {
            dirs.push(PathBuf::from(home));
        }
    }
    for dir in ["/usr/local", "/etc", "/var", "/opt", "/srv", "/usr"] {
        dirs.push(PathBuf::from(dir));
    }
    dirs
}

fn walk_and_scan(state: &mut ScanState, dir: &Path, depth: usize) {
    walk_and_scan_with_limit(state, dir, depth, MAX_WALK_DEPTH);
}

fn walk_and_scan_with_limit(state: &mut ScanState, dir: &Path, depth: usize, max_depth: usize) {
    if state.is_cancelled()
        || depth > max_depth
        || state.hit_file_limit()
        || state.is_excluded(dir)
    {
        return;
    }

    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let in_aur_cache = is_aur_store_cache_dir(dir);

    for entry in entries.flatten() {
        if state.is_cancelled() || state.hit_file_limit() {
            break;
        }
        let path = entry.path();
        if state.is_excluded(&path) {
            continue;
        }

        // Skip symlinks to avoid cycles
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }

        if meta.is_dir() {
            // Official package cache is audited through installed-apps / hook paths, never walked blindly
            if path == Path::new("/var/cache/pacman/pkg") {
                continue;
            }
            // Skip heavy dev/git metadata dirs & live AppImage FUSE mounts during antivirus walk
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if matches!(name, ".git" | "node_modules" | "target" | ".cargo" | ".rustup")
                    || name.starts_with(".mount_")
                {
                    continue;
                }
                // Inside AUR helper / store build caches (e.g. ~/.cache/paru/clone/<pkg>/),
                // keep scanning top-level PKGBUILD, .install, local patches/scripts, and built
                // .pkg.tar.zst archives while skipping massive intermediate makepkg build trees.
                if in_aur_cache
                    && matches!(
                        name,
                        "src"
                            | "pkg"
                            | "_go_build"
                            | "build"
                            | "CMakeFiles"
                            | "__pycache__"
                            | ".venv"
                            | "venv"
                            | ".gradle"
                    )
                {
                    continue;
                }
            }
            walk_and_scan_with_limit(state, &path, depth + 1, max_depth);
        } else if meta.is_file() {
            scan_single_file(state, &path);
        }
    }
}

fn scan_single_file(state: &mut ScanState, path: &Path) {
    if state.is_cancelled() || state.hit_file_limit() || state.is_excluded(path) {
        return;
    }
    let Ok(meta) = fs::metadata(path) else {
        return;
    };
    let size = meta.len();
    if size == 0 {
        return;
    }

    let display_path = path.display().to_string();
    let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let is_appimage = fname.to_ascii_lowercase().ends_with(".appimage");

    state.files_scanned += 1;
    let stage_cap = state.progress_max.saturating_sub(1).min(98);
    if state.files_scanned % 30 == 0 && state.progress_pct < stage_cap {
        state.progress_pct += 1;
    }
    state.emit_progress(&display_path, state.files_scanned == 1);
    let start_idx = state.findings.len();

    // 0. Embedded offline SHA-256 signature DB check (up to 256 MiB, even for files > 64 MiB!)
    let mut file_sha256: Option<String> = None;
    let mut had_exact_sig = false;
    if size <= MAX_HASH_FILE_BYTES {
        if let Ok(hash) = crate::analyzer::threat_intel::sha256_file(path) {
            if let Some(hit) = crate::analyzer::sig_db::check_file_hash_local(&display_path, &hash)
            {
                state.findings.push(hit);
                had_exact_sig = true;
            }
            file_sha256 = Some(hash);
        }
    }

    // Honor SHA-256 pinned user-trusted files ONLY when exact malware DB (SIG001) did not hit.
    // Modifying even 1 byte changes the SHA-256 and automatically resumes full scanning.
    if !had_exact_sig {
        if let Some(ref hash) = file_sha256 {
            if state.settings.is_file_trusted(path, hash) {
                return;
            }
        }
    }

    // Cap deep in-memory content inspection at 64 MiB for non-AppImages (SHA-256 was already verified above)
    if !is_appimage && size > MAX_ELF_FILE_BYTES {
        state.skipped_large_files += 1;
        return;
    }

    let is_archive = is_supported_archive_name(fname);
    let cache_eligible = is_archive || is_appimage || size >= 32 * 1024;
    let mut served_from_cache = false;

    // 0b. Persistent SHA-256 scan cache hit (for unchanged ELF binaries & archives;
    //     invalidated automatically when rules/engine version changes).
    if cache_eligible && !had_exact_sig {
        if let Some(ref hash) = file_sha256 {
            if let Some(cached) =
                state
                    .scan_cache
                    .get_rebound(&state.scan_mode_key, hash, &display_path)
            {
                state.findings.extend(cached);
                served_from_cache = true;
            }
        }
    }

    // 1. Supported archives (.pkg.tar.zst, .tar.zst, .tar.gz, .tgz, .tar, .zip, .jar, .apk, .whl)
    if served_from_cache {
        // Findings already restored from verified SHA-256 scan cache
    } else if is_archive {
        if let Ok((_entries, mut found)) =
            analyze_package_archive_for_sweep(path, &state.cancel_flag, file_sha256.is_some())
        {
            for f in &mut found {
                // Preserve exact inner archive path (`archive.pkg.tar.zst :: /usr/lib/...`)
                f.file = Some(match f.file.as_deref() {
                    Some(inner) if !inner.is_empty() && inner != display_path => {
                        format!("{display_path} :: {inner}")
                    }
                    _ => display_path.clone(),
                });
            }
            state.findings.extend(found);
        }
    } else if let Ok(mut file) = File::open(path) {
        let mut peek = [0u8; 512];
        let n = file.read(&mut peek).unwrap_or(0);
        if n > 0 {
            let head = &peek[..n];
            let is_elf = n >= 4 && &head[..4] == b"\x7fELF";
            let is_pe = n >= 2 && head[0] == b'M' && head[1] == b'Z';
            let has_shebang = n >= 2 && head[0] == b'#' && head[1] == b'!';

            // 1b. File masquerading detection (e.g. invoice.pdf or photo.jpg containing ELF/PE/shebang)
            if let Some(masq) = detect_file_masquerading(&display_path, fname, is_elf, is_pe, has_shebang) {
                state.findings.push(masq);
            }

            // 2. ELF Executable & AppImage inspection (un-sandboxed Linux executables)
            if is_elf || is_appimage {
                let max_read = MAX_ELF_FILE_BYTES;
                let mut bytes = Vec::with_capacity((size.min(max_read)) as usize);
                bytes.extend_from_slice(head);
                let mut limited = file.take(max_read.saturating_sub(n as u64));
                if limited.read_to_end(&mut bytes).is_ok() {
                    if !had_exact_sig {
                        if let Some(eicar) =
                            crate::analyzer::sig_db::check_eicar_bytes(&display_path, &bytes)
                        {
                            state.findings.push(eicar);
                        }
                    }
                    let before_elf = state.findings.len();
                    scan_elf_standalone(state, &display_path, &bytes);
                    let has_av003 = state.findings[before_elf..]
                        .iter()
                        .any(|f| f.rule_id == "AV003");
                    let has_av004 = state.findings[before_elf..]
                        .iter()
                        .any(|f| f.rule_id == "AV004");
                    let has_av005 = state.findings[before_elf..]
                        .iter()
                        .any(|f| f.rule_id == "AV005");
                    for f in crate::analyzer::elf_deep::analyze_elf_deep(&display_path, &bytes) {
                        if (f.rule_id == "ELF001" && has_av003)
                            || (f.rule_id == "ELF002" && has_av004)
                            || (f.rule_id == "ELF003" && has_av005)
                        {
                            continue;
                        }
                        state.findings.push(f);
                    }
                    // Scan both head (2 MiB) and tail/overlay (1 MiB) for embedded C2 IPs / malicious URLs
                    let head_ioc = &bytes[..bytes.len().min(2 * 1024 * 1024)];
                    state
                        .findings
                        .extend(crate::analyzer::sig_db::check_text_iocs_local(
                            &display_path,
                            &String::from_utf8_lossy(head_ioc),
                        ));
                    if bytes.len() > 2 * 1024 * 1024 {
                        let tail_start = bytes.len().saturating_sub(1024 * 1024);
                        state
                            .findings
                            .extend(crate::analyzer::sig_db::check_text_iocs_local(
                                &display_path,
                                &String::from_utf8_lossy(&bytes[tail_start..]),
                            ));
                    }
                    if state.settings.yara_enabled {
                        state
                            .findings
                            .extend(scan_bytes_with_yara(&display_path, &bytes));
                    }
                }
            } else if is_pe || is_binary_payload_name(fname) {
                // 3. Windows PE (MZ) & binary payload inspection (up to 16 MiB)
                let max_read = 16 * 1024 * 1024u64;
                let mut bytes = Vec::with_capacity((size.min(max_read)) as usize);
                bytes.extend_from_slice(head);
                let mut limited = file.take(max_read.saturating_sub(n as u64));
                if limited.read_to_end(&mut bytes).is_ok() {
                    if !had_exact_sig {
                        if let Some(eicar) =
                            crate::analyzer::sig_db::check_eicar_bytes(&display_path, &bytes)
                        {
                            state.findings.push(eicar);
                        }
                    }
                    let head_ioc = &bytes[..bytes.len().min(2 * 1024 * 1024)];
                    state
                        .findings
                        .extend(crate::analyzer::sig_db::check_text_iocs_local(
                            &display_path,
                            &String::from_utf8_lossy(head_ioc),
                        ));
                    if state.settings.yara_enabled {
                        state
                            .findings
                            .extend(scan_bytes_with_yara(&display_path, &bytes));
                    }
                }
            } else {
                // 4. Text / Script / Desktop Entry / Systemd Service / Extensionless Text inspection
                if is_yara_rule_name(fname) {
                    // Never run YARA or script heuristics against declarative .yar/.yara rule files
                    // (SHA-256 exact signature DB was already checked at step 0).
                } else {
                    let looks_plain_text = !head.contains(&0) && std::str::from_utf8(head).is_ok();
                    let is_named_text = is_scannable_text_name(fname);
                    let is_passive_doc = is_passive_doc_or_data_name(fname);
                    let is_exec_bit = {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            meta.permissions().mode() & 0o111 != 0
                        }
                        #[cfg(not(unix))]
                        {
                            false
                        }
                    };
                    let is_script_like = is_named_text
                        || has_shebang
                        || (looks_plain_text
                            && size <= 2 * 1024 * 1024
                            && !is_non_script_media_name(fname)
                            && (!is_passive_doc || is_exec_bit));

                    if is_script_like && size <= MAX_TEXT_FILE_BYTES {
                        if let Ok(content) = fs::read_to_string(path) {
                            let mut found = Vec::new();
                            if !had_exact_sig {
                                if let Some(eicar) = crate::analyzer::sig_db::check_eicar_bytes(
                                    &display_path,
                                    content.as_bytes(),
                                ) {
                                    found.push(eicar);
                                }
                            }
                            let is_install = fname.ends_with(".install");
                            found.extend(scan_script_content(&display_path, &content, is_install));
                            let shadow = crate::analyzer::deobfuscate::deobfuscate_script(&content);
                            found.extend(crate::analyzer::sig_db::check_text_iocs_local(
                                &display_path,
                                &shadow,
                            ));
                            if fname.ends_with(".desktop") {
                                found.extend(scan_desktop_entry(&display_path, &content));
                            } else if fname.ends_with(".service") || fname.ends_with(".timer") {
                                found.extend(scan_systemd_unit(&display_path, &content));
                            }
                            if state.settings.yara_enabled {
                                found.extend(scan_bytes_with_yara(&display_path, content.as_bytes()));
                                if shadow != content {
                                    for f in scan_bytes_with_yara(&display_path, shadow.as_bytes()) {
                                        let already_seen = found.iter().any(|existing| {
                                            existing.rule_id == f.rule_id && existing.file == f.file
                                        });
                                        if !already_seen {
                                            found.push(f);
                                        }
                                    }
                                }
                            }
                            state.findings.extend(found);
                        }
                    } else if size <= 1024 * 1024 {
                        // 5. Catch-all for passive docs/data and small unknown files (<= 1 MiB): EICAR + YARA
                        let mut bytes = Vec::with_capacity(size as usize);
                        bytes.extend_from_slice(head);
                        if file.read_to_end(&mut bytes).is_ok() {
                            if !had_exact_sig {
                                if let Some(eicar) =
                                    crate::analyzer::sig_db::check_eicar_bytes(&display_path, &bytes)
                                {
                                    state.findings.push(eicar);
                                }
                            }
                            if state.settings.yara_enabled && !is_passive_doc {
                                state
                                    .findings
                                    .extend(scan_bytes_with_yara(&display_path, &bytes));
                            }
                        }
                    }
                }
            }
        }
    }

    // Store result in persistent SHA-256 scan cache for archives & large binaries (skipped if cancelled mid-scan)
    if cache_eligible && !served_from_cache && !had_exact_sig && !state.is_cancelled() {
        if let Some(ref hash) = file_sha256 {
            state.scan_cache.insert(
                &state.scan_mode_key,
                hash,
                &display_path,
                &state.findings[start_idx..],
            );
        }
    }

    // Apply Official Arch/CachyOS Signed Package False-Positive Shield lazily when heuristic hits occur
    if state.settings.official_pkg_fp_shield && state.findings.len() > start_idx {
        let is_official = state.is_official_signed_pacman_file(path);
        if is_official {
            let file_hits: Vec<Finding> = state.findings.drain(start_idx..).collect();
            let filtered = apply_official_package_fp_shield(file_hits, true);
            state.findings.extend(filtered);
        }
    }
}

fn is_yara_rule_name(fname: &str) -> bool {
    let lower = fname.to_ascii_lowercase();
    matches!(
        Path::new(&lower).extension().and_then(|e| e.to_str()),
        Some("yar" | "yara")
    )
}

fn is_passive_doc_or_data_name(fname: &str) -> bool {
    let lower = fname.to_ascii_lowercase();
    matches!(
        Path::new(&lower).extension().and_then(|e| e.to_str()),
        Some(
            "md" | "markdown"
                | "rst"
                | "adoc"
                | "tex"
                | "html"
                | "htm"
                | "css"
                | "scss"
                | "svg"
                | "xml"
                | "json"
                | "yaml"
                | "yml"
                | "toml"
                | "lock"
                | "csv"
                | "tsv"
                | "log"
                | "ini"
                | "cfg"
                | "map"
        )
    )
}

fn is_non_script_media_name(fname: &str) -> bool {
    let lower = fname.to_ascii_lowercase();
    matches!(
        Path::new(&lower).extension().and_then(|e| e.to_str()),
        Some(
            "jpg"
                | "jpeg"
                | "png"
                | "gif"
                | "webp"
                | "bmp"
                | "ico"
                | "mp3"
                | "mp4"
                | "mkv"
                | "avi"
                | "flac"
                | "ogg"
                | "wav"
                | "webm"
                | "woff"
                | "woff2"
                | "ttf"
                | "otf"
                | "pdf"
                | "doc"
                | "docx"
                | "xls"
                | "xlsx"
                | "ppt"
                | "pptx"
                | "odt"
                | "iso"
                | "img"
                | "qcow2"
                | "sqlite"
                | "db"
        )
    )
}

fn is_binary_payload_name(fname: &str) -> bool {
    let lower = fname.to_ascii_lowercase();
    matches!(
        Path::new(&lower).extension().and_then(|e| e.to_str()),
        Some("exe" | "dll" | "scr" | "msi" | "com" | "ko" | "so")
    )
}

/// Flags executable masquerading: a file with a passive document/media extension (`.pdf`, `.jpg`,
/// `.png`, `.docx`, `.mp4`, etc.) whose actual header is an ELF binary, Windows PE, or `#!` script.
fn detect_file_masquerading(
    filepath: &str,
    fname: &str,
    is_elf: bool,
    is_pe: bool,
    has_shebang: bool,
) -> Option<Finding> {
    if !(is_elf || is_pe || has_shebang) {
        return None;
    }
    let lower = fname.to_ascii_lowercase();
    let ext = Path::new(&lower).extension().and_then(|e| e.to_str())?;
    let passive_ext = matches!(
        ext,
        "pdf"
            | "jpg"
            | "jpeg"
            | "png"
            | "gif"
            | "webp"
            | "bmp"
            | "mp3"
            | "mp4"
            | "mkv"
            | "avi"
            | "doc"
            | "docx"
            | "xls"
            | "xlsx"
            | "ppt"
            | "pptx"
            | "odt"
    );
    if !passive_ext {
        return None;
    }
    let real_kind = if is_elf {
        "Linux ELF çalıştırılabilir dosyası"
    } else if is_pe {
        "Windows PE (MZ) çalıştırılabilir dosyası"
    } else {
        "Kabuk / betik çalıştırılabilir dosyası (#!)"
    };
    Some(Finding {
        rule_id: "AV007".to_string(),
        severity: Severity::Critical,
        category: Category::Obfuscation,
        title_tr: format!("Uzantı sahteciliği (Masquerading): '.{ext}' kılığında çalıştırılabilir dosya"),
        title_en: format!("Executable masquerading as a '.{ext}' file"),
        explanation_tr: format!(
            "Dosya '.{ext}' (belge/medya) uzantısı taşıyor ancak içeriği gerçekte bir {real_kind}. Zararlı yazılımlar kullanıcıyı kandırmak için bu tekniği kullanır."
        ),
        explanation_en: format!(
            "File claims to be a '.{ext}' document/media file but its magic header reveals an executable payload."
        ),
        file: Some(filepath.to_string()),
        line: None,
        snippet: Some(format!("{fname} -> {real_kind}")),
        points: 65,
    })
}

fn scan_desktop_entry(filepath: &str, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if let Some(exec_cmd) = trimmed.strip_prefix("Exec=") {
            let lower = exec_cmd.to_ascii_lowercase();
            if lower.contains("/tmp/")
                || lower.contains("/dev/shm/")
                || lower.contains("/var/tmp/")
                || lower.contains("curl ")
                || lower.contains("wget ")
                || lower.contains("base64")
                || lower.contains("bash -c")
                || lower.contains("sh -c")
                || lower.contains("python -c")
                || lower.contains("python3 -c")
                || lower.contains("perl -e")
                || lower.contains("eval ")
            {
                findings.push(Finding {
                    rule_id: "AV002".to_string(),
                    severity: Severity::High,
                    category: Category::Persistence,
                    title_tr: "Masaüstü kısayolunda (.desktop) şüpheli çalıştırma komutu".to_string(),
                    title_en: "Suspicious Exec command inside .desktop launcher".to_string(),
                    explanation_tr: "Bu uygulama kısayolu geçici bir klasörden (/tmp, /dev/shm) veya kabuk/indirme komutuyla program başlatmaya çalışıyor.".to_string(),
                    explanation_en: "Desktop shortcut executes a payload from /tmp or invokes inline shell/network/base64 commands.".to_string(),
                    file: Some(filepath.to_string()),
                    line: Some(idx + 1),
                    snippet: Some(truncate_snippet(trimmed)),
                    points: 45,
                });
            }
        }
    }
    findings
}

fn scan_systemd_unit(filepath: &str, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        let exec_val = trimmed
            .strip_prefix("ExecStart=")
            .or_else(|| trimmed.strip_prefix("ExecStartPre="))
            .or_else(|| trimmed.strip_prefix("ExecStartPost="));
        if let Some(cmd) = exec_val {
            let lower = cmd.to_ascii_lowercase();
            if lower.contains("/tmp/")
                || lower.contains("/dev/shm/")
                || lower.contains("/var/tmp/")
                || lower.contains("curl ")
                || lower.contains("wget ")
                || lower.contains("base64")
                || (lower.contains("bash -c") && (lower.contains("http") || lower.contains("/dev/tcp")))
            {
                findings.push(Finding {
                    rule_id: "AV008".to_string(),
                    severity: Severity::Critical,
                    category: Category::Persistence,
                    title_tr: "Systemd servis dosyasında (.service) şüpheli kalıcı komut".to_string(),
                    title_en: "Suspicious ExecStart persistence command in systemd unit".to_string(),
                    explanation_tr: "Bu systemd servisi geçici dizinlerden (/tmp, /dev/shm) veya ağ/base64 komutuyla arka planda gizlice kod çalıştıracak şekilde yapılandırılmış.".to_string(),
                    explanation_en: "Systemd unit executes a payload from temp directories or invokes network/base64 commands persistently.".to_string(),
                    file: Some(filepath.to_string()),
                    line: Some(idx + 1),
                    snippet: Some(truncate_snippet(trimmed)),
                    points: 55,
                });
            }
        }
    }
    findings
}

fn scan_elf_standalone(state: &mut ScanState, filepath: &str, bytes: &[u8]) {
    let contains = |needle: &[u8]| !needle.is_empty() && memchr::memmem::find(bytes, needle).is_some();

    if contains(b"/etc/ld.so.preload")
        && !crate::analyzer::elf_deep::is_legitimate_preload_inspector(filepath, bytes)
    {
        state.findings.push(Finding {
            rule_id: "AV003".to_string(),
            severity: Severity::Critical,
            category: Category::PrivilegeEscalation,
            title_tr: "Program dosyasında rootkit (/etc/ld.so.preload) izi bulundu".to_string(),
            title_en: "Rootkit (/etc/ld.so.preload) reference inside ELF binary".to_string(),
            explanation_tr: "Çalıştırılabilir dosya sistem kütüphanelerini ele geçirmeye yönelik izler içeriyor.".to_string(),
            explanation_en: "Executable references /etc/ld.so.preload library hijacking.".to_string(),
            file: Some(filepath.to_string()),
            line: None,
            snippet: None,
            points: 60,
        });
    }

    let is_packaged_large_binary = bytes.len() >= 4 * 1024 * 1024
        && (filepath.starts_with("/opt/")
            || filepath.starts_with("/usr/lib/")
            || filepath.starts_with("/usr/share/")
            || filepath.starts_with("/usr/bin/"));
    let is_giant_ide_runtime = bytes.len() > 20 * 1024 * 1024
        && (contains(b"Electron")
            || contains(b"Chromium")
            || contains(b"V8 ")
            || contains(b"OpenJDK"));
    let has_mining_ctx = contains(b"stratum")
        || contains(b"randomx")
        || contains(b"cryptonight")
        || contains(b"donate-level")
        || contains(b"hashrate");
    if contains(b"stratum+tcp://")
        || (contains(b"xmrig")
            && ((!is_giant_ide_runtime && !is_packaged_large_binary) || has_mining_ctx))
    {
        state.findings.push(Finding {
            rule_id: "AV004".to_string(),
            severity: Severity::Critical,
            category: Category::Obfuscation,
            title_tr: "Gizli kripto para madencisi (Cryptominer) tespit edildi".to_string(),
            title_en: "Cryptominer binary indicator detected".to_string(),
            explanation_tr: "Bu çalıştırılabilir dosya işlemci/ekran kartı kaynaklarınızı gizlice kripto madenciliği için kullanabilir.".to_string(),
            explanation_en: "Executable contains cryptocurrency mining pool/miner indicators.".to_string(),
            file: Some(filepath.to_string()),
            line: None,
            snippet: None,
            points: 65,
        });
    }

    if contains(b"Login Data") && contains(b"Local State") && contains(b"Google/Chrome") {
        state.findings.push(Finding {
            rule_id: "AV005".to_string(),
            severity: Severity::High,
            category: Category::CredentialTheft,
            title_tr: "Tarayıcı şifre hırsızı (Infostealer) belirtisi".to_string(),
            title_en: "Browser credential stealer (Infostealer) indicator".to_string(),
            explanation_tr: "Dosya tarayıcılardaki kayıtlı şifre ve çerez veritabanlarını hedef alan yollar içeriyor.".to_string(),
            explanation_en: "Binary targets Chrome/Chromium saved passwords and master key files.".to_string(),
            file: Some(filepath.to_string()),
            line: None,
            snippet: None,
            points: 50,
        });
    }
}

fn is_scannable_text_name(fname: &str) -> bool {
    let lower = fname.to_ascii_lowercase();
    fname == "PKGBUILD"
        || fname == "crontab"
        || fname == "authorized_keys"
        || fname.starts_with(".bash")
        || fname.starts_with(".zsh")
        || matches!(
            fname,
            ".profile" | ".zprofile" | ".zshenv" | ".xinitrc" | ".xprofile" | "rc.local"
        )
        || matches!(
            Path::new(&lower).extension().and_then(|e| e.to_str()),
            Some(
                "sh" | "bash"
                    | "zsh"
                    | "fish"
                    | "csh"
                    | "ksh"
                    | "install"
                    | "py"
                    | "pyw"
                    | "pl"
                    | "pm"
                    | "rb"
                    | "php"
                    | "phtml"
                    | "lua"
                    | "js"
                    | "mjs"
                    | "cjs"
                    | "ts"
                    | "tsx"
                    | "jsx"
                    | "ps1"
                    | "psm1"
                    | "bat"
                    | "cmd"
                    | "vbs"
                    | "hta"
                    | "awk"
                    | "sed"
                    | "desktop"
                    | "service"
                    | "timer"
                    | "socket"
                    | "rules"
                    | "conf"
                    | "cfg"
                    | "ini"
                    | "env"
                    | "txt"
                    | "run"
            )
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_scan_targets_cover_home_and_system_dirs() {
        let targets = full_scan_targets();
        let display: Vec<String> = targets.iter().map(|p| p.display().to_string()).collect();
        if let Ok(home) = env::var("HOME") {
            if !home.trim().is_empty() {
                assert_eq!(display.first().map(String::as_str), Some(home.as_str()));
            }
        }
        for expected in ["/usr/local", "/etc", "/var", "/opt", "/srv", "/usr"] {
            assert!(
                display.iter().any(|d| d == expected),
                "missing {expected}: {display:?}"
            );
        }
        let etc_pos = display.iter().position(|d| d == "/etc").unwrap();
        let usr_pos = display.iter().position(|d| d == "/usr").unwrap();
        assert!(
            etc_pos < usr_pos,
            "/etc must be scanned before /usr: {display:?}"
        );
    }

    #[test]
    fn dev_shm_is_scannable_while_dev_pseudo_fs_is_excluded() {
        let cancel = Arc::new(AtomicBool::new(false));
        let state = ScanState::new(AppSettings::default(), "test".to_string(), 100, cancel, |_| {});
        assert!(state.is_excluded(Path::new("/proc/1/status")));
        assert!(state.is_excluded(Path::new("/dev/mem")));
        assert!(!state.is_excluded(Path::new("/dev/shm")));
        assert!(!state.is_excluded(Path::new("/dev/shm/payload.sh")));
        assert!(!state.is_excluded(Path::new(
            "/home/user/Downloads/aurshield/payload.sh"
        )));
        assert!(state.is_excluded(Path::new("/usr/bin/aurshield")));
    }
}
