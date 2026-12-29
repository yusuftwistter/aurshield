use crate::analyzer::scan_local_path;
use crate::model::{Language, Severity};
use crate::report::terminal::print_report;
use colored::*;
use std::fs;
use std::io::{self, BufRead};
use std::path::{Path, PathBuf};

pub const PACMAN_HOOK_TEMPLATE: &str = r#"[Trigger]
Operation = Install
Operation = Upgrade
Type = Package
Target = *

[Action]
Description = AurShield güvenlik kontrolü çalıştırılıyor...
When = PreTransaction
Exec = /usr/local/bin/aurshield hook check --fail-on high
AbortOnFail
NeedsTargets
"#;

/// Returns `true` when `pkg` is one of AurShield's own official Arch/AUR package names.
/// Used to prevent AurShield's PreTransaction hook and reputation audit from self-blocking its own upgrades.
pub fn is_aurshield_self_package(pkg: &str) -> bool {
    matches!(
        pkg.trim().to_ascii_lowercase().as_str(),
        "aurshield"
            | "aurshield-bin"
            | "aurshield-git"
            | "aurshield-gui"
            | "aurshield-gui-git"
            | "aurshield-debug"
            | "aurshield-git-debug"
    )
}

/// Runs inside a pacman PreTransaction ALPM hook (`NeedsTargets` passes package names via stdin).
/// Inspects cached `.pkg.tar.zst` archives or local paru/yay build directories for those packages.
pub fn run_pacman_hook_check(threshold: Severity, lang: Language) -> i32 {
    let stdin = io::stdin();
    let targets: Vec<String> = stdin
        .lock()
        .lines()
        .map_while(Result::ok)
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();

    if targets.is_empty() {
        return 0;
    }

    if crate::integration::pause::is_pause_active_for_hook() {
        eprintln!(
            "{} Koruma duraklatıldı; kurulum güvenlik kontrolü atlandı. Sürdürmek için: aurshield pause --resume",
            "[AURSHIELD HOOK]".yellow().bold()
        );
        return 0;
    }

    let settings = crate::settings::AppSettings::load_for_hook();
    let search_dirs = crate::integration::stores::all_store_cache_dirs();
    let mut blocked = false;

    for pkg in &targets {
        if is_aurshield_self_package(pkg) {
            eprintln!(
                "{} '{}' AurShield'in kendi paketi — kendini engelleme (self-detection) atlandı.",
                "[AURSHIELD HOOK]".green().bold(),
                pkg
            );
            continue;
        }
        if settings.is_package_trusted(pkg) {
            continue;
        }
        if let Some(candidate) = find_cached_artifact(pkg, &search_dirs) {
            match scan_local_path(&candidate) {
                Ok(report) => {
                    if report.verdict.meets_threshold(threshold) {
                        print_report(&report, lang);
                        eprintln!(
                            "{} '{}' güvenlik eşiği ({}) nedeniyle engellendi!",
                            "[AURSHIELD HOOK]".on_red().white().bold(),
                            pkg,
                            threshold.label(lang)
                        );
                        if settings.notifications_enabled {
                            crate::integration::notify::send_desktop_notification(
                                "AurShield — Kurulum Engellendi",
                                &format!(
                                    "'{}' yüksek güvenlik riski ({}/100) nedeniyle durduruldu.",
                                    pkg, report.score
                                ),
                                true,
                            );
                        }
                        blocked = true;
                    }
                }
                Err(e) => {
                    eprintln!(
                        "{} '{}' taranırken uyarı: {e}",
                        "[AURSHIELD HOOK]".yellow(),
                        pkg
                    );
                }
            }
        }
    }

    if blocked {
        1
    } else {
        0
    }
}

/// Resolves the actual installed `aurshield` binary path so pacman hooks work identically whether
/// installed via Arch package/AUR (`/usr/bin/aurshield`) or tarball `install.sh` (`/usr/local/bin/aurshield`).
pub fn resolve_aurshield_binary_path() -> String {
    for candidate in ["/usr/bin/aurshield", "/usr/local/bin/aurshield"] {
        if Path::new(candidate).is_file() {
            return candidate.to_string();
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        let exe_str = exe.display().to_string();
        // Never write ephemeral AppImage FUSE mount paths into /etc/pacman.d/hooks!
        if !exe_str.starts_with("/tmp/.mount_") {
            if let Some(name) = exe.file_name().and_then(|n| n.to_str()) {
                if name == "aurshield" {
                    return exe_str;
                }
            }
            // If invoked from `aurshield-gui`, check sibling `aurshield` binary
            if let Some(sibling) = exe.parent().map(|d| d.join("aurshield")) {
                if sibling.is_file() {
                    return sibling.display().to_string();
                }
            }
        }
    }
    "/usr/bin/aurshield".to_string()
}

pub fn build_hook_content_with_bin(exec_bin: &str, fail_on: &str) -> String {
    let level = match fail_on {
        "low" | "medium" | "high" | "critical" => fail_on,
        _ => "high",
    };
    format!(
        "[Trigger]\nOperation = Install\nOperation = Upgrade\nType = Package\nTarget = *\n\n[Action]\nDescription = AurShield güvenlik kontrolü çalıştırılıyor...\nWhen = PreTransaction\nExec = {exec_bin} hook check --fail-on {level}\nAbortOnFail\nNeedsTargets\n"
    )
}

pub fn build_hook_content(fail_on: &str) -> String {
    let bin = resolve_aurshield_binary_path();
    build_hook_content_with_bin(&bin, fail_on)
}

/// Installs `/etc/pacman.d/hooks/00-aurshield.hook` graphically via Polkit (`pkexec`) so normal users need no terminal.
pub fn install_hook_with_pkexec(fail_on: &str) -> Result<String, String> {
    let bin = resolve_aurshield_binary_path();
    if !Path::new(&bin).is_file() {
        return Err(
            "Sistemde kalıcı kurulu `aurshield` ikilisi bulunamadı (/usr/bin/aurshield veya /usr/local/bin/aurshield). Pacman kancasını etkinleştirmek için lütfen AppImage yerine .pkg.tar.zst, AUR veya install.sh ile kurulum yapın."
                .to_string(),
        );
    }
    let content = build_hook_content_with_bin(&bin, fail_on);
    let tmp = tempfile::NamedTempFile::new()
        .map_err(|e| format!("Geçici dosya oluşturulamadı: {e}"))?;
    fs::write(tmp.path(), content).map_err(|e| format!("Hook dosyası yazılamadı: {e}"))?;

    let status = std::process::Command::new("pkexec")
        .args([
            "install",
            "-Dm644",
            tmp.path().to_str().unwrap_or(""),
            "/etc/pacman.d/hooks/00-aurshield.hook",
        ])
        .status()
        .map_err(|e| {
            format!(
                "pkexec başlatılamadı ({e}). Terminalde çalıştırabilirsiniz: sudo mkdir -p /etc/pacman.d/hooks && aurshield hook generate | sudo tee /etc/pacman.d/hooks/00-aurshield.hook"
            )
        })?;

    if status.success() {
        Ok("Pacman Kurulum Kalkanı başarıyla etkinleştirildi!".to_string())
    } else {
        Err("Yetkilendirme iptal edildi veya başarısız oldu.".to_string())
    }
}

/// Removes `/etc/pacman.d/hooks/00-aurshield.hook` via Polkit (`pkexec`).
pub fn uninstall_hook_with_pkexec() -> Result<String, String> {
    let status = std::process::Command::new("pkexec")
        .args(["rm", "-f", "/etc/pacman.d/hooks/00-aurshield.hook"])
        .status()
        .map_err(|e| format!("pkexec başlatılamadı: {e}"))?;

    if status.success() {
        Ok("Pacman Kurulum Kalkanı kaldırıldı.".to_string())
    } else {
        Err("Yetkilendirme iptal edildi veya başarısız oldu.".to_string())
    }
}

fn find_cached_artifact(pkg: &str, dirs: &[PathBuf]) -> Option<PathBuf> {
    for base in dirs {
        if !base.exists() {
            continue;
        }
        // 1. Check paru/yay clone directory (e.g. ~/.cache/paru/clone/<pkg>)
        let pkg_dir = base.join(pkg);
        if pkg_dir.is_dir() {
            // Prefer built .pkg.tar.zst inside clone dir if present, else scan directory (PKGBUILD + .install)
            if let Some(archive) = find_newest_archive_in(&pkg_dir, pkg) {
                return Some(archive);
            }
            if pkg_dir.join("PKGBUILD").is_file() {
                return Some(pkg_dir);
            }
        }
        // 2. Check pacman cache directory (/var/cache/pacman/pkg/<pkg>-*.pkg.tar.zst)
        if let Some(archive) = find_newest_archive_in(base, pkg) {
            return Some(archive);
        }
    }
    None
}

fn find_newest_archive_in(dir: &Path, pkg: &str) -> Option<PathBuf> {
    let prefix = format!("{pkg}-");
    let mut matches: Vec<(std::time::SystemTime, PathBuf)> = Vec::new();

    for entry in fs::read_dir(dir).ok()?.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with(&prefix) && name.ends_with(".pkg.tar.zst") {
            let mtime = entry
                .metadata()
                .and_then(|m| m.modified())
                .unwrap_or(std::time::UNIX_EPOCH);
            matches.push((mtime, path));
        }
    }

    matches.sort_by(|a, b| b.0.cmp(&a.0));
    matches.into_iter().next().map(|(_, p)| p)
}
