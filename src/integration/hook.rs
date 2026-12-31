use crate::analyzer::scan_local_path;
use crate::model::{Language, Severity};
use crate::report::terminal::print_report;
use colored::*;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, BufRead};
use std::path::{Path, PathBuf};
use std::process::Command;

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

/// Parses `LC_ALL=C pacman -Si` output and returns a map of `pkg_name -> (repo, version)` ONLY for
/// packages whose highest-priority sync repository is a known signed official Arch/distro repo
/// (Arch `core`/`extra`/`multilib`, CachyOS `cachyos*`, EndeavourOS, Garuda, Artix, SteamOS)
/// and does not disable `SigLevel` (`Never`/`TrustAll`) in `/etc/pacman.conf`.
pub fn parse_pacman_si_official_repos(
    output: &str,
    disabled_sig_repos: &HashSet<String>,
) -> HashMap<String, (String, String)> {
    let mut result = HashMap::new();
    let mut first_seen = HashSet::new();

    let flush_block = |repo: &mut Option<String>,
                       name: &mut Option<String>,
                       version: &mut Option<String>,
                       first_seen: &mut HashSet<String>,
                       result: &mut HashMap<String, (String, String)>| {
        if let (Some(r), Some(n), Some(v)) = (repo.take(), name.take(), version.take()) {
            // Respect `/etc/pacman.conf` repo priority: only the first matching sync block counts.
            if first_seen.insert(n.clone()) {
                let lower_repo = r.to_ascii_lowercase();
                if crate::integration::stores::is_official_repo(&r)
                    && !disabled_sig_repos.contains(&lower_repo)
                {
                    result.insert(n, (r, v));
                }
            }
        } else {
            *repo = None;
            *name = None;
            *version = None;
        }
    };

    let mut cur_repo: Option<String> = None;
    let mut cur_name: Option<String> = None;
    let mut cur_version: Option<String> = None;

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            flush_block(
                &mut cur_repo,
                &mut cur_name,
                &mut cur_version,
                &mut first_seen,
                &mut result,
            );
            continue;
        }
        if let Some((key, val)) = line.split_once(':') {
            let k = key.trim();
            let v = val.trim();
            if v.is_empty() {
                continue;
            }
            match k {
                "Repository" => {
                    if cur_repo.is_some() {
                        flush_block(
                            &mut cur_repo,
                            &mut cur_name,
                            &mut cur_version,
                            &mut first_seen,
                            &mut result,
                        );
                    }
                    cur_repo = Some(v.to_string());
                }
                "Name" => cur_name = Some(v.to_string()),
                "Version" => cur_version = Some(v.to_string()),
                _ => {}
            }
        }
    }
    flush_block(
        &mut cur_repo,
        &mut cur_name,
        &mut cur_version,
        &mut first_seen,
        &mut result,
    );

    result
}

/// Batch-queries read-only `pacman -Si` (does not require `/var/lib/pacman/db.lck`) to identify
/// targets served by cryptographically signed official Arch/CachyOS/distro repositories.
fn query_official_sync_repos(targets: &[String]) -> HashMap<String, (String, String)> {
    let disabled_sig_repos = crate::integration::stores::load_repos_with_disabled_signatures();
    let mut combined = HashMap::new();

    for chunk in targets.chunks(128) {
        let Ok(out) = Command::new("pacman")
            .env("LC_ALL", "C")
            .arg("-Si")
            .arg("--")
            .args(chunk)
            .output()
        else {
            break;
        };
        let stdout = String::from_utf8_lossy(&out.stdout);
        for (pkg, info) in parse_pacman_si_official_repos(&stdout, &disabled_sig_repos) {
            combined.entry(pkg).or_insert(info);
        }
    }

    combined
}

fn has_exact_official_cached_pkg(pacman_cache_dir: &Path, pkg: &str, version: &str) -> bool {
    let expected_prefix = format!("{pkg}-{version}-");
    let Ok(entries) = fs::read_dir(pacman_cache_dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with(&expected_prefix)
            && (name.ends_with(".pkg.tar.zst")
                || name.ends_with(".pkg.tar.xz")
                || name.ends_with(".pkg.tar.gz"))
        {
            return true;
        }
    }
    false
}

/// Returns `true` when `pkg` should be skipped by the pacman PreTransaction hook because it is
/// coming from a verified official Arch/CachyOS/distro repository (not AUR, not a 3rd-party repo,
/// and not a forged/different-version local `pacman -U` or AUR build override).
pub fn should_skip_official_repo_package(
    pkg: &str,
    official_repos: &HashMap<String, (String, String)>,
    pacman_cache_dir: &Path,
    candidate: Option<&Path>,
) -> bool {
    let Some((_repo, official_version)) = official_repos.get(pkg) else {
        return false;
    };

    // If pacman downloaded the exact official repo archive into `/var/cache/pacman/pkg/`,
    // pacman itself already verified its PGP signature against the official distro keyring.
    if has_exact_official_cached_pkg(pacman_cache_dir, pkg, official_version) {
        return true;
    }

    match candidate {
        None => true,
        Some(path) => {
            if path.starts_with(pacman_cache_dir) {
                let expected_prefix = format!("{pkg}-{official_version}-");
                path.file_name()
                    .and_then(|n| n.to_str())
                    .map(|name| name.starts_with(&expected_prefix))
                    .unwrap_or(false)
            } else {
                // Candidate is a local AUR build dir without matching official cache archive -> scan it!
                false
            }
        }
    }
}

/// Runs inside a pacman PreTransaction ALPM hook (`NeedsTargets` passes package names via stdin).
/// Skips cryptographically signed official Arch/CachyOS/distro repo packages and inspects AUR,
/// 3rd-party community repos, and local `.pkg.tar.zst` / paru / yay artifacts.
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
    let official_repos = query_official_sync_repos(&targets);
    let pacman_cache_dir = Path::new("/var/cache/pacman/pkg");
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
        let candidate = find_cached_artifact(pkg, &search_dirs);
        if should_skip_official_repo_package(
            pkg,
            &official_repos,
            pacman_cache_dir,
            candidate.as_deref(),
        ) {
            continue;
        }
        if let Some(candidate) = candidate {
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
