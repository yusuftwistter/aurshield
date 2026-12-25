use crate::analyzer::scan_local_path;
use crate::model::{Language, Severity};
use crate::report::terminal::print_report;
use colored::*;
use std::env;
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

    let search_dirs = default_cache_dirs();
    let mut blocked = false;

    for pkg in &targets {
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

fn default_cache_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(sudo_user) = env::var("SUDO_USER") {
        let user_home = PathBuf::from("/home").join(sudo_user);
        dirs.push(user_home.join(".cache/paru/clone"));
        dirs.push(user_home.join(".cache/yay"));
    }
    if let Ok(home) = env::var("HOME") {
        let home_path = PathBuf::from(home);
        dirs.push(home_path.join(".cache/paru/clone"));
        dirs.push(home_path.join(".cache/yay"));
    }
    dirs.push(PathBuf::from("/var/cache/pacman/pkg"));
    dirs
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
