use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Known Arch Linux & Arch-based GUI app stores and AUR helpers.
const KNOWN_STORES: &[(&str, &str)] = &[
    ("paru", "paru"),
    ("yay", "yay"),
    ("pamac-manager", "Pamac"),
    ("pamac", "Pamac CLI"),
    ("octopi", "Octopi"),
    ("bauh", "Bauh"),
    ("pacseek", "Pacseek"),
    ("pikaur", "Pikaur"),
    ("trizen", "Trizen"),
    ("aura", "Aura"),
    ("eos-update", "EndeavourOS"),
    ("garuda-gamer", "Garuda"),
    ("cachyos-pi", "CachyOS Package Installer"),
    ("cachyos-packageinstaller", "CachyOS Package Installer"),
];

/// Standard official Arch Linux & major Arch-based distro repositories (not flagged as unknown 3rd-party repos).
const OFFICIAL_REPOS: &[&str] = &[
    // Official Arch Linux
    "core",
    "extra",
    "multilib",
    "core-testing",
    "extra-testing",
    "multilib-testing",
    // EndeavourOS
    "endeavouros",
    // Manjaro
    "community",
    // Garuda Linux
    "garuda",
    // Artix Linux
    "system",
    "world",
    "galaxy",
    "lib32",
    "omniverse",
    // CachyOS
    "cachyos",
    "cachyos-core",
    "cachyos-extra",
    "cachyos-v3",
    "cachyos-core-v3",
    "cachyos-extra-v3",
    "cachyos-v4",
    "cachyos-core-v4",
    "cachyos-extra-v4",
    "cachyos-znver4",
    "cachyos-core-znver4",
    "cachyos-extra-znver4",
    "cachyos-testing",
    "cachyos-testing-v3",
    "cachyos-testing-v4",
    "cachyos-testing-znver4",
    // SteamOS (Arch-based)
    "jupiter-main",
    "holo-main",
    "jupiter-rel",
    "holo-rel",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThirdPartyRepo {
    pub name: String,
    pub sig_level: Option<String>,
    pub signature_disabled: bool,
}

/// Detects installed Arch Linux & Arch-based app stores and AUR helpers on the current system.
pub fn detect_installed_stores() -> Vec<String> {
    let mut found = Vec::new();
    for &(bin, display) in KNOWN_STORES {
        let exists = Command::new("which")
            .arg(bin)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if exists && !found.iter().any(|x| x == display) {
            found.push(display.to_string());
        }
    }
    found
}

/// Returns all known cache and build directories used by Arch Linux app stores and AUR helpers:
/// paru, yay, Pamac, Octopi, Bauh, Pikaur, Trizen, Aura, Pacseek, and pacman.
pub fn all_store_cache_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut users = Vec::new();

    if let Ok(sudo_user) = env::var("SUDO_USER") {
        if !sudo_user.trim().is_empty() {
            users.push((sudo_user.clone(), PathBuf::from("/home").join(&sudo_user)));
        }
    }
    if let Ok(home) = env::var("HOME") {
        let user = env::var("USER").unwrap_or_else(|_| {
            Path::new(&home)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("user")
                .to_string()
        });
        let home_path = PathBuf::from(home);
        if !users.iter().any(|(_, p)| p == &home_path) {
            users.push((user, home_path));
        }
    }

    for (user, home_path) in &users {
        // paru & yay
        dirs.push(home_path.join(".cache/paru/clone"));
        dirs.push(home_path.join(".cache/yay"));
        // Pamac build & cache dirs
        dirs.push(PathBuf::from(format!("/var/tmp/pamac-build-{user}")));
        dirs.push(PathBuf::from(format!("/tmp/pamac-build-{user}")));
        dirs.push(home_path.join(".cache/pamac"));
        // Octopi & yaourt-compat temp dirs
        dirs.push(home_path.join(".cache/octopi"));
        dirs.push(PathBuf::from(format!("/tmp/yaourt-tmp-{user}")));
        dirs.push(PathBuf::from(format!("/tmp/octopi-{user}")));
        // Bauh
        dirs.push(home_path.join(".cache/bauh"));
        dirs.push(PathBuf::from(format!("/tmp/bauh-{user}")));
        // Pikaur
        dirs.push(home_path.join(".cache/pikaur/build"));
        dirs.push(home_path.join(".cache/pikaur/pkg"));
        // Trizen
        dirs.push(PathBuf::from(format!("/tmp/trizen-{user}")));
        // Aura
        dirs.push(home_path.join(".cache/aura"));
    }

    // Shared system store caches (Pamac global, Pikaur global, Aura global, pacman / Chaotic-AUR / CachyOS)
    dirs.push(PathBuf::from("/var/tmp/pamac-build"));
    dirs.push(PathBuf::from("/var/cache/pikaur"));
    dirs.push(PathBuf::from("/var/cache/aura"));
    dirs.push(PathBuf::from("/var/cache/pacman/pkg"));

    dirs
}

/// Parses `/etc/pacman.conf` content and extracts non-official 3rd-party community repos (e.g., chaotic-aur, archlinuxcn).
pub fn parse_third_party_repos(pacman_conf: &str) -> Vec<ThirdPartyRepo> {
    let mut repos = Vec::new();
    let mut current_repo: Option<ThirdPartyRepo> = None;

    for raw_line in pacman_conf.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if let Some(repo) = current_repo.take() {
                if !is_official_repo(&repo.name) {
                    repos.push(repo);
                }
            }
            let name = line[1..line.len() - 1].trim().to_string();
            if !name.eq_ignore_ascii_case("options") && !name.is_empty() {
                current_repo = Some(ThirdPartyRepo {
                    name,
                    sig_level: None,
                    signature_disabled: false,
                });
            }
        } else if let Some(ref mut repo) = current_repo {
            if let Some((k, v)) = line.split_once('=') {
                if k.trim().eq_ignore_ascii_case("SigLevel") {
                    let val = v.trim().to_string();
                    let lower = val.to_ascii_lowercase();
                    repo.signature_disabled = lower.contains("never") || lower.contains("trustall");
                    repo.sig_level = Some(val);
                }
            }
        }
    }

    if let Some(repo) = current_repo {
        if !is_official_repo(&repo.name) {
            repos.push(repo);
        }
    }

    repos
}

pub fn load_third_party_repos() -> Vec<ThirdPartyRepo> {
    fs::read_to_string("/etc/pacman.conf")
        .map(|content| parse_third_party_repos(&content))
        .unwrap_or_default()
}

pub fn is_official_repo(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    OFFICIAL_REPOS.iter().any(|&r| r == lower)
}

/// Returns the set of lowercased repository names in `pacman.conf` where `SigLevel`
/// explicitly disables cryptographic signature checks (`Never` or `TrustAll`).
pub fn repos_with_disabled_signatures(pacman_conf: &str) -> std::collections::HashSet<String> {
    let mut disabled = std::collections::HashSet::new();
    let mut current_repo: Option<String> = None;

    for raw_line in pacman_conf.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let name = line[1..line.len() - 1].trim().to_ascii_lowercase();
            if name == "options" || name.is_empty() {
                current_repo = None;
            } else {
                current_repo = Some(name);
            }
        } else if let Some(ref repo) = current_repo {
            if let Some((k, v)) = line.split_once('=') {
                if k.trim().eq_ignore_ascii_case("SigLevel") {
                    let lower = v.trim().to_ascii_lowercase();
                    if lower.contains("never") || lower.contains("trustall") {
                        disabled.insert(repo.clone());
                    }
                }
            }
        }
    }

    disabled
}

pub fn load_repos_with_disabled_signatures() -> std::collections::HashSet<String> {
    fs::read_to_string("/etc/pacman.conf")
        .map(|content| repos_with_disabled_signatures(&content))
        .unwrap_or_default()
}
