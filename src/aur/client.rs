use crate::model::AurPackageInfo;
use reqwest::blocking::Client;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;
use tempfile::TempDir;
use thiserror::Error;

const AUR_RPC_BASE: &str = "https://aur.archlinux.org/rpc/v5/info";
const AUR_CGIT_PLAIN_BASE: &str = "https://aur.archlinux.org/cgit/aur.git/plain";
const AUR_GIT_BASE: &str = "https://aur.archlinux.org";

#[derive(Debug, Error)]
pub enum AurError {
    #[error("HTTP isteği başarısız oldu: {0}")]
    Http(#[from] reqwest::Error),
    #[error("AUR paketi bulunamadı: {0}")]
    NotFound(String),
    #[error("AUR dosyaları indirilemedi ({0}): {1}")]
    FetchFailed(String, String),
    #[error("Git komutu başarısız oldu: {0}")]
    GitFailed(String),
    #[error("G/Ç hatası: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Deserialize)]
struct AurRpcResponse {
    results: Vec<AurPackageInfo>,
}

#[derive(Debug, Clone)]
pub struct FetchedAurPackage {
    pub info: AurPackageInfo,
    pub files: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct AurHistoryDiff {
    pub info: AurPackageInfo,
    pub old_commit: String,
    pub new_commit: String,
    pub old_files: BTreeMap<String, String>,
    pub new_files: BTreeMap<String, String>,
}

pub struct AurClient {
    http: Client,
}

impl AurClient {
    pub fn new() -> Result<Self, AurError> {
        let http = Client::builder()
            .user_agent(concat!("aurshield/", env!("CARGO_PKG_VERSION")))
            .timeout(Duration::from_secs(20))
            .build()?;
        Ok(Self { http })
    }

    pub fn fetch_info(&self, package: &str) -> Result<AurPackageInfo, AurError> {
        let mut results = self.fetch_multi_info(&[package.to_string()])?;
        results
            .pop()
            .ok_or_else(|| AurError::NotFound(package.to_string()))
    }

    pub fn fetch_multi_info(&self, packages: &[String]) -> Result<Vec<AurPackageInfo>, AurError> {
        if packages.is_empty() {
            return Ok(Vec::new());
        }
        let params: Vec<(&str, &str)> = packages.iter().map(|p| ("arg[]", p.as_str())).collect();
        let resp = self
            .http
            .get(AUR_RPC_BASE)
            .query(&params)
            .send()?
            .error_for_status()?;
        let parsed: AurRpcResponse = resp.json()?;
        Ok(parsed.results)
    }

    /// Fetches AUR metadata, PKGBUILD, and any referenced `.install` files.
    pub fn fetch_package_files(&self, package: &str) -> Result<FetchedAurPackage, AurError> {
        let info = self.fetch_info(package)?;
        let pkgbase = &info.package_base;

        let mut files = BTreeMap::new();

        // Fast path via cgit plain endpoint
        let pkgbuild_url = format!("{AUR_CGIT_PLAIN_BASE}/PKGBUILD?h={pkgbase}");
        match self.fetch_text(&pkgbuild_url) {
            Ok(pkgbuild_content) => {
                let install_files = extract_install_filenames(&pkgbuild_content);
                files.insert("PKGBUILD".to_string(), pkgbuild_content);

                for install_file in install_files {
                    let clean = install_file.trim_start_matches("./");
                    if !clean.is_empty() && !clean.contains("..") {
                        let url = format!("{AUR_CGIT_PLAIN_BASE}/{clean}?h={pkgbase}");
                        if let Ok(content) = self.fetch_text(&url) {
                            files.insert(clean.to_string(), content);
                        }
                    }
                }
            }
            Err(_) => {
                // Fallback to shallow git clone
                let cloned = self.shallow_clone_files(pkgbase)?;
                files.extend(cloned);
            }
        }

        if !files.contains_key("PKGBUILD") {
            return Err(AurError::FetchFailed(
                pkgbase.to_string(),
                "PKGBUILD alınamadı".to_string(),
            ));
        }

        Ok(FetchedAurPackage { info, files })
    }

    /// Clones recent AUR git history (depth 2+) to compare HEAD~1 against HEAD.
    pub fn fetch_recent_diff(&self, package: &str) -> Result<AurHistoryDiff, AurError> {
        let info = self.fetch_info(package)?;
        let pkgbase = &info.package_base;
        let tmp = TempDir::new()?;
        let repo_dir = tmp.path().join(pkgbase);
        let url = format!("{AUR_GIT_BASE}/{pkgbase}.git");

        let status = Command::new("git")
            .args([
                "clone",
                "--depth=5",
                "--quiet",
                &url,
                repo_dir.to_str().unwrap_or("repo"),
            ])
            .status()
            .map_err(|e| AurError::GitFailed(e.to_string()))?;

        if !status.success() {
            return Err(AurError::GitFailed(format!(
                "git clone başarısız oldu: {url}"
            )));
        }

        let log_out = Command::new("git")
            .current_dir(&repo_dir)
            .args(["log", "-n", "2", "--format=%H"])
            .output()
            .map_err(|e| AurError::GitFailed(e.to_string()))?;

        let commits: Vec<String> = String::from_utf8_lossy(&log_out.stdout)
            .lines()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        if commits.len() < 2 {
            return Err(AurError::GitFailed(
                "Karşılaştırma için en az 2 commit gerekli (paket henüz tek sürümlü)".to_string(),
            ));
        }

        let new_commit = commits[0].clone();
        let old_commit = commits[1].clone();

        let new_files = read_commit_files(&repo_dir, &new_commit)?;
        let old_files = read_commit_files(&repo_dir, &old_commit)?;

        Ok(AurHistoryDiff {
            info,
            old_commit,
            new_commit,
            old_files,
            new_files,
        })
    }

    fn fetch_text(&self, url: &str) -> Result<String, AurError> {
        let resp = self.http.get(url).send()?;
        if !resp.status().is_success() {
            return Err(AurError::FetchFailed(
                url.to_string(),
                format!("HTTP {}", resp.status()),
            ));
        }
        Ok(resp.text()?)
    }

    fn shallow_clone_files(&self, pkgbase: &str) -> Result<BTreeMap<String, String>, AurError> {
        let tmp = TempDir::new()?;
        let repo_dir = tmp.path().join(pkgbase);
        let url = format!("{AUR_GIT_BASE}/{pkgbase}.git");

        let status = Command::new("git")
            .args([
                "clone",
                "--depth=1",
                "--quiet",
                &url,
                repo_dir.to_str().unwrap_or("repo"),
            ])
            .status()
            .map_err(|e| AurError::GitFailed(e.to_string()))?;

        if !status.success() {
            return Err(AurError::GitFailed(format!(
                "git clone başarısız oldu: {url}"
            )));
        }

        collect_scannable_files(&repo_dir)
    }
}

pub fn collect_scannable_files(dir: &Path) -> Result<BTreeMap<String, String>, AurError> {
    let mut files = BTreeMap::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if is_aur_scannable_filename(name) {
            if let Ok(content) = fs::read_to_string(&path) {
                files.insert(name.to_string(), content);
            }
        }
    }
    Ok(files)
}

/// File names that may contain executable build logic inside a local AUR package directory.
fn is_aur_scannable_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    name == "PKGBUILD"
        || lower.ends_with(".install")
        || lower.ends_with(".sh")
        || lower.ends_with(".bash")
        || lower.ends_with(".zsh")
        || lower.ends_with(".py")
        || lower.ends_with(".pl")
        || lower.ends_with(".js")
        || lower.ends_with(".desktop")
        || lower.ends_with(".service")
        || lower.ends_with(".timer")
}

fn read_commit_files(repo_dir: &Path, commit: &str) -> Result<BTreeMap<String, String>, AurError> {
    let ls = Command::new("git")
        .current_dir(repo_dir)
        .args(["ls-tree", "--name-only", commit])
        .output()
        .map_err(|e| AurError::GitFailed(e.to_string()))?;

    let mut files = BTreeMap::new();
    for name in String::from_utf8_lossy(&ls.stdout).lines() {
        let name = name.trim();
        if is_aur_scannable_filename(name) {
            let spec = format!("{commit}:{name}");
            let show = Command::new("git")
                .current_dir(repo_dir)
                .args(["show", &spec])
                .output()
                .map_err(|e| AurError::GitFailed(e.to_string()))?;
            if show.status.success() {
                files.insert(
                    name.to_string(),
                    String::from_utf8_lossy(&show.stdout).to_string(),
                );
            }
        }
    }
    Ok(files)
}

/// Extracts `install=...` references from a PKGBUILD, resolving simple `${pkgname}` substitutions.
pub fn extract_install_filenames(pkgbuild: &str) -> Vec<String> {
    let mut pkgname: Option<String> = None;
    let mut pkgbase: Option<String> = None;
    let mut installs = Vec::new();

    for raw_line in pkgbuild.lines() {
        let line = raw_line.trim();
        if line.starts_with('#') {
            continue;
        }
        if let Some(val) = line.strip_prefix("pkgname=") {
            let cleaned = strip_shell_quotes(val.split_whitespace().next().unwrap_or(""));
            if !cleaned.starts_with('(') && !cleaned.is_empty() {
                pkgname = Some(cleaned.to_string());
            }
        } else if let Some(val) = line.strip_prefix("pkgbase=") {
            let cleaned = strip_shell_quotes(val.split_whitespace().next().unwrap_or(""));
            if !cleaned.is_empty() {
                pkgbase = Some(cleaned.to_string());
            }
        } else if let Some(val) = line.strip_prefix("install=") {
            let token = val.split('#').next().unwrap_or("").trim();
            let cleaned = strip_shell_quotes(token).to_string();
            if !cleaned.is_empty() {
                installs.push(cleaned);
            }
        }
    }

    installs
        .into_iter()
        .map(|mut s| {
            if let Some(ref name) = pkgname {
                s = s.replace("$pkgname", name).replace("${pkgname}", name);
            }
            if let Some(ref base) = pkgbase {
                s = s.replace("$pkgbase", base).replace("${pkgbase}", base);
            }
            s
        })
        .collect()
}

fn strip_shell_quotes(s: &str) -> &str {
    s.trim()
        .trim_matches('"')
        .trim_matches('\'')
        .trim_matches(';')
}
