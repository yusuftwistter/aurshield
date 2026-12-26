use chrono::{DateTime, Duration, Utc};
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration as StdDuration;

const GITHUB_LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/yusuftwistter/aurshield/releases/latest";
const TRUSTED_RELEASE_PREFIX: &str =
    "https://github.com/yusuftwistter/aurshield/releases/download/";
const AUR_RPC_BASE: &str = "https://aur.archlinux.org/rpc/v5/info";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppUpdateInfo {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_url: String,
    pub release_notes: String,
    /// `"aur"` | `"pacman_github"` | `"appimage"` | `"tarball"`
    pub install_method: String,
    pub installed_pkg_name: Option<String>,
    pub aur_published: bool,
    pub pkg_zst_urls: Vec<String>,
    pub appimage_url: Option<String>,
    pub tarball_url: Option<String>,
    pub sha256sums_url: Option<String>,
    pub checked_at: String,
}

#[derive(Debug, Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

#[derive(Debug, Deserialize)]
struct AurRpcResponse {
    #[serde(default)]
    resultcount: usize,
}

fn cache_file_path() -> PathBuf {
    crate::settings::data_dir().join("app_update_cache.json")
}

/// Parses a semantic version string like `"v0.1.4"`, `"0.1.4-beta"` into `(major, minor, patch)`.
pub fn parse_semver(ver: &str) -> Option<(u64, u64, u64)> {
    let cleaned = ver.trim().trim_start_matches('v').trim_start_matches('V');
    let core = cleaned.split(['-', '+', ' ']).next().unwrap_or("");
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    Some((major, minor, patch))
}

/// Returns `true` if `latest` is strictly newer than `current`.
pub fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_semver(current), parse_semver(latest)) {
        (Some(c), Some(l)) => l > c,
        _ => false,
    }
}

/// Validates that a release download URL strictly belongs to this repo's GitHub Releases and has no shell metacharacters.
pub fn is_trusted_release_url(url: &str) -> bool {
    url.starts_with(TRUSTED_RELEASE_PREFIX)
        && url.len() < 300
        && url
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '/' | '.' | '-' | '_'))
}

/// Detects how AurShield is currently installed on this Linux system.
pub fn detect_install_method() -> (String, Option<String>) {
    if let Ok(appimage) = env::var("APPIMAGE") {
        if !appimage.trim().is_empty() && Path::new(&appimage).is_file() {
            return ("appimage".to_string(), None);
        }
    }

    for pkg in ["aurshield-bin", "aurshield", "aurshield-git"] {
        let installed = Command::new("pacman")
            .args(["-Qq", pkg])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if installed {
            return ("pacman_github".to_string(), Some(pkg.to_string()));
        }
    }

    ("tarball".to_string(), None)
}

fn check_aur_package_exists(client: &Client, pkg_name: &str) -> bool {
    let url = format!("{AUR_RPC_BASE}?arg[]={pkg_name}");
    client
        .get(&url)
        .timeout(StdDuration::from_secs(4))
        .send()
        .ok()
        .and_then(|r| r.json::<AurRpcResponse>().ok())
        .map(|resp| resp.resultcount > 0)
        .unwrap_or(false)
}

fn load_fresh_cache(max_age_hours: i64) -> Option<AppUpdateInfo> {
    let raw = fs::read_to_string(cache_file_path()).ok()?;
    let cached: AppUpdateInfo = serde_json::from_str(&raw).ok()?;
    if cached.current_version != env!("CARGO_PKG_VERSION") {
        return None;
    }
    let ts = DateTime::parse_from_rfc3339(&cached.checked_at).ok()?;
    if Utc::now().signed_duration_since(ts.with_timezone(&Utc)) < Duration::hours(max_age_hours) {
        return Some(cached);
    }
    None
}

fn save_cache(info: &AppUpdateInfo) {
    let path = cache_file_path();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(info) {
        let _ = crate::analyzer::sig_db::atomic_write_text(&path, &json);
    }
}

/// Checks GitHub Releases (and AUR RPC when installed via pacman/AUR) for a newer AurShield release.
/// When `force` is `false`, caches results for 6 hours to avoid unnecessary API calls on startup.
pub fn check_for_app_update(force: bool) -> Result<AppUpdateInfo, String> {
    if !force {
        if let Some(cached) = load_fresh_cache(6) {
            return Ok(cached);
        }
    }

    let current_version = env!("CARGO_PKG_VERSION").to_string();
    let client = Client::builder()
        .user_agent(format!("AurShield/{current_version}"))
        .timeout(StdDuration::from_secs(10))
        .build()
        .map_err(|e| format!("HTTP istemcisi başlatılamadı: {e}"))?;

    let resp = client
        .get(GITHUB_LATEST_RELEASE_API)
        .send()
        .map_err(|e| format!("GitHub sürüm kontrolü başarısız (internet bağlantınızı kontrol edin): {e}"))?;

    if !resp.status().is_success() {
        return Err(format!("GitHub Releases API yanıtı: HTTP {}", resp.status()));
    }

    let release: GithubRelease = resp
        .json()
        .map_err(|e| format!("GitHub sürüm yanıtı ayrıştırılamadı: {e}"))?;

    let latest_version = release
        .tag_name
        .trim()
        .trim_start_matches('v')
        .trim_start_matches('V')
        .to_string();
    let update_available = is_newer_version(&current_version, &latest_version);

    let mut pkg_zst_urls = Vec::new();
    let mut appimage_url = None;
    let mut tarball_url = None;
    let mut sha256sums_url = None;

    for asset in &release.assets {
        if !is_trusted_release_url(&asset.browser_download_url) {
            continue;
        }
        if asset.name.ends_with(".pkg.tar.zst") && !asset.name.contains("-debug-") {
            pkg_zst_urls.push(asset.browser_download_url.clone());
        } else if asset.name.ends_with(".AppImage") {
            appimage_url = Some(asset.browser_download_url.clone());
        } else if asset.name.starts_with("aurshield-")
            && !asset.name.starts_with("aurshield-cli-")
            && asset.name.ends_with(".tar.gz")
        {
            tarball_url = Some(asset.browser_download_url.clone());
        } else if asset.name == "SHA256SUMS.txt" {
            sha256sums_url = Some(asset.browser_download_url.clone());
        }
    }
    // Ensure CLI package precedes GUI package for clean pacman dependency ordering
    pkg_zst_urls.sort();

    let (mut install_method, installed_pkg_name) = detect_install_method();
    let mut aur_published = false;
    if let Some(ref pkg) = installed_pkg_name {
        if check_aur_package_exists(&client, pkg) {
            aur_published = true;
            install_method = "aur".to_string();
        }
    } else if check_aur_package_exists(&client, "aurshield-bin") {
        aur_published = true;
    }

    let info = AppUpdateInfo {
        current_version,
        latest_version,
        update_available,
        release_url: release.html_url,
        release_notes: release.body.chars().take(1200).collect(),
        install_method,
        installed_pkg_name,
        aur_published,
        pkg_zst_urls,
        appimage_url,
        tarball_url,
        sha256sums_url,
        checked_at: Utc::now().to_rfc3339(),
    };

    save_cache(&info);
    Ok(info)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppUpdateProgress {
    /// `"verify"` | `"download"` | `"install"` | `"done"`
    pub stage: String,
    pub percent: u8,
    pub message: String,
}

fn fetch_sha256sums_text(client: &Client, info: &AppUpdateInfo) -> Result<Option<String>, String> {
    let Some(ref sums_url) = info.sha256sums_url else {
        return Ok(None);
    };
    if !is_trusted_release_url(sums_url) {
        return Ok(None);
    }
    let text = client
        .get(sums_url)
        .send()
        .map_err(|e| format!("SHA256SUMS.txt indirilemedi: {e}"))?
        .error_for_status()
        .map_err(|e| format!("SHA256SUMS.txt HTTP hatası: {e}"))?
        .text()
        .map_err(|e| format!("SHA256SUMS.txt okunamadı: {e}"))?;
    Ok(Some(text))
}

fn expected_sha256_for_filename(sha256sums_text: &str, filename: &str) -> Option<String> {
    for line in sha256sums_text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 2 && parts[1].trim_start_matches('*') == filename {
            let digest = parts[0].to_ascii_lowercase();
            if digest.len() == 64 && digest.chars().all(|c| c.is_ascii_hexdigit()) {
                return Some(digest);
            }
        }
    }
    None
}

fn safe_asset_filename(url: &str) -> Result<String, String> {
    let name = url.rsplit('/').next().unwrap_or("").trim();
    if name.is_empty()
        || name.contains("..")
        || name.contains('/')
        || name.contains('\\')
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err(format!("Geçersiz paket dosya adı: {name}"));
    }
    Ok(name.to_string())
}

fn download_and_verify_asset(
    client: &Client,
    url: &str,
    sums_text: Option<&str>,
    dest_dir: &Path,
) -> Result<PathBuf, String> {
    if !is_trusted_release_url(url) {
        return Err("Güvenilir olmayan indirme adresi engellendi.".to_string());
    }
    let filename = safe_asset_filename(url)?;
    let bytes = client
        .get(url)
        .send()
        .map_err(|e| format!("{filename} indirilemedi: {e}"))?
        .error_for_status()
        .map_err(|e| format!("{filename} indirme hatası: {e}"))?
        .bytes()
        .map_err(|e| format!("{filename} verisi okunamadı: {e}"))?;

    if let Some(sums) = sums_text {
        if let Some(expected) = expected_sha256_for_filename(sums, &filename) {
            let mut hasher = Sha256::new();
            hasher.update(&bytes);
            let actual = format!("{:x}", hasher.finalize());
            if actual != expected {
                return Err(format!(
                    "{filename} SHA-256 bütünlük doğrulaması başarısız! Beklenen: {expected}, Alınan: {actual}"
                ));
            }
        }
    }

    let out_path = dest_dir.join(&filename);
    fs::write(&out_path, &bytes).map_err(|e| format!("{filename} geçici dizine yazılamadı: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&out_path, fs::Permissions::from_mode(0o644));
    }
    Ok(out_path)
}

fn refresh_desktop_caches_best_effort() {
    if let Ok(cache_home) = env::var("XDG_CACHE_HOME") {
        if !cache_home.trim().is_empty() {
            let _ = fs::remove_file(Path::new(&cache_home).join("icon-cache.kcache"));
        }
    }
    if let Ok(home) = env::var("HOME") {
        let _ = fs::remove_file(Path::new(&home).join(".cache/icon-cache.kcache"));
    }
    for (bin, args) in [
        ("kbuildsycoca6", &["--noincremental"][..]),
        ("kbuildsycoca5", &["--noincremental"][..]),
    ] {
        let _ = Command::new(bin).args(args).output();
    }
}

fn format_command_failure(prefix: &str, out: &std::process::Output) -> String {
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let detail = stderr
        .lines()
        .rev()
        .chain(stdout.lines().rev())
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("Bilinmeyen hata");
    format!("{prefix}: {detail}")
}

fn update_appimage_in_place<F>(info: &AppUpdateInfo, on_progress: &mut F) -> Result<String, String>
where
    F: FnMut(AppUpdateProgress),
{
    let current_appimage = env::var("APPIMAGE")
        .map_err(|_| "APPIMAGE ortam değişkeni bulunamadı.".to_string())?;
    let target_path = PathBuf::from(&current_appimage);
    let url = info
        .appimage_url
        .as_deref()
        .ok_or_else(|| "Bu sürümde AppImage paketi bulunamadı.".to_string())?;
    if !is_trusted_release_url(url) {
        return Err("Güvenilir olmayan indirme adresi engellendi.".to_string());
    }

    let client = Client::builder()
        .user_agent(format!("AurShield/{}", info.current_version))
        .timeout(StdDuration::from_secs(120))
        .build()
        .map_err(|e| format!("HTTP istemcisi hatası: {e}"))?;

    on_progress(AppUpdateProgress {
        stage: "verify".into(),
        percent: 15,
        message: "SHA-256 doğrulama listesi alınıyor...".into(),
    });
    let sums_txt = fetch_sha256sums_text(&client, info)?;

    on_progress(AppUpdateProgress {
        stage: "download".into(),
        percent: 45,
        message: format!("AurShield v{} AppImage indiriliyor...", info.latest_version),
    });

    let bytes = client
        .get(url)
        .send()
        .map_err(|e| format!("Yeni AppImage indirilemedi: {e}"))?
        .error_for_status()
        .map_err(|e| format!("AppImage indirme hatası: {e}"))?
        .bytes()
        .map_err(|e| format!("AppImage verisi okunamadı: {e}"))?;

    if let Some(ref sums) = sums_txt {
        let filename = safe_asset_filename(url)?;
        if let Some(expected) = expected_sha256_for_filename(sums, &filename) {
            on_progress(AppUpdateProgress {
                stage: "verify".into(),
                percent: 80,
                message: "SHA-256 bütünlüğü doğrulanıyor...".into(),
            });
            let mut hasher = Sha256::new();
            hasher.update(&bytes);
            let actual = format!("{:x}", hasher.finalize());
            if actual != expected {
                return Err(format!(
                    "SHA-256 bütünlük doğrulaması başarısız! Beklenen: {expected}, Alınan: {actual}"
                ));
            }
        }
    }

    let tmp_path = target_path.with_extension("AppImage.new.tmp");
    fs::write(&tmp_path, &bytes).map_err(|e| format!("Geçici AppImage yazılamadı: {e}"))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755));
    }

    fs::rename(&tmp_path, &target_path)
        .map_err(|e| format!("AppImage güncellenemedi ({}): {e}", target_path.display()))?;

    on_progress(AppUpdateProgress {
        stage: "done".into(),
        percent: 100,
        message: format!("AurShield v{} başarıyla güncellendi!", info.latest_version),
    });

    Ok(format!(
        "AurShield v{} SHA-256 doğrulamasıyla güncellendi! Yeni sürümü kullanmak için uygulamayı yeniden başlatın.",
        info.latest_version
    ))
}

/// Downloads `.pkg.tar.zst` assets locally, verifies SHA-256 against `SHA256SUMS.txt`,
/// and installs them natively with `pkexec pacman -U --noconfirm --needed <local_files>`
/// (no Konsole window, and no Arch `RemoteFileSigLevel` `.sig` 404 error).
fn update_pacman_packages_in_app<F>(
    info: &AppUpdateInfo,
    interactive_cli: bool,
    on_progress: &mut F,
) -> Result<String, String>
where
    F: FnMut(AppUpdateProgress),
{
    let tmp_dir = tempfile::Builder::new()
        .prefix("aurshield-update-")
        .tempdir()
        .map_err(|e| format!("Geçici güncelleme dizini oluşturulamadı: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Pacman 7+ may drop privileges to `alpm` when inspecting local package files.
        let _ = fs::set_permissions(tmp_dir.path(), fs::Permissions::from_mode(0o755));
    }

    let client = Client::builder()
        .user_agent(format!("AurShield/{}", info.current_version))
        .timeout(StdDuration::from_secs(120))
        .build()
        .map_err(|e| format!("HTTP istemcisi hatası: {e}"))?;

    on_progress(AppUpdateProgress {
        stage: "verify".into(),
        percent: 10,
        message: "SHA-256 doğrulama listesi indiriliyor...".into(),
    });
    let sums_txt = fetch_sha256sums_text(&client, info)?;

    let total = info.pkg_zst_urls.len().max(1);
    let mut local_pkgs: Vec<PathBuf> = Vec::with_capacity(total);
    for (idx, url) in info.pkg_zst_urls.iter().enumerate() {
        let pct = 15 + (((idx + 1) * 50) / total) as u8;
        let fname = safe_asset_filename(url)?;
        on_progress(AppUpdateProgress {
            stage: "download".into(),
            percent: pct,
            message: format!("Paket indiriliyor & doğrulanıyor ({}/{}): {fname}", idx + 1, total),
        });
        let local_path = download_and_verify_asset(&client, url, sums_txt.as_deref(), tmp_dir.path())?;
        local_pkgs.push(local_path);
    }

    on_progress(AppUpdateProgress {
        stage: "install".into(),
        percent: 78,
        message: if interactive_cli {
            "pacman ile paketler kuruluyor...".into()
        } else {
            "Yönetici onayı bekleniyor ve paketler kuruluyor...".into()
        },
    });

    if interactive_cli {
        let mut cmd = Command::new("sudo");
        cmd.args(["pacman", "-U", "--needed"]);
        for p in &local_pkgs {
            cmd.arg(p);
        }
        let status = cmd
            .status()
            .map_err(|e| format!("pacman çalıştırılamadı: {e}"))?;
        if status.success() {
            refresh_desktop_caches_best_effort();
            on_progress(AppUpdateProgress {
                stage: "done".into(),
                percent: 100,
                message: format!("AurShield v{} başarıyla kuruldu!", info.latest_version),
            });
            return Ok(format!("AurShield v{} başarıyla kuruldu!", info.latest_version));
        }
        return Err("pacman güncellemesi iptal edildi veya başarısız oldu.".to_string());
    }

    let mut cmd = Command::new("pkexec");
    cmd.args(["pacman", "-U", "--noconfirm", "--needed"]);
    for p in &local_pkgs {
        cmd.arg(p);
    }

    match cmd.output() {
        Ok(out) if out.status.success() => {
            refresh_desktop_caches_best_effort();
            on_progress(AppUpdateProgress {
                stage: "done".into(),
                percent: 100,
                message: format!("AurShield v{} başarıyla kuruldu!", info.latest_version),
            });
            Ok(format!(
                "AurShield v{} SHA-256 doğrulamasıyla kuruldu! Yeni sürümü kullanmak için uygulamayı yeniden başlatın.",
                info.latest_version
            ))
        }
        Ok(out) if matches!(out.status.code(), Some(126) | Some(127)) => {
            Err("Yönetici yetkilendirmesi iptal edildi.".to_string())
        }
        Ok(out) => Err(format_command_failure("pacman güncellemesi başarısız oldu", &out)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Minimal desktop without Polkit/pkexec: fall back to safe local-download terminal flow
            let shell_cmd = build_upgrade_shell_command(info)?;
            let term = spawn_in_desktop_terminal(&shell_cmd)?;
            Ok(format!(
                "pkexec bulunamadığı için {term} içinde AurShield v{} güncellemesi başlatıldı.",
                info.latest_version
            ))
        }
        Err(e) => Err(format!("pkexec başlatılamadı: {e}")),
    }
}

/// Downloads the release `.tar.gz`, verifies SHA-256, extracts it, and runs `install.sh` via `pkexec`
/// (or `sudo` in interactive CLI mode) without opening a desktop terminal.
fn update_tarball_in_app<F>(
    info: &AppUpdateInfo,
    interactive_cli: bool,
    on_progress: &mut F,
) -> Result<String, String>
where
    F: FnMut(AppUpdateProgress),
{
    let tb_url = info
        .tarball_url
        .as_deref()
        .ok_or_else(|| "Bu sürümde Linux tar.gz arşivi bulunamadı.".to_string())?;
    let ver = &info.latest_version;
    if !ver
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
    {
        return Err("Geçersiz sürüm biçimi.".to_string());
    }

    let tmp_dir = tempfile::Builder::new()
        .prefix("aurshield-update-")
        .tempdir()
        .map_err(|e| format!("Geçici güncelleme dizini oluşturulamadı: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(tmp_dir.path(), fs::Permissions::from_mode(0o755));
    }

    let client = Client::builder()
        .user_agent(format!("AurShield/{}", info.current_version))
        .timeout(StdDuration::from_secs(120))
        .build()
        .map_err(|e| format!("HTTP istemcisi hatası: {e}"))?;

    on_progress(AppUpdateProgress {
        stage: "verify".into(),
        percent: 15,
        message: "SHA-256 doğrulama listesi indiriliyor...".into(),
    });
    let sums_txt = fetch_sha256sums_text(&client, info)?;

    on_progress(AppUpdateProgress {
        stage: "download".into(),
        percent: 45,
        message: format!("AurShield v{ver} arşivi indiriliyor & doğrulanıyor..."),
    });
    let archive_path =
        download_and_verify_asset(&client, tb_url, sums_txt.as_deref(), tmp_dir.path())?;

    let extract_out = Command::new("tar")
        .arg("-C")
        .arg(tmp_dir.path())
        .arg("-xzf")
        .arg(&archive_path)
        .output()
        .map_err(|e| format!("Arşiv açılamadı: {e}"))?;
    if !extract_out.status.success() {
        return Err(format_command_failure("Arşiv açılamadı", &extract_out));
    }

    let install_script = tmp_dir
        .path()
        .join(format!("aurshield-{ver}-x86_64-linux"))
        .join("install.sh");
    if !install_script.is_file() {
        return Err("Arşiv içinde install.sh bulunamadı.".to_string());
    }

    on_progress(AppUpdateProgress {
        stage: "install".into(),
        percent: 78,
        message: "Yönetici onayı bekleniyor ve güncelleme kuruluyor...".into(),
    });

    if interactive_cli {
        let status = Command::new("sudo")
            .arg(&install_script)
            .status()
            .map_err(|e| format!("install.sh çalıştırılamadı: {e}"))?;
        if status.success() {
            refresh_desktop_caches_best_effort();
            return Ok(format!("AurShield v{ver} başarıyla kuruldu!"));
        }
        return Err("Güncelleme iptal edildi veya başarısız oldu.".to_string());
    }

    match Command::new("pkexec").arg(&install_script).output() {
        Ok(out) if out.status.success() => {
            refresh_desktop_caches_best_effort();
            on_progress(AppUpdateProgress {
                stage: "done".into(),
                percent: 100,
                message: format!("AurShield v{ver} başarıyla kuruldu!"),
            });
            Ok(format!(
                "AurShield v{ver} SHA-256 doğrulamasıyla kuruldu! Yeni sürümü kullanmak için uygulamayı yeniden başlatın."
            ))
        }
        Ok(out) if matches!(out.status.code(), Some(126) | Some(127)) => {
            Err("Yönetici yetkilendirmesi iptal edildi.".to_string())
        }
        Ok(out) => Err(format_command_failure("install.sh başarısız oldu", &out)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let shell_cmd = build_upgrade_shell_command(info)?;
            let term = spawn_in_desktop_terminal(&shell_cmd)?;
            Ok(format!(
                "pkexec bulunamadığı için {term} içinde AurShield v{ver} güncellemesi başlatıldı."
            ))
        }
        Err(e) => Err(format!("pkexec başlatılamadı: {e}")),
    }
}

/// Builds a safe fallback shell upgrade command for AUR / headless pacman / tarball installations.
/// Always downloads `.pkg.tar.zst` files locally first so Arch's `RemoteFileSigLevel` never fails with `.sig` 404,
/// and strictly checks exit codes before reporting success.
pub fn build_upgrade_shell_command(info: &AppUpdateInfo) -> Result<String, String> {
    if info.install_method == "aur" {
        if let Some(ref pkg) = info.installed_pkg_name {
            if !pkg
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            {
                return Err("Geçersiz paket adı.".to_string());
            }
            let helper = crate::integration::wrapper::detect_aur_helper(None)
                .unwrap_or_else(|_| "paru".to_string());
            return Ok(format!(
                "if {helper} -S {pkg}; then echo ''; echo '✓ AurShield v{} başarıyla kuruldu!'; else echo ''; echo '✗ Güncelleme başarısız oldu veya iptal edildi.'; fi; read -p 'Kapatmak için Enter...' _",
                info.latest_version
            ));
        }
    }

    if !info.pkg_zst_urls.is_empty() && info.install_method == "pacman_github" {
        let mut downloads = Vec::new();
        for u in &info.pkg_zst_urls {
            if !is_trusted_release_url(u) {
                return Err("Güvenilir olmayan paket adresi engellendi.".to_string());
            }
            let fname = safe_asset_filename(u)?;
            downloads.push(format!("curl -fL --progress-bar '{u}' -o \"$TMPD/{fname}\""));
        }
        return Ok(format!(
            "TMPD=$(mktemp -d) && chmod 755 \"$TMPD\" && {} && sudo pacman -U --needed \"$TMPD\"/*.pkg.tar.zst; RC=$?; rm -rf \"$TMPD\"; echo ''; if [ $RC -eq 0 ]; then echo '✓ AurShield v{} başarıyla kuruldu!'; else echo '✗ Güncelleme başarısız oldu veya iptal edildi.'; fi; read -p 'Kapatmak için Enter...' _",
            downloads.join(" && "),
            info.latest_version
        ));
    }

    if let Some(ref tb_url) = info.tarball_url {
        if !is_trusted_release_url(tb_url) {
            return Err("Güvenilir olmayan arşiv adresi engellendi.".to_string());
        }
        let ver = &info.latest_version;
        if !ver
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        {
            return Err("Geçersiz sürüm biçimi.".to_string());
        }
        return Ok(format!(
            "TMPD=$(mktemp -d) && curl -fsSL '{tb_url}' -o \"$TMPD/aurshield.tar.gz\" && tar -C \"$TMPD\" -xzf \"$TMPD/aurshield.tar.gz\" && sudo \"$TMPD/aurshield-{ver}-x86_64-linux/install.sh\"; RC=$?; rm -rf \"$TMPD\"; echo ''; if [ $RC -eq 0 ]; then echo '✓ AurShield v{ver} başarıyla kuruldu!'; else echo '✗ Güncelleme başarısız oldu veya iptal edildi.'; fi; read -p 'Kapatmak için Enter...' _"
        ));
    }

    Err(format!(
        "Otomatik güncelleme paketi bulunamadı. İndirme sayfası: {}",
        info.release_url
    ))
}

fn spawn_in_desktop_terminal(cmd_str: &str) -> Result<String, String> {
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
                .arg(cmd_str)
                .spawn()
                .map_err(|e| format!("{term} başlatılamadı: {e}"))?;
            return Ok(term.to_string());
        }
    }

    Err(format!(
        "Masaüstü terminal emülatörü bulunamadı. Terminalde şu komutu çalıştırabilirsiniz:\n{cmd_str}"
    ))
}

/// Applies the latest AurShield update natively with live progress updates:
/// - AppImage: in-place SHA-256 verified replacement (no root, no terminal)
/// - Pacman (GitHub Releases): local download + SHA-256 verification + graphical `pkexec pacman -U` (no terminal, no `.sig` 404)
/// - Tarball: local download + SHA-256 verification + graphical `pkexec install.sh` (no terminal)
/// - AUR (when published): AUR helper upgrade in terminal
pub fn apply_app_update_with_progress<F>(
    info: &AppUpdateInfo,
    interactive_cli: bool,
    mut on_progress: F,
) -> Result<String, String>
where
    F: FnMut(AppUpdateProgress),
{
    if !info.update_available {
        return Ok(format!(
            "AurShield zaten en güncel sürümde (v{}).",
            info.current_version
        ));
    }

    if info.install_method == "appimage" {
        return update_appimage_in_place(info, &mut on_progress);
    }

    if info.install_method == "pacman_github" && !info.pkg_zst_urls.is_empty() {
        return update_pacman_packages_in_app(info, interactive_cli, &mut on_progress);
    }

    if info.install_method == "tarball" && info.tarball_url.is_some() {
        return update_tarball_in_app(info, interactive_cli, &mut on_progress);
    }

    // AUR source/bin build (when published on official AUR)
    let cmd = build_upgrade_shell_command(info)?;
    if interactive_cli {
        let cli_cmd = cmd
            .split("; read -p")
            .next()
            .unwrap_or(&cmd);
        let status = Command::new("bash")
            .args(["-lc", cli_cmd])
            .status()
            .map_err(|e| format!("Güncelleme komutu çalıştırılamadı: {e}"))?;
        if status.success() {
            Ok(format!("AurShield v{} başarıyla kuruldu!", info.latest_version))
        } else {
            Err("Güncelleme iptal edildi veya başarısız oldu.".to_string())
        }
    } else {
        let term = spawn_in_desktop_terminal(&cmd)?;
        Ok(format!(
            "{term} içinde AurShield v{} AUR güncellemesi başlatıldı.",
            info.latest_version
        ))
    }
}

/// Applies the latest AurShield update without a progress callback (convenience wrapper for CLI).
pub fn apply_app_update(info: &AppUpdateInfo, interactive_cli: bool) -> Result<String, String> {
    apply_app_update_with_progress(info, interactive_cli, |_| {})
}
