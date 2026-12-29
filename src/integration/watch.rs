//! Real-time file watching via Linux inotify (`aurshield watch`).
//!
//! Watches Downloads/Desktop and temporary staging directories (`/tmp`, `/var/tmp`, `/dev/shm`)
//! and scans files as soon as they are written or moved in. No third-party crate is needed:
//! the inotify syscalls come straight from `libc`.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::env;
use std::ffi::{CString, OsStr};
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub const WATCH_SERVICE_NAME: &str = "aurshield-watch.service";

const INOTIFY_EVENT_HEADER_LEN: usize = 16; // wd(i32) + mask(u32) + cookie(u32) + len(u32)
const FILE_EVENT_MASK: u32 = libc::IN_CLOSE_WRITE | libc::IN_MOVED_TO;
const WATCH_MASK: u32 = libc::IN_CLOSE_WRITE | libc::IN_MOVED_TO | libc::IN_CREATE;
const MAX_WATCH_DIRS: usize = 1024;
const MAX_NEW_DIR_INITIAL_FILES: usize = 128;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchServiceStatus {
    pub enabled: bool,
    pub service_installed: bool,
    pub active: bool,
    pub unit_path: String,
    pub paths: Vec<String>,
    pub message: String,
}

fn push_unique_dir(paths: &mut Vec<PathBuf>, candidate: PathBuf) {
    if candidate.is_dir() && !paths.iter().any(|p| p == &candidate) {
        paths.push(candidate);
    }
}

fn resolve_xdg_user_dir(kind: &str) -> Option<PathBuf> {
    let out = Command::new("xdg-user-dir").arg(kind).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if text.is_empty() {
        return None;
    }
    let p = PathBuf::from(text);
    // Avoid watching the entire $HOME if xdg-user-dir falls back to $HOME
    if let Ok(home) = env::var("HOME") {
        if p == Path::new(&home) {
            return None;
        }
    }
    p.is_dir().then_some(p)
}

/// Default directories watched in real-time: user download/desktop/autostart/local-bin folders
/// plus tmpfs staging (`/tmp`, `/var/tmp`, `/dev/shm`).
pub fn default_watch_paths() -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = Vec::new();
    for xdg_kind in ["DOWNLOAD", "DESKTOP"] {
        if let Some(dir) = resolve_xdg_user_dir(xdg_kind) {
            push_unique_dir(&mut paths, dir);
        }
    }
    if let Ok(home) = env::var("HOME") {
        let home = PathBuf::from(home);
        for sub in [
            "Downloads",
            "İndirilenler",
            "Desktop",
            "Masaüstü",
            ".config/autostart",
            ".config/systemd/user",
            ".local/bin",
        ] {
            push_unique_dir(&mut paths, home.join(sub));
        }
    }
    for dir in ["/tmp", "/var/tmp", "/dev/shm"] {
        push_unique_dir(&mut paths, PathBuf::from(dir));
    }
    paths
}

fn systemd_user_dir() -> PathBuf {
    if let Ok(xdg) = env::var("XDG_CONFIG_HOME") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join("systemd/user");
        }
    }
    env::var("HOME")
        .map(|h| PathBuf::from(h).join(".config/systemd/user"))
        .unwrap_or_else(|_| PathBuf::from("/tmp/systemd-user"))
}

pub fn watch_service_unit_path() -> PathBuf {
    systemd_user_dir().join(WATCH_SERVICE_NAME)
}

pub fn build_watch_service_unit(exec_bin: &str) -> String {
    format!(
        "[Unit]\nDescription=AurShield Gerçek Zamanlı Dosya İzleme (inotify)\n\n[Service]\nType=simple\nExecStart={exec_bin} watch\nRestart=on-failure\nRestartSec=5\nNice=10\n\n[Install]\nWantedBy=default.target\n"
    )
}

fn resolve_watch_binary() -> String {
    crate::integration::hook::resolve_aurshield_binary_path()
}

/// Installs/enables or disables the user-level systemd realtime watch service.
pub fn configure_watch_service(enabled: bool) -> Result<WatchServiceStatus, io::Error> {
    let dir = systemd_user_dir();
    let unit_path = watch_service_unit_path();
    let watched: Vec<String> = default_watch_paths()
        .iter()
        .map(|p| p.display().to_string())
        .collect();

    if enabled {
        fs::create_dir_all(&dir)?;
        fs::write(&unit_path, build_watch_service_unit(&resolve_watch_binary()))?;
        let _ = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .output();
        let active = Command::new("systemctl")
            .args(["--user", "enable", "--now", WATCH_SERVICE_NAME])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        let message = if active {
            "Gerçek zamanlı dosya izleme (inotify) etkinleştirildi.".to_string()
        } else {
            "İzleme servis dosyası oluşturuldu; masaüstü oturumunda otomatik başlayacak.".to_string()
        };
        Ok(WatchServiceStatus {
            enabled: true,
            service_installed: true,
            active,
            unit_path: unit_path.display().to_string(),
            paths: watched,
            message,
        })
    } else {
        let _ = Command::new("systemctl")
            .args(["--user", "disable", "--now", WATCH_SERVICE_NAME])
            .output();
        let _ = fs::remove_file(&unit_path);
        let _ = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .output();
        Ok(WatchServiceStatus {
            enabled: false,
            service_installed: false,
            active: false,
            unit_path: unit_path.display().to_string(),
            paths: watched,
            message: "Gerçek zamanlı dosya izleme kapatıldı.".to_string(),
        })
    }
}

pub fn get_watch_service_status() -> WatchServiceStatus {
    let unit_path = watch_service_unit_path();
    let service_installed = unit_path.exists();
    let active = Command::new("systemctl")
        .args(["--user", "is-active", "--quiet", WATCH_SERVICE_NAME])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    let watched: Vec<String> = default_watch_paths()
        .iter()
        .map(|p| p.display().to_string())
        .collect();
    WatchServiceStatus {
        enabled: service_installed || active,
        service_installed,
        active,
        unit_path: unit_path.display().to_string(),
        paths: watched,
        message: if active {
            "Gerçek zamanlı izleme servisi aktif çalışıyor.".to_string()
        } else if service_installed {
            "İzleme servis dosyası kurulu.".to_string()
        } else {
            "Gerçek zamanlı izleme kapalı.".to_string()
        },
    }
}

fn add_watch_dir(fd: i32, dir: &Path, wd_dirs: &mut HashMap<i32, PathBuf>) -> Result<(), String> {
    let c_path = CString::new(dir.as_os_str().as_bytes())
        .map_err(|_| format!("Geçersiz yol: {}", dir.display()))?;
    let wd = unsafe { libc::inotify_add_watch(fd, c_path.as_ptr(), WATCH_MASK) };
    if wd < 0 {
        return Err(format!(
            "inotify_add_watch({}): {}",
            dir.display(),
            io::Error::last_os_error()
        ));
    }
    wd_dirs.insert(wd, dir.to_path_buf());
    Ok(())
}

fn watch_dir_tree(
    fd: i32,
    root: &Path,
    depth: usize,
    wd_dirs: &mut HashMap<i32, PathBuf>,
) {
    if wd_dirs.len() >= MAX_WATCH_DIRS {
        return;
    }
    if add_watch_dir(fd, root, wd_dirs).is_err() {
        return;
    }
    if depth == 0 {
        return;
    }
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        if wd_dirs.len() >= MAX_WATCH_DIRS {
            break;
        }
        let path = entry.path();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_dir() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if matches!(name, ".git" | "node_modules" | "target" | ".cache") {
            continue;
        }
        watch_dir_tree(fd, &path, depth - 1, wd_dirs);
    }
}

/// Runs the inotify watch loop until `stop` becomes `true`. Every regular file that is written,
/// created or moved into a watched directory is passed to `on_event`.
pub fn run_watch_loop<F>(
    paths: &[PathBuf],
    stop: Arc<AtomicBool>,
    mut on_event: F,
) -> Result<(), String>
where
    F: FnMut(&Path),
{
    let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
    if fd < 0 {
        return Err(format!(
            "inotify_init1 başarısız: {}",
            io::Error::last_os_error()
        ));
    }

    let mut wd_dirs: HashMap<i32, PathBuf> = HashMap::new();
    for root in paths {
        if root.is_dir() {
            // Download/Desktop folders are watched recursively (2 levels); tmpfs staging stays flat.
            let depth = if root == Path::new("/tmp")
                || root == Path::new("/var/tmp")
                || root == Path::new("/dev/shm")
            {
                0
            } else {
                2
            };
            watch_dir_tree(fd, root, depth, &mut wd_dirs);
        }
    }

    if wd_dirs.is_empty() {
        unsafe {
            libc::close(fd);
        }
        return Err("İzlenecek geçerli klasör bulunamadı.".to_string());
    }

    let mut buffer = [0u8; 16_384];
    while !stop.load(Ordering::Relaxed) {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut pfd as *mut libc::pollfd, 1, 250) };
        if ready <= 0 {
            continue;
        }
        loop {
            let n = unsafe {
                libc::read(
                    fd,
                    buffer.as_mut_ptr() as *mut libc::c_void,
                    buffer.len(),
                )
            };
            if n <= 0 {
                break;
            }
            let n = n as usize;
            let mut offset = 0usize;
            while offset + INOTIFY_EVENT_HEADER_LEN <= n {
                let mask = u32::from_ne_bytes([
                    buffer[offset + 4],
                    buffer[offset + 5],
                    buffer[offset + 6],
                    buffer[offset + 7],
                ]);
                let len = u32::from_ne_bytes([
                    buffer[offset + 12],
                    buffer[offset + 13],
                    buffer[offset + 14],
                    buffer[offset + 15],
                ]) as usize;
                let wd = i32::from_ne_bytes([
                    buffer[offset],
                    buffer[offset + 1],
                    buffer[offset + 2],
                    buffer[offset + 3],
                ]);
                let name_start = offset + INOTIFY_EVENT_HEADER_LEN;
                let name_end = name_start.saturating_add(len);
                if name_end > n {
                    break;
                }
                offset = name_end;

                if mask & WATCH_MASK == 0 || len == 0 {
                    continue;
                }
                let raw_name = &buffer[name_start..name_end];
                let name_bytes = match raw_name.iter().position(|&b| b == 0) {
                    Some(pos) => &raw_name[..pos],
                    None => raw_name,
                };
                if name_bytes.is_empty() {
                    continue;
                }
                let Some(dir) = wd_dirs.get(&wd).cloned() else {
                    continue;
                };
                let candidate = dir.join(OsStr::from_bytes(name_bytes));
                let is_dir_event = (mask & libc::IN_ISDIR) != 0 || candidate.is_dir();
                if is_dir_event {
                    if let Some(name) = candidate.file_name().and_then(|n| n.to_str()) {
                        if !matches!(name, ".git" | "node_modules" | "target" | ".cache")
                            && !name.starts_with(".mount_")
                        {
                            watch_dir_tree(fd, &candidate, 2, &mut wd_dirs);
                            let mut scanned = 0usize;
                            emit_initial_dir_files(&candidate, 2, &mut scanned, &mut on_event);
                        }
                    }
                } else if (mask & FILE_EVENT_MASK) != 0 && candidate.is_file() {
                    on_event(&candidate);
                }
            }
        }
    }

    unsafe {
        libc::close(fd);
    }
    Ok(())
}

fn emit_initial_dir_files<F>(dir: &Path, depth: usize, scanned: &mut usize, on_event: &mut F)
where
    F: FnMut(&Path),
{
    if *scanned >= MAX_NEW_DIR_INITIAL_FILES {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if *scanned >= MAX_NEW_DIR_INITIAL_FILES {
            break;
        }
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        if ft.is_file() {
            *scanned += 1;
            on_event(&path);
        } else if ft.is_dir() && depth > 0 {
            emit_initial_dir_files(&path, depth - 1, scanned, on_event);
        }
    }
}
