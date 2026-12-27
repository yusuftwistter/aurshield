use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoScanStatus {
    pub enabled: bool,
    pub interval_hours: u32,
    pub timer_installed: bool,
    pub systemd_active: bool,
    pub unit_path: String,
    pub message: String,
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

pub fn service_unit_path() -> PathBuf {
    systemd_user_dir().join("aurshield-autoscan.service")
}

pub fn timer_unit_path() -> PathBuf {
    systemd_user_dir().join("aurshield-autoscan.timer")
}

pub fn build_service_unit(exec_bin: &str) -> String {
    format!(
        "[Unit]\nDescription=AurShield Otomatik Arka Plan Güvenlik Taraması\nAfter=network-online.target\n\n[Service]\nType=oneshot\nExecStartPre=-{exec_bin} update-db --if-stale\nExecStart={exec_bin} av quick --if-not-paused\nNice=10\nIOSchedulingClass=idle\n"
    )
}

pub fn build_timer_unit(interval_hours: u32) -> String {
    let hours = interval_hours.clamp(1, 168);
    format!(
        "[Unit]\nDescription=AurShield Periyodik Otomatik Tarama Zamanlayıcısı\n\n[Timer]\nOnBootSec=10min\nOnUnitActiveSec={hours}h\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n"
    )
}

/// Installs/enables or disables the user-level systemd background auto-scan timer.
pub fn configure_auto_scan(enabled: bool, interval_hours: u32) -> Result<AutoScanStatus, io::Error> {
    let dir = systemd_user_dir();
    let service_path = service_unit_path();
    let timer_path = timer_unit_path();

    let exec_bin = find_aurshield_binary();

    if enabled {
        fs::create_dir_all(&dir)?;
        fs::write(&service_path, build_service_unit(&exec_bin))?;
        fs::write(&timer_path, build_timer_unit(interval_hours))?;

        let _ = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .output();
        let enable_out = Command::new("systemctl")
            .args(["--user", "enable", "--now", "aurshield-autoscan.timer"])
            .output();

        let systemd_active = enable_out.map(|o| o.status.success()).unwrap_or(false);
        let msg = if systemd_active {
            format!("Otomatik tarama etkinleştirildi (her {interval_hours} saatte bir).")
        } else {
            format!(
                "Systemd zamanlayıcı dosyaları oluşturuldu (her {interval_hours} saatte bir). Masaüstü oturumunda otomatik devreye girecektir."
            )
        };

        Ok(AutoScanStatus {
            enabled: true,
            interval_hours,
            timer_installed: true,
            systemd_active,
            unit_path: timer_path.display().to_string(),
            message: msg,
        })
    } else {
        let _ = Command::new("systemctl")
            .args(["--user", "disable", "--now", "aurshield-autoscan.timer"])
            .output();
        let _ = fs::remove_file(&timer_path);
        let _ = fs::remove_file(&service_path);
        let _ = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .output();

        Ok(AutoScanStatus {
            enabled: false,
            interval_hours,
            timer_installed: false,
            systemd_active: false,
            unit_path: timer_path.display().to_string(),
            message: "Otomatik arka plan taraması kapatıldı.".to_string(),
        })
    }
}

pub fn get_auto_scan_status(interval_hours: u32) -> AutoScanStatus {
    let timer_path = timer_unit_path();
    let timer_installed = timer_path.exists();
    let systemd_active = Command::new("systemctl")
        .args(["--user", "is-active", "--quiet", "aurshield-autoscan.timer"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    AutoScanStatus {
        enabled: timer_installed || systemd_active,
        interval_hours,
        timer_installed,
        systemd_active,
        unit_path: timer_path.display().to_string(),
        message: if systemd_active {
            "Systemd zamanlayıcısı aktif çalışıyor.".to_string()
        } else if timer_installed {
            "Zamanlayıcı dosyası kurulu.".to_string()
        } else {
            "Otomatik tarama kapalı.".to_string()
        },
    }
}

fn find_aurshield_binary() -> String {
    crate::integration::hook::resolve_aurshield_binary_path()
}

fn xdg_autostart_dir() -> PathBuf {
    if let Ok(xdg) = env::var("XDG_CONFIG_HOME") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join("autostart");
        }
    }
    env::var("HOME")
        .map(|h| PathBuf::from(h).join(".config/autostart"))
        .unwrap_or_else(|_| PathBuf::from("/tmp/autostart"))
}

pub fn tray_autostart_desktop_path() -> PathBuf {
    xdg_autostart_dir().join("org.aurshield.desktop.desktop")
}

/// Resolves a persistent `aurshield-gui` binary path (skips ephemeral AppImage `/tmp/.mount_` paths).
pub fn resolve_aurshield_gui_binary_path() -> Option<String> {
    for candidate in ["/usr/bin/aurshield-gui", "/usr/local/bin/aurshield-gui"] {
        if PathBuf::from(candidate).is_file() {
            return Some(candidate.to_string());
        }
    }
    if let Ok(exe) = env::current_exe() {
        let exe_str = exe.display().to_string();
        if !exe_str.starts_with("/tmp/.mount_") {
            if exe
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == "aurshield-gui")
            {
                return Some(exe_str);
            }
        }
    }
    None
}

pub fn build_tray_autostart_desktop(gui_bin: &str) -> String {
    format!(
        "[Desktop Entry]\nType=Application\nName=AurShield\nGenericName=Arch Linux Antivirüs & AUR Kalkanı\nComment=AurShield arka plan güvenlik koruması (sistem tepsisinde gizli başlar)\nExec={gui_bin} --minimized\nIcon=aurshield\nTerminal=false\nCategories=System;Security;Utility;\nStartupWMClass=org.aurshield.desktop\nX-GNOME-Autostart-enabled=true\nX-KDE-autostart-after=panel\n"
    )
}

/// Enables or disables starting `aurshield-gui --minimized` hidden in the system tray at desktop login.
pub fn configure_tray_autostart(enabled: bool) -> Result<bool, io::Error> {
    let path = tray_autostart_desktop_path();
    let legacy = xdg_autostart_dir().join("aurshield.desktop");
    if legacy.exists() {
        let _ = fs::remove_file(&legacy);
    }
    if enabled {
        let Some(gui_bin) = resolve_aurshield_gui_binary_path() else {
            return Ok(false);
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, build_tray_autostart_desktop(&gui_bin))?;
        Ok(true)
    } else {
        if path.exists() {
            fs::remove_file(&path)?;
        }
        Ok(false)
    }
}

pub fn is_tray_autostart_enabled() -> bool {
    tray_autostart_desktop_path().is_file()
}

