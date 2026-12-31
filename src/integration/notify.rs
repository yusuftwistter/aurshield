use std::env;
use std::process::{Command, Stdio};

/// Sends a desktop notification via `notify-send` (supported on KDE Plasma, GNOME, Hyprland/dunst/mako/swaync, XFCE).
/// Silently no-ops on headless servers, root pacman hooks without a D-Bus session, or when notifications are disabled.
pub fn send_desktop_notification(title: &str, body: &str, critical: bool) -> bool {
    let has_session = env::var_os("DBUS_SESSION_BUS_ADDRESS")
        .filter(|v| !v.is_empty())
        .is_some()
        || env::var_os("WAYLAND_DISPLAY")
            .filter(|v| !v.is_empty())
            .is_some()
        || env::var_os("DISPLAY").filter(|v| !v.is_empty()).is_some();
    if !has_session {
        return false;
    }

    let urgency = if critical { "critical" } else { "normal" };
    let icon = if critical {
        "dialog-warning"
    } else {
        "aurshield"
    };

    Command::new("notify-send")
        .args([
            "--app-name=AurShield",
            &format!("--urgency={urgency}"),
            &format!("--icon={icon}"),
            title,
            body,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}
