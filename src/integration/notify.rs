use std::process::Command;

/// Sends a desktop notification via `notify-send` (supported on KDE Plasma, GNOME, Hyprland/dunst/mako/swaync, XFCE).
/// Silently no-ops on headless servers or when notifications are disabled.
pub fn send_desktop_notification(title: &str, body: &str, critical: bool) -> bool {
    let urgency = if critical { "critical" } else { "normal" };
    let icon = if critical {
        "dialog-warning"
    } else {
        "security-high"
    };

    Command::new("notify-send")
        .args([
            "--app-name=AurShield",
            &format!("--urgency={urgency}"),
            &format!("--icon={icon}"),
            title,
            body,
        ])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}
