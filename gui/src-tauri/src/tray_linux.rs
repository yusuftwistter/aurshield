use ksni::blocking::{Handle, TrayMethods};
use ksni::menu::StandardItem;
use ksni::{Category, Icon, MenuItem, Status, ToolTip, Tray};
use std::fs;
use std::path::PathBuf;
use tauri::{AppHandle, Emitter};

pub struct LinuxTrayState {
    pub handle: Option<Handle<AurShieldTray>>,
}

pub struct AurShieldTray {
    app: AppHandle,
    socket_path: PathBuf,
    icon_name: String,
    icon_pixmap: Vec<Icon>,
    paused: bool,
}

fn detect_installed_theme_icon_name() -> String {
    let mut candidates = vec![
        PathBuf::from("/usr/share/icons/hicolor/scalable/apps/aurshield.svg"),
        PathBuf::from("/usr/share/icons/hicolor/48x48/apps/aurshield.png"),
        PathBuf::from("/usr/share/icons/hicolor/128x128/apps/aurshield.png"),
        PathBuf::from("/usr/share/pixmaps/aurshield.png"),
    ];
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        candidates.push(home.join(".local/share/icons/hicolor/scalable/apps/aurshield.svg"));
        candidates.push(home.join(".local/share/icons/hicolor/48x48/apps/aurshield.png"));
        candidates.push(home.join(".local/share/icons/hicolor/128x128/apps/aurshield.png"));
    }
    if candidates.iter().any(|p| p.is_file()) {
        "aurshield".to_string()
    } else {
        // Leave IconName empty so KDE Plasma / GNOME / Waybar always renders icon_pixmap
        // instead of a broken-icon placeholder when running as AppImage or portable build.
        String::new()
    }
}

impl AurShieldTray {
    pub fn new(app: AppHandle, socket_path: PathBuf, icon_pixmap: Vec<Icon>) -> Self {
        let paused = aurshield::integration::pause::is_pause_active();
        let icon_name = detect_installed_theme_icon_name();
        Self {
            app,
            socket_path,
            icon_name,
            icon_pixmap,
            paused,
        }
    }

    pub fn set_paused(&mut self, paused: bool) {
        self.paused = paused;
    }
}

/// Converts Tauri's RGBA8 window icon into ksni's ARGB32 (network byte order) pixmap.
pub fn tauri_icon_to_ksni(icon: &tauri::image::Image<'_>) -> Vec<Icon> {
    let width = icon.width() as i32;
    let height = icon.height() as i32;
    let rgba = icon.rgba();
    if width <= 0 || height <= 0 || rgba.len() % 4 != 0 {
        return Vec::new();
    }
    let mut argb = Vec::with_capacity(rgba.len());
    for px in rgba.chunks_exact(4) {
        // RGBA -> ARGB
        argb.push(px[3]);
        argb.push(px[0]);
        argb.push(px[1]);
        argb.push(px[2]);
    }
    vec![Icon {
        width,
        height,
        data: argb,
    }]
}

impl Tray for AurShieldTray {
    fn id(&self) -> String {
        "org.aurshield.desktop".to_string()
    }

    fn category(&self) -> Category {
        Category::SystemServices
    }

    fn title(&self) -> String {
        "AurShield".to_string()
    }

    fn status(&self) -> Status {
        Status::Active
    }

    fn icon_name(&self) -> String {
        self.icon_name.clone()
    }

    fn icon_pixmap(&self) -> Vec<Icon> {
        self.icon_pixmap.clone()
    }

    fn tool_tip(&self) -> ToolTip {
        let description = if self.paused {
            "AurShield — Koruma geçici olarak duraklatıldı (Açmak için sol tıklayın)".to_string()
        } else {
            "AurShield — Arch Linux Antivirüs & Güvenlik Kalkanı (Açmak için sol tıklayın)"
                .to_string()
        };
        ToolTip {
            icon_name: "aurshield".to_string(),
            icon_pixmap: Vec::new(),
            title: "AurShield".to_string(),
            description,
        }
    }

    /// Left-click on KDE Plasma / GNOME AppIndicator / Waybar / XFCE / Cosmic:
    /// always shows, unminimizes, and focuses the main AurShield window instead of opening the menu.
    fn activate(&mut self, _x: i32, _y: i32, _xdg_token: Option<String>) {
        crate::show_main_window(&self.app);
    }

    /// Middle-click also raises the main window for convenience.
    fn secondary_activate(&mut self, _x: i32, _y: i32, _xdg_token: Option<String>) {
        crate::show_main_window(&self.app);
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let pause_item = if self.paused {
            StandardItem {
                label: "Korumayı Sürdür".to_string(),
                icon_name: "media-playback-start".to_string(),
                activate: Box::new(|this: &mut Self, _| {
                    if let Ok(st) = aurshield::integration::pause::resume_protection() {
                        this.paused = st.active;
                        let _ = this.app.emit("pause-status-changed", st);
                    }
                }),
                ..Default::default()
            }
        } else {
            StandardItem {
                label: "Korumayı Duraklat (1 Saat)".to_string(),
                icon_name: "media-playback-pause".to_string(),
                activate: Box::new(|this: &mut Self, _| {
                    if let Ok(st) = aurshield::integration::pause::pause_protection(
                        aurshield::integration::pause::PauseMode::Timed,
                        Some(60),
                    ) {
                        this.paused = st.active;
                        let _ = this.app.emit("pause-status-changed", st);
                    }
                }),
                ..Default::default()
            }
        };

        vec![
            StandardItem {
                label: "AurShield'i Aç".to_string(),
                icon_name: "aurshield".to_string(),
                activate: Box::new(|this: &mut Self, _| {
                    crate::show_main_window(&this.app);
                }),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "Hızlı Virüs Taraması Başlat".to_string(),
                icon_name: "system-search".to_string(),
                activate: Box::new(|this: &mut Self, _| {
                    crate::show_main_window(&this.app);
                    let _ = this.app.emit("tray-start-quick-scan", ());
                }),
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            pause_item.into(),
            StandardItem {
                label: "Güncellemeleri Kontrol Et".to_string(),
                icon_name: "system-software-update".to_string(),
                activate: Box::new(|this: &mut Self, _| {
                    crate::show_main_window(&this.app);
                    let handle = this.app.clone();
                    std::thread::spawn(move || {
                        if let Ok(info) =
                            aurshield::integration::app_update::check_for_app_update(true)
                        {
                            let _ = handle.emit("app-update-checked", info);
                        }
                    });
                }),
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            StandardItem {
                label: "Çıkış".to_string(),
                icon_name: "application-exit".to_string(),
                activate: Box::new(|this: &mut Self, _| {
                    let _ = fs::remove_file(&this.socket_path);
                    this.app.exit(0);
                }),
                ..Default::default()
            }
            .into(),
        ]
    }
}

/// Spawns the native D-Bus StatusNotifierItem tray service so left-click triggers `Activate`
/// (opening the window) and right-click opens the context menu cleanly on KDE Plasma, GNOME,
/// Waybar/Hyprland, XFCE, and Cosmic.
pub fn spawn_linux_tray(app: &AppHandle, socket_path: PathBuf) -> Option<Handle<AurShieldTray>> {
    let icon_pixmap = app
        .default_window_icon()
        .map(tauri_icon_to_ksni)
        .unwrap_or_default();
    let tray = AurShieldTray::new(app.clone(), socket_path, icon_pixmap);
    match tray.assume_sni_available(true).spawn() {
        Ok(handle) => Some(handle),
        Err(err) => {
            eprintln!("[AurShield] StatusNotifierItem tray başlatılamadı: {err}");
            None
        }
    }
}

/// Updates the Linux tray's paused indicator & context menu item when pause state changes from GUI.
pub fn sync_linux_tray_paused(state: &LinuxTrayState, paused: bool) {
    if let Some(ref handle) = state.handle {
        let _ = handle.update(move |tray| {
            tray.set_paused(paused);
        });
    }
}
