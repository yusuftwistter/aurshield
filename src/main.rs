use aurshield::analyzer::{scan_aur_diff, scan_aur_package, scan_local_diff, scan_local_path};
use aurshield::aur::client::AurClient;
use aurshield::integration::hook::run_pacman_hook_check;
use aurshield::integration::wrapper::{safe_install, safe_upgrade};
use aurshield::model::{Language, Severity};
use aurshield::report::terminal::print_report;
use clap::{Parser, Subcommand, ValueEnum};
use colored::*;
use std::path::Path;
use std::process;

#[derive(Parser)]
#[command(
    name = "aurshield",
    version,
    about = "Arch Linux ve Arch tabanlı dağıtımlar için antivirüs & AUR güvenlik tarayıcısı"
)]
struct Cli {
    /// Rapor dili (tr veya en)
    #[arg(long, global = true, value_enum, default_value_t = LangArg::Tr)]
    lang: LangArg,

    /// JSON biçiminde çıktı üret
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Copy, Clone, ValueEnum)]
enum LangArg {
    Tr,
    En,
}

impl From<LangArg> for Language {
    fn from(value: LangArg) -> Self {
        match value {
            LangArg::Tr => Language::Tr,
            LangArg::En => Language::En,
        }
    }
}

#[derive(Copy, Clone, ValueEnum)]
enum SeverityArg {
    Low,
    Medium,
    High,
    Critical,
}

impl From<SeverityArg> for Severity {
    fn from(value: SeverityArg) -> Self {
        match value {
            SeverityArg::Low => Severity::Low,
            SeverityArg::Medium => Severity::Medium,
            SeverityArg::High => Severity::High,
            SeverityArg::Critical => Severity::Critical,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Bir veya daha fazla AUR paketini, yerel PKGBUILD/klasörü veya .pkg.tar.zst arşivini tarar
    Scan {
        /// AUR paket adları veya yerel dosya/dizin yolları
        #[arg(required = true)]
        targets: Vec<String>,

        /// Bu risk seviyesi ve üstünde sıfır dışı çıkış kodu (CI/script entegrasyonu için)
        #[arg(long, value_enum, default_value_t = SeverityArg::High)]
        fail_on: SeverityArg,
    },

    /// Paket güncellemelerindeki şüpheli değişiklikleri (diff) analiz eder
    Diff {
        /// AUR paketinin son git güncellemesini (HEAD~1 -> HEAD) analiz et
        #[arg(long)]
        aur: Option<String>,

        /// Yerel eski PKGBUILD veya dizin yolu
        old_path: Option<String>,

        /// Yerel yeni PKGBUILD veya dizin yolu
        new_path: Option<String>,
    },

    /// Paketleri önce tarar, güvenliyse paru veya yay ile kurar
    Install {
        /// Kurulacak paket adları
        #[arg(required = true)]
        packages: Vec<String>,

        /// Kullanılacak AUR yardımcısı (varsayılan: otomatik paru/yay)
        #[arg(long)]
        helper: Option<String>,

        /// Hangi risk seviyesinde kurulum durdurulsun
        #[arg(long, value_enum, default_value_t = SeverityArg::High)]
        block_on: SeverityArg,

        /// Riskli paketler için onay sormadan devam et
        #[arg(long)]
        allow_risky: bool,
    },

    /// Bekleyen tüm AUR güncellemelerini ve diff'lerini tarayıp sistemi güvenli yükseltir
    Upgrade {
        /// Kullanılacak AUR yardımcısı (varsayılan: otomatik paru/yay)
        #[arg(long)]
        helper: Option<String>,

        /// Hangi risk seviyesinde yükseltme durdurulsun
        #[arg(long, value_enum, default_value_t = SeverityArg::High)]
        block_on: SeverityArg,

        /// Riskli güncellemeler için onay sormadan devam et
        #[arg(long)]
        allow_risky: bool,
    },

    /// Pacman ALPM PreTransaction kancası (hook) yönetimi
    Hook {
        #[command(subcommand)]
        action: HookAction,
    },

    /// Yerel dosya veya .pkg.tar.zst arşivinin SHA-256 özetini MalwareBazaar / VirusTotal üzerinde sorgular
    Hash {
        /// İncelenecek dosya yolu
        file: String,
    },

    /// Arch Linux ve Arch tabanlı dağıtımlar için antivirüs taraması (Hızlı, Kurulu Uygulamalar, Süreçler, Manuel Yol, Tam Tarama)
    Av {
        #[command(subcommand)]
        action: AvAction,
    },

    /// Karantina kasası yönetimi (listele, karantinaya al, geri yükle, kalıcı sil)
    Quarantine {
        #[command(subcommand)]
        action: QuarantineAction,
    },

    /// Yerleşik virüs imza veritabanını (SHA-256/C2/URLhaus + seçilmiş YARA) ve varsa ClamAV'ı günceller
    UpdateDb {
        /// Yalnızca veritabanı 24 saatten eskiyse ve otomatik güncelleme açıksa sessizce günceller
        #[arg(long)]
        if_stale: bool,
    },

    /// Yerel bir AUR paketini ağsız ve $HOME gizli izole ortamda (Dahili Rust Sandbox veya bwrap) derler
    Sandbox {
        /// PKGBUILD içeren yerel paket klasörü
        pkg_dir: String,
    },

    /// GitHub Releases ve AUR üzerinden yeni AurShield sürümünü kontrol eder veya günceller
    SelfUpdate {
        /// Sadece yeni sürüm olup olmadığını kontrol et, kurulum yapma
        #[arg(long)]
        check: bool,
    },

    /// Gerçek zamanlı dosya izleme (inotify): İndirilenler, Masaüstü ve /tmp'ye düşen dosyaları anında tarar
    Watch {
        /// Varsayılan listeye ek olarak izlenecek klasörler
        #[arg(long = "path")]
        paths: Vec<String>,

        /// Gerçek zamanlı izlemeyi systemd --user servisi olarak kur ve başlat
        #[arg(long)]
        enable_service: bool,

        /// Gerçek zamanlı izleme servisini kapat
        #[arg(long)]
        disable_service: bool,

        /// İzleme servisinin durumunu göster
        #[arg(long)]
        status: bool,
    },

    /// Korumayı geçici olarak duraklatır (süreli, bilgisayar açılana kadar veya siz sürdürene kadar) ya da sürdürür
    Pause {
        /// Duraklatma süresi (dakika)
        #[arg(long)]
        minutes: Option<u32>,

        /// Bilgisayar yeniden başlatılana kadar duraklat
        #[arg(long)]
        until_reboot: bool,

        /// Siz tekrar açana kadar süresiz duraklat
        #[arg(long)]
        until_resume: bool,

        /// Duraklatmayı kaldır ve korumayı hemen sürdür
        #[arg(long)]
        resume: bool,

        /// Yalnızca duraklatma durumunu göster
        #[arg(long)]
        status: bool,
    },

    /// Yerel bir dosyayı SHA-256 özetiyle güvenilir listeye (allowlist) ekler, listeler veya kaldırır
    Allow {
        /// Güvenilir listeye eklenecek dosya yolu (SHA-256 değişirse uyarı otomatik geri döner)
        file: Option<String>,

        /// Güvenilir dosya listesini göster
        #[arg(long)]
        list: bool,

        /// Belirtilen yolu güvenilir listeden kaldır
        #[arg(long)]
        remove: Option<String>,
    },
}

#[derive(Subcommand)]
enum AvAction {
    /// Hızlı sistem & bellek taraması (/etc/ld.so.preload, cron, başlangıç betikleri, /tmp, İndirilenler, /proc)
    Quick {
        /// Koruma duraklatıldıysa bu taramayı sessizce atla (systemd arka plan zamanlayıcısı için)
        #[arg(long)]
        if_not_paused: bool,
    },
    /// Kurulu AUR uygulamaları, 3. parti depolar, aktif ikililer ve AppImage'ları tara
    Apps,
    /// AUR ve mağaza derleme önbelleklerini (~/.cache/paru/clone, ~/.cache/yay, pamac) isteğe bağlı tara
    Cache,
    /// Canlı bellek ve çalışan süreç taraması (/proc: fileless memfd, gizli madenci, LD_PRELOAD)
    Processes,
    /// Seçilen bir dosya veya klasörü manuel tara
    Path {
        /// Taranacak dosya veya klasör yolu
        target: String,
    },
    /// Tam sistem, bellek ve uygulama taraması
    Full,
    /// Otomatik arka plan taramasını (systemd --user timer) etkinleştir
    AutoEnable {
        /// Kaç saatte bir tarama yapılsın (varsayılan: 24)
        #[arg(long, default_value_t = 24)]
        hours: u32,
    },
    /// Otomatik arka plan taramasını kapat
    AutoDisable,
    /// Otomatik tarama zamanlayıcı durumunu göster
    AutoStatus,
}

#[derive(Subcommand)]
enum QuarantineAction {
    /// Karantinadaki dosyaları listele
    List,
    /// Şüpheli bir dosyayı karantinaya al
    Add {
        file: String,
        #[arg(long, default_value = "Kullanıcı tarafından karantinaya alındı")]
        reason: String,
    },
    /// Karantinadaki dosyayı eski konumuna geri yükle
    Restore { id: String },
    /// Karantinadaki dosyayı kalıcı olarak sil
    Delete { id: String },
}

#[derive(Subcommand)]
enum HookAction {
    /// /etc/pacman.d/hooks/00-aurshield.hook dosyasının içeriğini yazdırır
    Generate,
    /// Pacman PreTransaction hook tarafından çağrılır (stdin'den hedef paketleri okur)
    Check {
        #[arg(long, value_enum, default_value_t = SeverityArg::High)]
        fail_on: SeverityArg,
    },
}

fn main() {
    let cli = Cli::parse();
    let lang: Language = cli.lang.into();

    match cli.command {
        Commands::Scan { targets, fail_on } => {
            let threshold: Severity = fail_on.into();
            let mut reports = Vec::new();
            let mut client: Option<AurClient> = None;
            let mut had_error = false;
            let mut threshold_exceeded = false;

            for target in &targets {
                let path = Path::new(target);
                let result = if path.exists() {
                    scan_local_path(path)
                } else {
                    if client.is_none() {
                        match AurClient::new() {
                            Ok(c) => client = Some(c),
                            Err(e) => {
                                eprintln!("{} {e}", "[HATA]".red().bold());
                                process::exit(2);
                            }
                        }
                    }
                    scan_aur_package(client.as_ref().unwrap(), target)
                };

                match result {
                    Ok(report) => {
                        if report.verdict.meets_threshold(threshold) {
                            threshold_exceeded = true;
                        }
                        if !cli.json {
                            print_report(&report, lang);
                        }
                        reports.push(report);
                    }
                    Err(e) => {
                        eprintln!("{} '{}' taranamadı: {e}", "[HATA]".red().bold(), target);
                        had_error = true;
                    }
                }
            }

            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&reports).unwrap_or_else(|_| "[]".to_string())
                );
            }

            if had_error {
                process::exit(2);
            } else if threshold_exceeded {
                process::exit(1);
            }
        }

        Commands::Diff {
            aur,
            old_path,
            new_path,
        } => {
            let report_res = if let Some(pkg) = aur {
                match AurClient::new() {
                    Ok(client) => scan_aur_diff(&client, &pkg),
                    Err(e) => {
                        eprintln!("{} {e}", "[HATA]".red().bold());
                        process::exit(2);
                    }
                }
            } else if let (Some(old_p), Some(new_p)) = (old_path, new_path) {
                scan_local_diff(Path::new(&old_p), Path::new(&new_p))
            } else {
                eprintln!(
                    "{} '--aur <paket>' veya '<eski_yol> <yeni_yol>' belirtmelisiniz.",
                    "[HATA]".red().bold()
                );
                process::exit(2);
            };

            match report_res {
                Ok(report) => {
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&report).unwrap_or_default()
                        );
                    } else {
                        print_report(&report, lang);
                    }
                    if report.verdict.meets_threshold(Severity::High) {
                        process::exit(1);
                    }
                }
                Err(e) => {
                    eprintln!("{} Diff analizi başarısız: {e}", "[HATA]".red().bold());
                    process::exit(2);
                }
            }
        }

        Commands::Install {
            packages,
            helper,
            block_on,
            allow_risky,
        } => {
            if let Err(e) = safe_install(
                &packages,
                helper.as_deref(),
                block_on.into(),
                allow_risky,
                lang,
            ) {
                eprintln!("{} {e}", "[AURSHIELD]".bright_red().bold());
                process::exit(1);
            }
        }

        Commands::Upgrade {
            helper,
            block_on,
            allow_risky,
        } => {
            if let Err(e) = safe_upgrade(helper.as_deref(), block_on.into(), allow_risky, lang) {
                eprintln!("{} {e}", "[AURSHIELD]".bright_red().bold());
                process::exit(1);
            }
        }

        Commands::Hook { action } => match action {
            HookAction::Generate => {
                print!("{}", aurshield::integration::hook::build_hook_content("high"));
            }
            HookAction::Check { fail_on } => {
                let code = run_pacman_hook_check(fail_on.into(), lang);
                process::exit(code);
            }
        },

        Commands::Hash { file } => {
            let path = Path::new(&file);
            match aurshield::analyzer::threat_intel::sha256_file(path) {
                Ok(hash) => {
                    let summary =
                        aurshield::analyzer::threat_intel::lookup_hash_reputation(&file, &hash);
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&summary).unwrap_or_default()
                        );
                    } else {
                        println!("{} {}", "SHA-256:".bold().cyan(), summary.sha256);
                        println!(
                            "{} {}",
                            "MalwareBazaar:".bold(),
                            summary.malwarebazaar_status
                        );
                        println!("{} {}", "VirusTotal:".bold(), summary.virustotal_status);
                        if !summary.findings.is_empty() {
                            let report = aurshield::model::ScanReport::from_findings(
                                file,
                                aurshield::model::ScanTargetKind::PackageArchive,
                                None,
                                vec![summary.sha256],
                                summary.findings,
                            );
                            print_report(&report, lang);
                            process::exit(1);
                        }
                    }
                }
                Err(e) => {
                    eprintln!("{} Dosya okunamadı: {e}", "[HATA]".red().bold());
                    process::exit(2);
                }
            }
        }

        Commands::Av { action } => {
            use aurshield::analyzer::system_scan::{run_system_scan, AvScanMode};
            use aurshield::integration::autostart::{configure_auto_scan, get_auto_scan_status};
            use aurshield::settings::AppSettings;

            let mut settings = AppSettings::load();
            match action {
                AvAction::Quick {
                    if_not_paused: true,
                } if aurshield::integration::pause::is_pause_active() => {
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::json!({"skipped": true, "reason": "protection_paused"})
                        );
                    } else {
                        println!(
                            "{} Koruma duraklatıldı; otomatik arka plan taraması atlandı. Sürdürmek için: aurshield pause --resume",
                            "[OTOMATİK TARAMA]".yellow().bold()
                        );
                    }
                }
                AvAction::Quick { .. }
                | AvAction::Apps
                | AvAction::Cache
                | AvAction::Processes
                | AvAction::Path { .. }
                | AvAction::Full => {
                    let mode = match action {
                        AvAction::Quick { .. } => AvScanMode::Quick,
                        AvAction::Apps => AvScanMode::InstalledApps,
                        AvAction::Cache => AvScanMode::AurCache,
                        AvAction::Processes => AvScanMode::Processes,
                        AvAction::Path { target } => AvScanMode::ManualPath(target),
                        AvAction::Full => AvScanMode::Full,
                        _ => unreachable!(),
                    };
                    let av_report = run_system_scan(mode, &settings);
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&av_report).unwrap_or_default()
                        );
                    } else {
                        println!(
                            "{} {} ({} dosya, {} uygulama, {} ms)",
                            "[ANTİVİRÜS]".bold().cyan(),
                            av_report.target_summary,
                            av_report.files_scanned,
                            av_report.apps_checked,
                            av_report.duration_ms
                        );
                        let scan_report = aurshield::model::ScanReport::from_findings(
                            av_report.target_summary.clone(),
                            aurshield::model::ScanTargetKind::LocalDirectory,
                            None,
                            av_report.scanned_locations.clone(),
                            av_report.findings.clone(),
                        );
                        print_report(&scan_report, lang);
                    }
                    if av_report.threats_found > 0 {
                        process::exit(1);
                    }
                }
                AvAction::AutoEnable { hours } => {
                    settings.auto_scan_background = true;
                    settings.auto_scan_interval_hours = hours;
                    let _ = settings.save();
                    match configure_auto_scan(true, hours) {
                        Ok(st) => println!("{} {}", "[OTOMATİK TARAMA]".green().bold(), st.message),
                        Err(e) => {
                            eprintln!("{} {e}", "[HATA]".red().bold());
                            process::exit(2);
                        }
                    }
                }
                AvAction::AutoDisable => {
                    settings.auto_scan_background = false;
                    let _ = settings.save();
                    match configure_auto_scan(false, settings.auto_scan_interval_hours) {
                        Ok(st) => println!("{} {}", "[OTOMATİK TARAMA]".yellow().bold(), st.message),
                        Err(e) => {
                            eprintln!("{} {e}", "[HATA]".red().bold());
                            process::exit(2);
                        }
                    }
                }
                AvAction::AutoStatus => {
                    let st = get_auto_scan_status(settings.auto_scan_interval_hours);
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
                    } else {
                        println!(
                            "{} {} (Sıklık: {} saat | Zamanlayıcı: {})",
                            "[OTOMATİK TARAMA]".cyan().bold(),
                            st.message,
                            st.interval_hours,
                            st.unit_path
                        );
                    }
                }
            }
        }

        Commands::Quarantine { action } => {
            use aurshield::analyzer::quarantine::{
                delete_quarantine, list_quarantine, quarantine_file, restore_quarantine,
            };
            match action {
                QuarantineAction::List => {
                    let entries = list_quarantine();
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&entries).unwrap_or_default()
                        );
                    } else if entries.is_empty() {
                        println!("{}", "✓ Karantina kasası boş.".green());
                    } else {
                        for e in entries {
                            println!(
                                "{}  {}  ({} | {})",
                                e.id.cyan().bold(),
                                e.original_path,
                                e.reason.yellow(),
                                e.quarantined_at
                            );
                        }
                    }
                }
                QuarantineAction::Add { file, reason } => {
                    match quarantine_file(Path::new(&file), &reason) {
                        Ok(entry) => println!(
                            "{} '{}' karantinaya alındı (ID: {})",
                            "[KARANTİNA]".green().bold(),
                            entry.original_path,
                            entry.id
                        ),
                        Err(e) => {
                            eprintln!("{} {e}", "[HATA]".red().bold());
                            process::exit(2);
                        }
                    }
                }
                QuarantineAction::Restore { id } => match restore_quarantine(&id) {
                    Ok(entry) => println!(
                        "{} '{}' geri yüklendi.",
                        "[KARANTİNA]".green().bold(),
                        entry.original_path
                    ),
                    Err(e) => {
                        eprintln!("{} {e}", "[HATA]".red().bold());
                        process::exit(2);
                    }
                },
                QuarantineAction::Delete { id } => match delete_quarantine(&id) {
                    Ok(()) => println!("{} '{}' kalıcı olarak silindi.", "[KARANTİNA]".yellow().bold(), id),
                    Err(e) => {
                        eprintln!("{} {e}", "[HATA]".red().bold());
                        process::exit(2);
                    }
                },
            }
        }

        Commands::UpdateDb { if_stale } => {
            if if_stale {
                let settings = aurshield::settings::AppSettings::load();
                if !settings.auto_update_signatures {
                    return;
                }
                if let Some(Ok(st)) = aurshield::analyzer::sig_db::maybe_auto_update_if_stale(24) {
                    println!(
                        "{} Otomatik güncelleme tamamlandı: {} SHA-256, {} C2 IP, {} alan adı.",
                        "[İMZA DB]".green().bold(),
                        st.hash_count,
                        st.bad_ip_count,
                        st.bad_domain_count
                    );
                }
                return;
            }
            println!(
                "{} Yerleşik virüs imza veritabanı atomik olarak güncelleniyor (SHA-256 + C2 IP + URLhaus + YARA)...",
                "[İMZA DB]".cyan().bold()
            );
            match aurshield::analyzer::sig_db::update_local_signature_db() {
                Ok(st) => println!(
                    "{} Yerleşik imza veritabanı güncel: {} SHA-256 hash, {} zararlı C2 IP, {} zararlı alan adı ({}).",
                    "[İMZA DB]".green().bold(),
                    st.hash_count,
                    st.bad_ip_count,
                    st.bad_domain_count,
                    st.db_dir
                ),
                Err(e) => {
                    eprintln!("{} Yerleşik imza güncellenemedi: {e}", "[UYARI]".yellow().bold());
                }
            }
            if aurshield::analyzer::clamav::get_clamav_status().installed {
                match aurshield::analyzer::clamav::update_clamav_database(false) {
                    Ok(msg) => println!("{} {msg}", "[CLAMAV]".green().bold()),
                    Err(e) => eprintln!("{} {e}", "[CLAMAV]".yellow().bold()),
                }
            }
            let yara_count = aurshield::analyzer::yara_rules::load_all_rules().len();
            println!(
                "{} {} aktif YARA kuralı yüklü (~/.config/aurshield/rules/*.yar).",
                "[YARA]".cyan().bold(),
                yara_count
            );
        }

        Commands::Sandbox { pkg_dir } => {
            let backend = aurshield::integration::sandbox::sandbox_backend_name();
            println!(
                "{} '{}' ağsız ve $HOME gizli izole ortamda ({backend}) derleniyor...",
                "[SANDBOX]".cyan().bold(),
                pkg_dir
            );
            match aurshield::integration::sandbox::run_sandboxed_makepkg(Path::new(&pkg_dir)) {
                Ok(()) => println!(
                    "{} İzole derleme başarıyla tamamlandı ({backend}).",
                    "[SANDBOX]".green().bold()
                ),
                Err(e) => {
                    eprintln!("{} {e}", "[HATA]".red().bold());
                    process::exit(1);
                }
            }
        }

        Commands::SelfUpdate { check } => {
            println!(
                "{} GitHub Releases & AUR üzerinden yeni AurShield sürümü kontrol ediliyor...",
                "[GÜNCELLEME]".cyan().bold()
            );
            match aurshield::integration::app_update::check_for_app_update(true) {
                Ok(info) => {
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&info).unwrap_or_default()
                        );
                        return;
                    }
                    if !info.update_available {
                        println!(
                            "{} AurShield güncel: v{} (en son sürüm: v{}).",
                            "[GÜNCEL]".green().bold(),
                            info.current_version,
                            info.latest_version
                        );
                        return;
                    }
                    println!(
                        "{} Yeni AurShield sürümü mevcut: v{} -> v{} (Kaynak: {})",
                        "[YENİ SÜRÜM]".yellow().bold(),
                        info.current_version,
                        info.latest_version,
                        if info.aur_published {
                            "AUR / GitHub"
                        } else {
                            "GitHub Releases"
                        }
                    );
                    if check {
                        println!("  İndirme sayfası: {}", info.release_url);
                        return;
                    }
                    match aurshield::integration::app_update::apply_app_update(&info, true) {
                        Ok(msg) => println!("{} {msg}", "[TAMAM]".green().bold()),
                        Err(e) => {
                            eprintln!("{} {e}", "[HATA]".red().bold());
                            process::exit(1);
                        }
                    }
                }
                Err(e) => {
                    eprintln!("{} {e}", "[HATA]".red().bold());
                    process::exit(1);
                }
            }
        }

        Commands::Watch {
            paths,
            enable_service,
            disable_service,
            status,
        } => {
            use aurshield::analyzer::system_scan::scan_file_for_watch;
            use aurshield::integration::watch::{
                configure_watch_service, default_watch_paths, get_watch_service_status,
                run_watch_loop,
            };
            use aurshield::settings::AppSettings;
            use std::collections::HashMap;
            use std::sync::atomic::AtomicBool;
            use std::sync::Arc;
            use std::time::{Duration, Instant};

            if enable_service {
                match configure_watch_service(true) {
                    Ok(st) => {
                        if cli.json {
                            println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
                        } else {
                            println!("{} {}", "[İZLEME]".green().bold(), st.message);
                        }
                    }
                    Err(e) => {
                        eprintln!("{} {e}", "[HATA]".red().bold());
                        process::exit(1);
                    }
                }
                return;
            }
            if disable_service {
                match configure_watch_service(false) {
                    Ok(st) => {
                        if cli.json {
                            println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
                        } else {
                            println!("{} {}", "[İZLEME]".yellow().bold(), st.message);
                        }
                    }
                    Err(e) => {
                        eprintln!("{} {e}", "[HATA]".red().bold());
                        process::exit(1);
                    }
                }
                return;
            }
            if status {
                let st = get_watch_service_status();
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
                } else {
                    println!(
                        "{} {} (Servis: {})",
                        "[İZLEME]".cyan().bold(),
                        st.message,
                        st.unit_path
                    );
                }
                return;
            }

            let watch_paths: Vec<std::path::PathBuf> = if paths.is_empty() {
                default_watch_paths()
            } else {
                paths.iter().map(std::path::PathBuf::from).collect()
            };
            if watch_paths.is_empty() {
                eprintln!(
                    "{} İzlenecek klasör bulunamadı. --path <klasör> ile yol belirtebilirsiniz.",
                    "[HATA]".red().bold()
                );
                process::exit(1);
            }
            let mut settings = AppSettings::load();
            let mut settings_loaded_at = Instant::now();
            println!(
                "{} Gerçek zamanlı izleme başladı ({} klasör). Çıkmak için Ctrl+C.",
                "[İZLEME]".green().bold(),
                watch_paths.len()
            );
            for p in &watch_paths {
                println!("  • {}", p.display());
            }
            let mut recent: HashMap<std::path::PathBuf, Instant> = HashMap::new();
            let result = run_watch_loop(&watch_paths, Arc::new(AtomicBool::new(false)), |file| {
                if aurshield::integration::pause::is_pause_active() {
                    return;
                }
                let Ok(meta) = std::fs::metadata(file) else {
                    return;
                };
                if meta.len() == 0 {
                    return;
                }
                let now = Instant::now();
                if settings_loaded_at.elapsed() >= Duration::from_secs(5) {
                    settings = AppSettings::load();
                    settings_loaded_at = now;
                }
                if let Some(prev) = recent.get(file) {
                    if now.duration_since(*prev) < Duration::from_secs(3) {
                        return;
                    }
                }
                if recent.len() > 2048 {
                    recent.retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(30));
                }
                recent.insert(file.to_path_buf(), now);
                let scan_start = Instant::now();
                let findings = scan_file_for_watch(file, &settings);
                let actionables: Vec<_> = findings
                    .iter()
                    .filter(|f| f.is_actionable_threat())
                    .collect();
                if actionables.is_empty() {
                    return;
                }
                let warnings_found = findings.iter().filter(|f| f.is_advisory_warning()).count();
                let threat_points: u32 = actionables.iter().map(|f| f.points).sum();
                let score = threat_points.min(100);
                let max_sev = actionables.iter().map(|f| f.severity).max();
                let verdict = aurshield::model::Verdict::from_score_and_max(score, max_sev);
                aurshield::analyzer::quarantine::append_history(
                    aurshield::analyzer::quarantine::ScanHistoryEntry {
                        id: format!("RT-{}", chrono::Utc::now().timestamp_millis()),
                        timestamp: chrono::Utc::now()
                            .format("%Y-%m-%d %H:%M:%S UTC")
                            .to_string(),
                        mode: "realtime".to_string(),
                        target: format!("Gerçek Zamanlı Koruma: {}", file.display()),
                        manual_path: Some(file.display().to_string()),
                        items_scanned: 1,
                        files_scanned: 1,
                        apps_checked: 0,
                        threats_found: actionables.len(),
                        warnings_found,
                        score,
                        verdict,
                        duration_ms: scan_start.elapsed().as_millis() as u64,
                        cancelled: false,
                        scanned_locations: vec![file.display().to_string()],
                        findings: findings.iter().take(50).cloned().collect(),
                    },
                );
                println!(
                    "{} {} ({} tehdit)",
                    "[TEHDİT]".red().bold(),
                    file.display(),
                    actionables.len()
                );
                for f in &actionables {
                    println!(
                        "  [{}] [{}] {}",
                        f.severity.label(lang),
                        f.rule_id,
                        match lang {
                            Language::Tr => &f.title_tr,
                            Language::En => &f.title_en,
                        }
                    );
                }
                if settings.notifications_enabled {
                    let title = "AurShield — Gerçek Zamanlı Tehdit Yakalandı!".to_string();
                    let body = format!(
                        "{}: {} tehdit bulundu ({}). Karantina için AurShield'i açın.",
                        file.display(),
                        actionables.len(),
                        actionables[0].rule_id
                    );
                    aurshield::integration::notify::send_desktop_notification(&title, &body, true);
                }
            });
            if let Err(e) = result {
                eprintln!("{} {e}", "[HATA]".red().bold());
                process::exit(1);
            }
        }

        Commands::Pause {
            minutes,
            until_reboot,
            until_resume,
            resume,
            status,
        } => {
            use aurshield::integration::pause::{
                get_pause_status, pause_protection, resume_protection, PauseMode, PauseStatus,
            };

            let render = |st: &PauseStatus| {
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(st).unwrap_or_default());
                    return;
                }
                let msg = match lang {
                    Language::Tr => &st.message_tr,
                    Language::En => &st.message_en,
                };
                if st.active {
                    if let Some(secs) = st.remaining_seconds {
                        let mins = (secs + 59) / 60;
                        println!(
                            "{} {} (kalan: ~{} dk)",
                            "[KORUMA DURAKLATILDI]".yellow().bold(),
                            msg,
                            mins
                        );
                    } else {
                        println!("{} {}", "[KORUMA DURAKLATILDI]".yellow().bold(), msg);
                    }
                    println!("  Sürdürmek için: aurshield pause --resume");
                } else {
                    println!("{} {}", "[KORUMA]".green().bold(), msg);
                }
            };

            let outcome: Result<PauseStatus, String> = if resume {
                resume_protection()
            } else if let Some(mins) = minutes {
                pause_protection(PauseMode::Timed, Some(mins))
            } else if until_reboot {
                pause_protection(PauseMode::UntilReboot, None)
            } else if until_resume {
                pause_protection(PauseMode::UntilResume, None)
            } else {
                let _ = status;
                Ok(get_pause_status())
            };

            match outcome {
                Ok(st) => render(&st),
                Err(e) => {
                    eprintln!("{} {e}", "[HATA]".red().bold());
                    process::exit(2);
                }
            }
        }

        Commands::Allow { file, list, remove } => {
            use aurshield::settings::{trust_local_file, AppSettings};

            if let Some(rm_path) = remove {
                let mut settings = AppSettings::load();
                let target_canon = std::fs::canonicalize(&rm_path)
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|_| rm_path.trim().to_string());
                let before = settings.trusted_files.len();
                settings
                    .trusted_files
                    .retain(|e| e.path != target_canon && e.path != rm_path.trim());
                let removed = before.saturating_sub(settings.trusted_files.len());
                if let Err(e) = settings.save() {
                    eprintln!("{} Ayarlar kaydedilemedi: {e}", "[HATA]".red().bold());
                    process::exit(2);
                }
                if cli.json {
                    println!(
                        "{}",
                        serde_json::json!({ "removed": removed, "path": target_canon })
                    );
                } else if removed > 0 {
                    println!(
                        "{} '{}' güvenilir listeden kaldırıldı.",
                        "[ALLOWLIST]".green().bold(),
                        target_canon
                    );
                } else {
                    println!(
                        "{} '{}' güvenilir listede bulunamadı.",
                        "[ALLOWLIST]".yellow().bold(),
                        target_canon
                    );
                }
            } else if list || file.is_none() {
                let settings = AppSettings::load();
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&settings.trusted_files).unwrap_or_default()
                    );
                } else if settings.trusted_files.is_empty() {
                    println!(
                        "{} Henüz SHA-256 ile güvenilen yerel dosya yok. Eklemek için: aurshield allow <dosya>",
                        "[ALLOWLIST]".cyan().bold()
                    );
                } else {
                    println!(
                        "{} SHA-256 sabitlemeli güvenilir dosyalar ({}):",
                        "[ALLOWLIST]".cyan().bold(),
                        settings.trusted_files.len()
                    );
                    for entry in &settings.trusted_files {
                        let short_sha: String = entry.sha256.chars().take(16).collect();
                        println!(
                            "  • {}  (sha256: {}… | {})",
                            entry.path.bold(),
                            short_sha.dimmed(),
                            entry.added_at.dimmed()
                        );
                    }
                }
            } else if let Some(target_file) = file {
                match trust_local_file(Path::new(&target_file)) {
                    Ok(entry) => {
                        if cli.json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&entry).unwrap_or_default()
                            );
                        } else {
                            println!(
                                "{} '{}' güvenilir listeye eklendi (SHA-256: {}).",
                                "[ALLOWLIST]".green().bold(),
                                entry.path,
                                entry.sha256
                            );
                            println!(
                                "  Not: Dosyada 1 bayt bile değişiklik olursa SHA-256 değişir ve AurShield otomatik yeniden uyarır."
                            );
                        }
                    }
                    Err(e) => {
                        eprintln!("{} {e}", "[HATA]".red().bold());
                        process::exit(2);
                    }
                }
            }
        }
    }
}
