use aurshield::analyzer::{scan_aur_diff, scan_aur_package, scan_local_diff, scan_local_path};
use aurshield::aur::client::AurClient;
use aurshield::integration::hook::{run_pacman_hook_check, PACMAN_HOOK_TEMPLATE};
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
    about = "Arch Linux ve CachyOS için AUR & paket güvenlik tarayıcısı"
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
                print!("{PACMAN_HOOK_TEMPLATE}");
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
    }
}
