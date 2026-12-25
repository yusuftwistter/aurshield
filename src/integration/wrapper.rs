use crate::analyzer::{scan_aur_diff, scan_aur_package};
use crate::aur::client::AurClient;
use crate::model::{Language, Severity};
use crate::report::terminal::print_report;
use colored::*;
use std::io::{self, Write};
use std::process::Command;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum WrapperError {
    #[error("Sistemde 'paru' veya 'yay' bulunamadı. Lütfen bir AUR yardımcısı kurun veya --helper ile belirtin.")]
    NoHelperFound,
    #[error("AUR taraması başarısız: {0}")]
    Scan(#[from] crate::analyzer::ScanError),
    #[error("AUR istemci hatası: {0}")]
    Aur(#[from] crate::aur::client::AurError),
    #[error("İşlem güvenlik nedeniyle iptal edildi.")]
    BlockedBySecurity,
    #[error("Yardımcı komut çalıştırılamadı: {0}")]
    Io(#[from] io::Error),
}

pub fn detect_aur_helper(preferred: Option<&str>) -> Result<String, WrapperError> {
    if let Some(helper) = preferred {
        if command_exists(helper) {
            return Ok(helper.to_string());
        }
        return Err(WrapperError::NoHelperFound);
    }

    // CachyOS ships paru by default; fall back to yay, pikaur, trizen.
    for candidate in ["paru", "yay", "pikaur", "trizen"] {
        if command_exists(candidate) {
            return Ok(candidate.to_string());
        }
    }
    Err(WrapperError::NoHelperFound)
}

/// Scans requested packages on AUR before passing them to paru/yay -S.
pub fn safe_install(
    packages: &[String],
    helper_override: Option<&str>,
    block_threshold: Severity,
    allow_risky: bool,
    lang: Language,
) -> Result<(), WrapperError> {
    let helper = detect_aur_helper(helper_override)?;
    let client = AurClient::new()?;

    let mut blocked_packages = Vec::new();
    for pkg in packages {
        match scan_aur_package(&client, pkg) {
            Ok(report) => {
                print_report(&report, lang);
                if report.verdict.meets_threshold(block_threshold) {
                    blocked_packages.push((pkg.clone(), report.verdict, report.score));
                }
            }
            Err(crate::analyzer::ScanError::Aur(crate::aur::client::AurError::NotFound(_))) => {
                // Not an AUR package (likely official Arch Linux / distro repo package)
                println!(
                    "{} '{}' resmi Arch/dağıtım deposunda olabilir (AUR'da bulunamadı), geçiş izni verildi.",
                    "[BİLGİ]".blue().bold(),
                    pkg
                );
            }
            Err(e) => return Err(WrapperError::Scan(e)),
        }
    }

    if !blocked_packages.is_empty() && !allow_risky {
        println!(
            "{}",
            "⚠ Güvenlik eşiği aşıldığı için kurulum durduruldu:"
                .bright_red()
                .bold()
        );
        for (pkg, verdict, score) in &blocked_packages {
            println!("  • {pkg} — Skor: {score}/100 ({})", verdict.label(lang));
        }

        if !confirm_override()? {
            return Err(WrapperError::BlockedBySecurity);
        }
    }

    println!(
        "{} {} -S {} çalıştırılıyor...",
        "[AURSHIELD]".green().bold(),
        helper,
        packages.join(" ")
    );

    let status = Command::new(&helper)
        .arg("-S")
        .args(packages)
        .status()?;

    if !status.success() {
        std::process::exit(status.code().unwrap_or(1));
    }

    Ok(())
}

/// Queries pending AUR updates via `<helper> -Qua`, scans both current PKGBUILDs and recent git diffs,
/// and only launches `<helper> -Syu` if safe or explicitly approved.
pub fn safe_upgrade(
    helper_override: Option<&str>,
    block_threshold: Severity,
    allow_risky: bool,
    lang: Language,
) -> Result<(), WrapperError> {
    let helper = detect_aur_helper(helper_override)?;
    let output = Command::new(&helper).args(["-Qua"]).output()?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let pending: Vec<String> = stdout
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .map(|s| s.to_string())
        .collect();

    if pending.is_empty() {
        println!(
            "{}",
            "✓ Bekleyen AUR güncellemesi yok. Resmi depolar güncellenebilir."
                .green()
                .bold()
        );
    } else {
        println!(
            "{} {} adet bekleyen AUR güncellemesi taranıyor...",
            "[AURSHIELD]".cyan().bold(),
            pending.len()
        );

        let client = AurClient::new()?;
        let mut risky = Vec::new();

        for pkg in &pending {
            let report = scan_aur_package(&client, pkg)?;
            print_report(&report, lang);
            if report.verdict.meets_threshold(block_threshold) {
                risky.push((pkg.clone(), report.score));
            }

            // Also inspect latest git diff if available
            if let Ok(diff_report) = scan_aur_diff(&client, pkg) {
                if !diff_report.findings.is_empty() {
                    print_report(&diff_report, lang);
                    if diff_report.verdict.meets_threshold(block_threshold) {
                        risky.push((format!("{pkg} (diff)"), diff_report.score));
                    }
                }
            }
        }

        if !risky.is_empty() && !allow_risky {
            println!(
                "{}",
                "⚠ Şüpheli güncelleme tespit edildiği için sistem yükseltmesi durduruldu:"
                    .bright_red()
                    .bold()
            );
            for (pkg, score) in &risky {
                println!("  • {pkg} (Skor: {score}/100)");
            }
            if !confirm_override()? {
                return Err(WrapperError::BlockedBySecurity);
            }
        }
    }

    let status = Command::new(&helper).arg("-Syu").status()?;
    if !status.success() {
        std::process::exit(status.code().unwrap_or(1));
    }
    Ok(())
}

fn confirm_override() -> Result<bool, io::Error> {
    print!("Riski kabul edip yine de devam etmek istiyor musunuz? [e/H]: ");
    io::stdout().flush()?;
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    let answer = input.trim().to_ascii_lowercase();
    Ok(answer == "e" || answer == "evet" || answer == "y" || answer == "yes")
}

fn command_exists(name: &str) -> bool {
    Command::new("which")
        .arg(name)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}
