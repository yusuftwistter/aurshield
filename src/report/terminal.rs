use crate::model::{Language, ScanReport, Severity, Verdict};
use chrono::{DateTime, Utc};
use colored::*;

pub fn print_report(report: &ScanReport, lang: Language) {
    let divider = "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━";
    println!("{}", divider.dimmed());

    let title_label = match lang {
        Language::Tr => "AURSHIELD GÜVENLİK RAPORU",
        Language::En => "AURSHIELD SECURITY REPORT",
    };
    println!("{}  {}", title_label.bold().cyan(), report.target.bold().white());

    if let Some(ref info) = report.aur_info {
        let maintainer = info.maintainer.as_deref().unwrap_or(match lang {
            Language::Tr => "YOK (Orphan)",
            Language::En => "NONE (Orphan)",
        });
        let submitted = format_ts(info.first_submitted);
        let updated = format_ts(info.last_modified);

        match lang {
            Language::Tr => {
                println!(
                    "  Sürüm: {} | Bakımcı: {} | Oy: {} | Popülerlik: {:.2}",
                    info.version.white(),
                    maintainer.yellow(),
                    info.num_votes,
                    info.popularity
                );
                println!("  İlk gönderim: {submitted} | Son güncelleme: {updated}");
            }
            Language::En => {
                println!(
                    "  Version: {} | Maintainer: {} | Votes: {} | Popularity: {:.2}",
                    info.version.white(),
                    maintainer.yellow(),
                    info.num_votes,
                    info.popularity
                );
                println!("  First submitted: {submitted} | Last modified: {updated}");
            }
        }
    }

    if !report.scanned_files.is_empty() {
        let label = match lang {
            Language::Tr => "Taranan dosyalar",
            Language::En => "Scanned files",
        };
        println!("  {}: {}", label.dimmed(), report.scanned_files.join(", "));
    }

    println!("{}", divider.dimmed());

    // Risk bar and verdict
    let bar = render_risk_bar(report.score);
    let verdict_text = colorize_verdict(report.verdict, lang);
    let score_label = match lang {
        Language::Tr => "Risk Skoru",
        Language::En => "Risk Score",
    };
    println!(
        "  {}: {}/100  {}   [{}]",
        score_label.bold(),
        report.score,
        bar,
        verdict_text
    );
    println!();

    if report.findings.is_empty() {
        let msg = match lang {
            Language::Tr => "  ✓ Şüpheli bir bulgu tespit edilmedi.",
            Language::En => "  ✓ No suspicious findings detected.",
        };
        println!("{}", msg.green().bold());
        println!("{}\n", divider.dimmed());
        return;
    }

    let findings_header = match lang {
        Language::Tr => format!("  Bulgular ({}):", report.findings.len()),
        Language::En => format!("  Findings ({}):", report.findings.len()),
    };
    println!("{}", findings_header.bold());
    println!();

    for f in &report.findings {
        let sev_badge = colorize_severity(f.severity, lang);
        let loc = match (&f.file, f.line) {
            (Some(file), Some(line)) => format!(" ({file}:{line})"),
            (Some(file), None) => format!(" ({file})"),
            _ => String::new(),
        };

        println!(
            "  {} [{}] {}{}",
            sev_badge,
            f.rule_id.dimmed(),
            f.title(lang).bold(),
            loc.dimmed()
        );
        println!("    {}", f.explanation(lang));
        if let Some(ref snip) = f.snippet {
            println!("    {} {}", "→".dimmed(), snip.italic().bright_black());
        }
        println!();
    }

    println!("{}\n", divider.dimmed());
}

fn colorize_severity(sev: Severity, lang: Language) -> ColoredString {
    let txt = format!("[{}]", sev.label(lang));
    match sev {
        Severity::Info => txt.blue(),
        Severity::Low => txt.cyan(),
        Severity::Medium => txt.yellow().bold(),
        Severity::High => txt.bright_red().bold(),
        Severity::Critical => txt.on_red().white().bold(),
    }
}

fn colorize_verdict(verdict: Verdict, lang: Language) -> ColoredString {
    let txt = verdict.label(lang);
    match verdict {
        Verdict::Safe => txt.green().bold(),
        Verdict::Low => txt.cyan().bold(),
        Verdict::Medium => txt.yellow().bold(),
        Verdict::High => txt.bright_red().bold(),
        Verdict::Critical => txt.on_red().white().bold(),
    }
}

fn render_risk_bar(score: u32) -> String {
    let filled = ((score as usize) * 20 / 100).min(20);
    let empty = 20 - filled;
    let bar = format!("{}{}", "█".repeat(filled), "░".repeat(empty));
    if score >= 80 {
        bar.red().bold().to_string()
    } else if score >= 60 {
        bar.bright_red().to_string()
    } else if score >= 35 {
        bar.yellow().to_string()
    } else {
        bar.green().to_string()
    }
}

fn format_ts(ts: i64) -> String {
    DateTime::<Utc>::from_timestamp(ts, 0)
        .map(|dt| dt.format("%Y-%m-%d").to_string())
        .unwrap_or_else(|| "-".to_string())
}
