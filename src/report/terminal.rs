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

    let mut cnt_crit = 0usize;
    let mut cnt_high = 0usize;
    let mut cnt_med = 0usize;
    let mut cnt_low = 0usize;
    let mut cnt_info = 0usize;
    for f in &report.findings {
        match f.severity {
            Severity::Critical => cnt_crit += 1,
            Severity::High => cnt_high += 1,
            Severity::Medium => cnt_med += 1,
            Severity::Low => cnt_low += 1,
            Severity::Info => cnt_info += 1,
        }
    }
    let breakdown = match lang {
        Language::Tr => format!(
            "  Dağılım: {cnt_crit} Kritik, {cnt_high} Yüksek, {cnt_med} Orta, {cnt_low} Düşük, {cnt_info} Bilgi"
        ),
        Language::En => format!(
            "  Breakdown: {cnt_crit} Critical, {cnt_high} High, {cnt_med} Medium, {cnt_low} Low, {cnt_info} Info"
        ),
    };
    println!("{}", breakdown.dimmed());
    println!();

    let main_findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.severity != Severity::Info)
        .collect();
    let info_findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Info)
        .collect();

    if !main_findings.is_empty() {
        let findings_header = match lang {
            Language::Tr => format!("  Bulgular ({}):", main_findings.len()),
            Language::En => format!("  Findings ({}):", main_findings.len()),
        };
        println!("{}", findings_header.bold());
        println!();

        for f in main_findings {
            let sev_badge = colorize_severity(f.severity, lang);
            println!(
                "  {} [{}] {}",
                sev_badge,
                f.rule_id.dimmed(),
                f.title(lang).bold()
            );
            if let Some(ref file) = f.file {
                let loc = match f.line {
                    Some(line) => format!("{file}:{line}"),
                    None => file.clone(),
                };
                let src_lbl = match lang {
                    Language::Tr => "Kaynak",
                    Language::En => "Source",
                };
                println!("    {} : {}", src_lbl.dimmed(), loc.cyan());
            }
            if let Some(ref snip) = f.snippet {
                let ev_lbl = match lang {
                    Language::Tr => "Kanıt ",
                    Language::En => "Proof ",
                };
                println!("    {} : {}", ev_lbl.dimmed(), snip.italic().bright_black());
            }
            println!("    {}", f.explanation(lang));
            println!();
        }
    }

    if !info_findings.is_empty() {
        let info_header = match lang {
            Language::Tr => format!("  Bilgilendirme Notları / INFO ({}):", info_findings.len()),
            Language::En => format!("  Informational Notes / INFO ({}):", info_findings.len()),
        };
        println!("{}", info_header.blue().bold());
        for f in info_findings {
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
                f.title(lang),
                loc.dimmed()
            );
            if let Some(ref snip) = f.snippet {
                let note_lbl = match lang {
                    Language::Tr => "Not",
                    Language::En => "Note",
                };
                println!("    {} : {}", note_lbl.dimmed(), snip.dimmed());
            }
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
