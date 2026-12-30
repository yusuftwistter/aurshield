use crate::config::POPULAR_PACKAGES;
use crate::model::{AurPackageInfo, Category, Finding, Severity};
use chrono::Utc;

pub fn analyze_reputation(info: &AurPackageInfo) -> Vec<Finding> {
    analyze_reputation_with_pkgbuild(info, None)
}

fn inspect_bin_pkgbuild_trust(pkgbuild: &str) -> (bool, bool, bool) {
    let lower = pkgbuild.to_ascii_lowercase();
    let has_official_release = lower.contains("github.com/") && lower.contains("/releases/download/")
        || lower.contains("gitlab.com/") && lower.contains("/releases/");
    let has_skip_checksum = lower.contains("sha256sums=(")
        && (lower.contains("'skip'") || lower.contains("\"skip\""))
        || lower.contains("b2sums=(") && (lower.contains("'skip'") || lower.contains("\"skip\""));
    let has_shortener = [
        "bit.ly/",
        "tinyurl.com/",
        "t.co/",
        "is.gd/",
        "cutt.ly/",
        "rb.gy/",
    ]
    .iter()
    .any(|s| lower.contains(s));
    (has_official_release, has_skip_checksum, has_shortener)
}

pub fn analyze_reputation_with_pkgbuild(
    info: &AurPackageInfo,
    pkgbuild: Option<&str>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let now = Utc::now().timestamp();
    let age_days = ((now - info.first_submitted).max(0)) / 86_400;

    // 1. Orphaned package (no maintainer)
    if info.maintainer.is_none() {
        findings.push(Finding {
            rule_id: "AS301".to_string(),
            severity: Severity::Medium,
            category: Category::Reputation,
            title_tr: "Paket sahipsiz (Orphan — bakımcısı yok)".to_string(),
            title_en: "Package is orphaned (no active maintainer)".to_string(),
            explanation_tr: "Bu AUR paketinin şu anda bir bakımcısı yok. Sahipsiz paketler güncellenmeyebilir veya kötü niyetli kişiler tarafından devralınabilir.".to_string(),
            explanation_en: "This AUR package currently has no maintainer. Orphaned packages can go unmaintained or become targets for malicious adoption.".to_string(),
            file: None,
            line: None,
            snippet: None,
            points: 14,
        });
    }

    // 2. Brand new package with very low community trust
    if age_days < 14 && info.num_votes < 5 {
        findings.push(Finding {
            rule_id: "AS302".to_string(),
            severity: Severity::Medium,
            category: Category::Reputation,
            title_tr: format!("Çok yeni ve düşük oylu paket ({age_days} günlük, {} oy)", info.num_votes),
            title_en: format!("Very new package with low community votes ({age_days}d old, {} votes)", info.num_votes),
            explanation_tr: "Yeni yüklenen ve henüz topluluk tarafından yeterince incelenmemiş paketlerde zararlı yazılım riski daha yüksektir. PKGBUILD içeriğini mutlaka doğrulayın.".to_string(),
            explanation_en: "Recently submitted packages with very few votes have limited community vetting. Review the PKGBUILD carefully.".to_string(),
            file: None,
            line: None,
            snippet: None,
            points: 16,
        });
    } else if info.num_votes <= 2 && info.popularity < 0.05 {
        findings.push(Finding {
            rule_id: "AS303".to_string(),
            severity: Severity::Low,
            category: Category::Reputation,
            title_tr: format!("Çok düşük topluluk kullanımı ({} oy)", info.num_votes),
            title_en: format!("Very low community usage ({} votes)", info.num_votes),
            explanation_tr: "Bu paket AUR'da çok az kişi tarafından kullanılıyor/oylanmış. Daha az göz tarafından denetlendiği için dikkatli olunmalıdır.".to_string(),
            explanation_en: "Package has very few votes/users on the AUR, meaning fewer reviewers inspect its updates.".to_string(),
            file: None,
            line: None,
            snippet: None,
            points: 8,
        });
    }

    // 3. Prebuilt -bin package with low community votes, enriched by PKGBUILD source verification
    if info.name.ends_with("-bin") && info.num_votes < 5 {
        if let Some(pb) = pkgbuild {
            let (official_rel, has_skip, has_shortener) = inspect_bin_pkgbuild_trust(pb);
            if has_skip || has_shortener {
                findings.push(Finding {
                    rule_id: "AS304".to_string(),
                    severity: Severity::Medium,
                    category: Category::Reputation,
                    title_tr: format!(
                        "Doğrulamasız / riskli kaynaklı düşük oylu -bin paket (oy: {})",
                        info.num_votes
                    ),
                    title_en: format!(
                        "Unverified or risky source in low-vote -bin package (votes: {})",
                        info.num_votes
                    ),
                    explanation_tr: "Düşük oylu -bin paketi 'SKIP' checksum veya kısaltılmış/doğrulanmamış indirme adresi kullanıyor; kurulum öncesi PKGBUILD kaynağını inceleyin.".to_string(),
                    explanation_en: "Low-vote -bin package uses SKIP checksums or a shortened URL; verify the PKGBUILD source before installing.".to_string(),
                    file: None,
                    line: None,
                    snippet: Some(if has_shortener {
                        "Kısa URL + düşük oylu -bin".to_string()
                    } else {
                        "sha256sums=('SKIP') + düşük oylu -bin".to_string()
                    }),
                    points: 16,
                });
            } else if official_rel {
                findings.push(Finding {
                    rule_id: "AS304".to_string(),
                    severity: Severity::Info,
                    category: Category::Reputation,
                    title_tr: format!("Düşük oylu -bin paket (AUR: {})", info.name),
                    title_en: format!("Low-vote -bin package (AUR: {})", info.name),
                    explanation_tr: format!(
                        "Resmi GitHub/GitLab Release + SHA256 doğrulamalı -bin paketi (oy: {}). Yalnızca bilgilendirme amaçlıdır.",
                        info.num_votes
                    ),
                    explanation_en: format!(
                        "Official GitHub/GitLab Release with verified SHA256 checksums (votes: {}). Informational only.",
                        info.num_votes
                    ),
                    file: None,
                    line: None,
                    snippet: Some(format!(
                        "Resmi GitHub/GitLab Release + SHA256 doğrulamalı (oy: {})",
                        info.num_votes
                    )),
                    points: 0,
                });
            } else {
                findings.push(Finding {
                    rule_id: "AS304".to_string(),
                    severity: Severity::Low,
                    category: Category::Reputation,
                    title_tr: "Düşük oylu önceden derlenmiş (-bin) paket".to_string(),
                    title_en: "Low-vote precompiled (-bin) package".to_string(),
                    explanation_tr: "-bin paketleri doğrudan hazır ikili dosyaları kurar. Düşük topluluk oyuyla birleştiğinde kaynak URL'sinin resmi olduğundan emin olmak faydalıdır.".to_string(),
                    explanation_en: "-bin packages install precompiled binaries. With few votes, verifying the upstream source URL is recommended.".to_string(),
                    file: None,
                    line: None,
                    snippet: Some(format!("AUR oy: {}", info.num_votes)),
                    points: 6,
                });
            }
        } else {
            findings.push(Finding {
                rule_id: "AS304".to_string(),
                severity: Severity::Low,
                category: Category::Reputation,
                title_tr: "Düşük oylu önceden derlenmiş (-bin) paket".to_string(),
                title_en: "Low-vote precompiled (-bin) package".to_string(),
                explanation_tr: "-bin paketleri kaynak koddan derlenmez, doğrudan hazır ikili dosyaları kurar. Düşük topluluk oyuyla birleştiğinde kaynak URL'sinin resmi olduğundan emin olmak faydalıdır.".to_string(),
                explanation_en: "-bin packages install precompiled binaries rather than building from source. With few votes, verifying the upstream source URL is recommended.".to_string(),
                file: None,
                line: None,
                snippet: None,
                points: 6,
            });
        }
    }

    // 4. Out of date notice
    if info.out_of_date.is_some() {
        findings.push(Finding {
            rule_id: "AS305".to_string(),
            severity: Severity::Low,
            category: Category::Reputation,
            title_tr: "Paket eski sürüm (Flagged Out-of-Date) olarak işaretlenmiş".to_string(),
            title_en: "Package is flagged out-of-date".to_string(),
            explanation_tr: "Eski sürümler bilinen güvenlik açıkları içerebilir.".to_string(),
            explanation_en: "Outdated packages may contain known unpatched vulnerabilities.".to_string(),
            file: None,
            line: None,
            snippet: None,
            points: 4,
        });
    }

    // 5. Typosquatting check against curated popular Arch/AUR packages
    if let Some((similar, dist)) = detect_typosquatting(&info.name, info.num_votes) {
        findings.push(Finding {
            rule_id: "AS306".to_string(),
            severity: Severity::High,
            category: Category::Typosquatting,
            title_tr: format!("Taklit paket adı şüphesi (Typosquatting): '{similar}' paketine çok benziyor"),
            title_en: format!("Possible typosquatting: name closely resembles '{similar}'"),
            explanation_tr: format!(
                "'{}' adı popüler '{}' paketinden yalnızca {dist} karakter farklı ve oy sayısı düşük ({}). Yanlış yazılmış sahte bir paket olabilir!",
                info.name, similar, info.num_votes
            ),
            explanation_en: format!(
                "'{}' is only {dist} edit(s) away from popular package '{}' and has low votes ({}). Double-check that you didn't mistype the package name!",
                info.name, similar, info.num_votes
            ),
            file: None,
            line: None,
            snippet: None,
            points: 35,
        });
    }

    findings
}

fn strip_aur_suffix(name: &str) -> &str {
    const SUFFIXES: &[&str] = &[
        "-wayland-bin",
        "-wayland",
        "-x11",
        "-appimage",
        "-nightly",
        "-beta",
        "-alpha",
        "-rc",
        "-git",
        "-bin",
        "-hg",
        "-svn",
    ];
    let mut cur = name;
    loop {
        let mut stripped_any = false;
        for suf in SUFFIXES {
            if let Some(prefix) = cur.strip_suffix(suf) {
                if !prefix.is_empty() {
                    cur = prefix;
                    stripped_any = true;
                    break;
                }
            }
        }
        if !stripped_any {
            break;
        }
    }
    cur
}

pub fn detect_typosquatting(pkg_name: &str, num_votes: u64) -> Option<(&'static str, usize)> {
    // High-vote packages are established community packages, not typosquats.
    if num_votes >= 25 {
        return None;
    }
    let normalized = pkg_name.to_ascii_lowercase();
    if POPULAR_PACKAGES.iter().any(|&p| p == normalized) {
        return None;
    }

    // Ignore legitimate standard suffixes of a known popular package (e.g., zed-bin, foo-git)
    let stripped = strip_aur_suffix(&normalized);
    if POPULAR_PACKAGES
        .iter()
        .any(|&p| p == stripped || strip_aur_suffix(p) == stripped)
    {
        return None;
    }

    let stripped_len = stripped.chars().count();
    let mut best: Option<(&'static str, usize)> = None;

    for &popular in POPULAR_PACKAGES {
        // 1. Compare suffix-stripped root names so shared `-bin`/`-git` suffixes cannot inflate
        //    length and trigger false positives on short distinct words (e.g. `trae` vs `brave`).
        let p_base = strip_aur_suffix(popular);
        let p_len = p_base.chars().count();
        let min_len = stripped_len.min(p_len);
        let max_len = stripped_len.max(p_len);

        let mut candidate_dist: Option<usize> = None;
        if min_len >= 3 {
            let dist = levenshtein(stripped, p_base);
            let matched = if min_len <= 5 {
                dist == 1
            } else {
                dist == 1 || (dist == 2 && (1.0 - (dist as f64 / max_len as f64)) >= 0.75)
            };
            if matched {
                candidate_dist = Some(dist);
            }
        }

        // 2. Also catch 1-edit suffix typos when pkg_name has no recognized suffix (e.g. `brave-bni`)
        if candidate_dist.is_none() && stripped == normalized && normalized.len() >= 6 {
            let raw_dist = levenshtein(&normalized, popular);
            if raw_dist == 1 {
                candidate_dist = Some(1);
            }
        }

        if let Some(dist) = candidate_dist {
            if best.map(|(_, d)| dist < d).unwrap_or(true) {
                best = Some((popular, dist));
            }
        }
    }
    best
}

/// Optimal String Alignment (Damerau-Levenshtein) edit distance:
/// insertion, deletion, substitution, or adjacent-character transposition each cost 1.
fn levenshtein(a: &str, b: &str) -> usize {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    let m = a_chars.len();
    let n = b_chars.len();

    let mut d = vec![vec![0usize; n + 1]; m + 1];
    for (i, row) in d.iter_mut().enumerate().take(m + 1) {
        row[0] = i;
    }
    for j in 0..=n {
        d[0][j] = j;
    }

    for i in 1..=m {
        for j in 1..=n {
            let cost = usize::from(a_chars[i - 1] != b_chars[j - 1]);
            let mut val = (d[i - 1][j] + 1)
                .min(d[i][j - 1] + 1)
                .min(d[i - 1][j - 1] + cost);
            if i > 1
                && j > 1
                && a_chars[i - 1] == b_chars[j - 2]
                && a_chars[i - 2] == b_chars[j - 1]
            {
                val = val.min(d[i - 2][j - 2] + 1);
            }
            d[i][j] = val;
        }
    }

    d[m][n]
}
