use crate::config::POPULAR_PACKAGES;
use crate::model::{AurPackageInfo, Category, Finding, Severity};
use chrono::Utc;

pub fn analyze_reputation(info: &AurPackageInfo) -> Vec<Finding> {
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

    // 3. Prebuilt -bin package with low trust
    if info.name.ends_with("-bin") && info.num_votes < 10 {
        findings.push(Finding {
            rule_id: "AS304".to_string(),
            severity: Severity::Medium,
            category: Category::Reputation,
            title_tr: "Düşük oylu önceden derlenmiş (-bin) paket".to_string(),
            title_en: "Low-vote precompiled (-bin) package".to_string(),
            explanation_tr: "-bin paketleri kaynak koddan derlenmez, doğrudan hazır ikili dosyaları kurar. Düşük topluluk oyuyla birleştiğinde kaynak URL'sinin resmi olduğundan emin olmak kritiktir.".to_string(),
            explanation_en: "-bin packages install precompiled binaries rather than building from source. With few votes, verifying the upstream source URL is critical.".to_string(),
            file: None,
            line: None,
            snippet: None,
            points: 12,
        });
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

    // 5. Typosquatting check against curated popular Arch/CachyOS/AUR packages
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

pub fn detect_typosquatting(pkg_name: &str, num_votes: u64) -> Option<(&'static str, usize)> {
    // High-vote packages are established community packages, not typosquats.
    if num_votes >= 25 {
        return None;
    }
    let normalized = pkg_name.to_ascii_lowercase();
    if POPULAR_PACKAGES.iter().any(|&p| p == normalized) {
        return None;
    }

    // Ignore legitimate standard suffixes of a known popular package (e.g., foo-git, foo-bin)
    let stripped = normalized
        .trim_end_matches("-git")
        .trim_end_matches("-bin")
        .trim_end_matches("-nightly")
        .trim_end_matches("-beta");
    if POPULAR_PACKAGES.iter().any(|&p| {
        let p_base = p.trim_end_matches("-bin").trim_end_matches("-git");
        p == stripped || p_base == stripped
    }) {
        return None;
    }

    let mut best: Option<(&'static str, usize)> = None;
    for &popular in POPULAR_PACKAGES {
        let dist = levenshtein(&normalized, popular);
        let threshold = if popular.len() <= 4 { 1 } else { 2 };
        if dist >= 1 && dist <= threshold {
            if best.map(|(_, d)| dist < d).unwrap_or(true) {
                best = Some((popular, dist));
            }
        }
    }
    best
}

fn levenshtein(a: &str, b: &str) -> usize {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    let m = a_chars.len();
    let n = b_chars.len();

    let mut prev: Vec<usize> = (0..=n).collect();
    let mut curr = vec![0; n + 1];

    for i in 1..=m {
        curr[0] = i;
        for j in 1..=n {
            let cost = usize::from(a_chars[i - 1] != b_chars[j - 1]);
            curr[j] = (prev[j] + 1)
                .min(curr[j - 1] + 1)
                .min(prev[j - 1] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }

    prev[n]
}
