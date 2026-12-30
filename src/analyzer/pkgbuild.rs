use crate::analyzer::rules::{scan_script_content, truncate_snippet};
use crate::config::is_trusted_host;
use crate::model::{Category, Finding, Severity};
use regex::Regex;
use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

#[derive(Debug, Clone, Default)]
pub struct ParsedPkgbuild {
    pub pkgname: Vec<String>,
    pub pkgver: Option<String>,
    pub url: Option<String>,
    pub install_script: Option<String>,
    pub sources: Vec<String>,
    pub sha256sums: Vec<String>,
    pub sha512sums: Vec<String>,
    pub b2sums: Vec<String>,
    pub md5sums: Vec<String>,
    pub sha1sums: Vec<String>,
}

impl ParsedPkgbuild {
    pub fn primary_name(&self) -> Option<&str> {
        self.pkgname.first().map(|s| s.as_str())
    }

    pub fn is_bin_package(&self) -> bool {
        self.pkgname.iter().any(|n| n.ends_with("-bin"))
    }

    pub fn is_git_package(&self) -> bool {
        self.pkgname.iter().any(|n| n.ends_with("-git"))
    }

    pub fn source_hosts(&self) -> Vec<String> {
        let mut hosts = Vec::new();
        for src in &self.sources {
            if let Some(host) = extract_url_host(src) {
                if !hosts.contains(&host) {
                    hosts.push(host);
                }
            }
        }
        hosts
    }
}

pub fn parse_pkgbuild(content: &str) -> ParsedPkgbuild {
    let mut vars: HashMap<String, String> = HashMap::new();
    let mut arrays: HashMap<String, Vec<String>> = HashMap::new();

    let lines: Vec<&str> = content.lines().collect();
    let mut i = 0;

    while i < lines.len() {
        let line = lines[i].trim();
        if line.is_empty() || line.starts_with('#') {
            i += 1;
            continue;
        }

        // Stop parsing top-level declarations inside function bodies (basic brace skip)
        if is_function_start(line) {
            let mut depth = brace_delta(line);
            i += 1;
            while i < lines.len() && depth > 0 {
                depth += brace_delta(lines[i]);
                i += 1;
            }
            continue;
        }

        if let Some((key, rest)) = split_assignment(line) {
            let rest_trimmed = rest.trim();
            if rest_trimmed.starts_with('(') {
                // Multi-line or single-line bash array
                let mut combined = rest_trimmed.to_string();
                while !array_closed(&combined) && i + 1 < lines.len() {
                    i += 1;
                    let next_line = strip_comment_simple(lines[i]);
                    combined.push(' ');
                    combined.push_str(next_line.trim());
                }
                let items = parse_bash_array(&combined);
                arrays.entry(key.to_string()).or_default().extend(items);
            } else {
                let val = strip_comment_simple(rest_trimmed)
                    .trim()
                    .trim_matches('"')
                    .trim_matches('\'')
                    .to_string();
                vars.insert(key.to_string(), val);
            }
        }
        i += 1;
    }

    // Expand basic ${var} and $var references in sources
    let expand = |raw: &str| -> String { expand_vars(raw, &vars) };

    let pkgname = if let Some(arr) = arrays.get("pkgname") {
        arr.iter().map(|s| expand(s)).collect()
    } else if let Some(single) = vars.get("pkgname") {
        vec![expand(single)]
    } else {
        Vec::new()
    };

    let mut sources = Vec::new();
    for (k, v) in &arrays {
        if k == "source" || k.starts_with("source_") {
            sources.extend(v.iter().map(|s| expand(s)));
        }
    }

    let collect_sums = |prefix: &str| -> Vec<String> {
        let mut out = Vec::new();
        for (k, v) in &arrays {
            if k == prefix || k.starts_with(&format!("{prefix}_")) {
                out.extend(v.iter().cloned());
            }
        }
        out
    };

    ParsedPkgbuild {
        pkgname,
        pkgver: vars.get("pkgver").cloned(),
        url: vars.get("url").map(|s| expand(s)),
        install_script: vars.get("install").map(|s| expand(s)),
        sources,
        sha256sums: collect_sums("sha256sums"),
        sha512sums: collect_sums("sha512sums"),
        b2sums: collect_sums("b2sums"),
        md5sums: collect_sums("md5sums"),
        sha1sums: collect_sums("sha1sums"),
    }
}

/// Runs structural PKGBUILD checks plus line-by-line rule scanning across PKGBUILD & auxiliary files.
pub fn analyze_package_files(files: &BTreeMap<String, String>) -> (Option<ParsedPkgbuild>, Vec<Finding>) {
    let mut findings = Vec::new();
    let mut parsed_pkgbuild = None;

    for (filename, content) in files {
        let is_install = filename.ends_with(".install");

        if is_install {
            findings.push(Finding {
                rule_id: "AS101".to_string(),
                severity: Severity::Info,
                category: Category::Integrity,
                title_tr: format!("Paket kurulum kancası (.install) içeriyor: {filename}"),
                title_en: format!("Package includes an install scriptlet: {filename}"),
                explanation_tr: "Kurulum kancaları pacman tarafından root yetkisiyle çalıştırılır. Aşağıda başka uyarı yoksa bu tek başına zararlı değildir ancak bilinmesi önemlidir.".to_string(),
                explanation_en: "Install scriptlets execute as root during pacman transactions. Not malicious on its own, but worth auditing.".to_string(),
                file: Some(filename.clone()),
                line: None,
                snippet: None,
                points: 0,
            });
        }

        // Run script/code rules + YARA rulepack + local threat-intel IOC blocklist
        findings.extend(scan_script_content(filename, content, is_install));
        let yara_findings = crate::analyzer::yara_rules::scan_bytes_with_yara(
            filename,
            content.as_bytes(),
        );
        findings.extend(yara_findings);
        // Also run YARA on the deobfuscated shadow copy (resolved string/variable/base64 tricks)
        let shadow = crate::analyzer::deobfuscate::deobfuscate_script(content);
        if shadow != *content {
            for f in crate::analyzer::yara_rules::scan_bytes_with_yara(filename, shadow.as_bytes()) {
                let already_seen = findings
                    .iter()
                    .any(|existing| existing.rule_id == f.rule_id && existing.file == f.file);
                if !already_seen {
                    findings.push(f);
                }
            }
        }
        findings.extend(crate::analyzer::sig_db::check_text_iocs_local(
            filename,
            &shadow,
        ));

        // Structural PKGBUILD checks
        if filename == "PKGBUILD" {
            let parsed = parse_pkgbuild(content);
            findings.extend(analyze_pkgbuild_structure(&parsed));
            parsed_pkgbuild = Some(parsed);
        }
    }

    if files
        .values()
        .any(|c| crate::analyzer::rules::content_has_exfil_or_archive_signal(c))
    {
        crate::analyzer::rules::upgrade_archive_correlated_as004(&mut findings);
    }

    (parsed_pkgbuild, findings)
}

fn analyze_pkgbuild_structure(pb: &ParsedPkgbuild) -> Vec<Finding> {
    let mut findings = Vec::new();

    // 1. Check remote source URLs (HTTP vs HTTPS, raw IP, host trust)
    for src in &pb.sources {
        let clean_url = strip_source_prefix(src);

        if clean_url.starts_with("http://") {
            let is_local = clean_url.starts_with("http://127.0.0.1")
                || clean_url.starts_with("http://localhost");
            if !is_local {
                findings.push(Finding {
                    rule_id: "AS201".to_string(),
                    severity: Severity::Medium,
                    category: Category::Integrity,
                    title_tr: "Şifresiz HTTP kaynak bağlantısı kullanılıyor".to_string(),
                    title_en: "Unencrypted HTTP source URL used".to_string(),
                    explanation_tr: format!(
                        "Kaynak dosyası HTTPS yerine şifresiz HTTP üzerinden indiriliyor ({clean_url}). Ağ üzerindeki saldırganlar (MITM) içeriği değiştirebilir."
                    ),
                    explanation_en: format!(
                        "Source is fetched over plaintext HTTP ({clean_url}), risking tampering in transit."
                    ),
                    file: Some("PKGBUILD".to_string()),
                    line: None,
                    snippet: Some(truncate_snippet(src)),
                    points: 16,
                });
            }
        }

        if let Some(host) = extract_url_host(src) {
            if !is_trusted_host(&host) && !host.is_empty() {
                let (severity, points) = if pb.is_bin_package() {
                    (Severity::Medium, 15)
                } else {
                    (Severity::Info, 0)
                };
                findings.push(Finding {
                    rule_id: "AS202".to_string(),
                    severity,
                    category: Category::Reputation,
                    title_tr: format!("Kaynak tanınmış barındırıcılar dışında: {host}"),
                    title_en: format!("Source hosted on an unfamiliar domain: {host}"),
                    explanation_tr: if pb.is_bin_package() {
                        format!("Önceden derlenmiş (-bin) ikili dosya yaygın geliştirici platformları dışındaki '{host}' alan adından indiriliyor. Alan adının resmi proje sitesi olduğundan emin olun.")
                    } else {
                        format!("Kaynak dosya '{host}' alan adından indiriliyor. Projenin resmi web sitesiyle eşleştiğini doğrulayın.")
                    },
                    explanation_en: if pb.is_bin_package() {
                        format!("Prebuilt (-bin) package downloads from '{host}', outside major code hosts. Verify it matches the official upstream site.")
                    } else {
                        format!("Source is downloaded from '{host}'. Confirm this is the official upstream host.")
                    },
                    file: Some("PKGBUILD".to_string()),
                    line: None,
                    snippet: Some(truncate_snippet(src)),
                    points,
                });
            }
        }
    }

    // 2. Check checksum integrity (SKIP on non-VCS remote sources)
    let strong_sums: Vec<&String> = pb
        .b2sums
        .iter()
        .chain(pb.sha512sums.iter())
        .chain(pb.sha256sums.iter())
        .collect();
    let weak_sums: Vec<&String> = pb.md5sums.iter().chain(pb.sha1sums.iter()).collect();

    if !pb.sources.is_empty() && strong_sums.is_empty() && weak_sums.is_empty() {
        findings.push(Finding {
            rule_id: "AS203".to_string(),
            severity: Severity::High,
            category: Category::Integrity,
            title_tr: "PKGBUILD içinde hiçbir checksum doğrulaması yok".to_string(),
            title_en: "No checksum arrays defined in PKGBUILD".to_string(),
            explanation_tr: "Kaynak dosyaların bütünlüğünü doğrulayacak sha256sums/b2sums dizisi bulunamadı.".to_string(),
            explanation_en: "No sha256sums or b2sums array found to verify downloaded sources.".to_string(),
            file: Some("PKGBUILD".to_string()),
            line: None,
            snippet: None,
            points: 25,
        });
    } else if strong_sums.is_empty() && !weak_sums.is_empty() {
        findings.push(Finding {
            rule_id: "AS204".to_string(),
            severity: Severity::Low,
            category: Category::Integrity,
            title_tr: "Yalnızca zayıf hash algoritması (MD5/SHA1) kullanılıyor".to_string(),
            title_en: "Only weak checksums (MD5/SHA1) are used".to_string(),
            explanation_tr: "MD5 ve SHA1 çakışmaya açık eski algoritmalardır. Modern Arch paketlerinde sha256sums veya b2sums tercih edilir.".to_string(),
            explanation_en: "MD5 and SHA1 are deprecated. Modern Arch packages should use sha256sums or b2sums.".to_string(),
            file: Some("PKGBUILD".to_string()),
            line: None,
            snippet: None,
            points: 8,
        });
    }

    // Pairwise SKIP check against non-VCS remote files
    let active_sums = if !pb.b2sums.is_empty() {
        &pb.b2sums
    } else if !pb.sha512sums.is_empty() {
        &pb.sha512sums
    } else if !pb.sha256sums.is_empty() {
        &pb.sha256sums
    } else if !pb.sha1sums.is_empty() {
        &pb.sha1sums
    } else {
        &pb.md5sums
    };

    for (idx, sum) in active_sums.iter().enumerate() {
        if sum.eq_ignore_ascii_case("SKIP") {
            if let Some(src) = pb.sources.get(idx) {
                let clean = strip_source_prefix(src);
                let is_vcs = is_vcs_source(clean);
                let is_remote = clean.starts_with("http://")
                    || clean.starts_with("https://")
                    || clean.starts_with("ftp://");
                let is_sig = clean.ends_with(".sig") || clean.ends_with(".asc");

                if is_remote && !is_vcs && !is_sig {
                    let (severity, points) = if pb.is_bin_package() {
                        (Severity::High, 28)
                    } else {
                        (Severity::Medium, 18)
                    };
                    findings.push(Finding {
                        rule_id: "AS205".to_string(),
                        severity,
                        category: Category::Integrity,
                        title_tr: "Uzak kaynak dosyası için bütünlük doğrulaması atlanmış (SKIP)".to_string(),
                        title_en: "Checksum verification skipped (SKIP) for non-VCS remote source".to_string(),
                        explanation_tr: format!(
                            "'{src}' dosyası Git deposu olmadığı halde checksum değeri 'SKIP' olarak ayarlanmış. Sunucu ele geçirilirse makepkg değişikliği fark etmeden zararlı dosyayı kurabilir."
                        ),
                        explanation_en: format!(
                            "Remote non-VCS file '{src}' uses 'SKIP' checksum. If the upstream file is silently replaced with malware, makepkg will not catch it."
                        ),
                        file: Some("PKGBUILD".to_string()),
                        line: None,
                        snippet: Some(truncate_snippet(src)),
                        points,
                    });
                }
            }
        }
    }

    if pb.is_git_package() {
        findings.push(Finding {
            rule_id: "AS206".to_string(),
            severity: Severity::Info,
            category: Category::Integrity,
            title_tr: "Canlı Git geliştirme paketi (-git)".to_string(),
            title_en: "Live Git VCS package (-git)".to_string(),
            explanation_tr: "-git paketleri sabit bir sürüm yerine uzaktaki deponun en son commit'ini derler; kurulum anındaki içerik zamanla değişebilir.".to_string(),
            explanation_en: "-git packages build the latest upstream commit rather than a pinned release checksum.".to_string(),
            file: Some("PKGBUILD".to_string()),
            line: None,
            snippet: None,
            points: 0,
        });
    }

    findings
}

pub fn strip_source_prefix(src: &str) -> &str {
    // Handles Arch's custom rename syntax: `custom-name.tar.gz::https://...`
    if let Some((_, rhs)) = src.split_once("::") {
        rhs
    } else {
        src
    }
}

pub fn is_vcs_source(clean_src: &str) -> bool {
    clean_src.starts_with("git+")
        || clean_src.starts_with("hg+")
        || clean_src.starts_with("svn+")
        || clean_src.starts_with("bzr+")
        || clean_src.starts_with("fossil+")
        || clean_src.starts_with("git://")
}

pub fn extract_url_host(src: &str) -> Option<String> {
    static URL_RE: OnceLock<Regex> = OnceLock::new();
    let re = URL_RE.get_or_init(|| {
        Regex::new(r"(?i)(?:git\+)?(?:https?|ftp)://(?:[^/@]+@)?([^/:?#]+)").unwrap()
    });
    let clean = strip_source_prefix(src);
    re.captures(clean)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_ascii_lowercase())
}

fn is_function_start(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.starts_with("function ") {
        return true;
    }
    if let Some(idx) = trimmed.find("()") {
        let name = trimmed[..idx].trim();
        return !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    }
    false
}

fn brace_delta(line: &str) -> i32 {
    let mut d = 0;
    for c in line.chars() {
        match c {
            '{' => d += 1,
            '}' => d -= 1,
            _ => {}
        }
    }
    d
}

fn split_assignment(line: &str) -> Option<(&str, &str)> {
    let eq = line.find('=')?;
    let key = line[..eq].trim().trim_end_matches('+');
    if key.is_empty()
        || !key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return None;
    }
    Some((key, &line[eq + 1..]))
}

fn array_closed(s: &str) -> bool {
    let mut in_single = false;
    let mut in_double = false;
    let mut depth = 0i32;

    for c in s.chars() {
        match c {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '(' if !in_single && !in_double => depth += 1,
            ')' if !in_single && !in_double => {
                depth -= 1;
                if depth <= 0 {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn parse_bash_array(raw: &str) -> Vec<String> {
    let start = raw.find('(').map(|i| i + 1).unwrap_or(0);
    let end = raw.rfind(')').unwrap_or(raw.len());
    let inner = &raw[start..end];

    let mut items = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for c in inner.chars() {
        if escaped {
            current.push(c);
            escaped = false;
            continue;
        }
        match c {
            '\\' if !in_single => escaped = true,
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            c if c.is_whitespace() && !in_single && !in_double => {
                if !current.is_empty() {
                    items.push(std::mem::take(&mut current));
                }
            }
            _ => current.push(c),
        }
    }
    if !current.is_empty() {
        items.push(current);
    }
    items
}

fn strip_comment_simple(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    for (i, c) in line.char_indices() {
        match c {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => {
                if i == 0 || line[..i].ends_with(char::is_whitespace) {
                    return &line[..i];
                }
            }
            _ => {}
        }
    }
    line
}

fn expand_vars(input: &str, vars: &HashMap<String, String>) -> String {
    let mut result = input.to_string();
    for (k, v) in vars {
        result = result.replace(&format!("${{{k}}}"), v);
        result = result.replace(&format!("${k}"), v);
    }
    result
}
