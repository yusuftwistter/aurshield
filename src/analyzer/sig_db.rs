use crate::model::{Category, Finding, Severity};
use crate::settings::data_dir;
use chrono::Utc;
use regex::Regex;
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::sync::{OnceLock, RwLock};
use std::time::Duration;

/// Multi-source verified malware SHA-256 feeds (merged hourly, ~196K hashes, no API key required).
const SHA256_FEED_URLS: &[&str] = &[
    "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-aa.txt",
    "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-ab.txt",
    "https://raw.githubusercontent.com/sergelacombe/malware_sha256_hashes/main/malware_sha256_hashes.txt",
];

/// High-confidence malicious C2 / attacker IP feeds (IPsum level 3+ + Feodo Tracker botnet C2).
const BAD_IP_FEED_URLS: &[&str] = &[
    "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt",
    "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
];

/// Active malware distribution hostfile (URLhaus API mirror, updated every 12 hours).
const BAD_DOMAIN_FEED_URLS: &[&str] = &[
    "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt",
    "https://curbengh.github.io/malware-filter/urlhaus-filter-hosts.txt",
];

/// Curated AurShield YARA pack (validated before write so broken or overly broad rules are rejected).
const CURATED_YARA_FEED_URL: &str =
    "https://raw.githubusercontent.com/yusuftwistter/aurshield/main/rules/arch_linux_threats.yar";

const MAX_FEED_BYTES: usize = 16 * 1024 * 1024; // 16 MiB cap against runaway downloads
const MAX_HASH_ENTRIES: usize = 300_000;
const MAX_IP_ENTRIES: usize = 100_000;
const MAX_DOMAIN_ENTRIES: usize = 100_000;

/// Standard EICAR antivirus test string SHA-256 (lets users safely verify antivirus detection offline).
pub const EICAR_SHA256: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LocalSigDbStatus {
    pub hash_count: usize,
    pub bad_ip_count: usize,
    pub bad_domain_count: usize,
    pub last_updated: Option<String>,
    #[serde(default)]
    pub last_updated_epoch: Option<i64>,
    pub db_dir: String,
}

#[derive(Debug, Clone)]
pub struct LocalSigDb {
    pub hashes: HashSet<String>,
    pub bad_ips: HashSet<String>,
    pub bad_domains: HashSet<String>,
    pub last_updated: Option<String>,
    pub last_updated_epoch: Option<i64>,
}

impl Default for LocalSigDb {
    fn default() -> Self {
        let mut hashes = HashSet::new();
        hashes.insert(EICAR_SHA256.to_string());
        Self {
            hashes,
            bad_ips: HashSet::new(),
            bad_domains: HashSet::new(),
            last_updated: None,
            last_updated_epoch: None,
        }
    }
}

fn db_dir() -> PathBuf {
    data_dir().join("db")
}

fn hashes_file() -> PathBuf {
    db_dir().join("malware_hashes.txt")
}

fn ips_file() -> PathBuf {
    db_dir().join("bad_ips.txt")
}

fn domains_file() -> PathBuf {
    db_dir().join("bad_domains.txt")
}

fn meta_file() -> PathBuf {
    db_dir().join("meta.json")
}

/// Writes to a sibling `.tmp` file first and atomically renames it into place so
/// an interrupted network download or crash can never corrupt an existing working database.
pub fn atomic_write_text(path: &std::path::Path, content: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("aurshield.tmp");
    if let Err(e) = fs::write(&tmp, content) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

static GLOBAL_DB: OnceLock<RwLock<LocalSigDb>> = OnceLock::new();

fn global_db() -> &'static RwLock<LocalSigDb> {
    GLOBAL_DB.get_or_init(|| RwLock::new(LocalSigDb::load_from_disk()))
}

/// Standard EICAR antivirus test string stored XOR-0x5A encoded so neither debug nor `-O3`/LTO
/// release binaries can ever contain the contiguous EICAR signature in `.rodata`.
fn eicar_test_bytes() -> &'static [u8] {
    static BYTES: OnceLock<Vec<u8>> = OnceLock::new();
    BYTES
        .get_or_init(|| {
            const XORED: [u8; 68] = [
                0x02, 0x6f, 0x15, 0x7b, 0x0a, 0x7f, 0x1a, 0x1b, 0x0a, 0x01, 0x6e, 0x06, 0x0a, 0x00,
                0x02, 0x6f, 0x6e, 0x72, 0x0a, 0x04, 0x73, 0x6d, 0x19, 0x19, 0x73, 0x6d, 0x27, 0x7e,
                0x1f, 0x13, 0x19, 0x1b, 0x08, 0x77, 0x09, 0x0e, 0x1b, 0x14, 0x1e, 0x1b, 0x08, 0x1e,
                0x77, 0x1b, 0x14, 0x0e, 0x13, 0x0c, 0x13, 0x08, 0x0f, 0x09, 0x77, 0x0e, 0x1f, 0x09,
                0x0e, 0x77, 0x1c, 0x13, 0x16, 0x1f, 0x7b, 0x7e, 0x12, 0x71, 0x12, 0x70,
            ];
            let key = std::hint::black_box(0x5Au8);
            XORED.iter().map(|b| b ^ key).collect()
        })
        .as_slice()
}

/// Detects the standard EICAR antivirus test signature anywhere inside a byte buffer (regardless
/// of filename, trailing newline, or archive wrapper).
pub fn check_eicar_bytes(display_path: &str, bytes: &[u8]) -> Option<Finding> {
    let needle = eicar_test_bytes();
    if bytes.len() >= needle.len() && memchr::memmem::find(bytes, needle).is_some() {
        Some(Finding {
            rule_id: "SIG001".to_string(),
            severity: Severity::Critical,
            category: Category::ArchiveArtifact,
            title_tr: "EICAR antivirüs test imzası yakalandı (Motor doğrulandı)".to_string(),
            title_en: "EICAR antivirus test signature detected (Engine verified)".to_string(),
            explanation_tr: "Dosya içeriğinde standart EICAR antivirüs test imzası bulundu — AurShield tespit motoru düzgün çalışıyor.".to_string(),
            explanation_en: "Standard EICAR antivirus test string found in file content — AurShield detection engine verified.".to_string(),
            file: Some(display_path.to_string()),
            line: None,
            snippet: Some("EICAR-STANDARD-ANTIVIRUS-TEST-FILE".to_string()),
            points: 95,
        })
    } else {
        None
    }
}

fn domain_matches_blocklist(host: &str, bad_domains: &HashSet<String>) -> Option<String> {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if bad_domains.contains(&lower) {
        return Some(lower);
    }
    // Also match subdomains of a blocked malware host (e.g. dl.evil.example -> evil.example)
    let mut rest = lower.as_str();
    while let Some((_, suffix)) = rest.split_once('.') {
        if suffix.contains('.') && bad_domains.contains(suffix) {
            return Some(suffix.to_string());
        }
        rest = suffix;
    }
    None
}

impl LocalSigDb {
    pub fn load_from_disk() -> Self {
        let mut db = Self::default();

        if let Ok(raw) = fs::read_to_string(hashes_file()) {
            db.hashes
                .extend(parse_sha256_feed(&raw).into_iter().take(MAX_HASH_ENTRIES));
        }
        if let Ok(raw) = fs::read_to_string(ips_file()) {
            db.bad_ips
                .extend(parse_ip_feed(&raw).into_iter().take(MAX_IP_ENTRIES));
        }
        if let Ok(raw) = fs::read_to_string(domains_file()) {
            db.bad_domains
                .extend(parse_hostfile_feed(&raw).into_iter().take(MAX_DOMAIN_ENTRIES));
        }
        if let Ok(raw) = fs::read_to_string(meta_file()) {
            if let Ok(meta) = serde_json::from_str::<LocalSigDbStatus>(&raw) {
                db.last_updated = meta.last_updated;
                db.last_updated_epoch = meta.last_updated_epoch;
            }
        }
        db
    }

    pub fn status(&self) -> LocalSigDbStatus {
        LocalSigDbStatus {
            hash_count: self.hashes.len(),
            bad_ip_count: self.bad_ips.len(),
            bad_domain_count: self.bad_domains.len(),
            last_updated: self.last_updated.clone(),
            last_updated_epoch: self.last_updated_epoch,
            db_dir: db_dir().display().to_string(),
        }
    }

    pub fn check_sha256(&self, display_path: &str, sha256_hex: &str) -> Option<Finding> {
        let lower = sha256_hex.trim().to_ascii_lowercase();
        if self.hashes.contains(&lower) {
            let is_eicar = lower == EICAR_SHA256;
            Some(Finding {
                rule_id: "SIG001".to_string(),
                severity: Severity::Critical,
                category: Category::ArchiveArtifact,
                title_tr: if is_eicar {
                    "EICAR antivirüs test imzası yakalandı (Motor doğrulandı)".to_string()
                } else {
                    "Yerel imza veritabanında bilinen zararlı yazılım (SHA-256 eşleşmesi)".to_string()
                },
                title_en: if is_eicar {
                    "EICAR antivirus test signature detected (Engine verified)".to_string()
                } else {
                    "Known malware SHA-256 match in local signature database".to_string()
                },
                explanation_tr: format!(
                    "Dosyanın SHA-256 parmak izi ({lower}) AurShield yerel zararlı yazılım imza veritabanıyla birebir eşleşti!"
                ),
                explanation_en: format!(
                    "File SHA-256 ({lower}) matched a known malware entry in AurShield's local signature database!"
                ),
                file: Some(display_path.to_string()),
                line: None,
                snippet: Some(lower),
                points: 95,
            })
        } else {
            None
        }
    }

    pub fn check_text_iocs(&self, display_path: &str, text: &str) -> Vec<Finding> {
        let mut findings = Vec::new();
        if self.bad_ips.is_empty() && self.bad_domains.is_empty() {
            return findings;
        }

        // Check embedded IPv4 addresses against C2 / threat-intel IP blocklist
        if !self.bad_ips.is_empty() {
            for m in ipv4_re().find_iter(text) {
                let ip = m.as_str();
                if self.bad_ips.contains(ip) {
                    findings.push(Finding {
                        rule_id: "SIG002".to_string(),
                        severity: Severity::Critical,
                        category: Category::DownloadAndExecute,
                        title_tr: format!("Bilinen zararlı C2 sunucu IP adresi tespit edildi: {ip}"),
                        title_en: format!("Known malicious C2 server IP detected: {ip}"),
                        explanation_tr: format!(
                            "'{ip}' adresi yerel tehdit istihbaratı (IPsum / Feodo Tracker) kara listesinde zararlı sunucu olarak kayıtlı!"
                        ),
                        explanation_en: format!(
                            "IP '{ip}' is listed on the local threat-intel C2 blocklist!"
                        ),
                        file: Some(display_path.to_string()),
                        line: None,
                        snippet: Some(ip.to_string()),
                        points: 85,
                    });
                    break;
                }
            }
        }

        // Check URL domains (including subdomains) against URLhaus malware distribution blocklist
        if !self.bad_domains.is_empty() {
            let mut matched_domain: Option<String> = None;
            for cap in url_host_re().captures_iter(text) {
                if let Some(host_m) = cap.get(1) {
                    if let Some(hit) = domain_matches_blocklist(host_m.as_str(), &self.bad_domains)
                    {
                        matched_domain = Some(hit);
                        break;
                    }
                }
            }
            if let Some(host) = matched_domain {
                findings.push(Finding {
                    rule_id: "SIG003".to_string(),
                    severity: Severity::Critical,
                    category: Category::DownloadAndExecute,
                    title_tr: format!("Bilinen zararlı yazılım dağıtım alanı: {host}"),
                    title_en: format!("Known malware distribution domain detected: {host}"),
                    explanation_tr: format!(
                        "'{host}' alan adı yerel URLhaus zararlı yazılım kara listesinde yer alıyor!"
                    ),
                    explanation_en: format!(
                        "Domain '{host}' is listed on the local URLhaus malware host blocklist!"
                    ),
                    file: Some(display_path.to_string()),
                    line: None,
                    snippet: Some(host),
                    points: 85,
                });
            }
        }

        findings
    }
}

pub fn get_local_sig_db_status() -> LocalSigDbStatus {
    global_db()
        .read()
        .map(|db| db.status())
        .unwrap_or_default()
}

pub fn check_file_hash_local(display_path: &str, sha256_hex: &str) -> Option<Finding> {
    global_db()
        .read()
        .ok()
        .and_then(|db| db.check_sha256(display_path, sha256_hex))
}

pub fn check_text_iocs_local(display_path: &str, text: &str) -> Vec<Finding> {
    global_db()
        .read()
        .map(|db| db.check_text_iocs(display_path, text))
        .unwrap_or_default()
}

/// Fast O(1) lookup used by live `/proc/net/tcp` C2 connection auditing.
pub fn is_known_bad_ip_local(ip: &str) -> bool {
    global_db()
        .read()
        .map(|db| db.bad_ips.contains(ip))
        .unwrap_or(false)
}

/// Downloads fresh open-source malware SHA-256 (131K+), C2 IP (20K+), and malicious domain (2.9K+) feeds
/// directly in pure Rust using atomic `.tmp` -> rename swaps (zero risk of corrupting the local DB).
pub fn update_local_signature_db() -> Result<LocalSigDbStatus, String> {
    let http = Client::builder()
        .user_agent(concat!("aurshield/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| format!("HTTP istemcisi başlatılamadı: {e}"))?;

    fs::create_dir_all(db_dir()).map_err(|e| format!("Veritabanı dizini oluşturulamadı: {e}"))?;

    let mut fetched_any = false;
    let mut errors = Vec::new();

    // 1. Malware SHA-256 hashes (merge every reachable feed, atomic write + size/count safety cap)
    let mut merged_hashes: HashSet<String> = HashSet::new();
    for url in SHA256_FEED_URLS {
        match http.get(*url).send() {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(text) = resp.text() {
                    if text.len() <= MAX_FEED_BYTES {
                        merged_hashes.extend(
                            parse_sha256_feed(&text)
                                .into_iter()
                                .take(MAX_HASH_ENTRIES),
                        );
                    }
                }
            }
            Ok(resp) => errors.push(format!("SHA-256 feed HTTP {}", resp.status())),
            Err(e) => errors.push(format!("SHA-256 feed: {e}")),
        }
    }
    if !merged_hashes.is_empty() {
        let mut hash_list: Vec<String> = merged_hashes.into_iter().take(MAX_HASH_ENTRIES).collect();
        hash_list.sort_unstable();
        let _ = atomic_write_text(&hashes_file(), &hash_list.join("\n"));
        fetched_any = true;
    }

    // 2. Malicious C2 / attacker IP feeds (merge all reachable feeds, atomic write)
    let mut merged_ips = HashSet::new();
    for url in BAD_IP_FEED_URLS {
        match http.get(*url).send() {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(text) = resp.text() {
                    if text.len() <= MAX_FEED_BYTES {
                        merged_ips.extend(parse_ip_feed(&text).into_iter().take(MAX_IP_ENTRIES));
                    }
                }
            }
            Ok(resp) => errors.push(format!("IP feed HTTP {}", resp.status())),
            Err(e) => errors.push(format!("IP feed: {e}")),
        }
    }
    if !merged_ips.is_empty() {
        let mut ip_list: Vec<String> = merged_ips.into_iter().take(MAX_IP_ENTRIES).collect();
        ip_list.sort_unstable();
        let _ = atomic_write_text(&ips_file(), &ip_list.join("\n"));
        fetched_any = true;
    }

    // 3. URLhaus malicious domain hostfile (atomic write)
    for url in BAD_DOMAIN_FEED_URLS {
        match http.get(*url).send() {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(text) = resp.text() {
                    if text.len() <= MAX_FEED_BYTES {
                        let parsed: Vec<String> = parse_hostfile_feed(&text)
                            .into_iter()
                            .take(MAX_DOMAIN_ENTRIES)
                            .collect();
                        if !parsed.is_empty() {
                            let _ = atomic_write_text(&domains_file(), &parsed.join("\n"));
                            fetched_any = true;
                            break;
                        }
                    }
                }
            }
            Ok(resp) => errors.push(format!("URLhaus mirror HTTP {}", resp.status())),
            Err(e) => errors.push(format!("URLhaus mirror: {e}")),
        }
    }

    // 4. Best-effort curated AurShield YARA rules update (validated before writing; never fails main DB update)
    let _ = update_curated_yara_rules();

    if !fetched_any {
        return Err(format!(
            "İmza kaynaklarına erişilemedi ({})",
            errors.join(" | ")
        ));
    }

    let now = Utc::now();
    let mut refreshed = LocalSigDb::load_from_disk();
    refreshed.last_updated = Some(now.format("%Y-%m-%d %H:%M UTC").to_string());
    refreshed.last_updated_epoch = Some(now.timestamp());
    let status = refreshed.status();

    if let Ok(json) = serde_json::to_string_pretty(&status) {
        let _ = atomic_write_text(&meta_file(), &json);
    }

    if let Ok(mut guard) = global_db().write() {
        *guard = refreshed;
    }

    Ok(status)
}

/// Fetches ONLY AurShield's curated, syntax-validated YARA rulepack (never random noisy 3rd-party YARA dumps).
/// Rejects invalid or overly broad (<6 byte pattern) rules and swaps atomically.
pub fn update_curated_yara_rules() -> Result<usize, String> {
    let url = std::env::var("AURSHIELD_YARA_FEED_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| CURATED_YARA_FEED_URL.to_string());

    let http = Client::builder()
        .user_agent(concat!("aurshield/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| format!("HTTP istemcisi başlatılamadı: {e}"))?;

    let resp = http
        .get(&url)
        .send()
        .map_err(|e| format!("Kural kaynağına erişilemedi: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("YARA kural kaynağı HTTP {}", resp.status()));
    }
    let text = resp
        .text()
        .map_err(|e| format!("YARA kural yanıtı okunamadı: {e}"))?;
    if text.len() > 2 * 1024 * 1024 {
        return Err("YARA kural dosyası 2 MiB güvenlik sınırını aşıyor.".to_string());
    }

    // Strictly validate syntax and minimum pattern length BEFORE saving to disk
    let validated = crate::analyzer::yara_rules::validate_curated_yara_source(&text)?;

    let Some(rules_dir) = crate::analyzer::yara_rules::user_rules_dir() else {
        return Ok(validated.len());
    };
    let target = rules_dir.join("aurshield_curated.yar");
    atomic_write_text(&target, &text)
        .map_err(|e| format!("YARA kural dosyası yazılamadı: {e}"))?;

    let total = crate::analyzer::yara_rules::reload_yara_rules();
    Ok(total)
}

/// Checks if the local signature DB is older than `min_age_hours` and updates it silently if stale.
/// Returns `None` if already fresh (zero network traffic).
pub fn maybe_auto_update_if_stale(min_age_hours: u64) -> Option<Result<LocalSigDbStatus, String>> {
    let st = get_local_sig_db_status();
    let now_epoch = Utc::now().timestamp();
    let min_age_secs = (min_age_hours as i64).saturating_mul(3600);

    if let Some(last_epoch) = st.last_updated_epoch {
        if st.hash_count > 100 && now_epoch.saturating_sub(last_epoch) < min_age_secs {
            return None;
        }
    }
    Some(update_local_signature_db())
}

pub fn parse_sha256_feed(raw: &str) -> Vec<String> {
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter(|l| l.len() == 64 && l.chars().all(|c| c.is_ascii_hexdigit()))
        .map(|l| l.to_ascii_lowercase())
        .collect()
}

pub fn parse_ip_feed(raw: &str) -> Vec<String> {
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter(|l| ipv4_re().is_match(l))
        .map(String::from)
        .collect()
}

pub fn parse_hostfile_feed(raw: &str) -> Vec<String> {
    let mut domains = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        // Hostfile format: "127.0.0.1 evil.example" or bare domain "evil.example"
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        let candidate = if parts.len() >= 2 && (parts[0] == "127.0.0.1" || parts[0] == "0.0.0.0") {
            parts[1]
        } else {
            parts[0]
        };
        let lower = candidate.to_ascii_lowercase();
        if lower.contains('.') && lower != "localhost" && lower.len() >= 4 {
            domains.push(lower);
        }
    }
    domains
}

fn ipv4_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").unwrap())
}

fn url_host_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)https?://(?:[^/@]+@)?([a-z0-9.-]+\.[a-z]{2,})").unwrap())
}
