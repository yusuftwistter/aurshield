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

/// Multi-source verified malware SHA-256 feed (updated hourly, ~131K hashes, no API key required).
const SHA256_FEED_URLS: &[&str] = &[
    "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-aa.txt",
    "https://raw.githubusercontent.com/amitambekar510/Malicious-Hash-Threat-List/main/malicious_SHA256_hashes_aa.txt",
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

/// Standard EICAR antivirus test string SHA-256 (lets users safely verify antivirus detection offline).
pub const EICAR_SHA256: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LocalSigDbStatus {
    pub hash_count: usize,
    pub bad_ip_count: usize,
    pub bad_domain_count: usize,
    pub last_updated: Option<String>,
    pub db_dir: String,
}

#[derive(Debug, Clone)]
pub struct LocalSigDb {
    pub hashes: HashSet<String>,
    pub bad_ips: HashSet<String>,
    pub bad_domains: HashSet<String>,
    pub last_updated: Option<String>,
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

static GLOBAL_DB: OnceLock<RwLock<LocalSigDb>> = OnceLock::new();

fn global_db() -> &'static RwLock<LocalSigDb> {
    GLOBAL_DB.get_or_init(|| RwLock::new(LocalSigDb::load_from_disk()))
}

impl LocalSigDb {
    pub fn load_from_disk() -> Self {
        let mut db = Self::default();

        if let Ok(raw) = fs::read_to_string(hashes_file()) {
            db.hashes.extend(parse_sha256_feed(&raw));
        }
        if let Ok(raw) = fs::read_to_string(ips_file()) {
            db.bad_ips.extend(parse_ip_feed(&raw));
        }
        if let Ok(raw) = fs::read_to_string(domains_file()) {
            db.bad_domains.extend(parse_hostfile_feed(&raw));
        }
        if let Ok(raw) = fs::read_to_string(meta_file()) {
            if let Ok(meta) = serde_json::from_str::<LocalSigDbStatus>(&raw) {
                db.last_updated = meta.last_updated;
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

        // Check URL domains against URLhaus malware distribution blocklist
        if !self.bad_domains.is_empty() {
            for cap in url_host_re().captures_iter(text) {
                if let Some(host_m) = cap.get(1) {
                    let host = host_m.as_str().to_ascii_lowercase();
                    if self.bad_domains.contains(&host) {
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
                        break;
                    }
                }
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

/// Downloads fresh open-source malware SHA-256 (131K+), C2 IP (20K+), and malicious domain (2.9K+) feeds
/// directly in pure Rust without requiring ClamAV, API keys, or root privileges.
pub fn update_local_signature_db() -> Result<LocalSigDbStatus, String> {
    let http = Client::builder()
        .user_agent(concat!("aurshield/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| format!("HTTP istemcisi başlatılamadı: {e}"))?;

    fs::create_dir_all(db_dir()).map_err(|e| format!("Veritabanı dizini oluşturulamadı: {e}"))?;

    let mut fetched_any = false;
    let mut errors = Vec::new();

    // 1. Malware SHA-256 hashes (try primary mirror, then fallback)
    for url in SHA256_FEED_URLS {
        match http.get(*url).send() {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(text) = resp.text() {
                    let parsed = parse_sha256_feed(&text);
                    if !parsed.is_empty() {
                        let _ = fs::write(hashes_file(), parsed.join("\n"));
                        fetched_any = true;
                        break;
                    }
                }
            }
            Ok(resp) => errors.push(format!("SHA-256 feed HTTP {}", resp.status())),
            Err(e) => errors.push(format!("SHA-256 feed: {e}")),
        }
    }

    // 2. Malicious C2 / attacker IP feeds (merge all reachable feeds)
    let mut merged_ips = HashSet::new();
    for url in BAD_IP_FEED_URLS {
        match http.get(*url).send() {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(text) = resp.text() {
                    let parsed = parse_ip_feed(&text);
                    merged_ips.extend(parsed);
                }
            }
            Ok(resp) => errors.push(format!("IP feed HTTP {}", resp.status())),
            Err(e) => errors.push(format!("IP feed: {e}")),
        }
    }
    if !merged_ips.is_empty() {
        let mut ip_list: Vec<String> = merged_ips.into_iter().collect();
        ip_list.sort_unstable();
        let _ = fs::write(ips_file(), ip_list.join("\n"));
        fetched_any = true;
    }

    // 3. URLhaus malicious domain hostfile (try primary mirror, then fallback)
    for url in BAD_DOMAIN_FEED_URLS {
        match http.get(*url).send() {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(text) = resp.text() {
                    let parsed = parse_hostfile_feed(&text);
                    if !parsed.is_empty() {
                        let _ = fs::write(domains_file(), parsed.join("\n"));
                        fetched_any = true;
                        break;
                    }
                }
            }
            Ok(resp) => errors.push(format!("URLhaus mirror HTTP {}", resp.status())),
            Err(e) => errors.push(format!("URLhaus mirror: {e}")),
        }
    }

    if !fetched_any {
        return Err(format!(
            "İmza kaynaklarına erişilemedi ({})",
            errors.join(" | ")
        ));
    }

    let mut refreshed = LocalSigDb::load_from_disk();
    refreshed.last_updated = Some(Utc::now().format("%Y-%m-%d %H:%M UTC").to_string());
    let status = refreshed.status();

    if let Ok(json) = serde_json::to_string_pretty(&status) {
        let _ = fs::write(meta_file(), json);
    }

    if let Ok(mut guard) = global_db().write() {
        *guard = refreshed;
    }

    Ok(status)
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
