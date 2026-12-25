use crate::model::{Category, Finding, Severity};
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::env;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use std::time::Duration;

const MALWAREBAZAAR_API: &str = "https://mb-api.abuse.ch/api/v1/";
const VIRUSTOTAL_API: &str = "https://www.virustotal.com/api/v3/files";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatIntelSummary {
    pub sha256: String,
    pub malwarebazaar_status: String,
    pub malwarebazaar_signature: Option<String>,
    pub virustotal_status: String,
    pub virustotal_malicious: Option<u64>,
    pub findings: Vec<Finding>,
}

pub fn sha256_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha256_file(path: &Path) -> Result<String, io::Error> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

/// Queries MalwareBazaar (abuse.ch) and optionally VirusTotal (if VIRUSTOTAL_API_KEY is set) for a SHA-256 hash.
pub fn lookup_hash_reputation(filename: &str, sha256: &str) -> ThreatIntelSummary {
    let client = Client::builder()
        .user_agent(concat!("aurshield/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(12))
        .build();

    let mut summary = ThreatIntelSummary {
        sha256: sha256.to_string(),
        malwarebazaar_status: "sorgulanamadı".to_string(),
        malwarebazaar_signature: None,
        virustotal_status: "API anahtarı ayarlı değil (VIRUSTOTAL_API_KEY)".to_string(),
        virustotal_malicious: None,
        findings: Vec::new(),
    };

    let Ok(http) = client else {
        return summary;
    };

    // 1. MalwareBazaar lookup
    let mut mb_req = http
        .post(MALWAREBAZAAR_API)
        .form(&[("query", "get_info"), ("hash", sha256)]);
    if let Ok(auth_key) = env::var("MALWAREBAZAAR_AUTH_KEY") {
        if !auth_key.trim().is_empty() {
            mb_req = mb_req.header("Auth-Key", auth_key.trim());
        }
    }

    match mb_req.send() {
        Ok(resp) if resp.status().is_success() => {
            if let Ok(json) = resp.json::<serde_json::Value>() {
                let status = json
                    .get("query_status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                if status == "ok" {
                    let sig = json
                        .get("data")
                        .and_then(|d| d.get(0))
                        .and_then(|item| item.get("signature"))
                        .and_then(|s| s.as_str())
                        .unwrap_or("Known Malware")
                        .to_string();
                    summary.malwarebazaar_status = format!("ZARARLI EŞLEŞME ({sig})");
                    summary.malwarebazaar_signature = Some(sig.clone());
                    summary.findings.push(Finding {
                        rule_id: "AS601".to_string(),
                        severity: Severity::Critical,
                        category: Category::ArchiveArtifact,
                        title_tr: format!("MalwareBazaar veritabanında bilinen zararlı hash: {sig}"),
                        title_en: format!("Known malware hash in MalwareBazaar: {sig}"),
                        explanation_tr: format!(
                            "Bu dosyanın SHA-256 özeti ({sha256}) abuse.ch MalwareBazaar veritabanında '{sig}' zararlı yazılımı olarak kayıtlı!"
                        ),
                        explanation_en: format!(
                            "File SHA-256 ({sha256}) matches known malware family '{sig}' in abuse.ch MalwareBazaar!"
                        ),
                        file: Some(filename.to_string()),
                        line: None,
                        snippet: Some(sha256.to_string()),
                        points: 85,
                    });
                } else if status == "hash_not_found" {
                    summary.malwarebazaar_status = "Temiz (veritabanında kayıt yok)".to_string();
                } else {
                    summary.malwarebazaar_status = format!("Yanıt: {status}");
                }
            }
        }
        Ok(resp) => {
            summary.malwarebazaar_status = format!("HTTP {} (MALWAREBAZAAR_AUTH_KEY gerekebilir)", resp.status());
        }
        Err(_) => {
            summary.malwarebazaar_status = "Erişilemedi (çevrimdışı veya ağ kısıtlı)".to_string();
        }
    }

    // 2. Optional VirusTotal v3 lookup
    if let Ok(vt_key) = env::var("VIRUSTOTAL_API_KEY") {
        let key = vt_key.trim();
        if !key.is_empty() {
            let url = format!("{VIRUSTOTAL_API}/{sha256}");
            match http.get(&url).header("x-apikey", key).send() {
                Ok(resp) if resp.status().is_success() => {
                    if let Ok(json) = resp.json::<serde_json::Value>() {
                        let mal = json
                            .pointer("/data/attributes/last_analysis_stats/malicious")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0);
                        summary.virustotal_malicious = Some(mal);
                        summary.virustotal_status = format!("{mal} motor zararlı işaretledi");

                        if mal >= 2 {
                            summary.findings.push(Finding {
                                rule_id: "AS602".to_string(),
                                severity: Severity::Critical,
                                category: Category::ArchiveArtifact,
                                title_tr: format!("VirusTotal üzerinde {mal} antivirüs motoru zararlı tespit etti"),
                                title_en: format!("VirusTotal flagged by {mal} antivirus engines"),
                                explanation_tr: format!("SHA-256 ({sha256}) VirusTotal veritabanında {mal} güvenlik motoru tarafından zararlı olarak raporlanmış."),
                                explanation_en: format!("SHA-256 ({sha256}) is flagged malicious by {mal} engines on VirusTotal."),
                                file: Some(filename.to_string()),
                                line: None,
                                snippet: Some(sha256.to_string()),
                                points: 80,
                            });
                        } else if mal == 1 {
                            summary.findings.push(Finding {
                                rule_id: "AS603".to_string(),
                                severity: Severity::Medium,
                                category: Category::ArchiveArtifact,
                                title_tr: "VirusTotal üzerinde 1 motor şüpheli işaretledi".to_string(),
                                title_en: "VirusTotal flagged by 1 engine".to_string(),
                                explanation_tr: "Tek motor eşleşmesi yanlış pozitif olabilir; yine de dikkatli inceleyin.".to_string(),
                                explanation_en: "Single-engine detection may be a false positive; review carefully.".to_string(),
                                file: Some(filename.to_string()),
                                line: None,
                                snippet: Some(sha256.to_string()),
                                points: 20,
                            });
                        }
                    }
                }
                Ok(resp) if resp.status().as_u16() == 404 => {
                    summary.virustotal_status = "Kayıt bulunamadı (bilinmeyen dosya)".to_string();
                }
                Ok(resp) => {
                    summary.virustotal_status = format!("HTTP {}", resp.status());
                }
                Err(_) => {
                    summary.virustotal_status = "Erişilemedi".to_string();
                }
            }
        }
    }

    summary
}
