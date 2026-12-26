use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    Tr,
    En,
}

impl Default for Language {
    fn default() -> Self {
        Self::Tr
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn weight(self) -> u32 {
        match self {
            Severity::Info => 0,
            Severity::Low => 6,
            Severity::Medium => 16,
            Severity::High => 32,
            Severity::Critical => 55,
        }
    }

    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Severity::Info, Language::Tr) => "BİLGİ",
            (Severity::Low, Language::Tr) => "DÜŞÜK",
            (Severity::Medium, Language::Tr) => "ORTA",
            (Severity::High, Language::Tr) => "YÜKSEK",
            (Severity::Critical, Language::Tr) => "KRİTİK",
            (Severity::Info, Language::En) => "INFO",
            (Severity::Low, Language::En) => "LOW",
            (Severity::Medium, Language::En) => "MEDIUM",
            (Severity::High, Language::En) => "HIGH",
            (Severity::Critical, Language::En) => "CRITICAL",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.label(Language::En))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Obfuscation,
    DownloadAndExecute,
    ReverseShell,
    CredentialTheft,
    Persistence,
    PrivilegeEscalation,
    TrojanSource,
    Integrity,
    NetworkInHook,
    Reputation,
    Typosquatting,
    UpdateDiff,
    ArchiveArtifact,
    DestructiveCommand,
}

impl Category {
    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Category::Obfuscation, Language::Tr) => "Gizlenmiş Kod",
            (Category::DownloadAndExecute, Language::Tr) => "İndir & Çalıştır",
            (Category::ReverseShell, Language::Tr) => "Ters Kabuk",
            (Category::CredentialTheft, Language::Tr) => "Kimlik/Cüzdan Hırsızlığı",
            (Category::Persistence, Language::Tr) => "Kalıcılık (Persistence)",
            (Category::PrivilegeEscalation, Language::Tr) => "Yetki Yükseltme",
            (Category::TrojanSource, Language::Tr) => "Gizli Unicode / Trojan Source",
            (Category::Integrity, Language::Tr) => "Bütünlük / Checksum",
            (Category::NetworkInHook, Language::Tr) => "Betik İçinde Ağ Erişimi",
            (Category::Reputation, Language::Tr) => "AUR İtibar",
            (Category::Typosquatting, Language::Tr) => "Taklit Paket Adı",
            (Category::UpdateDiff, Language::Tr) => "Güncelleme Değişikliği",
            (Category::ArchiveArtifact, Language::Tr) => "Paket Arşivi / İkili",
            (Category::DestructiveCommand, Language::Tr) => "Yıkıcı Komut",
            (Category::Obfuscation, Language::En) => "Obfuscation",
            (Category::DownloadAndExecute, Language::En) => "Download & Execute",
            (Category::ReverseShell, Language::En) => "Reverse Shell",
            (Category::CredentialTheft, Language::En) => "Credential Theft",
            (Category::Persistence, Language::En) => "Persistence",
            (Category::PrivilegeEscalation, Language::En) => "Privilege Escalation",
            (Category::TrojanSource, Language::En) => "Trojan Source / Unicode",
            (Category::Integrity, Language::En) => "Integrity / Checksum",
            (Category::NetworkInHook, Language::En) => "Network in Hook",
            (Category::Reputation, Language::En) => "AUR Reputation",
            (Category::Typosquatting, Language::En) => "Typosquatting",
            (Category::UpdateDiff, Language::En) => "Update Diff",
            (Category::ArchiveArtifact, Language::En) => "Archive / Binary",
            (Category::DestructiveCommand, Language::En) => "Destructive Command",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub severity: Severity,
    pub category: Category,
    pub title_tr: String,
    pub title_en: String,
    pub explanation_tr: String,
    pub explanation_en: String,
    pub file: Option<String>,
    pub line: Option<usize>,
    pub snippet: Option<String>,
    pub points: u32,
}

impl Finding {
    pub fn title(&self, lang: Language) -> &str {
        match lang {
            Language::Tr => &self.title_tr,
            Language::En => &self.title_en,
        }
    }

    pub fn explanation(&self, lang: Language) -> &str {
        match lang {
            Language::Tr => &self.explanation_tr,
            Language::En => &self.explanation_en,
        }
    }

    /// Returns `true` when this finding represents an actionable malware/security threat
    /// (as opposed to an informational reputation notice or low-confidence heuristic advisory).
    pub fn is_actionable_threat(&self) -> bool {
        if self.severity < Severity::Medium {
            return false;
        }
        if self.category == Category::Reputation {
            return false;
        }
        !matches!(
            self.rule_id.as_str(),
            "AS301" | "AS302" | "AS303" | "AS304" | "AS305" | "AV006" | "ELF005" | "ELF006" | "ELF007"
        )
    }

    /// Returns `true` for non-malware advisory/reputation warnings (orphan AUR package, low-vote `-bin`,
    /// UPX/entropy note, standalone IPv4 note, unsigned 3rd-party repo config).
    pub fn is_advisory_warning(&self) -> bool {
        !self.is_actionable_threat() && self.severity >= Severity::Low
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Safe,
    Low,
    Medium,
    High,
    Critical,
}

impl Verdict {
    pub fn from_score_and_max(score: u32, max_severity: Option<Severity>) -> Self {
        if max_severity == Some(Severity::Critical) || score >= 80 {
            Verdict::Critical
        } else if score >= 60 || max_severity == Some(Severity::High) && score >= 45 {
            Verdict::High
        } else if score >= 35 {
            Verdict::Medium
        } else if score >= 15 {
            Verdict::Low
        } else {
            Verdict::Safe
        }
    }

    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Verdict::Safe, Language::Tr) => "GÜVENLİ",
            (Verdict::Low, Language::Tr) => "DÜŞÜK RİSK",
            (Verdict::Medium, Language::Tr) => "ORTA RİSK — İNCELEYİN",
            (Verdict::High, Language::Tr) => "YÜKSEK RİSK — ÖNERİLMEZ",
            (Verdict::Critical, Language::Tr) => "KRİTİK TEHLİKE — KURMAYIN",
            (Verdict::Safe, Language::En) => "SAFE",
            (Verdict::Low, Language::En) => "LOW RISK",
            (Verdict::Medium, Language::En) => "MEDIUM RISK — REVIEW",
            (Verdict::High, Language::En) => "HIGH RISK — NOT RECOMMENDED",
            (Verdict::Critical, Language::En) => "CRITICAL DANGER — DO NOT INSTALL",
        }
    }

    pub fn meets_threshold(self, threshold: Severity) -> bool {
        let rank = match self {
            Verdict::Safe => 0,
            Verdict::Low => 1,
            Verdict::Medium => 2,
            Verdict::High => 3,
            Verdict::Critical => 4,
        };
        let threshold_rank = match threshold {
            Severity::Info => 0,
            Severity::Low => 1,
            Severity::Medium => 2,
            Severity::High => 3,
            Severity::Critical => 4,
        };
        rank >= threshold_rank
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AurPackageInfo {
    pub name: String,
    pub package_base: String,
    pub version: String,
    pub description: Option<String>,
    #[serde(rename = "URL")]
    pub url: Option<String>,
    pub maintainer: Option<String>,
    pub num_votes: u64,
    pub popularity: f64,
    pub out_of_date: Option<i64>,
    pub first_submitted: i64,
    pub last_modified: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanTargetKind {
    AurPackage,
    LocalPkgbuild,
    LocalDirectory,
    PackageArchive,
    UpdateDiff,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub target: String,
    pub target_kind: ScanTargetKind,
    pub score: u32,
    pub verdict: Verdict,
    pub aur_info: Option<AurPackageInfo>,
    pub scanned_files: Vec<String>,
    pub findings: Vec<Finding>,
}

impl ScanReport {
    pub fn from_findings(
        target: impl Into<String>,
        target_kind: ScanTargetKind,
        aur_info: Option<AurPackageInfo>,
        scanned_files: Vec<String>,
        mut findings: Vec<Finding>,
    ) -> Self {
        findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| b.points.cmp(&a.points))
                .then_with(|| a.rule_id.cmp(&b.rule_id))
        });

        let raw_score: u32 = findings.iter().map(|f| f.points).sum();
        let score = raw_score.min(100);
        let max_severity = findings.iter().map(|f| f.severity).max();
        let verdict = Verdict::from_score_and_max(score, max_severity);

        Self {
            target: target.into(),
            target_kind,
            score,
            verdict,
            aur_info,
            scanned_files,
            findings,
        }
    }
}
