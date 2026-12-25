use crate::model::{Category, Finding, Severity};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

const BUILTIN_YARA_RULES: &str = include_str!("../../rules/arch_linux_threats.yar");

#[derive(Debug, Clone)]
pub struct YaraStringPattern {
    pub needle: Vec<u8>,
    pub nocase: bool,
}

#[derive(Debug, Clone, Copy)]
pub enum YaraCondition {
    Any,
    All,
    AtLeast(usize),
}

#[derive(Debug, Clone)]
pub struct YaraRule {
    pub name: String,
    pub id: String,
    pub severity: Severity,
    pub description_tr: String,
    pub description_en: String,
    pub strings: Vec<YaraStringPattern>,
    pub condition: YaraCondition,
}

impl YaraRule {
    pub fn matches(&self, data: &[u8]) -> Option<String> {
        if self.strings.is_empty() {
            return None;
        }
        let lower_data: Option<Vec<u8>> = if self.strings.iter().any(|s| s.nocase) {
            Some(data.iter().map(|b| b.to_ascii_lowercase()).collect())
        } else {
            None
        };

        let mut matched_count = 0usize;
        let mut first_match: Option<String> = None;

        for pat in &self.strings {
            let hit = if pat.nocase {
                let hay = lower_data.as_deref().unwrap_or(data);
                let needle: Vec<u8> = pat.needle.iter().map(|b| b.to_ascii_lowercase()).collect();
                contains_subslice(hay, &needle)
            } else {
                contains_subslice(data, &pat.needle)
            };

            if hit {
                matched_count += 1;
                if first_match.is_none() {
                    first_match = Some(String::from_utf8_lossy(&pat.needle).to_string());
                }
            }
        }

        let triggered = match self.condition {
            YaraCondition::Any => matched_count >= 1,
            YaraCondition::All => matched_count == self.strings.len(),
            YaraCondition::AtLeast(n) => matched_count >= n,
        };

        if triggered {
            first_match
        } else {
            None
        }
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Parses a YARA rule file supporting `meta`, `strings` (quoted ASCII + `nocase`), and `condition` (`any of them`, `all of them`, `<N> of them`).
pub fn parse_yara_source(src: &str) -> Vec<YaraRule> {
    let mut rules = Vec::new();
    let lines: Vec<&str> = src.lines().collect();
    let mut i = 0;

    while i < lines.len() {
        let line = lines[i].trim();
        if line.starts_with("rule ") {
            let name = line
                .trim_start_matches("rule ")
                .split(|c: char| c.is_whitespace() || c == '{')
                .next()
                .unwrap_or("CustomRule")
                .to_string();

            let mut id = format!("YARA-{}", name.to_uppercase());
            let mut severity = Severity::High;
            let mut description_tr = format!("YARA kural eşleşmesi: {name}");
            let mut description_en = format!("YARA rule match: {name}");
            let mut strings = Vec::new();
            let mut condition = YaraCondition::Any;
            let mut section = "";

            i += 1;
            while i < lines.len() {
                let l = lines[i].trim();
                if l == "}" {
                    break;
                }
                if l.starts_with("//") || l.is_empty() {
                    i += 1;
                    continue;
                }
                match l {
                    "meta:" => section = "meta",
                    "strings:" => section = "strings",
                    "condition:" => section = "condition",
                    _ => match section {
                        "meta" => {
                            if let Some((k, v)) = l.split_once('=') {
                                let key = k.trim();
                                let val = v.trim().trim_matches('"').to_string();
                                match key {
                                    "id" => id = val,
                                    "severity" => {
                                        severity = match val.to_ascii_lowercase().as_str() {
                                            "critical" => Severity::Critical,
                                            "high" => Severity::High,
                                            "medium" => Severity::Medium,
                                            "low" => Severity::Low,
                                            _ => Severity::Info,
                                        };
                                    }
                                    "description_tr" => description_tr = val,
                                    "description_en" | "description" => description_en = val,
                                    _ => {}
                                }
                            }
                        }
                        "strings" => {
                            if let Some((_, rhs)) = l.split_once('=') {
                                let rhs = rhs.trim();
                                if let Some(start) = rhs.find('"') {
                                    if let Some(end_rel) = rhs[start + 1..].find('"') {
                                        let raw_str = &rhs[start + 1..start + 1 + end_rel];
                                        let tail = &rhs[start + 1 + end_rel + 1..];
                                        let nocase = tail.contains("nocase");
                                        strings.push(YaraStringPattern {
                                            needle: raw_str.as_bytes().to_vec(),
                                            nocase,
                                        });
                                    }
                                }
                            }
                        }
                        "condition" => {
                            let lower = l.to_ascii_lowercase();
                            if lower.contains("all of them") {
                                condition = YaraCondition::All;
                            } else if lower.contains("any of them") {
                                condition = YaraCondition::Any;
                            } else if let Some(num_str) = lower.split_whitespace().next() {
                                if let Ok(n) = num_str.parse::<usize>() {
                                    condition = YaraCondition::AtLeast(n);
                                }
                            }
                        }
                        _ => {}
                    },
                }
                i += 1;
            }

            if !strings.is_empty() {
                rules.push(YaraRule {
                    name,
                    id,
                    severity,
                    description_tr,
                    description_en,
                    strings,
                    condition,
                });
            }
        }
        i += 1;
    }

    rules
}

/// Validates a downloaded curated YARA rulepack before saving it to disk so corrupted
/// or overly broad rules (short patterns < 6 bytes) can never cause crashes or false-positive storms.
pub fn validate_curated_yara_source(src: &str) -> Result<Vec<YaraRule>, String> {
    let trimmed = src.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("<!DOCTYPE")
        || trimmed.starts_with("<html")
        || trimmed.starts_with("<HTML")
    {
        return Err("Geçersiz YARA kural yanıtı (HTML veya boş içerik).".to_string());
    }
    let rules = parse_yara_source(trimmed);
    if rules.is_empty() {
        return Err("İndirilen dosyada geçerli YARA kuralı bulunamadı.".to_string());
    }
    if rules.len() > 500 {
        return Err(format!(
            "Güvenlik sınırı aşıldı: {} kural (en fazla 500 izin verilir).",
            rules.len()
        ));
    }
    for rule in &rules {
        for pat in &rule.strings {
            if pat.needle.len() < 6 {
                return Err(format!(
                    "'{}' kuralında yanlış alarma yol açabilecek çok kısa desen (<6 bayt) reddedildi.",
                    rule.name
                ));
            }
        }
    }
    Ok(rules)
}

fn load_rules_fresh() -> Vec<YaraRule> {
    let mut by_id: std::collections::BTreeMap<String, YaraRule> = std::collections::BTreeMap::new();
    for r in parse_yara_source(BUILTIN_YARA_RULES) {
        by_id.insert(r.id.clone(), r);
    }
    if let Some(user_dir) = user_rules_dir() {
        for r in load_rules_from_dir(&user_dir) {
            by_id.insert(r.id.clone(), r);
        }
    }
    by_id.into_values().collect()
}

fn rule_store() -> &'static std::sync::RwLock<Vec<YaraRule>> {
    static LOADED: OnceLock<std::sync::RwLock<Vec<YaraRule>>> = OnceLock::new();
    LOADED.get_or_init(|| std::sync::RwLock::new(load_rules_fresh()))
}

pub fn load_all_rules() -> Vec<YaraRule> {
    rule_store()
        .read()
        .map(|g| g.clone())
        .unwrap_or_else(|_| load_rules_fresh())
}

pub fn reload_yara_rules() -> usize {
    let fresh = load_rules_fresh();
    let count = fresh.len();
    if let Ok(mut guard) = rule_store().write() {
        *guard = fresh;
    }
    count
}

pub fn load_rules_from_dir(dir: &Path) -> Vec<YaraRule> {
    let mut rules = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return rules;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("yar") {
            if let Ok(content) = fs::read_to_string(&path) {
                rules.extend(parse_yara_source(&content));
            }
        }
    }
    rules
}

pub fn user_rules_dir() -> Option<PathBuf> {
    env::var("HOME")
        .ok()
        .map(|h| PathBuf::from(h).join(".config/aurshield/rules"))
}

pub fn scan_bytes_with_yara(filename: &str, data: &[u8]) -> Vec<Finding> {
    if let Ok(guard) = rule_store().read() {
        scan_bytes_with_ruleset(filename, data, &guard)
    } else {
        Vec::new()
    }
}

pub fn scan_bytes_with_ruleset(filename: &str, data: &[u8], rules: &[YaraRule]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for rule in rules {
        if let Some(matched) = rule.matches(data) {
            findings.push(Finding {
                rule_id: rule.id.clone(),
                severity: rule.severity,
                category: Category::Obfuscation,
                title_tr: format!("YARA kural eşleşmesi: {}", rule.name),
                title_en: format!("YARA rule match: {}", rule.name),
                explanation_tr: rule.description_tr.clone(),
                explanation_en: rule.description_en.clone(),
                file: Some(filename.to_string()),
                line: None,
                snippet: Some(matched),
                points: rule.severity.weight(),
            });
        }
    }
    findings
}
