use crate::model::{Category, Finding, Severity};
use regex::bytes::{Regex as BytesRegex, RegexBuilder as BytesRegexBuilder};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

const BUILTIN_YARA_RULES: &str = include_str!("../../rules/arch_linux_threats.yar");
pub const BUILTIN_RULES_VERSION: u32 = 6;

#[derive(Debug, Clone)]
pub enum YaraPatternKind {
    Literal {
        needle: Vec<u8>,
        lower_needle: Vec<u8>,
        nocase: bool,
    },
    Regex {
        raw: String,
        regex: BytesRegex,
    },
    Hex {
        raw: String,
        bytes: Vec<Option<u8>>,
    },
}

#[derive(Debug, Clone)]
pub struct YaraStringPattern {
    pub id: String,
    pub kind: YaraPatternKind,
}

#[derive(Debug, Clone)]
pub enum YaraCondition {
    AnyOfThem,
    AllOfThem,
    AtLeastOfThem(usize),
    AnyOfPrefix(String),
    AllOfPrefix(String),
    AtLeastOfPrefix(usize, String),
    AtLeastOfVars(usize, Vec<String>),
    Var(String),
    Not(Box<YaraCondition>),
    And(Vec<YaraCondition>),
    Or(Vec<YaraCondition>),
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
        let mut lower_cache: Option<Vec<u8>> = None;
        self.matches_with_cache(data, &mut lower_cache)
    }

    pub fn matches_with_cache(
        &self,
        data: &[u8],
        lower_cache: &mut Option<Vec<u8>>,
    ) -> Option<String> {
        if self.strings.is_empty() {
            return None;
        }
        let mut pat_cache: Vec<Option<Option<String>>> = vec![None; self.strings.len()];
        let mut evidence: Vec<String> = Vec::new();

        if self.eval_condition(
            &self.condition,
            data,
            lower_cache,
            &mut pat_cache,
            &mut evidence,
        ) {
            if evidence.is_empty() {
                return Some(self.name.clone());
            }
            let mut uniq: Vec<String> = Vec::new();
            for item in evidence {
                let clean = truncate_yara_match(&item);
                if !uniq.contains(&clean) {
                    uniq.push(clean);
                    if uniq.len() >= 3 {
                        break;
                    }
                }
            }
            Some(uniq.join(" + "))
        } else {
            None
        }
    }

    fn match_pattern_at(
        &self,
        idx: usize,
        data: &[u8],
        lower_cache: &mut Option<Vec<u8>>,
        pat_cache: &mut [Option<Option<String>>],
    ) -> Option<String> {
        if let Some(cached) = &pat_cache[idx] {
            return cached.clone();
        }
        let pat = &self.strings[idx];
        let result = match &pat.kind {
            YaraPatternKind::Literal {
                needle,
                lower_needle,
                nocase,
            } => {
                let hit = if *nocase {
                    let hay = lower_cache.get_or_insert_with(|| {
                        data.iter().map(|b| b.to_ascii_lowercase()).collect()
                    });
                    contains_subslice(hay, lower_needle)
                } else {
                    contains_subslice(data, needle)
                };
                if hit {
                    Some(String::from_utf8_lossy(needle).to_string())
                } else {
                    None
                }
            }
            YaraPatternKind::Regex { regex, .. } => regex
                .find(data)
                .map(|m| String::from_utf8_lossy(m.as_bytes()).to_string()),
            YaraPatternKind::Hex { raw, bytes } => {
                if match_hex_pattern(data, bytes) {
                    Some(format!("{{{raw}}}"))
                } else {
                    None
                }
            }
        };
        pat_cache[idx] = Some(result.clone());
        result
    }

    fn eval_condition(
        &self,
        cond: &YaraCondition,
        data: &[u8],
        lower_cache: &mut Option<Vec<u8>>,
        pat_cache: &mut [Option<Option<String>>],
        evidence: &mut Vec<String>,
    ) -> bool {
        match cond {
            YaraCondition::AnyOfThem => self.eval_group(
                None,
                1,
                false,
                data,
                lower_cache,
                pat_cache,
                evidence,
            ),
            YaraCondition::AllOfThem => self.eval_group(
                None,
                self.strings.len(),
                true,
                data,
                lower_cache,
                pat_cache,
                evidence,
            ),
            YaraCondition::AtLeastOfThem(n) => self.eval_group(
                None,
                (*n).max(1),
                false,
                data,
                lower_cache,
                pat_cache,
                evidence,
            ),
            YaraCondition::AnyOfPrefix(prefix) => self.eval_group(
                Some(prefix.as_str()),
                1,
                false,
                data,
                lower_cache,
                pat_cache,
                evidence,
            ),
            YaraCondition::AllOfPrefix(prefix) => {
                let count = self
                    .strings
                    .iter()
                    .filter(|s| s.id.starts_with(prefix.as_str()))
                    .count();
                if count == 0 {
                    return false;
                }
                self.eval_group(
                    Some(prefix.as_str()),
                    count,
                    true,
                    data,
                    lower_cache,
                    pat_cache,
                    evidence,
                )
            }
            YaraCondition::AtLeastOfPrefix(n, prefix) => self.eval_group(
                Some(prefix.as_str()),
                (*n).max(1),
                false,
                data,
                lower_cache,
                pat_cache,
                evidence,
            ),
            YaraCondition::AtLeastOfVars(n, var_ids) => {
                let min_needed = (*n).max(1);
                let mut matched = 0usize;
                let mut local_ev = Vec::new();
                for var_id in var_ids {
                    for idx in 0..self.strings.len() {
                        if self.strings[idx].id == *var_id {
                            if let Some(m) =
                                self.match_pattern_at(idx, data, lower_cache, pat_cache)
                            {
                                matched += 1;
                                local_ev.push(m);
                                if matched >= min_needed {
                                    evidence.extend(local_ev);
                                    return true;
                                }
                            }
                            break;
                        }
                    }
                }
                false
            }
            YaraCondition::Var(var_id) => {
                for idx in 0..self.strings.len() {
                    if self.strings[idx].id == *var_id {
                        if let Some(m) = self.match_pattern_at(idx, data, lower_cache, pat_cache) {
                            evidence.push(m);
                            return true;
                        }
                        return false;
                    }
                }
                false
            }
            YaraCondition::Not(inner) => {
                let mut ignored_ev = Vec::new();
                !self.eval_condition(inner, data, lower_cache, pat_cache, &mut ignored_ev)
            }
            YaraCondition::And(parts) => {
                if parts.is_empty() {
                    return false;
                }
                let mut local_ev = Vec::new();
                for part in parts {
                    if !self.eval_condition(part, data, lower_cache, pat_cache, &mut local_ev) {
                        return false;
                    }
                }
                evidence.extend(local_ev);
                true
            }
            YaraCondition::Or(parts) => {
                for part in parts {
                    let mut local_ev = Vec::new();
                    if self.eval_condition(part, data, lower_cache, pat_cache, &mut local_ev) {
                        evidence.extend(local_ev);
                        return true;
                    }
                }
                false
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_group(
        &self,
        prefix: Option<&str>,
        min_needed: usize,
        require_all: bool,
        data: &[u8],
        lower_cache: &mut Option<Vec<u8>>,
        pat_cache: &mut [Option<Option<String>>],
        evidence: &mut Vec<String>,
    ) -> bool {
        let mut matched = 0usize;
        let mut local_ev = Vec::new();
        let mut eligible = 0usize;

        for idx in 0..self.strings.len() {
            if let Some(pref) = prefix {
                if !self.strings[idx].id.starts_with(pref) {
                    continue;
                }
            }
            eligible += 1;
            if let Some(m) = self.match_pattern_at(idx, data, lower_cache, pat_cache) {
                matched += 1;
                local_ev.push(m);
                if !require_all && matched >= min_needed {
                    evidence.extend(local_ev);
                    return true;
                }
            } else if require_all {
                return false;
            }
        }

        if eligible > 0 && matched >= min_needed {
            evidence.extend(local_ev);
            true
        } else {
            false
        }
    }
}

fn truncate_yara_match(s: &str) -> String {
    let clean = s.trim();
    if clean.chars().count() <= 64 {
        clean.to_string()
    } else {
        let short: String = clean.chars().take(61).collect();
        format!("{short}...")
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    memchr::memmem::find(haystack, needle).is_some()
}

/// Parses optional `// aurshield-rules-version: N` header comment (defaults to 1).
pub fn parse_rules_version(src: &str) -> u32 {
    for line in src.lines().take(10) {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("// aurshield-rules-version:") {
            if let Ok(v) = rest.trim().parse::<u32>() {
                return v;
            }
        }
    }
    1
}

/// Parses a YARA string line RHS supporting quoted ASCII literals (with `\"` / `\\` escapes)
/// and native `/regex/[i]` patterns.
fn parse_yara_pattern(id: String, rhs: &str) -> Option<YaraStringPattern> {
    let rhs = rhs.trim();
    if let Some(rest) = rhs.strip_prefix('"') {
        let mut out = Vec::new();
        let mut chars = rest.char_indices();
        let mut end_byte: Option<usize> = None;
        while let Some((i, c)) = chars.next() {
            if c == '\\' {
                if let Some((_, next_c)) = chars.next() {
                    match next_c {
                        '"' => out.push(b'"'),
                        '\\' => out.push(b'\\'),
                        'n' => out.push(b'\n'),
                        'r' => out.push(b'\r'),
                        't' => out.push(b'\t'),
                        other => {
                            out.push(b'\\');
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(other.encode_utf8(&mut buf).as_bytes());
                        }
                    }
                }
            } else if c == '"' {
                end_byte = Some(i);
                break;
            } else {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
        let end = end_byte?;
        let tail = &rest[end + 1..];
        let nocase = tail.split_whitespace().any(|tok| tok == "nocase");
        if out.is_empty() {
            return None;
        }
        let lower_needle = if nocase {
            out.iter().map(|b| b.to_ascii_lowercase()).collect()
        } else {
            Vec::new()
        };
        return Some(YaraStringPattern {
            id,
            kind: YaraPatternKind::Literal {
                needle: out,
                lower_needle,
                nocase,
            },
        });
    }

    if let Some(rest) = rhs.strip_prefix('/') {
        let mut raw = String::new();
        let mut chars = rest.char_indices();
        let mut end_byte: Option<usize> = None;
        while let Some((i, c)) = chars.next() {
            if c == '\\' {
                if let Some((_, next_c)) = chars.next() {
                    if next_c == '/' {
                        raw.push('/');
                    } else {
                        raw.push('\\');
                        raw.push(next_c);
                    }
                }
            } else if c == '/' {
                end_byte = Some(i);
                break;
            } else {
                raw.push(c);
            }
        }
        let end = end_byte?;
        let tail = rest[end + 1..].trim();
        let nocase = tail.starts_with('i')
            || tail.split_whitespace().any(|tok| tok == "nocase");
        if raw.is_empty() {
            return None;
        }
        let regex = BytesRegexBuilder::new(&raw)
            .case_insensitive(nocase)
            .unicode(false)
            .size_limit(2 * 1024 * 1024)
            .build()
            .ok()?;
        return Some(YaraStringPattern {
            id,
            kind: YaraPatternKind::Regex { raw, regex },
        });
    }

    if let Some(rest) = rhs.strip_prefix('{') {
        let end = rest.find('}')?;
        let raw = rest[..end].trim().to_string();
        let mut bytes = Vec::new();
        for tok in raw.split_whitespace() {
            if tok == "??" {
                bytes.push(None);
            } else if tok.len() == 2 && tok.chars().all(|c| c.is_ascii_hexdigit()) {
                let b = u8::from_str_radix(tok, 16).ok()?;
                bytes.push(Some(b));
            } else {
                return None;
            }
        }
        if bytes.is_empty() {
            return None;
        }
        return Some(YaraStringPattern {
            id,
            kind: YaraPatternKind::Hex { raw, bytes },
        });
    }

    None
}

fn match_hex_pattern(haystack: &[u8], pattern: &[Option<u8>]) -> bool {
    let plen = pattern.len();
    if plen == 0 || plen > haystack.len() {
        return false;
    }
    // Anchor on the first non-wildcard byte via memchr for fast scanning
    let Some((anchor_off, anchor_byte)) = pattern
        .iter()
        .enumerate()
        .find_map(|(i, b)| b.map(|v| (i, v)))
    else {
        return true;
    };
    let mut start = anchor_off;
    let last_anchor = haystack.len() - (plen - anchor_off);
    while start <= last_anchor {
        let Some(rel) = memchr::memchr(anchor_byte, &haystack[start..=last_anchor]) else {
            return false;
        };
        let cand = start + rel - anchor_off;
        if pattern
            .iter()
            .enumerate()
            .all(|(i, expected)| expected.is_none_or(|b| haystack[cand + i] == b))
        {
            return true;
        }
        start = start + rel + 1;
    }
    false
}

fn strip_outer_parens(expr: &str) -> &str {
    let mut s = expr.trim();
    loop {
        if !(s.starts_with('(') && s.ends_with(')')) {
            break;
        }
        let mut depth = 0i32;
        let mut wraps_all = true;
        for (i, c) in s.char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 && i < s.len() - 1 {
                        wraps_all = false;
                        break;
                    }
                }
                _ => {}
            }
        }
        if wraps_all && depth == 0 {
            s = s[1..s.len() - 1].trim();
        } else {
            break;
        }
    }
    s
}

fn split_top_level_keyword<'a>(expr: &'a str, kw: &str) -> Vec<&'a str> {
    let bytes = expr.as_bytes();
    let kw_bytes = kw.as_bytes();
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        match bytes[i] {
            b'(' => depth += 1,
            b')' => depth -= 1,
            _ => {}
        }
        if depth == 0 && i + kw_bytes.len() <= bytes.len() {
            let slice = &expr[i..i + kw_bytes.len()];
            if slice.eq_ignore_ascii_case(kw) {
                let prev_ok = i > 0 && bytes[i - 1].is_ascii_whitespace();
                let next_ok = i + kw_bytes.len() < bytes.len()
                    && bytes[i + kw_bytes.len()].is_ascii_whitespace();
                if prev_ok && next_ok {
                    parts.push(expr[start..i].trim());
                    start = i + kw_bytes.len();
                    i = start;
                    continue;
                }
            }
        }
        i += 1;
    }
    parts.push(expr[start..].trim());
    parts
}

fn parse_condition_expr(raw: &str) -> Option<YaraCondition> {
    let expr = strip_outer_parens(raw);
    if expr.is_empty() {
        return None;
    }

    let or_parts = split_top_level_keyword(expr, "or");
    if or_parts.len() > 1 {
        let parsed: Option<Vec<_>> = or_parts.into_iter().map(parse_condition_expr).collect();
        return parsed.map(YaraCondition::Or);
    }

    let and_parts = split_top_level_keyword(expr, "and");
    if and_parts.len() > 1 {
        let parsed: Option<Vec<_>> = and_parts.into_iter().map(parse_condition_expr).collect();
        return parsed.map(YaraCondition::And);
    }

    let lower = expr.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("not ") {
        let orig_rest = &expr[expr.len() - rest.len()..];
        return parse_condition_expr(orig_rest).map(|inner| YaraCondition::Not(Box::new(inner)));
    }
    if lower == "all of them" {
        return Some(YaraCondition::AllOfThem);
    }
    if lower == "any of them" {
        return Some(YaraCondition::AnyOfThem);
    }
    if let Some(rest) = lower.strip_suffix(" of them") {
        if let Ok(n) = rest.trim().parse::<usize>() {
            return Some(YaraCondition::AtLeastOfThem(n));
        }
    }

    // Group wildcards: `any of ($clip*)`, `all of ($key*)`, `2 of ($a*)`,
    // or explicit variable tuples: `2 of ($b, $c, $d)`, `any of ($x, $y)`
    if let Some(of_pos) = lower.find(" of ") {
        let lhs = lower[..of_pos].trim();
        let rhs = expr[of_pos + 4..].trim();
        let inner = strip_outer_parens(rhs);
        if let Some(prefix_star) = inner.strip_suffix('*') {
            if prefix_star.starts_with('$') && prefix_star.len() >= 2 {
                let prefix = prefix_star.to_string();
                if lhs == "any" {
                    return Some(YaraCondition::AnyOfPrefix(prefix));
                }
                if lhs == "all" {
                    return Some(YaraCondition::AllOfPrefix(prefix));
                }
                if let Ok(n) = lhs.parse::<usize>() {
                    return Some(YaraCondition::AtLeastOfPrefix(n, prefix));
                }
            }
        } else if inner.contains(',') {
            let vars: Vec<String> = inner
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| s.starts_with('$') && s.len() >= 2)
                .collect();
            if !vars.is_empty() {
                let needed = if lhs == "any" {
                    Some(1)
                } else if lhs == "all" {
                    Some(vars.len())
                } else {
                    lhs.parse::<usize>().ok()
                };
                if let Some(n) = needed {
                    return Some(YaraCondition::AtLeastOfVars(n, vars));
                }
            }
        }
    }

    // Direct string variable reference: `$mem`, `$target`
    if expr.starts_with('$')
        && expr.len() >= 2
        && expr[1..]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Some(YaraCondition::Var(expr.to_string()));
    }

    None
}

/// Parses a YARA rule file supporting `meta`, `strings` (quoted ASCII + `nocase`, and `/regex/[i]`),
/// and `condition` (`any/all/<N> of them`, `any/all/<N> of ($prefix*)`, `$var`, `and`, `or`).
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
            let mut condition_lines: Vec<&str> = Vec::new();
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
                            if let Some((lhs, rhs)) = l.split_once('=') {
                                let var_id = lhs.trim().to_string();
                                if var_id.starts_with('$') {
                                    if let Some(pat) = parse_yara_pattern(var_id, rhs) {
                                        strings.push(pat);
                                    }
                                }
                            }
                        }
                        "condition" => {
                            condition_lines.push(l);
                        }
                        _ => {}
                    },
                }
                i += 1;
            }

            let cond_joined = condition_lines.join(" ");
            let condition = if cond_joined.trim().is_empty() {
                Some(YaraCondition::AnyOfThem)
            } else {
                parse_condition_expr(&cond_joined)
            };

            if !strings.is_empty() {
                if let Some(condition) = condition {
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
        }
        i += 1;
    }

    rules
}

/// Validates a downloaded curated YARA rulepack before saving it to disk so corrupted
/// or overly broad rules can never cause crashes or false-positive storms.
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
        let is_compound_and = matches!(rule.condition, YaraCondition::And(ref p) if p.len() >= 2);
        let min_lit_len = if is_compound_and { 4 } else { 6 };
        for pat in &rule.strings {
            match &pat.kind {
                YaraPatternKind::Literal { needle, .. } => {
                    if needle.len() < min_lit_len {
                        return Err(format!(
                            "'{}' kuralında yanlış alarma yol açabilecek çok kısa desen (<{} bayt) reddedildi.",
                            rule.name, min_lit_len
                        ));
                    }
                }
                YaraPatternKind::Regex { raw, .. } => {
                    if raw.len() < 6 || matches!(raw.as_str(), ".*" | ".+" | "^.*$" | ".{1,}") {
                        return Err(format!(
                            "'{}' kuralında aşırı genel veya çok kısa regex deseni reddedildi.",
                            rule.name
                        ));
                    }
                }
                YaraPatternKind::Hex { bytes, .. } => {
                    let concrete = bytes.iter().filter(|b| b.is_some()).count();
                    if concrete < 4 {
                        return Err(format!(
                            "'{}' kuralında çok kısa hex bayt deseni (<4 sabit bayt) reddedildi.",
                            rule.name
                        ));
                    }
                }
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
                // Guard: never let a stale cached `aurshield_curated.yar` from an older release
                // overwrite newer built-in rules (e.g. v1 cached rules shadowing v2 false-positive fixes).
                let is_curated_cache = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n == "aurshield_curated.yar")
                    .unwrap_or(false);
                if is_curated_cache && parse_rules_version(&content) < BUILTIN_RULES_VERSION {
                    continue;
                }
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

fn exec_start_line_is_suspicious(exec_line_lower: &str) -> bool {
    exec_line_lower.contains("/tmp/")
        || exec_line_lower.contains("/var/tmp/")
        || exec_line_lower.contains("/dev/shm/")
        || exec_line_lower.contains("curl ")
        || exec_line_lower.contains("wget ")
        || exec_line_lower.contains("bash -c")
        || exec_line_lower.contains("sh -c")
        || exec_line_lower.contains("base64")
        || exec_line_lower.contains("python -c")
        || exec_line_lower.contains("python3 -c")
        || exec_line_lower.contains("/dev/tcp/")
        || exec_line_lower.contains("nc ")
        || exec_line_lower.contains("ncat ")
        || exec_line_lower.contains("nohup ")
        || exec_line_lower.contains("eval ")
}

fn script_has_active_systemd_backdoor_signal(data: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(data) else {
        return true;
    };

    // When inline `ExecStart=` definitions exist (e.g. installer heredoc writing a `.service` unit),
    // evaluate the ACTUAL `ExecStart=` command(s) instead of flagging legitimate service installers
    // that merely use `curl` or `/tmp` elsewhere in the script.
    let mut saw_exec_start = false;
    let mut any_suspicious_exec_start = false;
    for raw in text.lines() {
        let t = raw.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with("//") {
            continue;
        }
        let lower = t.to_ascii_lowercase();
        if lower.starts_with("execstart=") || lower.starts_with("execstartpre=") {
            saw_exec_start = true;
            if exec_start_line_is_suspicious(&lower) {
                any_suspicious_exec_start = true;
            }
        }
    }
    if saw_exec_start {
        return any_suspicious_exec_start;
    }

    // Fallback for scripts without inline `ExecStart=` (e.g. downloading a payload to `/tmp/` and
    // enabling a pre-dropped service): require an active non-comment, non-print suspicious line.
    for raw in text.lines() {
        let t = raw.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with("//") {
            continue;
        }
        let lower = t.to_ascii_lowercase();
        // Skip passive help/info/echo lines unless they pipe into a shell OUTSIDE quotes
        let is_print = lower.starts_with("echo ")
            || lower.starts_with("printf ")
            || lower.starts_with("info ")
            || lower.starts_with("warn ")
            || lower.starts_with("msg ")
            || lower.starts_with("log ")
            || lower.starts_with("plain ");
        if is_print {
            let mut unquoted = String::with_capacity(lower.len());
            let mut quote: Option<char> = None;
            let mut esc = false;
            for ch in lower.chars() {
                if esc {
                    esc = false;
                    continue;
                }
                if ch == '\\' && quote != Some('\'') {
                    esc = true;
                    continue;
                }
                if let Some(q) = quote {
                    if ch == q {
                        quote = None;
                    }
                    continue;
                }
                if ch == '\'' || ch == '"' || ch == '`' {
                    quote = Some(ch);
                    continue;
                }
                unquoted.push(ch);
            }
            if !unquoted.contains("| sh")
                && !unquoted.contains("| bash")
                && !unquoted.contains("|sh")
                && !unquoted.contains("|bash")
            {
                continue;
            }
        }
        if lower.contains("curl ")
            || lower.contains("wget ")
            || lower.contains("bash -c")
            || lower.contains("sh -c")
            || lower.contains("base64")
            || lower.contains("/tmp/")
            || lower.contains("/dev/shm/")
            || lower.contains("nohup ")
            || lower.contains("python -c")
            || lower.contains("python3 -c")
            || lower.contains("/dev/tcp/")
        {
            return true;
        }
    }
    false
}

pub fn scan_bytes_with_ruleset(filename: &str, data: &[u8], rules: &[YaraRule]) -> Vec<Finding> {
    let mut findings = Vec::new();
    let is_legit_memfd = crate::analyzer::elf_deep::is_legitimate_memfd_runtime(filename, data);
    let is_legit_preload =
        crate::analyzer::elf_deep::is_legitimate_preload_inspector(filename, data);
    let is_legit_policy_daemon =
        crate::analyzer::elf_deep::is_legitimate_policy_daemon_binary(filename, data);
    let lower_path = filename.to_ascii_lowercase();
    let is_packaged_systemd_unit = (lower_path.contains("/usr/lib/systemd/user/")
        || lower_path.contains("/etc/systemd/user/")
        || lower_path.starts_with("usr/lib/systemd/user/"))
        && (lower_path.ends_with(".service") || lower_path.ends_with(".timer"));
    let mut lower_cache: Option<Vec<u8>> = None;
    for rule in rules {
        if rule.id == "YARA005" && is_legit_memfd {
            continue;
        }
        if rule.id == "YARA016" && is_legit_preload {
            continue;
        }
        if rule.id == "YARA018" && is_legit_policy_daemon {
            continue;
        }
        if rule.id == "YARA002"
            && (is_packaged_systemd_unit || !script_has_active_systemd_backdoor_signal(data))
        {
            continue;
        }
        if let Some(matched) = rule.matches_with_cache(data, &mut lower_cache) {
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
