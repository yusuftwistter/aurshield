use crate::analyzer::pkgbuild::analyze_package_files;
use crate::model::{Category, Finding, Severity};
use std::collections::{BTreeMap, BTreeSet};

/// Compares previous and new versions of a package's files to detect supply-chain hijacks during updates.
pub fn analyze_update_diff(
    old_files: &BTreeMap<String, String>,
    new_files: &BTreeMap<String, String>,
) -> Vec<Finding> {
    let mut findings = Vec::new();

    let (old_pb, old_findings) = analyze_package_files(old_files);
    let (new_pb, new_findings) = analyze_package_files(new_files);

    // 1. Detect newly introduced .install script
    for name in new_files.keys() {
        if name.ends_with(".install") && !old_files.contains_key(name) {
            findings.push(Finding {
                rule_id: "AS401".to_string(),
                severity: Severity::High,
                category: Category::UpdateDiff,
                title_tr: format!("Güncelleme ile yeni .install kancası eklendi: {name}"),
                title_en: format!("Update introduced a new .install hook: {name}"),
                explanation_tr: "Önceki sürümde bulunmayan bir root-yetkili kurulum betiği (.install) bu güncellemede eklendi. İçeriğini mutlaka kontrol edin.".to_string(),
                explanation_en: "A root-executed .install scriptlet was newly added in this update. Audit its contents carefully.".to_string(),
                file: Some(name.clone()),
                line: None,
                snippet: None,
                points: 28,
            });
        }
    }

    // 2. Detect source domain/host change between versions (classic AUR maintainer takeover signal)
    if let (Some(old_p), Some(new_p)) = (old_pb, new_pb) {
        let old_hosts: BTreeSet<String> = old_p.source_hosts().into_iter().collect();
        let new_hosts: BTreeSet<String> = new_p.source_hosts().into_iter().collect();
        let added_hosts: Vec<String> = new_hosts.difference(&old_hosts).cloned().collect();

        if !old_hosts.is_empty() && !added_hosts.is_empty() {
            findings.push(Finding {
                rule_id: "AS402".to_string(),
                severity: Severity::High,
                category: Category::UpdateDiff,
                title_tr: format!(
                    "Güncellemede kaynak indirme alan adı değişti: {}",
                    added_hosts.join(", ")
                ),
                title_en: format!(
                    "Source download domain changed in update: {}",
                    added_hosts.join(", ")
                ),
                explanation_tr: format!(
                    "Önceki sürümde kaynaklar [{}] üzerinden çekiliyordu; yeni sürümde [{}] eklendi. Ele geçirilen AUR paketlerinde kaynak URL'si saldırganın sunucusuna yönlendirilir.",
                    old_hosts.into_iter().collect::<Vec<_>>().join(", "),
                    added_hosts.join(", ")
                ),
                explanation_en: format!(
                    "New download host(s) [{}] appeared in this update. Compromised AUR packages frequently redirect source URLs to attacker-controlled hosts.",
                    added_hosts.join(", ")
                ),
                file: Some("PKGBUILD".to_string()),
                line: None,
                snippet: None,
                points: 35,
            });
        }
    }

    // 3. Highlight any newly introduced security findings that did not exist in the old version
    let old_keys: BTreeSet<(String, Option<String>)> = old_findings
        .iter()
        .map(|f| (f.rule_id.clone(), f.snippet.clone()))
        .collect();

    for f in new_findings {
        if f.severity >= Severity::Medium && !old_keys.contains(&(f.rule_id.clone(), f.snippet.clone()))
        {
            findings.push(Finding {
                rule_id: format!("DIFF-{}", f.rule_id),
                severity: f.severity,
                category: Category::UpdateDiff,
                title_tr: format!("[Güncellemede Yeni] {}", f.title_tr),
                title_en: format!("[New in Update] {}", f.title_en),
                explanation_tr: f.explanation_tr,
                explanation_en: f.explanation_en,
                file: f.file,
                line: f.line,
                snippet: f.snippet,
                points: f.points,
            });
        }
    }

    findings
}
