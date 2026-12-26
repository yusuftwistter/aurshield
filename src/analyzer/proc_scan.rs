use crate::analyzer::rules::truncate_snippet;
use crate::model::{Category, Finding, Severity};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct ProcAuditResult {
    pub processes_checked: usize,
    pub findings: Vec<Finding>,
}

/// Inspects live running Linux processes in `/proc` for fileless RAM execution (`memfd:`),
/// self-deleted binaries in `/tmp` or `/dev/shm`, active cryptominers/reverse shells, and `LD_PRELOAD` injection.
pub fn scan_running_processes() -> ProcAuditResult {
    let my_pid = std::process::id();
    let mut checked = 0usize;
    let mut findings = Vec::new();

    let Ok(entries) = fs::read_dir("/proc") else {
        return ProcAuditResult {
            processes_checked: 0,
            findings,
        };
    };

    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid_str) = name.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if pid == my_pid {
            continue;
        }

        let proc_dir = entry.path();
        checked += 1;

        let exe_path = fs::read_link(proc_dir.join("exe"))
            .ok()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();

        let cmdline = fs::read(proc_dir.join("cmdline"))
            .ok()
            .map(|raw| {
                raw.split(|&b| b == 0)
                    .filter(|s| !s.is_empty())
                    .map(|s| String::from_utf8_lossy(s).to_string())
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default();

        let environ = fs::read(proc_dir.join("environ"))
            .ok()
            .map(|raw| {
                raw.split(|&b| b == 0)
                    .map(|s| String::from_utf8_lossy(s).to_string())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        findings.extend(evaluate_process(pid, &exe_path, &cmdline, &environ));
    }

    ProcAuditResult {
        processes_checked: checked,
        findings,
    }
}

pub fn evaluate_process(
    pid: u32,
    exe_path: &str,
    cmdline: &str,
    environ: &[String],
) -> Vec<Finding> {
    // Never flag AurShield's own CLI/GUI/AppImage process (including right after in-place package upgrade)
    let clean_exe = exe_path.strip_suffix(" (deleted)").unwrap_or(exe_path);
    if clean_exe.ends_with("/aurshield")
        || clean_exe.ends_with("/aurshield-gui")
        || clean_exe.starts_with("/tmp/.mount_AurShi")
    {
        return Vec::new();
    }

    let mut findings = Vec::new();
    let proc_label = format!("PID {pid}");

    // 1. Pure RAM fileless execution (`memfd:`)
    if exe_path.starts_with("/memfd:") || exe_path.contains("memfd:") {
        findings.push(Finding {
            rule_id: "PROC001".to_string(),
            severity: Severity::Critical,
            category: Category::Obfuscation,
            title_tr: format!("Bellekte (RAM) diske yazmadan çalışan gizli süreç: {proc_label}"),
            title_en: format!("Fileless in-memory running process (memfd): {proc_label}"),
            explanation_tr: format!(
                "PID {pid} diskte gerçek bir dosya olmadan doğrudan bellekten ('{exe_path}') çalışıyor. Bu gelişmiş Linux zararlılarının (fileless malware) başlıca tekniğidir."
            ),
            explanation_en: format!(
                "Process {pid} is executing purely from anonymous RAM ('{exe_path}') without a backing file on disk."
            ),
            file: Some(proc_label.clone()),
            line: None,
            snippet: Some(truncate_snippet(&format!("{exe_path} | {cmdline}"))),
            points: 75,
        });
    }

    // 2. Deleted binary running out of writable attack directories (/tmp, /dev/shm, /var/tmp)
    let is_temp_exe = exe_path.starts_with("/tmp/")
        || exe_path.starts_with("/dev/shm/")
        || exe_path.starts_with("/var/tmp/");
    if is_temp_exe && exe_path.ends_with(" (deleted)") {
        findings.push(Finding {
            rule_id: "PROC002".to_string(),
            severity: Severity::Critical,
            category: Category::Obfuscation,
            title_tr: format!("Geçici dizinden başlatılıp kendini silen çalışan süreç: {proc_label}"),
            title_en: format!("Self-deleted running binary from temp folder: {proc_label}"),
            explanation_tr: format!(
                "PID {pid} geçici bir dizinden ('{exe_path}') çalıştırıldıktan sonra izini gizlemek için kendini diskten silmiş."
            ),
            explanation_en: format!(
                "Process {pid} executed from a temporary directory ('{exe_path}') and deleted its binary while running."
            ),
            file: Some(proc_label.clone()),
            line: None,
            snippet: Some(truncate_snippet(exe_path)),
            points: 70,
        });
    } else if exe_path.starts_with("/dev/shm/") {
        findings.push(Finding {
            rule_id: "PROC003".to_string(),
            severity: Severity::High,
            category: Category::Persistence,
            title_tr: format!("Paylaşılan bellek (/dev/shm) içinden çalışan şüpheli süreç: {proc_label}"),
            title_en: format!("Process running directly from /dev/shm: {proc_label}"),
            explanation_tr: "Meşru uygulamalar /dev/shm içinden program başlatmaz; zararlı yazılımlar RAM tabanlı çalıştırma için bu dizini kullanır.".to_string(),
            explanation_en: "Legitimate applications do not execute binaries from /dev/shm.".to_string(),
            file: Some(exe_path.to_string()),
            line: None,
            snippet: Some(truncate_snippet(cmdline)),
            points: 45,
        });
    }

    // 3. Active cryptominers or reverse shells in running command line
    let lower_cmd = cmdline.to_ascii_lowercase();
    if lower_cmd.contains("stratum+tcp://")
        || lower_cmd.contains("stratum+ssl://")
        || lower_cmd.contains("xmrig")
        || lower_cmd.contains("kdevtmpfsi")
    {
        findings.push(Finding {
            rule_id: "PROC004".to_string(),
            severity: Severity::Critical,
            category: Category::Obfuscation,
            title_tr: format!("Aktif çalışan kripto para madencisi tespit edildi: {proc_label}"),
            title_en: format!("Active running cryptominer process detected: {proc_label}"),
            explanation_tr: "Şu anda bilgisayarınızda arka planda çalışan bir kripto madenci süreci tespit edildi!".to_string(),
            explanation_en: "A cryptocurrency miner process is currently running on your system!".to_string(),
            file: Some(if !exe_path.is_empty() && Path::new(exe_path).exists() {
                exe_path.to_string()
            } else {
                proc_label.clone()
            }),
            line: None,
            snippet: Some(truncate_snippet(cmdline)),
            points: 80,
        });
    } else if lower_cmd.contains("/dev/tcp/")
        || lower_cmd.contains("bash -i >&")
        || lower_cmd.contains("gs-netcat")
        || (lower_cmd.contains("nc ") && lower_cmd.contains(" -e "))
    {
        findings.push(Finding {
            rule_id: "PROC005".to_string(),
            severity: Severity::Critical,
            category: Category::ReverseShell,
            title_tr: format!("Aktif çalışan ters kabuk (Reverse Shell) süreci: {proc_label}"),
            title_en: format!("Active running reverse shell process: {proc_label}"),
            explanation_tr: "Şu anda sisteminizde uzaktan komut satırı bağlantısı sağlayan aktif bir ters kabuk süreci çalışıyor!".to_string(),
            explanation_en: "An active reverse shell process is currently running on your machine!".to_string(),
            file: Some(proc_label.clone()),
            line: None,
            snippet: Some(truncate_snippet(cmdline)),
            points: 85,
        });
    }

    // 4. Suspicious LD_PRELOAD injected into process environment
    for var in environ {
        if let Some(preload_val) = var.strip_prefix("LD_PRELOAD=") {
            if preload_val.contains("/tmp/")
                || preload_val.contains("/dev/shm/")
                || preload_val.contains("/var/tmp/")
            {
                findings.push(Finding {
                    rule_id: "PROC006".to_string(),
                    severity: Severity::Critical,
                    category: Category::PrivilegeEscalation,
                    title_tr: format!("Çalışan sürece şüpheli LD_PRELOAD kütüphanesi enjekte edilmiş: {proc_label}"),
                    title_en: format!("Suspicious LD_PRELOAD library injected into running process: {proc_label}"),
                    explanation_tr: format!(
                        "PID {pid} ortamında geçici dizinden yüklenen zararlı bir LD_PRELOAD kütüphanesi ('{preload_val}') tespit edildi."
                    ),
                    explanation_en: format!(
                        "Process {pid} has a suspicious LD_PRELOAD pointing to a temporary path ('{preload_val}')."
                    ),
                    file: Some(proc_label.clone()),
                    line: None,
                    snippet: Some(truncate_snippet(var)),
                    points: 70,
                });
            }
        }
    }

    findings
}
