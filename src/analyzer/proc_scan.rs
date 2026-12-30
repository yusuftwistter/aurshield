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

        let maps = fs::read_to_string(proc_dir.join("maps")).unwrap_or_default();

        findings.extend(evaluate_process(pid, &exe_path, &cmdline, &environ));
        findings.extend(evaluate_process_maps(pid, &exe_path, &maps));
    }

    // Live outbound TCP C2 beacon check via /proc/net/tcp (zero root required)
    if let Ok(tcp_raw) = fs::read_to_string("/proc/net/tcp") {
        findings.extend(audit_proc_net_tcp_content(
            &tcp_raw,
            crate::analyzer::sig_db::is_known_bad_ip_local,
        ));
    }

    ProcAuditResult {
        processes_checked: checked,
        findings,
    }
}

/// Audits `/proc/<pid>/maps` for shared libraries (`.so`) loaded from temporary attack staging
/// directories (`/tmp`, `/dev/shm`, `/var/tmp`), catching injected rootkits even if `LD_PRELOAD`
/// was cleared from the environment after process start.
pub fn evaluate_process_maps(pid: u32, exe_path: &str, maps_content: &str) -> Vec<Finding> {
    let clean_exe = exe_path.strip_suffix(" (deleted)").unwrap_or(exe_path);
    if clean_exe.ends_with("/aurshield")
        || clean_exe.ends_with("/aurshield-gui")
        || clean_exe.starts_with("/tmp/.mount_AurShi")
    {
        return Vec::new();
    }
    for line in maps_content.lines() {
        let Some(path_part) = line.split_whitespace().nth(5) else {
            continue;
        };
        let is_bun_temp_so = is_bun_runtime_temp_so(path_part);
        let is_temp_so = (path_part.starts_with("/tmp/")
            || path_part.starts_with("/dev/shm/")
            || path_part.starts_with("/var/tmp/"))
            && !path_part.starts_with("/tmp/.mount_")
            && !is_bun_temp_so
            && (path_part.contains(".so") || line.contains(".so (deleted)"));
        if is_temp_so {
            let proc_label = format!("PID {pid}");
            return vec![Finding {
                rule_id: "PROC007".to_string(),
                severity: Severity::Critical,
                category: Category::PrivilegeEscalation,
                title_tr: format!(
                    "Çalışan sürece geçici dizinden paylaşılan kütüphane (.so) yüklenmiş: {proc_label}"
                ),
                title_en: format!(
                    "Shared library (.so) mapped from temp directory into running process: {proc_label}"
                ),
                explanation_tr: format!(
                    "PID {pid} bellek haritasında (/proc/{pid}/maps) geçici dizinden yüklenen şüpheli bir .so kütüphanesi ('{path_part}') tespit edildi. LD_PRELOAD veya bellek enjeksiyonu belirtisidir."
                ),
                explanation_en: format!(
                    "Process {pid} has a shared library mapped from a temp staging path ('{path_part}') in /proc/{pid}/maps, indicating library injection."
                ),
                file: Some(proc_label),
                line: None,
                snippet: Some(truncate_snippet(path_part)),
                points: 70,
            }];
        }
    }
    Vec::new()
}

/// Returns `true` strictly for Bun single-file executable native library extractions
/// (`/tmp/.bun-<uid>-<hex>.so`), e.g. `/tmp/.bun-1000-abcdef1234.so`, while keeping all
/// arbitrary `/tmp/*.so` or `/dev/shm/*.so` injections flagged as `PROC007`.
fn is_bun_runtime_temp_so(path_part: &str) -> bool {
    let Some(rest) = path_part.strip_prefix("/tmp/.bun-") else {
        return false;
    };
    if rest.contains('/') || !rest.contains(".so") {
        return false;
    }
    let Some((uid_part, tail)) = rest.split_once('-') else {
        return false;
    };
    !uid_part.is_empty()
        && uid_part.chars().all(|c| c.is_ascii_digit())
        && !tail.is_empty()
        && (tail.ends_with(".so") || tail.contains(".so."))
}

/// Parses Linux `/proc/net/tcp` hex remote IPv4 addresses for ESTABLISHED (`01`) connections
/// and flags any active connection to a known malicious C2 server IP.
pub fn audit_proc_net_tcp_content<F>(raw: &str, is_bad_ip: F) -> Vec<Finding>
where
    F: Fn(&str) -> bool,
{
    let mut findings = Vec::new();
    let mut seen_ips = std::collections::HashSet::new();
    for line in raw.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        // State 01 = TCP_ESTABLISHED, 02 = TCP_SYN_SENT
        if cols[3] != "01" && cols[3] != "02" {
            continue;
        }
        let Some((hex_ip, hex_port)) = cols[2].split_once(':') else {
            continue;
        };
        if hex_ip.len() != 8 {
            continue;
        }
        let Ok(raw_u32) = u32::from_str_radix(hex_ip, 16) else {
            continue;
        };
        // /proc/net/tcp stores IPv4 in host/little-endian byte order on x86_64/aarch64 Linux
        let bytes = raw_u32.to_le_bytes();
        let ip = format!("{}.{}.{}.{}", bytes[0], bytes[1], bytes[2], bytes[3]);
        if ip == "0.0.0.0" || ip.starts_with("127.") {
            continue;
        }
        if is_bad_ip(&ip) && seen_ips.insert(ip.clone()) {
            let port = u16::from_str_radix(hex_port, 16).unwrap_or(0);
            findings.push(Finding {
                rule_id: "PROC010".to_string(),
                severity: Severity::Critical,
                category: Category::DownloadAndExecute,
                title_tr: format!("Bilinen zararlı C2 sunucusuna aktif ağ bağlantısı: {ip}:{port}"),
                title_en: format!("Active network connection to known malicious C2 IP: {ip}:{port}"),
                explanation_tr: format!(
                    "Sisteminizde şu anda tehdit istihbaratı kara listesinde (IPsum / Feodo Tracker) yer alan '{ip}:{port}' adresine açık bir TCP bağlantısı tespit edildi!"
                ),
                explanation_en: format!(
                    "An active outbound TCP connection to blocklisted C2 server '{ip}:{port}' was found in /proc/net/tcp!"
                ),
                file: Some("/proc/net/tcp".to_string()),
                line: None,
                snippet: Some(format!("{ip}:{port} (state {})", cols[3])),
                points: 90,
            });
        }
    }
    findings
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

    // 3. Process masquerading as a Linux kernel thread (real kernel threads never have a userland exe)
    let trimmed_cmd = cmdline.trim();
    if !exe_path.is_empty()
        && trimmed_cmd.starts_with('[')
        && trimmed_cmd.ends_with(']')
        && (trimmed_cmd.starts_with("[kworker")
            || trimmed_cmd.starts_with("[kthreadd")
            || trimmed_cmd.starts_with("[ksoftirqd")
            || trimmed_cmd.starts_with("[migration")
            || trimmed_cmd.starts_with("[rcu_"))
    {
        findings.push(Finding {
            rule_id: "PROC009".to_string(),
            severity: Severity::Critical,
            category: Category::Obfuscation,
            title_tr: format!("Çekirdek iş parçacığı kılığına girmiş sahte süreç: {proc_label}"),
            title_en: format!("Userland process masquerading as a kernel thread: {proc_label}"),
            explanation_tr: format!(
                "PID {pid} komut satırında '{trimmed_cmd}' gibi görünerek çekirdek iş parçacığını taklit ediyor ancak gerçekte '{exe_path}' dosyasından çalışıyor."
            ),
            explanation_en: format!(
                "Process {pid} spoofs kernel thread name '{trimmed_cmd}' while running userland binary '{exe_path}'."
            ),
            file: Some(proc_label.clone()),
            line: None,
            snippet: Some(truncate_snippet(&format!("{trimmed_cmd} -> {exe_path}"))),
            points: 75,
        });
    }

    // 4. Active cryptominers, reverse shells, or malicious interpreter payloads in command line
    let lower_cmd = cmdline.to_ascii_lowercase();
    if lower_cmd.contains("stratum+tcp://")
        || lower_cmd.contains("stratum+ssl://")
        || lower_cmd.contains("xmrig")
        || lower_cmd.contains("kdevtmpfsi")
        || lower_cmd.contains("cpuminer")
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
        || lower_cmd.contains("/dev/udp/")
        || lower_cmd.contains("bash -i >&")
        || lower_cmd.contains("gs-netcat")
        || (lower_cmd.contains("nc ") && lower_cmd.contains(" -e "))
        || (lower_cmd.contains("pty.spawn") && lower_cmd.contains("socket"))
        || (lower_cmd.contains("openssl s_client") && lower_cmd.contains("/bin/sh"))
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
    } else if (lower_cmd.contains(" /dev/shm/")
        && (lower_cmd.contains("sh ")
            || lower_cmd.contains("bash ")
            || lower_cmd.contains("python")
            || lower_cmd.contains("perl ")
            || lower_cmd.contains("node ")))
        || (lower_cmd.contains("base64 -d") && (lower_cmd.contains("| sh") || lower_cmd.contains("| bash")))
    {
        findings.push(Finding {
            rule_id: "PROC008".to_string(),
            severity: Severity::High,
            category: Category::Obfuscation,
            title_tr: format!("Şüpheli bellek/geçici dizin yorumlayıcı süreci: {proc_label}"),
            title_en: format!("Suspicious interpreter execution from /dev/shm or base64 pipe: {proc_label}"),
            explanation_tr: "Bir kabuk/Python/Node yorumlayıcısı /dev/shm üzerinden betik veya gizlenmiş base64 komutu çalıştırıyor.".to_string(),
            explanation_en: "An interpreter is executing a script from /dev/shm or a decoded base64 command pipeline.".to_string(),
            file: Some(proc_label.clone()),
            line: None,
            snippet: Some(truncate_snippet(cmdline)),
            points: 55,
        });
    }

    // 5. Check running process command line against local C2 IP / URLhaus domain blocklist
    if !cmdline.is_empty() {
        findings.extend(crate::analyzer::sig_db::check_text_iocs_local(
            &proc_label,
            cmdline,
        ));
    }

    // 6. Suspicious LD_PRELOAD / LD_LIBRARY_PATH injected into process environment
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
