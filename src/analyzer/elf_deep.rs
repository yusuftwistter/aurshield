use crate::model::{Category, Finding, Severity};
use regex::Regex;
use std::sync::OnceLock;

/// Computes exact Shannon entropy (0.0 ..= 8.0) of a byte slice.
/// Packed, encrypted, or obfuscated binaries typically exceed 7.25 bits/byte.
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut freq = [0u64; 256];
    for &b in bytes {
        freq[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &count in &freq {
        if count > 0 {
            let p = (count as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn embedded_ipv4_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"https?://(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?::\d+)?/").unwrap()
    })
}

/// Performs deep heuristic analysis on an ELF binary or AppImage byte buffer:
/// - Packer / obfuscation detection (UPX + high Shannon entropy)
/// - Fileless execution (`memfd_create` + `fexecve` / `/proc/self/fd/`)
/// - Process memory injection (`ptrace` + `/proc/` mem access)
/// - Userland / Kernel rootkit vectors (`/etc/ld.so.preload`, `init_module` / `finit_module`)
/// - Cryptominers (`xmrig`, `stratum+tcp://`, `kdevtmpfsi`)
/// - Browser / wallet infostealers (`Login Data` + `Local State`)
/// - Embedded raw public IPv4 C2 URLs
pub fn analyze_elf_deep(display_path: &str, bytes: &[u8]) -> Vec<Finding> {
    let mut findings = Vec::new();
    let contains = |needle: &[u8]| !needle.is_empty() && memchr::memmem::find(bytes, needle).is_some();

    // 1. /etc/ld.so.preload userland rootkit reference
    if contains(b"/etc/ld.so.preload") {
        findings.push(Finding {
            rule_id: "ELF001".to_string(),
            severity: Severity::Critical,
            category: Category::PrivilegeEscalation,
            title_tr: format!("ELF ikilisinde rootkit (/etc/ld.so.preload) izi: {display_path}"),
            title_en: format!("Rootkit (/etc/ld.so.preload) reference in ELF binary: {display_path}"),
            explanation_tr: "Çalıştırılabilir dosya sistemdeki tüm programlara zararlı kütüphane enjekte eden /etc/ld.so.preload yolunu hedefliyor.".to_string(),
            explanation_en: "Binary references /etc/ld.so.preload, commonly used by Linux userland rootkits.".to_string(),
            file: Some(display_path.to_string()),
            line: None,
            snippet: Some("/etc/ld.so.preload".to_string()),
            points: 60,
        });
    }

    // 2. Cryptominer binary indicators (case-sensitive fast paths + common uppercase variants)
    if contains(b"stratum+tcp://")
        || contains(b"stratum+ssl://")
        || contains(b"STRATUM+TCP://")
        || contains(b"xmrig")
        || contains(b"XMRig")
        || contains(b"XMRIG")
        || contains(b"kdevtmpfsi")
        || contains(b"cpuminer")
        || contains(b"lolMiner")
        || contains(b"nbminer")
        || (contains(b"randomx") && contains(b"stratum"))
    {
        findings.push(Finding {
            rule_id: "ELF002".to_string(),
            severity: Severity::Critical,
            category: Category::Obfuscation,
            title_tr: format!("İkili dosyada gizli kripto para madencisi (Cryptominer): {display_path}"),
            title_en: format!("Cryptominer indicators inside binary: {display_path}"),
            explanation_tr: "Dosya içinde kripto para madenciliği havuzu (Stratum) veya bilinen madenci motoru (XMRig/Kinsing) dizgeleri bulundu.".to_string(),
            explanation_en: "Binary embeds Stratum mining pool URLs or known cryptominer strings (XMRig/Kinsing).".to_string(),
            file: Some(display_path.to_string()),
            line: None,
            snippet: None,
            points: 65,
        });
    }

    // 3. Infostealer heuristic (Chrome/Brave/Chromium, Firefox, Discord/Telegram, or SSH/Wallet harvest)
    let chrome_stealer = contains(b"Login Data")
        && contains(b"Local State")
        && (contains(b"Google/Chrome") || contains(b"BraveSoftware") || contains(b"chromium"));
    let firefox_stealer = contains(b"key4.db")
        && contains(b"logins.json")
        && (contains(b"mozilla/firefox") || contains(b".mozilla"));
    let discord_tg_stealer = (contains(b"discord/Local Storage/leveldb")
        || contains(b"Telegram Desktop/tdata"))
        && (contains(b"discord.com/api/webhooks") || contains(b"api.telegram.org/bot"));
    let wallet_ssh_stealer = contains(b".ssh/id_rsa")
        && (contains(b".electrum") || contains(b".solana") || contains(b"Exodus"))
        && (contains(b"http://") || contains(b"https://"));
    if chrome_stealer || firefox_stealer || discord_tg_stealer || wallet_ssh_stealer {
        findings.push(Finding {
            rule_id: "ELF003".to_string(),
            severity: Severity::High,
            category: Category::CredentialTheft,
            title_tr: format!("Tarayıcı / cüzdan / token bilgi hırsızı (Infostealer) belirtisi: {display_path}"),
            title_en: format!("Credential / wallet / token infostealer indicator: {display_path}"),
            explanation_tr: "İkili dosya tarayıcı şifre veritabanlarını (Login Data/key4.db), Discord/Telegram oturumlarını veya SSH/kripto cüzdanlarını birlikte hedefliyor.".to_string(),
            explanation_en: "Binary targets browser saved passwords, Discord/Telegram session stores, or SSH/crypto wallets.".to_string(),
            file: Some(display_path.to_string()),
            line: None,
            snippet: None,
            points: 55,
        });
    }

    // 4. Fileless in-memory execution (`memfd_create` paired with `fexecve` or `execveat`).
    if contains(b"memfd_create")
        && (contains(b"fexecve") || contains(b"execveat"))
        && !is_legitimate_sandbox_binary(display_path)
    {
        findings.push(Finding {
            rule_id: "ELF004".to_string(),
            severity: Severity::High,
            category: Category::Obfuscation,
            title_tr: format!("Bellekte iz bırakmadan kod çalıştırma (Fileless memfd_create): {display_path}"),
            title_en: format!("Fileless in-memory execution pattern (memfd_create): {display_path}"),
            explanation_tr: "Bu ikili dosya diske yazmadan doğrudan RAM'de ikinci bir çalıştırılabilir dosya başlatma tekniği (memfd_create + fexecve/execveat) içeriyor.".to_string(),
            explanation_en: "Uses memfd_create + fexecve/execveat to execute a secondary payload purely in RAM.".to_string(),
            file: Some(display_path.to_string()),
            line: None,
            snippet: Some("memfd_create + fexecve/execveat".to_string()),
            points: 45,
        });
    }

    // 5. Process memory injection (`ptrace` + `/proc/%d/mem` or `process_vm_writev`)
    if ((contains(b"ptrace")
        && (contains(b"/proc/%d/mem") || contains(b"PTRACE_POKETEXT") || contains(b"PTRACE_POKEDATA")))
        || (contains(b"process_vm_writev") && contains(b"ptrace")))
        && !is_legitimate_debugger_or_sandbox(display_path)
    {
        findings.push(Finding {
            rule_id: "ELF008".to_string(),
            severity: Severity::High,
            category: Category::PrivilegeEscalation,
            title_tr: format!("Süreç belleği enjeksiyonu (ptrace / process_vm_writev): {display_path}"),
            title_en: format!("Process memory injection primitives (ptrace / process_vm_writev): {display_path}"),
            explanation_tr: "Çalıştırılabilir dosya başka bir sürecin belleğine doğrudan kod yazmaya (ptrace PTRACE_POKETEXT / /proc/pid/mem / process_vm_writev) yönelik düşük seviye izler içeriyor.".to_string(),
            explanation_en: "Binary contains low-level process memory injection primitives (ptrace code write or process_vm_writev).".to_string(),
            file: Some(display_path.to_string()),
            line: None,
            snippet: Some("ptrace + process memory write".to_string()),
            points: 45,
        });
    }

    // 6. Kernel module / kmem rootkit loading inside non-kmod binaries
    if (contains(b"finit_module") || contains(b"init_module"))
        && (contains(b"/dev/kmem") || contains(b"/proc/kallsyms"))
        && !is_legitimate_kmod_binary(display_path)
    {
        findings.push(Finding {
            rule_id: "ELF009".to_string(),
            severity: Severity::Critical,
            category: Category::PrivilegeEscalation,
            title_tr: format!("Çekirdek modülü / kmem rootkit yükleyici belirtisi: {display_path}"),
            title_en: format!("Kernel module / kmem rootkit loader indicator: {display_path}"),
            explanation_tr: "İkili dosya çekirdek modülü yükleme (init_module/finit_module) ile birlikte /dev/kmem veya /proc/kallsyms erişimi barındırıyor.".to_string(),
            explanation_en: "Binary combines raw kernel module loading syscalls with /dev/kmem or /proc/kallsyms references.".to_string(),
            file: Some(display_path.to_string()),
            line: None,
            snippet: Some("init_module/finit_module + kmem/kallsyms".to_string()),
            points: 65,
        });
    }

    // 7. Userland LD_PRELOAD shared-library rootkit (`dlsym` + `RTLD_NEXT` + directory/PAM hiding hooks)
    let is_shared_lib = display_path.contains(".so")
        || (bytes.len() >= 18 && bytes[16] == 3 && bytes[17] == 0); // ET_DYN
    if is_shared_lib
        && contains(b"dlsym")
        && (contains(b"readdir64") || contains(b"readdir"))
        && (contains(b"/etc/ld.so.preload")
            || contains(b"pam_authenticate")
            || contains(b"hide_pid")
            || contains(b"MAGIC_GID")
            || contains(b"__lxstat"))
    {
        findings.push(Finding {
            rule_id: "ELF010".to_string(),
            severity: Severity::Critical,
            category: Category::PrivilegeEscalation,
            title_tr: format!("LD_PRELOAD kullanıcı-alanı rootkit kütüphanesi şüphesi: {display_path}"),
            title_en: format!("Suspected LD_PRELOAD userland rootkit shared library: {display_path}"),
            explanation_tr: "Paylaşılan kütüphane dlsym/readdir kancalaması ile dosya/süreç gizleme veya PAM parola yakalama (userland rootkit) belirtileri gösteriyor.".to_string(),
            explanation_en: "Shared object hooks readdir/PAM via dlsym, a classic Linux LD_PRELOAD userland rootkit technique.".to_string(),
            file: Some(display_path.to_string()),
            line: None,
            snippet: Some("dlsym + readdir/PAM hook".to_string()),
            points: 65,
        });
    }

    // 8. UPX Packer + High Shannon Entropy (Zero-day packed malware heuristic)
    let is_upx = contains(b"UPX!") && (contains(b"UPX0") || contains(b"UPX1"));
    let sample_len = bytes.len().min(2 * 1024 * 1024);
    let entropy = shannon_entropy(&bytes[..sample_len]);

    if is_upx && entropy >= 7.1 {
        findings.push(Finding {
            rule_id: "ELF005".to_string(),
            severity: Severity::Medium,
            category: Category::Obfuscation,
            title_tr: format!(
                "UPX ile sıkıştırılmış / gizlenmiş ikili dosya (Entropi: {:.2}): {display_path}",
                entropy
            ),
            title_en: format!(
                "UPX-packed / obfuscated ELF binary (Entropy: {:.2}): {display_path}",
                entropy
            ),
            explanation_tr: "Dosya UPX ile sıkıştırılmış ve çok yüksek entropiye sahip. Zararlı yazılımlar antivirüs analizinden kaçmak için sıklıkla UPX paketleyici kullanır; resmi kaynak doğrulanmalıdır.".to_string(),
            explanation_en: "Binary is UPX-packed with high entropy, commonly used by Linux malware to evade static inspection.".to_string(),
            file: Some(display_path.to_string()),
            line: None,
            snippet: Some(format!("UPX packed · Shannon entropy = {entropy:.2} / 8.00")),
            points: 22,
        });
    } else if !display_path.to_ascii_lowercase().ends_with(".appimage")
        && bytes.len() >= 16 * 1024
        && entropy >= 7.65
    {
        findings.push(Finding {
            rule_id: "ELF006".to_string(),
            severity: Severity::Medium,
            category: Category::Obfuscation,
            title_tr: format!(
                "Olağan dışı yüksek entropili / şifreli ELF ikilisi ({:.2}/8.0): {display_path}",
                entropy
            ),
            title_en: format!(
                "Unusually high-entropy / encrypted ELF binary ({:.2}/8.0): {display_path}",
                entropy
            ),
            explanation_tr: "Çalıştırılabilir dosya neredeyse tamamen rastgele/şifreli veriden oluşuyor; gömülü şifreli bir zararlı yük (packer/crypter) barındırıyor olabilir.".to_string(),
            explanation_en: "Executable exhibits extreme byte entropy consistent with a custom packer or encrypted payload.".to_string(),
            file: Some(display_path.to_string()),
            line: None,
            snippet: Some(format!("Shannon entropy = {entropy:.2} / 8.00")),
            points: 20,
        });
    }

    // 9. Embedded raw public IPv4 HTTP/HTTPS URL inside binary (inspect both head 1 MiB and tail/overlay 1 MiB
    // so large Go/Rust/PyInstaller binaries that store strings near EOF are never missed)
    let mut ip_slices: Vec<&[u8]> = vec![&bytes[..bytes.len().min(1024 * 1024)]];
    if bytes.len() > 1024 * 1024 {
        let tail_start = bytes.len().saturating_sub(1024 * 1024);
        ip_slices.push(&bytes[tail_start..]);
    }
    'outer: for slice in ip_slices {
        let text_lossy = String::from_utf8_lossy(slice);
        for cap in embedded_ipv4_regex().captures_iter(&text_lossy) {
            if let Some(ip_m) = cap.get(1) {
                let ip = ip_m.as_str();
                if is_suspicious_public_ipv4(ip) {
                    findings.push(Finding {
                        rule_id: "ELF007".to_string(),
                        severity: Severity::Medium,
                        category: Category::DownloadAndExecute,
                        title_tr: format!("İkili dosya içinde gömülü harici ham IP adresi ({ip})"),
                        title_en: format!("Hardcoded external raw IPv4 URL ({ip}) in binary"),
                        explanation_tr: "Programın içine alan adı yerine ham genel IP adresi gömülmüş. Meşru bir test/servis adresi değilse kaynağı doğrulamanız önerilir.".to_string(),
                        explanation_en: "Binary contains a hardcoded public raw IPv4 URL instead of a domain name. Verify the source if unexpected.".to_string(),
                        file: Some(display_path.to_string()),
                        line: None,
                        snippet: Some(cap.get(0).map(|m| m.as_str()).unwrap_or(ip).to_string()),
                        points: 18,
                    });
                    break 'outer;
                }
            }
        }
    }

    findings
}

fn is_legitimate_debugger_or_sandbox(display_path: &str) -> bool {
    if is_legitimate_sandbox_binary(display_path) {
        return true;
    }
    let Some(fname) = std::path::Path::new(display_path.trim())
        .file_name()
        .and_then(|n| n.to_str())
    else {
        return false;
    };
    matches!(
        fname.to_ascii_lowercase().as_str(),
        "gdb" | "gdbserver" | "lldb" | "lldb-server" | "strace" | "ltrace" | "valgrind" | "rr" | "perf"
    )
}

fn is_legitimate_kmod_binary(display_path: &str) -> bool {
    let Some(fname) = std::path::Path::new(display_path.trim())
        .file_name()
        .and_then(|n| n.to_str())
    else {
        return false;
    };
    matches!(
        fname.to_ascii_lowercase().as_str(),
        "kmod" | "modprobe" | "insmod" | "rmmod" | "depmod" | "lsmod" | "systemd-udevd"
    )
}

/// Returns `true` only for syntactically valid, globally routable public IPv4 addresses,
/// excluding private/loopback/link-local/CGNAT/multicast/RFC-5737 documentation IPs and well-known public DNS.
fn is_suspicious_public_ipv4(ip: &str) -> bool {
    let Ok(addr) = ip.parse::<std::net::Ipv4Addr>() else {
        return false;
    };
    let [a, b, c, d] = addr.octets();
    if addr.is_private()
        || addr.is_loopback()
        || addr.is_link_local()
        || addr.is_broadcast()
        || addr.is_documentation()
        || addr.is_unspecified()
        || addr.is_multicast()
    {
        return false;
    }
    // CGNAT 100.64.0.0/10 & benchmarking 198.18.0.0/15
    if (a == 100 && (64..=127).contains(&b)) || (a == 198 && (b == 18 || b == 19)) {
        return false;
    }
    // Well-known public DNS / connectivity check IPs commonly embedded in browsers, Go, Rust, Electron
    if matches!(
        (a, b, c, d),
        (1, 1, 1, 1) | (1, 0, 0, 1) | (8, 8, 8, 8) | (8, 8, 4, 4) | (9, 9, 9, 9)
    ) {
        return false;
    }
    true
}

/// Returns `true` for well-known Linux sandbox, seccomp, and container runtime binaries
/// located outside untrusted writable temp directories (`/tmp`, `/var/tmp`, `/dev/shm`).
/// Used strictly to avoid false positives on `ELF004` / `YARA005` (`memfd_create` + `fexecve`/`execveat`);
/// exact SHA-256 malware signatures, rootkits, and cryptominer rules are NEVER bypassed.
pub fn is_legitimate_sandbox_binary(display_path: &str) -> bool {
    let trimmed = display_path.trim();
    if trimmed.starts_with("/tmp/")
        || trimmed.starts_with("/var/tmp/")
        || trimmed.starts_with("/dev/shm/")
    {
        return false;
    }
    let Some(fname) = std::path::Path::new(trimmed)
        .file_name()
        .and_then(|n| n.to_str())
    else {
        return false;
    };
    matches!(
        fname.to_ascii_lowercase().as_str(),
        "snap-seccomp"
            | "snap-confine"
            | "snap-exec"
            | "bwrap"
            | "flatpak-bwrap"
            | "runc"
            | "crun"
            | "youki"
            | "conmon"
            | "firejail"
            | "podman"
            | "containerd-shim"
            | "containerd-shim-runc-v2"
    )
}
