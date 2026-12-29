use crate::analyzer::deobfuscate::deobfuscate_script;
use crate::model::{Category, Finding, Severity};
use regex::Regex;
use std::sync::OnceLock;

struct LineRule {
    id: &'static str,
    severity: Severity,
    category: Category,
    points: u32,
    pattern: Regex,
    title_tr: &'static str,
    title_en: &'static str,
    explanation_tr: &'static str,
    explanation_en: &'static str,
    only_in_install_or_package: bool,
}

fn compiled_rules() -> &'static [LineRule] {
    static RULES: OnceLock<Vec<LineRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            LineRule {
                id: "AS001",
                severity: Severity::Critical,
                category: Category::DownloadAndExecute,
                points: 60,
                pattern: Regex::new(
                    r"(?i)(curl|wget|fetch)\b[^\n|;]*(\|\s*(sudo\s+)?(ba|z|da|k|a)?sh\b|\|\s*python[23]?\b|\|\s*perl\b|\|\s*ruby\b|\|\s*php\b)|(ba|z|da)?sh\s+<\(\s*(curl|wget)\b|source\s+<\(\s*(curl|wget)\b|(curl|wget)\b[^\n]*(-o|-O|--output)\s*[^\n]*(/tmp/|/dev/shm/|/var/tmp/)[^\n]*(&&|;)\s*(chmod\s+\+x|sh\b|bash\b|\.|/)",
                )
                .unwrap(),
                title_tr: "İnternetten indirilen kod doğrudan çalıştırılıyor (curl/wget | sh)",
                title_en: "Remote payload downloaded and executed directly",
                explanation_tr: "Bu komut uzak bir sunucudan indirdiği içeriği bütünlük doğrulaması yapmadan doğrudan çalıştırıyor. Linux zararlı yazılımlarında ve kötü amaçlı AUR paketlerinde en yaygın tekniktir.",
                explanation_en: "Downloads remote content and executes it directly without integrity verification. This is one of the most common Linux malware and AUR dropper patterns.",
                only_in_install_or_package: false,
            },
            LineRule {
                id: "AS002",
                severity: Severity::Critical,
                category: Category::Obfuscation,
                points: 55,
                pattern: Regex::new(
                    r"(?i)(base64\s+(-[dD]|--decode)[^\n]*(\|\s*(ba|z|da)?sh\b|\|\s*eval\b|\|\s*python)|openssl\s+(enc\s+)?-base64\s+-d[^\n]*\|\s*(ba|z|da)?sh\b|eval\s+[\x22']?\$\([^\n]*(base64|curl|wget|xxd|rev\b|openssl)|xxd\s+-r\s+-p[^\n]*\|\s*(ba|z)?sh|\|\s*rev\s*\|\s*(ba|z|da)?sh\b|python[23]?\s+-c\s+[\x22'][^\n]*(exec|eval)\([^\n]*(base64|b64decode|urllib|requests|zlib|marshal|fromhex)|(ba|z|da|k|a)?sh\s+-c\s+[\x22']?\$\([^\n]*(base64|b64decode|xxd|curl|wget|rev\b)|/\?{2,4}/\?{2,4}/(curl|wget|sh|bash|nc|python)|powershell[^\n]*\s-(e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,})",
                )
                .unwrap(),
                title_tr: "Gizlenmiş (obfuscated) kod çözülüp çalıştırılıyor",
                title_en: "Obfuscated payload decoded and executed",
                explanation_tr: "Base64/hex/ters çevirme kodlama veya dinamik eval ile komut gizleniyor. Meşru Arch Linux paketlerinde ve betiklerde kod şeffaf olmalıdır; bu davranış ciddi zararlı yazılım belirtisidir.",
                explanation_en: "Code is hidden using base64/hex/reverse decoding or dynamic eval execution. Legitimate scripts stay transparent.",
                only_in_install_or_package: false,
            },
            LineRule {
                id: "AS003",
                severity: Severity::Critical,
                category: Category::ReverseShell,
                points: 65,
                pattern: Regex::new(
                    r"(?i)(/dev/(tcp|udp)/[0-9a-zA-Z._-]+/\d+|bash\s+-i\s+>&|\b(nc|ncat|netcat|busybox\s+nc)\b[^\n]*(\s-e\s|\s-c\s)|socat\b[^\n]*exec:|mkfifo\s+\S+[^\n]*\b(nc|ncat|netcat|telnet|sh|bash)\b|openssl\s+s_client[^\n]*-connect[^\n]*\|\s*(/bin/)?(ba|da|z)?sh\b|telnet\s+\S+\s+\d+\s*\|\s*(/bin/)?(ba|da|z)?sh\b)",
                )
                .unwrap(),
                title_tr: "Ters kabuk (Reverse Shell) bağlantısı tespit edildi",
                title_en: "Reverse shell pattern detected",
                explanation_tr: "Saldırgana bilgisayarınız üzerinde uzaktan komut satırı erişimi verebilecek bir ters kabuk kalıbı bulundu.",
                explanation_en: "Detected a reverse shell construct capable of granting remote command execution to an attacker.",
                only_in_install_or_package: false,
            },
            LineRule {
                id: "AS004",
                severity: Severity::Critical,
                category: Category::CredentialTheft,
                points: 60,
                pattern: Regex::new(
                    r"(?i)((~|\$HOME|\$\{HOME\}|/home/\*|homedir\(\)|Path\.home\(\)|expanduser)/?['\x22,\s/\\]*(\.ssh\b|\.gnupg\b|\.aws/credentials|\.kube/config|\.docker/config\.json|\.git-credentials|\.netrc|\.npmrc|\.electrum\b|\.bitcoin\b|\.solana\b|\.config/(google-chrome|chromium|BraveSoftware|mozilla/firefox|Exodus|atomic|solana))|/etc/shadow\b|\b(Login Data|key4\.db|logins\.json|cookies\.sqlite)\b|['\x22]\.ssh/(id_rsa|id_ed25519|id_ecdsa)['\x22])",
                )
                .unwrap(),
                title_tr: "Hassas kullanıcı verilerine (SSH/tarayıcı/cüzdan) erişim",
                title_en: "Access to sensitive user credentials, SSH keys, or wallets",
                explanation_tr: "Betik kullanıcının SSH anahtarlarına, tarayıcı şifre/çerez veritabanlarına, bulut kimlik bilgilerine, kripto cüzdanlarına veya /etc/shadow dosyasına erişmeye çalışıyor. Bilgi hırsızı (infostealer) belirtisidir.",
                explanation_en: "Script references SSH keys, browser credential stores, cloud credentials, crypto wallets, or /etc/shadow. Strong indicator of an infostealer.",
                only_in_install_or_package: false,
            },
            LineRule {
                id: "AS005",
                severity: Severity::Critical,
                category: Category::PrivilegeEscalation,
                points: 60,
                pattern: Regex::new(
                    r"(?i)(/etc/ld\.so\.preload\b|>>?\s*/etc/sudoers\b|echo\b[^\n]*NOPASSWD[^\n]*/etc/sudoers)",
                )
                .unwrap(),
                title_tr: "Sistem düzeyinde LD_PRELOAD veya sudoers müdahalesi",
                title_en: "System-level LD_PRELOAD or sudoers tampering",
                explanation_tr: "/etc/ld.so.preload veya /etc/sudoers dosyasına yazma işlemi rootkit yerleştirme ya da şifresiz root yetkisi kazanma yöntemidir.",
                explanation_en: "Modifying /etc/ld.so.preload or /etc/sudoers is a classic rootkit injection or passwordless privilege escalation technique.",
                only_in_install_or_package: false,
            },
            LineRule {
                id: "AS006",
                severity: Severity::Critical,
                category: Category::DownloadAndExecute,
                points: 45,
                pattern: Regex::new(
                    r"(?i)\bhttps?://(\d{1,3}\.){3}\d{1,3}(:\d+)?/",
                )
                .unwrap(),
                title_tr: "Doğrudan ham IP adresinden bağlantı/indirme",
                title_en: "Direct download or connection to a raw IP address",
                explanation_tr: "Alan adı yerine doğrudan ham IP adresi kullanılıyor. Komuta-kontrol (C2) sunucuları veya geçici zararlı sunucular sıklıkla ham IP kullanır.",
                explanation_en: "Uses a raw IP address instead of a domain name, commonly seen with malware staging or C2 servers.",
                only_in_install_or_package: false,
            },
            LineRule {
                id: "AS007",
                severity: Severity::High,
                category: Category::NetworkInHook,
                points: 35,
                pattern: Regex::new(
                    r"(?i)\b(curl|wget|python[23]?\s+-c\s+[^\n]*(urllib|http|socket)|nc\s+|ncat\s+)\b",
                )
                .unwrap(),
                title_tr: "Kurulum kancasında (.install / package()) ağ komutu",
                title_en: "Network command inside .install hook or package()",
                explanation_tr: ".install betikleri pacman tarafından root yetkisiyle çalıştırılır ve package() aşamasında internet erişimi Arch paketleme standartlarına aykırıdır. Gizli zararlı indirme için kullanılabilir.",
                explanation_en: ".install hooks run as root during pacman transactions, and package() must never perform network access. Often abused to fetch unverified payloads.",
                only_in_install_or_package: true,
            },
            LineRule {
                id: "AS008",
                severity: Severity::High,
                category: Category::Persistence,
                points: 30,
                pattern: Regex::new(
                    r"(?i)(>>?\s*(~|\$HOME|\$\{HOME\})/(\.bashrc|\.zshrc|\.profile|\.bash_profile|\.zprofile|\.zshenv|\.xinitrc|\.xprofile|\.config/autostart|\.config/fish/config\.fish|\.ssh/authorized_keys)|>>?\s*/etc/(crontab|cron\.d/|profile(\.d/)?|rc\.local|systemd/system/|udev/rules\.d/|pam\.d/)|(?:^|[|;&(\s])crontab\s+-(?:\s|$|[;|&)])|\|\s*crontab\b)",
                )
                .unwrap(),
                title_tr: "Kalıcılık (Persistence) mekanizması tespit edildi",
                title_en: "Persistence mechanism modifying shell rc, systemd, SSH, or cron",
                explanation_tr: "Kullanıcının kabuk başlangıç dosyalarına, otomatik başlatma servislerine, SSH anahtarlarına veya cron görevlerine kalıcı kayıt ekleniyor. Zararlı yazılımlar sistem yeniden açıldığında çalışmak için bu yöntemi kullanır.",
                explanation_en: "Appends commands to user shell startup files, autostart/systemd, authorized_keys, or cron jobs, a common persistence technique.",
                only_in_install_or_package: false,
            },
            LineRule {
                id: "AS009",
                severity: Severity::High,
                category: Category::PrivilegeEscalation,
                points: 25,
                pattern: Regex::new(
                    r"(?i)\bchmod\s+([ugo]*\+[rwxX]*s|[467][0-7]{3})\b",
                )
                .unwrap(),
                title_tr: "SUID/SGID yetki biti veriliyor (chmod +s)",
                title_en: "SUID/SGID privilege bit granted (chmod +s)",
                explanation_tr: "Bir dosyaya SUID/SGID biti verilmesi, o programın root yetkisiyle çalışmasına yol açar. Gerçekten gerekmedikçe güvenlik açığı veya arka kapı riski taşır.",
                explanation_en: "Setting SUID/SGID bits lets a binary execute with elevated privileges. Verify that this is strictly required by the application.",
                only_in_install_or_package: false,
            },
            LineRule {
                id: "AS010",
                severity: Severity::Medium,
                category: Category::DestructiveCommand,
                points: 20,
                pattern: Regex::new(
                    r"(?i)(\bchmod\s+(-R\s+)?777\b|\brm\s+(-[rfRF]+\s+)+(/(\s|$|\*)|~/?(\s|$|\*)|\$HOME/?(\s|$|\*)|\$\{HOME\}/?(\s|$|\*))|\bdd\s+[^\n]*if=/dev/(zero|urandom)\s+[^\n]*of=/dev/(sd[a-z]|nvme\d|vd[a-z]|hd[a-z])|:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;)",
                )
                .unwrap(),
                title_tr: "Aşırı geniş yetki (chmod 777) veya yıkıcı sistem/disk komutu",
                title_en: "Overly permissive chmod 777 or destructive wipe/fork-bomb command",
                explanation_tr: "chmod 777 tüm yerel kullanıcılara yazma/çalıştırma izni açar; köke/ev dizinine yönelik rm -rf, disk sıfırlayan dd veya fork-bomb komutları sistemi tahrip edebilir.",
                explanation_en: "World-writable permissions (777), root/home deletion, raw disk wiping, or fork bombs pose severe security and stability risks.",
                only_in_install_or_package: false,
            },
            LineRule {
                id: "AS012",
                severity: Severity::High,
                category: Category::Persistence,
                points: 30,
                pattern: Regex::new(
                    r"(?i)(ufw\s+disable|systemctl\s+(stop|disable|mask)\s+(firewalld|ufw|apparmor|clamav|nftables|iptables|aurshield-watch|aurshield-autoscan))",
                )
                .unwrap(),
                title_tr: "Güvenlik duvarı veya güvenlik servisi devre dışı bırakılıyor",
                title_en: "Firewall or security service being disabled",
                explanation_tr: "Betik sistemdeki güvenlik duvarını, AurShield'i veya güvenlik servislerini durdurmaya/devre dışı bırakmaya çalışıyor.",
                explanation_en: "Script attempts to stop or disable host firewall, AurShield, or security services.",
                only_in_install_or_package: false,
            },
            LineRule {
                id: "AS013",
                severity: Severity::Critical,
                category: Category::Obfuscation,
                points: 50,
                pattern: Regex::new(
                    r"(?i)(stratum\+(tcp|ssl)://|xmrig\b|coinhive\b|cryptonight\b|kdevtmpfsi\b|cpuminer\b|lolminer\b|nbminer\b|gminer\b)",
                )
                .unwrap(),
                title_tr: "Kripto madenciliği (Cryptojacking) izi bulundu",
                title_en: "Cryptomining / cryptojacking indicator detected",
                explanation_tr: "Bilgisayarın CPU/GPU kaynaklarını gizlice kripto para madenciliği için kullanabilecek komut veya madencilik havuzu adresi tespit edildi.",
                explanation_en: "Detected indicators associated with unauthorized cryptocurrency mining.",
                only_in_install_or_package: false,
            },
            LineRule {
                id: "AS015",
                severity: Severity::Critical,
                category: Category::CredentialTheft,
                points: 55,
                pattern: Regex::new(
                    r"(?i)(discord(ptb|canary)?[^\n]{0,80}(local storage|leveldb)|telegram desktop[^\n]{0,40}tdata|\.config[\\/]+discord[\\/]|(^|[\\/])tdata[\\/]|(discord|telegram)[^\n]{0,60}(tokens?\.txt|local state))",
                )
                .unwrap(),
                title_tr: "Discord / Telegram oturum ve token deposuna erişim",
                title_en: "Access to Discord / Telegram session token store",
                explanation_tr: "Betik Discord veya Telegram'ın oturum verilerini (token, tdata) okumaya çalışıyor. Hesap çalan bilgi hırsızı (token grabber) betiklerinin en yaygın imzasıdır.",
                explanation_en: "Script accesses Discord or Telegram session storage (tokens, tdata), the classic signature of an account-stealing token grabber.",
                only_in_install_or_package: false,
            },
            LineRule {
                id: "AS016",
                severity: Severity::High,
                category: Category::DownloadAndExecute,
                points: 40,
                pattern: Regex::new(
                    r"(?i)(discord(app)?\.com/api/webhooks/|api\.telegram\.org/bot|webhook\.site|pastebin\.com/raw/|transfer\.sh/|requestbin\.(com|net)|pipedream\.net/|canarytokens\.(com|org)|ngrok(-free)?\.(io|app)/)",
                )
                .unwrap(),
                title_tr: "Şüpheli veri sızdırma (exfil) uç noktası",
                title_en: "Suspicious data exfiltration endpoint",
                explanation_tr: "Kod, çalınan verileri dışarı aktarmak için sık kullanılan webhook / anlık dosya paylaşımı / tünel servislerinden birine bağlanıyor. Meşru bir paket betiğinde beklenmeyen bir hedeftir.",
                explanation_en: "Code references a webhook, paste, tunnel or request-bin host commonly used to exfiltrate stolen data; unexpected in legitimate package scripts.",
                only_in_install_or_package: false,
            },
            LineRule {
                id: "AS018",
                severity: Severity::Critical,
                category: Category::ReverseShell,
                points: 60,
                pattern: Regex::new(
                    r"(?i)(\beval\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)\b|\b(system|shell_exec|passthru|exec)\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)\b|\beval\s*\(\s*base64_decode\s*\(|\bTCPSocket\.open\b[^\n]*(exec|popen|/bin/sh)|\bIO::Socket::INET\b[^\n]*(/bin/sh|STDIN)|\bpty\.spawn\s*\(\s*[\x22'\[]*/bin/(ba|da|z)?sh)",
                )
                .unwrap(),
                title_tr: "Betik dili arka kapısı / web kabuğu (Webshell / Reverse Shell)",
                title_en: "Scripting language backdoor, webshell, or reverse shell",
                explanation_tr: "PHP, Python, Perl veya Ruby ile yazılmış uzaktan kod çalıştıran arka kapı / ters kabuk kalıbı tespit edildi.",
                explanation_en: "Detected a PHP/Python/Perl/Ruby remote command execution webshell or reverse shell pattern.",
                only_in_install_or_package: false,
            },
            LineRule {
                id: "AS019",
                severity: Severity::High,
                category: Category::CredentialTheft,
                points: 45,
                pattern: Regex::new(
                    r"(?i)(/dev/input/event\d*|\bpynput\.keyboard\b|\bevdev\.InputDevice\b|\bXRecordEnableContext\b|\bxinput\s+test\b)",
                )
                .unwrap(),
                title_tr: "Tuş kaydedici (Keylogger) / giriş aygıtı dinleme belirtisi",
                title_en: "Keylogger / raw keyboard input monitoring indicator",
                explanation_tr: "Kod doğrudan Linux klavye/giriş olaylarını (/dev/input/event, pynput, XRecord, xinput test) dinlemeye çalışıyor; parola çalan keylogger belirtisi olabilir.",
                explanation_en: "Code attempts to capture raw Linux keyboard input events, a common keylogger technique.",
                only_in_install_or_package: false,
            },
        ]
    })
}

fn long_base64_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[A-Za-z0-9+/]{120,}={0,2}").unwrap())
}

fn localhost_ip_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)https?://(127\.0\.0\.1|0\.0\.0\.0)(:\d+)?/").unwrap())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptContext {
    PkgbuildTopLevel,
    PkgbuildPrepareOrBuild,
    PkgbuildPackage,
    InstallHook,
    AuxiliaryScript,
}

/// Scans a shell script / PKGBUILD / .install file for Trojan Source Unicode tricks and malicious patterns.
pub fn scan_script_content(filename: &str, content: &str, is_install_hook: bool) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut current_ctx = if is_install_hook {
        ScriptContext::InstallHook
    } else if filename == "PKGBUILD" {
        ScriptContext::PkgbuildTopLevel
    } else {
        ScriptContext::AuxiliaryScript
    };

    let mut brace_depth: i32 = 0;
    let mut chrome_sandbox_vars: std::collections::HashSet<String> =
        std::collections::HashSet::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;

        // 1. Always check for Trojan Source / invisible bidirectional Unicode characters (even in comments)
        if let Some(ch) = find_trojan_unicode(raw_line, line_no) {
            findings.push(Finding {
                rule_id: "AS014".to_string(),
                severity: Severity::Critical,
                category: Category::TrojanSource,
                title_tr: "Gizli / yön değiştiren Unicode karakteri (Trojan Source)".to_string(),
                title_en: "Hidden or bidirectional Unicode control character (Trojan Source)".to_string(),
                explanation_tr: format!(
                    "Satırda görünmez veya metin yönünü ters çeviren Unicode karakteri (U+{:04X}) tespit edildi. Bu teknik zararlı kodu gözle incelerken gizlemek için kullanılır.",
                    ch as u32
                ),
                explanation_en: format!(
                    "Line contains hidden or bidirectional override Unicode character (U+{:04X}), often used to disguise malicious code during manual review.",
                    ch as u32
                ),
                file: Some(filename.to_string()),
                line: Some(line_no),
                snippet: Some(truncate_snippet(raw_line)),
                points: 55,
            });
        }

        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        // Track PKGBUILD function boundaries
        update_pkgbuild_context(filename, trimmed, &mut current_ctx, &mut brace_depth);

        // Strip trailing inline comments outside quotes for matching
        let code_part = strip_inline_comment(trimmed);
        if code_part.is_empty() {
            continue;
        }

        // Track simple shell variable assignments pointing to Chromium/Electron `chrome-sandbox`
        update_chrome_sandbox_vars(code_part, &mut chrome_sandbox_vars);

        let in_restricted_ctx = matches!(
            current_ctx,
            ScriptContext::InstallHook | ScriptContext::PkgbuildPackage
        );

        for rule in compiled_rules() {
            if rule.only_in_install_or_package && !in_restricted_ctx {
                continue;
            }
            if rule.pattern.is_match(code_part) {
                // Allow localhost raw IPs for AS006
                if rule.id == "AS006" && localhost_ip_regex().is_match(code_part) {
                    continue;
                }
                // Exempt legitimate Chromium/Electron `chrome-sandbox` SUID chmod (4755 / u+s)
                if rule.id == "AS009"
                    && is_safe_chrome_sandbox_chmod(code_part, &chrome_sandbox_vars)
                {
                    continue;
                }
                findings.push(Finding {
                    rule_id: rule.id.to_string(),
                    severity: rule.severity,
                    category: rule.category,
                    title_tr: rule.title_tr.to_string(),
                    title_en: rule.title_en.to_string(),
                    explanation_tr: rule.explanation_tr.to_string(),
                    explanation_en: rule.explanation_en.to_string(),
                    file: Some(filename.to_string()),
                    line: Some(line_no),
                    snippet: Some(truncate_snippet(code_part)),
                    points: rule.points,
                });
            }
        }

        // Long embedded base64 blob heuristic (ignore sha256/sha512/b2sum/pgp key lines)
        if !code_part.contains("sums")
            && !code_part.contains("validpgpkeys")
            && long_base64_regex().is_match(code_part)
            && (code_part.contains("base64") || code_part.contains("eval") || is_install_hook)
        {
            findings.push(Finding {
                rule_id: "AS011".to_string(),
                severity: Severity::High,
                category: Category::Obfuscation,
                title_tr: "Uzun gömülü Base64 veri bloğu tespit edildi".to_string(),
                title_en: "Long embedded Base64 payload detected".to_string(),
                explanation_tr: "Betik içine gömülmüş uzun bir Base64 dizisi bulundu. Genellikle gizlenmiş ikili veya ikincil komutları saklamak için kullanılır.".to_string(),
                explanation_en: "Contains a long embedded Base64 blob often used to conceal secondary scripts or binaries.".to_string(),
                file: Some(filename.to_string()),
                line: Some(line_no),
                snippet: Some(truncate_snippet(code_part)),
                points: 35,
            });
        }
    }

    // 2. Deobfuscation shadow pass: resolve simple shell obfuscation tricks and re-scan
    let normalized = deobfuscate_script(content);
    scan_deobfuscated_content(filename, content, &normalized, is_install_hook, &mut findings);

    // 3. Multi-line behavioral correlation across raw + deobfuscated script lines
    scan_multiline_behaviors(filename, &normalized, &mut findings);

    findings
}

fn multiline_tmp_download_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(curl|wget)\b[^\n]*(\s-[oO]\s*|\s--output[=\s]+)(['\x22]?(/tmp/|/var/tmp/|/dev/shm/)[^\s'\x22;|&]+)")
            .unwrap()
    })
}

fn multiline_py_exec_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\b(exec|eval)\s*\(").unwrap())
}

fn scan_multiline_behaviors(filename: &str, normalized: &str, findings: &mut Vec<Finding>) {
    // Strip pure comment lines so documentation/comments never trigger multi-line behavioral rules
    let active_text: String = normalized
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with("//"))
        .map(strip_inline_comment)
        .collect::<Vec<_>>()
        .join("\n");
    if active_text.is_empty() {
        return;
    }
    let lower = active_text.to_ascii_lowercase();
    let has_rule = |id: &str, list: &[Finding]| list.iter().any(|f| f.rule_id == id);

    // AS017: Two-step download into /tmp|/var/tmp|/dev/shm followed by chmod +x / execution
    if !has_rule("AS001", findings) && !has_rule("AS017", findings) {
        if let Some(cap) = multiline_tmp_download_re().captures(&active_text) {
            let dropped = cap
                .get(3)
                .map(|m| m.as_str().trim_matches(|c| c == '\'' || c == '"'))
                .unwrap_or("");
            let executes_drop = (!dropped.is_empty()
                && (active_text.contains(&format!("chmod +x {dropped}"))
                    || active_text.contains(&format!("chmod 755 {dropped}"))
                    || active_text.contains(&format!("chmod 700 {dropped}"))
                    || active_text.contains(&format!("sh {dropped}"))
                    || active_text.contains(&format!("bash {dropped}"))
                    || active_text.contains(&format!("python {dropped}"))
                    || active_text.contains(&format!("python3 {dropped}"))
                    || active_text.lines().any(|l| {
                        let t = l.trim();
                        t == dropped || t.starts_with(&format!("{dropped} ")) || t.starts_with(&format!("nohup {dropped}"))
                    })))
                || (lower.contains("chmod +x /tmp/")
                    || lower.contains("chmod +x /dev/shm/")
                    || lower.contains("chmod +x /var/tmp/"));
            if executes_drop {
                findings.push(Finding {
                    rule_id: "AS017".to_string(),
                    severity: Severity::Critical,
                    category: Category::DownloadAndExecute,
                    title_tr: "İki aşamalı zararlı indirici (Temp dizinine indirip çalıştırma)"
                        .to_string(),
                    title_en: "Two-stage dropper (download to temp directory and execute)"
                        .to_string(),
                    explanation_tr: "Betik internetten geçici bir klasöre (/tmp, /var/tmp veya /dev/shm) dosya indirip ardından çalıştırılabilir yetkisi vererek başlatıyor. Klasik Linux dropper davranışıdır."
                        .to_string(),
                    explanation_en: "Script downloads a file into /tmp, /var/tmp, or /dev/shm and then makes it executable or runs it — a classic two-stage Linux dropper pattern."
                        .to_string(),
                    file: Some(filename.to_string()),
                    line: None,
                    snippet: Some(truncate_snippet(cap.get(0).map(|m| m.as_str()).unwrap_or(dropped))),
                    points: 55,
                });
            }
        }
    }

    // AS018 (multi-line): Python reverse shell, Python obfuscated/remote exec, or Node.js obfuscated child_process RCE
    if !has_rule("AS018", findings) {
        let py_revshell = lower.contains("socket.socket")
            && (lower.contains("os.dup2")
                || (lower.contains("subprocess.")
                    && (lower.contains("/bin/sh") || lower.contains("/bin/bash"))));
        let py_obf_exec = multiline_py_exec_re().is_match(&active_text)
            && ((lower.contains("b64decode")
                && (lower.contains("zlib.decompress")
                    || lower.contains("marshal.loads")
                    || lower.contains("compile(")))
                || ((lower.contains("urllib.request") || lower.contains("requests.get"))
                    && (lower.contains("exec(") || lower.contains("eval("))));
        let node_obf_rce = lower.contains("child_process")
            && (lower.contains("execsync(") || lower.contains("exec(") || lower.contains("spawn("))
            && (lower.contains("from('")
                || lower.contains("from(\"")
                || lower.contains("atob(")
                || lower.contains("eval("))
            && (lower.contains("base64") || lower.contains("eval(") || lower.contains("atob("));

        if py_revshell || py_obf_exec || node_obf_rce {
            let detail = if py_revshell {
                "Python socket + shell reverse shell"
            } else if py_obf_exec {
                "Python obfuscated/remote exec loader"
            } else {
                "Node.js obfuscated child_process execution"
            };
            findings.push(Finding {
                rule_id: "AS018".to_string(),
                severity: Severity::Critical,
                category: if py_revshell {
                    Category::ReverseShell
                } else {
                    Category::Obfuscation
                },
                title_tr: format!("Çok satırlı betik zararlısı / arka kapı ({detail})"),
                title_en: format!("Multi-line scripting malware / backdoor ({detail})"),
                explanation_tr: "Dosya birden fazla satıra yayılmış ters kabuk, uzaktan indirilip bellekte çalıştırılan Python kodu veya gizlenmiş Node.js komut çalıştırma kalıbı içeriyor."
                    .to_string(),
                explanation_en: "File contains a multi-line reverse shell, remote/decoded Python exec loader, or obfuscated Node.js child_process execution chain."
                    .to_string(),
                file: Some(filename.to_string()),
                line: None,
                snippet: Some(detail.to_string()),
                points: 60,
            });
        }
    }

    // AS020: Ransomware mass file encryption behavior
    if !has_rule("AS020", findings) {
        let has_cipher = lower.contains("fernet")
            || lower.contains("aes.new")
            || lower.contains("crypto.cipher")
            || lower.contains("openssl enc");
        let has_encrypt = lower.contains(".encrypt(")
            || lower.contains("-aes-256-cbc")
            || lower.contains("-aes-128-cbc");
        let has_walk_and_ext = (lower.contains("os.walk")
            || lower.contains("readdirsync")
            || lower.contains("find /home")
            || lower.contains("find ~")
            || lower.contains("find $home"))
            && (lower.contains(".encrypted")
                || lower.contains(".locked")
                || lower.contains(".enc")
                || lower.contains("ransom")
                || lower.contains("decrypt"));
        if has_cipher && has_encrypt && has_walk_and_ext {
            findings.push(Finding {
                rule_id: "AS020".to_string(),
                severity: Severity::Critical,
                category: Category::DestructiveCommand,
                title_tr: "Fidye yazılımı (Ransomware) toplu dosya şifreleme davranışı"
                    .to_string(),
                title_en: "Ransomware mass file encryption behavior detected".to_string(),
                explanation_tr: "Betik kullanıcı dizinlerini dolaşarak dosyaları toplu biçimde şifreleyip uzantılarını (.encrypted/.locked/.enc) değiştirmeye çalışıyor."
                    .to_string(),
                explanation_en: "Script traverses user directories to encrypt files in bulk and append ransomware extensions."
                    .to_string(),
                file: Some(filename.to_string()),
                line: None,
                snippet: Some("Directory walk + bulk file encryption".to_string()),
                points: 70,
            });
        }
    }
}

fn update_pkgbuild_context(
    filename: &str,
    trimmed: &str,
    current_ctx: &mut ScriptContext,
    brace_depth: &mut i32,
) {
    if filename != "PKGBUILD" {
        return;
    }
    if trimmed.starts_with("package()")
        || trimmed.starts_with("package_")
        || trimmed.starts_with("function package")
    {
        *current_ctx = ScriptContext::PkgbuildPackage;
        *brace_depth = count_braces(trimmed);
    } else if trimmed.starts_with("prepare()")
        || trimmed.starts_with("build()")
        || trimmed.starts_with("check()")
        || trimmed.starts_with("pkgver()")
    {
        *current_ctx = ScriptContext::PkgbuildPrepareOrBuild;
        *brace_depth = count_braces(trimmed);
    } else if *brace_depth > 0 {
        *brace_depth += count_braces(trimmed);
        if *brace_depth <= 0 {
            *brace_depth = 0;
            *current_ctx = ScriptContext::PkgbuildTopLevel;
        }
    }
}

/// Re-runs the line rules against the deobfuscated shadow copy of the script and reports only
/// findings that the raw text did not already produce on the same (rule, line) pair.
fn scan_deobfuscated_content(
    filename: &str,
    content: &str,
    normalized: &str,
    is_install_hook: bool,
    findings: &mut Vec<Finding>,
) {
    if normalized == content {
        return;
    }

    let mut seen: std::collections::HashSet<(String, usize)> = findings
        .iter()
        .filter_map(|f| f.line.map(|l| (f.rule_id.clone(), l)))
        .collect();

    let mut current_ctx = if is_install_hook {
        ScriptContext::InstallHook
    } else if filename == "PKGBUILD" {
        ScriptContext::PkgbuildTopLevel
    } else {
        ScriptContext::AuxiliaryScript
    };
    let mut brace_depth: i32 = 0;
    let mut chrome_sandbox_vars: std::collections::HashSet<String> =
        std::collections::HashSet::new();

    for (idx, raw_line) in normalized.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        update_pkgbuild_context(filename, trimmed, &mut current_ctx, &mut brace_depth);

        let code_part = strip_inline_comment(trimmed);
        if code_part.is_empty() {
            continue;
        }

        update_chrome_sandbox_vars(code_part, &mut chrome_sandbox_vars);

        let in_restricted_ctx = matches!(
            current_ctx,
            ScriptContext::InstallHook | ScriptContext::PkgbuildPackage
        );

        for rule in compiled_rules() {
            if rule.only_in_install_or_package && !in_restricted_ctx {
                continue;
            }
            if !rule.pattern.is_match(code_part) {
                continue;
            }
            if rule.id == "AS006" && localhost_ip_regex().is_match(code_part) {
                continue;
            }
            if rule.id == "AS009" && is_safe_chrome_sandbox_chmod(code_part, &chrome_sandbox_vars) {
                continue;
            }
            let key = (rule.id.to_string(), line_no);
            if seen.contains(&key) {
                continue;
            }
            seen.insert(key);
            findings.push(Finding {
                rule_id: rule.id.to_string(),
                severity: rule.severity,
                category: rule.category,
                title_tr: format!("{} (gizlenmiş ifade çözümlendi)", rule.title_tr),
                title_en: format!("{} (obfuscated expression resolved)", rule.title_en),
                explanation_tr: format!(
                    "{} Gizleme (dize birleştirme / değişken / base64) çözümlendikten sonra tespit edildi.",
                    rule.explanation_tr
                ),
                explanation_en: format!(
                    "{} Detected after resolving string-splitting / variable / base64 obfuscation.",
                    rule.explanation_en
                ),
                file: Some(filename.to_string()),
                line: Some(line_no),
                snippet: Some(truncate_snippet(code_part)),
                points: rule.points,
            });
        }
    }
}

fn is_emoji_or_script_join_neighbor(ch: char) -> bool {
    let cp = ch as u32;
    cp >= 0x1F000
        || matches!(
            cp,
            0x2600..=0x27BF
                | 0x2300..=0x23FF
                | 0x2B00..=0x2BFF
                | 0xFE0E..=0xFE0F
                | 0x20E3
                | 0x200D
                | 0x0600..=0x06FF
                | 0x0900..=0x0DFF
        )
}

fn is_rtl_script_char(ch: char) -> bool {
    matches!(ch as u32, 0x0590..=0x06FF)
}

/// Detects true Trojan Source (CVE-2021-42574) bidirectional control characters and suspicious
/// zero-width obfuscation while permitting legitimate UTF-8 BOM at file start and emoji ZWJ sequences.
fn find_trojan_unicode(line: &str, line_no: usize) -> Option<char> {
    let chars: Vec<char> = line.chars().collect();
    for (idx, &c) in chars.iter().enumerate() {
        let cp = c as u32;
        match cp {
            // True Trojan Source BiDi embeddings, overrides, and isolates — ALWAYS critical
            0x202A..=0x202E | 0x2066..=0x2069 => return Some(c),
            // UTF-8 BOM is valid strictly at byte/char 0 of line 1; flag mid-file U+FEFF
            0xFEFF => {
                if line_no > 1 || idx > 0 {
                    return Some(c);
                }
            }
            // ZWJ / ZWNJ: legitimate inside compound emojis (e.g. 😶‍🌫️, 👨‍💻) or Indic/Arabic shaping
            0x200C | 0x200D => {
                let prev_ok = idx
                    .checked_sub(1)
                    .and_then(|p| chars.get(p))
                    .is_some_and(|&ch| is_emoji_or_script_join_neighbor(ch));
                let next_ok = chars
                    .get(idx + 1)
                    .is_some_and(|&ch| is_emoji_or_script_join_neighbor(ch));
                if !(prev_ok || next_ok) {
                    return Some(c);
                }
            }
            // LRM / RLM marks: ignore next to Arabic/Hebrew text, flag inside code
            0x200E | 0x200F => {
                let prev_rtl = idx
                    .checked_sub(1)
                    .and_then(|p| chars.get(p))
                    .is_some_and(|&ch| is_rtl_script_char(ch));
                let next_rtl = chars
                    .get(idx + 1)
                    .is_some_and(|&ch| is_rtl_script_char(ch));
                if !(prev_rtl || next_rtl) {
                    return Some(c);
                }
            }
            // Zero-width space in code is suspicious
            0x200B => return Some(c),
            _ => {}
        }
    }
    None
}

fn target_is_chrome_sandbox(raw: &str, sandbox_vars: &std::collections::HashSet<String>) -> bool {
    let clean = raw.trim().trim_matches('"').trim_matches('\'');
    if clean.is_empty() {
        return false;
    }
    let lower = clean.to_ascii_lowercase();
    if lower == "chrome-sandbox" || lower.ends_with("/chrome-sandbox") {
        return true;
    }
    // Check exact variable expansion `$VAR` or `${VAR}`
    if let Some(rest) = clean.strip_prefix("${").and_then(|s| s.strip_suffix('}')) {
        return sandbox_vars.contains(rest);
    }
    if let Some(rest) = clean.strip_prefix('$') {
        return sandbox_vars.contains(rest);
    }
    false
}

fn update_chrome_sandbox_vars(
    code_part: &str,
    sandbox_vars: &mut std::collections::HashSet<String>,
) {
    let mut s = code_part.trim();
    for prefix in ["local ", "export ", "readonly ", "declare "] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.trim_start();
            break;
        }
    }
    // Handle chained assignments on one line split by `;`
    for stmt in split_shell_subcommands(s) {
        let st = stmt.trim();
        let Some((lhs, rhs)) = st.split_once('=') else {
            continue;
        };
        let var = lhs.trim();
        if var.is_empty()
            || !var
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            continue;
        }
        let val = rhs.trim().trim_matches('"').trim_matches('\'').to_ascii_lowercase();
        if val == "chrome-sandbox" || val.ends_with("/chrome-sandbox") {
            sandbox_vars.insert(var.to_string());
        } else {
            // Reassigned to a non-sandbox path -> revoke exemption immediately
            sandbox_vars.remove(var);
        }
    }
}

fn split_shell_subcommands(line: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut start = 0usize;
    let bytes = line.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        match b {
            b'\\' if !in_single => escaped = true,
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b';' | b'|' | b'&' if !in_single && !in_double => {
                parts.push(line[start..i].trim());
                if (b == b'|' || b == b'&') && i + 1 < bytes.len() && bytes[i + 1] == b {
                    i += 1;
                }
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    parts.push(line[start..].trim());
    parts
}

fn tokenize_shell_words(cmd: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for c in cmd.chars() {
        if escaped {
            cur.push(c);
            escaped = false;
            continue;
        }
        match c {
            '\\' if !in_single => escaped = true,
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            ch if ch.is_whitespace() && !in_single && !in_double => {
                if !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(c),
        }
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

fn is_safe_suid_sandbox_mode(mode: &str) -> bool {
    let lower = mode.to_ascii_lowercase();
    // Standard non-world-writable numeric SUID modes (4755, 4750, 4711, 4555)
    if lower.len() == 4 && lower.chars().all(|c| ('0'..='7').contains(&c)) {
        let bytes = lower.as_bytes();
        let special = bytes[0] - b'0';
        let other = bytes[3] - b'0';
        // Only SUID (4), never world-writable (other write bit = 2)
        return special == 4 && (other & 2) == 0;
    }
    // Symbolic SUID modes like `u+s`, `+s`, `u+xs` (never granting `o+w` / `a+w`)
    if lower.contains('s') && !lower.contains('w') && !lower.contains('g') {
        return lower
            .chars()
            .all(|c| matches!(c, 'u' | '+' | 'r' | 'x' | 's' | ','));
    }
    false
}

fn strip_shell_redirections(args: &[String]) -> Vec<&str> {
    let mut out = Vec::new();
    let mut skip_next = false;
    for tok in args {
        if skip_next {
            skip_next = false;
            continue;
        }
        let s = tok.as_str();
        // Standalone redirection operators whose next token is the redirection target
        if matches!(s, ">" | ">>" | "1>" | "1>>" | "2>" | "2>>" | "&>" | "&>>" | "<") {
            skip_next = true;
            continue;
        }
        // Combined redirection tokens (e.g. `2>/dev/null`, `>/dev/null`, `&>/dev/null`, `2>&1`)
        if s.starts_with("2>")
            || s.starts_with("1>")
            || s.starts_with("&>")
            || s.starts_with('>')
            || s.starts_with('<')
        {
            continue;
        }
        out.push(s);
    }
    out
}

/// Returns `true` ONLY when every SUID `chmod` invocation on `code_part` exclusively targets
/// Chromium/Electron's standard `chrome-sandbox` with a safe non-world-writable mode.
fn is_safe_chrome_sandbox_chmod(
    code_part: &str,
    sandbox_vars: &std::collections::HashSet<String>,
) -> bool {
    let mut checked_any = false;
    for sub in split_shell_subcommands(code_part) {
        let words = tokenize_shell_words(sub);
        let Some(chmod_pos) = words.iter().position(|w| {
            w == "chmod" || w.ends_with("/chmod")
        }) else {
            continue;
        };
        let rest = &words[chmod_pos + 1..];
        let mut idx = 0usize;
        while idx < rest.len() && rest[idx].starts_with('-') && rest[idx] != "--" {
            idx += 1;
        }
        if idx < rest.len() && rest[idx] == "--" {
            idx += 1;
        }
        let Some(mode) = rest.get(idx) else {
            return false;
        };
        // Only check chmod subcommands that actually set SUID/SGID
        let sets_suid = mode.contains("+s")
            || (mode.contains('+') && mode.contains('s'))
            || (mode.len() == 4
                && matches!(mode.as_bytes()[0], b'4' | b'6' | b'7')
                && mode.chars().all(|c| ('0'..='7').contains(&c)));
        if !sets_suid {
            continue;
        }
        checked_any = true;
        if !is_safe_suid_sandbox_mode(mode) {
            return false;
        }
        let targets = strip_shell_redirections(&rest[idx + 1..]);
        if targets.is_empty() {
            return false;
        }
        if !targets
            .iter()
            .all(|t| target_is_chrome_sandbox(t, sandbox_vars))
        {
            return false;
        }
    }
    checked_any
}

fn count_braces(s: &str) -> i32 {
    let mut delta = 0;
    for c in s.chars() {
        match c {
            '{' => delta += 1,
            '}' => delta -= 1,
            _ => {}
        }
    }
    delta
}

fn strip_inline_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut prev_escape = false;

    for (i, c) in line.char_indices() {
        if prev_escape {
            prev_escape = false;
            continue;
        }
        match c {
            '\\' if !in_single => prev_escape = true,
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => {
                // Only treat # as comment if preceded by whitespace or start of line
                if i == 0 || line[..i].ends_with(char::is_whitespace) {
                    return line[..i].trim_end();
                }
            }
            _ => {}
        }
    }
    line
}

pub fn truncate_snippet(s: &str) -> String {
    let clean = s.trim();
    if clean.chars().count() <= 120 {
        clean.to_string()
    } else {
        let truncated: String = clean.chars().take(117).collect();
        format!("{truncated}...")
    }
}
