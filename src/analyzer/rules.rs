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
                    r"(?i)(base64\s+(-[dD]|--decode)(?:[^\n;>]*[^|])?\|\s*((ba|z|da)?sh\b|eval\b|python)|openssl\s+(enc\s+)?-base64\s+-d(?:[^\n;>]*[^|])?\|\s*(ba|z|da)?sh\b|eval\s+[\x22']?\$\([^\n]*(base64|curl|wget|xxd|rev\b|openssl)|xxd\s+-r\s+-p(?:[^\n;>]*[^|])?\|\s*(ba|z)?sh|\|\s*rev\s*\|\s*(ba|z|da)?sh\b|python[23]?\s+-c\s+[\x22'][^\n]*(exec|eval)\([^\n]*(base64|b64decode|urllib|requests|zlib|marshal|fromhex)|(ba|z|da|k|a)?sh\s+-c\s+[\x22']?\$\([^\n]*(base64|b64decode|xxd|curl|wget|rev\b)|/\?{2,4}/\?{2,4}/(curl|wget|sh|bash|nc|python)|powershell[^\n]*\s-(e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,})",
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
                    r"(?i)((~|\$HOME|\$\{HOME\}|/home/\*|homedir\(\)|Path\.home\(\)|expanduser)/?['\x22,\s/\\+]*(\.ssh\b|\.gnupg\b|\.aws/credentials|\.kube/config|\.docker/config\.json|\.git-credentials|\.netrc|\.npmrc|\.electrum\b|\.bitcoin\b|\.solana\b|\.config/(google-chrome|chromium|BraveSoftware|mozilla/firefox|Exodus|atomic|solana))|/etc/shadow\b|\b(Login Data|key4\.db|logins\.json|cookies\.sqlite)\b|['\x22]/?\.ssh/(id_rsa|id_ed25519|id_ecdsa)['\x22])",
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

fn data_uri_base64_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)data:[a-z0-9.+-]+/[a-z0-9.+-]+(?:;[^,\s'\x22`)]*)?;base64,[A-Za-z0-9+/=_-]+")
            .unwrap()
    })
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileContextRole {
    /// PKGBUILD, *.install, package.json, /usr/bin/*, /tmp/*, standalone scripts (1.0x)
    HighPriority,
    /// Application source/runtime files under /usr/lib/, /opt/, src/, lib/, resources/ (0.6x)
    AppSource,
    /// Third-party dependencies: node_modules/, vendor/, site-packages/ (0.4x)
    ThirdPartyVendor,
    /// Docs, READMEs, tests, examples, locales, type definitions, sourcemaps (0.0x)
    DocOrTest,
}

/// Classifies a file path into a security context role so documentation, tests, CI scripts,
/// locales, and vendored libraries never drown real PKGBUILD / executable threats in false positives.
pub fn classify_file_role(filename: &str, is_install_hook: bool) -> FileContextRole {
    let norm = filename.replace('\\', "/");
    let lower = norm.to_ascii_lowercase();
    let base = std::path::Path::new(&norm)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&norm);
    let base_lower = base.to_ascii_lowercase();

    if is_install_hook
        || base == "PKGBUILD"
        || base == ".INSTALL"
        || base_lower.ends_with(".install")
    {
        return FileContextRole::HighPriority;
    }

    // 0.0x: Docs, licenses, tests, examples, upstream CI build scripts, locales, sourcemaps, TS declarations
    let is_doc_or_test_name = base_lower.starts_with("readme")
        || base_lower.starts_with("changelog")
        || base_lower.starts_with("license")
        || base_lower.starts_with("copying")
        || base_lower.starts_with("notice")
        || base_lower.starts_with("nls.")
        || base_lower.contains(".nls.")
        || base_lower.ends_with(".md")
        || base_lower.ends_with(".markdown")
        || base_lower.ends_with(".rst")
        || base_lower.ends_with(".d.ts")
        || base_lower.ends_with(".map");
    let padded = format!("/{lower}");
    let is_doc_or_test_dir = [
        "/docs/",
        "/doc/",
        "/man/",
        "/test/",
        "/tests/",
        "/__tests__/",
        "/spec/",
        "/specs/",
        "/examples/",
        "/example/",
        "/fixtures/",
        "/benchmarks/",
        "/locale/",
        "/locales/",
        "/i18n/",
        "/l10n/",
        "/translations/",
        "/ci/",
        "/ciimage/",
        "/.github/",
        "/.gitlab/",
        "/docker/",
        "/devcontainer/",
        "/unicode/",
        "/charsets/",
        "/encodings/",
    ]
    .iter()
    .any(|seg| padded.contains(seg));
    if is_doc_or_test_name || is_doc_or_test_dir {
        return FileContextRole::DocOrTest;
    }

    // 0.4x: Third-party dependency trees
    if [
        "/node_modules/",
        "/vendor/",
        "/site-packages/",
        "/dist-packages/",
        "/third_party/",
        "/bower_components/",
        "/venv/",
        "/.venv/",
    ]
    .iter()
    .any(|seg| padded.contains(seg))
    {
        return FileContextRole::ThirdPartyVendor;
    }

    // 1.0x: High-priority system/user executable & staging locations
    if padded.starts_with("/tmp/")
        || padded.starts_with("/var/tmp/")
        || padded.starts_with("/dev/shm/")
        || padded.contains("/.config/autostart/")
        || padded.contains("/.config/systemd/user/")
        || padded.contains("/.local/bin/")
        || padded.starts_with("/usr/bin/")
        || padded.starts_with("/usr/local/bin/")
        || base_lower == "package.json"
        || !norm.contains('/')
    {
        return FileContextRole::HighPriority;
    }

    // 0.6x: Application code / library resources inside packages or project trees
    if [
        "/usr/lib/",
        "/usr/share/",
        "/opt/",
        "/src/",
        "/lib/",
        "/resources/",
        "/dist/",
        "/app/",
        "/assets/",
        "/extensions/",
    ]
    .iter()
    .any(|seg| padded.contains(seg))
    {
        return FileContextRole::AppSource;
    }

    FileContextRole::HighPriority
}

fn is_minified_or_locale_file(filename: &str) -> bool {
    let lower = filename.replace('\\', "/").to_ascii_lowercase();
    let padded = format!("/{lower}");
    lower.ends_with(".min.js")
        || lower.ends_with(".min.mjs")
        || lower.ends_with(".min.css")
        || lower.ends_with(".bundle.js")
        || lower.ends_with(".chunk.js")
        || padded.contains("/locale/")
        || padded.contains("/locales/")
        || padded.contains("/i18n/")
        || padded.contains("/l10n/")
        || (padded.contains("/dist/")
            && (lower.ends_with(".js") || lower.ends_with(".mjs") || lower.ends_with(".cjs")))
}

/// Detects webpack/vite/esbuild minified JS/CSS/JSON frontend or Electron/IDE bundles where
/// line-based shell regexes (`[^\n]*`) span tens of kilobytes of unrelated minified code.
/// Note: SHA-256 (`SIG001`), EICAR, C2 IOCs, and YARA signatures still scan these files.
fn is_minified_bundle_content(filename: &str, content: &str, role: FileContextRole) -> bool {
    let lower = filename.replace('\\', "/").to_ascii_lowercase();
    let is_web_bundle_ext = lower.ends_with(".js")
        || lower.ends_with(".mjs")
        || lower.ends_with(".cjs")
        || lower.ends_with(".jsx")
        || lower.ends_with(".ts")
        || lower.ends_with(".tsx")
        || lower.ends_with(".css")
        || lower.ends_with(".json");
    if !is_web_bundle_ext {
        return false;
    }
    let padded = format!("/{lower}");
    if lower.ends_with(".min.js")
        || lower.ends_with(".min.mjs")
        || lower.ends_with(".min.css")
        || lower.ends_with(".bundle.js")
        || lower.ends_with(".chunk.js")
        || padded.contains("/dist/assets/")
        || padded.contains("/resources/app/out/")
        || padded.contains("/resources/app/extensions/")
    {
        return true;
    }
    if role == FileContextRole::HighPriority {
        return false;
    }
    // Heuristic minification check for AppSource / ThirdPartyVendor JS/TS/CSS/JSON bundles
    let mut non_empty_lines = 0usize;
    let mut total_chars = 0usize;
    for line in content.lines().take(40) {
        let len = line.trim().len();
        if len == 0 {
            continue;
        }
        if len > 1200 {
            return true;
        }
        non_empty_lines += 1;
        total_chars += len;
    }
    content.len() > 2048 && non_empty_lines > 0 && (total_chars / non_empty_lines) > 350
}

/// Strips single-, double-, and backtick-quoted string literal bodies from a line so passive
/// quoted help/UI strings can be separated from live shell pipelines or execution sinks.
fn strip_quoted_string_bodies(input: &str) -> String {
    let mut unquoted = String::with_capacity(input.len());
    let mut quote: Option<char> = None;
    let mut prev_bs = false;
    for ch in input.chars() {
        if prev_bs {
            prev_bs = false;
            continue;
        }
        if ch == '\\' && quote != Some('\'') {
            prev_bs = true;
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
    unquoted
}

/// Returns `true` for lines that merely print help/documentation/log text (e.g. `echo "curl ... | sh"`,
/// `info "To uninstall: curl ... | bash"`, `message("...")`, `console.info("...")`)
/// without piping into a shell or redirecting to `/etc/`.
fn is_non_exec_echo_or_doc_line(code_part: &str) -> bool {
    let trimmed = code_part.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("//") || lower.starts_with("/*") || lower.starts_with('*') {
        return true;
    }
    let starts_with_print = lower.starts_with("echo ")
        || lower.starts_with("printf ")
        || lower.starts_with("info ")
        || lower.starts_with("warn ")
        || lower.starts_with("warning ")
        || lower.starts_with("error ")
        || lower.starts_with("err ")
        || lower.starts_with("log ")
        || lower.starts_with("msg ")
        || lower.starts_with("msg2 ")
        || lower.starts_with("plain ")
        || lower.starts_with("note ")
        || lower.starts_with("die ")
        || lower.starts_with("einfo ")
        || lower.starts_with("ewarn ")
        || lower.starts_with("log_info ")
        || lower.starts_with("log_warn ")
        || lower.starts_with("print_info ")
        || lower.starts_with("print_msg ")
        || lower.starts_with("console.log(")
        || lower.starts_with("console.info(")
        || lower.starts_with("console.warn(")
        || lower.starts_with("console.error(")
        || lower.starts_with("print(")
        || lower.starts_with("println!(")
        || lower.starts_with("info(")
        || lower.starts_with("message(")
        || lower.starts_with("warning(")
        || lower.starts_with("logger.")
        || lower.starts_with("description=")
        || lower.starts_with("description =")
        || lower.starts_with("usage:");
    if !starts_with_print {
        return false;
    }
    let unquoted = strip_quoted_string_bodies(&lower);
    let pipes_to_exec = unquoted.contains("| sh")
        || unquoted.contains("| bash")
        || unquoted.contains("| zsh")
        || unquoted.contains("| dash")
        || unquoted.contains("| eval")
        || unquoted.contains("| rev")
        || unquoted.contains("| crontab")
        || unquoted.contains("|crontab")
        || unquoted.contains("| tee")
        || unquoted.contains("|tee")
        || unquoted.contains("|sh")
        || unquoted.contains("|bash")
        || unquoted.contains("> /etc/")
        || unquoted.contains(">/etc/")
        || unquoted.contains(">>/etc/")
        || unquoted.contains(">> /etc/")
        || unquoted.contains("> /var/spool/cron")
        || unquoted.contains(">> /var/spool/cron")
        || unquoted.contains("> ~/")
        || unquoted.contains(">~/")
        || unquoted.contains(">> ~/")
        || unquoted.contains(">>~/")
        || unquoted.contains("> $home")
        || unquoted.contains(">$home")
        || unquoted.contains(">> $home")
        || unquoted.contains(">>$home")
        || unquoted.contains("> ${home}")
        || unquoted.contains(">${home}")
        || unquoted.contains(">> ${home}")
        || unquoted.contains(">>${home}");
    !pipes_to_exec
}

/// For non-shell source/bundle files (JS/TS/JSON/Python/Meson), returns `true` when an `AS001`/`AS005`/`AS008`
/// regex match appears solely inside quoted string data without any command-execution sink on the line.
fn is_passive_string_literal_for_shell_rule(
    filename: &str,
    code_part: &str,
    pattern: &Regex,
) -> bool {
    let lower_name = filename.to_ascii_lowercase();
    let is_non_shell_source = lower_name.ends_with(".js")
        || lower_name.ends_with(".mjs")
        || lower_name.ends_with(".cjs")
        || lower_name.ends_with(".ts")
        || lower_name.ends_with(".tsx")
        || lower_name.ends_with(".jsx")
        || lower_name.ends_with(".json")
        || lower_name.ends_with(".py")
        || lower_name.ends_with(".meson")
        || lower_name.ends_with("meson.build")
        || lower_name.ends_with(".yaml")
        || lower_name.ends_with(".yml")
        || lower_name.ends_with(".toml");
    if !is_non_shell_source {
        return false;
    }
    let lower_line = code_part.to_ascii_lowercase();
    // Minified single-line JS/TS bundles (>2000 chars) without execution sinks are UI/doc strings
    let has_exec_sink = lower_line.contains("execsync")
        || lower_line.contains("execfile")
        || lower_line.contains("child_process")
        || lower_line.contains("spawn(")
        || lower_line.contains("spawnsync")
        || lower_line.contains("exec(")
        || lower_line.contains("system(")
        || lower_line.contains("popen(")
        || lower_line.contains("subprocess")
        || lower_line.contains("run_command")
        || lower_line.contains("eval(")
        || lower_line.contains("sh -c")
        || lower_line.contains("bash -c");
    if has_exec_sink {
        return false;
    }
    if code_part.len() > 2000 {
        return true;
    }
    let unquoted = strip_quoted_string_bodies(code_part);
    !pattern.is_match(&unquoted)
}

/// Returns `true` only when a long base64 payload sits in a genuine decode->execute chain
/// (or inside a privileged `.install` hook), excluding benign `data:<mime>;base64,...` URIs,
/// `sourceMappingURL=`, decode-to-file (`base64 -d > "$output"`), and passive `Buffer.from`/`atob`.
fn is_suspicious_base64_payload(code_part: &str, is_install_hook: bool, _role: FileContextRole) -> bool {
    if code_part.contains("sums")
        || code_part.contains("validpgpkeys")
        || code_part.contains("sourceMappingURL=")
    {
        return false;
    }
    // Strip embedded data: URIs (e.g. `data:video/webm;base64,...`, `data:image/png;base64,...`)
    let cleaned = data_uri_base64_regex().replace_all(code_part, "");
    if !long_base64_regex().is_match(&cleaned) {
        return false;
    }
    let lower = cleaned.to_ascii_lowercase();
    let lower_pipes = lower.replace("||", "  ");
    let has_decode = lower.contains("base64 -d")
        || lower.contains("base64 --decode")
        || lower.contains("openssl base64 -d")
        || lower.contains("b64decode")
        || lower.contains("base64_decode")
        || lower.contains("atob(")
        || lower.contains("buffer.from(");
    let has_exec = lower_pipes.contains("| sh")
        || lower_pipes.contains("|sh")
        || lower_pipes.contains("| bash")
        || lower_pipes.contains("|bash")
        || lower_pipes.contains("| zsh")
        || lower_pipes.contains("| eval")
        || lower_pipes.contains("| python")
        || lower.contains("eval(")
        || lower.contains("exec(")
        || lower.contains("execsync(")
        || lower.contains("sh -c")
        || lower.contains("bash -c");
    if is_install_hook {
        return has_decode || has_exec || lower.contains("base64");
    }
    // Strictly require decode -> execute chain (never flag `base64 -d > "$output"` asset decoding)
    has_decode && has_exec
}

/// Returns `true` when an `AS004` match only references a public SSH key (`.pub`) such as
/// `~/.ssh/id_ed25519.pub` or `~/.ssh/id_rsa.pub` without targeting private keys or wallets.
fn is_public_ssh_key_only(code_part: &str) -> bool {
    let lower = code_part.to_ascii_lowercase();
    let has_pub_key = lower.contains(".ssh/id_rsa.pub")
        || lower.contains(".ssh/id_ed25519.pub")
        || lower.contains(".ssh/id_ecdsa.pub")
        || lower.contains(".ssh/id_dsa.pub");
    if !has_pub_key {
        return false;
    }
    // Strip `.pub` references and ensure no other sensitive path remains
    let stripped = lower
        .replace(".ssh/id_rsa.pub", "")
        .replace(".ssh/id_ed25519.pub", "")
        .replace(".ssh/id_ecdsa.pub", "")
        .replace(".ssh/id_dsa.pub", "");
    !stripped.contains(".ssh")
        && !stripped.contains(".gnupg")
        && !stripped.contains("/etc/shadow")
        && !stripped.contains("login data")
        && !stripped.contains("key4.db")
}

/// Returns `true` when a file inside a package/archive exhibits explicit data exfiltration,
/// webhook transmission, POST/upload, or raw socket staging (used for cross-file archive-level
/// `AS004` correlation). Generic web `fetch(` alone is NOT treated as exfiltration.
pub fn content_has_exfil_or_archive_signal(content: &str) -> bool {
    let lower = content.to_ascii_lowercase();
    lower.contains("discord.com/api/webhooks")
        || lower.contains("discordapp.com/api/webhooks")
        || lower.contains("api.telegram.org/bot")
        || lower.contains("webhook.site")
        || lower.contains("pastebin.com/raw")
        || lower.contains("transfer.sh/")
        || lower.contains("requestbin.")
        || lower.contains("pipedream.net/")
        || lower.contains("canarytokens.")
        || lower.contains("ngrok-free.")
        || lower.contains("ngrok.io/")
        || lower.contains("requests.post(")
        || lower.contains("axios.post(")
        || lower.contains("http.post(")
        || lower.contains("wget --post")
        || lower.contains("scp ")
        || lower.contains("socket.socket")
        || (lower.contains("curl ")
            && (content.contains(" -F ")
                || lower.contains("--form")
                || lower.contains("--upload-file")
                || content.contains(" -T ")
                || lower.contains("-x post")
                || lower.contains("--data")
                || lower.contains(" -d ")))
}

/// Upgrades informational `AS004` findings inside the same package/archive to `High` when another
/// file in the same archive/package performs network exfiltration or staging.
pub fn upgrade_archive_correlated_as004(findings: &mut [Finding]) {
    for f in findings.iter_mut() {
        if f.rule_id == "AS004" && f.severity == Severity::Info {
            f.severity = Severity::High;
            f.points = 40;
            f.title_tr = "Hassas kullanıcı verilerine erişim (paket içi ağ/sızdırma korelasyonu)".to_string();
            f.title_en = "Sensitive user credential access (cross-file package exfil correlation)".to_string();
            f.explanation_tr = "Paket/arşiv içinde hassas kullanıcı yollarına (SSH/tarayıcı/cüzdan) erişim tespit edildi ve aynı arşivdeki başka bir dosya veri sızdırma/webhook gönderimi yapıyor.".to_string();
            f.explanation_en = "Sensitive user path access detected alongside explicit exfiltration/webhook code in another file within the same package or archive.".to_string();
        }
    }
}

/// Returns `true` when the file pairs sensitive path access with data exfiltration, archiving,
/// or staging (distinguishing real infostealers from legitimate SSH clients / dev tools).
fn has_credential_exfil_or_archive_correlation(content: &str) -> bool {
    let lower = content.to_ascii_lowercase();
    let has_read_or_pack = lower.contains("open(")
        || lower.contains("readfile")
        || lower.contains("read_to_string")
        || lower.contains("fs.read")
        || lower.contains("cat ")
        || lower.contains("tar ")
        || lower.contains("zip ")
        || lower.contains("cp ")
        || lower.contains("shutil.")
        || lower.contains("base64");
    let has_exfil_or_stage = content_has_exfil_or_archive_signal(content)
        || (lower.contains("fetch(") && (lower.contains("post") || lower.contains("webhook")))
        || lower.contains("discord.com/api")
        || lower.contains("/tmp/")
        || lower.contains("/dev/shm/");
    has_read_or_pack && has_exfil_or_stage
}

/// Returns `true` when a `/dev/input/...` line is only checking file existence or permissions
/// (e.g. `[[ -r /dev/input/event0 ]]`, `test -e /dev/input/...`, `ls /dev/input/`).
fn is_readonly_input_device_check(code_part: &str) -> bool {
    let lower = code_part.to_ascii_lowercase();
    if lower.contains("pynput")
        || lower.contains("evdev.inputdevice")
        || lower.contains("xrecordenablecontext")
        || lower.contains("xinput test")
        || lower.contains("eviocgrab")
    {
        return false;
    }
    lower.contains("[[ -")
        || lower.contains("[ -")
        || lower.contains("test -")
        || lower.contains("os.access(")
        || lower.contains("os.path.exists(")
        || lower.contains("stat ")
        || lower.contains("ls ")
        || lower.contains("udev")
        || lower.contains("chmod ")
        || lower.contains("chown ")
}

/// Scans a shell script / PKGBUILD / .install file for Trojan Source Unicode tricks and malicious patterns.
pub fn scan_script_content(filename: &str, content: &str, is_install_hook: bool) -> Vec<Finding> {
    let mut findings = Vec::new();
    let role = classify_file_role(filename, is_install_hook);
    if role == FileContextRole::DocOrTest || is_minified_bundle_content(filename, content, role) {
        return findings;
    }

    let mut current_ctx = if is_install_hook {
        ScriptContext::InstallHook
    } else if filename == "PKGBUILD" {
        ScriptContext::PkgbuildTopLevel
    } else {
        ScriptContext::AuxiliaryScript
    };

    let mut brace_depth: i32 = 0;
    let mut in_block_comment = false;
    let mut chrome_sandbox_vars: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    // Trojan Source (AS014) is scoped to HighPriority scripts/PKGBUILDs/hooks — not bundled app/IDE i18n/editor files
    let skip_bidi_file =
        is_minified_or_locale_file(filename) || role != FileContextRole::HighPriority;
    let cred_correlated = if role == FileContextRole::HighPriority {
        true
    } else {
        has_credential_exfil_or_archive_correlation(content)
    };

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;

        // 1. Check for Trojan Source / invisible bidirectional Unicode characters
        //    Skip minified bundles / locale tables / >2000-char minified lines.
        if !skip_bidi_file && raw_line.len() <= 2000 {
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
        }

        // Prevent single-line minified/bundled blobs (>2000 chars) inside installed apps from bridging
        // unrelated tokens via `[^\n]*` regexes.
        if role != FileContextRole::HighPriority && raw_line.len() > 2000 {
            continue;
        }

        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Track C / JS / CSS block comments `/* ... */`
        if in_block_comment {
            if trimmed.contains("*/") {
                in_block_comment = false;
            }
            continue;
        }
        if trimmed.starts_with("/*") {
            if !trimmed.contains("*/") {
                in_block_comment = true;
            }
            continue;
        }
        if trimmed.starts_with('#') || trimmed.starts_with("//") || trimmed.starts_with("* ") {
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
            // In third-party dependencies (`node_modules/`, `vendor/`), only run high-signal malware rules
            if role == FileContextRole::ThirdPartyVendor
                && !matches!(rule.id, "AS002" | "AS003" | "AS013" | "AS015" | "AS018")
            {
                continue;
            }
            // In installed AppSource trees (`/opt/`, `/usr/lib/`, `/usr/share/`, `/dist/`),
            // skip noisy PKGBUILD/shell heuristics (raw IP constants & IDE shell-integration rc snippets).
            if role == FileContextRole::AppSource && matches!(rule.id, "AS006" | "AS008") {
                continue;
            }
            if !rule.pattern.is_match(code_part) {
                continue;
            }
            // Ignore non-executable echo/help/doc lines & passive string literals in JS/TS/Meson for AS001 & AS005
            if matches!(rule.id, "AS001" | "AS005" | "AS008")
                && (is_non_exec_echo_or_doc_line(code_part)
                    || is_passive_string_literal_for_shell_rule(filename, code_part, &rule.pattern))
            {
                continue;
            }
            // Allow localhost raw IPs for AS006
            if rule.id == "AS006" && localhost_ip_regex().is_match(code_part) {
                continue;
            }
            // Exempt legitimate Chromium/Electron `chrome-sandbox` SUID chmod (4755 / u+s)
            if rule.id == "AS009" && is_safe_chrome_sandbox_chmod(code_part, &chrome_sandbox_vars) {
                continue;
            }
            // Exempt read-only `/dev/input` permission/existence checks for AS019
            if rule.id == "AS019" && is_readonly_input_device_check(code_part) {
                continue;
            }
            // Public SSH keys (`~/.ssh/id_ed25519.pub`) are not private credentials
            if rule.id == "AS004" && is_public_ssh_key_only(code_part) {
                continue;
            }
            // AS004 context correlation: inside application code (`src/`, `/usr/lib/`, `/opt/`),
            // bare path references like `~/.ssh` without exfil/archiving correlation are downgraded to INFO.
            if rule.id == "AS004" && !cred_correlated {
                findings.push(Finding {
                    rule_id: rule.id.to_string(),
                    severity: Severity::Info,
                    category: rule.category,
                    title_tr: "Hassas dizin yolu referansı (ağ/sızdırma korelasyonu yok)".to_string(),
                    title_en: "Sensitive path reference without exfiltration correlation".to_string(),
                    explanation_tr: "Uygulama kaynak kodunda SSH/tarayıcı/cüzdan dizin yolu geçiyor ancak aynı dosyada veri sızdırma veya arşivleme davranışı görülmedi (bilgilendirme).".to_string(),
                    explanation_en: "Application source references a sensitive user path without paired network exfiltration or archiving behavior (informational).".to_string(),
                    file: Some(filename.to_string()),
                    line: Some(line_no),
                    snippet: Some(truncate_snippet(code_part)),
                    points: 0,
                });
                continue;
            }

            let (sev, pts) = if rule.id == "AS004" && role == FileContextRole::AppSource {
                (Severity::High, 40)
            } else {
                (rule.severity, rule.points)
            };
            findings.push(Finding {
                rule_id: rule.id.to_string(),
                severity: sev,
                category: rule.category,
                title_tr: rule.title_tr.to_string(),
                title_en: rule.title_en.to_string(),
                explanation_tr: rule.explanation_tr.to_string(),
                explanation_en: rule.explanation_en.to_string(),
                file: Some(filename.to_string()),
                line: Some(line_no),
                snippet: Some(truncate_snippet(code_part)),
                points: pts,
            });
        }

        // Long embedded base64 payload heuristic (excludes data:*;base64, URIs, sourcemaps, and checksums;
        // requires actual decode->execute chain or install hook)
        if role != FileContextRole::ThirdPartyVendor
            && is_suspicious_base64_payload(code_part, is_install_hook, role)
        {
            findings.push(Finding {
                rule_id: "AS011".to_string(),
                severity: Severity::High,
                category: Category::Obfuscation,
                title_tr: "Uzun gömülü Base64 veri bloğu (çözme/çalıştırma zinciri) tespit edildi".to_string(),
                title_en: "Long embedded Base64 payload in decode/execute chain".to_string(),
                explanation_tr: "Betik içine gömülmüş uzun bir Base64 dizisi çözme veya çalıştırma komutuyla birlikte bulundu. Gizlenmiş ikincil komutları saklamak için kullanılır.".to_string(),
                explanation_en: "Contains a long embedded Base64 blob paired with decoding or execution, often used to conceal secondary payloads.".to_string(),
                file: Some(filename.to_string()),
                line: Some(line_no),
                snippet: Some(truncate_snippet(code_part)),
                points: 35,
            });
        }
    }

    // 2. Deobfuscation shadow pass: resolve simple shell obfuscation tricks and re-scan
    let normalized = deobfuscate_script(content);
    scan_deobfuscated_content(filename, content, &normalized, is_install_hook, role, cred_correlated, &mut findings);

    // 3. Multi-line behavioral correlation across raw + deobfuscated script lines
    scan_multiline_behaviors(filename, &normalized, role, &mut findings);

    findings
}

fn multiline_tmp_download_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(curl|wget)\b[^\n]*(\s-[oO]\s*|\s--output[=\s]+)(['\x22]?(/tmp/|/var/tmp/|/dev/shm/)[^\s'\x22;|&]+)")
            .unwrap()
    })
}

fn py_chained_exec_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(exec|eval)\s*\(\s*(compile\s*\(\s*)?(base64\.b64decode|zlib\.decompress|marshal\.loads|urllib\.request\.urlopen|requests\.get)\b")
            .unwrap()
    })
}

fn multiline_py_exec_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\b(exec|eval)\s*\(").unwrap())
}

fn extract_assigned_py_var(line: &str, call_marker: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    let pos = lower.find(call_marker)?;
    let lhs = line[..pos].trim().strip_suffix('=')?.trim();
    let ident = lhs
        .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
        .next()?
        .trim();
    if ident.is_empty() {
        None
    } else {
        Some(ident.to_ascii_lowercase())
    }
}

fn is_devnull_or_restore_dup2(lower_line: &str) -> bool {
    lower_line.contains("devnull")
        || lower_line.contains("null_fd")
        || lower_line.contains("saved_")
        || lower_line.contains("orig_")
        || lower_line.contains("old_stdin")
        || lower_line.contains("old_stdout")
        || lower_line.contains("old_stderr")
}

fn dup2_targets_stdio_fd(lower_line: &str) -> bool {
    lower_line.contains(",0)")
        || lower_line.contains(", 0)")
        || lower_line.contains(",1)")
        || lower_line.contains(", 1)")
        || lower_line.contains(",2)")
        || lower_line.contains(", 2)")
        || lower_line.contains(",fd)")
        || lower_line.contains(", fd)")
        || lower_line.contains(",i)")
        || lower_line.contains(", i)")
}

fn line_has_python_shell_exec(lower_line: &str) -> bool {
    let has_shell_path = lower_line.contains("/bin/sh")
        || lower_line.contains("/bin/bash")
        || lower_line.contains("/bin/dash")
        || lower_line.contains("/bin/zsh")
        || lower_line.contains("sh -i")
        || lower_line.contains("bash -i");
    let has_exec_call = lower_line.contains("subprocess.")
        || lower_line.contains("pty.spawn(")
        || lower_line.contains("os.system(")
        || lower_line.contains("os.popen(")
        || lower_line.contains("os.exec");
    (has_exec_call && has_shell_path)
        || (lower_line.contains("subprocess.") && lower_line.contains("shell=true"))
}

fn format_correlated_evidence(parts: &[(usize, &str)]) -> String {
    let mut deduped: Vec<(usize, &str)> = Vec::new();
    for &(ln, text) in parts {
        if !deduped.iter().any(|(existing_ln, _)| *existing_ln == ln) {
            deduped.push((ln, text));
        }
    }
    if deduped.len() == 1 {
        return truncate_snippet(deduped[0].1);
    }
    let joined = deduped
        .iter()
        .map(|(ln, text)| format!("L{ln}: {}", text.trim()))
        .collect::<Vec<_>>()
        .join(" | ");
    truncate_snippet(&joined)
}

/// Detects genuine Python socket reverse shells within a single function / 20-line local window.
/// Excludes Unix-domain IPC sockets (`AF_UNIX`, e.g. Discord Rich Presence) and unrelated
/// `/dev/null` stdin redirections (`os.dup2(devnull.fileno(), 0)`), and always returns real
/// matched line numbers + real source code snippets.
fn detect_py_revshell_hit(active_lines: &[(&str, usize)]) -> Option<(usize, String)> {
    for (idx, (sock_line_str, sock_line_no)) in active_lines.iter().enumerate() {
        if sock_line_str.len() > 1200 {
            continue;
        }
        let lower_sock = sock_line_str.to_ascii_lowercase();
        let is_socket_ctor = lower_sock.contains("socket.socket(");
        let is_create_conn = lower_sock.contains("socket.create_connection(");
        if !is_socket_ctor && !is_create_conn {
            continue;
        }
        // Unix-domain IPC sockets (Discord IPC, Wayland, D-Bus, X11) are never network reverse shells.
        if lower_sock.contains("af_unix") {
            continue;
        }

        let sock_var = if is_socket_ctor {
            extract_assigned_py_var(sock_line_str, "socket.socket(")
        } else {
            extract_assigned_py_var(sock_line_str, "socket.create_connection(")
        };

        let win_end = (idx + 20).min(active_lines.len());
        let mut has_connect = is_create_conn || lower_sock.contains(".connect(");
        let mut has_recv = lower_sock.contains(".recv(");
        let mut sock_dup2_hit: Option<(usize, &str)> = None;
        let mut dup2_count = 0usize;
        let mut shell_hit: Option<(usize, &str)> = None;

        for (w_idx, (w_str, w_no)) in active_lines[idx..win_end].iter().enumerate() {
            if w_str.len() > 1200 {
                continue;
            }
            let wl = w_str.to_ascii_lowercase();
            // Do not correlate across unrelated Python function/class definitions
            if w_idx > 0
                && (wl.starts_with("def ")
                    || wl.starts_with("async def ")
                    || wl.starts_with("class "))
            {
                break;
            }
            if wl.contains(".connect(") {
                has_connect = true;
            }
            if wl.contains(".recv(") {
                has_recv = true;
            }
            if (wl.contains("os.dup2(") || wl.contains("dup2("))
                && !is_devnull_or_restore_dup2(&wl)
                && dup2_targets_stdio_fd(&wl)
            {
                let binds_sock = match sock_var.as_deref() {
                    Some(var) => {
                        wl.contains(&format!("{var}.fileno()"))
                            || wl.contains(&format!("({var},"))
                    }
                    None => wl.contains(".fileno()"),
                };
                if binds_sock {
                    dup2_count += 1;
                    if sock_dup2_hit.is_none() {
                        sock_dup2_hit = Some((*w_no, *w_str));
                    }
                }
            }
            if line_has_python_shell_exec(&wl) && shell_hit.is_none() {
                shell_hit = Some((*w_no, *w_str));
            }
        }

        // Pattern 1: Socket fd duplicated to stdin/stdout/stderr + shell execution (or multi-fd connect)
        if let Some((dup_no, dup_str)) = sock_dup2_hit {
            if let Some((sh_no, sh_str)) = shell_hit {
                let evidence = format_correlated_evidence(&[
                    (*sock_line_no, *sock_line_str),
                    (dup_no, dup_str),
                    (sh_no, sh_str),
                ]);
                return Some((dup_no, evidence));
            }
            if dup2_count >= 2 && has_connect {
                let evidence = format_correlated_evidence(&[
                    (*sock_line_no, *sock_line_str),
                    (dup_no, dup_str),
                ]);
                return Some((dup_no, evidence));
            }
        }

        // Pattern 2: Network socket `.connect(...)` + shell spawn (`/bin/sh`, `/bin/bash`, `pty.spawn`)
        // or `subprocess(..., shell=True)` fed by `.recv(...)` within the same local window.
        if has_connect {
            if let Some((sh_no, sh_str)) = shell_hit {
                let sh_lower = sh_str.to_ascii_lowercase();
                let explicit_shell_bin = sh_lower.contains("/bin/sh")
                    || sh_lower.contains("/bin/bash")
                    || sh_lower.contains("/bin/dash")
                    || sh_lower.contains("/bin/zsh")
                    || sh_lower.contains("sh -i")
                    || sh_lower.contains("bash -i")
                    || sh_lower.contains("pty.spawn(");
                if explicit_shell_bin || has_recv {
                    let evidence = format_correlated_evidence(&[
                        (*sock_line_no, *sock_line_str),
                        (sh_no, sh_str),
                    ]);
                    return Some((sh_no, evidence));
                }
            }
        }
    }
    None
}

fn scan_multiline_behaviors(
    filename: &str,
    normalized: &str,
    role: FileContextRole,
    findings: &mut Vec<Finding>,
) {
    // Strip pure comment lines so documentation/comments never trigger multi-line behavioral rules
    let active_lines: Vec<(&str, usize)> = normalized
        .lines()
        .enumerate()
        .filter_map(|(idx, raw)| {
            let t = raw.trim();
            if t.is_empty()
                || t.starts_with('#')
                || t.starts_with("//")
                || t.starts_with("/*")
                || t.starts_with("* ")
            {
                None
            } else {
                let code = strip_inline_comment(t);
                if code.is_empty() {
                    None
                } else {
                    Some((code, idx + 1))
                }
            }
        })
        .collect();
    if active_lines.is_empty() {
        return;
    }
    let active_text: String = active_lines
        .iter()
        .map(|(l, _)| *l)
        .collect::<Vec<_>>()
        .join("\n");
    let lower = active_text.to_ascii_lowercase();
    let has_rule = |id: &str, list: &[Finding]| list.iter().any(|f| f.rule_id == id);

    // AS017: Two-step download into /tmp|/var/tmp|/dev/shm followed by chmod +x / execution
    if role != FileContextRole::ThirdPartyVendor
        && !has_rule("AS001", findings)
        && !has_rule("AS017", findings)
    {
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
                        t == dropped
                            || t.starts_with(&format!("{dropped} "))
                            || t.starts_with(&format!("nohup {dropped}"))
                    })))
                || (lower.contains("chmod +x /tmp/")
                    || lower.contains("chmod +x /dev/shm/")
                    || lower.contains("chmod +x /var/tmp/"));
            if executes_drop {
                let hit_line = active_lines
                    .iter()
                    .find(|(l, _)| multiline_tmp_download_re().is_match(l))
                    .map(|(_, ln)| *ln);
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
                    line: hit_line,
                    snippet: Some(truncate_snippet(cap.get(0).map(|m| m.as_str()).unwrap_or(dropped))),
                    points: 55,
                });
            }
        }
    }

    // AS018 (multi-line): Python reverse shell, tightly coupled/chained Python obfuscated exec,
    // or Node.js obfuscated child_process RCE (requires tight function/line locality and always
    // emits the actual matched source line(s) as evidence — never fabricated hardcoded strings).
    if !has_rule("AS018", findings) {
        let py_revshell_hit = detect_py_revshell_hit(&active_lines);

        // Direct chained call or tight 6-line locality window
        let mut py_obf_exec_hit: Option<(usize, String)> = None;
        for (idx, (line_str, line_no)) in active_lines.iter().enumerate() {
            if py_chained_exec_re().is_match(line_str) {
                py_obf_exec_hit = Some((*line_no, truncate_snippet(line_str)));
                break;
            }
            if multiline_py_exec_re().is_match(line_str) {
                let win_start = idx.saturating_sub(5);
                let win_end = (idx + 2).min(active_lines.len());
                let window: String = active_lines[win_start..win_end]
                    .iter()
                    .map(|(l, _)| l.to_ascii_lowercase())
                    .collect::<Vec<_>>()
                    .join("\n");
                let coupled_obf = window.contains("b64decode")
                    && (window.contains("zlib.decompress")
                        || window.contains("marshal.loads")
                        || window.contains("compile("));
                let coupled_remote = (window.contains("urllib.request")
                    || window.contains("requests.get"))
                    && (window.contains(".read()") || window.contains(".text"));
                if coupled_obf || coupled_remote {
                    py_obf_exec_hit = Some((*line_no, truncate_snippet(line_str)));
                    break;
                }
            }
        }

        // Tight 6-line locality for Node.js obfuscated child_process execution (eliminates false positives
        // in Electron/VSCode/IDE bundles that import child_process and use Buffer.from(...,'base64') elsewhere).
        let mut node_obf_rce_hit: Option<(usize, String)> = None;
        if lower.contains("child_process") {
            for (idx, (line_str, line_no)) in active_lines.iter().enumerate() {
                if line_str.len() > 1200 {
                    continue;
                }
                let ll = line_str.to_ascii_lowercase();
                if ll.contains("execsync(") || ll.contains("exec(") || ll.contains("spawn(") {
                    let win_start = idx.saturating_sub(5);
                    let win_end = (idx + 2).min(active_lines.len());
                    let window: String = active_lines[win_start..win_end]
                        .iter()
                        .filter(|(l, _)| l.len() <= 1200)
                        .map(|(l, _)| l.to_ascii_lowercase())
                        .collect::<Vec<_>>()
                        .join("\n");
                    let has_b64_decode = ((window.contains("buffer.from('")
                        || window.contains("buffer.from(\""))
                        && window.contains("base64"))
                        || window.contains("atob(");
                    if has_b64_decode {
                        node_obf_rce_hit = Some((*line_no, truncate_snippet(line_str)));
                        break;
                    }
                }
            }
        }

        let is_revshell = py_revshell_hit.is_some();
        let chosen = if let Some((ln, sn)) = py_revshell_hit {
            Some(("Python socket + shell reverse shell", ln, sn))
        } else if let Some((ln, sn)) = py_obf_exec_hit {
            Some(("Python obfuscated/remote exec loader", ln, sn))
        } else {
            node_obf_rce_hit.map(|(ln, sn)| ("Node.js obfuscated child_process execution", ln, sn))
        };

        if let Some((detail, hit_line, snip)) = chosen {
            findings.push(Finding {
                rule_id: "AS018".to_string(),
                severity: Severity::Critical,
                category: if is_revshell {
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
                line: Some(hit_line),
                snippet: Some(snip),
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
    role: FileContextRole,
    cred_correlated: bool,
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
    let mut in_block_comment = false;
    let mut chrome_sandbox_vars: std::collections::HashSet<String> =
        std::collections::HashSet::new();

    for (idx, raw_line) in normalized.lines().enumerate() {
        let line_no = idx + 1;
        if role != FileContextRole::HighPriority && raw_line.len() > 2000 {
            continue;
        }
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if in_block_comment {
            if trimmed.contains("*/") {
                in_block_comment = false;
            }
            continue;
        }
        if trimmed.starts_with("/*") {
            if !trimmed.contains("*/") {
                in_block_comment = true;
            }
            continue;
        }
        if trimmed.starts_with('#') || trimmed.starts_with("//") || trimmed.starts_with("* ") {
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
            if role == FileContextRole::ThirdPartyVendor
                && !matches!(rule.id, "AS002" | "AS003" | "AS013" | "AS015" | "AS018")
            {
                continue;
            }
            if role == FileContextRole::AppSource && matches!(rule.id, "AS006" | "AS008") {
                continue;
            }
            if !rule.pattern.is_match(code_part) {
                continue;
            }
            if matches!(rule.id, "AS001" | "AS005" | "AS008")
                && (is_non_exec_echo_or_doc_line(code_part)
                    || is_passive_string_literal_for_shell_rule(filename, code_part, &rule.pattern))
            {
                continue;
            }
            if rule.id == "AS006" && localhost_ip_regex().is_match(code_part) {
                continue;
            }
            if rule.id == "AS009" && is_safe_chrome_sandbox_chmod(code_part, &chrome_sandbox_vars) {
                continue;
            }
            if rule.id == "AS019" && is_readonly_input_device_check(code_part) {
                continue;
            }
            if rule.id == "AS004" && (!cred_correlated || is_public_ssh_key_only(code_part)) {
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
/// zero-width obfuscation while permitting legitimate UTF-8 BOM at file start, emoji ZWJ sequences,
/// and balanced Bidi isolate/embedding pairs inside genuine Arabic/Hebrew RTL text.
fn find_trojan_unicode(line: &str, line_no: usize) -> Option<char> {
    let chars: Vec<char> = line.chars().collect();
    let has_rtl_text = chars.iter().any(|&ch| is_rtl_script_char(ch));

    // Track Bidi embedding & isolate balance on the line (unbalanced controls are classic CVE-2021-42574)
    let mut embed_depth: i32 = 0;
    let mut iso_depth: i32 = 0;
    let mut first_bidi: Option<char> = None;

    for (idx, &c) in chars.iter().enumerate() {
        let cp = c as u32;
        match cp {
            // RLO / LRO overrides are almost never needed legitimately in source code — always flag
            0x202D | 0x202E => return Some(c),
            // Bidi embeddings (LRE/RLE) & POP (PDF)
            0x202A | 0x202B => {
                if !has_rtl_text {
                    return Some(c);
                }
                embed_depth += 1;
                if first_bidi.is_none() {
                    first_bidi = Some(c);
                }
            }
            0x202C => {
                if !has_rtl_text || embed_depth <= 0 {
                    return Some(c);
                }
                embed_depth -= 1;
            }
            // Bidi isolates (LRI/RLI/FSI) & PDI
            0x2066..=0x2068 => {
                if !has_rtl_text {
                    return Some(c);
                }
                iso_depth += 1;
                if first_bidi.is_none() {
                    first_bidi = Some(c);
                }
            }
            0x2069 => {
                if !has_rtl_text || iso_depth <= 0 {
                    return Some(c);
                }
                iso_depth -= 1;
            }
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
            // Zero-width space in code is suspicious (allow inside pure RTL/localized strings only if needed)
            0x200B => {
                if !has_rtl_text {
                    return Some(c);
                }
            }
            _ => {}
        }
    }
    if embed_depth != 0 || iso_depth != 0 {
        return first_bidi;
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
