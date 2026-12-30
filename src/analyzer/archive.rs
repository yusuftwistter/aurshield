use crate::analyzer::rules::scan_script_content;
use crate::model::{Category, Finding, Severity};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use tar::Archive;
use thiserror::Error;

const MAX_BINARY_SCAN_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB cap per binary
const MAX_SCRIPT_SCAN_BYTES: u64 = 2 * 1024 * 1024; // 2 MiB cap per script inside archives
const MAX_TOTAL_ARCHIVE_SCAN_BYTES: u64 = 32 * 1024 * 1024; // 32 MiB decompressed budget per archive (zip-bomb guard)
const MAX_ARCHIVE_ENTRIES: usize = 500;

#[derive(Debug, Error)]
pub enum ArchiveError {
    #[error("Paket arşivi açılamadı: {0}")]
    Io(#[from] std::io::Error),
    #[error("Desteklenmeyen paket arşivi biçimi: {0}")]
    UnsupportedFormat(String),
}

/// Returns `true` for any archive format AurShield can inspect in depth
/// (Arch `.pkg.tar.zst`, `.tar.zst`, `.tar.gz`/`.tgz`, `.tar`, `.zip`, `.jar`, `.apk`, `.whl`).
pub fn is_supported_archive_name(fname: &str) -> bool {
    let lower = fname.to_ascii_lowercase();
    lower.ends_with(".pkg.tar.zst")
        || lower.ends_with(".tar.zst")
        || lower.ends_with(".tar.gz")
        || lower.ends_with(".tgz")
        || lower.ends_with(".pkg.tar")
        || lower.ends_with(".tar")
        || lower.ends_with(".zip")
        || lower.ends_with(".jar")
        || lower.ends_with(".apk")
        || lower.ends_with(".whl")
}

/// Inspects a built Arch `.pkg.tar.zst`, `.tar.gz`, `.zip`, or `.tar` archive (full single-archive scan).
pub fn analyze_package_archive(path: &Path) -> Result<(Vec<String>, Vec<Finding>), ArchiveError> {
    let never_cancel = AtomicBool::new(false);
    analyze_package_archive_internal(path, &never_cancel, false, true)
}

/// Fast sweep variant for multi-file antivirus walks: checks `cancel_flag` on every entry,
/// skips duplicate SHA-256 hashing when already verified by the caller, and avoids spawning slow
/// cold `clamscan` per archive (still uses instant `clamdscan` daemon when active).
pub fn analyze_package_archive_for_sweep(
    path: &Path,
    cancel_flag: &AtomicBool,
    already_hashed: bool,
) -> Result<(Vec<String>, Vec<Finding>), ArchiveError> {
    analyze_package_archive_internal(path, cancel_flag, already_hashed, false)
}

fn analyze_package_archive_internal(
    path: &Path,
    cancel_flag: &AtomicBool,
    already_hashed: bool,
    allow_cold_clamscan: bool,
) -> Result<(Vec<String>, Vec<Finding>), ArchiveError> {
    let filename = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("package");
    let lower = filename.to_ascii_lowercase();

    let file = File::open(path)?;

    let (entries, mut findings) =
        if lower.ends_with(".pkg.tar.zst") || lower.ends_with(".tar.zst") {
            let decoder = zstd::stream::read::Decoder::new(file)?;
            scan_tar_archive(Archive::new(decoder), cancel_flag)?
        } else if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
            let decoder = flate2::read::GzDecoder::new(file);
            scan_tar_archive(Archive::new(decoder), cancel_flag)?
        } else if lower.ends_with(".pkg.tar") || lower.ends_with(".tar") {
            scan_tar_archive(Archive::new(file), cancel_flag)?
        } else if lower.ends_with(".zip")
            || lower.ends_with(".jar")
            || lower.ends_with(".apk")
            || lower.ends_with(".whl")
        {
            scan_zip_archive(file, cancel_flag)?
        } else {
            return Err(ArchiveError::UnsupportedFormat(filename.to_string()));
        };

    if cancel_flag.load(Ordering::Relaxed) {
        return Ok((entries, findings));
    }

    // Check archive SHA-256 against AurShield's embedded local signature DB (zero ClamAV needed)
    if !already_hashed {
        if let Ok(sha256) = crate::analyzer::threat_intel::sha256_file(path) {
            if let Some(hit) =
                crate::analyzer::sig_db::check_file_hash_local(&path.display().to_string(), &sha256)
            {
                findings.push(hit);
            }
        }
    }

    // Optional bonus layer: ClamAV (8M+ signatures) if installed and enabled in user settings
    let settings = crate::settings::AppSettings::load();
    if settings.clamav_enabled {
        findings.extend(crate::analyzer::clamav::scan_path_with_clamav_opts(
            path,
            allow_cold_clamscan,
        ));
    }

    Ok((entries, findings))
}

fn is_aurshield_self_pkginfo(pkginfo: &str) -> bool {
    let mut pkgname_ok = false;
    let mut url_ok = false;
    for line in pkginfo.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("pkgname =") {
            if crate::integration::hook::is_aurshield_self_package(val.trim()) {
                pkgname_ok = true;
            }
        } else if let Some(val) = trimmed.strip_prefix("url =") {
            let u = val.trim().trim_end_matches('/');
            if u.eq_ignore_ascii_case("https://github.com/yusuftwistter/aurshield") {
                url_ok = true;
            }
        }
    }
    pkgname_ok && url_ok
}

fn is_aurshield_self_binary_entry(norm_path: &str) -> bool {
    matches!(
        norm_path,
        "usr/bin/aurshield"
            | "usr/bin/aurshield-gui"
            | "usr/local/bin/aurshield"
            | "usr/local/bin/aurshield-gui"
    )
}

/// Skips pure media, font, sourcemap, TS declaration, localization, and license/doc assets inside
/// archives BEFORE decompressing them, cutting scan latency and noise dramatically.
fn is_skippable_archive_asset(norm_path: &str) -> bool {
    let fname = Path::new(norm_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(norm_path);
    let lower = fname.to_ascii_lowercase();
    if lower.starts_with("license")
        || lower.starts_with("copying")
        || lower.starts_with("notice")
        || lower.starts_with("authors")
        || lower.starts_with("changelog")
        || lower == "readme"
        || lower.starts_with("readme.md")
        || lower.starts_with("readme.rst")
    {
        return true;
    }
    if lower.ends_with(".d.ts") || lower.ends_with(".d.mts") || lower.ends_with(".d.cts") {
        return true;
    }
    matches!(
        Path::new(&lower).extension().and_then(|e| e.to_str()),
        Some(
            "png"
                | "jpg"
                | "jpeg"
                | "gif"
                | "webp"
                | "bmp"
                | "ico"
                | "icns"
                | "svg"
                | "woff"
                | "woff2"
                | "ttf"
                | "otf"
                | "eot"
                | "mp3"
                | "mp4"
                | "mkv"
                | "ogg"
                | "wav"
                | "webm"
                | "flac"
                | "map"
                | "md"
                | "markdown"
                | "rst"
                | "adoc"
                | "mo"
                | "po"
                | "qm"
                | "pak"
                | "css"
                | "scss"
                | "less"
                | "html"
                | "htm"
                | "xml"
                | "yar"
                | "yara"
        )
    )
}

fn is_scannable_archive_script(norm_path: &str) -> bool {
    if is_skippable_archive_asset(norm_path) {
        return false;
    }
    let fname = Path::new(norm_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(norm_path);
    let lower = fname.to_ascii_lowercase();
    fname == "PKGBUILD"
        || fname == ".INSTALL"
        || lower.ends_with(".sh")
        || lower.ends_with(".bash")
        || lower.ends_with(".zsh")
        || lower.ends_with(".fish")
        || lower.ends_with(".install")
        || lower.ends_with(".py")
        || lower.ends_with(".pyw")
        || lower.ends_with(".pl")
        || lower.ends_with(".rb")
        || lower.ends_with(".php")
        || lower.ends_with(".js")
        || lower.ends_with(".mjs")
        || lower.ends_with(".cjs")
        || lower.ends_with(".ts")
        || lower.ends_with(".ps1")
        || lower.ends_with(".bat")
        || lower.ends_with(".cmd")
        || lower.ends_with(".vbs")
        || lower.ends_with(".desktop")
        || lower.ends_with(".service")
        || lower.ends_with(".timer")
        || lower.ends_with(".txt")
        || lower.ends_with(".com")
}

/// Groups repetitive matches of the same rule inside a single archive so a noisy rule firing
/// 15 times inside one package renders as a single crisp entry with match count and first evidence.
fn summarize_archive_findings(findings: Vec<Finding>) -> Vec<Finding> {
    use std::collections::HashMap;
    let mut order: Vec<String> = Vec::new();
    let mut grouped: HashMap<String, (Finding, usize)> = HashMap::new();

    for f in findings {
        // Keep exact signatures (SIG001/CLAM001) and distinct inner files for ELF rules distinct,
        // while collapsing repeated hits of the same rule within the same inner file (or >1 hits of same script rule).
        let key = if matches!(f.rule_id.as_str(), "SIG001" | "CLAM001") {
            format!("exact|{}|{}", f.rule_id, f.file.as_deref().unwrap_or(""))
        } else if f.rule_id.starts_with("AS") {
            format!("rule|{}", f.rule_id)
        } else {
            format!("{}|{}", f.rule_id, f.file.as_deref().unwrap_or(""))
        };
        if let Some((existing, count)) = grouped.get_mut(&key) {
            *count += 1;
            if f.severity > existing.severity || f.points > existing.points {
                let prev_file = existing.file.clone();
                *existing = f;
                if existing.file.is_none() {
                    existing.file = prev_file;
                }
            }
        } else {
            order.push(key.clone());
            grouped.insert(key, (f, 1));
        }
    }

    order
        .into_iter()
        .filter_map(|k| grouped.remove(&k))
        .map(|(mut f, count)| {
            if count > 1 {
                f.title_tr = format!("{} ({count} eşleşme)", f.title_tr);
                f.title_en = format!("{} ({count} matches)", f.title_en);
            }
            f
        })
        .collect()
}

/// Scans an extracted archive member byte buffer (ELF, PE, script, EICAR, SHA-256, YARA, IOCs).
fn inspect_archive_member_bytes(
    norm_path: &str,
    buf: &[u8],
    is_install_hook: bool,
    target_vec: &mut Vec<Finding>,
    exact_sig_vec: &mut Vec<Finding>,
    archive_has_exfil: &mut bool,
) {
    let label = format!("/{norm_path}");

    // 1. Exact SHA-256 + EICAR signature checks (never suppressed)
    let sha = crate::analyzer::threat_intel::sha256_bytes(buf);
    if let Some(hit) = crate::analyzer::sig_db::check_file_hash_local(&label, &sha) {
        exact_sig_vec.push(hit);
    } else if let Some(eicar) = crate::analyzer::sig_db::check_eicar_bytes(&label, buf) {
        exact_sig_vec.push(eicar);
    }

    // 2. ELF binary deep scan
    if buf.len() >= 4 && &buf[..4] == b"\x7fELF" {
        target_vec.extend(scan_elf_bytes(norm_path, buf));
        for f in crate::analyzer::elf_deep::analyze_elf_deep(&label, buf) {
            if !matches!(f.rule_id.as_str(), "ELF001" | "ELF002" | "ELF003") {
                target_vec.push(f);
            }
        }
        let head = &buf[..buf.len().min(1024 * 1024)];
        target_vec.extend(crate::analyzer::sig_db::check_text_iocs_local(
            &label,
            &String::from_utf8_lossy(head),
        ));
        target_vec.extend(crate::analyzer::yara_rules::scan_bytes_with_yara(&label, buf));
        return;
    }

    // 3. Windows PE binary (MZ) scan inside archives
    if buf.len() >= 64 && &buf[..2] == b"MZ" {
        let head = &buf[..buf.len().min(1024 * 1024)];
        target_vec.extend(crate::analyzer::sig_db::check_text_iocs_local(
            &label,
            &String::from_utf8_lossy(head),
        ));
        target_vec.extend(crate::analyzer::yara_rules::scan_bytes_with_yara(&label, buf));
        return;
    }

    // Skip doc/test/locale/license files from heuristic script/YARA scanning
    let role = crate::analyzer::rules::classify_file_role(&label, is_install_hook);
    if role == crate::analyzer::rules::FileContextRole::DocOrTest {
        return;
    }

    // 4. Text / Script / Config / Shebang member scan
    let has_shebang = buf.len() >= 2 && buf[0] == b'#' && buf[1] == b'!';
    let looks_text = !buf[..buf.len().min(512)].contains(&0);
    if (is_scannable_archive_script(norm_path) || has_shebang) && looks_text {
        if let Ok(text) = std::str::from_utf8(buf) {
            if role != crate::analyzer::rules::FileContextRole::ThirdPartyVendor
                && crate::analyzer::rules::content_has_exfil_or_archive_signal(text)
            {
                *archive_has_exfil = true;
            }
            target_vec.extend(scan_script_content(&label, text, is_install_hook));
            let shadow = crate::analyzer::deobfuscate::deobfuscate_script(text);
            target_vec.extend(crate::analyzer::sig_db::check_text_iocs_local(
                &label, &shadow,
            ));
            target_vec.extend(crate::analyzer::yara_rules::scan_bytes_with_yara(
                &label,
                text.as_bytes(),
            ));
            if shadow != text {
                for f in crate::analyzer::yara_rules::scan_bytes_with_yara(&label, shadow.as_bytes())
                {
                    let already = target_vec
                        .iter()
                        .any(|e| e.rule_id == f.rule_id && e.file == f.file);
                    if !already {
                        target_vec.push(f);
                    }
                }
            }
        }
    } else if buf.len() <= 512 * 1024 && !is_skippable_archive_asset(norm_path) {
        // Small unknown binary member: still check YARA rules
        target_vec.extend(crate::analyzer::yara_rules::scan_bytes_with_yara(&label, buf));
    }
}

fn scan_zip_archive(
    file: File,
    cancel_flag: &AtomicBool,
) -> Result<(Vec<String>, Vec<Finding>), ArchiveError> {
    let mut zip = zip::ZipArchive::new(file)
        .map_err(|e| ArchiveError::UnsupportedFormat(format!("ZIP okunamadı: {e}")))?;

    let mut findings = Vec::new();
    let mut scanned_entries = Vec::new();
    let mut total_bytes_scanned: u64 = 0;
    let mut archive_has_exfil = false;

    let entry_limit = zip.len().min(MAX_ARCHIVE_ENTRIES);
    for idx in 0..entry_limit {
        if cancel_flag.load(Ordering::Relaxed)
            || total_bytes_scanned >= MAX_TOTAL_ARCHIVE_SCAN_BYTES
        {
            break;
        }
        let Ok(mut entry) = zip.by_index(idx) else {
            continue;
        };
        if entry.is_dir() {
            continue;
        }
        let raw_name = entry.name().to_string();
        let norm_path = raw_name
            .trim_start_matches("./")
            .trim_start_matches('/')
            .to_string();
        if is_skippable_archive_asset(&norm_path) {
            continue;
        }
        let size = entry.size();
        if size == 0 || size > MAX_BINARY_SCAN_BYTES {
            continue;
        }
        let budget_left = MAX_TOTAL_ARCHIVE_SCAN_BYTES.saturating_sub(total_bytes_scanned);
        if size > budget_left {
            continue;
        }
        // Skip huge non-binary/non-script assets inside zips
        let cap = if is_scannable_archive_script(&norm_path) {
            MAX_SCRIPT_SCAN_BYTES
        } else {
            MAX_BINARY_SCAN_BYTES
        };
        if size > cap {
            continue;
        }

        let mut buf = Vec::with_capacity(size.min(cap) as usize);
        if entry.by_ref().take(cap + 1).read_to_end(&mut buf).is_ok() && !buf.is_empty() {
            if buf.len() as u64 > cap {
                continue;
            }
            total_bytes_scanned += buf.len() as u64;
            scanned_entries.push(format!("/{norm_path}"));
            let mut exact = Vec::new();
            inspect_archive_member_bytes(
                &norm_path,
                &buf,
                false,
                &mut findings,
                &mut exact,
                &mut archive_has_exfil,
            );
            findings.extend(exact);
        }
    }

    if archive_has_exfil {
        crate::analyzer::rules::upgrade_archive_correlated_as004(&mut findings);
    }

    Ok((scanned_entries, summarize_archive_findings(findings)))
}

fn scan_tar_archive<R: Read>(
    mut archive: Archive<R>,
    cancel_flag: &AtomicBool,
) -> Result<(Vec<String>, Vec<Finding>), ArchiveError> {
    let mut findings = Vec::new();
    let mut self_binary_heuristic_findings = Vec::new();
    let mut scanned_entries = Vec::new();
    let mut confirmed_aurshield_self_pkg = false;
    let mut archive_has_exfil = false;
    let mut total_bytes_scanned: u64 = 0;
    let mut entries_seen = 0usize;

    for entry_res in archive.entries()? {
        if cancel_flag.load(Ordering::Relaxed) || entries_seen >= MAX_ARCHIVE_ENTRIES {
            break;
        }
        entries_seen += 1;
        let mut entry = entry_res?;
        let path_cow = entry.path()?.to_string_lossy().to_string();
        let norm_path = path_cow
            .trim_start_matches("./")
            .trim_start_matches('/')
            .to_string();
        let mode = entry.header().mode().unwrap_or(0);
        let size = entry.header().size().unwrap_or(0);

        // 0. Inspect .PKGINFO to recognize legitimate AurShield self-packages (entry-order independent)
        if norm_path == ".PKGINFO" && size <= 64 * 1024 {
            let mut pkginfo = String::new();
            let _ = entry.read_to_string(&mut pkginfo);
            if is_aurshield_self_pkginfo(&pkginfo) {
                confirmed_aurshield_self_pkg = true;
            }
            continue;
        }

        // 1. Inspect embedded pacman .INSTALL scriptlet
        if norm_path == ".INSTALL" {
            scanned_entries.push(".INSTALL".to_string());
            let mut script = String::new();
            let _ = entry.read_to_string(&mut script);
            if crate::analyzer::rules::content_has_exfil_or_archive_signal(&script) {
                archive_has_exfil = true;
            }
            findings.extend(scan_script_content(".INSTALL", &script, true));
            let shadow = crate::analyzer::deobfuscate::deobfuscate_script(&script);
            findings.extend(crate::analyzer::sig_db::check_text_iocs_local(
                ".INSTALL", &shadow,
            ));
            findings.extend(crate::analyzer::yara_rules::scan_bytes_with_yara(
                ".INSTALL",
                shadow.as_bytes(),
            ));
            continue;
        }

        // 2. Dangerous system paths dropped by package
        if norm_path == "etc/ld.so.preload" {
            findings.push(Finding {
                rule_id: "AS501".to_string(),
                severity: Severity::Critical,
                category: Category::ArchiveArtifact,
                title_tr: "Paket /etc/ld.so.preload dosyası kuruyor!".to_string(),
                title_en: "Package installs /etc/ld.so.preload!".to_string(),
                explanation_tr: "Bu dosya sistemdeki tüm programlara zararlı kütüphane enjekte etmek (rootkit) için kullanılır.".to_string(),
                explanation_en: "/etc/ld.so.preload injects shared libraries into every process and is a classic rootkit vector.".to_string(),
                file: Some(format!("/{norm_path}")),
                line: None,
                snippet: None,
                points: 70,
            });
        } else if norm_path.starts_with("etc/sudoers") {
            findings.push(Finding {
                rule_id: "AS502".to_string(),
                severity: Severity::High,
                category: Category::ArchiveArtifact,
                title_tr: format!("Paket sudoers yapılandırması kuruyor: /{norm_path}"),
                title_en: format!("Package installs sudoers rule: /{norm_path}"),
                explanation_tr: "Bir AUR paketinin /etc/sudoers.d/ içine kural bırakması yetki yükseltme riski taşır; içeriğini kontrol edin.".to_string(),
                explanation_en: "Installing rules under /etc/sudoers can grant elevated privileges without a password.".to_string(),
                file: Some(format!("/{norm_path}")),
                line: None,
                snippet: None,
                points: 35,
            });
        } else if norm_path.starts_with("etc/cron.") || norm_path == "etc/crontab" {
            findings.push(Finding {
                rule_id: "AS503".to_string(),
                severity: Severity::Medium,
                category: Category::ArchiveArtifact,
                title_tr: format!("Paket zamanlanmış cron görevi kuruyor: /{norm_path}"),
                title_en: format!("Package installs scheduled cron job: /{norm_path}"),
                explanation_tr: "Paket sistemde periyodik olarak çalışacak bir cron görevi ekliyor.".to_string(),
                explanation_en: "Package installs a system cron job that executes periodically.".to_string(),
                file: Some(format!("/{norm_path}")),
                line: None,
                snippet: None,
                points: 18,
            });
        }

        // 3. SUID / SGID bits inside package archive (exempt standard 0o4755 Chromium/Electron chrome-sandbox)
        let is_legit_chrome_sandbox = (norm_path.eq_ignore_ascii_case("chrome-sandbox")
            || norm_path.to_ascii_lowercase().ends_with("/chrome-sandbox"))
            && (mode & 0o7777) == 0o4755;
        if ((mode & 0o4000) != 0 || (mode & 0o2000) != 0) && !is_legit_chrome_sandbox {
            findings.push(Finding {
                rule_id: "AS504".to_string(),
                severity: Severity::High,
                category: Category::ArchiveArtifact,
                title_tr: format!(
                    "Paket içinde SUID/SGID yetkili dosya: /{norm_path} (mode {:o})",
                    mode
                ),
                title_en: format!(
                    "SUID/SGID binary inside package: /{norm_path} (mode {:o})",
                    mode
                ),
                explanation_tr: "Bu dosya kurulduğunda root veya yükseltilmiş grup yetkisiyle çalışacaktır. Uygulama için gerçekten gerekli olduğundan emin olun.".to_string(),
                explanation_en: "File carries SUID/SGID privilege bits and will run with elevated privileges.".to_string(),
                file: Some(format!("/{norm_path}")),
                line: None,
                snippet: None,
                points: 30,
            });
        }

        // 4. Scan executable ELF binaries, scripts, desktop entries, systemd units, PE files, and EICAR inside archive
        if entry.header().entry_type().is_file()
            && size > 0
            && size <= MAX_BINARY_SCAN_BYTES
            && total_bytes_scanned + size <= MAX_TOTAL_ARCHIVE_SCAN_BYTES
            && !is_skippable_archive_asset(&norm_path)
        {
            let mut magic = [0u8; 4];
            let n = entry.read(&mut magic).unwrap_or(0);
            if n == 0 {
                continue;
            }
            let is_elf = n >= 4 && magic == *b"\x7fELF";
            let is_pe = n >= 2 && magic[0] == b'M' && magic[1] == b'Z';
            let is_shebang = n >= 2 && magic[0] == b'#' && magic[1] == b'!';
            let is_script = is_scannable_archive_script(&norm_path) || is_shebang;
            let should_read = is_elf
                || is_pe
                || (is_script && size <= MAX_SCRIPT_SCAN_BYTES)
                || size <= 64 * 1024;
            if should_read {
                total_bytes_scanned += size;
                scanned_entries.push(format!("/{norm_path}"));
                let mut buf = Vec::with_capacity(size as usize);
                buf.extend_from_slice(&magic[..n]);
                if entry.read_to_end(&mut buf).is_ok() {
                    let is_self_bin = is_aurshield_self_binary_entry(&norm_path)
                        || norm_path == "usr/share/aurshield/rules/arch_linux_threats.yar";
                    let mut exact_sigs = Vec::new();
                    if is_self_bin {
                        let mut ignored_exfil = false;
                        inspect_archive_member_bytes(
                            &norm_path,
                            &buf,
                            false,
                            &mut self_binary_heuristic_findings,
                            &mut exact_sigs,
                            &mut ignored_exfil,
                        );
                    } else {
                        inspect_archive_member_bytes(
                            &norm_path,
                            &buf,
                            false,
                            &mut findings,
                            &mut exact_sigs,
                            &mut archive_has_exfil,
                        );
                    }
                    findings.extend(exact_sigs);
                }
            }
        }
    }

    if !confirmed_aurshield_self_pkg {
        findings.extend(self_binary_heuristic_findings);
    }

    if archive_has_exfil {
        crate::analyzer::rules::upgrade_archive_correlated_as004(&mut findings);
    }

    Ok((scanned_entries, summarize_archive_findings(findings)))
}

fn scan_elf_bytes(norm_path: &str, bytes: &[u8]) -> Vec<Finding> {
    let mut findings = Vec::new();
    let contains = |needle: &[u8]| !needle.is_empty() && memchr::memmem::find(bytes, needle).is_some();

    if contains(b"/etc/ld.so.preload") {
        findings.push(Finding {
            rule_id: "AS505".to_string(),
            severity: Severity::Critical,
            category: Category::ArchiveArtifact,
            title_tr: format!("ELF ikilisinde /etc/ld.so.preload referansı: /{norm_path}"),
            title_en: format!("ELF binary references /etc/ld.so.preload: /{norm_path}"),
            explanation_tr: "Derlenmiş ikili dosya içinde LD_PRELOAD rootkit mekanizmasına işaret eden dizge bulundu.".to_string(),
            explanation_en: "Compiled ELF binary contains references to /etc/ld.so.preload.".to_string(),
            file: Some(format!("/{norm_path}")),
            line: None,
            snippet: None,
            points: 55,
        });
    }

    if contains(b"stratum+tcp://")
        || contains(b"stratum+ssl://")
        || contains(b"xmrig")
        || contains(b"XMRig")
        || contains(b"kdevtmpfsi")
    {
        findings.push(Finding {
            rule_id: "AS506".to_string(),
            severity: Severity::Critical,
            category: Category::ArchiveArtifact,
            title_tr: format!("ELF ikilisinde kripto madenci izi: /{norm_path}"),
            title_en: format!("Cryptominer strings inside ELF binary: /{norm_path}"),
            explanation_tr: "İkili dosya içinde kripto para madenciliği (Stratum/XMRig) dizgeleri bulundu.".to_string(),
            explanation_en: "ELF binary contains cryptocurrency mining protocol/miner strings.".to_string(),
            file: Some(format!("/{norm_path}")),
            line: None,
            snippet: None,
            points: 60,
        });
    }

    if contains(b"Login Data") && contains(b"Local State") && contains(b"Google/Chrome") {
        findings.push(Finding {
            rule_id: "AS507".to_string(),
            severity: Severity::High,
            category: Category::CredentialTheft,
            title_tr: format!("ELF ikilisinde tarayıcı şifre veritabanı izleri: /{norm_path}"),
            title_en: format!("Browser credential store paths inside ELF binary: /{norm_path}"),
            explanation_tr: "İkili dosya Chrome/Chromium 'Login Data' ve 'Local State' yollarına birlikte referans veriyor; şifre hırsızı (infostealer) davranışı olabilir.".to_string(),
            explanation_en: "ELF binary references both Chrome 'Login Data' and 'Local State', a strong infostealer indicator.".to_string(),
            file: Some(format!("/{norm_path}")),
            line: None,
            snippet: None,
            points: 45,
        });
    }

    findings
}
