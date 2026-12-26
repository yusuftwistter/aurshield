use crate::analyzer::rules::scan_script_content;
use crate::model::{Category, Finding, Severity};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use tar::Archive;
use thiserror::Error;

const MAX_BINARY_SCAN_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB cap per binary
const MAX_TOTAL_ARCHIVE_ELF_BYTES: u64 = 32 * 1024 * 1024; // 32 MiB decompressed ELF budget per archive during sweeps

#[derive(Debug, Error)]
pub enum ArchiveError {
    #[error("Paket arşivi açılamadı: {0}")]
    Io(#[from] std::io::Error),
    #[error("Desteklenmeyen paket arşivi biçimi: {0}")]
    UnsupportedFormat(String),
}

/// Inspects a built Arch `.pkg.tar.zst` or `.pkg.tar` archive (full single-package scan).
pub fn analyze_package_archive(path: &Path) -> Result<(Vec<String>, Vec<Finding>), ArchiveError> {
    let never_cancel = AtomicBool::new(false);
    analyze_package_archive_internal(path, &never_cancel, false, true)
}

/// Fast sweep variant for multi-file antivirus walks: checks `cancel_flag` on every tar entry,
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

    let file = File::open(path)?;

    let (entries, mut findings) =
        if filename.ends_with(".pkg.tar.zst") || filename.ends_with(".tar.zst") {
            let decoder = zstd::stream::read::Decoder::new(file)?;
            scan_tar_archive(Archive::new(decoder), cancel_flag)?
        } else if filename.ends_with(".pkg.tar") || filename.ends_with(".tar") {
            scan_tar_archive(Archive::new(file), cancel_flag)?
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

fn scan_tar_archive<R: Read>(
    mut archive: Archive<R>,
    cancel_flag: &AtomicBool,
) -> Result<(Vec<String>, Vec<Finding>), ArchiveError> {
    let mut findings = Vec::new();
    let mut self_binary_heuristic_findings = Vec::new();
    let mut scanned_entries = Vec::new();
    let mut confirmed_aurshield_self_pkg = false;
    let mut total_elf_bytes_scanned: u64 = 0;

    for entry_res in archive.entries()? {
        if cancel_flag.load(Ordering::Relaxed) {
            break;
        }
        let mut entry = entry_res?;
        let path_cow = entry.path()?.to_string_lossy().to_string();
        let norm_path = path_cow.trim_start_matches("./").trim_start_matches('/').to_string();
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
            findings.extend(scan_script_content(".INSTALL", &script, true));
            findings.extend(crate::analyzer::sig_db::check_text_iocs_local(
                ".INSTALL", &script,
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
                title_tr: format!("Paket içinde SUID/SGID yetkili dosya: /{norm_path} (mode {:o})", mode),
                title_en: format!("SUID/SGID binary inside package: /{norm_path} (mode {:o})", mode),
                explanation_tr: "Bu dosya kurulduğunda root veya yükseltilmiş grup yetkisiyle çalışacaktır. Uygulama için gerçekten gerekli olduğundan emin olun.".to_string(),
                explanation_en: "File carries SUID/SGID privilege bits and will run with elevated privileges.".to_string(),
                file: Some(format!("/{norm_path}")),
                line: None,
                snippet: None,
                points: 30,
            });
        }

        // 4. Scan executable ELF binaries for high-signal malicious strings & local signatures
        if entry.header().entry_type().is_file()
            && size >= 64
            && size <= MAX_BINARY_SCAN_BYTES
            && total_elf_bytes_scanned + size <= MAX_TOTAL_ARCHIVE_ELF_BYTES
        {
            let mut magic = [0u8; 4];
            if entry.read_exact(&mut magic).is_ok() && magic == *b"\x7fELF" {
                total_elf_bytes_scanned += size;
                scanned_entries.push(format!("/{norm_path}"));
                let mut buf = Vec::with_capacity(size as usize);
                buf.extend_from_slice(&magic);
                if entry.read_to_end(&mut buf).is_ok() {
                    let elf_label = format!("/{norm_path}");
                    let elf_sha = crate::analyzer::threat_intel::sha256_bytes(&buf);
                    if let Some(hit) =
                        crate::analyzer::sig_db::check_file_hash_local(&elf_label, &elf_sha)
                    {
                        findings.push(hit);
                    }
                    // AurShield's own compiled binaries embed YARA/rootkit/miner detection literals in .rodata;
                    // defer heuristic findings on self-binary paths and drop them only if .PKGINFO verifies AurShield.
                    let target_vec = if is_aurshield_self_binary_entry(&norm_path) {
                        &mut self_binary_heuristic_findings
                    } else {
                        &mut findings
                    };
                    target_vec.extend(scan_elf_bytes(&norm_path, &buf));
                    for f in crate::analyzer::elf_deep::analyze_elf_deep(&elf_label, &buf) {
                        // Avoid duplicate reports with AS505/AS506/AS507
                        if !matches!(f.rule_id.as_str(), "ELF001" | "ELF002" | "ELF003") {
                            target_vec.push(f);
                        }
                    }
                    target_vec.extend(crate::analyzer::yara_rules::scan_bytes_with_yara(
                        &elf_label, &buf,
                    ));
                }
            }
        }
    }

    if !confirmed_aurshield_self_pkg {
        findings.extend(self_binary_heuristic_findings);
    }

    Ok((scanned_entries, findings))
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

    if contains(b"stratum+tcp://") || contains(b"xmrig") {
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

    // Infostealer heuristic: browser credential DB + master key file referenced together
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
