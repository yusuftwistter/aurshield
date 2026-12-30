pub mod archive;
pub mod clamav;
pub mod deobfuscate;
pub mod diff;
pub mod elf_deep;
pub mod pkgbuild;
pub mod proc_scan;
pub mod quarantine;
pub mod reputation;
pub mod rules;
pub mod scan_cache;
pub mod sig_db;
pub mod system_scan;
pub mod threat_intel;
pub mod yara_rules;

use crate::aur::client::{collect_scannable_files, AurClient, AurError};
use crate::model::{ScanReport, ScanTargetKind};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ScanError {
    #[error("{0}")]
    Aur(#[from] AurError),
    #[error("{0}")]
    Archive(#[from] archive::ArchiveError),
    #[error("Dosya okunamadı: {0}")]
    Io(#[from] std::io::Error),
    #[error("Tarama yapılacak PKGBUILD veya geçerli dosya bulunamadı: {0}")]
    InvalidTarget(String),
}

/// Scans an AUR package by name (fetches metadata + PKGBUILD + .install).
pub fn scan_aur_package(client: &AurClient, package_name: &str) -> Result<ScanReport, ScanError> {
    let fetched = client.fetch_package_files(package_name)?;
    let scanned_files: Vec<String> = fetched.files.keys().cloned().collect();

    let (_parsed, mut findings) = pkgbuild::analyze_package_files(&fetched.files);
    findings.extend(reputation::analyze_reputation_with_pkgbuild(
        &fetched.info,
        fetched.files.get("PKGBUILD").map(String::as_str),
    ));

    Ok(ScanReport::from_findings(
        fetched.info.name.clone(),
        ScanTargetKind::AurPackage,
        Some(fetched.info),
        scanned_files,
        findings,
    ))
}

/// Scans a local PKGBUILD file, local AUR package directory, or built `.pkg.tar.zst` archive.
pub fn scan_local_path(path: &Path) -> Result<ScanReport, ScanError> {
    if !path.exists() {
        return Err(ScanError::InvalidTarget(path.display().to_string()));
    }

    if path.is_file() {
        let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if archive::is_supported_archive_name(fname) {
            let (entries, findings) = archive::analyze_package_archive(path)?;
            return Ok(ScanReport::from_findings(
                path.display().to_string(),
                ScanTargetKind::PackageArchive,
                None,
                entries,
                findings,
            ));
        }

        // Support direct binary scanning (`aurshield scan ~/.local/bin/uv` or AppImage/PE/ELF)
        // instead of failing with an invalid UTF-8 stream error.
        let mut magic = [0u8; 4];
        let magic_len = fs::File::open(path)
            .and_then(|mut f| std::io::Read::read(&mut f, &mut magic))
            .unwrap_or(0);
        let is_binary_magic = (magic_len >= 4 && &magic[..4] == b"\x7fELF")
            || (magic_len >= 2 && &magic[..2] == b"MZ")
            || fname.to_ascii_lowercase().ends_with(".appimage");

        if is_binary_magic {
            let settings = crate::settings::AppSettings::load();
            let findings = system_scan::scan_file_for_watch(path, &settings);
            return Ok(ScanReport::from_findings(
                path.display().to_string(),
                ScanTargetKind::PackageArchive,
                None,
                vec![path.display().to_string()],
                findings,
            ));
        }

        match fs::read_to_string(path) {
            Ok(content) => {
                let mut files = BTreeMap::new();
                files.insert(fname.to_string(), content);

                let (_parsed, findings) = pkgbuild::analyze_package_files(&files);
                return Ok(ScanReport::from_findings(
                    path.display().to_string(),
                    ScanTargetKind::LocalPkgbuild,
                    None,
                    vec![fname.to_string()],
                    findings,
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                let settings = crate::settings::AppSettings::load();
                let findings = system_scan::scan_file_for_watch(path, &settings);
                return Ok(ScanReport::from_findings(
                    path.display().to_string(),
                    ScanTargetKind::PackageArchive,
                    None,
                    vec![path.display().to_string()],
                    findings,
                ));
            }
            Err(e) => return Err(ScanError::Io(e)),
        }
    }

    let files = collect_scannable_files(path)?;
    if files.is_empty() {
        return Err(ScanError::InvalidTarget(path.display().to_string()));
    }
    let scanned_files: Vec<String> = files.keys().cloned().collect();
    let (_parsed, findings) = pkgbuild::analyze_package_files(&files);

    Ok(ScanReport::from_findings(
        path.display().to_string(),
        ScanTargetKind::LocalDirectory,
        None,
        scanned_files,
        findings,
    ))
}

/// Scans an AUR package's most recent git update (HEAD~1 -> HEAD).
pub fn scan_aur_diff(client: &AurClient, package_name: &str) -> Result<ScanReport, ScanError> {
    let history = client.fetch_recent_diff(package_name)?;
    let scanned_files: Vec<String> = history.new_files.keys().cloned().collect();
    let findings = diff::analyze_update_diff(&history.old_files, &history.new_files);

    Ok(ScanReport::from_findings(
        format!(
            "{} ({}..{})",
            history.info.name,
            &history.old_commit[..7.min(history.old_commit.len())],
            &history.new_commit[..7.min(history.new_commit.len())],
        ),
        ScanTargetKind::UpdateDiff,
        Some(history.info),
        scanned_files,
        findings,
    ))
}

/// Compares two local directories or PKGBUILD files.
pub fn scan_local_diff(old_path: &Path, new_path: &Path) -> Result<ScanReport, ScanError> {
    let old_files = load_files_from_path(old_path)?;
    let new_files = load_files_from_path(new_path)?;
    let scanned_files: Vec<String> = new_files.keys().cloned().collect();
    let findings = diff::analyze_update_diff(&old_files, &new_files);

    Ok(ScanReport::from_findings(
        format!("{} -> {}", old_path.display(), new_path.display()),
        ScanTargetKind::UpdateDiff,
        None,
        scanned_files,
        findings,
    ))
}

fn load_files_from_path(path: &Path) -> Result<BTreeMap<String, String>, ScanError> {
    if path.is_file() {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("PKGBUILD")
            .to_string();
        let mut map = BTreeMap::new();
        map.insert(name, fs::read_to_string(path)?);
        Ok(map)
    } else if path.is_dir() {
        Ok(collect_scannable_files(path)?)
    } else {
        Err(ScanError::InvalidTarget(path.display().to_string()))
    }
}
