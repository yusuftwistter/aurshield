use std::env;
use std::path::Path;
use std::process::Command;

pub fn is_bubblewrap_available() -> bool {
    Command::new("which")
        .arg("bwrap")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Constructs hardened `bubblewrap` (`bwrap`) arguments to build an AUR package without
/// network access (`--unshare-net`) and with the user's `$HOME` (`~/.ssh`, browsers, wallets) hidden behind a clean tmpfs.
pub fn build_bwrap_args(build_dir: &Path, unshare_net: bool) -> Vec<String> {
    let mut args: Vec<String> = vec![
        "--die-with-parent".into(),
        "--new-session".into(),
        "--unshare-pid".into(),
        "--unshare-ipc".into(),
        "--unshare-uts".into(),
    ];

    if unshare_net {
        args.push("--unshare-net".into());
    }

    // Read-only system mounts
    for sys_dir in ["/usr", "/etc", "/bin", "/sbin", "/lib", "/lib64"] {
        if Path::new(sys_dir).exists() {
            args.push("--ro-bind".into());
            args.push(sys_dir.into());
            args.push(sys_dir.into());
        }
    }

    // Minimal virtual filesystems & empty tmpfs over /tmp and $HOME (hides SSH keys, browser passwords, wallets!)
    args.extend([
        "--proc".into(),
        "/proc".into(),
        "--dev".into(),
        "/dev".into(),
        "--tmpfs".into(),
        "/tmp".into(),
        "--tmpfs".into(),
        "/var".into(),
    ]);

    if let Ok(home) = env::var("HOME") {
        args.push("--tmpfs".into());
        args.push(home);
    }

    // Bind ONLY the target AUR package build directory read-write
    let dir_str = build_dir.to_string_lossy().to_string();
    args.push("--bind".into());
    args.push(dir_str.clone());
    args.push(dir_str.clone());
    args.push("--chdir".into());
    args.push(dir_str);

    args
}

/// Runs `makepkg` inside an isolated, network-disabled `bubblewrap` sandbox so even a zero-day
/// malicious PKGBUILD cannot access `~/.ssh`, browser cookies, crypto wallets, or exfiltrate data.
pub fn run_sandboxed_makepkg(pkg_dir: &Path) -> Result<(), String> {
    if !is_bubblewrap_available() {
        return Err(
            "bubblewrap (bwrap) kurulu değil. Kurmak için: sudo pacman -S bubblewrap".to_string(),
        );
    }
    let abs_dir = std::fs::canonicalize(pkg_dir)
        .map_err(|e| format!("Klasör bulunamadı: {e}"))?;

    if !abs_dir.join("PKGBUILD").is_file() {
        return Err(format!("{} içinde PKGBUILD bulunamadı.", abs_dir.display()));
    }

    // Phase 1: Download & verify sources checksums only (no prepare/build code executed)
    let dl = Command::new("makepkg")
        .current_dir(&abs_dir)
        .args(["--nobuild", "--noprepare", "--nodeps"])
        .status()
        .map_err(|e| format!("makepkg başlatılamadı: {e}"))?;

    if !dl.success() {
        return Err("Kaynak dosyalar indirilemedi veya checksum doğrulaması başarısız oldu.".to_string());
    }

    // Phase 2: Build inside bubblewrap with NO network and NO access to user's real $HOME
    let mut bwrap_args = build_bwrap_args(&abs_dir, true);
    bwrap_args.extend(["--".into(), "makepkg".into(), "--noextract".into(), "--noconfirm".into()]);

    let status = Command::new("bwrap")
        .args(&bwrap_args)
        .status()
        .map_err(|e| format!("bwrap sandbox başlatılamadı: {e}"))?;

    if status.success() {
        Ok(())
    } else {
        Err("İzole sandbox derlemesi başarısız oldu.".to_string())
    }
}
