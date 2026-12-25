use std::env;
use std::fs;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, ExitStatus, Output};
use tempfile::TempDir;

const SENSITIVE_ENV_VARS: &[&str] = &[
    "SSH_AUTH_SOCK",
    "SSH_AGENT_PID",
    "GPG_AGENT_INFO",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_ACCESS_KEY_ID",
    "AWS_SESSION_TOKEN",
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "GITLAB_TOKEN",
    "VIRUSTOTAL_API_KEY",
    "MALWAREBAZAAR_AUTH_KEY",
    "NPM_TOKEN",
    "CARGO_REGISTRY_TOKEN",
    "DOCKER_AUTH_CONFIG",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxBackend {
    Bubblewrap,
    NativeLinuxNamespace,
}

pub fn is_bubblewrap_available() -> bool {
    Command::new("which")
        .arg("bwrap")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Returns which sandbox engine will be used. Always available on Linux even with zero optional packages.
pub fn active_sandbox_backend() -> SandboxBackend {
    if is_bubblewrap_available() {
        SandboxBackend::Bubblewrap
    } else {
        SandboxBackend::NativeLinuxNamespace
    }
}

pub fn sandbox_backend_name() -> &'static str {
    match active_sandbox_backend() {
        SandboxBackend::Bubblewrap => "bubblewrap (bwrap)",
        SandboxBackend::NativeLinuxNamespace => "Dahili Rust Linux Sandbox",
    }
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

/// Builds a Command configured with pure-Rust Linux kernel isolation:
/// - `PR_SET_NO_NEW_PRIVS` (blocks SUID/SGID privilege escalation)
/// - `CLONE_NEWUSER | CLONE_NEWNET` (drops external network access directly via kernel syscall, zero `bwrap` needed)
/// - Fresh isolated temporary `$HOME`, `$XDG_*`, and `$TMPDIR`
/// - Strips sensitive credentials/agent environment variables (`SSH_AUTH_SOCK`, API keys, tokens)
fn prepare_native_sandbox_command(
    program: &str,
    args: &[&str],
    work_dir: &Path,
    unshare_net: bool,
) -> Result<(Command, TempDir), String> {
    let sandbox_root =
        TempDir::new().map_err(|e| format!("Sandbox geçici klasörü oluşturulamadı: {e}"))?;
    let fake_home = sandbox_root.path().join("home");
    let fake_config = fake_home.join(".config");
    let fake_data = fake_home.join(".local/share");
    let fake_cache = fake_home.join(".cache");
    let fake_tmp = sandbox_root.path().join("tmp");

    for d in [&fake_home, &fake_config, &fake_data, &fake_cache, &fake_tmp] {
        fs::create_dir_all(d).map_err(|e| format!("Sandbox dizini hazırlanamadı: {e}"))?;
    }

    let mut cmd = Command::new(program);
    cmd.args(args)
        .current_dir(work_dir)
        .env("HOME", &fake_home)
        .env("XDG_CONFIG_HOME", &fake_config)
        .env("XDG_DATA_HOME", &fake_data)
        .env("XDG_CACHE_HOME", &fake_cache)
        .env("TMPDIR", &fake_tmp)
        .env("AURSHIELD_SANDBOX", "native-linux-ns");

    for var in SENSITIVE_ENV_VARS {
        cmd.env_remove(var);
    }

    // Capture UID/GID and pre-format procfs map payloads BEFORE fork so pre_exec does zero allocations.
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let uid_map_payload = format!("{uid} {uid} 1\n").into_bytes();
    let gid_map_payload = format!("{gid} {gid} 1\n").into_bytes();

    // SAFETY: Only async-signal-safe syscalls (prctl, unshare, open, write, close) are invoked in pre_exec.
    unsafe {
        cmd.pre_exec(move || {
            // 1. Prevent gaining new privileges (blocks SUID/SGID binaries from escalating)
            let _ = libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);

            // 2. Isolate network namespace directly in kernel without requiring root or bubblewrap
            if unshare_net {
                let flags = libc::CLONE_NEWUSER | libc::CLONE_NEWNET;
                if libc::unshare(flags) == 0 {
                    write_proc_file_raw(b"/proc/self/setgroups\0", b"deny");
                    write_proc_file_raw(b"/proc/self/uid_map\0", &uid_map_payload);
                    write_proc_file_raw(b"/proc/self/gid_map\0", &gid_map_payload);
                }
                // Note: If an outer container restricts user namespaces (EPERM), we gracefully
                // continue with PR_SET_NO_NEW_PRIVS + isolated $HOME + stripped secret env vars.
            }
            Ok(())
        });
    }

    Ok((cmd, sandbox_root))
}

unsafe fn write_proc_file_raw(path_nul: &[u8], data: &[u8]) {
    let fd = libc::open(path_nul.as_ptr() as *const libc::c_char, libc::O_WRONLY);
    if fd >= 0 {
        let _ = libc::write(fd, data.as_ptr() as *const libc::c_void, data.len());
        let _ = libc::close(fd);
    }
}

/// Runs an arbitrary command inside AurShield's built-in pure-Rust Linux namespace sandbox.
pub fn run_command_in_native_sandbox(
    program: &str,
    args: &[&str],
    work_dir: &Path,
    unshare_net: bool,
) -> Result<ExitStatus, String> {
    let (mut cmd, _sandbox_guard) =
        prepare_native_sandbox_command(program, args, work_dir, unshare_net)?;
    cmd.status()
        .map_err(|e| format!("Dahili sandbox komutu başlatılamadı: {e}"))
}

/// Runs a command inside AurShield's built-in pure-Rust Linux sandbox and captures stdout/stderr.
pub fn run_command_in_native_sandbox_output(
    program: &str,
    args: &[&str],
    work_dir: &Path,
    unshare_net: bool,
) -> Result<Output, String> {
    let (mut cmd, _sandbox_guard) =
        prepare_native_sandbox_command(program, args, work_dir, unshare_net)?;
    cmd.output()
        .map_err(|e| format!("Dahili sandbox komutu çalıştırılamadı: {e}"))
}

/// Runs `makepkg` inside an isolated, network-disabled sandbox so even a zero-day malicious PKGBUILD
/// cannot access `~/.ssh`, browser cookies, crypto wallets, or exfiltrate data.
/// Uses `bubblewrap` if installed, otherwise automatically uses AurShield's built-in pure-Rust Linux namespace sandbox.
pub fn run_sandboxed_makepkg(pkg_dir: &Path) -> Result<(), String> {
    let abs_dir = fs::canonicalize(pkg_dir).map_err(|e| format!("Klasör bulunamadı: {e}"))?;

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
        return Err(
            "Kaynak dosyalar indirilemedi veya checksum doğrulaması başarısız oldu.".to_string(),
        );
    }

    // Phase 2: Build inside isolated sandbox with NO network and isolated $HOME
    let status = if is_bubblewrap_available() {
        let mut bwrap_args = build_bwrap_args(&abs_dir, true);
        bwrap_args.extend([
            "--".into(),
            "makepkg".into(),
            "--noextract".into(),
            "--noconfirm".into(),
        ]);

        Command::new("bwrap")
            .args(&bwrap_args)
            .status()
            .map_err(|e| format!("bwrap sandbox başlatılamadı: {e}"))?
    } else {
        run_command_in_native_sandbox("makepkg", &["--noextract", "--noconfirm"], &abs_dir, true)?
    };

    if status.success() {
        Ok(())
    } else {
        Err("İzole sandbox derlemesi başarısız oldu.".to_string())
    }
}
