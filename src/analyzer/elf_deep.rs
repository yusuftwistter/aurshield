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

#[derive(Debug, Default)]
struct ElfStructure<'a> {
    is_elf: bool,
    e_type: u16,
    has_pt_interp: bool,
    is_pie_executable: bool,
    has_rwx_load: bool,
    has_valid_sections: bool,
    text_section: Option<&'a [u8]>,
    exported_dyn_symbols: Vec<String>,
    has_dynsym_table: bool,
}

fn read_u16(bytes: &[u8], off: usize, le: bool) -> Option<u16> {
    let s: [u8; 2] = bytes.get(off..off.checked_add(2)?)?.try_into().ok()?;
    Some(if le { u16::from_le_bytes(s) } else { u16::from_be_bytes(s) })
}

fn read_u32(bytes: &[u8], off: usize, le: bool) -> Option<u32> {
    let s: [u8; 4] = bytes.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(if le { u32::from_le_bytes(s) } else { u32::from_be_bytes(s) })
}

fn read_u64(bytes: &[u8], off: usize, le: bool) -> Option<u64> {
    let s: [u8; 8] = bytes.get(off..off.checked_add(8)?)?.try_into().ok()?;
    Some(if le { u64::from_le_bytes(s) } else { u64::from_be_bytes(s) })
}

fn read_cstr(table: &[u8], off: usize) -> Option<&str> {
    let tail = table.get(off..)?;
    let end = memchr::memchr(0, tail).unwrap_or(tail.len());
    std::str::from_utf8(&tail[..end]).ok()
}

fn dynamic_table_has_df_1_pie(bytes: &[u8], dyn_off: usize, dyn_sz: usize, is_64: bool, le: bool) -> bool {
    const DT_NULL: u64 = 0;
    const DT_FLAGS_1: u64 = 0x6fff_fffb;
    const DF_1_PIE: u64 = 0x0800_0000;

    let Some(dyn_end) = dyn_off.checked_add(dyn_sz) else {
        return false;
    };
    let Some(table) = bytes.get(dyn_off..dyn_end) else {
        return false;
    };
    let ent_size = if is_64 { 16 } else { 8 };
    let count = (table.len() / ent_size).min(512);
    for i in 0..count {
        let off = i * ent_size;
        let (tag, val) = if is_64 {
            let Some(t) = read_u64(table, off, le) else {
                break;
            };
            let Some(v) = read_u64(table, off + 8, le) else {
                break;
            };
            (t, v)
        } else {
            let Some(t) = read_u32(table, off, le) else {
                break;
            };
            let Some(v) = read_u32(table, off + 4, le) else {
                break;
            };
            (t as u64, v as u64)
        };
        if tag == DT_NULL {
            break;
        }
        if tag == DT_FLAGS_1 && (val & DF_1_PIE) != 0 {
            return true;
        }
    }
    false
}

/// Lightweight, panic-free ELF32/ELF64 parser extracting e_type, PT_INTERP, DF_1_PIE, RWX PT_LOAD,
/// `.text` section slice, and exported `.dynsym` symbols (defined symbols with st_shndx != 0).
fn parse_elf_structure(bytes: &[u8]) -> ElfStructure<'_> {
    let mut info = ElfStructure::default();
    if bytes.len() < 52 || &bytes[..4] != b"\x7fELF" {
        return info;
    }
    info.is_elf = true;
    let is_64 = bytes[4] == 2;
    let is_32 = bytes[4] == 1;
    if !is_64 && !is_32 {
        return info;
    }
    let le = bytes[5] != 2;
    info.e_type = read_u16(bytes, 16, le).unwrap_or(0);

    let (phoff, shoff, phentsize, phnum, shentsize, shnum, shstrndx) = if is_64 {
        if bytes.len() < 64 {
            return info;
        }
        (
            read_u64(bytes, 32, le).unwrap_or(0) as usize,
            read_u64(bytes, 40, le).unwrap_or(0) as usize,
            read_u16(bytes, 54, le).unwrap_or(0) as usize,
            read_u16(bytes, 56, le).unwrap_or(0) as usize,
            read_u16(bytes, 58, le).unwrap_or(0) as usize,
            read_u16(bytes, 60, le).unwrap_or(0) as usize,
            read_u16(bytes, 62, le).unwrap_or(0) as usize,
        )
    } else {
        (
            read_u32(bytes, 28, le).unwrap_or(0) as usize,
            read_u32(bytes, 32, le).unwrap_or(0) as usize,
            read_u16(bytes, 42, le).unwrap_or(0) as usize,
            read_u16(bytes, 44, le).unwrap_or(0) as usize,
            read_u16(bytes, 46, le).unwrap_or(0) as usize,
            read_u16(bytes, 48, le).unwrap_or(0) as usize,
            read_u16(bytes, 50, le).unwrap_or(0) as usize,
        )
    };

    // Parse Program Headers (PT_INTERP = 3, PT_DYNAMIC = 2, PT_LOAD = 1 with PF_W|PF_X = 3)
    if phoff > 0 && phentsize >= 32 && phnum > 0 && phnum <= 256 {
        for i in 0..phnum {
            let Some(off) = phoff.checked_add(i * phentsize) else {
                break;
            };
            let Some(p_type) = read_u32(bytes, off, le) else {
                break;
            };
            if p_type == 3 {
                info.has_pt_interp = true;
            } else if p_type == 2 {
                // PT_DYNAMIC: check DT_FLAGS_1 for DF_1_PIE (0x0800_0000) to catch static-PIE too
                let (dyn_off, dyn_sz) = if is_64 {
                    (
                        read_u64(bytes, off + 8, le).unwrap_or(0) as usize,
                        read_u64(bytes, off + 32, le).unwrap_or(0) as usize,
                    )
                } else {
                    (
                        read_u32(bytes, off + 4, le).unwrap_or(0) as usize,
                        read_u32(bytes, off + 16, le).unwrap_or(0) as usize,
                    )
                };
                if dynamic_table_has_df_1_pie(bytes, dyn_off, dyn_sz, is_64, le) {
                    info.is_pie_executable = true;
                }
            } else if p_type == 1 {
                let p_flags = if is_64 {
                    read_u32(bytes, off + 4, le).unwrap_or(0)
                } else {
                    read_u32(bytes, off + 24, le).unwrap_or(0)
                };
                // PF_X = 1, PF_W = 2 -> RWX when (p_flags & 3) == 3
                if (p_flags & 3) == 3 {
                    info.has_rwx_load = true;
                }
            }
        }
    }

    // Parse Section Headers (`.text` slice, `SHT_DYNAMIC`, & `.dynsym` exported functions)
    let min_sh = if is_64 { 64 } else { 40 };
    if shoff == 0 || shentsize < min_sh || shnum == 0 || shnum > 512 {
        return info;
    }
    let Some(table_end) = shoff.checked_add(shnum * shentsize) else {
        return info;
    };
    if table_end > bytes.len() {
        return info;
    }
    info.has_valid_sections = true;

    let read_sh = |idx: usize| -> Option<(u32, u32, usize, usize, u32, usize)> {
        if idx >= shnum {
            return None;
        }
        let off = shoff + idx * shentsize;
        let sh_name = read_u32(bytes, off, le)?;
        let sh_type = read_u32(bytes, off + 4, le)?;
        let (sh_offset, sh_size, sh_link, sh_entsize) = if is_64 {
            (
                read_u64(bytes, off + 24, le)? as usize,
                read_u64(bytes, off + 32, le)? as usize,
                read_u32(bytes, off + 40, le)?,
                read_u64(bytes, off + 56, le)? as usize,
            )
        } else {
            (
                read_u32(bytes, off + 16, le)? as usize,
                read_u32(bytes, off + 20, le)? as usize,
                read_u32(bytes, off + 24, le)?,
                read_u32(bytes, off + 36, le)? as usize,
            )
        };
        Some((sh_name, sh_type, sh_offset, sh_size, sh_link, sh_entsize))
    };

    let shstrtab: Option<&[u8]> = read_sh(shstrndx).and_then(|(_, _, off, sz, _, _)| {
        bytes.get(off..off.checked_add(sz)?)
    });

    for idx in 0..shnum {
        let Some((sh_name, sh_type, sh_offset, sh_size, sh_link, sh_entsize)) = read_sh(idx) else {
            continue;
        };
        if let Some(strtab) = shstrtab {
            if read_cstr(strtab, sh_name as usize) == Some(".text") {
                if let Some(end) = sh_offset.checked_add(sh_size) {
                    if let Some(sec) = bytes.get(sh_offset..end) {
                        info.text_section = Some(sec);
                    }
                }
            }
        }
        // SHT_DYNAMIC = 6 (fallback when PT_DYNAMIC is absent)
        if sh_type == 6 && !info.is_pie_executable {
            if dynamic_table_has_df_1_pie(bytes, sh_offset, sh_size, is_64, le) {
                info.is_pie_executable = true;
            }
        }
        // SHT_DYNSYM = 11
        if sh_type == 11 {
            let sym_size = if is_64 {
                sh_entsize.max(24)
            } else {
                sh_entsize.max(16)
            };
            let Some(sym_end) = sh_offset.checked_add(sh_size) else {
                continue;
            };
            let Some(sym_data) = bytes.get(sh_offset..sym_end) else {
                continue;
            };
            let Some((_, _, str_off, str_sz, _, _)) = read_sh(sh_link as usize) else {
                continue;
            };
            let Some(dynstr) = str_off
                .checked_add(str_sz)
                .and_then(|e| bytes.get(str_off..e))
            else {
                continue;
            };
            info.has_dynsym_table = true;
            let count = (sym_data.len() / sym_size).min(4096);
            for s_idx in 0..count {
                let s_off = s_idx * sym_size;
                let Some(st_name) = read_u32(sym_data, s_off, le) else {
                    break;
                };
                let (st_info, st_shndx) = if is_64 {
                    let Some(&sti) = sym_data.get(s_off + 4) else {
                        break;
                    };
                    let Some(shx) = read_u16(sym_data, s_off + 6, le) else {
                        break;
                    };
                    (sti, shx)
                } else {
                    let Some(&sti) = sym_data.get(s_off + 12) else {
                        break;
                    };
                    let Some(shx) = read_u16(sym_data, s_off + 14, le) else {
                        break;
                    };
                    (sti, shx)
                };
                let bind = st_info >> 4;
                // Defined/exported symbol: st_shndx != SHN_UNDEF (0) and STB_GLOBAL(1) or STB_WEAK(2)
                if st_shndx != 0 && (bind == 1 || bind == 2) {
                    if let Some(name) = read_cstr(dynstr, st_name as usize) {
                        if !name.is_empty() {
                            info.exported_dyn_symbols.push(name.to_string());
                        }
                    }
                }
            }
        }
    }

    info
}

/// Detects known legitimate self-extracting / bundled ELF formats (PyInstaller, AppImage, SquashFS)
/// whose high byte entropy comes from compressed assets rather than malware encryption.
fn detect_known_bundler(display_path: &str, bytes: &[u8]) -> Option<&'static str> {
    if display_path.to_ascii_lowercase().ends_with(".appimage")
        || (bytes.len() >= 12 && &bytes[8..11] == b"AI\x02")
    {
        return Some("AppImage");
    }
    // PyInstaller CArchive cookie: `MEI\014\013\012\013\016` (stored near EOF / overlay)
    const PYINSTALLER_MAGIC: &[u8] = b"MEI\x0c\x0b\x0a\x0b\x0e";
    let tail_start = bytes.len().saturating_sub(2 * 1024 * 1024);
    if memchr::memmem::find(&bytes[tail_start..], PYINSTALLER_MAGIC).is_some()
        || memchr::memmem::find(bytes, PYINSTALLER_MAGIC).is_some()
    {
        return Some("PyInstaller");
    }
    if bytes.len() > 64 * 1024
        && memchr::memmem::find(&bytes[32 * 1024..], b"hsqs").is_some()
        && (memchr::memmem::find(bytes, b"squashfs").is_some()
            || memchr::memmem::find(bytes, b"AppRun").is_some())
    {
        return Some("SquashFS");
    }
    None
}

fn is_known_runtime_shared_lib(display_path: &str) -> bool {
    let trimmed = display_path.trim();
    if trimmed.starts_with("/tmp/")
        || trimmed.starts_with("/var/tmp/")
        || trimmed.starts_with("/dev/shm/")
    {
        return false;
    }
    let fname = std::path::Path::new(trimmed)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    const KNOWN_PREFIXES: &[&str] = &[
        "libflutter_linux_gtk",
        "libflutter",
        "libcef",
        "libasan",
        "libubsan",
        "libtsan",
        "liblsan",
        "libjemalloc",
        "libtcmalloc",
        "libmimalloc",
        "libelectron",
        "libchromium",
        "libnode",
        "libvulkan",
        "libvk_swiftshader",
        "libglesv2",
        "libglx",
        "libegl",
        "libnvidia",
        "libcuda",
        "libgtk",
        "libwebkit",
        "libjavascriptcore",
        "libqt",
        "libllvm",
        "libclang",
        "liblldb",
        "libperfetto",
        "libjvm",
        "libpython",
        "libsqlite",
        "libcrypto",
        "libssl",
        "libcurl",
        "libnss",
        "libnspr",
        "libicu",
        "libstdc++",
        "libc.so",
        "libdl.so",
        "libpthread.so",
        "libffmpeg",
        "libv8",
        "libskia",
    ];
    if KNOWN_PREFIXES.iter().any(|p| fname.starts_with(p)) {
        return true;
    }
    // System-only preload utilities (`libfakeroot`, `libeatmydata`) only when under /usr/lib*
    (trimmed.starts_with("/usr/lib/") || trimmed.starts_with("/usr/lib32/"))
        && (fname.starts_with("libfakeroot") || fname.starts_with("libeatmydata"))
}

/// Returns `true` for legitimate Linux confinement / container / security policy daemons
/// (`snapd`, `apparmor_parser`, `flatpak`, `firejail`, `systemd`, `dockerd`, `containerd`, `podman`)
/// installed under trusted system/package paths whose binaries embed AppArmor/seccomp policy text
/// (mentioning `init_module`, `/proc/kallsyms`, `/etc/ld.so.preload`, `/dev/input/event`, `EV_KEY`).
pub fn is_legitimate_policy_daemon_binary(display_path: &str, bytes: &[u8]) -> bool {
    let trimmed = display_path.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("/tmp/")
        || trimmed.starts_with("/var/tmp/")
        || trimmed.starts_with("/dev/shm/")
        || trimmed.starts_with("/home/")
        || trimmed.starts_with("/root/")
        || !has_trusted_system_install_root(trimmed)
    {
        return false;
    }
    let fname = std::path::Path::new(trimmed)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let is_known_daemon = matches!(
        fname.as_str(),
        "snapd"
            | "snap"
            | "snap-exec"
            | "snap-confine"
            | "snap-seccomp"
            | "snap-update-ns"
            | "snap-discard-ns"
            | "snap-device-helper"
            | "apparmor_parser"
            | "aa-exec"
            | "firejail"
            | "flatpak"
            | "systemd"
            | "dockerd"
            | "containerd"
            | "podman"
    );
    if !is_known_daemon {
        return false;
    }
    // Require authentic confinement/policy strings in the binary (prevents simple filename spoofing)
    let has_policy_marker = memchr::memmem::find(bytes, b"apparmor").is_some()
        || memchr::memmem::find(bytes, b"AppArmor").is_some()
        || memchr::memmem::find(bytes, b"seccomp").is_some()
        || memchr::memmem::find(bytes, b"snap-confine").is_some()
        || memchr::memmem::find(bytes, b"snapcore").is_some()
        || memchr::memmem::find(bytes, b"flatpak").is_some()
        || memchr::memmem::find(bytes, b"systemd").is_some()
        || memchr::memmem::find(bytes, b"containerd").is_some();
    if !has_policy_marker {
        return false;
    }
    match verify_pacman_owned_and_unmodified(trimmed) {
        Some(verified) => verified,
        None => true,
    }
}

/// Returns `true` for legitimate runtimes/system tools (e.g. OpenJDK/JetBrains `libjvm.so`,
/// `snapd` policy daemon, dynamic loader `ld-linux`, sanitizers, `strace`/`gdb`) that read or
/// reference `/etc/ld.so.preload` strictly for diagnostics, AppArmor/seccomp profiles, or linking.
pub fn is_legitimate_preload_inspector(display_path: &str, bytes: &[u8]) -> bool {
    if is_legitimate_policy_daemon_binary(display_path, bytes) {
        return true;
    }
    let trimmed = display_path.trim();
    if trimmed.starts_with("/tmp/")
        || trimmed.starts_with("/var/tmp/")
        || trimmed.starts_with("/dev/shm/")
        || trimmed.starts_with("/home/")
        || trimmed.starts_with("/root/")
    {
        return false;
    }
    let fname = std::path::Path::new(trimmed)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    // OpenJDK / JetBrains Runtime `libjvm.so`: verifies JVM diagnostic markers in binary bytes
    if fname == "libjvm.so" || fname.starts_with("libjvm.so.") {
        let is_jvm = memchr::memmem::find(bytes, b"hs_err_pid").is_some()
            || memchr::memmem::find(bytes, b"Java HotSpot").is_some()
            || memchr::memmem::find(bytes, b"OpenJDK").is_some()
            || bytes.len() >= 10 * 1024 * 1024;
        if is_jvm {
            return true;
        }
    }
    has_trusted_system_install_root(trimmed)
        && (fname.starts_with("ld-linux")
            || fname.starts_with("libc.so")
            || fname.starts_with("libasan")
            || fname.starts_with("libtsan")
            || fname.starts_with("libubsan")
            || matches!(fname.as_str(), "strace" | "ltrace" | "gdb" | "systemd"))
}

/// Returns `true` for legitimate compilers, debuggers, emulators, JVM/LLVM/Android SDK tools,
/// browsers, and container/sandbox runtimes under trusted package paths that legitimately use
/// `memfd_create` + `fexecve`/`execveat` for anonymous shared memory, JIT, or sandboxed child launch.
pub fn is_legitimate_memfd_runtime(display_path: &str, bytes: &[u8]) -> bool {
    if is_legitimate_sandbox_binary(display_path)
        || is_legitimate_policy_daemon_binary(display_path, bytes)
    {
        return true;
    }
    let trimmed = display_path.trim();
    if trimmed.starts_with("/tmp/")
        || trimmed.starts_with("/var/tmp/")
        || trimmed.starts_with("/dev/shm/")
        || trimmed.starts_with("/home/")
        || trimmed.starts_with("/root/")
    {
        return false;
    }
    if !has_trusted_system_install_root(trimmed) {
        return false;
    }
    let fname = std::path::Path::new(trimmed)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    const KNOWN_RUNTIME_PREFIXES: &[&str] = &[
        "lldb",
        "gdb",
        "trace_processor",
        "trace-processor",
        "perfetto",
        "emulator",
        "qemu",
        "libjvm",
        "java",
        "clang",
        "lld",
        "llvm",
        "rustc",
        "cargo",
        "node",
        "electron",
        "chromium",
        "chrome",
        "mksdcard",
        "adb",
        "fastboot",
        "aapt",
        "d8",
        "dexdump",
        "sqlite",
        "valgrind",
        "rr",
        "python",
        "perl",
        "ruby",
        "go",
        "libclang",
        "liblldb",
        "libperfetto",
        "libcef",
        "libv8",
    ];
    if KNOWN_RUNTIME_PREFIXES.iter().any(|p| fname.starts_with(p)) {
        return true;
    }
    // Packaged SDK/IDE native helper under `/opt/` or `/usr/lib/` containing authentic LLVM/Android/Perfetto/JetBrains markers
    let has_sdk_marker = memchr::memmem::find(bytes, b"perfetto").is_some()
        || memchr::memmem::find(bytes, b"LLVM").is_some()
        || memchr::memmem::find(bytes, b"Android").is_some()
        || memchr::memmem::find(bytes, b"Chromium").is_some()
        || memchr::memmem::find(bytes, b"JetBrains").is_some()
        || memchr::memmem::find(bytes, b"OpenJDK").is_some();
    has_sdk_marker && bytes.len() >= 1024 * 1024
}

/// Verifies authentic Chromium/Electron Crashpad handler binary content via its distinctive CLI flags,
/// while strictly rejecting any binary containing code-injection write primitives (`PTRACE_POKETEXT`)
/// or rootkit/miner indicators.
fn is_authentic_crashpad_binary(bytes: &[u8]) -> bool {
    let has = |needle: &[u8]| memchr::memmem::find(bytes, needle).is_some();
    if has(b"PTRACE_POKETEXT")
        || has(b"PTRACE_POKEDATA")
        || has(b"/etc/ld.so.preload")
        || has(b"stratum+tcp://")
        || has(b"xmrig")
    {
        return false;
    }
    has(b"--monitor-self")
        && has(b"--database=")
        && (has(b"--annotation=") || has(b"--metrics-dir=") || has(b"crashpad"))
}

/// Performs deep heuristic analysis on an ELF binary or AppImage byte buffer:
/// - Packer / obfuscation detection (UPX + `.text` section Shannon entropy + PyInstaller/AppImage recognition)
/// - Fileless execution (`memfd_create` + `fexecve` / `/proc/self/fd/`)
/// - Process memory injection (`ptrace` write primitives / `process_vm_writev`)
/// - Userland / Kernel rootkit vectors (`/etc/ld.so.preload`, `init_module` / `finit_module`, `.dynsym` libc hooks)
/// - Cryptominers (`xmrig`, `stratum+tcp://`, `kdevtmpfsi`)
/// - Browser / wallet infostealers (`Login Data` + `Local State`)
/// - Embedded raw public IPv4 C2 URLs
pub fn analyze_elf_deep(display_path: &str, bytes: &[u8]) -> Vec<Finding> {
    let mut findings = Vec::new();
    let contains = |needle: &[u8]| !needle.is_empty() && memchr::memmem::find(bytes, needle).is_some();
    let elf = parse_elf_structure(bytes);

    // 1. /etc/ld.so.preload userland rootkit reference (exempt OpenJDK `libjvm.so` crash diagnostics & policy daemons)
    if contains(b"/etc/ld.so.preload") && !is_legitimate_preload_inspector(display_path, bytes) {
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

    // 2. Cryptominer binary indicators (unconditional on stratum URLs & kdevtmpfsi;
    //    require non-IDE/browser binary or mining pool/algo co-occurrence for bare miner names
    //    so multi-MB Electron/IDE/AI binaries mentioning `xmrig` in docs/rules do not false-positive).
    let strong_miner = contains(b"stratum+tcp://")
        || contains(b"stratum+ssl://")
        || contains(b"STRATUM+TCP://")
        || contains(b"kdevtmpfsi")
        || (contains(b"randomx") && contains(b"stratum"));
    let miner_name_hit = contains(b"xmrig")
        || contains(b"XMRig")
        || contains(b"XMRIG")
        || contains(b"cpuminer")
        || contains(b"lolMiner")
        || contains(b"nbminer");
    let has_mining_context = contains(b"stratum")
        || contains(b"randomx")
        || contains(b"RandomX")
        || contains(b"cryptonight")
        || contains(b"CryptoNight")
        || contains(b"donate-level")
        || contains(b"rx/0")
        || contains(b"hashrate");
    let is_packaged_large_binary =
        bytes.len() >= 4 * 1024 * 1024 && has_trusted_system_install_root(display_path);
    let is_giant_ide_or_browser_runtime = bytes.len() > 20 * 1024 * 1024
        && (contains(b"Electron")
            || contains(b"Chromium")
            || contains(b"V8 ")
            || contains(b"OpenJDK"));
    if strong_miner
        || (miner_name_hit
            && ((!is_giant_ide_or_browser_runtime && !is_packaged_large_binary)
                || has_mining_context))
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
        && !is_legitimate_memfd_runtime(display_path, bytes)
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

    // 5. Process memory injection: strictly distinguish WRITE primitives (`process_vm_writev`,
    //    `PTRACE_POKETEXT`, `PTRACE_POKEDATA`, `/proc/%d/mem`) from read-only crashdump `ptrace`.
    let has_mem_write_primitive = (contains(b"ptrace")
        && (contains(b"/proc/%d/mem") || contains(b"PTRACE_POKETEXT") || contains(b"PTRACE_POKEDATA")))
        || (contains(b"process_vm_writev") && contains(b"ptrace"));
    if has_mem_write_primitive {
        if is_legitimate_debugger_or_crash_reporter(display_path, bytes)
            || is_legitimate_policy_daemon_binary(display_path, bytes)
        {
            findings.push(Finding {
                rule_id: "ELF008".to_string(),
                severity: Severity::Info,
                category: Category::PrivilegeEscalation,
                title_tr: format!("Hata ayıklayıcı / çökme toplayıcı / güvenlik servisi ptrace kullanımı: {display_path}"),
                title_en: format!("Legitimate debugger, crash handler, or confinement daemon ptrace reference: {display_path}"),
                explanation_tr: "Bu dosya bilinen bir hata ayıklayıcı, çökme toplayıcı veya seccomp/AppArmor güvenlik servisidir (chrome_crashpad_handler / gdb / lldb-server / snapd); bellek enjeksiyonu değil bilgilendirmedir.".to_string(),
                explanation_en: "Recognized debugger, crash reporter, or confinement policy daemon referencing ptrace legitimately (informational).".to_string(),
                file: Some(display_path.to_string()),
                line: None,
                snippet: Some("Bilinen hata ayıklayıcı / crashpad / politika servisi".to_string()),
                points: 0,
            });
        } else {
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
    }

    // 6. Kernel module / kmem rootkit loading inside non-kmod, non-policy-daemon binaries
    if (contains(b"finit_module") || contains(b"init_module"))
        && (contains(b"/dev/kmem") || contains(b"/proc/kallsyms"))
        && !is_legitimate_kmod_binary(display_path)
        && !is_legitimate_policy_daemon_binary(display_path, bytes)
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

    // 7. Userland LD_PRELOAD shared-library rootkit (`ELF010`):
    //    - Must be a true shared library (`ET_DYN` WITHOUT `PT_INTERP` and WITHOUT `DF_1_PIE`).
    //    - High-signal rootkit hooks (`readdir*`, `getdents*`, `__lxstat*`, `pam_authenticate`) + `dlsym` -> CRITICAL.
    //    - Generic I/O wrappers ONLY (`open`, `open64`, `stat`, `accept`) inside a trusted package path
    //      without `/etc/ld.so.preload`/`hide_pid`/`MAGIC_GID` (e.g. bundled vendor libs like `libaha_net.so`)
    //      -> INFO review note instead of labeling a vendor package library a Critical rootkit.
    let has_so_name = display_path.to_ascii_lowercase().contains(".so");
    let is_true_shared_lib =
        elf.is_elf && elf.e_type == 3 && !elf.has_pt_interp && !elf.is_pie_executable;
    let is_known_runtime =
        is_known_runtime_shared_lib(display_path) && !contains(b"/etc/ld.so.preload");
    if is_true_shared_lib && !is_known_runtime && (contains(b"dlsym") || contains(b"__libc_dlsym")) {
        const HIGH_SIGNAL_HOOKS: &[&str] = &[
            "readdir",
            "readdir64",
            "getdents",
            "getdents64",
            "__lxstat",
            "__lxstat64",
            "__xstat",
            "pam_authenticate",
            "pam_sm_authenticate",
        ];
        const GENERIC_IO_HOOKS: &[&str] = &[
            "open",
            "openat",
            "open64",
            "openat64",
            "lstat",
            "stat",
            "accept",
        ];
        let has_preload_or_hide_marker = contains(b"/etc/ld.so.preload")
            || contains(b"hide_pid")
            || contains(b"MAGIC_GID")
            || contains(b"pam_authenticate")
            || contains(b"__lxstat");
        let reasonable_rootkit_size = bytes.len() <= 8 * 1024 * 1024;
        let in_trusted_pkg_dir = has_trusted_system_install_root(display_path.trim());

        let matched_export: Option<(bool, String)> = if elf.has_dynsym_table {
            let high_hooks: Vec<&str> = elf
                .exported_dyn_symbols
                .iter()
                .map(String::as_str)
                .filter(|sym| HIGH_SIGNAL_HOOKS.contains(sym))
                .collect();
            let generic_hooks: Vec<&str> = elf
                .exported_dyn_symbols
                .iter()
                .map(String::as_str)
                .filter(|sym| GENERIC_IO_HOOKS.contains(sym))
                .collect();
            if (!high_hooks.is_empty()
                || (!generic_hooks.is_empty() && has_preload_or_hide_marker)
                || (generic_hooks.len() >= 2 && !in_trusted_pkg_dir))
                && (reasonable_rootkit_size || contains(b"/etc/ld.so.preload"))
            {
                let mut all_hooks = high_hooks;
                all_hooks.extend(generic_hooks);
                Some((
                    true,
                    format!("dlsym + .dynsym exported hooks: {}", all_hooks.join(", ")),
                ))
            } else if generic_hooks.len() >= 2 && in_trusted_pkg_dir && reasonable_rootkit_size {
                Some((
                    false,
                    format!(
                        "dlsym + generic I/O exports (packaged vendor lib): {}",
                        generic_hooks.join(", ")
                    ),
                ))
            } else {
                None
            }
        } else {
            // Stripped/minimal ELF without `.dynsym`: require `.so` name + strict rootkit marker combo
            if has_so_name
                && bytes.len() <= 4 * 1024 * 1024
                && (contains(b"readdir64") || contains(b"readdir") || contains(b"pam_authenticate"))
                && has_preload_or_hide_marker
            {
                Some((true, "dlsym + readdir/PAM rootkit indicators".to_string()))
            } else {
                None
            }
        };

        if let Some((is_critical, evidence)) = matched_export {
            if is_critical {
                findings.push(Finding {
                    rule_id: "ELF010".to_string(),
                    severity: Severity::Critical,
                    category: Category::PrivilegeEscalation,
                    title_tr: format!("LD_PRELOAD kullanıcı-alanı rootkit kütüphanesi şüphesi: {display_path}"),
                    title_en: format!("Suspected LD_PRELOAD userland rootkit shared library: {display_path}"),
                    explanation_tr: "Paylaşılan kütüphane dlsym ile birlikte kritik libc/PAM sembollerini (.dynsym) dışa aktararak dosya/süreç gizleme veya parola yakalama belirtisi gösteriyor.".to_string(),
                    explanation_en: "Shared object exports hooked libc/PAM symbols in .dynsym alongside dlsym, a classic Linux LD_PRELOAD userland rootkit pattern.".to_string(),
                    file: Some(display_path.to_string()),
                    line: None,
                    snippet: Some(evidence),
                    points: 65,
                });
            } else {
                findings.push(Finding {
                    rule_id: "ELF010".to_string(),
                    severity: Severity::Info,
                    category: Category::PrivilegeEscalation,
                    title_tr: format!("Paket içi paylaşılan kütüphane I/O sembolü dışa aktarıyor (inceleme notu): {display_path}"),
                    title_en: format!("Packaged shared library exports generic I/O wrappers alongside dlsym (review note): {display_path}"),
                    explanation_tr: "Kurulu paket içindeki paylaşılan kütüphane yalnızca genel I/O sarmalayıcıları (open/stat/accept) ve dlsym içeriyor; dosya/süreç gizleme (readdir/getdents) veya /etc/ld.so.preload izi bulunmadığından bilgilendirme olarak listelendi.".to_string(),
                    explanation_en: "Packaged shared library exports generic I/O wrappers with dlsym without directory/process hiding hooks or /etc/ld.so.preload references (informational review note).".to_string(),
                    file: Some(display_path.to_string()),
                    line: None,
                    snippet: Some(evidence),
                    points: 0,
                });
            }
        }
    }

    // 8. UPX Packer & Section-aware High Shannon Entropy (`ELF005` / `ELF006`)
    let is_upx = contains(b"UPX!") && (contains(b"UPX0") || contains(b"UPX1"));
    let sample_len = bytes.len().min(2 * 1024 * 1024);
    let whole_entropy = shannon_entropy(&bytes[..sample_len]);
    let (measured_entropy, entropy_scope) = match elf.text_section {
        Some(sec) if sec.len() >= 4096 => (
            shannon_entropy(&sec[..sec.len().min(2 * 1024 * 1024)]),
            ".text bölümü",
        ),
        _ => (whole_entropy, "tüm dosya"),
    };

    if is_upx && whole_entropy >= 7.1 {
        findings.push(Finding {
            rule_id: "ELF005".to_string(),
            severity: Severity::Medium,
            category: Category::Obfuscation,
            title_tr: format!(
                "UPX ile sıkıştırılmış / gizlenmiş ikili dosya (Entropi: {:.2}): {display_path}",
                whole_entropy
            ),
            title_en: format!(
                "UPX-packed / obfuscated ELF binary (Entropy: {:.2}): {display_path}",
                whole_entropy
            ),
            explanation_tr: "Dosya UPX ile sıkıştırılmış ve çok yüksek entropiye sahip. Zararlı yazılımlar antivirüs analizinden kaçmak için sıklıkla UPX paketleyici kullanır; resmi kaynak doğrulanmalıdır.".to_string(),
            explanation_en: "Binary is UPX-packed with high entropy, commonly used by Linux malware to evade static inspection.".to_string(),
            file: Some(display_path.to_string()),
            line: None,
            snippet: Some(format!("UPX packed · Shannon entropy = {whole_entropy:.2} / 8.00")),
            points: 22,
        });
    } else if bytes.len() >= 16 * 1024 {
        if let Some(bundler) = detect_known_bundler(display_path, bytes) {
            // Known bundler (PyInstaller / AppImage / SquashFS): only warn if `.text` itself is encrypted + RWX
            let text_encrypted = elf.text_section.is_some() && measured_entropy >= 7.65;
            if text_encrypted && elf.has_rwx_load {
                findings.push(Finding {
                    rule_id: "ELF006".to_string(),
                    severity: Severity::High,
                    category: Category::Obfuscation,
                    title_tr: format!(
                        "RWX segmentli şifreli .text bölümü ({bundler}, {:.2}/8.0): {display_path}",
                        measured_entropy
                    ),
                    title_en: format!(
                        "Encrypted .text section with RWX PT_LOAD ({bundler}, {:.2}/8.0): {display_path}",
                        measured_entropy
                    ),
                    explanation_tr: "Paketli ikilinin yürütülebilir .text bölümü olağan dışı yüksek entropiye ve hem yazılabilir hem çalıştırılabilir (RWX) bellek segmentine sahip.".to_string(),
                    explanation_en: "Bundled binary exhibits encrypted .text entropy paired with a writable+executable (RWX) PT_LOAD segment.".to_string(),
                    file: Some(display_path.to_string()),
                    line: None,
                    snippet: Some(format!("{bundler} · .text entropy = {measured_entropy:.2}/8.00 · RWX PT_LOAD")),
                    points: 35,
                });
            } else if bundler == "PyInstaller" && whole_entropy >= 7.65 {
                findings.push(Finding {
                    rule_id: "ELF006".to_string(),
                    severity: Severity::Info,
                    category: Category::Obfuscation,
                    title_tr: format!(
                        "{bundler} paketli Python/uygulama ikilisi (Entropi: {:.2}/8.0)",
                        whole_entropy
                    ),
                    title_en: format!(
                        "{bundler}-bundled executable (Entropy: {:.2}/8.0)",
                        whole_entropy
                    ),
                    explanation_tr: "Yüksek dosya entropisi gömülü sıkıştırılmış PyInstaller arşivinden kaynaklanıyor (bilinen paketleyici; şifreli zararlı değildir).".to_string(),
                    explanation_en: "High file entropy is caused by the embedded compressed PyInstaller payload (informational, not encrypted malware).".to_string(),
                    file: Some(display_path.to_string()),
                    line: None,
                    snippet: Some(format!("{bundler} overlay · .text = {measured_entropy:.2}/8.00")),
                    points: 0,
                });
            }
        } else {
            let threshold = if elf.text_section.is_some() { 7.55 } else { 7.65 };
            if measured_entropy >= threshold && (elf.has_rwx_load || !elf.has_valid_sections || measured_entropy >= 7.75) {
                let sev = if elf.has_rwx_load {
                    Severity::High
                } else {
                    Severity::Medium
                };
                findings.push(Finding {
                    rule_id: "ELF006".to_string(),
                    severity: sev,
                    category: Category::Obfuscation,
                    title_tr: format!(
                        "Olağan dışı yüksek entropili / şifreli ELF ikilisi ({entropy_scope}: {:.2}/8.0): {display_path}",
                        measured_entropy
                    ),
                    title_en: format!(
                        "Unusually high-entropy / encrypted ELF binary ({:.2}/8.0): {display_path}",
                        measured_entropy
                    ),
                    explanation_tr: "Çalıştırılabilir dosya yürütülebilir kod bölümünde neredeyse tamamen rastgele/şifreli veriden oluşuyor; bilinmeyen bir packer/crypter barındırıyor olabilir.".to_string(),
                    explanation_en: "Executable exhibits extreme entropy in its code section consistent with a custom packer or encrypted payload.".to_string(),
                    file: Some(display_path.to_string()),
                    line: None,
                    snippet: Some(format!(
                        "Shannon entropy ({entropy_scope}) = {measured_entropy:.2} / 8.00{}",
                        if elf.has_rwx_load { " · RWX PT_LOAD" } else { "" }
                    )),
                    points: if elf.has_rwx_load { 32 } else { 20 },
                });
            }
        }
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

fn has_trusted_system_install_root(path: &str) -> bool {
    if path.contains("..") {
        return false;
    }
    const TRUSTED_ROOTS: &[&str] = &[
        "/usr/bin/",
        "/usr/lib/",
        "/usr/lib32/",
        "/usr/libexec/",
        "/usr/share/",
        "/opt/",
    ];
    TRUSTED_ROOTS.iter().any(|r| path.starts_with(r))
}

/// Verifies on Arch Linux that an existing on-disk file is owned by a pacman package AND
/// has not suffered a content/size integrity mismatch (MD5/SHA256/Size/Type mismatch — ignoring
/// benign mtime/permissions/UID/GID repackaging noise).
/// When `pacman` is not installed (e.g. non-Arch test hosts) or the path is synthetic, returns `None`.
fn verify_pacman_owned_and_unmodified(path: &str) -> Option<bool> {
    if !std::path::Path::new(path).is_file() {
        return None;
    }
    let owner_out = std::process::Command::new("pacman")
        .args(["-Qoq", path])
        .output()
        .ok()?;
    if !owner_out.status.success() {
        // pacman IS installed, and this file is NOT owned by any package (spoof/drop!)
        return Some(false);
    }
    let pkg = String::from_utf8_lossy(&owner_out.stdout)
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    if pkg.is_empty() {
        return Some(false);
    }
    // Verify package mtree content/size integrity for this specific file
    if let Ok(chk) = std::process::Command::new("pacman")
        .args(["-Qkk", &pkg])
        .output()
    {
        if !chk.status.success() {
            let combined = format!(
                "{}\n{}",
                String::from_utf8_lossy(&chk.stdout),
                String::from_utf8_lossy(&chk.stderr)
            );
            // Reject ONLY real content/size tampering (SHA256/MD5/Size/Type mismatch), NOT mtime/permissions
            if combined.lines().any(|l| {
                let ll = l.to_ascii_lowercase();
                l.contains(path)
                    && (ll.contains("sha256")
                        || ll.contains("md5")
                        || ll.contains("size mismatch")
                        || ll.contains("boyut uyuşmuyor")
                        || ll.contains("type mismatch"))
            }) {
                return Some(false);
            }
        }
    }
    Some(true)
}

fn is_legitimate_debugger_or_crash_reporter(display_path: &str, bytes: &[u8]) -> bool {
    let trimmed = display_path.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("/tmp/")
        || trimmed.starts_with("/var/tmp/")
        || trimmed.starts_with("/dev/shm/")
    {
        return false;
    }

    let raw_name = std::path::Path::new(trimmed)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    // Authentic Chromium/Electron Crashpad binary verified by binary content flags
    // (`--monitor-self` + `--database=` + no PTRACE_POKETEXT/rootkit markers) — works cleanly
    // for AppImages, /opt/balenaEtcher, and local Electron bundles while rejecting spoofed binaries.
    if (raw_name == "chrome_crashpad_handler"
        || raw_name == "crashpad_handler"
        || raw_name.ends_with("crashpad_handler"))
        && is_authentic_crashpad_binary(bytes)
    {
        return true;
    }

    if trimmed.starts_with("/home/") || trimmed.starts_with("/root/") {
        return false;
    }

    // Archive member (`outer :: /inner`): only allow Chromium/Electron crashpad inside packaged `opt/` or `usr/lib/` layout
    if let Some((_outer, inner)) = trimmed.split_once(" :: ") {
        let norm_inner = inner.trim_start_matches('/');
        let in_pkg_layout = norm_inner.starts_with("opt/")
            || norm_inner.starts_with("usr/lib/")
            || norm_inner.starts_with("usr/lib32/")
            || norm_inner.starts_with("usr/share/");
        if !in_pkg_layout || norm_inner.contains("..") {
            return false;
        }
        let lower_name = std::path::Path::new(norm_inner)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        return lower_name == "chrome_crashpad_handler"
            || lower_name == "crashpad_handler"
            || lower_name.ends_with("crashpad_handler");
    }

    // Standalone file on disk MUST reside under a trusted system/package install root (`/usr/bin`, `/usr/lib`, `/usr/share`, `/opt`)
    if !has_trusted_system_install_root(trimmed) {
        return false;
    }

    let is_known_name = if is_legitimate_sandbox_binary(trimmed) {
        true
    } else {
        matches!(
            raw_name.as_str(),
            "gdb"
                | "gdbserver"
                | "lldb"
                | "lldb-server"
                | "strace"
                | "ltrace"
                | "valgrind"
                | "rr"
                | "perf"
                | "dlv"
                | "delve"
                | "chrome_crashpad_handler"
                | "crashpad_handler"
                | "minidump-2-core"
                | "breakpad"
        ) || raw_name.ends_with("crashpad_handler")
            || raw_name.starts_with("lldb-server")
            || raw_name.starts_with("gdbserver")
    };

    if !is_known_name {
        return false;
    }

    // If file exists on an Arch host, require verified pacman ownership + intact content hash
    match verify_pacman_owned_and_unmodified(trimmed) {
        Some(verified) => verified,
        None => true, // Non-Arch host or in-memory test path already restricted to trusted system root
    }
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
