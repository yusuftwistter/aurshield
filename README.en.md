<div align="center">

<img src="gui/src-tauri/icons/icon.png" alt="AurShield Logo" width="88" height="88" />

# AurShield

**Antivirus, AUR Supply-Chain Scanner & Install Shield for Arch Linux and All Arch-Based Distros**

[![Rust](https://img.shields.io/badge/Rust-2021-orange?logo=rust)](https://www.rust-lang.org/)
[![Tauri v2](https://img.shields.io/badge/Tauri-v2-24C8DB?logo=tauri)](https://v2.tauri.app/)
[![Arch Linux & Derivatives](https://img.shields.io/badge/Arch%20Linux%20%26%20Derivatives-Native-1793D1?logo=archlinux)](https://archlinux.org/)
[![Status: Beta](https://img.shields.io/badge/Status-Beta-f59e0b.svg)](https://github.com/yusuftwistter/aurshield/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](LICENSE)

**[🇹🇷 Türkçe](README.md) · [🇬🇧 English](README.en.md)**

</div>

---

> [!WARNING]
> **Beta Status (`v0.3.4`):** AurShield is currently in active **Beta**. All automated security tests (68/68) and native Arch Linux package builds pass, but edge cases or heuristic false positives may still appear across diverse Arch desktop environments and setups.
>
> * AurShield **never deletes or quarantines files automatically** without your explicit confirmation, and critical system paths (`/usr`, `/etc`, `/lib`, `/boot`, `/var/lib/pacman`) are locked.
> * Please report bugs, false positives, or suggestions via [GitHub Issues](https://github.com/yusuftwistter/aurshield/issues).

## Why AurShield?

On **Arch Linux** and all Arch-based (`pacman` / AUR) distributions, the primary real-world threat is not traditional Windows executables — it is **AUR and third-party supply-chain attacks**: malicious `PKGBUILD` and `.install` scripts, obfuscated `base64`/`curl | sh` payloads, hijacked package updates that swap download domains, lookalike typosquatting packages, unverified `-bin` archives, unsandboxed `.AppImage` files, and Linux persistence backdoors.

**AurShield** is a fast **Rust + Tauri v2** antivirus and AUR security shield with a 100% offline frontend, designed for the entire Arch Linux ecosystem so everyday users don't have to audit raw shell scripts before installing or updating apps.

---

## Screenshots

### Overview & Protected Community App Stores
![AurShield Overview](docs/screenshots/overview.png)

<table>
  <tr>
    <td width="50%">
      <strong>Antivirus Scanner (5 Modes + 1-Click Quarantine &amp; Manual Delete)</strong><br />
      <img src="docs/screenshots/antivirus.png" alt="Antivirus Scanner" />
    </td>
    <td width="50%">
      <strong>AUR Safety Check — Clean App (100 Trust Score)</strong><br />
      <img src="docs/screenshots/aur-safe.png" alt="Safe AUR App" />
    </td>
  </tr>
  <tr>
    <td width="50%">
      <strong>AUR Safety Check — Malicious App Blocked</strong><br />
      <img src="docs/screenshots/aur-danger.png" alt="Dangerous AUR App" />
    </td>
    <td width="50%">
      <strong>Update Shield — Domain Hijack &amp; Git Diff Detection</strong><br />
      <img src="docs/screenshots/updates.png" alt="Update Shield" />
    </td>
  </tr>
  <tr>
    <td width="50%">
      <strong>Quarantine Vault, Scan History &amp; Hash Lookup</strong><br />
      <img src="docs/screenshots/quarantine.png" alt="Quarantine Vault and History" />
    </td>
    <td width="50%">
      <strong>Protection Settings, Auto-Scan &amp; Whitelist</strong><br />
      <img src="docs/screenshots/settings.png" alt="Protection Settings" />
    </td>
  </tr>
</table>

---

## Supported Distros, Community App Stores & Sources

AurShield runs natively on **vanilla Arch Linux** and **every `pacman`/AUR-based Arch derivative**:

| App Store / Source | Coverage | Protection Mechanism |
| :--- | :---: | :--- |
| **`pacman` (All Arch Distros)** | ✅ Full | Pacman `PreTransaction` hook + `/var/cache/pacman/pkg` archive/ELF audit |
| **`paru` & `yay`** | ✅ Full | Safe CLI wrapper (`aurshield install/upgrade`) + cache scan + Pacman hook |
| **Pamac** | ✅ Full | `/var/tmp/pamac-build-*`, `~/.cache/pamac` + Pacman hook |
| **Octopi** | ✅ Full | `~/.cache/octopi`, `/tmp/octopi-*`, `/tmp/yaourt-tmp-*` + Pacman hook |
| **Bauh & Pacseek** | ✅ Full | `~/.cache/bauh`, `/tmp/bauh-*` + Pacman hook |
| **Pikaur, Trizen, Aura** | ✅ Full | Helper detection + build/cache directories + Pacman hook |
| **Official Distro Repos & Helpers** | ✅ Full | Official Arch & derivative repos recognized automatically + Pacman hook protection |
| **Chaotic-AUR & 3rd-Party Repos** | ✅ Full | `/etc/pacman.conf` audit (`SigLevel = Never` warning) + `.pkg.tar.zst` inspection |
| **AppImage (`.AppImage`)** | ✅ Full | Unsandboxed AppImage ELF + YARA + signature scanning (`~/Applications`, `~/Downloads`, etc.) |

> **Note:** Flatpak apps are intentionally excluded because they already run inside an isolated sandbox.

---

## Architecture & Detection Layers

```mermaid
flowchart LR
    User["Arch Linux User"]
    GUI["Tauri v2 Desktop App\n(TR/EN + System Tray)"]
    CLI["aurshield CLI\n(paru/yay Wrapper)"]
    Hook["Pacman ALPM Hook\n(PreTransaction)"]
    Timer["systemd --user Timer\n(Background Auto-Scan)"]
    Watch["aurshield watch\n(inotify Real-Time Watch)"]

    User --> GUI
    User --> CLI
    Hook --> Engine
    Timer --> Engine
    Watch --> Engine
    GUI --> Engine
    CLI --> Engine

    subgraph Engine["Shared Rust Security Core"]
      S1["Static PKGBUILD & .install\n(AS001–AS016 + deobfuscation)"]
      S2["AUR Reputation & Typosquatting\n(AS301–AS306)"]
      S3["Git Update Diff Analyzer\n(AS401–AS402)"]
      S4[".pkg.tar.zst & ELF Archive\n(AS501–AS507, ELF001–007)"]
      S5["Antivirus & Live /proc\n(AV001–006, PROC001–006)"]
      S6["Built-in Sig DB + YARA\n(197K+ IOCs, YARA001–014)"]
    end

    Engine --> Vault["Quarantine Vault & History\n(~/.local/share/aurshield)"]
    Engine --> Notify["Desktop Notifications\n(notify-send)"]
```

### Detection Rule Matrix

| Rule Family | What It Catches |
| :--- | :--- |
| **`AS001` – `AS016`** | `curl/wget \| bash`, `base64`/`xxd`/`eval` obfuscation, reverse shells (`/dev/tcp`, `nc -e`), SSH/browser/crypto-wallet theft, `/etc/ld.so.preload` & `/etc/sudoers` tampering, raw IP URLs, network fetches inside `.install`/`package()`, `.bashrc`/`cron` persistence, SUID escalation (`chmod +s`), Trojan Source invisible/bidirectional Unicode, Discord/Telegram token-store access (`AS015`) and data exfiltration endpoints (`AS016`) |
| **Deobfuscation Pre-Layer** | `"ht""tp://"` string splitting, `a=cu; b=rl; ${a}${b}` variable joining, `bas""h` empty-quote tricks, `${SHELL:-bash}` default expansion, ANSI-C `$'\x63\x75\x72\x6c'` escapes, `printf '\x63...'` hex payload decoding, `X=$(printf 'cu'; printf 'rl')` command substitution, JS `'web' + 'hook.site'` concatenation and embedded Base64/hex payloads are resolved and the rules run a second time on the shadow copy |
| **`AS201` – `AS206`** | Unencrypted `http://` sources, unfamiliar `-bin` hosts, missing/weak (`MD5`/`SHA1`) checksums, `SKIP` checksums on non-VCS remote downloads |
| **`AS301` – `AS306`** | Orphaned packages, brand-new low-vote `-bin` packages, typosquatting names within 1–2 edits of popular Arch Linux/AUR packages |
| **`AS401` – `AS402`** | Newly introduced `.install` root scriptlets, source download domain changes during updates (maintainer takeover indicator), newly injected risky commands |
| **`AS501` – `AS507`** | Built `.pkg.tar.zst` files targeting `/etc/ld.so.preload`, `/etc/sudoers*`, `/etc/cron.*`, SUID/SGID bits, ELF cryptominers (`xmrig`/`stratum+tcp://`), and browser infostealers |
| **`AV001` – `AV006`** | Active `/etc/ld.so.preload` rootkit entries, malicious `.desktop` `Exec=` launchers, standalone ELF/AppImage miners & stealers, 3rd-party repos with `SigLevel = Never` in `/etc/pacman.conf` |
| **`SIG001` – `SIG003` (Built-in Sig DB)** | **Zero external packages required** — pure-Rust local offline signature DB (`~/.local/share/aurshield/db/`): 197K+ SHA-256 hashes merged from 3 independent feeds, 21K+ C2 IPs, 3K+ URLhaus malicious domains, and built-in EICAR test signature (updates without sudo via `aurshield update-db`) |
| **`YARA001` – `YARA014` + Custom** | History wipers, user `systemd` backdoors, `insmod` rootkits, crypto-clippers, fileless `memfd`, Kinsing, Mirai, BPFDoor, SSH `authorized_keys` backdoors, Discord/Telegram token stealers, ransomware, script reverse shells, fake `sudo` harvesters, C2 beacons + `~/.config/aurshield/rules/*.yar` |
| **`ELF001` – `ELF007`** | Deep ELF binary inspection: UPX + high Shannon entropy (packed/encrypted zero-days), `memfd_create`/`fexecve` fileless execution, hardcoded public IPv4 C2 URLs |
| **`PROC001` – `PROC006`** | Live `/proc` memory & running process auditor: RAM-only `memfd:` processes, self-deleted `/tmp` binaries, active cryptominers/reverse shells, injected `LD_PRELOAD` |
| **Built-in Rust Linux Sandbox** | **Zero external packages required** — uses Linux `CLONE_NEWUSER \| CLONE_NEWNET` + `PR_SET_NO_NEW_PRIVS` + isolated `$HOME` and secret env stripping (`aurshield sandbox <pkg_dir>`); also supports `bubblewrap` automatically if installed |
| **`CLAM001` (Optional ClamAV)** | Not required; if `clamav` is already installed on your system, AurShield automatically uses its 8M+ signatures as an extra bonus layer |
| **`AS601` – `AS603`** | SHA-256 reputation lookups against **abuse.ch MalwareBazaar** and optional **VirusTotal v3** |

> **100% Standalone & Zero-Drama Safety:**
> - **Zero extra packages required:** Ships with a built-in **197,000+ IOC** signature DB updater, 14 YARA rules, a deobfuscation pre-layer, deep ELF/entropy analyzer, live `/proc` scanner, inotify real-time watcher, and native Linux namespace sandbox — no ClamAV or bubblewrap required.
> - **Wider scan coverage:** Text scanning covers `.sh/.bash/.zsh/.py/.pl/.pm/.rb/.php/.lua/.js/.mjs/.cjs/.ts/.tsx/.jsx/.ps1/.desktop/.service/.timer` and extensionless scripts with a shebang (up to 8 MiB); ELF/AppImage analysis runs up to 64 MiB and streaming SHA-256 lookups up to 256 MiB. `av full` now also walks `$HOME`, `/usr`, `/usr/local`, `/etc`, `/var`, `/opt`, `/srv` (50,000-file cap, reported in the scan report when reached).
> - **Pause Protection (Overview screen):** Pause protection for **15 minutes / 1 hour / 24 hours / until the computer restarts / until I resume**; during the pause the install shield does not block packages, and the realtime watcher and auto-scan stay idle. The remaining time is shown as a live countdown in the top banner and **Resume Protection** restores everything instantly.
> - **Never auto-deletes files:** AurShield never deletes or quarantines files without explicit user approval, and critical OS directories (`/usr`, `/etc`, `/lib`, `/boot`, `/var/lib/pacman`) are locked against quarantine.
> - **Atomic Daily Updates & Official Package FP Shield:** Feeds update atomically (`.tmp` → `rename`) at most once per 24h; heuristic false alarms on official signed Arch Linux & derivative packages (Steam, Proton, compilers) are automatically suppressed while exact SHA-256 malware matches are never skipped.

---

## Installation (Arch Linux & Arch-Based Distros)

### Option 1: Download Prebuilt Release (Recommended — No Compilation Needed)
Choose your preferred format from [GitHub Releases](https://github.com/yusuftwistter/aurshield/releases):

* **Portable AppImage (Run Directly Without Installing):**
  ```bash
  # On clean Arch Linux, AppImages require FUSE 2 and WebKit:
  sudo pacman -S --needed fuse2 gtk3 webkit2gtk-4.1

  chmod +x AurShield-0.3.4-x86_64.AppImage
  ./AurShield-0.3.4-x86_64.AppImage
  # (Or run without fuse2: ./AurShield-0.3.4-x86_64.AppImage --appimage-extract-and-run)
  ```
* **Native Arch Linux Package (`.pkg.tar.zst`):**
  ```bash
  sudo pacman -U aurshield-git-*.pkg.tar.zst aurshield-gui-git-*.pkg.tar.zst
  ```
* **Prebuilt Tarball (`.tar.gz` + `install.sh`):**
  ```bash
  tar -xzf aurshield-0.3.4-x86_64-linux.tar.gz
  cd aurshield-0.3.4-x86_64-linux
  sudo ./install.sh --with-hook
  ```
> **Note:** For headless/server installs, download the zero-dependency `aurshield-cli-0.3.4-x86_64-linux.tar.gz` bundle or `aurshield-git-*.pkg.tar.zst`.

### Option 2: AUR Helpers (`paru` / `yay`) *(Pending AUR Registration Reopen)*
New account registrations on [AUR (`aur.archlinux.org`)](https://aur.archlinux.org) are temporarily paused by the Arch team; packages will be uploaded as soon as registration reopens:

```bash
# Fastest — prebuilt binary (Recommended):
paru -S aurshield-bin
# or
yay -S aurshield-bin

# Stable release — build from source:
paru -S aurshield
# or
yay -S aurshield
```
> **Note:** Use **Option 1** or **Option 3 (`makepkg`)** to install immediately today. Maintainer upload steps: [`packaging/aur/AUR_PUBLISH.md`](packaging/aur/AUR_PUBLISH.md).

### Option 3: Local Arch `PKGBUILD` (`makepkg`)
Choose any of the 3 Arch package recipes locally (requires `sudo pacman -S --needed base-devel git`):

* **Fastest — Prebuilt Binary (`aurshield-bin`):**
  ```bash
  git clone https://github.com/yusuftwistter/aurshield.git
  cd aurshield/packaging/aur/aurshield-bin
  makepkg -si
  ```
* **Stable Release — Build from Source (`aurshield`):**
  ```bash
  git clone https://github.com/yusuftwistter/aurshield.git
  cd aurshield/packaging/aur/aurshield
  makepkg -si
  ```
* **Development — Split CLI/GUI (`aurshield-git` & `aurshield-gui-git`):**
  ```bash
  git clone https://github.com/yusuftwistter/aurshield.git
  cd aurshield/packaging/aur
  makepkg -si
  ```
  * **`aurshield-git`:** Headless CLI, Pacman hook, and built-in YARA rules (no `webkit2gtk` required).
  * **`aurshield-gui-git`:** Tauri v2 desktop app, System Tray, `.desktop` launcher, and icon.

### Option 4: Manual Build from Source
No Node.js or `npm` required — the desktop frontend is 100% offline vanilla HTML/CSS/JS.

```bash
# Arch Linux dependencies
sudo pacman -S --needed base-devel rust git pkgconf gtk3 webkit2gtk-4.1 librsvg libappindicator-gtk3 libnotify polkit

git clone https://github.com/yusuftwistter/aurshield.git
cd aurshield
cargo build --release --workspace

# Install binaries, rules, and desktop entry
sudo install -Dm755 target/release/aurshield /usr/local/bin/aurshield
sudo install -Dm755 target/release/aurshield-gui /usr/local/bin/aurshield-gui
sudo install -Dm644 rules/arch_linux_threats.yar /usr/share/aurshield/rules/arch_linux_threats.yar
sudo install -Dm644 packaging/aurshield.desktop /usr/share/applications/org.aurshield.desktop.desktop
sudo install -Dm644 gui/src-tauri/icons/icon.png /usr/share/icons/hicolor/128x128/apps/aurshield.png
```

### Enable the Pacman Install Shield Hook
* **From Desktop App (Recommended):** Open `aurshield-gui` → **Protection Settings** → **1-Click Install** (prompts via native Polkit `pkexec` password dialog).
* **From Terminal:**
```bash
sudo mkdir -p /etc/pacman.d/hooks && aurshield hook generate | sudo tee /etc/pacman.d/hooks/00-aurshield.hook
```
> **Note:** The system-wide Pacman hook requires `aurshield` to be installed permanently (`.pkg.tar.zst`, AUR, or `install.sh`); installing a hook pointing to an ephemeral AppImage mount is blocked for safety.

### Uninstall
* **Installed via `pacman` / `makepkg`:** `sudo pacman -Rns aurshield-bin` (or `aurshield` / `aurshield-git aurshield-gui-git`), plus `sudo rm -f /etc/pacman.d/hooks/00-aurshield.hook` if enabled.
* **Installed via tarball (`install.sh`):** Run `sudo ./uninstall.sh` inside the extracted folder.

---

## CLI Usage Reference

### AUR Scanning, Update Diffs & Safe Install
```bash
# Scan AUR packages before installing
aurshield scan --lang en paru-bin google-chrome

# Scan a local PKGBUILD, directory, or built .pkg.tar.zst archive
aurshield scan --lang en ./PKGBUILD
aurshield scan --lang en ./app-1.0-1-x86_64.pkg.tar.zst

# Inspect recent git update diff (HEAD~1 -> HEAD) for supply-chain changes
aurshield diff --lang en --aur yay-bin

# Safe paru/yay wrapper (scans first, blocks high/critical risk)
aurshield install visual-studio-code-bin

# Scan all pending AUR upgrades + diffs before running system upgrade
aurshield upgrade

# Build a local AUR package directory inside the networkless Linux sandbox
aurshield sandbox ./pkg-dir

# Machine-readable JSON output for scripts/CI
aurshield scan --json paru-bin
```

### Antivirus Scans, Auto-Scan Timer & Quarantine
```bash
# Quick system scan (ld.so.preload, cron, shell rc, autostart, /tmp, Downloads)
aurshield av quick

# Installed apps audit (AUR packages, 3rd-party repos, store caches, AppImages)
aurshield av apps

# Live memory & running process (/proc) scan (fileless memfd, deleted binaries, miners)
aurshield av proc

# Manual file or folder scan
aurshield av path ~/Downloads

# Full system scan ($HOME, /usr, /usr/local, /etc, /var, /opt, /srv, /proc)
aurshield av full

# Update built-in 197K+ offline signature DB (no sudo required)
aurshield update-db

# Real-time file watching (inotify): Downloads, Desktop, /tmp, /var/tmp, /dev/shm
aurshield watch
aurshield watch --path ~/Documents          # watch an extra folder
aurshield watch --enable-service            # run as a systemd --user background service
aurshield watch --status
aurshield watch --disable-service

# Pause / resume protection (install shield, realtime watcher and auto-scan are suspended)
aurshield pause --minutes 15        # 15 minutes
aurshield pause --until-reboot      # until the computer restarts
aurshield pause --until-resume      # until you resume
aurshield pause --status
aurshield pause --resume

# Check or apply AurShield app updates from GitHub Releases & AUR
aurshield self-update --check
aurshield self-update

# Toggle background automatic scanning (systemd --user timer)
aurshield av auto-enable --hours 24
aurshield av auto-disable
aurshield av auto-status

# Quarantine vault management
aurshield quarantine list
aurshield quarantine add ~/Downloads/suspicious.sh --reason "Suspicious script"
aurshield quarantine restore Q-1766662800-a91c4e02
aurshield quarantine delete Q-1766662800-a91c4e02

# SHA-256 threat-intelligence lookup (MalwareBazaar + optional VirusTotal)
aurshield hash ~/Downloads/package.pkg.tar.zst
```

---

## Configuration, Custom YARA Rules & Environment Variables

| Path / Env Var | Purpose |
| :--- | :--- |
| `~/.config/aurshield/config.json` | Persistent settings (auto-scan, threshold, trusted packages, excluded folders, language) |
| `~/.config/aurshield/rules/*.yar` | Custom user/community YARA signature files loaded automatically |
| `~/.local/share/aurshield/db/` | Built-in offline signature DB (~197K SHA-256 hashes, ~21K C2 IPs, ~3K malicious domains) |
| `~/.local/share/aurshield/quarantine/` | Isolated quarantine vault (execute bits stripped to `0600`) |
| `~/.local/share/aurshield/history.json` | Last 50 scan records |
| `~/.config/systemd/user/aurshield-autoscan.timer` | `systemd` user timer for scheduled background scanning |
| `~/.config/systemd/user/aurshield-watch.service` | Real-time inotify watch service (installed by `aurshield watch --enable-service`) |
| `~/.local/share/aurshield/pause.json` | Temporary protection pause state (`aurshield pause` / **Pause Protection** on the main screen) |
| `VIRUSTOTAL_API_KEY` *(optional)* | Enables VirusTotal v3 SHA-256 lookups in CLI and GUI |
| `MALWAREBAZAAR_AUTH_KEY` *(optional)* | Optional abuse.ch MalwareBazaar auth key |

---

## Development & Testing

```bash
# Run full security test suite (29 integration tests)
cargo test --workspace

# Launch the Tauri v2 desktop app in dev mode
cargo run -p aurshield-gui
```

---

## License

Licensed under the [MIT License](LICENSE).
