# AurShield

**[Türkçe](README.md) · [English](README.en.md)**

A Rust + Tauri v2 **AUR supply-chain and package security scanner** built specifically for **Arch Linux** and **CachyOS** users.

Before installing or updating packages from the AUR, AurShield inspects `PKGBUILD` and `.install` scripts, YARA signatures, AUR reputation & typosquatting signals, git update diffs (`HEAD~1..HEAD`), built `.pkg.tar.zst` archives, and SHA-256 threat intelligence — presenting a clear **0–100 Risk Score** and plain-language explanations in both **English and Turkish**.

---

## Features

- **Static `PKGBUILD` & `.install` Analysis:** Detects `curl | bash`, `base64/hex` obfuscation, reverse shells (`/dev/tcp`, `nc -e`), Trojan Source invisible/bidirectional Unicode tricks, SSH/browser/crypto wallet credential theft, `/etc/ld.so.preload` & sudoers tampering, network access inside `.install`/`package()`, and non-VCS `SKIP` checksums.
- **Built-in & Extensible YARA Engine:** Ships with Linux/Arch threat rules (`rules/arch_linux_threats.yar`) and automatically loads custom user rules from `~/.config/aurshield/rules/*.yar`.
- **Threat Intelligence (`aurshield hash`):** Computes SHA-256 hashes of local binaries or `.pkg.tar.zst` packages and queries **MalwareBazaar (abuse.ch)** and optional **VirusTotal** (`VIRUSTOTAL_API_KEY`).
- **AUR Reputation & Typosquatting:** Flags orphaned packages, brand-new low-vote `-bin` packages, and lookalike names within 1–2 edits of popular Arch/CachyOS packages.
- **Update Diff Analyzer:** Compares `HEAD~1` against `HEAD` to catch maintainer takeovers (source domain changes, newly added `.install` hooks, or newly injected payloads).
- **Archive & ELF Inspection (`.pkg.tar.zst`):** Scans built package archives for SUID/SGID bits, `/etc/ld.so.preload`, `/etc/sudoers*`, `/etc/cron.*`, and malicious strings/YARA matches in ELF binaries.
- **Safe `paru`/`yay` Wrapper + `pacman` ALPM Hook + Tauri v2 Desktop App:** 100% offline frontend with zero external CDNs or `node_modules`, instant TR/EN language toggle, and direct safe terminal installation.

---

## Installation (Arch Linux / CachyOS)

### 1. Using the Included Split AUR `PKGBUILD` (`aurshield-git` & `aurshield-gui-git`)
```bash
cd packaging/aur
makepkg -si
```

### 2. Building from Source

**CLI (`aurshield`):**
```bash
cargo build --release -p aurshield
sudo install -Dm755 target/release/aurshield /usr/local/bin/aurshield
```

**Desktop App (`aurshield-gui` — Tauri v2):**
```bash
sudo pacman -S webkit2gtk-4.1 gtk3 librsvg
cargo build --release -p aurshield-gui
sudo install -Dm755 target/release/aurshield-gui /usr/local/bin/aurshield-gui
sudo install -Dm644 packaging/aurshield.desktop /usr/share/applications/aurshield.desktop
sudo install -Dm644 gui/src-tauri/icons/icon.png /usr/share/icons/hicolor/128x128/apps/aurshield.png
```

### 3. Install Pacman PreTransaction Hook
```bash
aurshield hook generate | sudo tee /etc/pacman.d/hooks/00-aurshield.hook
```

---

## Usage

```bash
# 1. Scan AUR packages before installing
aurshield scan --lang en paru-bin google-chrome

# 2. Scan a local PKGBUILD, directory, or .pkg.tar.zst archive
aurshield scan --lang en ./PKGBUILD
aurshield scan --lang en ./package-1.0-1-x86_64.pkg.tar.zst

# 3. Inspect recent git update diff (HEAD~1 -> HEAD) for supply-chain changes
aurshield diff --lang en --aur yay-bin

# 4. Query file SHA-256 against MalwareBazaar / VirusTotal
aurshield hash ./package-1.0-1-x86_64.pkg.tar.zst

# 5. Safe install wrapper around paru/yay
aurshield install visual-studio-code-bin

# 6. Scan all pending AUR upgrades + diffs before running system upgrade
aurshield upgrade

# 7. Antivirus scans (Quick / Installed Apps / Manual Path / Full System)
aurshield av quick
aurshield av apps
aurshield av path ~/Downloads
aurshield av full

# 8. Enable/disable automatic background scanning (systemd --user timer)
aurshield av auto-enable --hours 24
aurshield av auto-disable

# 9. Manage quarantine vault
aurshield quarantine list
aurshield quarantine restore <ID>

# 10. Machine-readable JSON output
aurshield scan --json yay-bin
```

---

## License

[MIT](LICENSE)
