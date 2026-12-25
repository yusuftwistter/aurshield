# AurShield

**[Türkçe](README.md) · [English](README.en.md)**

**Arch Linux** ve **CachyOS** kullanıcıları için Rust + Tauri v2 ile geliştirilmiş AUR tedarik zinciri (supply-chain) ve paket güvenlik tarayıcısı.

AUR'dan uygulama kurarken veya güncellerken `PKGBUILD`, `.install` betikleri, YARA imzaları, paket itibarı, güncelleme farkları (diff), derlenmiş `.pkg.tar.zst` arşivleri ve SHA-256 hash tehdit istihbaratını otomatik analiz ederek normal kullanıcıların anlayabileceği **0–100 Risk Skoru** ile Türkçe ve İngilizce rapor üretir.

---

## Özellikler

- **Statik `PKGBUILD` & `.install` Analizi:** `curl | bash`, `base64/hex` obfuscation, ters kabuklar (`/dev/tcp`, `nc -e`), Trojan Source (gizli/yön değiştiren Unicode), SSH/tarayıcı/cüzdan erişimi, `LD_PRELOAD`/sudoers müdahalesi, `.install` veya `package()` içinde ağ erişimi ve VCS dışı `SKIP` checksum tespiti.
- **YARA İmza Motoru:** Yerleşik Arch/Linux tehdit kuralları (`rules/arch_linux_threats.yar`) + `~/.config/aurshield/rules/*.yar` üzerinden kullanıcı/topluluk özel kural desteği.
- **Tehdit İstihbaratı (`aurshield hash`):** Yerel dosyaların ve `.pkg.tar.zst` paketlerinin SHA-256 özetini **MalwareBazaar (abuse.ch)** ve isteğe bağlı **VirusTotal** (`VIRUSTOTAL_API_KEY`) veritabanlarında sorgular.
- **AUR İtibar & Typosquatting Kontrolü:** Sahipsiz (orphan), çok yeni/düşük oylu `-bin` paketler ve popüler Arch/CachyOS paket adlarına benzeyen sahte taklit paketler.
- **Güncelleme Diff Analizi:** Önceki sürüm (`HEAD~1`) ile yeni sürüm (`HEAD`) arasında kaynak alan adı değişimi, yeni eklenen `.install` kancası veya sonradan enjekte edilen zararlı komutların tespiti.
- **Arşiv & ELF İkili Denetimi (`.pkg.tar.zst`):** SUID/SGID yetki bitleri, `/etc/ld.so.preload`, `/etc/sudoers*`, `/etc/cron.*` ve ELF ikililerinde zararlı dizge/YARA taraması.
- **`paru`/`yay` Güvenli Sarmalayıcı + `pacman` ALPM Hook + Tauri v2 Masaüstü Arayüzü:** Harici CDN veya `node_modules` gerektirmez; doğrudan `cargo build` ile derlenir ve Türkçe/İngilizce arayüz sunar.

---

## Kurulum (Arch Linux / CachyOS)

### 1. AUR `PKGBUILD` ile Kurulum (`aurshield-git` & `aurshield-gui-git`)
```bash
cd packaging/aur
makepkg -si
```

### 2. Kaynak Koddan Kurulum

**CLI (`aurshield`):**
```bash
cargo build --release -p aurshield
sudo install -Dm755 target/release/aurshield /usr/local/bin/aurshield
```

**Masaüstü Arayüzü (`aurshield-gui` — Tauri v2):**
```bash
sudo pacman -S webkit2gtk-4.1 gtk3 librsvg
cargo build --release -p aurshield-gui
sudo install -Dm755 target/release/aurshield-gui /usr/local/bin/aurshield-gui
sudo install -Dm644 packaging/aurshield.desktop /usr/share/applications/aurshield.desktop
sudo install -Dm644 gui/src-tauri/icons/icon.png /usr/share/icons/hicolor/128x128/apps/aurshield.png
```

### 3. Pacman PreTransaction Hook Kurulumu
```bash
aurshield hook generate | sudo tee /etc/pacman.d/hooks/00-aurshield.hook
```

---

## Kullanım

```bash
# 1. Bir AUR paketini kurmadan önce tara
aurshield scan paru-bin google-chrome

# 2. Yerel PKGBUILD, klasör veya .pkg.tar.zst dosyasını tara
aurshield scan ./PKGBUILD
aurshield scan ./paket-1.0-1-x86_64.pkg.tar.zst

# 3. Bir AUR paketinin son güncellemesindeki (HEAD~1 -> HEAD) riskli değişiklikleri tara
aurshield diff --aur yay-bin

# 4. Dosyanın SHA-256 özetini MalwareBazaar / VirusTotal üzerinde sorgula
aurshield hash ./paket-1.0-1-x86_64.pkg.tar.zst

# 5. paru/yay ile güvenli kurulum (önce tarar, riskliyse durdurur)
aurshield install visual-studio-code-bin

# 6. Bekleyen tüm AUR güncellemelerini ve diff'lerini tarayıp sistemi yükselt
aurshield upgrade

# 7. Antivirüs taraması (Hızlı / Kurulu Uygulamalar / Manuel Klasör / Tam Tarama)
aurshield av quick
aurshield av apps
aurshield av path ~/Downloads
aurshield av full

# 8. Otomatik arka plan taramasını aç/kapat (systemd --user timer)
aurshield av auto-enable --hours 24
aurshield av auto-disable

# 9. Karantina kasası yönetimi
aurshield quarantine list
aurshield quarantine restore <ID>

# 10. İngilizce veya JSON çıktı
aurshield scan --lang en yay-bin
aurshield scan --json yay-bin
```

---

## Lisans

[MIT](LICENSE)
