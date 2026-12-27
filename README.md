<div align="center">

<img src="gui/src-tauri/icons/icon.png" alt="AurShield Logo" width="88" height="88" />

# AurShield

**Arch Linux ve Tüm Arch Tabanlı Dağıtımlar için Antivirüs, AUR Tedarik Zinciri Tarayıcısı & Kurulum Kalkanı**

[![Rust](https://img.shields.io/badge/Rust-2021-orange?logo=rust)](https://www.rust-lang.org/)
[![Tauri v2](https://img.shields.io/badge/Tauri-v2-24C8DB?logo=tauri)](https://v2.tauri.app/)
[![Arch Linux & Derivatives](https://img.shields.io/badge/Arch%20Linux%20%26%20Derivatives-Native-1793D1?logo=archlinux)](https://archlinux.org/)
[![Status: Beta](https://img.shields.io/badge/Status-Beta-f59e0b.svg)](https://github.com/yusuftwistter/aurshield/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](LICENSE)

**[🇹🇷 Türkçe](README.md) · [🇬🇧 English](README.en.md)**

</div>

---

> [!WARNING]
> **Beta Aşamasında (`v0.3.3`):** AurShield şu an aktif **Beta** geliştirme aşamasındadır. Tüm otomatik güvenlik testleri (63/63) ve yerel Arch Linux paket derlemeleri başarıyla geçmektedir; ancak farklı Arch masaüstü ortamları ve topluluk kurulumlarında beklenmedik uç durumlar veya yanlış alarmlar görülebilir.
>
> * AurShield hiçbir dosyayı **sizin açık onayınız olmadan otomatik silmez veya karantinaya almaz**; sistem dizinleri (`/usr`, `/etc`, `/lib`, `/boot`, `/var/lib/pacman`) kilitlidir.
> * Karşılaştığınız hata, yanlış alarm veya önerileri [GitHub Issues](https://github.com/yusuftwistter/aurshield/issues) üzerinden bildirebilirsiniz.

## AurShield Nedir?

**Arch Linux** ve tüm Arch tabanlı (`pacman` / AUR) dağıtımlarda en büyük güvenlik riski geleneksel Windows virüsleri değil; **AUR (Arch User Repository) ve 3. parti topluluk kaynakları üzerinden gelen tedarik zinciri (supply-chain) saldırılarıdır**: zararlı `PKGBUILD`/`.install` betikleri, gizlenmiş (`base64`/`curl | sh`) komutlar, ele geçirilmiş eski paket güncellemeleri, taklit isimler (*typosquatting*), doğrulanmamış `-bin` ikilileri, izole olmayan `.AppImage` dosyaları ve sistem başlangıcına yerleşen kalıcı arka kapılar.

**AurShield**, normal kullanıcıların her `PKGBUILD` satırını tek tek denetlemek zorunda kalmadan güvenle uygulama kurmasını ve sistemini taramasını sağlayan, **Rust + Tauri v2** tabanlı hızlı, tamamen çevrimdışı ön yüzlü bir **Arch Linux Antivirüs & AUR Güvenlik Kalkanıdır**.

---

## Ekran Görüntüleri

### Genel Bakış & Korunan Topluluk Mağazaları
![AurShield Genel Bakış](docs/screenshots/overview.png)

<table>
  <tr>
    <td width="50%">
      <strong>Virüs Taraması (5 Mod + Tek Tıkla Karantina &amp; Manuel Silme)</strong><br />
      <img src="docs/screenshots/antivirus.png" alt="Virüs Taraması" />
    </td>
    <td width="50%">
      <strong>AUR Kontrolü — Güvenli Uygulama (100 Güven)</strong><br />
      <img src="docs/screenshots/aur-safe.png" alt="Güvenli AUR Uygulaması" />
    </td>
  </tr>
  <tr>
    <td width="50%">
      <strong>AUR Kontrolü — Tehlikeli Uygulama Engellendi</strong><br />
      <img src="docs/screenshots/aur-danger.png" alt="Tehlikeli AUR Uygulaması" />
    </td>
    <td width="50%">
      <strong>Güncelleme Kalkanı — Alan Adı Değişimi &amp; Diff</strong><br />
      <img src="docs/screenshots/updates.png" alt="Güncelleme Kalkanı" />
    </td>
  </tr>
  <tr>
    <td width="50%">
      <strong>Karantina Kasası, Geçmiş &amp; Hash Sorgusu</strong><br />
      <img src="docs/screenshots/quarantine.png" alt="Karantina Kasası ve Geçmiş" />
    </td>
    <td width="50%">
      <strong>Koruma, Otomatik Tarama &amp; Güvenilenler (Whitelist)</strong><br />
      <img src="docs/screenshots/settings.png" alt="Koruma ve Otomatik Tarama Ayarları" />
    </td>
  </tr>
</table>

---

## Desteklenen Dağıtımlar, Topluluk Mağazaları ve Kaynaklar

AurShield; **saf Arch Linux** ve `pacman` / AUR kullanan **tüm Arch tabanlı Linux dağıtımlarında** yerel olarak çalışır:

| Mağaza / Kaynak | Kapsam | Koruma Yöntemi |
| :--- | :---: | :--- |
| **`pacman` (Tüm Arch Dağıtımları)** | ✅ Tam | Pacman `PreTransaction` hook + `/var/cache/pacman/pkg` arşiv/ELF denetimi |
| **`paru` & `yay`** | ✅ Tam | Güvenli CLI sarmalayıcı (`aurshield install/upgrade`) + önbellek + Pacman hook |
| **Pamac** | ✅ Tam | `/var/tmp/pamac-build-*`, `~/.cache/pamac` + Pacman hook |
| **Octopi** | ✅ Tam | `~/.cache/octopi`, `/tmp/octopi-*`, `/tmp/yaourt-tmp-*` + Pacman hook |
| **Bauh & Pacseek** | ✅ Tam | `~/.cache/bauh`, `/tmp/bauh-*` + Pacman hook |
| **Pikaur, Trizen, Aura** | ✅ Tam | Yardımcı algılama + derleme/önbellek klasörleri + Pacman hook |
| **Resmi Dağıtım Depoları & Yardımcıları** | ✅ Tam | Resmi dağıtım depoları otomatik tanınır + Pacman hook koruması |
| **Chaotic-AUR & 3. Parti Depolar** | ✅ Tam | `/etc/pacman.conf` denetimi (`SigLevel = Never` uyarısı) + `.pkg.tar.zst` arşiv taraması |
| **AppImage (`.AppImage`)** | ✅ Tam | İzole olmayan AppImage dosyaları için ELF + YARA + imza taraması (`~/Applications`, `~/Downloads`, vb.) |

> **Not:** Flatpak uygulamaları kendi sandbox ortamında izole çalıştığı için bilinçli olarak kapsam dışında bırakılmıştır.

---

## Güvenlik Katmanları ve Tespit Motoru

```mermaid
flowchart LR
    User["Arch Linux Kullanıcısı"]
    GUI["Tauri v2 Masaüstü Uygulaması\n(TR/EN + System Tray)"]
    CLI["aurshield CLI\n(paru/yay Sarmalayıcı)"]
    Hook["Pacman ALPM Hook\n(PreTransaction)"]
    Timer["systemd --user Timer\n(Otomatik Tarama)"]
    Watch["aurshield watch\n(inotify Gerçek Zamanlı İzleme)"]

    User --> GUI
    User --> CLI
    Hook --> Engine
    Timer --> Engine
    Watch --> Engine
    GUI --> Engine
    CLI --> Engine

    subgraph Engine["Ortak Rust Güvenlik Çekirdeği"]
      S1["Statik PKGBUILD & .install\n(AS001–AS016 + deobfuscation)"]
      S2["AUR İtibar & Typosquatting\n(AS301–AS306)"]
      S3["Git Güncelleme Diff\n(AS401–AS402)"]
      S4[".pkg.tar.zst & ELF Arşiv\n(AS501–AS507, ELF001–007)"]
      S5["Antivirüs & Canlı /proc\n(AV001–006, PROC001–006)"]
      S6["Yerleşik İmza DB + YARA\n(197K+ IOC, YARA001–014)"]
    end

    Engine --> Vault["Karantina Kasası & Geçmiş\n(~/.local/share/aurshield)"]
    Engine --> Notify["Masaüstü Bildirimleri\n(notify-send)"]
```

### Temel Tespit Kuralları

| Kural Grubu | Örnek Tehditler |
| :--- | :--- |
| **`AS001` – `AS016`** | `curl/wget \| bash`, `base64`/`xxd`/`eval` obfuscation, ters kabuklar (`/dev/tcp`, `nc -e`), SSH/tarayıcı/kripto cüzdan hırsızlığı, `/etc/ld.so.preload` & `/etc/sudoers` müdahalesi, ham IP indirmeleri, `.install`/`package()` içinde ağ erişimi, `.bashrc`/`cron` kalıcılığı, `chmod +s` SUID yükseltme, Trojan Source (gizli/yön değiştiren Unicode), Discord/Telegram token deposu erişimi (`AS015`) ve veri sızdırma uç noktaları (`AS016`) |
| **Deobfuscation Ön Katmanı** | `"ht""tp://"` dize parçalama, `a=cu; b=rl; ${a}${b}` değişken birleştirme, `bas""h` boş tırnak hilesi, `${SHELL:-bash}` varsayılan genişletme, ANSI-C `$'\x63\x75\x72\x6c'` kaçışları, `printf '\x63...'` hex payload çözümü, `X=$(printf 'cu'; printf 'rl')` komut ikamesi, JS `'web' + 'hook.site'` birleştirme ve gömülü Base64/hex blokları çözümlenip kurallar ikinci kez çalıştırılır |
| **`AS201` – `AS206`** | Şifresiz `http://` kaynakları, tanınmayan `-bin` barındırıcıları, eksik/zayıf hash (`MD5`/`SHA1`), VCS (`git+`) dışı uzak dosyalarda `SKIP` checksum |
| **`AS301` – `AS306`** | Sahipsiz (orphan) paketler, çok yeni ve düşük oylu `-bin` paketler, popüler Arch Linux/AUR paketlerine 1–2 harf benzeyen taklit adlar (*typosquatting*) |
| **`AS401` – `AS402`** | Güncellemede yeni `.install` kancası eklenmesi, `source=()` indirme alan adının değişmesi (bakımcı devralma belirtisi), güncellemeye yeni giren riskli komutlar |
| **`AS501` – `AS507`** | Derlenmiş `.pkg.tar.zst` arşivinde `/etc/ld.so.preload`, `/etc/sudoers*`, `/etc/cron.*`, SUID/SGID bitleri, ELF ikililerinde madenci (`xmrig`/`stratum+tcp://`) ve tarayıcı şifre hırsızı izleri |
| **`AV001` – `AV006`** | Sistemde aktif `/etc/ld.so.preload` rootkit kontrolü, zararlı `.desktop` `Exec=` kısayolları, ELF/AppImage madenci ve infostealer taraması, `/etc/pacman.conf` üzerinde `SigLevel = Never` olan 3. parti depolar |
| **`SIG001` – `SIG003` (Yerleşik İmza DB)** | **Ek yazılım gerekmeden** çalışan saf Rust çevrimdışı imza veritabanı (`~/.local/share/aurshield/db/`): 3 bağımsız kaynaktan birleştirilen 197K+ SHA-256 hash, 21K+ C2 IP, 3K+ URLhaus zararlı alan adı ve EICAR test imzası (`aurshield update-db` ile sudo'suz güncellenir) |
| **`YARA001` – `YARA014` + Özel** | Komut geçmişi silici, user `systemd` arka kapısı, `insmod` rootkit, pano kripto-clipper, fileless `memfd`, Kinsing, Mirai, BPFDoor, SSH `authorized_keys` arka kapısı, Discord/Telegram token hırsızı, ransomware, script ters kabukları, sahte `sudo` parola avcısı, C2 beacon + `~/.config/aurshield/rules/*.yar` |
| **`ELF001` – `ELF007`** | Derin ELF ikili analizi: UPX + yüksek Shannon entropisi (şifreli zero-day ikililer), `memfd_create`/`fexecve` fileless yürütme, gömülü genel IPv4 C2 adresleri |
| **`PROC001` – `PROC006`** | Canlı `/proc` bellek & çalışan süreç denetimi: RAM'den çalışan `memfd:` süreçler, kendini silen `/tmp` ikilileri, aktif kripto madencileri/ters kabuklar, enjekte `LD_PRELOAD` |
| **Dahili Rust Linux Sandbox** | **Ek paket gerekmeden** `CLONE_NEWUSER \| CLONE_NEWNET` + `PR_SET_NO_NEW_PRIVS` + izole `$HOME` ve gizli anahtar temizliği ile ağsız AUR derlemesi (`aurshield sandbox <dizin>`); `bubblewrap` kuruluysa otomatik olarak onu da destekler |
| **`CLAM001` (İsteğe Bağlı ClamAV)** | Ek paket kurulumu gerekmez; ancak sistemde `clamav` zaten kuruluysa 8+ milyon imzayla otomatik ek katman olarak çalışır |
| **`AS601` – `AS603`** | SHA-256 parmak izi ile **abuse.ch MalwareBazaar** ve isteğe bağlı **VirusTotal** tehdit istihbaratı eşleşmeleri |

> **%100 Bağımsız & Güvenli Çalışma:**
> - **Ek paket gerekmez:** ClamAV veya bubblewrap kurmadan yerleşik **197.000+ imzalı** veritabanı, 14 YARA kuralı, deobfuscation ön katmanı, derin ELF/entropi motoru, canlı `/proc` bellek tarayıcısı, inotify tabanlı gerçek zamanlı izleme ve dahili Linux namespace sandbox kutudan çıktığı anda çalışır.
> - **Geniş tarama kapsamı:** Metin taraması `.sh/.bash/.zsh/.py/.pl/.pm/.rb/.php/.lua/.js/.mjs/.cjs/.ts/.tsx/.jsx/.ps1/.desktop/.service/.timer` uzantılarını ve shebang içeren uzantısız betikleri kapsar (8 MiB'a kadar); ELF/AppImage analizi 64 MiB'a, akışlı SHA-256 imza denetimi 256 MiB'a kadar çalışır. `av full` artık `$HOME`, `/usr`, `/usr/local`, `/etc`, `/var`, `/opt`, `/srv` dizinlerini de tarar (50.000 dosya sınırı, sınıra ulaşılırsa raporda bildirilir).
> - **Korumayı Duraklat (Ana ekran):** Güvenlik Özeti ekranından **15 dakika / 1 saat / 24 saat / Bilgisayar açılana kadar / Ben açana kadar** seçenekleriyle koruma duraklatılabilir; bu sürede kurulum kalkanı engelleme yapmaz, gerçek zamanlı izleme ve otomatik tarama çalışmaz. Kalan süre üst şeritte geri sayımla gösterilir ve **Korumayı Sürdür** ile anında geri açılır.
> - **Asla otomatik silmez:** AurShield hiçbir dosyayı siz onaylamadan otomatik silmez veya karantinaya taşımaz; `/usr`, `/etc`, `/lib`, `/boot`, `/var/lib/pacman` gibi sistem dizinleri kilitlidir.
> - **Atomik Otomatik Güncelleme & Yanlış-Alarm Kalkanı:** İmza veritabanı günde 1 kez bozulmaz (`.tmp` → `rename`) biçimde güncellenir; resmi imzalı Arch Linux ve dağıtım paketlerinde (Steam, Proton, derleyiciler) sezgisel yanlış alarmlar otomatik bastırılırken kesin SHA-256 virüs eşleşmeleri asla atlanmaz.

---

## Kurulum (Arch Linux ve Tüm Arch Tabanlı Dağıtımlar)

### Yöntem 1: Hazır Sürümü İndir (Önerilen — Derleme Gerekmez)
[GitHub Releases](https://github.com/yusuftwistter/aurshield/releases) sayfasından dilediğiniz biçimi indirin:

* **Taşınabilir AppImage (Kurulumsuz Çalıştır):**
  ```bash
  # Saf Arch Linux'ta AppImage çalıştırmak için FUSE 2 ve WebKit gerekir:
  sudo pacman -S --needed fuse2 gtk3 webkit2gtk-4.1

  chmod +x AurShield-0.3.3-x86_64.AppImage
  ./AurShield-0.3.3-x86_64.AppImage
  # (fuse2 kurmak istemezseniz: ./AurShield-0.3.3-x86_64.AppImage --appimage-extract-and-run)
  ```
* **Doğrudan Arch Linux Paketi (`.pkg.tar.zst`):**
  ```bash
  sudo pacman -U aurshield-git-*.pkg.tar.zst aurshield-gui-git-*.pkg.tar.zst
  ```
* **Hazır Arşiv (`.tar.gz` + `install.sh`):**
  ```bash
  tar -xzf aurshield-0.3.3-x86_64-linux.tar.gz
  cd aurshield-0.3.3-x86_64-linux
  sudo ./install.sh --with-hook
  ```
> **Not:** Sunucu veya yalnızca terminal kullanımı için sıfır bağımlılıklı `aurshield-cli-0.3.3-x86_64-linux.tar.gz` veya yalnızca `aurshield-git-*.pkg.tar.zst` paketini kurabilirsiniz.

### Yöntem 2: AUR Yardımcıları ile (`paru` / `yay`) *(AUR Kayıtları Açılınca)*
Resmi [AUR (`aur.archlinux.org`)](https://aur.archlinux.org) yeni hesap kayıtları Arch Linux ekibi tarafından geçici olarak durdurulduğu için AUR yayını kayıtlar açılır açılmaz yapılacaktır:

```bash
# En hızlı — derlemesiz hazır ikili (Önerilen):
paru -S aurshield-bin
# veya
yay -S aurshield-bin

# Kararlı sürüm — kaynak koddan derleyerek:
paru -S aurshield
# veya
yay -S aurshield
```
> **Not:** Şu an hemen kurmak için **Yöntem 1** veya **Yöntem 3 (`makepkg`)** kullanabilirsiniz. Bakımcılar için AUR yayınlama rehberi: [`packaging/aur/AUR_PUBLISH.md`](packaging/aur/AUR_PUBLISH.md).

### Yöntem 3: Arch `PKGBUILD` ile Yerel Kurulum (`makepkg`)
Arch Linux üzerinde `makepkg` ile 3 farklı paket seçeneğinden dilediğinizi doğrudan kurabilirsiniz (`sudo pacman -S --needed base-devel git` kurulu olmalıdır):

* **En Hızlı — Derlemesiz Hazır İkili (`aurshield-bin`):**
  ```bash
  git clone https://github.com/yusuftwistter/aurshield.git
  cd aurshield/packaging/aur/aurshield-bin
  makepkg -si
  ```
* **Kararlı Sürüm — Kaynak Koddan (`aurshield`):**
  ```bash
  git clone https://github.com/yusuftwistter/aurshield.git
  cd aurshield/packaging/aur/aurshield
  makepkg -si
  ```
* **Geliştirme Sürümü — Bölünmüş CLI/GUI (`aurshield-git` & `aurshield-gui-git`):**
  ```bash
  git clone https://github.com/yusuftwistter/aurshield.git
  cd aurshield/packaging/aur
  makepkg -si
  ```
  * **`aurshield-git`:** Sadece CLI, Pacman hook ve YARA kuralları (sunucu/minimal kurulumlar için `webkit2gtk` gerektirmez).
  * **`aurshield-gui-git`:** Tauri v2 masaüstü arayüzü, Sistem Tepsisi, `.desktop` başlatıcı ve uygulama ikonu.

### Yöntem 4: Kaynak Koddan Manuel Derleme
Ön yüz tamamen çevrimdışı saf HTML/CSS/JS ile yazıldığı için **Node.js / npm kurulumu gerekmez**.

```bash
# Arch Linux sistem bağımlılıkları
sudo pacman -S --needed base-devel rust git pkgconf gtk3 webkit2gtk-4.1 librsvg libappindicator-gtk3 libnotify polkit

git clone https://github.com/yusuftwistter/aurshield.git
cd aurshield
cargo build --release --workspace

# İkilileri, kuralları ve masaüstü kısayolunu kur
sudo install -Dm755 target/release/aurshield /usr/local/bin/aurshield
sudo install -Dm755 target/release/aurshield-gui /usr/local/bin/aurshield-gui
sudo install -Dm644 rules/arch_linux_threats.yar /usr/share/aurshield/rules/arch_linux_threats.yar
sudo install -Dm644 packaging/aurshield.desktop /usr/share/applications/org.aurshield.desktop.desktop
sudo install -Dm644 gui/src-tauri/icons/icon.png /usr/share/icons/hicolor/128x128/apps/aurshield.png
```

### Kurulum Kalkanı (Pacman Hook) Aktivasyonu
* **Masaüstü Arayüzünden (Önerilen):** `aurshield-gui` → **Koruma Ayarları** → **Otomatik Kurulum Kalkanı → Tek Tıkla Kur** (`pkexec` parola penceresiyle terminale gerek kalmadan kurulur).
* **Terminalden:**
```bash
sudo mkdir -p /etc/pacman.d/hooks && aurshield hook generate | sudo tee /etc/pacman.d/hooks/00-aurshield.hook
```
> **Not:** Sistem geneli Pacman kancası için `aurshield` ikilisinin sistemde kalıcı olarak kurulu olması (`.pkg.tar.zst`, AUR veya `install.sh`) gerekir; geçici AppImage bağlama yolundan kanca kurulması güvenlik nedeniyle engellenir.

### Kaldırma (Uninstall)
* **Pacman / `makepkg` ile kurulduysa:** `sudo pacman -Rns aurshield-bin` (veya `aurshield` / `aurshield-git aurshield-gui-git`) ve varsa kanca için `sudo rm -f /etc/pacman.d/hooks/00-aurshield.hook`
* **Hazır arşiv (`install.sh`) ile kurulduysa:** Arşiv klasöründe `sudo ./uninstall.sh` çalıştırın.

---

## Kullanım Rehberi (CLI)

### AUR Tarama, Diff & Güvenli Kurulum
```bash
# Bir veya birden fazla AUR paketini kurmadan önce tara
aurshield scan paru-bin google-chrome

# Yerel PKGBUILD, klasör veya derlenmiş .pkg.tar.zst paketini tara
aurshield scan ./PKGBUILD
aurshield scan ./uygulama-1.0-1-x86_64.pkg.tar.zst

# Bir AUR paketinin son güncellemesindeki (HEAD~1 -> HEAD) şüpheli farkları incele
aurshield diff --aur yay-bin

# paru / yay ile güvenli kurulum (önce tarar, yüksek riskte durdurur)
aurshield install visual-studio-code-bin

# Bekleyen tüm AUR güncellemelerini ve diff'lerini tarayıp sistemi yükselt
aurshield upgrade

# Bir AUR paket klasörünü ağsız/izole dahili Linux sandbox içinde derle
aurshield sandbox ./paket-dizini

# İngilizce veya JSON (CI/otomasyon) çıktısı
aurshield scan --lang en paru-bin
aurshield scan --json paru-bin
```

### Antivirüs Taramaları, Otomatik Tarama & Karantina
```bash
# Hızlı sistem taraması (ld.so.preload, cron, .bashrc/.zshrc, autostart, /tmp, İndirilenler)
aurshield av quick

# Kurulu tüm AUR uygulamaları, 3. parti depolar, mağaza önbellekleri ve AppImage'lar
aurshield av apps

# Canlı bellek ve çalışan süreç (/proc) taraması (fileless memfd, silinmiş ikililer, madenciler)
aurshield av proc

# Seçilen herhangi bir klasörü veya dosyayı manuel tara
aurshield av path ~/Downloads

# Tam sistem taraması ($HOME, /usr, /usr/local, /etc, /var, /opt, /srv, /proc)
aurshield av full

# Yerleşik 197K+ imzalı çevrimdışı veritabanını güncelle (sudo gerektirmez)
aurshield update-db

# Gerçek zamanlı dosya izleme (inotify): İndirilenler, Masaüstü, /tmp, /var/tmp, /dev/shm
aurshield watch
aurshield watch --path ~/Belgeler          # ek klasör izle
aurshield watch --enable-service           # systemd --user servisi olarak arka planda çalıştır
aurshield watch --status
aurshield watch --disable-service

# Korumayı duraklat / sürdür (kurulum kalkanı, gerçek zamanlı izleme ve otomatik tarama askıya alınır)
aurshield pause --minutes 15        # 15 dakika
aurshield pause --until-reboot      # bilgisayar açılana kadar
aurshield pause --until-resume      # siz sürdürene kadar
aurshield pause --status
aurshield pause --resume

# Yeni AurShield sürümünü GitHub & AUR üzerinden kontrol et / güncelle
aurshield self-update --check
aurshield self-update

# Otomatik arka plan taramasını aç/kapat (systemd --user timer)
aurshield av auto-enable --hours 24
aurshield av auto-disable
aurshield av auto-status

# Karantina kasası yönetimi
aurshield quarantine list
aurshield quarantine add ~/Downloads/supheli.sh --reason "Şüpheli betik"
aurshield quarantine restore Q-1766662800-a91c4e02
aurshield quarantine delete Q-1766662800-a91c4e02

# Yerel dosya SHA-256 tehdit istihbaratı sorgusu (MalwareBazaar + isteğe bağlı VirusTotal)
aurshield hash ~/Downloads/uygulama.pkg.tar.zst
```

### Örnek Terminal Çıktısı
```text
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
AURSHIELD GÜVENLİK RAPORU  paru-bin
  Sürüm: 2.2.1-1 | Bakımcı: ralphptorres | Oy: 327 | Popülerlik: 2.95
  İlk gönderim: 2020-10-28 | Son güncelleme: 2026-11-17
  Taranan dosyalar: PKGBUILD
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Risk Skoru: 0/100  ░░░░░░░░░░░░░░░░░░░░   [GÜVENLİ]

  ✓ Şüpheli bir bulgu tespit edilmedi.
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
```

---

## Yapılandırma, Özel YARA Kuralları ve Ortam Değişkenleri

| Yol / Değişken | Amaç |
| :--- | :--- |
| `~/.config/aurshield/config.json` | Kalıcı uygulama ayarları (otomatik tarama, hassasiyet, güvenilen paketler, hariç tutulan klasörler, dil) |
| `~/.config/aurshield/rules/*.yar` | Kullanıcının veya topluluğun ekleyebileceği özel YARA imza dosyaları |
| `~/.local/share/aurshield/db/` | Yerleşik çevrimdışı virüs imza veritabanı (~197K SHA-256 hash, ~21K C2 IP, ~3K zararlı alan adı) |
| `~/.local/share/aurshield/quarantine/` | İzole edilmiş zararlı dosyaların karantina kasası (`chmod 600` ile çalıştırılmaz hâlde) |
| `~/.local/share/aurshield/history.json` | Son 50 taramanın geçmiş kayıtları |
| `~/.config/systemd/user/aurshield-autoscan.timer` | Otomatik arka plan taraması için `systemd` zamanlayıcısı |
| `~/.config/systemd/user/aurshield-watch.service` | Gerçek zamanlı inotify izleme servisi (`aurshield watch --enable-service` ile kurulur) |
| `~/.local/share/aurshield/pause.json` | Geçici koruma duraklatma durumu (`aurshield pause` / ana ekrandaki **Korumayı Duraklat**) |
| `VIRUSTOTAL_API_KEY` *(opsiyonel)* | `aurshield hash` ve GUI dosya sorgularında VirusTotal v3 API desteğini etkinleştirir |
| `MALWAREBAZAAR_AUTH_KEY` *(opsiyonel)* | abuse.ch MalwareBazaar API anahtarı |

---

## Geliştirme ve Testler

```bash
# Tüm güvenlik testlerini çalıştır (29 entegrasyon testi)
cargo test --workspace

# Masaüstü uygulamasını geliştirme modunda çalıştır
cargo run -p aurshield-gui
```

---

## Lisans

Bu proje [MIT Lisansı](LICENSE) altında lisanslanmıştır.
