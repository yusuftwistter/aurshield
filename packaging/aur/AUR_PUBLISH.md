# AurShield'ı Resmi AUR'a Yayınlama Rehberi (`paru -S aurshield` / `yay -S aurshield-bin`)

Kullanıcıların herhangi bir Arch Linux tabanlı sistemde doğrudan `paru -S aurshield` veya `yay -S aurshield-bin` yazarak kurulum yapabilmesi için paket tariflerinin resmi [Arch User Repository (aur.archlinux.org)](https://aur.archlinux.org) sunucusuna yüklenmesi gerekir.

Bu dizinde AUR standartlarına tam uyumlu **3 paket tarifi** hazırdır:

| Klasör / Dosya | AUR Paket Adı | Açıklama |
| :--- | :--- | :--- |
| `packaging/aur/aurshield/PKGBUILD` | `aurshield` | Kararlı sürüm etiketinden (`vX.Y.Z`) kaynak kodla derlenen resmi paket |
| `packaging/aur/aurshield-bin/PKGBUILD` | `aurshield-bin` | GitHub Releases'tan hazır ikili indiren, saniyeler içinde kurulan paket |
| `packaging/aur/PKGBUILD` | `aurshield-git` / `aurshield-gui-git` | `main` dalından derlenen bölünmüş CLI & GUI geliştirme paketi |

---

## Adım 1: GitHub Deposunu Herkese Açık (Public) Yapın

AUR herkesin kaynak arşivini anonim olarak indirebilmesini gerektirir. Depo **Private** durumdayken `makepkg` kaynak indiremez.

* GitHub → `yusuftwistter/aurshield` → **Settings → Danger Zone → Change visibility → Make public**
* (Veya `gh repo edit yusuftwistter/aurshield --visibility public`)

---

## Adım 2: AUR Hesabı & SSH Anahtarı Ayarlayın (Tek Seferlik)

1. [https://aur.archlinux.org/register](https://aur.archlinux.org/register) üzerinden hesap açın.
2. Kendi Arch Linux bilgisayarınızda bir SSH anahtarı üretin (mevcutsa atlayın):
   ```bash
   ssh-keygen -t ed25519 -f ~/.ssh/aur -C "aur@aurshield"
   cat ~/.ssh/aur.pub
   ```
3. `~/.ssh/aur.pub` içeriğini AUR profil ayarlarınızdaki **SSH Public Key** alanına yapıştırın.
4. `~/.ssh/config` dosyasına şu bloğu ekleyin:
   ```sshconfig
   Host aur.archlinux.org
     IdentityFile ~/.ssh/aur
     User aur
   ```

---

## Adım 3: `.SRCINFO` Üretip AUR'a Gönderin (`aurshield` ve `aurshield-bin`)

### A) `aurshield-bin` (En Hızlı Kurulum — Önerilen İlk Yayın)
```bash
git clone ssh://aur@aur.archlinux.org/aurshield-bin.git /tmp/aur-aurshield-bin
cp packaging/aur/aurshield-bin/PKGBUILD /tmp/aur-aurshield-bin/PKGBUILD
cd /tmp/aur-aurshield-bin

# SHA-256 doğrulaması ve zorunlu .SRCINFO üretimi
updpkgsums
makepkg --printsrcinfo > .SRCINFO

# Yerel test derlemesi (opsiyonel ama önerilir)
makepkg -s --cleanbuild

# AUR'a yayınla
git add PKGBUILD .SRCINFO
git commit -m "Initial upload: aurshield-bin 0.2.0"
git push -u origin master
```

### B) `aurshield` (Kararlı Kaynak Sürümü)
```bash
git clone ssh://aur@aur.archlinux.org/aurshield.git /tmp/aur-aurshield
cp packaging/aur/aurshield/PKGBUILD /tmp/aur-aurshield/PKGBUILD
cd /tmp/aur-aurshield

# Tag arşivinin gerçek SHA-256 özetini otomatik doldur (SKIP kalmamalı)
updpkgsums
makepkg --printsrcinfo > .SRCINFO

# Yerel test derlemesi (opsiyonel ama önerilir)
makepkg -s --cleanbuild

# AUR'a yayınla
git add PKGBUILD .SRCINFO
git commit -m "Initial upload: aurshield 0.2.0"
git push -u origin master
```

> **Not:** `updpkgsums` komutu Arch Linux'ta `pacman-contrib` paketinden gelir (`sudo pacman -S --needed base-devel pacman-contrib`).

---

## Yayın Sonrası Kurulum Testi

Yayınladığınız andan itibaren tüm Arch Linux kullanıcıları doğrudan şu komutlarla kurabilir:

```bash
# Hazır ikili (derleme beklemeden ~5 saniyede):
paru -S aurshield-bin
# veya
yay -S aurshield-bin

# Kaynaktan derleyerek:
paru -S aurshield
```

## Yeni Sürüm Çıkınca AUR Güncelleme
1. GitHub'da yeni sürüm etiketi (`v0.1.2` vb.) oluşturup Release workflow'unun bitmesini bekleyin.
2. İlgili `PKGBUILD` içinde `pkgver=0.1.2` ve `pkgrel=1` yapın.
3. `updpkgsums && makepkg --printsrcinfo > .SRCINFO` çalıştırıp `git commit` + `git push` yapın.
