#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WITH_HOOK=0

for arg in "$@"; do
  case "$arg" in
    --with-hook) WITH_HOOK=1 ;;
    -h|--help)
      echo "Kullanım / Usage: sudo ./install.sh [--with-hook]"
      echo "  --with-hook   Pacman PreTransaction kurulum kancasını (/etc/pacman.d/hooks/00-aurshield.hook) da kurar."
      exit 0
      ;;
  esac
done

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "[AurShield] Kurulum için yönetici yetkisi gerekiyor (sudo ./install.sh)"
  exec sudo bash "$0" "$@"
fi

echo "==> AurShield kuruluyor..."

if [[ -f "$SCRIPT_DIR/bin/aurshield" ]]; then
  install -Dm755 "$SCRIPT_DIR/bin/aurshield" /usr/local/bin/aurshield
  echo "  ✓ /usr/local/bin/aurshield"
else
  echo "Hata: bin/aurshield bulunamadı!" >&2
  exit 1
fi

if [[ -f "$SCRIPT_DIR/bin/aurshield-gui" ]]; then
  install -Dm755 "$SCRIPT_DIR/bin/aurshield-gui" /usr/local/bin/aurshield-gui
  echo "  ✓ /usr/local/bin/aurshield-gui"
fi

if [[ -f "$SCRIPT_DIR/packaging/aurshield.desktop" ]]; then
  rm -f /usr/share/applications/aurshield.desktop
  install -Dm644 "$SCRIPT_DIR/packaging/aurshield.desktop" /usr/share/applications/org.aurshield.desktop.desktop
  command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database -q /usr/share/applications || true
  echo "  ✓ /usr/share/applications/org.aurshield.desktop.desktop"
fi

if [[ -d "$SCRIPT_DIR/icons" ]]; then
  for sz in 16 22 24 32 48 64 128 512; do
    if [[ -f "$SCRIPT_DIR/icons/${sz}x${sz}.png" ]]; then
      install -Dm644 "$SCRIPT_DIR/icons/${sz}x${sz}.png" "/usr/share/icons/hicolor/${sz}x${sz}/apps/aurshield.png"
      ln -sf "aurshield.png" "/usr/share/icons/hicolor/${sz}x${sz}/apps/org.aurshield.desktop.png"
    fi
  done
  if [[ -f "$SCRIPT_DIR/icons/128x128@2x.png" ]]; then
    install -Dm644 "$SCRIPT_DIR/icons/128x128@2x.png" /usr/share/icons/hicolor/256x256/apps/aurshield.png
    ln -sf "aurshield.png" /usr/share/icons/hicolor/256x256/apps/org.aurshield.desktop.png
  fi
  if [[ -f "$SCRIPT_DIR/icons/aurshield.svg" ]]; then
    install -Dm644 "$SCRIPT_DIR/icons/aurshield.svg" /usr/share/icons/hicolor/scalable/apps/aurshield.svg
    ln -sf "aurshield.svg" /usr/share/icons/hicolor/scalable/apps/org.aurshield.desktop.svg
  fi
fi

if [[ -f "$SCRIPT_DIR/icon.png" ]]; then
  install -Dm644 "$SCRIPT_DIR/icon.png" /usr/share/pixmaps/aurshield.png
  ln -sf "aurshield.png" /usr/share/pixmaps/org.aurshield.desktop.png
  command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
  echo "  ✓ /usr/share/icons/hicolor/*/apps/aurshield.{png,svg} & /usr/share/pixmaps/aurshield.png"
fi

if [[ -f "$SCRIPT_DIR/rules/arch_linux_threats.yar" ]]; then
  install -Dm644 "$SCRIPT_DIR/rules/arch_linux_threats.yar" /usr/share/aurshield/rules/arch_linux_threats.yar
  echo "  ✓ /usr/share/aurshield/rules/arch_linux_threats.yar"
fi

if [[ -f "$SCRIPT_DIR/hooks/00-aurshield.hook" ]]; then
  install -Dm644 "$SCRIPT_DIR/hooks/00-aurshield.hook" /usr/share/aurshield/00-aurshield.hook
  if [[ "$WITH_HOOK" -eq 1 ]]; then
    install -Dm644 "$SCRIPT_DIR/hooks/00-aurshield.hook" /etc/pacman.d/hooks/00-aurshield.hook
    echo "  ✓ Pacman kurulum kancası etkinleştirildi: /etc/pacman.d/hooks/00-aurshield.hook"
  fi
fi

if [[ -n "${SUDO_USER:-}" ]]; then
  echo "==> Yerleşik virüs imza veritabanı güncelleniyor (154K+ imza)..."
  sudo -u "$SUDO_USER" /usr/local/bin/aurshield update-db || true
fi

echo ""
echo "✓ AurShield kurulumu tamamlandı!"
echo "  • Masaüstü uygulaması : aurshield-gui (veya uygulama menüsünden 'AurShield')"
echo "  • Terminal CLI        : aurshield --help"
if [[ "$WITH_HOOK" -eq 0 ]]; then
  echo "  • Pacman kancası için : aurshield-gui -> Koruma Ayarları -> 'Tek Tıkla Kur' veya:"
  echo "                          sudo install -Dm644 /usr/share/aurshield/00-aurshield.hook /etc/pacman.d/hooks/00-aurshield.hook"
fi
