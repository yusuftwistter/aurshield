#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "[AurShield] Kaldırma için yönetici yetkisi gerekiyor (sudo ./uninstall.sh)"
  exec sudo bash "$0" "$@"
fi

echo "==> AurShield kaldırılıyor..."
rm -f /usr/local/bin/aurshield
rm -f /usr/local/bin/aurshield-gui
rm -f /usr/share/applications/org.aurshield.desktop.desktop
rm -f /usr/share/applications/aurshield.desktop
for sz in 16 22 24 32 48 64 128 256 512; do
  rm -f "/usr/share/icons/hicolor/${sz}x${sz}/apps/aurshield.png"
  rm -f "/usr/share/icons/hicolor/${sz}x${sz}/apps/org.aurshield.desktop.png"
done
rm -f /usr/share/icons/hicolor/scalable/apps/aurshield.svg
rm -f /usr/share/icons/hicolor/scalable/apps/org.aurshield.desktop.svg
rm -f /usr/share/pixmaps/aurshield.png
rm -f /usr/share/pixmaps/org.aurshield.desktop.png
rm -f /etc/pacman.d/hooks/00-aurshield.hook
rm -rf /usr/share/aurshield

echo "✓ AurShield sistem dosyaları kaldırıldı."
echo "  (Kullanıcı ayarları ve karantina kasası güvende tutuldu: ~/.config/aurshield ve ~/.local/share/aurshield)"
