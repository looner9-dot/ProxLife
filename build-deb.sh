#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"

ver="$(python3 -c 'import proxmox_desk; print(proxmox_desk.__version__)')"
rel="${ver}-1"
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT

app="$stage/usr/share/proxlife"
mkdir -p "$app" "$stage/usr/bin" "$stage/DEBIAN" \
  "$stage/usr/share/applications" "$stage/usr/share/doc/proxlife"

cp -a proxmox_desk "$app/proxmox_desk"
rm -rf "$app/proxmox_desk/__pycache__"
find "$app/proxmox_desk" -name '*.pyc' -delete
cp -a static "$app/static"
cp README.md MANUAL.md "$app/"

cat > "$stage/usr/bin/proxlife" << 'EOF'
#!/bin/sh
cd /usr/share/proxlife || exit 1
exec python3 -m proxmox_desk "$@"
EOF
chmod 755 "$stage/usr/bin/proxlife"

cat > "$stage/usr/share/applications/proxlife.desktop" << 'EOF'
[Desktop Entry]
Type=Application
Name=Proxlife
Comment=Управление Proxmox VE и Backup
Exec=proxlife
Icon=proxlife
Terminal=false
Categories=System;Settings;
StartupNotify=true
StartupWMClass=proxmox-desk
EOF

python3 - "$app/static/proxlife.png" "$stage/usr/share/icons/hicolor" << 'PY'
import sys
from pathlib import Path
from PIL import Image
src = Image.open(sys.argv[1]).convert("RGBA")
root = Path(sys.argv[2])
for size in (48, 64, 128, 256, 512):
    dest = root / f"{size}x{size}" / "apps" / "proxlife.png"
    dest.parent.mkdir(parents=True, exist_ok=True)
    src.resize((size, size), Image.Resampling.LANCZOS).save(dest)
PY

size="$(du -sk "$stage/usr" | cut -f1)"
cat > "$stage/DEBIAN/control" << EOF
Package: proxlife
Version: ${rel}
Section: admin
Priority: optional
Architecture: all
Depends: python3 (>= 3.10), python3-gi, gir1.2-gtk-3.0, gir1.2-webkit2-4.1
Maintainer: DevDestroyer <looner9@gmail.com>
Installed-Size: ${size}
Description: local desk for Proxmox VE and Backup
 Listens on 127.0.0.1. Cluster, node and Backup server are added by hand.
EOF

cat > "$stage/usr/share/doc/proxlife/copyright" << 'EOF'
Proxlife
Copyright 2026 DevDestroyer <looner9@gmail.com>

Код программы принадлежит автору. Копирование запрещено.

noVNC: static/vendor/novnc/LICENSE.txt (MPL-2.0).
xterm.js: MIT, https://github.com/xtermjs/xterm.js
EOF

when="$(date -R)"
cat > "$stage/usr/share/doc/proxlife/changelog.Debian" << EOF
proxlife (${rel}) unstable; urgency=medium

  * Ubuntu package.

 -- DevDestroyer <looner9@gmail.com>  ${when}
EOF
gzip -n -9 "$stage/usr/share/doc/proxlife/changelog.Debian"

cat > "$stage/DEBIAN/postinst" << 'EOF'
#!/bin/sh
set -e
if [ "$1" = "configure" ]; then
  if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || true
  fi
  if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
  fi
fi
EOF
cat > "$stage/DEBIAN/postrm" << 'EOF'
#!/bin/sh
set -e
if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
  if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || true
  fi
  if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
  fi
fi
EOF
chmod 755 "$stage/DEBIAN/postinst" "$stage/DEBIAN/postrm"

(
  cd "$stage"
  find usr -type f -print0 | sort -z | xargs -0 md5sum
) > "$stage/DEBIAN/md5sums"

find "$stage" -type d -exec chmod 755 {} +
find "$stage" -type f -exec chmod 644 {} +
chmod 755 "$stage/usr/bin/proxlife" "$stage/DEBIAN/postinst" "$stage/DEBIAN/postrm"

mkdir -p dist
out="dist/proxlife_${rel}_all.deb"
dpkg-deb --root-owner-group -Zxz --build "$stage" "$out"
echo "$out"
