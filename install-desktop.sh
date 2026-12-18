#!/bin/bash
set -euo pipefail
dir="$(cd "$(dirname "$0")" && pwd)"
src="${dir}/static/proxlife.png"
icon_root="${HOME}/.local/share/icons/hicolor"
python3 - "$src" "$icon_root" << 'PY'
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
rm -f "${icon_root}/icon-theme.cache"
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -f -t "${icon_root}" >/dev/null 2>&1 || true
fi
mkdir -p "${HOME}/.local/share/applications"
cat > "${HOME}/.local/share/applications/proxmox-desk.desktop" << EOF
[Desktop Entry]
Type=Application
Name=Proxlife
Comment=Управление Proxmox VE и Backup
Exec=${dir}/start.sh
Path=${dir}
Icon=proxlife
Terminal=false
Categories=System;Settings;
StartupNotify=true
StartupWMClass=proxmox-desk
EOF
update-desktop-database "${HOME}/.local/share/applications" >/dev/null 2>&1 || true
echo "Ярлык: ${HOME}/.local/share/applications/proxmox-desk.desktop"
