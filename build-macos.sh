#!/bin/bash
# Собирает ProxLife.app и DMG на macOS.
# Нужен Python 3.10+ и зависимости: pip install -r requirements-desktop.txt
set -euo pipefail
cd "$(dirname "$0")"

PY="${PYTHON:-}"
if [ -z "$PY" ]; then
  if [ -x .venv/bin/python ]; then PY=".venv/bin/python"; else PY="python3"; fi
fi

ver="$("$PY" -c 'import proxmox_desk; print(proxmox_desk.__version__)')"
arch="$("$PY" -c 'import platform; m=platform.machine(); print("arm64" if m=="arm64" else "x86_64")')"
root="$PWD"
work="$root/build/macos"
rm -rf "$work" "$root/dist/ProxLife.app" "$root/dist/ProxLife-${ver}-macOS-${arch}.dmg"
mkdir -p "$work"

# --- иконка .icns из static/proxlife.png ---
iconset="$work/ProxLife.iconset"
mkdir -p "$iconset"
for size in 16 32 128 256 512; do
  sips -z "$size" "$size" static/proxlife.png --out "$iconset/icon_${size}x${size}.png" >/dev/null
  double=$((size * 2))
  sips -z "$double" "$double" static/proxlife.png --out "$iconset/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil -c icns "$iconset" -o "$work/ProxLife.icns"

# --- сборка .app (onedir) ---
"$PY" -m PyInstaller \
  --noconfirm --clean --windowed --onedir \
  --name ProxLife \
  --icon "$work/ProxLife.icns" \
  --osx-bundle-identifier com.proxlife.app \
  --add-data "$root/static:static" \
  --collect-all webview \
  --hidden-import proxmox_desk.mcp_server \
  --distpath "$root/dist" --workpath "$work/pyinstaller" --specpath "$work" \
  "$root/packaging/entry.py"

plist="dist/ProxLife.app/Contents/Info.plist"
/usr/libexec/PlistBuddy -c "Set :CFBundleName ProxLife" "$plist" 2>/dev/null || true
/usr/libexec/PlistBuddy -c "Add :CFBundleDisplayName string ProxLife" "$plist" 2>/dev/null || \
  /usr/libexec/PlistBuddy -c "Set :CFBundleDisplayName ProxLife" "$plist"
/usr/libexec/PlistBuddy -c "Add :CFBundleShortVersionString string ${ver}" "$plist" 2>/dev/null || \
  /usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString ${ver}" "$plist"
/usr/libexec/PlistBuddy -c "Add :CFBundleVersion string ${ver}" "$plist" 2>/dev/null || \
  /usr/libexec/PlistBuddy -c "Set :CFBundleVersion ${ver}" "$plist"
/usr/libexec/PlistBuddy -c "Add :NSHighResolutionCapable bool true" "$plist" 2>/dev/null || true
/usr/libexec/PlistBuddy -c "Add :NSAppTransportSecurity dict" "$plist" 2>/dev/null || true
/usr/libexec/PlistBuddy -c "Add :NSAppTransportSecurity:NSAllowsLocalNetworking bool true" "$plist" 2>/dev/null || true

# --- ad-hoc подпись (без Apple Developer ID) ---
codesign --force --deep --sign - dist/ProxLife.app

# --- DMG ---
stage="$work/dmg"
mkdir -p "$stage"
cp -R dist/ProxLife.app "$stage/ProxLife.app"
ln -s /Applications "$stage/Applications"
dmg="dist/ProxLife-${ver}-macOS-${arch}.dmg"
hdiutil create -volname "ProxLife ${ver}" -srcfolder "$stage" -ov -format UDZO "$dmg" >/dev/null

echo "Готово:"
echo "  dist/ProxLife.app"
echo "  $dmg"
