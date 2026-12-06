#!/usr/bin/env bash
# Build a native macOS Sentinel-PCC.app bundle (Spotlight / Dock / Finder compatible)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
OUTPUT_DIR="${REPO_ROOT}/dist"
INSTALL_TO_APPS=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --output)
      [[ $# -ge 2 ]] || { echo "Missing value for --output" >&2; exit 2; }
      OUTPUT_DIR="$2"
      shift 2
      ;;
    --install)
      INSTALL_TO_APPS=1
      shift
      ;;
    -h|--help)
      echo "Usage: $0 [--output DIR] [--install]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

APP_BUNDLE="${OUTPUT_DIR}/Sentinel-PCC.app"
rm -rf "${APP_BUNDLE}"
mkdir -p "${APP_BUNDLE}/Contents/MacOS" "${APP_BUNDLE}/Contents/Resources"

cat >"${APP_BUNDLE}/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleDisplayName</key>
  <string>Sentinel-PCC</string>
  <key>CFBundleExecutable</key>
  <string>Sentinel-PCC</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
  <key>CFBundleIdentifier</key>
  <string>io.trivora.sentinel-pcc</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>Sentinel-PCC</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>0.1.0</string>
  <key>CFBundleVersion</key>
  <string>1</string>
  <key>LSApplicationCategoryType</key>
  <string>public.app-category.developer-tools</string>
  <key>LSMinimumSystemVersion</key>
  <string>12.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
  <key>CFBundleURLTypes</key>
  <array>
    <dict>
      <key>CFBundleURLName</key>
      <string>Sentinel-PCC Console</string>
      <key>CFBundleURLSchemes</key>
      <array>
        <string>sentinel-pcc</string>
      </array>
    </dict>
  </array>
</dict>
</plist>
PLIST

if [[ -f "${REPO_ROOT}/desktop/resources/icon.icns" ]]; then
  cp "${REPO_ROOT}/desktop/resources/icon.icns" "${APP_BUNDLE}/Contents/Resources/AppIcon.icns"
fi

cat >"${APP_BUNDLE}/Contents/MacOS/Sentinel-PCC" <<EOF
#!/usr/bin/env bash
set -euo pipefail
exec "${REPO_ROOT}/launchers/macos/Sentinel-PCC.command" "\$@"
EOF
chmod +x "${APP_BUNDLE}/Contents/MacOS/Sentinel-PCC" "${REPO_ROOT}/launchers/macos/Sentinel-PCC.command"

echo "Built macOS app bundle at ${APP_BUNDLE}"

if [[ "${INSTALL_TO_APPS}" -eq 1 ]]; then
  DEST="/Applications/Sentinel-PCC.app"
  if [[ ! -w "/Applications" ]]; then
    DEST="${HOME}/Applications/Sentinel-PCC.app"
    mkdir -p "${HOME}/Applications"
  fi
  rm -rf "${DEST}"
  cp -R "${APP_BUNDLE}" "${DEST}"
  echo "Installed macOS app to ${DEST}"
fi
