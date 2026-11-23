#!/bin/sh
# Builds CdexpWifiCollector.app in DEST, signed ad hoc (Full Disk Access is given to that exact build).
#   tools/mac-cron-collector/build.sh DEST
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
DEST=${1:?usage: build.sh DEST}
APP="$DEST/CdexpWifiCollector.app"
if [ -e "$APP" ]; then
    echo "$APP exists: remove it first (and its Full Disk Access entry, which names that build)" >&2
    exit 1
fi
mkdir -p "$APP/Contents/MacOS"
xcrun swiftc -O -o "$APP/Contents/MacOS/CdexpWifiCollector" "$HERE/main.swift"
cat > "$APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key><string>org.cdexp.research.wificollector</string>
    <key>CFBundleName</key><string>CdexpWifiCollector</string>
    <key>CFBundleExecutable</key><string>CdexpWifiCollector</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleVersion</key><string>1</string>
    <key>CFBundleShortVersionString</key><string>1.0</string>
    <key>LSMinimumSystemVersion</key><string>13.0</string>
    <key>LSUIElement</key><true/>
</dict>
</plist>
PLIST
codesign --force --sign - --identifier org.cdexp.research.wificollector "$APP"
codesign --verify --strict "$APP"
echo "built $APP"
