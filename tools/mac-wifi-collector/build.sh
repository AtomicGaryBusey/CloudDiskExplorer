#!/bin/sh
# Builds CdexpWifiCollector.app in DEST, signed ad hoc (Full Disk Access is given to that exact build).
#   tools/mac-wifi-collector/build.sh DEST
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
DEST=${1:?usage: build.sh DEST}
APP="$DEST/CdexpWifiCollector.app"
COMMIT=$(git -C "$HERE" rev-parse --short HEAD 2>/dev/null || echo unknown)
git -C "$HERE" diff --quiet HEAD -- . 2>/dev/null || COMMIT="$COMMIT+changes"   # built from uncommitted source
if [ -e "$APP" ]; then
    # kept for later macOS releases, never deleted: the old build moves aside (its Full Disk Access entry names it)
    OLD="$DEST/previous/CdexpWifiCollector-$(date +%Y%m%d-%H%M%S).app"
    mkdir -p "$DEST/previous"
    mv "$APP" "$OLD"
    echo "moved the old build to $OLD: remove its Full Disk Access entry, and add the new one"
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
    <key>CFBundleShortVersionString</key><string>1.0 (COMMIT)</string>
    <key>LSMinimumSystemVersion</key><string>13.0</string>
    <key>LSUIElement</key><true/>
</dict>
</plist>
PLIST
sed -i '' "s/(COMMIT)/($COMMIT)/" "$APP/Contents/Info.plist"
codesign --force --sign - --identifier org.cdexp.research.wificollector "$APP"
codesign --verify --strict "$APP"
echo "built $APP"
