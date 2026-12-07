#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
VERSION="3.1.0"
TARGET="${1:-$(uname -m)}"
if [ "$TARGET" = "x86_64" ]; then TARGET="x64"; fi
if [ "$TARGET" != "arm64" ] && [ "$TARGET" != "x64" ]; then
    echo "unsupported arch: $TARGET" >&2
    exit 1
fi
SWIFT_ARCH="$TARGET"
if [ "$TARGET" = "x64" ]; then SWIFT_ARCH="x86_64"; fi

BUILD="$ROOT/.build"
DIST="$ROOT/dist"
APP="$BUILD/HyprCircuit.app"
BIN_SRC="$ROOT/bin-mac/$TARGET"

if [ ! -x "$BIN_SRC/xray" ]; then
    echo "missing $BIN_SRC/xray (download runtime-mac-$TARGET.tar.gz)" >&2
    exit 1
fi
if [ ! -f "$ROOT/renderer/index.html" ]; then
    echo "missing renderer" >&2
    exit 1
fi

cd "$ROOT"
swift build -c release --arch "$SWIFT_ARCH"
BIN_PATH="$(swift build -c release --arch "$SWIFT_ARCH" --show-bin-path)"

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN_PATH/HyprCircuit" "$APP/Contents/MacOS/HyprCircuit"
cp "$ROOT/Info.plist" "$APP/Contents/Info.plist"
cp -r "$ROOT/renderer" "$APP/Contents/Resources/renderer"
cp "$ROOT/icon.png" "$APP/Contents/Resources/icon.png"
cp -r "$BIN_SRC" "$APP/Contents/Resources/bin"

ICONSET="$BUILD/icon.iconset"
rm -rf "$ICONSET"
mkdir -p "$ICONSET"
for size in 16 32 64 128 256 512; do
    sips -z "$size" "$size" "$ROOT/icon.png" --out "$ICONSET/icon_${size}x${size}.png" >/dev/null
    double=$((size * 2))
    sips -z "$double" "$double" "$ROOT/icon.png" --out "$ICONSET/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/icon.icns"

mkdir -p "$DIST"
codesign --force --deep --sign - "$APP" >/dev/null 2>&1 || true

rm -f "$DIST/HyprCircuit-${VERSION}-${TARGET}.dmg"
hdiutil create -volname "HyprCircuit" -srcfolder "$APP" -ov -format UDZO \
    "$DIST/HyprCircuit-${VERSION}-${TARGET}.dmg" >/dev/null

rm -f "$DIST/HyprCircuit-${VERSION}-${TARGET}.zip"
ditto -c -k --sequesterRsrc --keepParent "$APP" "$DIST/HyprCircuit-${VERSION}-${TARGET}.zip"

ls -lh "$DIST"
