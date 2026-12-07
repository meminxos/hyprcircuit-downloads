#!/bin/bash
set -euo pipefail

VERSION="3.1.0"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="${TMPDIR:-/tmp}/hyprcircuit-build"
DIST="$ROOT/dist"
STAGE="$BUILD/hyprcircuit_${VERSION}_amd64"

rm -rf "$BUILD"
mkdir -p "$DIST" "$STAGE/DEBIAN" "$STAGE/opt/hyprcircuit" \
    "$STAGE/usr/bin" "$STAGE/usr/share/applications" \
    "$STAGE/usr/share/icons/hicolor/256x256/apps"

cp "$ROOT/linux/hyprcircuit.py" "$STAGE/opt/hyprcircuit/"
cp "$ROOT/linux/hyprcircuit" "$STAGE/opt/hyprcircuit/hyprcircuit"
cp -r "$ROOT/linux/renderer" "$STAGE/opt/hyprcircuit/"
cp -r "$ROOT/bin-linux" "$STAGE/opt/hyprcircuit/"
cp "$ROOT/icon.png" "$STAGE/usr/share/icons/hicolor/256x256/apps/hyprcircuit.png"

chmod +x "$STAGE/opt/hyprcircuit/hyprcircuit" \
    "$STAGE/opt/hyprcircuit/bin-linux/x64/xray" \
    "$STAGE/opt/hyprcircuit/bin-linux/x64/yggstack"
chmod -R a+rX "$STAGE/opt/hyprcircuit" "$STAGE/usr/share"

ln -sf /opt/hyprcircuit/hyprcircuit "$STAGE/usr/bin/hyprcircuit"
cp "$ROOT/linux/hyprcircuit.desktop" "$STAGE/usr/share/applications/hyprcircuit.desktop"

cat > "$STAGE/DEBIAN/control" <<EOF
Package: hyprcircuit
Version: $VERSION
Section: net
Priority: optional
Architecture: amd64
Maintainer: HyprCircuit <support@meminxos.ru>
Depends: python3, python3-gi, gir1.2-gtk-4.0, gir1.2-webkit-6.0, libwebkitgtk-6.0-4, xdg-utils
Description: HyprCircuit VPN client
 Native Linux client for the HyprCircuit subscription service.
EOF

chmod 755 "$STAGE/DEBIAN"
chmod 644 "$STAGE/DEBIAN/control"
dpkg-deb --root-owner-group -Zxz --build "$STAGE" "$BUILD/hyprcircuit_${VERSION}_amd64.deb"
cp "$BUILD/hyprcircuit_${VERSION}_amd64.deb" "$DIST/"

mkdir -p "$BUILD/tar/hyprcircuit"
cp -r "$STAGE/opt/hyprcircuit/." "$BUILD/tar/hyprcircuit/"
cat > "$BUILD/tar/hyprcircuit/launch.sh" <<'EOF'
#!/bin/sh
DIR="$(cd "$(dirname "$0")" && pwd)"
exec python3 "$DIR/hyprcircuit.py" "$@"
EOF
chmod +x "$BUILD/tar/hyprcircuit/launch.sh"
tar -C "$BUILD/tar" -czf "$BUILD/hyprcircuit-${VERSION}-linux-x64.tar.gz" hyprcircuit
cp "$BUILD/hyprcircuit-${VERSION}-linux-x64.tar.gz" "$DIST/"

ls -lh "$DIST"
