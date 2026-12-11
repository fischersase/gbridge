#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-0.1.0}"
ARCH="${2:-amd64}"
BIN_DIR="${3:-core/target/release}"
OUT_DIR="${4:-dist}"
DESKTOP_BIN="${5:-desktop-ui/src-tauri/target/release/gbridge-desktop}"

mkdir -p "${OUT_DIR}"
STAGE="$(mktemp -d)"
trap 'rm -rf "${STAGE}"' EXIT

PKG_ROOT="${STAGE}/gbridge_${VERSION}_${ARCH}"
mkdir -p \
  "${PKG_ROOT}/DEBIAN" \
  "${PKG_ROOT}/usr/bin" \
  "${PKG_ROOT}/usr/lib/systemd/user" \
  "${PKG_ROOT}/usr/share/applications" \
  "${PKG_ROOT}/usr/share/icons/hicolor/32x32/apps" \
  "${PKG_ROOT}/usr/share/icons/hicolor/128x128/apps" \
  "${PKG_ROOT}/usr/share/icons/hicolor/256x256/apps" \
  "${PKG_ROOT}/usr/share/pixmaps" \
  "${PKG_ROOT}/usr/share/doc/gbridge"

install -m 0755 "${BIN_DIR}/gbridge" "${PKG_ROOT}/usr/bin/gbridge"
install -m 0755 "${BIN_DIR}/gbridge-daemon" "${PKG_ROOT}/usr/bin/gbridge-daemon"

DEPENDS="libc6"
if [[ -f "${DESKTOP_BIN}" ]]; then
  install -m 0755 "${DESKTOP_BIN}" "${PKG_ROOT}/usr/bin/gbridge-desktop"
  DEPENDS="libc6, libwebkit2gtk-4.1-0, libgtk-3-0t64 | libgtk-3-0, libayatana-appindicator3-1 | libappindicator3-1"
fi

install -m 0644 "packaging/linux/gbridge-daemon.service" \
  "${PKG_ROOT}/usr/lib/systemd/user/gbridge-daemon.service"
install -m 0644 "packaging/linux/gbridge.desktop" \
  "${PKG_ROOT}/usr/share/applications/gbridge.desktop"

install -m 0644 "desktop-ui/src-tauri/icons/32x32.png" \
  "${PKG_ROOT}/usr/share/icons/hicolor/32x32/apps/gbridge.png"
install -m 0644 "desktop-ui/src-tauri/icons/128x128.png" \
  "${PKG_ROOT}/usr/share/icons/hicolor/128x128/apps/gbridge.png"
install -m 0644 "desktop-ui/src-tauri/icons/icon.png" \
  "${PKG_ROOT}/usr/share/icons/hicolor/256x256/apps/gbridge.png"
install -m 0644 "desktop-ui/src-tauri/icons/128x128.png" \
  "${PKG_ROOT}/usr/share/pixmaps/gbridge.png"

cat > "${PKG_ROOT}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database -q /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi
exit 0
EOF
chmod 0755 "${PKG_ROOT}/DEBIAN/postinst"

cat > "${PKG_ROOT}/usr/share/doc/gbridge/copyright" <<'EOF'
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: gbridge
Source: https://github.com/fischersase/gbridge

Files: *
Copyright: 2026 gbridge contributors
License: MIT
EOF
chmod 0644 "${PKG_ROOT}/usr/share/doc/gbridge/copyright"

INSTALLED_SIZE="$(du -sk "${PKG_ROOT}/usr" | cut -f1)"
cat > "${PKG_ROOT}/DEBIAN/control" <<EOF
Package: gbridge
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${ARCH}
Installed-Size: ${INSTALLED_SIZE}
Depends: ${DEPENDS}
Recommends: fuse3
Maintainer: gbridge contributors <maintainers@gbridge.invalid>
Homepage: https://github.com/fischersase/gbridge
Description: Local Google Pixel continuity for Linux and Windows
 End-to-end encrypted QUIC/mTLS 1.3 desktop app, daemon, and CLI providing
 Virtual Phone Drive (FUSE3), 60 Hz Phone App Streaming, Universal Clipboard,
 2-way Screenshot Sync, and Google Account Auto-Pairing.
EOF
chmod 0644 "${PKG_ROOT}/DEBIAN/control"

DEB_PATH="${OUT_DIR}/gbridge_${VERSION}_${ARCH}.deb"
dpkg-deb --root-owner-group --build "${PKG_ROOT}" "${DEB_PATH}"
echo "Built ${DEB_PATH}"
