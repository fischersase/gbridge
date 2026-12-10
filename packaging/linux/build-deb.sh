#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-0.1.0}"
ARCH="${2:-amd64}"
BIN_DIR="${3:-core/target/release}"
OUT_DIR="${4:-dist}"

mkdir -p "${OUT_DIR}"
STAGE="$(mktemp -d)"
trap 'rm -rf "${STAGE}"' EXIT

PKG_ROOT="${STAGE}/gbridge_${VERSION}_${ARCH}"
mkdir -p \
  "${PKG_ROOT}/DEBIAN" \
  "${PKG_ROOT}/usr/bin" \
  "${PKG_ROOT}/usr/lib/systemd/user" \
  "${PKG_ROOT}/usr/share/applications" \
  "${PKG_ROOT}/usr/share/doc/gbridge"

install -m 0755 "${BIN_DIR}/gbridge" "${PKG_ROOT}/usr/bin/gbridge"
install -m 0755 "${BIN_DIR}/gbridge-daemon" "${PKG_ROOT}/usr/bin/gbridge-daemon"
install -m 0644 "packaging/linux/gbridge-daemon.service" \
  "${PKG_ROOT}/usr/lib/systemd/user/gbridge-daemon.service"
install -m 0644 "packaging/linux/gbridge.desktop" \
  "${PKG_ROOT}/usr/share/applications/gbridge.desktop"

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
Depends: libc6
Recommends: fuse3
Maintainer: gbridge contributors <maintainers@gbridge.invalid>
Homepage: https://github.com/fischersase/gbridge
Description: Local Google Pixel continuity for Linux and Windows
 End-to-end encrypted QUIC/mTLS 1.3 daemon and CLI providing Virtual Phone
 Drive (FUSE3), Universal Clipboard with password-manager protection,
 2-way Notifications, Cast My Apps, Quick Share, and USB 3 Auto-Boost.
 Zero cloud servers and zero telemetry.
EOF
chmod 0644 "${PKG_ROOT}/DEBIAN/control"

DEB_PATH="${OUT_DIR}/gbridge_${VERSION}_${ARCH}.deb"
dpkg-deb --root-owner-group --build "${PKG_ROOT}" "${DEB_PATH}"
echo "Built ${DEB_PATH}"
