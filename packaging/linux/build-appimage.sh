#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-0.1.0}"
BIN_DIR="${2:-core/target/release}"
OUT_DIR="${3:-dist}"

mkdir -p "${OUT_DIR}"
APPDIR="${OUT_DIR}/gbridge.AppDir"
rm -rf "${APPDIR}"
mkdir -p "${APPDIR}/usr/bin"

install -m 0755 "${BIN_DIR}/gbridge" "${APPDIR}/usr/bin/gbridge"
install -m 0755 "${BIN_DIR}/gbridge-daemon" "${APPDIR}/usr/bin/gbridge-daemon"
install -m 0644 "packaging/linux/gbridge.desktop" "${APPDIR}/gbridge.desktop"

cat > "${APPDIR}/AppRun" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
HERE="$(dirname "$(readlink -f "$0")")"
exec "${HERE}/usr/bin/gbridge" "$@"
EOF
chmod 0755 "${APPDIR}/AppRun"

if command -v appimagetool >/dev/null 2>&1; then
  ARCH=x86_64 appimagetool "${APPDIR}" "${OUT_DIR}/gbridge-${VERSION}-x86_64.AppImage"
  echo "Built ${OUT_DIR}/gbridge-${VERSION}-x86_64.AppImage"
else
  echo "Staged AppDir at ${APPDIR} (appimagetool not installed in environment)"
fi
