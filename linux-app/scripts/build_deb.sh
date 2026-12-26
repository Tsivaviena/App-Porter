#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-1.0.0}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${ROOT_DIR}/build/deb_stage"
PKG_NAME="mioport-studio"
OUT_DEB="${ROOT_DIR}/dist/${PKG_NAME}_${VERSION}_amd64.deb"

rm -rf "${BUILD_DIR}"
mkdir -p "${ROOT_DIR}/dist"
mkdir -p "${BUILD_DIR}/DEBIAN"
mkdir -p "${BUILD_DIR}/opt/${PKG_NAME}/src"
mkdir -p "${BUILD_DIR}/usr/bin"
mkdir -p "${BUILD_DIR}/usr/share/applications"
mkdir -p "${BUILD_DIR}/usr/share/icons/hicolor/scalable/apps"
mkdir -p "${BUILD_DIR}/usr/share/doc/${PKG_NAME}"

# Copy Debian control metadata with version substitution
sed "s/@VERSION@/${VERSION}/g" "${ROOT_DIR}/packaging/deb/DEBIAN/control" > "${BUILD_DIR}/DEBIAN/control"
cp "${ROOT_DIR}/packaging/deb/DEBIAN/postinst" "${BUILD_DIR}/DEBIAN/postinst"
cp "${ROOT_DIR}/packaging/deb/DEBIAN/prerm" "${BUILD_DIR}/DEBIAN/prerm"
chmod 0755 "${BUILD_DIR}/DEBIAN/postinst" "${BUILD_DIR}/DEBIAN/prerm"

# Copy application source (excluding Python bytecode caches)
cp -r "${ROOT_DIR}/src/mioport" "${BUILD_DIR}/opt/${PKG_NAME}/src/"
find "${BUILD_DIR}/opt/${PKG_NAME}" -type d -name '__pycache__' -exec rm -rf {} +
find "${BUILD_DIR}/opt/${PKG_NAME}" -type f -name '*.py[co]' -delete
cp "${ROOT_DIR}/README.md" "${BUILD_DIR}/usr/share/doc/${PKG_NAME}/README.md"
cp "${ROOT_DIR}/packaging/mioport-studio.desktop" "${BUILD_DIR}/usr/share/applications/mioport-studio.desktop"
cp "${ROOT_DIR}/packaging/mioport-studio.svg" "${BUILD_DIR}/usr/share/icons/hicolor/scalable/apps/mioport-studio.svg"

# Install launcher wrappers
cat > "${BUILD_DIR}/usr/bin/mioport" << 'EOF'
#!/usr/bin/env bash
export PYTHONPATH="/opt/mioport-studio/src${PYTHONPATH:+:$PYTHONPATH}"
exec python3 -m mioport.cli "$@"
EOF

cat > "${BUILD_DIR}/usr/bin/mioport-gui" << 'EOF'
#!/usr/bin/env bash
export PYTHONPATH="/opt/mioport-studio/src${PYTHONPATH:+:$PYTHONPATH}"
exec python3 -m mioport.gui "$@"
EOF

chmod 0755 "${BUILD_DIR}/usr/bin/mioport" "${BUILD_DIR}/usr/bin/mioport-gui"
chmod 0644 "${BUILD_DIR}/usr/share/applications/mioport-studio.desktop"
chmod 0644 "${BUILD_DIR}/usr/share/icons/hicolor/scalable/apps/mioport-studio.svg"

# Build package using fakeroot if available to normalize root ownership
if command -v fakeroot >/dev/null 2>&1; then
  fakeroot dpkg-deb --build --root-owner-group "${BUILD_DIR}" "${OUT_DEB}"
else
  dpkg-deb --build --root-owner-group "${BUILD_DIR}" "${OUT_DEB}"
fi

echo "Built package: ${OUT_DEB}"
