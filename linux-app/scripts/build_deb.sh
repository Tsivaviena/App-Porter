#!/usr/bin/env bash
set -euo pipefail

VERSION="1.0.0"
BUNDLE_DEPS=0

for arg in "$@"; do
  case "$arg" in
    --bundle-deps)
      BUNDLE_DEPS=1
      ;;
    *)
      VERSION="$arg"
      ;;
  esac
done

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${ROOT_DIR}/build/deb_stage"
PKG_NAME="mioport-studio"
VENDOR_DIR="${BUILD_DIR}/opt/${PKG_NAME}/vendor"
OUT_DEB="${ROOT_DIR}/dist/${PKG_NAME}_${VERSION}_amd64.deb"

rm -rf "${BUILD_DIR}"
mkdir -p "${ROOT_DIR}/dist"
mkdir -p "${BUILD_DIR}/DEBIAN"
mkdir -p "${BUILD_DIR}/opt/${PKG_NAME}/src"
mkdir -p "${VENDOR_DIR}"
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

# Optionally bundle trimmed offline GUI/runtime wheels (PyQt6 + pyelftools) inside /opt/mioport-studio/vendor
if [ "${BUNDLE_DEPS}" -eq 1 ]; then
  echo "Embarquement des dependances offline (PyQt6 allege + pyelftools)..."
  python3 -m pip install \
    --target "${VENDOR_DIR}" \
    --only-binary=:all: \
    --no-compile \
    --upgrade \
    "PyQt6>=6.6.0,<6.9.0" \
    "pyelftools>=0.31"

  # Remove unused heavy PyQt6 bindings, stubs, headers, and translations
  if [ -d "${VENDOR_DIR}/PyQt6" ]; then
    find "${VENDOR_DIR}/PyQt6" -maxdepth 1 -type f \( -name '*.pyi' -o -name '*.so' \) | while read -r f; do
      base="$(basename "$f")"
      case "$base" in
        QtCore.abi3.so|QtGui.abi3.so|QtWidgets.abi3.so|sip*.so)
          ;;
        *)
          rm -f "$f"
          ;;
      esac
    done
    rm -rf "${VENDOR_DIR}/PyQt6/bindings" "${VENDOR_DIR}/PyQt6/uic" "${VENDOR_DIR}/PyQt6/lupdate"
    if [ -d "${VENDOR_DIR}/PyQt6/Qt6" ]; then
      rm -rf "${VENDOR_DIR}/PyQt6/Qt6/translations" "${VENDOR_DIR}/PyQt6/Qt6/qml" "${VENDOR_DIR}/PyQt6/Qt6/libexec"
      # Keep only essential Qt6 plugins (platforms/xcb + offscreen + wayland if present + xcbglintegrations + platformthemes)
      if [ -d "${VENDOR_DIR}/PyQt6/Qt6/plugins" ]; then
        for pdir in "${VENDOR_DIR}/PyQt6/Qt6/plugins"/*; do
          [ -d "$pdir" ] || continue
          pname="$(basename "$pdir")"
          case "$pname" in
            platforms|xcbglintegrations|platformthemes|platforminputcontexts|imageformats)
              ;;
            *)
              rm -rf "$pdir"
              ;;
          esac
        done
      fi
      # Surgically prune unused Qt6 shared libraries by tracing real DT_NEEDED closure
      PYTHONPATH="${ROOT_DIR}/src" python3 - "${VENDOR_DIR}/PyQt6" << 'PYEOF'
import sys
from collections import deque
from pathlib import Path
from mioport.elf_reader import read_elf_info

pyqt_dir = Path(sys.argv[1])
lib_dir = pyqt_dir / "Qt6" / "lib"
if not lib_dir.is_dir():
    sys.exit(0)

lib_map = {p.name: p for p in lib_dir.iterdir() if p.is_file() and ".so" in p.name}
roots = []
for name in ("QtCore.abi3.so", "QtGui.abi3.so", "QtWidgets.abi3.so"):
    p = pyqt_dir / name
    if p.is_file():
        roots.append(p)
plugins_dir = pyqt_dir / "Qt6" / "plugins"
if plugins_dir.is_dir():
    for p in plugins_dir.rglob("*.so"):
        roots.append(p)

keep = set()
queue = deque(roots)
visited = set()

while queue:
    cur = queue.popleft()
    if cur in visited:
        continue
    visited.add(cur)
    info = read_elf_info(cur)
    for needed in info.needed:
        if needed in lib_map:
            dep = lib_map[needed]
            keep.add(needed)
            real = dep.resolve()
            if real.parent == lib_dir:
                keep.add(real.name)
            if dep not in visited:
                queue.append(dep)

# Delete only truly unreferenced files and symlinks
removed_bytes = 0
for p in list(lib_dir.iterdir()):
    if p.name in keep:
        continue
    if p.is_symlink():
        if p.resolve().name not in keep:
            p.unlink()
    elif p.is_file():
        removed_bytes += p.stat().st_size
        p.unlink()

print(f"Qt6 libs conservees: {len(keep)} | Espace libere: {removed_bytes // (1024 * 1024)} Mo")
PYEOF
    fi
  fi

  # Clean caches & dist-info bloat
  find "${VENDOR_DIR}" -type d \( -name '__pycache__' -o -name 'bin' \) -exec rm -rf {} + 2>/dev/null || true
  find "${VENDOR_DIR}" -type f -name '*.py[co]' -delete
fi

# Install launcher wrappers (prepend bundled vendor dir when present)
cat > "${BUILD_DIR}/usr/bin/mioport" << 'EOF'
#!/usr/bin/env bash
export PYTHONPATH="/opt/mioport-studio/src:/opt/mioport-studio/vendor${PYTHONPATH:+:$PYTHONPATH}"
exec python3 -m mioport.cli "$@"
EOF

cat > "${BUILD_DIR}/usr/bin/mioport-gui" << 'EOF'
#!/usr/bin/env bash
export PYTHONPATH="/opt/mioport-studio/src:/opt/mioport-studio/vendor${PYTHONPATH:+:$PYTHONPATH}"
exec python3 -m mioport.gui "$@"
EOF

chmod 0755 "${BUILD_DIR}/usr/bin/mioport" "${BUILD_DIR}/usr/bin/mioport-gui"
chmod 0644 "${BUILD_DIR}/usr/share/applications/mioport-studio.desktop"
chmod 0644 "${BUILD_DIR}/usr/share/icons/hicolor/scalable/apps/mioport-studio.svg"

# Build package using xz -9 compression to stay strictly under 70 MB
if command -v fakeroot >/dev/null 2>&1; then
  fakeroot dpkg-deb -Zxz -z9 --build --root-owner-group "${BUILD_DIR}" "${OUT_DEB}"
else
  dpkg-deb -Zxz -z9 --build --root-owner-group "${BUILD_DIR}" "${OUT_DEB}"
fi

echo "Built package: ${OUT_DEB} ($(stat -c%s "${OUT_DEB}") bytes)"
