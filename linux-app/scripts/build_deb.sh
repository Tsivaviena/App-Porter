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

# Optionally bundle trimmed offline GUI/runtime wheels (PyQt6 + multi-Python sip + pyelftools) inside /opt/mioport-studio/vendor
if [ "${BUNDLE_DEPS}" -eq 1 ]; then
  echo "Embarquement des dependances offline (PyQt6 allege + PyQt6-sip 3.11-3.14 + pyelftools)..."
  python3 -m pip install \
    --target "${VENDOR_DIR}" \
    --only-binary=:all: \
    --no-compile \
    --upgrade \
    "PyQt6>=6.6.0,<6.9.0" \
    "pyelftools>=0.31"

  # Add tiny PyQt6-sip binary extensions (~60 KB each) for Python 3.11, 3.12, 3.13, 3.14
  # so the single .deb works on Debian 12 (3.11), Ubuntu 24.04 (3.12), Ubuntu 25.04/25.10 (3.13), and 26.04 (3.14).
  TMP_SIP="$(mktemp -d)"
  for pyver in 3.11 3.12 3.13 3.14; do
    echo "Verification PyQt6-sip pour Python ${pyver}..."
    if python3 -m pip download \
      --dest "${TMP_SIP}" \
      --no-deps \
      --only-binary=:all: \
      --platform manylinux1_x86_64 \
      --platform manylinux2014_x86_64 \
      --platform manylinux_2_17_x86_64 \
      --platform manylinux_2_28_x86_64 \
      --platform manylinux_2_34_x86_64 \
      --python-version "${pyver}" \
      --implementation cp \
      "PyQt6-sip>=13.8,<14" >/dev/null 2>&1; then
      echo "  OK: PyQt6-sip cp${pyver}"
    else
      echo "  Ignore: pas de wheel manylinux PyQt6-sip pour Python ${pyver}"
    fi
  done
  for whl in "${TMP_SIP}"/PyQt6_sip-*.whl "${TMP_SIP}"/pyqt6_sip-*.whl; do
    [ -f "$whl" ] || continue
    python3 -c "import zipfile, sys; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])" "$whl" "${VENDOR_DIR}"
  done
  rm -rf "${TMP_SIP}"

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
      # Keep essential Qt6 plugins for BOTH X11/XCB and Wayland desktops (Ubuntu 24.04 / 25.10+)
      if [ -d "${VENDOR_DIR}/PyQt6/Qt6/plugins" ]; then
        for pdir in "${VENDOR_DIR}/PyQt6/Qt6/plugins"/*; do
          [ -d "$pdir" ] || continue
          pname="$(basename "$pdir")"
          case "$pname" in
            platforms|xcbglintegrations|wayland-decoration-client|wayland-graphics-integration-client|wayland-shell-integration|platformthemes|platforminputcontexts|imageformats)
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

  echo "Extensions PyQt6-sip embarquees :"
  ls -1 "${VENDOR_DIR}/PyQt6"/sip*.so 2>/dev/null || true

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
QT_LIB_DIR="/opt/mioport-studio/vendor/PyQt6/Qt6/lib"
QT_PLUGIN_DIR="/opt/mioport-studio/vendor/PyQt6/Qt6/plugins"
if [ -d "$QT_LIB_DIR" ]; then
  export LD_LIBRARY_PATH="${QT_LIB_DIR}${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi
if [ -d "$QT_PLUGIN_DIR" ]; then
  export QT_PLUGIN_PATH="${QT_PLUGIN_DIR}${QT_PLUGIN_PATH:+:$QT_PLUGIN_PATH}"
fi
if [ -n "${WAYLAND_DISPLAY:-}" ] && [ -z "${QT_QPA_PLATFORM:-}" ]; then
  export QT_QPA_PLATFORM="wayland;xcb"
fi

# When launched from the desktop menu (no TTY), log stderr and show an alert on failure
if [ ! -t 2 ]; then
  LOG_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/mioport-studio"
  mkdir -p "$LOG_DIR" 2>/dev/null || true
  LOG_FILE="${LOG_DIR}/launch.log"
  if ! python3 -m mioport.gui "$@" >"$LOG_FILE" 2>&1; then
    ERR_MSG="$(tail -n 12 "$LOG_FILE" 2>/dev/null || echo "Erreur au lancement de MioPort Studio.")"
    if command -v zenity >/dev/null 2>&1; then
      zenity --error --no-markup --title="MioPort Studio" --text="Impossible de demarrer l'interface graphique :\n\n${ERR_MSG}\n\nJournal : ${LOG_FILE}" 2>/dev/null || true
    elif command -v notify-send >/dev/null 2>&1; then
      notify-send -u critical "MioPort Studio" "Echec au lancement. Consultez ${LOG_FILE}" 2>/dev/null || true
    fi
    exit 1
  fi
  exit 0
fi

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
