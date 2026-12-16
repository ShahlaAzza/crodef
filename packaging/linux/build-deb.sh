#!/usr/bin/env bash
set -euo pipefail
umask 022

# Build a Debian (.deb) package for Crodef (GUI + headless crodef-cli + systemd background service).
#
# Usage:
#   packaging/linux/build-deb.sh \
#     --bundle-dir app/build/linux/x64/release/bundle \
#     --cli-bin core/target/release/crodef-cli \
#     --output app/dist/crodef-v0.1.0-linux-x64.deb \
#     [--version 0.1.0] [--arch amd64]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

BUNDLE_DIR=""
CLI_BIN=""
OUTPUT_DEB=""
VERSION=""
ARCH="amd64"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bundle-dir) BUNDLE_DIR="$2"; shift 2 ;;
    --cli-bin)    CLI_BIN="$2"; shift 2 ;;
    --output)     OUTPUT_DEB="$2"; shift 2 ;;
    --version)    VERSION="$2"; shift 2 ;;
    --arch)       ARCH="$2"; shift 2 ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if [[ -z "${BUNDLE_DIR}" || -z "${CLI_BIN}" || -z "${OUTPUT_DEB}" ]]; then
  echo "Usage: $0 --bundle-dir <dir> --cli-bin <path> --output <file.deb> [--version <ver>] [--arch <arch>]" >&2
  exit 2
fi

if [[ ! -f "${BUNDLE_DIR}/crodef" ]]; then
  echo "Error: Flutter Linux binary not found at ${BUNDLE_DIR}/crodef" >&2
  exit 1
fi

if [[ ! -f "${CLI_BIN}" ]]; then
  echo "Error: crodef-cli binary not found at ${CLI_BIN}" >&2
  exit 1
fi

if [[ -z "${VERSION}" ]]; then
  # Extract semantic version from app/pubspec.yaml (strip +build suffix and leading v).
  VERSION="$(grep -E '^version:' "${REPO_ROOT}/app/pubspec.yaml" | head -n1 | awk '{print $2}' | cut -d'+' -f1)"
fi
VERSION="${VERSION#v}"
if [[ ! "${VERSION}" =~ ^[0-9] ]]; then
  VERSION="0.1.0"
fi

STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "${STAGE_DIR}"' EXIT

PKG_ROOT="${STAGE_DIR}/crodef_${VERSION}_${ARCH}"
mkdir -p \
  "${PKG_ROOT}/DEBIAN" \
  "${PKG_ROOT}/etc/xdg/autostart" \
  "${PKG_ROOT}/opt/crodef" \
  "${PKG_ROOT}/usr/bin" \
  "${PKG_ROOT}/usr/lib/systemd/user" \
  "${PKG_ROOT}/usr/share/applications" \
  "${PKG_ROOT}/usr/share/pixmaps"

# Copy Flutter Linux bundle into /opt/crodef
cp -a "${BUNDLE_DIR}/." "${PKG_ROOT}/opt/crodef/"
chmod 0755 "${PKG_ROOT}/opt/crodef/crodef"

# Install headless daemon / CLI binary
install -m 0755 "${CLI_BIN}" "${PKG_ROOT}/usr/bin/crodef-cli"

# Wrapper/symlink for GUI entrypoint
ln -s /opt/crodef/crodef "${PKG_ROOT}/usr/bin/crodef"

# Install systemd user service, desktop entries, and exact-size hicolor + pixmap icons
install -m 0644 "${SCRIPT_DIR}/crodef.service" "${PKG_ROOT}/usr/lib/systemd/user/crodef.service"
install -m 0644 "${SCRIPT_DIR}/dev.crodef.app.desktop" "${PKG_ROOT}/usr/share/applications/dev.crodef.app.desktop"
install -m 0644 "${SCRIPT_DIR}/dev.crodef.app.autostart.desktop" "${PKG_ROOT}/etc/xdg/autostart/dev.crodef.app.desktop"

python3 - "${REPO_ROOT}" "${PKG_ROOT}" <<'PY'
import os
import shutil
import struct
import sys

repo_root, pkg_root = sys.argv[1], sys.argv[2]
hicolor_root = os.path.join(pkg_root, 'usr', 'share', 'icons', 'hicolor')
pixmaps_dir = os.path.join(pkg_root, 'usr', 'share', 'pixmaps')
os.makedirs(pixmaps_dir, exist_ok=True)

PNG_SIG = b'\x89PNG\r\n\x1a\n'
installed_sizes = set()


def png_dimensions(data: bytes):
    if len(data) < 24 or data[:8] != PNG_SIG or data[12:16] != b'IHDR':
        return None
    return struct.unpack('>II', data[16:24])


def write_icon_bytes(size: int, data: bytes):
    apps_dir = os.path.join(hicolor_root, f'{size}x{size}', 'apps')
    os.makedirs(apps_dir, exist_ok=True)
    primary = os.path.join(apps_dir, 'dev.crodef.app.png')
    with open(primary, 'wb') as f:
        f.write(data)
    os.chmod(primary, 0o644)
    alias = os.path.join(apps_dir, 'crodef.png')
    if os.path.lexists(alias):
        os.unlink(alias)
    os.symlink('dev.crodef.app.png', alias)
    installed_sizes.add(size)


def install_png_file(path: str, expected_sizes=None, skip_if_present=False):
    if not os.path.isfile(path):
        return
    with open(path, 'rb') as f:
        data = f.read()
    dims = png_dimensions(data)
    if dims is None or dims[0] != dims[1]:
        raise SystemExit(f'Invalid or non-square PNG icon: {path}')
    size = dims[0]
    if expected_sizes is not None and size not in expected_sizes:
        raise SystemExit(f'Unexpected PNG size {size} for {path}; expected {expected_sizes}')
    if skip_if_present and size in installed_sizes:
        return
    write_icon_bytes(size, data)


# 1. Extract exact-size PNG frames (16, 32, 48, 64, 128, 256) from Windows ICO.
ico_path = os.path.join(repo_root, 'app', 'windows', 'runner', 'resources', 'app_icon.ico')
if os.path.isfile(ico_path):
    with open(ico_path, 'rb') as f:
        ico_data = f.read()
    _, typ, count = struct.unpack_from('<HHH', ico_data, 0)
    if typ != 1 or count == 0:
        raise SystemExit(f'Invalid ICO header in {ico_path}')
    for i in range(count):
        w, h, _cc, _res, _planes, _bpp, size_bytes, offset = struct.unpack_from('<BBBBHHII', ico_data, 6 + i * 16)
        frame = ico_data[offset:offset + size_bytes]
        dims = png_dimensions(frame)
        if dims is not None and dims[0] == dims[1] and dims[0] in {16, 32, 48, 64, 128, 256}:
            write_icon_bytes(dims[0], frame)

# 2. Install 192x192 PNG from tray icon (fallback to Android xxxhdpi).
tray_png = os.path.join(repo_root, 'app', 'assets', 'icons', 'crodef_tray.png')
xxxhdpi_png = os.path.join(repo_root, 'app', 'android', 'app', 'src', 'main', 'res', 'mipmap-xxxhdpi', 'ic_launcher.png')
install_png_file(tray_png if os.path.isfile(tray_png) else xxxhdpi_png, expected_sizes={192})

# 3. Install Android mipmap sizes (48 fallback if absent from ICO, plus 72 and 96).
res_dir = os.path.join(repo_root, 'app', 'android', 'app', 'src', 'main', 'res')
install_png_file(os.path.join(res_dir, 'mipmap-mdpi', 'ic_launcher.png'), expected_sizes={48}, skip_if_present=True)
install_png_file(os.path.join(res_dir, 'mipmap-hdpi', 'ic_launcher.png'), expected_sizes={72})
install_png_file(os.path.join(res_dir, 'mipmap-xhdpi', 'ic_launcher.png'), expected_sizes={96})

if 256 not in installed_sizes and 192 not in installed_sizes:
    raise SystemExit('Failed to install either 256x256 or 192x192 Crodef icon')

# 4. Install largest icon (prefer 256, fallback 192, else max) into /usr/share/pixmaps.
pixmap_size = 256 if 256 in installed_sizes else (192 if 192 in installed_sizes else max(installed_sizes))
src_pixmap = os.path.join(hicolor_root, f'{pixmap_size}x{pixmap_size}', 'apps', 'dev.crodef.app.png')
dst_pixmap = os.path.join(pixmaps_dir, 'dev.crodef.app.png')
shutil.copyfile(src_pixmap, dst_pixmap)
os.chmod(dst_pixmap, 0o644)
pixmap_alias = os.path.join(pixmaps_dir, 'crodef.png')
if os.path.lexists(pixmap_alias):
    os.unlink(pixmap_alias)
os.symlink('dev.crodef.app.png', pixmap_alias)
PY

INSTALLED_SIZE="$(du -sk "${PKG_ROOT}" | awk '{print $1}')"

cat > "${PKG_ROOT}/DEBIAN/control" <<EOF
Package: crodef
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Installed-Size: ${INSTALLED_SIZE}
Depends: fuse3, libgtk-3-0 | libgtk-3-0t64, libayatana-appindicator3-1 | libappindicator3-1, systemd
Maintainer: Crodef Contributors <https://github.com/ShahlaAzza/crodef>
Homepage: https://github.com/ShahlaAzza/crodef
Description: Crodef LAN-only cross-device P2P filesystem
 Crodef bridges Linux, Windows, and Android devices directly into native OS
 file explorers over LAN without cloud relays or external accounts.
 Includes the desktop GUI (/usr/bin/crodef), headless daemon (/usr/bin/crodef-cli),
 and a systemd background service (crodef.service) that can start automatically
 at boot even before desktop login.
EOF

printf '/etc/xdg/autostart/dev.crodef.app.desktop\n' > "${PKG_ROOT}/DEBIAN/conffiles"
chmod 0644 "${PKG_ROOT}/DEBIAN/conffiles"

cat > "${PKG_ROOT}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e

if [ "$1" = "configure" ]; then
  # Enable crodef.service globally for user sessions by default.
  if command -v systemctl >/dev/null 2>&1; then
    systemctl --global enable crodef.service >/dev/null 2>&1 || true
  fi

  # Enable linger and start the background daemon for the installing user so
  # Crodef starts automatically at boot even before desktop login.
  TARGET_USER="${SUDO_USER:-}"
  if [ -z "${TARGET_USER}" ] || [ "${TARGET_USER}" = "root" ]; then
    TARGET_USER="$(awk -F: '$3 >= 1000 && $3 < 65534 && $7 !~ /(nologin|false)$/ {print $1; exit}' /etc/passwd || true)"
  fi

  if [ -n "${TARGET_USER}" ] && id "${TARGET_USER}" >/dev/null 2>&1; then
    TARGET_UID="$(id -u "${TARGET_USER}")"
    if command -v loginctl >/dev/null 2>&1; then
      loginctl enable-linger "${TARGET_USER}" >/dev/null 2>&1 || true
    fi
    if command -v systemctl >/dev/null 2>&1 && [ -d "/run/user/${TARGET_UID}" ]; then
      su - "${TARGET_USER}" -s /bin/sh -c \
        "XDG_RUNTIME_DIR=/run/user/${TARGET_UID} DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/${TARGET_UID}/bus systemctl --user daemon-reload && XDG_RUNTIME_DIR=/run/user/${TARGET_UID} DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/${TARGET_UID}/bus systemctl --user enable --now crodef.service" \
        >/dev/null 2>&1 || true
    fi
  fi

  if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications >/dev/null 2>&1 || true
  fi
  if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor >/dev/null 2>&1 || true
  fi
  if command -v update-icon-caches >/dev/null 2>&1; then
    update-icon-caches /usr/share/icons/hicolor >/dev/null 2>&1 || true
  fi
fi

exit 0
EOF
chmod 0755 "${PKG_ROOT}/DEBIAN/postinst"

cat > "${PKG_ROOT}/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e

if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
  TARGET_USER="${SUDO_USER:-}"
  if [ -z "${TARGET_USER}" ] || [ "${TARGET_USER}" = "root" ]; then
    TARGET_USER="$(awk -F: '$3 >= 1000 && $3 < 65534 && $7 !~ /(nologin|false)$/ {print $1; exit}' /etc/passwd || true)"
  fi

  if [ -n "${TARGET_USER}" ] && id "${TARGET_USER}" >/dev/null 2>&1; then
    TARGET_UID="$(id -u "${TARGET_USER}")"
    if command -v systemctl >/dev/null 2>&1 && [ -d "/run/user/${TARGET_UID}" ]; then
      su - "${TARGET_USER}" -s /bin/sh -c \
        "XDG_RUNTIME_DIR=/run/user/${TARGET_UID} DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/${TARGET_UID}/bus systemctl --user disable --now crodef.service" \
        >/dev/null 2>&1 || true
    fi
    if command -v pkill >/dev/null 2>&1; then
      pkill -u "${TARGET_UID}" -x crodef >/dev/null 2>&1 || true
    fi
  fi

  if command -v systemctl >/dev/null 2>&1; then
    systemctl --global disable crodef.service >/dev/null 2>&1 || true
  fi
fi

exit 0
EOF
chmod 0755 "${PKG_ROOT}/DEBIAN/prerm"

cat > "${PKG_ROOT}/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e

if [ "$1" = "remove" ] || [ "$1" = "purge" ] || [ "$1" = "upgrade" ]; then
  if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications >/dev/null 2>&1 || true
  fi
  if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor >/dev/null 2>&1 || true
  fi
  if command -v update-icon-caches >/dev/null 2>&1; then
    update-icon-caches /usr/share/icons/hicolor >/dev/null 2>&1 || true
  fi
fi

exit 0
EOF
chmod 0755 "${PKG_ROOT}/DEBIAN/postrm"

mkdir -p "$(dirname "${OUTPUT_DEB}")"
dpkg-deb --root-owner-group --build "${PKG_ROOT}" "${OUTPUT_DEB}"
echo "Built Debian package: ${OUTPUT_DEB}"
