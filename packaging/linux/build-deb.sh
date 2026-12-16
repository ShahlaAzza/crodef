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
  "${PKG_ROOT}/opt/crodef" \
  "${PKG_ROOT}/usr/bin" \
  "${PKG_ROOT}/usr/lib/systemd/user" \
  "${PKG_ROOT}/usr/share/applications" \
  "${PKG_ROOT}/usr/share/icons/hicolor/256x256/apps"

# Copy Flutter Linux bundle into /opt/crodef
cp -a "${BUNDLE_DIR}/." "${PKG_ROOT}/opt/crodef/"
chmod 0755 "${PKG_ROOT}/opt/crodef/crodef"

# Install headless daemon / CLI binary
install -m 0755 "${CLI_BIN}" "${PKG_ROOT}/usr/bin/crodef-cli"

# Wrapper/symlink for GUI entrypoint
ln -s /opt/crodef/crodef "${PKG_ROOT}/usr/bin/crodef"

# Install systemd user service, desktop entry, and icon
install -m 0644 "${SCRIPT_DIR}/crodef.service" "${PKG_ROOT}/usr/lib/systemd/user/crodef.service"
install -m 0644 "${SCRIPT_DIR}/crodef.desktop" "${PKG_ROOT}/usr/share/applications/crodef.desktop"

ICON_SRC="${REPO_ROOT}/app/android/app/src/main/res/mipmap-xxxhdpi/ic_launcher.png"
if [[ ! -f "${ICON_SRC}" ]]; then
  ICON_SRC="${REPO_ROOT}/app/assets/icons/crodef_tray.png"
fi
install -m 0644 "${ICON_SRC}" "${PKG_ROOT}/usr/share/icons/hicolor/256x256/apps/crodef.png"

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
  fi

  if command -v systemctl >/dev/null 2>&1; then
    systemctl --global disable crodef.service >/dev/null 2>&1 || true
  fi
fi

exit 0
EOF
chmod 0755 "${PKG_ROOT}/DEBIAN/prerm"

mkdir -p "$(dirname "${OUTPUT_DEB}")"
dpkg-deb --root-owner-group --build "${PKG_ROOT}" "${OUTPUT_DEB}"
echo "Built Debian package: ${OUTPUT_DEB}"
