#!/usr/bin/env bash
set -euo pipefail

APPDIR="target/appimage/RemoteDesk.AppDir"
cargo build --release --bin remotedesk-app

rm -rf "${APPDIR}"
mkdir -p "${APPDIR}/usr/bin"
cp target/release/remotedesk-app "${APPDIR}/usr/bin/remotedesk-app"

cat > "${APPDIR}/AppRun" <<'EOF'
#!/usr/bin/env bash
HERE="$(dirname "$(readlink -f "$0")")"
exec "${HERE}/usr/bin/remotedesk-app" "$@"
EOF
chmod +x "${APPDIR}/AppRun"

cat > "${APPDIR}/remotedesk.desktop" <<'EOF'
[Desktop Entry]
Name=RemoteDesk
Exec=remotedesk-app
Type=Application
Categories=Network;RemoteAccess;
EOF

if command -v appimagetool >/dev/null 2>&1; then
  appimagetool "${APPDIR}" "target/RemoteDesk-x86_64.AppImage"
else
  echo "AppDir prepared at ${APPDIR}; install appimagetool to finalize .AppImage"
fi
