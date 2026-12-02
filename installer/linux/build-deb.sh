#!/usr/bin/env bash
set -euo pipefail

VERSION="0.1.0"
ARCH="$(dpkg --print-architecture)"
PKG_DIR="target/debian/remotedesk_${VERSION}_${ARCH}"

cargo build --release --bin remotedesk-app --bin remotedesk-service

rm -rf "${PKG_DIR}"
mkdir -p "${PKG_DIR}/DEBIAN"
mkdir -p "${PKG_DIR}/usr/local/bin"
mkdir -p "${PKG_DIR}/lib/systemd/system"

cp target/release/remotedesk-app "${PKG_DIR}/usr/local/bin/"
cp target/release/remotedesk-service "${PKG_DIR}/usr/local/bin/"
cp crates/service/systemd/remotedesk.service "${PKG_DIR}/lib/systemd/system/"

cat > "${PKG_DIR}/DEBIAN/control" <<EOF
Package: remotedesk
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Maintainer: RemoteDesk Contributors <maintainers@example.org>
Description: Native Rust remote desktop application with E2E encryption
EOF

dpkg-deb --build "${PKG_DIR}"
echo "Built ${PKG_DIR}.deb"
