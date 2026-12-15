#!/usr/bin/env bash
# Build GlassBox for distribution:
#   1. a standalone single-file executable   (dist/glassbox) — pure stdlib, no install
#   2. a Debian package                       (dist/glassbox-sec_*.deb) — apt install
#   3. a pip/pipx-installable wheel + sdist   (dist/*.whl, dist/*.tar.gz) — PyPI
#
# Usage:  scripts/build.sh        # builds all
#         scripts/build.sh deb    # just the .deb
#         scripts/build.sh zipapp # just the standalone binary
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(pwd)"
VERSION="0.2.0"
PKG="glassbox-sec"
MAINTAINER="yabets143 <yabetsworkaferahu@gmail.com>"
mkdir -p dist

build_zipapp() {
  echo "==> building standalone executable (zipapp)"
  local stage; stage="$(mktemp -d)"
  cp -r glassbox "$stage/glassbox"
  # drop caches so the binary stays small
  find "$stage" -name '__pycache__' -type d -prune -exec rm -rf {} +
  python3 -m zipapp "$stage" \
    -m "glassbox.__main__:main" \
    -p "/usr/bin/env python3" \
    -o dist/glassbox
  chmod +x dist/glassbox
  rm -rf "$stage"
  echo "    -> dist/glassbox  ($(du -h dist/glassbox | cut -f1))"
}

build_deb() {
  build_zipapp
  echo "==> building Debian package (.deb)"
  command -v dpkg-deb >/dev/null || { echo "    dpkg-deb not found (Debian/Ubuntu only)"; return 1; }
  local root; root="$(mktemp -d)"
  mkdir -p "$root/DEBIAN" "$root/usr/bin" "$root/usr/share/doc/$PKG"
  install -m755 dist/glassbox "$root/usr/bin/glassbox"
  [ -f LICENSE ] && cp LICENSE "$root/usr/share/doc/$PKG/copyright"
  cat > "$root/DEBIAN/control" <<EOF
Package: $PKG
Version: $VERSION
Section: utils
Priority: optional
Architecture: all
Depends: python3 (>= 3.9)
Maintainer: $MAINTAINER
Homepage: https://github.com/PentestFlow-enterprise/glassbox-sec
Description: live glass box around any AI pentest agent
 Observe, classify (MITRE ATT&CK + kill-chain), gate, audit and visualise every
 command an AI security agent runs. Ships a single self-contained executable and
 a live web dashboard. Pure Python standard library; no runtime dependencies
 beyond python3.
EOF
  local deb="dist/${PKG}_${VERSION}_all.deb"
  dpkg-deb --root-owner-group --build "$root" "$deb" >/dev/null
  rm -rf "$root"
  echo "    -> $deb  ($(du -h "$deb" | cut -f1))"
}

build_wheel() {
  echo "==> building wheel + sdist"
  if python3 -m build --version >/dev/null 2>&1; then
    python3 -m build --outdir dist
  else
    echo "    (python -m build not available; install with: pipx install build)"
    echo "    falling back to: pip wheel"
    python3 -m pip wheel . --no-deps -w dist
  fi
}

case "${1:-all}" in
  zipapp) build_zipapp ;;
  deb)    build_deb ;;
  wheel)  build_wheel ;;
  all)    build_zipapp; build_deb; build_wheel ;;
  *) echo "usage: $0 [all|zipapp|deb|wheel]"; exit 2 ;;
esac

echo "done. Install options:"
echo "  apt (.deb) : sudo apt install ./dist/${PKG}_${VERSION}_all.deb"
echo "  standalone : sudo install -m755 dist/glassbox /usr/local/bin/glassbox"
echo "  pipx       : pipx install ."
echo "  pip        : pip install ."
