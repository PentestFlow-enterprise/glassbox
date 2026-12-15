#!/usr/bin/env bash
# Build a signed APT repository from the built .deb, into ./public/, ready to publish
# on GitHub Pages. End users then:
#
#   curl -fsSL https://<owner>.github.io/<repo>/glassbox.gpg.key \
#     | sudo gpg --dearmor -o /usr/share/keyrings/glassbox.gpg
#   echo "deb [signed-by=/usr/share/keyrings/glassbox.gpg] https://<owner>.github.io/<repo> stable main" \
#     | sudo tee /etc/apt/sources.list.d/glassbox.list
#   sudo apt update && sudo apt install glassbox-sec
#
# Env (from CI secrets): GPG_PRIVATE_KEY (ascii-armored), GPG_PASSPHRASE.
# Needs: dpkg-dev (dpkg-scanpackages), apt-utils (apt-ftparchive), gnupg.
set -euo pipefail
cd "$(dirname "$0")/.."

: "${GPG_PRIVATE_KEY:?GPG_PRIVATE_KEY not set}"
GPG_PASSPHRASE="${GPG_PASSPHRASE-}"   # may be empty (a no-protection signing key)
ls dist/*.deb >/dev/null 2>&1 || { echo "no .deb in dist/ — run scripts/build.sh deb first"; exit 1; }

echo "==> importing signing key"
echo "$GPG_PRIVATE_KEY" | gpg --batch --import
KEYID="$(gpg --list-secret-keys --with-colons | awk -F: '/^sec:/{print $5; exit}')"
[ -n "$KEYID" ] || { echo "no secret key imported"; exit 1; }

echo "==> laying out the repo (stable / main / all)"
rm -rf public
mkdir -p public/pool/main public/dists/stable/main/binary-all
cp dist/*.deb public/pool/main/

( cd public
  dpkg-scanpackages --arch all pool/ > dists/stable/main/binary-all/Packages
  gzip -9fk dists/stable/main/binary-all/Packages

  apt-ftparchive \
    -o "APT::FTPArchive::Release::Origin=GlassBox" \
    -o "APT::FTPArchive::Release::Label=GlassBox" \
    -o "APT::FTPArchive::Release::Suite=stable" \
    -o "APT::FTPArchive::Release::Codename=stable" \
    -o "APT::FTPArchive::Release::Architectures=all" \
    -o "APT::FTPArchive::Release::Components=main" \
    release dists/stable > dists/stable/Release

  echo "==> signing Release"
  gpg --batch --yes --pinentry-mode loopback --passphrase "$GPG_PASSPHRASE" \
      -abs -o dists/stable/Release.gpg dists/stable/Release
  gpg --batch --yes --pinentry-mode loopback --passphrase "$GPG_PASSPHRASE" \
      --clearsign -o dists/stable/InRelease dists/stable/Release
)

echo "==> exporting public key for apt clients"
gpg --armor --export "$KEYID" > public/glassbox.gpg.key

echo "==> writing one-line installer (no key fiddling for the end user)"
cat > public/install.sh <<'SH'
#!/usr/bin/env sh
# One-line install:  curl -fsSL https://PentestFlow-enterprise.github.io/glassbox-sec/install.sh | sudo sh
# Adds the signed GlassBox apt repo and installs the `glassbox` command. Re-running upgrades it.
set -e
BASE="https://PentestFlow-enterprise.github.io/glassbox-sec"
KEYRING="/usr/share/keyrings/glassbox.gpg"
[ "$(id -u)" = 0 ] || { echo "run as root (… | sudo sh)"; exit 1; }
command -v curl >/dev/null 2>&1 || { apt-get update && apt-get install -y curl; }
curl -fsSL "$BASE/glassbox.gpg.key" | gpg --dearmor -o "$KEYRING"
echo "deb [signed-by=$KEYRING] $BASE stable main" > /etc/apt/sources.list.d/glassbox.list
apt-get update
apt-get install -y glassbox-sec
echo "GlassBox installed — run:  glassbox --help"
SH
chmod +x public/install.sh
# a tiny landing page so the Pages root isn't blank
cat > public/index.html <<'HTML'
<!doctype html><meta charset=utf-8><title>GlassBox APT repo</title>
<body style="font:15px system-ui;max-width:40rem;margin:3rem auto;padding:0 1rem">
<h1>GlassBox — install</h1>
<p>One line (adds the signed repo + installs; re-run to upgrade):</p>
<pre style="background:#f4f4f4;padding:1rem;border-radius:8px;white-space:pre-wrap">curl -fsSL https://PentestFlow-enterprise.github.io/glassbox-sec/install.sh | sudo sh</pre>
<p>Or set up apt yourself:</p>
<pre style="background:#f4f4f4;padding:1rem;border-radius:8px;white-space:pre-wrap">
curl -fsSL https://PentestFlow-enterprise.github.io/glassbox-sec/glassbox.gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/glassbox.gpg
echo "deb [signed-by=/usr/share/keyrings/glassbox.gpg] https://PentestFlow-enterprise.github.io/glassbox-sec stable main" \
  | sudo tee /etc/apt/sources.list.d/glassbox.list
sudo apt update &amp;&amp; sudo apt install glassbox-sec</pre>
</body>
HTML
echo "==> public/ ready to deploy to Pages"
