# Releasing GlassBox

Releases are driven by **git tags**. Pushing a `v*` tag runs `.github/workflows/release.yml`,
which builds the standalone binary, the `.deb`, and the wheel/sdist, publishes a **GitHub
Release** with those assets, and refreshes the **signed APT repository** on GitHub Pages so
`apt install glassbox-sec` serves the new version to everyone.

## When to cut a release

- **Major update** — new view/feature, a breaking change, or a milestone. Bump the minor
  (or major) version.
- **Security issue resolved** — any fix to a vuln in GlassBox itself (not the targets it
  watches). Bump the patch version and note it in the release.

Use semver (`MAJOR.MINOR.PATCH`). Keep `version` in `pyproject.toml` and `VERSION` in
`scripts/build.sh` in sync with the tag.

## Cut a release

```bash
# 1. bump the version in pyproject.toml and scripts/build.sh (e.g. 0.2.1)
# 2. tag and push
git tag v0.2.1
git push origin v0.2.1
```

The workflow does the rest. Watch it under the repo's **Actions** tab.

## One-time setup (maintainer, once per repo)

For the global `apt install` to work, the Pages APT repo must be signed. Do this once:

1. **Create a signing key** (no passphrase prompt in CI, so set one and store it):
   ```bash
   gpg --batch --gen-key <<EOF
   %no-protection
   Key-Type: eddsa
   Key-Curve: ed25519
   Name-Real: GlassBox Releases
   Name-Email: releases@glassbox.local
   Expire-Date: 0
   EOF
   gpg --armor --export-secret-keys GlassBox\ Releases > private.key
   ```
2. **Add repo secrets** (Settings → Secrets and variables → Actions):
   - `GPG_PRIVATE_KEY` = contents of `private.key`
   - `GPG_PASSPHRASE` = the passphrase (empty string if you used `%no-protection`)
   Then `shred -u private.key`.
3. **Enable Pages** (Settings → Pages → Source: *Deploy from a branch* → **`gh-pages`** /
   root). The first tagged release creates that branch.
4. **PyPI Trusted Publishing** (so `pip install glassbox-sec` works, no tokens): on
   https://pypi.org → your account → *Publishing* → **Add a pending publisher**:
   - PyPI Project Name: `glassbox-sec`
   - Owner: `PentestFlow-enterprise`  ·  Repository: `glassbox-sec`
   - Workflow name: `release.yml`  ·  Environment: (leave blank)
   The first tagged release then builds and uploads the sdist+wheel and creates the
   project automatically.

Until the secrets exist, a tag still publishes a GitHub Release with the `.deb` and the
standalone binary — just not the Pages apt repo (the signed-repo steps skip themselves).

## What users run (once the repo is live)

```bash
curl -fsSL https://PentestFlow-enterprise.github.io/glassbox-sec/glassbox.gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/glassbox.gpg
echo "deb [signed-by=/usr/share/keyrings/glassbox.gpg] https://PentestFlow-enterprise.github.io/glassbox-sec stable main" \
  | sudo tee /etc/apt/sources.list.d/glassbox.list
sudo apt update && sudo apt install glassbox-sec
```

`apt upgrade` then picks up every new release automatically.
