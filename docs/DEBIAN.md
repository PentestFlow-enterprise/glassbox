# Getting GlassBox into Debian (and thus Ubuntu)

This is the path to a bare **`sudo apt install glassbox-sec`** with *no* repo or key
setup — the package shipped in the official Debian archive (Ubuntu auto-syncs from it).
It is half engineering (done here) and half a **social/review process** that needs a
Debian sponsor; there is no way to skip the review.

The `debian/` directory in this repo is a complete, Policy-oriented source package. Your
pure-stdlib, **zero-dependency** design is a big advantage: there are no other packages to
get into Debian first, which is the usual blocker.

## What's in `debian/`

| File | Purpose |
|---|---|
| `control` | source + binary `glassbox-sec`; `Depends: ${python3:Depends}`; Build-Depends on debhelper 13, dh-python, pybuild-plugin-pyproject |
| `rules` | `dh $@ --buildsystem=pybuild` — builds `pyproject.toml` the Debian way, installs the `glassbox` entry point to `/usr/bin` |
| `changelog` | `0.2.0-1`; the `Closes: #NNNNNN` is filled with your ITP bug number |
| `copyright` | machine-readable DEP-5, MIT |
| `source/format` | `3.0 (quilt)` — upstream software with an orig tarball |
| `watch` | uscan: tracks GitHub `v*` tags for new upstream releases |
| `glassbox.1` + `.manpages` | man page for the `glassbox` command |
| `tests/control` | autopkgtest: runs the unit suite + a CLI smoke test on the installed package |
| `upstream/metadata` | bug/VCS metadata |

## Build and check it locally

Install the toolchain (Debian/Ubuntu):
```bash
sudo apt install devscripts debhelper dh-python pybuild-plugin-pyproject \
  python3-all lintian piuparts autopkgtest
```
Build (from the repo root — it has `debian/`):
```bash
# orig tarball from the current tree (or `uscan` once a release is tagged)
V=0.2.0
git archive --format=tar.gz --prefix=glassbox-sec-$V/ -o ../glassbox-sec_$V.orig.tar.gz HEAD
debuild -us -uc                 # builds ../glassbox-sec_0.2.0-1_all.deb
```
Verify quality (what the reviewers check):
```bash
lintian -EvIL +pedantic ../glassbox-sec_0.2.0-1_*.changes   # aim for zero errors/warnings
sudo piuparts ../glassbox-sec_0.2.0-1_all.deb               # clean install/upgrade/remove
autopkgtest ../glassbox-sec_0.2.0-1_all.deb -- null         # runs debian/tests
sudo apt install ../glassbox-sec_0.2.0-1_all.deb && glassbox --help
```

## The official path (needs a sponsor)

1. **File an ITP** ("Intent To Package") bug so no one duplicates the work:
   ```bash
   sudo apt install reportbug
   reportbug --email you@example.com wnpp     # choose ITP; title: "ITP: glassbox-sec -- live glass box around any AI pentest agent"
   ```
   Put the returned bug number in `debian/changelog` (`Closes: #NNNNNN`).
2. **Make it lintian-clean** — fix every error and warning from the command above.
3. **Upload to mentors.debian.net** (a staging area for unsponsored packages):
   ```bash
   debuild -S                 # source-only build -> ../glassbox-sec_0.2.0-1_source.changes
   dput mentors ../glassbox-sec_0.2.0-1_source.changes
   ```
   (one-time `~/.dput.cf` with the mentors profile — see mentors.debian.net docs.)
4. **Find a sponsor**: email `debian-mentors@lists.debian.org` / ask in `#debian-mentors`
   (OFTC), linking the mentors.debian.net page and the ITP bug. A Debian Developer reviews
   it, may request changes, and **uploads it to the NEW queue**.
5. **ftp-master NEW review**: a human checks licensing/metadata for a brand-new source
   package. On accept it lands in **unstable**, migrates to **testing** after ~10 days with
   no release-critical bugs, and ships in the next Debian stable.
6. **Ubuntu**: auto-syncs from Debian unstable each cycle — no separate work. For a faster
   Ubuntu-only route in parallel, the same `debian/` uploads to a **Launchpad PPA**
   (`dput ppa:yabets143/glassbox …`), giving `add-apt-repository ppa:… && apt install`
   immediately while Debian review proceeds.

## Realistic expectations

- **Effort:** the packaging is done; expect a few rounds of reviewer feedback (naming,
  `debian/copyright` wording, lintian pedantic nits).
- **Timeline:** finding a sponsor + NEW review is typically **weeks to a few months**; it
  is not automatable.
- **Maintenance:** each upstream release = `uscan` + `dch -v X.Y.Z-1` + rebuild + a sponsor
  upload (or your own, once you become a Debian Maintainer with upload rights for it).
- **Name:** neither `glassbox` nor `glassbox-sec` exists in Debian today, so the name is
  available; a reviewer may still suggest `glassbox` (matching the command). That's a
  one-line change if asked.

Until Debian acceptance, the **one-line installer** and the **PPA** give users an
apt-based install now — see the README.
