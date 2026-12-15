# Homebrew formula for GlassBox (macOS / Linuxbrew).
#
# Install without a tap, straight from this file:
#   brew install https://raw.githubusercontent.com/PentestFlow-enterprise/glassbox-sec/main/Formula/glassbox-sec.rb
#
# `version` and `sha256` are refreshed automatically by the release workflow
# (.github/workflows/release.yml) each time a vX.Y.Z tag is pushed — it points at the
# standalone `glassbox` binary attached to that GitHub Release.
class GlassboxSec < Formula
  desc "Live glass box around any AI pentest agent — observe, classify, audit, visualize"
  homepage "https://github.com/PentestFlow-enterprise/glassbox-sec"
  version "0.2.0"
  url "https://github.com/PentestFlow-enterprise/glassbox-sec/releases/download/v#{version}/glassbox"
  sha256 "0000000000000000000000000000000000000000000000000000000000000000"
  license "MIT"

  depends_on "python@3.12"

  def install
    bin.install "glassbox"
  end

  test do
    # no-arg run prints usage and exits 2 (argparse requires a subcommand)
    assert_match "usage", shell_output("#{bin}/glassbox 2>&1", 2)
  end
end
