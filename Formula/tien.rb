class Tien < Formula
  desc "Security scanning CLI for URL and repo checks"
  homepage "https://github.com/seibel777/tien.app"
  version "__VERSION__"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/seibel777/tien.app/releases/download/__TAG__/tien_darwin_arm64"
      sha256 "__SHA_DARWIN_ARM64__"
    else
      url "https://github.com/seibel777/tien.app/releases/download/__TAG__/tien_darwin_amd64"
      sha256 "__SHA_DARWIN_AMD64__"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/seibel777/tien.app/releases/download/__TAG__/tien_linux_arm64"
      sha256 "__SHA_LINUX_ARM64__"
    else
      url "https://github.com/seibel777/tien.app/releases/download/__TAG__/tien_linux_amd64"
      sha256 "__SHA_LINUX_AMD64__"
    end
  end

  def install
    bin.install "tien"
  end

  test do
    system "#{bin}/tien", "--help"
  end
end
